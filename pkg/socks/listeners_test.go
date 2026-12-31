package socks

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/config"
)

func multiServer(t *testing.T, limit int, values ...string) *Server {
	t.Helper()
	c := config.DefaultCLIConfig()
	if err := c.SetSocksPorts(values); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Endpoints = c.SocksEndpoints()
	cfg.MaxConnections = limit
	s := NewServerWithConfig("", nil, nil, cfg)
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	return s
}

func TestMultiSocksRollback(t *testing.T) {
	bind := func(addr string) net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	a, b := bind("127.0.0.1:0"), bind("127.0.0.1:0")
	s := multiServer(t, 10, a.Addr().String(), b.Addr().String())
	_ = a.Close()
	if err := s.Start(t.Context()); err == nil || len(s.BoundAddrs()) != 0 {
		t.Fatal("第二个地址已占用，不能部分启动")
	}
	_ = bind(a.Addr().String()).Close()
	_ = b.Close()
	if err := s.Start(t.Context()); err != nil || len(s.BoundAddrs()) != 2 {
		t.Fatal("绑定失败后无法重试", err)
	}
	if err := s.Shutdown(t.Context()); err != nil || len(s.BoundAddrs()) != 0 {
		t.Fatal("停机后仍报告监听", err)
	}
	_ = bind(a.Addr().String()).Close()
	_ = bind(b.Addr().String()).Close()
}

func TestMultiSocksReplaceIsolation(t *testing.T) {
	s := multiServer(t, 8, "auto", "auto IsolateDestPort")
	if err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	replace := func(values ...string) {
		t.Helper()
		c := config.DefaultCLIConfig()
		if err := c.SetSocksPorts(values); err != nil {
			t.Fatal(err)
		}
		if err := s.ReplaceListeners(t.Context(), c.SocksEndpoints(), TargetPolicy{}); err != nil {
			t.Fatal(err)
		}
	}
	group := func(i int) string {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.listenerPolicies[s.listeners[i]].group
	}
	a, b := group(0), group(1)
	replace("auto IsolateDestPort", "auto")
	if group(0) != b || group(1) != a {
		t.Fatal("入口换序后隔离组随序号漂移")
	}
	replace("auto IsolateDestPort")
	replace("auto", "auto IsolateDestPort")
	if group(0) == a || group(0) == b || group(1) != b {
		t.Fatal("新监听继承了已撤销入口的隔离组")
	}
	replace("0")
	replace("auto SessionGroup=8", "auto SessionGroup=8")
	if group(0) != group(1) || group(0) == a || group(0) == b {
		t.Fatal("重新启用时显式会话组未生效")
	}
}

func TestMultiSocksSharedLimit(t *testing.T) {
	s := multiServer(t, 1, "auto", "auto")
	if err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	addrs := s.BoundAddrs()
	if len(addrs) != 2 || addrs[0].String() == addrs[1].String() {
		t.Fatal("未绑定两个独立端口")
	}
	for i, addr := range addrs {
		conn, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{5, 1, 0})
		var method [2]byte
		_, err = io.ReadFull(conn, method[:])
		if i == 0 && (err != nil || method != [2]byte{5, 0}) {
			t.Fatal("首个监听握手失败", err)
		}
		if i == 1 && (err == nil || os.IsTimeout(err)) {
			t.Fatal("第二个监听未按全局连接上限拒绝")
		}
	}
}

func TestMultiSocksUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("在 Unix 上验证套接字权限")
	}
	dir, err := os.MkdirTemp("", "gotor-port-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "proxy sock")
	s := multiServer(t, 5, "auto", "unix:\""+path+"\" GroupWritable")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(t.Context()); err == nil {
		t.Fatal("不应覆盖普通文件")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatal("原文件被修改")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0660 {
		t.Fatal("套接字权限错误", err)
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte{5, 1, 0})
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil || method != [2]byte{5, 0} {
		t.Fatal("套接字握手失败", err)
	}
}

func TestMultiSocksAddressFamilies(t *testing.T) {
	for _, tc := range []struct {
		options            string
		flags              uint32
		v4, v6, dns, auto6 bool
	}{
		{"", 1, true, true, true, true},
		{"PreferIPv6", 5, true, true, true, true},
		{"PreferIPv6 NoIPv6Traffic", 0, true, false, true, true},
		{"NoPreferIPv6Automap NoIPv6Traffic", 0, true, false, true, false},
		{"NoIPv4Traffic PreferIPv6", 3, false, true, true, true},
		{"NoIPv4Traffic IPv4Traffic NoPreferIPv6Automap", 1, true, true, true, false},
		{"OnionTrafficOnly", 2, false, false, false, true},
		{"OnionTrafficOnly IPv6Traffic", 3, false, true, false, true},
		{"NoIPv4Traffic NoIPv6Traffic NoDNSRequest", 2, false, false, false, true},
	} {
		cfg := config.DefaultCLIConfig()
		if err := cfg.SetSocksPorts([]string{"auto " + tc.options}); err != nil {
			t.Fatal(err)
		}
		p := policyFor(cfg.SocksEndpoints()[0], 1)
		if uint32(p.flags()) != tc.flags || p.allowsHost("192.0.2.1") != tc.v4 || p.allowsHost("2001:db8::1") != tc.v6 || p.allowsHost("example.org") != tc.dns || p.automapIPv6() != tc.auto6 || !p.allowsHost("service.onion") {
			t.Fatal("地址族策略不符", tc.options, p)
		}
	}
}

func TestMultiSocksIsolation(t *testing.T) {
	s := multiServer(t, 5, "auto", "auto", "auto SessionGroup=7 IsolateDestAddr IsolateDestPort", "auto SessionGroup=7 IsolateDestAddr IsolateDestPort", "auto NoIsolateSOCKSAuth")
	auth := func(pass byte) string {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		_ = client.SetDeadline(time.Now().Add(time.Second))
		done := make(chan string, 1)
		go func() {
			var key string
			if _, err := s.handshakeWithAuth(server, &key); err != nil {
				t.Error(err)
			}
			done <- key
		}()
		var buf [2]byte
		_, _ = client.Write([]byte{5, 1, 2})
		if _, err := io.ReadFull(client, buf[:]); err != nil || buf != [2]byte{5, 2} {
			t.Fatal("认证协商失败")
		}
		_, _ = client.Write([]byte{1, 1, 'a', 1, pass})
		if _, err := io.ReadFull(client, buf[:]); err != nil || buf != [2]byte{1, 0} {
			t.Fatal("认证握手失败")
		}
		return <-done
	}
	a, b := auth(0), auth(1)
	if a == b || a == "" || a != auth(0) {
		t.Fatal("认证键没有区分二进制密码")
	}
	key := func(i int, creds, host string, port uint16, ip byte) string {
		return policyFor(s.config.Endpoints[i], i).isolation(&net.TCPAddr{IP: net.IPv4(127, 0, 0, ip)}, creds, host, port).Key()
	}
	base := key(0, a, "a.test", 80, 1)
	if base == key(1, a, "a.test", 80, 1) || base == key(0, b, "a.test", 80, 1) || base == key(0, a, "a.test", 80, 2) || base != key(0, a, "b.test", 81, 1) {
		t.Fatal("默认监听、来源或认证隔离不符")
	}
	group := key(2, a, "a.test", 80, 1)
	if group != key(3, a, "a.test", 80, 1) || group == key(3, b, "a.test", 80, 1) || group == key(3, a, "b.test", 80, 1) || group == key(3, a, "a.test", 81, 1) {
		t.Fatal("会话组没有同时执行多项隔离限制")
	}
	if key(4, a, "a.test", 80, 1) != key(4, b, "a.test", 80, 1) {
		t.Fatal("关闭认证隔离未生效")
	}
}
