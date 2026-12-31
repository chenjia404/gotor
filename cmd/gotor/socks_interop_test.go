package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cretz/bine/tor"
)

// 两个程序均只能向本机目录发出请求。自动映射完全在本机完成。
func testSocksFamilies(t *testing.T, exe string, official bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	args := []string{"--UseDefaultFallbackDirs", "0", "--AutomapHostsOnResolve", "1"}
	if official {
		args = append(args, "--DirAuthority", "local orport=1 127.0.0.1:1 0000000000000000000000000000000000000001",
			"--ReachableAddresses", "accept 127.0.0.1:1,reject *:*")
	} else {
		dir := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		defer dir.Close()
		args = append(args, "--FallbackDir", dir.URL)
	}
	instance, err := tor.Start(ctx, &tor.StartConf{ExePath: exe, DataDir: t.TempDir(), ExtraArgs: args})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := instance.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctrl := instance.Control
	for i, tc := range []struct {
		opts         string
		status, kind byte
		size         int
	}{
		{"", 0, 4, 22},
		{" NoPreferIPv6Automap", 0, 1, 10},
		{" NoIPv6Traffic NoPreferIPv6Automap", 0, 1, 10},
		{" NoIPv6Traffic", 4, 0, 10},
		{" NoIPv4Traffic", 0, 4, 22},
		{" PreferIPv6 NoPreferIPv6Automap", 0, 4, 22},
		{" OnionTrafficOnly", 4, 0, 10},
	} {
		// 重新创建监听，避免官方程序沿用上一个自动端口已生效的标志。
		if _, err := ctrl.SendRequest("SETCONF SocksPort=0"); err != nil {
			t.Fatal(err)
		}
		if _, err := ctrl.SendRequest("SETCONF DisableNetwork=0 SocksPort=\"auto%s\"", tc.opts); err != nil {
			t.Fatal(err)
		}
		info, err := ctrl.GetInfo("net/listeners/socks")
		if err != nil || len(info) != 1 {
			t.Fatal("无法读取入口", err)
		}
		conn, err := net.DialTimeout("tcp", info[0].Val, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		host := string(rune('a'+i)) + "check.onion"
		req := append([]byte{5, 1, 0, 5, 0xf0, 0, 3, byte(len(host))}, host...)
		if _, err := conn.Write(append(req, 0, 0)); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		resp, err := io.ReadAll(io.LimitReader(conn, 32))
		_ = conn.Close()
		if err != nil || len(resp) != 2+tc.size || !bytes.Equal(resp[:6], []byte{5, 0, 5, tc.status, 0, tc.kind}) || !bytes.Equal(resp[len(resp)-2:], []byte{0, 0}) {
			t.Fatalf("入口 %q 的自动映射应答不符，收到 %d 字节 %v", tc.opts, len(resp), err)
		}
	}
}
