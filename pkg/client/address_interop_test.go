package client

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/opd-ai/go-tor/pkg/config"
)

// 真实启动本机监听器，禁用外部网络。通过应答码区分目标被策略拒绝和建路失败。
func localMappingClient(t *testing.T, cfg *config.Config) (*Client, *bine.Conn) {
	t.Helper()
	cfg.DataDirectory = t.TempDir()
	cfg.CacheDirectory = cfg.DataDirectory
	cfg.DisableNetwork = true
	cfg.ClientRejectInternalAddresses = true
	var listeners []net.Listener
	for _, port := range []*int{&cfg.ControlPort, &cfg.SocksPort, &cfg.HTTPTunnelPort} {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		*port = l.Addr().(*net.TCPAddr).Port
		listeners = append(listeners, l)
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	c, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop() })
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := bine.NewConn(textproto.NewConn(localProxyConn(t, cfg.ControlPort)))
	if err := conn.Authenticate(""); err != nil {
		t.Fatal(err)
	}
	return c, conn
}

func localProxyConn(t *testing.T, port int) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			if err := c.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			return c
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func socksMappingRequest(t *testing.T, port int, cmd byte, host string) net.Conn {
	t.Helper()
	c := localProxyConn(t, port)
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(c, method[:]); err != nil || method != [2]byte{5, 0} {
		t.Fatalf("SOCKS 握手 %v %v", method, err)
	}
	buf := []byte{5, cmd, 0}
	if ip := net.ParseIP(host); ip == nil {
		if len(host) > 255 {
			t.Fatal("主机名过长")
		}
		buf = append(buf, 3, byte(len(host)))
		buf = append(buf, host...)
	} else if ip.To4() != nil {
		buf = append(append(buf, 1), ip.To4()...)
	} else {
		buf = append(append(buf, 4), ip.To16()...)
	}
	if _, err := c.Write(append(buf, 0, 80)); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestControlMappingAcrossProxies(t *testing.T) {
	cfg := config.DefaultCLIConfig()
	cfg.MapAddress = []config.MapAddressEntry{{From: "alias.test", To: "target.test"}}
	client, ctrl := localMappingClient(t, cfg)
	values, err := ctrl.MapAddresses(&bine.KeyVal{Key: "target.test", Val: "127.0.0.1"}, &bine.KeyVal{Key: "0.0.0.0", Val: "alias.test"})
	if err != nil || len(values) != 2 {
		t.Fatalf("控制口映射失败 %v %v", values, err)
	}
	virtual := values[1].Key
	if net.ParseIP(virtual) == nil || virtual == "0.0.0.0" {
		t.Fatal(virtual)
	}
	info, err := ctrl.GetInfo("address-mappings/control", "address-mappings/config")
	if err != nil || len(info) != 2 || !strings.Contains(info[0].Val, virtual+" alias.test NEVER") || info[1].Val != "alias.test target.test NEVER" {
		t.Fatalf("查询失败 %v %v", info, err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(socksMappingRequest(t, cfg.SocksPort, 1, "ALIAS.TEST"), resp); err != nil || resp[1] != 2 {
		t.Fatalf("SOCKS 未拒绝映射后的内网目标 %x %v", resp, err)
	}
	http := localProxyConn(t, cfg.HTTPTunnelPort)
	if _, err := fmt.Fprint(http, "CONNECT alias.test:80 HTTP/1.1\r\nHost: alias.test:80\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(http).ReadString('\n'); err != nil || !strings.Contains(line, " 403 ") {
		t.Fatalf("HTTP 回复 %q %v", line, err)
	}
	if _, err := ctrl.MapAddresses(&bine.KeyVal{Key: "target.test", Val: "new.test"}); err != nil {
		t.Fatal(err)
	}
	if h, p, err := client.checkHTTPTunnelTarget(virtual, 443); err != nil || h != "new.test" || p != 443 {
		t.Fatalf("更新映射 %s %d %v", h, p, err)
	}
	if _, err := ctrl.MapAddresses(&bine.KeyVal{Key: virtual, Val: virtual}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(socksMappingRequest(t, cfg.SocksPort, 1, virtual), resp); err != nil || resp[1] != 4 {
		t.Fatalf("失效地址应直接返回主机不可达 %x %v", resp, err)
	}
}
