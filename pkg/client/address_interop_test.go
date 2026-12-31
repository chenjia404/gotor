package client

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/textproto"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/opd-ai/go-tor/pkg/config"
	"golang.org/x/net/dns/dnsmessage"
)

// 真实启动本机监听器，禁用外部网络。通过应答码区分目标被策略拒绝和建路失败。
func localMappingClient(t *testing.T, cfg *config.Config) (*Client, *bine.Conn) {
	t.Helper()
	cfg.DataDirectory = t.TempDir()
	cfg.CacheDirectory = cfg.DataDirectory
	cfg.DisableNetwork = true
	cfg.ClientRejectInternalAddresses = true
	if cfg.DNSPort != 0 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg.DNSPort = pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
	}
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

func lookupVirtualIP(t *testing.T, c *Client, host string, qtype dnsmessage.Type) netip.Addr {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for c.dnsServer.LocalAddr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("DNSPort 未启动")
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn, err := net.Dial("udp", c.dnsServer.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 123, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(host + "."), Type: qtype, Class: dnsmessage.ClassINET}},
	}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if answer.ID != q.ID || !answer.Response || answer.RCode != dnsmessage.RCodeSuccess || len(answer.Answers) != 1 || answer.Answers[0].Header.Type != qtype || answer.Answers[0].Header.TTL != 0 {
		t.Fatalf("DNS 应答异常 %+v", answer)
	}
	switch a := answer.Answers[0].Body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(a.A)
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(a.AAAA)
	default:
		t.Fatalf("意外的应答类型 %T", a)
	}
	return netip.Addr{}
}

func TestAutomapAcrossDNSAndSOCKS(t *testing.T) {
	cfg := config.DefaultCLIConfig()
	if err := cfg.SetSocksPorts([]string{"9050 NoPreferIPv6Automap", "auto"}); err != nil {
		t.Fatal(err)
	}
	if err := config.LoadFromReader(strings.NewReader("DNSPort 5353\nAutomapHostsOnResolve 1\nAutomapHostsSuffixes .onion,.test\nVirtualAddrNetworkIPv4 10.192.0.0/10\nVirtualAddrNetworkIPv6 [fc00::]/7\n"), cfg); err != nil {
		t.Fatal(err)
	}
	c, ctrl := localMappingClient(t, cfg)
	const host = "service.onion"
	v4 := lookupVirtualIP(t, c, host, dnsmessage.TypeA)
	v6 := lookupVirtualIP(t, c, host, dnsmessage.TypeAAAA)
	if !netip.MustParsePrefix("10.192.0.0/10").Contains(v4) || !netip.MustParsePrefix("fc00::/7").Contains(v6) {
		t.Fatal(v4, v6)
	}
	reply, err := io.ReadAll(socksMappingRequest(t, cfg.SocksPort, 0xf0, "SERVICE.ONION."))
	if err != nil || len(reply) != 10 || reply[1] != 0 || reply[3] != 1 || net.IP(reply[4:8]).String() != v4.String() || reply[8] != 0 || reply[9] != 0 {
		t.Fatalf("RESOLVE 应答 %x %v", reply, err)
	}
	auto, err := net.ResolveTCPAddr("tcp", c.GetStats().SocksListeners[1])
	if err != nil {
		t.Fatal(err)
	}
	reply, err = io.ReadAll(socksMappingRequest(t, auto.Port, 0xf0, "SERVICE.ONION."))
	if err != nil || len(reply) != 22 || reply[1] != 0 || reply[3] != 4 || net.IP(reply[4:20]).String() != v6.String() || reply[20] != 0 || reply[21] != 0 {
		t.Fatalf("默认自动映射没有使用已分配的 IPv6 地址 %x %v", reply, err)
	}
	for _, ip := range []netip.Addr{v4, v6} {
		ptr, err := io.ReadAll(socksMappingRequest(t, cfg.SocksPort, 0xf1, ip.String()))
		if err != nil || len(ptr) != len(host)+7 || ptr[1] != 0 || ptr[3] != 3 || int(ptr[4]) != len(host) || string(ptr[5:len(ptr)-2]) != host {
			t.Fatalf("RESOLVE_PTR 应答 %x %v", ptr, err)
		}
		if h, p, err := c.checkHTTPTunnelTarget(ip.String(), 443); err != nil || h != host || p != 443 {
			t.Fatal(h, p, err)
		}
	}
	values, err := ctrl.GetInfo("address-mappings/cache")
	if err != nil || len(values) != 1 || strings.Count(values[0].Val, " "+host+" NEVER") != 2 {
		t.Fatalf("自动映射记录 %v %v", values, err)
	}
}

func TestAutomapDisabled(t *testing.T) {
	cfg := config.DefaultCLIConfig()
	c, _ := localMappingClient(t, cfg)
	reply, err := io.ReadAll(socksMappingRequest(t, cfg.SocksPort, 0xf0, "service.onion"))
	if err != nil || len(reply) != 10 || reply[1] != 4 || c.addresses.List("all") != "" {
		t.Fatalf("关闭自动映射时应拒绝洋葱查询 %x %v", reply, err)
	}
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
