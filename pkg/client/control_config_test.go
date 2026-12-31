package client

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/control"
)

func TestControllerAtomicSnapshots(t *testing.T) {
	c, _ := offlineController(t, "http://127.0.0.1:1", false)
	var wg sync.WaitGroup
	for _, v := range []string{"0", "1"} {
		wg.Go(func() {
			for range 60 {
				changes := []control.ConfigEntry{{Name: "SafeSocks", Value: v, HasValue: true}, {Name: "TestSocks", Value: v, HasValue: true}}
				if err := c.controller.ApplyConfig(changes, false); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for range 200 {
		items, err := c.controller.QueryConfig([]string{"SafeSocks", "TestSocks"})
		if err != nil || len(items) != 2 || items[0].Value != items[1].Value {
			t.Error("观察到了半批配置", items, err)
			break
		}
		_ = c.GetStats()
	}
	wg.Wait()
}

func TestControllerConfigCatalog(t *testing.T) {
	c, _ := offlineController(t, "http://127.0.0.1:1", false)
	catalog := c.controller.ConfigCatalog(false)
	for _, line := range strings.Split(catalog, "\n") {
		key, kind, ok := strings.Cut(line, " ")
		if !ok || kind == "" {
			t.Fatal("不完整的配置类型", key)
		}
		if _, err := c.controller.QueryConfig([]string{strings.ToLower(key)}); err != nil {
			t.Error("目录中的键不能查询", key, err)
		}
	}
	defaults := c.controller.ConfigCatalog(true)
	for _, value := range []string{c.config.DataDirectory, "CookieAuthFile", "ControlPassword", "FallbackDir ", "HiddenServiceDir ", "SocksPort "} {
		if strings.Contains(defaults, value) {
			t.Fatal("内置默认值混入运行时配置")
		}
	}
}

func TestControllerMultiSocks(t *testing.T) {
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(d.Close)
	c, ctrl := offlineController(t, d.URL, false)
	send := func(cmd string) string {
		t.Helper()
		resp, err := ctrl.SendRequest("%s", cmd)
		if err != nil {
			t.Fatal(cmd, err)
		}
		return strings.Join(resp.RawLines, "|")
	}
	send(`SETCONF SocksPort="auto OnionTrafficOnly" SocksPort="auto NoDNSRequest"`)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if _, err := ctrl.SendRequest("SETCONF DisableNetwork=0 SocksPort=auto SocksPort=%s", busy.Addr()); err == nil || !strings.HasPrefix(err.Error(), "553") {
		t.Fatal("第二个地址冲突时没有拒绝整批设置", err)
	}
	if send("GETCONF DisableNetwork SocksPort") != "250-DisableNetwork=1|250-SocksPort=auto OnionTrafficOnly|250 SocksPort=auto NoDNSRequest" {
		t.Fatal("绑定失败后没有保留原配置")
	}
	send("SETCONF DisableNetwork=0")
	stats := c.GetStats()
	addrs := stats.SocksListeners
	if len(addrs) != 2 || addrs[0] == addrs[1] || send("GETINFO net/listeners/socks") != "250-net/listeners/socks="+strconv.Quote(addrs[0])+" "+strconv.Quote(addrs[1])+"|250 OK" {
		t.Fatal("实际监听列表与控制口回报不一致", addrs)
	}
	for i, addr := range addrs {
		_, value, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(value)
		if err != nil || port == 0 || i == 0 && stats.SocksPort != port {
			t.Fatal("实际端口无效", err)
		}
		check := func(cmd byte, host string, want byte) {
			t.Helper()
			conn := socksMappingRequest(t, port, cmd, host)
			defer conn.Close()
			var reply [2]byte
			if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, want} {
				t.Fatal("监听器策略返回码不符", i, reply, err)
			}
		}
		check(1, "example.org", 2)
		check(0xf0, "example.org", 2)
		// 仅第二个端口可接受 IP 目标。目录尚未就绪，无法取得电路。
		check(1, "192.0.2.1", []byte{2, 1}[i])
	}
	send("SETCONF DisableNetwork=1")
	if len(c.GetStats().SocksListeners) != 0 {
		t.Fatal("禁用网络后仍报告监听地址")
	}
	for _, addr := range addrs {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal("旧端口没有释放", err)
		}
		_ = l.Close()
	}
}

func TestControllerSocksAddressFamily(t *testing.T) {
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(d.Close)
	c, ctrl := offlineController(t, d.URL, false)
	if _, err := ctrl.SendRequest(`SETCONF SocksPort="auto NoIPv4Traffic" SocksPort="auto NoIPv6Traffic" DisableNetwork=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.SendRequest("MAPADDRESS a.test=192.0.2.1 b.test=2001:db8::1"); err != nil {
		t.Fatal(err)
	}
	addresses := c.GetStats().SocksListeners
	if len(addresses) != 2 {
		t.Fatal("需要两个入口")
	}
	for i, addr := range addresses {
		tcp, err := net.ResolveTCPAddr("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		for j, ip := range []string{"192.0.2.1", "2001:db8::1"} {
			check := func(cmd byte, host string, allowed byte) {
				t.Helper()
				conn := socksMappingRequest(t, tcp.Port, cmd, host)
				defer conn.Close()
				var buf [2]byte
				want := allowed
				if i == j {
					want = 2
					if cmd == 0xf0 {
						want = 4
					}
				}
				if _, err := io.ReadFull(conn, buf[:]); err != nil || buf != [2]byte{5, want} {
					t.Fatal("返回码错误", i, cmd, host, buf, want, err)
				}
			}
			// 允许的外部请求因尚未取得共识而返回 1，命中本地映射的查询直接成功。
			alias := []string{"a.test", "b.test"}[j]
			check(1, ip, 1)
			check(1, alias, 1)
			check(0xf0, alias, 0)
			check(0xf1, ip, 1)
		}
	}
}

func TestControllerLiveSocksPorts(t *testing.T) {
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(d.Close)
	c, ctrl := offlineController(t, d.URL, false)
	send := func(cmd string) []string {
		t.Helper()
		if _, err := ctrl.SendRequest("%s", cmd); err != nil {
			t.Fatal(cmd, err)
		}
		return c.GetStats().SocksListeners
	}
	send("SETCONF SocksPort=0 DisableNetwork=0")
	instance := c.controller.current.Load()
	addrs := send("SETCONF SocksPort=auto SocksPort=auto")
	if len(addrs) != 2 || !slices.Equal(send("SETCONF SocksPort=auto SocksPort=auto"), addrs) {
		t.Fatal("重复提交改变了自动端口")
	}
	reverse := "SETCONF SocksPort=" + addrs[1] + " SocksPort=" + addrs[0]
	if !slices.Equal(send(reverse), []string{addrs[1], addrs[0]}) {
		t.Fatal("不能按指定顺序保留实际地址")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if _, err := ctrl.SendRequest("SETCONF SafeSocks=1 SocksPort=auto SocksPort=%s", busy.Addr()); err == nil || !strings.HasPrefix(err.Error(), "553") {
		t.Fatal("没有拒绝占用中的端口", err)
	}
	if !slices.Equal(c.GetStats().SocksListeners, []string{addrs[1], addrs[0]}) || instance.client.socksServer.CheckTarget("192.0.2.1") != nil {
		t.Fatal("失败后地址或目标策略发生了变化")
	}
	conn := localProxyConn(t, c.GetStats().SocksPort)
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 0} {
		t.Fatal("保留的端口握手失败", err)
	}
	send("SETCONF SocksPort=0")
	if stats := c.GetStats(); len(stats.SocksListeners) != 0 || stats.SocksPort != 0 || stats.SocksListener != "" {
		t.Fatal("移除全部入口后仍报告监听器")
	}
	for _, addr := range addrs {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal("移除监听后地址未释放", err)
		}
		_ = l.Close()
	}
	if _, err := conn.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 1} {
		t.Fatal("移除入口中断了已接入的请求", reply, err)
	}
	if len(send("SETCONF SocksPort=auto SafeSocks=1")) != 1 || instance.client.socksServer.CheckTarget("192.0.2.1") == nil || c.controller.current.Load() != instance {
		t.Fatal("在线恢复监听或同步目标策略失败")
	}
}

func TestControllerLiveTargetPolicy(t *testing.T) {
	// 将目录请求保持在初始化阶段，测试期间不建立外部电路。
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(d.Close)
	c, ctrl := offlineController(t, d.URL, false)
	send := func(cmd string) {
		t.Helper()
		if _, err := ctrl.SendRequest("%s", cmd); err != nil {
			t.Fatal(cmd, err)
		}
	}
	send("SETCONF DisableNetwork=0")
	n, port := c.controller.current.Load(), c.GetStats().SocksPort
	checkHTTP := func(host string, allowed bool) {
		t.Helper()
		_, _, err := n.client.checkHTTPTunnelTarget(host, 443)
		if (err == nil) != allowed {
			t.Fatal("HTTP CONNECT 目标检查与预期不符", host, err)
		}
	}
	checkDenied := func(conn net.Conn) {
		t.Helper()
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 5 || reply[1] != 2 {
			t.Fatal("未收到 SOCKS 策略拒绝", reply, err)
		}
	}
	checkHTTP("192.0.2.1", true)
	checkDenied(socksMappingRequest(t, port, 1, "printer.Local."))
	conn := localProxyConn(t, port)
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil || method != [2]byte{5, 0} {
		t.Fatal("握手失败", method, err)
	}
	send("SETCONF SafeSocks=1 TestSocks=1")
	if _, err := ctrl.SendRequest("SETCONF SafeSocks=0 TestSocks=2"); err == nil {
		t.Fatal("错误设置未被拒绝")
	}
	if _, err := conn.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	checkDenied(conn)
	checkHTTP("192.0.2.1", false)
	info, err := ctrl.GetInfo("config-text")
	if err != nil || len(info) != 1 || !strings.Contains(info[0].Val, "SafeSocks 1") || !strings.Contains(info[0].Val, "TestSocks 1") {
		t.Fatal("在线策略与配置文本不一致", err)
	}
	send("SETCONF SafeSocks=0 ClientRejectInternalAddresses=0")
	checkHTTP("192.168.1.1", true)
	send("RESETCONF ClientRejectInternalAddresses SafeSocks TestSocks")
	checkHTTP("192.168.1.1", false)
	checkHTTP("192.0.2.1", true)
	checkDenied(socksMappingRequest(t, port, 1, "192.168.1.1"))
	if c.controller.current.Load() != n || c.GetStats().SocksPort != port {
		t.Fatal("在线切换策略重启了网络或替换了端口")
	}
}

func TestControllerAtomicEnable(t *testing.T) {
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(d.Close)
	c, conn := offlineController(t, d.URL, false)
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	check := func(want string) {
		t.Helper()
		res, err := conn.SendRequest("GETCONF SafeSocks DisableNetwork SocksPort")
		if err != nil || strings.Join(res.RawLines, "|") != want {
			t.Fatal("回读的整批配置不符合预期", res, err)
		}
	}
	line := "SETCONF SafeSocks=1 DisableNetwork=0 SocksPort=" + busy.Addr().String()
	if _, err := conn.SendRequest("%s", line); err == nil || !strings.HasPrefix(err.Error(), "553") {
		t.Fatal("端口冲突未拒绝整批设置", err)
	}
	check("250-SafeSocks=0|250-DisableNetwork=1|250 SocksPort=auto")
	if c.controller.current.Load() != nil || c.GetStats().SocksListener != "" {
		t.Fatal("失败后仍在联网")
	}
	_ = busy.Close()
	if _, err := conn.SendRequest("%s", line); err != nil {
		t.Fatal(err)
	}
	if c.GetStats().SocksListener != busy.Addr().String() {
		t.Fatal("没有使用新端口")
	}
	if _, err := conn.SendRequest("SETCONF DisableNetwork=1 TestSocks=3"); err == nil || !strings.HasPrefix(err.Error(), "513") {
		t.Fatal("接受了不合法的混合命令", err)
	}
	client, err := net.DialTimeout("tcp", busy.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte{5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	var reply [12]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 5 || reply[3] != 2 {
		t.Fatal("未按 SafeSocks 拒绝字面 IP", reply, err)
	}
	if _, err := conn.SendRequest("SETCONF DisableNetwork=1 SocksPort=auto SafeSocks=0"); err != nil {
		t.Fatal(err)
	}
	check("250-SafeSocks=0|250-DisableNetwork=1|250 SocksPort=auto")
	if c.GetStats().SocksListener != "" {
		t.Fatal("关闭后仍有监听")
	}
}
