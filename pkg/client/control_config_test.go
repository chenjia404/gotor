package client

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
