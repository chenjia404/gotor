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
