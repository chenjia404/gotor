package client

import (
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/opd-ai/go-tor/pkg/config"
)

func offlineController(t *testing.T, url string, bridges bool) (*Client, *bine.Conn) {
	t.Helper()
	cfg := config.DefaultCLIConfig()
	cfg.DataDirectory = t.TempDir()
	cfg.CacheDirectory = cfg.DataDirectory
	cfg.DisableNetwork, cfg.UseBridges = true, bridges
	cfg.SocksPort, cfg.ControlPort = 0, 0
	cfg.SocksPortAuto, cfg.ControlPortAuto = true, true
	cfg.UseDefaultFallbackDirs = false
	cfg.FallbackDirs = []string{url}
	c, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop() })
	if err := c.StartControlled(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn := bine.NewConn(textproto.NewConn(localProxyConn(t, c.GetStats().ControlPort)))
	if err := conn.Authenticate(""); err != nil {
		t.Fatal(err)
	}
	return c, conn
}

func TestCircuitCheckPeriod(t *testing.T) {
	cfg := config.DefaultCLIConfig()
	if err := config.LoadFromReader(strings.NewReader("NewCircuitPeriod 5\nMaxCircuitDirtiness 2.5 minutes\n"), cfg); err != nil {
		t.Fatal(err)
	}
	c := &Client{config: cfg}
	if c.circuitCheckPeriod() != 5*time.Second || cfg.MaxCircuitDirtiness != 150*time.Second {
		t.Fatal("未使用 torrc 中的电路时间设置")
	}
	cfg.NewCircuitPeriod = 0
	if c.circuitCheckPeriod() != 30*time.Second {
		t.Fatal("空设置未使用默认周期")
	}
}

func TestControllerNetworkCycles(t *testing.T) {
	var round atomic.Int32
	requests := [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requests[round.Load()] <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(d.Close)
	c, conn := offlineController(t, d.URL, false)
	old := c.config.LogLevel
	if err := conn.SetConf(bine.KeyVals("LogLevel", "debug", "DisableNetwork", "0")...); err == nil || c.config.LogLevel != old {
		t.Fatal("混合命令不能部分应用")
	}
	for i := range 2 {
		round.Store(int32(i))
		if err := conn.SetConf(bine.KeyVals("DisableNetwork", "0")...); err != nil {
			t.Fatal(err)
		}
		select {
		case <-requests[i]:
		case <-time.After(3 * time.Second):
			t.Fatal("未收到目录请求")
		}
		n := c.controller.current.Load()
		if n == nil || c.GetStats().SocksPort == 0 {
			t.Fatal("网络未启动")
		}
		if err := conn.SetConf(bine.KeyVals("DisableNetwork", "1")...); err != nil {
			t.Fatal(err)
		}
		select {
		case <-n.done:
		default:
			t.Fatal("禁用网络后仍有未退出的实例")
		}
		if stats := c.GetStats(); stats.SocksListener != "" || stats.ActiveCircuits != 0 || stats.ControlPort == 0 {
			t.Fatal("禁用网络后监听或电路状态错误")
		}
	}
}

func TestControllerNoBridgeFallback(t *testing.T) {
	c, conn := offlineController(t, "http://127.0.0.1:1", true)
	if err := conn.SetConf(bine.KeyVals("DisableNetwork", "0")...); err == nil || !strings.Contains(err.Error(), "网桥") {
		t.Fatalf("未拒绝直连 %v", err)
	}
	if c.controller.current.Load() != nil || c.GetStats().SocksListener != "" {
		t.Fatal("网桥不可用时启动了网络")
	}
}
