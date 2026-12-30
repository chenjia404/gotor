//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/tor"
)

// 用外部控制器启动独立程序，由控制器解除离线状态、等待开放电路并发现 SOCKS。
// 只有通过该代理取得 Tor Project 的肯定答复才算验收通过。
func TestRealControlledClient(t *testing.T) {
	requireRealTor(t)
	exe := os.Getenv("GOTOR_TEST_BINARY")
	if exe == "" {
		exe = filepath.Join(t.TempDir(), "gotor.exe")
		if out, err := exec.Command("go", "build", "-o", exe, "../cmd/gotor").CombinedOutput(); err != nil {
			t.Fatalf("构建失败 %v %s", err, out)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	instance, err := tor.Start(ctx, &tor.StartConf{ExePath: exe, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := instance.Close(); err != nil {
			t.Errorf("关闭失败 %v", err)
		}
	}()
	bootstrap, stop := context.WithTimeout(ctx, 4*time.Minute)
	defer stop()
	if err := instance.EnableNetwork(bootstrap, true); err != nil {
		t.Fatalf("等待启动失败 %v", err)
	}
	info, err := instance.Control.GetInfo("status/bootstrap-phase", "status/circuit-established")
	if err != nil || len(info) != 2 || !strings.Contains(info[0].Val, "PROGRESS=100") || info[1].Val != "1" {
		t.Fatalf("控制器未确认已建路 %v", err)
	}
	t.Log("控制器确认电路已建立")
	dialer, err := instance.Dialer(ctx, &tor.DialConf{SkipEnableNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{DialContext: dialer.DialContext}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://check.torproject.org/api/ip", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		IsTor bool
		IP    string
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) != nil || !result.IsTor || result.IP == "" {
		t.Fatalf("Tor Project 未确认经 Tor 访问，HTTP 状态码 %d", resp.StatusCode)
	}
	t.Log("Tor Project 已确认 IsTor=true")
}
