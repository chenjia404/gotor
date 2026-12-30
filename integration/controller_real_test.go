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
	"github.com/opd-ai/go-tor/pkg/datadir"
	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/path"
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
	dir := t.TempDir()
	instance, err := tor.Start(ctx, &tor.StartConf{ExePath: exe, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := instance.Close(); err != nil {
			t.Errorf("关闭失败 %v", err)
			return
		}
		if !t.Failed() {
			checkBootstrapFiles(t, dir)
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

// 在进程退出后验证可重用的启动状态，避免同时读取正在被替换的文件。
func checkBootstrapFiles(t *testing.T, dir string) {
	t.Helper()
	state, err := datadir.LoadState(filepath.Join(dir, datadir.StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	confirmed := make(map[string]bool)
	for _, g := range state.Guards {
		if g.Fields["in"] == "default" && g.Fields["confirmed_on"] != "" && g.Fields["confirmed_idx"] != "" &&
			g.Fields["sampled_on"] != "" && g.Fields["listed"] == "1" && datadir.ValidRSAFingerprint(g.RSAID) {
			confirmed[g.RSAID] = true
		}
	}
	gm, err := path.NewGuardManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	guards := gm.GetGuards()
	if len(guards) == 0 || !guards[0].Confirmed || !confirmed[guards[0].Fingerprint] {
		t.Fatal("重启后未恢复已确认的入口")
	}
	cache := directory.NewClient(nil)
	if err := cache.EnableCertDiskCache(dir); err != nil {
		t.Fatal(err)
	}
	if cache.CachedAuthorityCertCount() < 5 || cache.AuthorityCertHTTPFetches() != 0 {
		t.Fatal("无法从磁盘恢复足够的权威证书")
	}
	t.Logf("已从磁盘恢复 %d 个已确认入口和 %d 份权威证书", len(confirmed), cache.CachedAuthorityCertCount())
}
