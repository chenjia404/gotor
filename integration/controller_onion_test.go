//go:build integration

package integration

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cretz/bine/tor"
)

// 从全新目录启动受控客户端，经 SOCKS 访问 Tor Project 的公开洋葱站点。
// 禁止自动跟随重定向，收到 HTTP 应答之前任何一步失败均判定为失败。
func TestRealControlledOnion(t *testing.T) {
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
	boot, stop := context.WithTimeout(ctx, 4*time.Minute)
	defer stop()
	if err := instance.EnableNetwork(boot, true); err != nil {
		t.Fatal("客户端启动失败", err)
	}
	t.Log("已从空目录启动，开始经 SOCKS 请求公开洋葱站点")
	dialer, err := instance.Dialer(ctx, &tor.DialConf{SkipEnableNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 105 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const site = "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal("洋葱站点请求失败", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		if n, err := io.CopyN(io.Discard, resp.Body, 512); err != nil || n != 512 {
			t.Fatal("正文不完整", err)
		}
	case 301, 302, 307, 308:
		if _, err := resp.Location(); err != nil {
			t.Fatal("重定向缺少有效地址")
		}
	default:
		t.Fatalf("非预期 HTTP 状态 %d", resp.StatusCode)
	}
	t.Logf("已通过会合流收到 HTTP %d", resp.StatusCode)
}
