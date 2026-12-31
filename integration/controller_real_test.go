//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	info, err := instance.Control.GetInfo("status/bootstrap-phase", "status/circuit-established", "net/listeners/socks")
	if err != nil || len(info) != 3 || !strings.Contains(info[0].Val, "PROGRESS=100") || info[1].Val != "1" || info[2].Val == "" {
		t.Fatalf("控制器未确认已建路 %v", err)
	}
	t.Log("控制器确认电路已建立")
	dialer, err := instance.Dialer(ctx, &tor.DialConf{SkipEnableNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	// 等 SOCKS 已经建流再更新策略。后续 TLS 握手和请求必须沿用这条连接。
	tr := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if _, err := instance.Control.SendRequest("SETCONF SafeSocks=1 TestSocks=1"); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("建流后更新策略失败 %w", err)
		}
		current, err := instance.Control.GetInfo("net/listeners/socks", "config-text", "status/circuit-established")
		if err != nil || len(current) != 3 || current[0].Val != info[2].Val || current[2].Val != "1" ||
			!strings.Contains(current[1].Val, "SafeSocks 1") || !strings.Contains(current[1].Val, "TestSocks 1") {
			_ = conn.Close()
			return nil, fmt.Errorf("更新策略后监听、配置或建路状态不符 %v", err)
		}
		// 移除入口后仍需在旧流上完成 TLS 及 HTTP 请求。
		if _, err := instance.Control.SendRequest("SETCONF SocksPort=0"); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("在线移除 SOCKS 监听失败 %w", err)
		}
		current, err = instance.Control.GetInfo("net/listeners/socks", "status/circuit-established")
		if err != nil || len(current) != 2 || current[0].Val != "" || current[1].Val != "1" {
			_ = conn.Close()
			return nil, fmt.Errorf("移除监听后的入口或建路状态不符 %v", err)
		}
		return conn, nil
	}}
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
	t.Log("在线更新策略并撤下全部 SOCKS 监听后沿用已建立的流，Tor Project 已确认 IsTor=true")
	if _, err := instance.Control.SendRequest("SETCONF SocksPort=auto SocksPort=auto"); err != nil {
		t.Fatal("在线恢复两个 SOCKS 监听失败", err)
	}
	listeners, err := instance.Control.SendRequest("GETINFO net/listeners/socks")
	if err != nil || len(listeners.RawLines) != 2 || len(strings.Fields(listeners.RawLines[0])) != 2 {
		t.Fatal("在线恢复后没有两个监听地址", err)
	}
	checkControlDocuments(t, instance)
}

// 对照已验签共识、全部状态和单条查询，检查多行传输后微描述符摘要仍匹配。
func checkControlDocuments(t *testing.T, instance *tor.Tor) {
	t.Helper()
	reply, err := instance.Control.GetInfo("ns/all", "md/all", "dir/status-vote/current/consensus-microdesc")
	if err != nil || len(reply) != 3 {
		t.Fatalf("批量目录查询失败 %v", err)
	}
	statuses := strings.TrimSpace(reply[0].Val)
	docs := strings.TrimSpace(reply[1].Val)
	consensus := strings.TrimSpace(reply[2].Val)
	if !strings.HasPrefix(statuses, "r ") || !strings.Contains(consensus, statuses) ||
		!strings.HasPrefix(consensus, "network-status-version 3 microdesc") || !strings.Contains(consensus, "\ndirectory-signature ") {
		t.Fatal("控制口返回的目录状态与共识不符")
	}
	if !strings.HasPrefix(docs, "onion-key\n") {
		t.Fatal("未返回建路使用的微描述符")
	}
	doc, _, _ := strings.Cut(docs, "\nonion-key\n")
	digest := sha256.Sum256([]byte(doc + "\n"))
	needle := "\nm " + base64.RawStdEncoding.EncodeToString(digest[:])
	before, _, ok := strings.Cut(statuses, needle)
	if !ok {
		t.Fatal("微描述符摘要不在共识中")
	}
	start := strings.LastIndex("\n"+before, "\nr ")
	if start < 0 {
		t.Fatal("缺少中继身份行")
	}
	line, _, _ := strings.Cut(before[start:], "\n")
	fields := strings.Fields(line)
	if len(fields) < 3 {
		t.Fatal("中继身份行不完整")
	}
	raw, err := directory.DecodeRSAIdentity(fields[2])
	if err != nil {
		t.Fatal("中继身份无效")
	}
	id := hex.EncodeToString(raw)
	single, err := instance.Control.GetInfo("ns/id/"+id, "md/id/"+id)
	if err != nil || len(single) != 2 || !strings.HasPrefix(strings.TrimSpace(single[0].Val), line+"\n") ||
		!strings.Contains(single[0].Val, needle) || strings.TrimSpace(single[1].Val) != doc {
		t.Fatal("按身份查询与批量查询不一致")
	}
	t.Logf("已核对 %d 条中继状态中的一份微描述符及其摘要", strings.Count(statuses, "\nr ")+1)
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
