package path

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cretz/bine/tor"
	"github.com/opd-ai/go-tor/pkg/datadir"
	"github.com/opd-ai/go-tor/pkg/directory"
)

func testGuardManager(t *testing.T, dir string) *GuardManager {
	t.Helper()
	gm, err := NewGuardManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return gm
}

func TestConfluxGuardStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	gm := testGuardManager(t, dir)
	flags := []string{"Running", "Valid", "Guard", "Fast", "Stable"}
	first := confluxRelay("First", base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 20)), "10.0.0.1", flags)
	other := confluxRelay("Other", base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xcd}, 20)), "10.1.0.1", flags)
	sel := newConfluxSelector(nil, []*directory.Relay{first})
	sel.guardManager = gm
	if got, err := sel.selectConfluxGuardFrom(nil); err != nil || got != first {
		t.Fatalf("首条路径未登记入口 %v", err)
	}
	sel.guards = []*directory.Relay{other, first}
	if got, err := sel.selectConfluxGuardFrom(&Path{Guard: first}); err != nil || got != other {
		t.Fatalf("第二条路径未选择不同入口 %v", err)
	}
	if gm.GetStats().ConfirmedGuards != 0 {
		t.Fatal("仅选路不应确认入口")
	}
	var wg sync.WaitGroup
	for _, relay := range []*directory.Relay{first, other} {
		wg.Go(func() {
			if err := gm.ConfirmGuard(relay.Fingerprint); err != nil {
				t.Error(err)
				return
			}
			if err := gm.Save(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	s, err := datadir.LoadState(filepath.Join(dir, datadir.StateFileName))
	if err != nil || len(s.Guards) != 2 {
		t.Fatalf("入口记录未完整保存 %v", err)
	}
	a, b := s.Guards[0], s.Guards[1]
	if a.RSAID != strings.Repeat("AB", 20) || b.RSAID != strings.Repeat("CD", 20) ||
		a.Fields["confirmed_idx"] != "0" || b.Fields["confirmed_idx"] != "1" || a.Fields["sampled_on"] == "" || b.Fields["listed"] != "1" {
		t.Fatal("入口身份、顺序或采样信息有误")
	}
	if err := os.Remove(gm.stateFile); err != nil {
		t.Fatal(err)
	}
	sel.guardManager = testGuardManager(t, dir)
	if sel.guardManager.GetStats().ConfirmedGuards != 2 {
		t.Fatal("未恢复已确认入口")
	}
	if got, err := sel.selectConfluxGuardFrom(nil); err != nil || got != first {
		t.Fatal("重启后未复用首个入口")
	}
	first.Protocols = directory.ParseProtoLine("Relay=4 FlowCtrl=1-2")
	if _, err := sel.selectConfluxGuardFrom(nil); err == nil {
		t.Fatal("不可为启用 Conflux 绕开已有入口")
	}
	if got, err := sel.selectGuard(); err != nil || got != first {
		t.Fatal("普通路径未复用入口")
	}
}

func TestGuardStatePreservesOtherSelections(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, datadir.StateFileName)
	id := strings.Repeat("AC", 20)
	const date = "2026-01-02T03:04:05"
	raw := "Guard in=bridges rsa_id=" + id + " bridge_addr=127.0.0.1:1\n" +
		"Guard in=default rsa_id=" + strings.Repeat("BD", 20) + " confirmed_idx=1\n" +
		"Guard in=default rsa_id=" + id + " confirmed_idx=0 confirmed_on=" + date + " pb_use_attempts=7.5 future_key=keep\n"
	if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	gm := testGuardManager(t, dir)
	if guards := gm.GetGuards(); len(guards) != 2 || guards[0].Fingerprint != id {
		t.Fatal("默认入口组或确认顺序有误")
	}
	if err := gm.ConfirmGuard(strings.ToLower(id)); err != nil {
		t.Fatal(err)
	}
	if err := gm.Save(); err != nil {
		t.Fatal(err)
	}
	sf, err := datadir.LoadState(file)
	if err != nil || len(sf.Guards) != 3 {
		t.Fatal("写回时丢失入口记录", err)
	}
	if sf.Guards[0].Fields["bridge_addr"] != "127.0.0.1:1" {
		t.Fatal("修改了其他组记录")
	}
	f := sf.Guards[1].Fields
	if f["confirmed_on"] != date || f["pb_use_attempts"] != "7.5" || f["future_key"] != "keep" {
		t.Fatal("覆盖了已有确认时间或扩展字段")
	}
}

// 使用隔离目录和合成身份，由官方程序离线加载并重写入口记录。
func TestGuardStateOfficialRoundTrip(t *testing.T) {
	exe := os.Getenv("GOTOR_TEST_TOR")
	if exe == "" {
		t.Skip("未提供官方 Tor 程序")
	}
	dir := t.TempDir()
	gm := testGuardManager(t, dir)
	id := strings.Repeat("BE", 20)
	if err := gm.AddGuard(&directory.Relay{Fingerprint: id, Nickname: "TestGuard"}); err != nil {
		t.Fatal(err)
	}
	if err := gm.ConfirmGuard(id); err != nil {
		t.Fatal(err)
	}
	if err := gm.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(gm.stateFile); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	instance, err := tor.Start(ctx, &tor.StartConf{ExePath: exe, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	sf, err := datadir.LoadState(filepath.Join(dir, datadir.StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := sf.Get("TorVersion"); !ok || strings.Contains(v, "gotor") {
		t.Fatal("官方程序未重新写入 state")
	}
	if guards := testGuardManager(t, dir).GetGuards(); len(guards) != 1 || guards[0].Fingerprint != id || !guards[0].Confirmed {
		t.Fatal("官方程序写回后未恢复原入口")
	}
}
