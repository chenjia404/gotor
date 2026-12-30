//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/cretz/bine/tor"
)

// 在已建立的实际出口流上核对控制编号、关闭事件和应用端的读结果。
func TestRealControlledClose(t *testing.T) {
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
			t.Errorf("关闭进程失败 %v", err)
		}
	}()
	if err := instance.EnableNetwork(ctx, true); err != nil {
		t.Fatal(err)
	}
	dialer, err := instance.Dialer(ctx, &tor.DialConf{SkipEnableNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", instance.ControlPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(100 * time.Second))
	watcher := bine.NewConn(textproto.NewConn(raw))
	if err := watcher.Authenticate(""); err != nil {
		t.Fatal(err)
	}
	events := make(chan bine.Event, 8)
	if err := watcher.AddEventListener(events, bine.EventCodeStream); err != nil {
		t.Fatal(err)
	}
	next := func(status string) *bine.StreamEvent {
		t.Helper()
		if err := watcher.HandleNextEvent(); err != nil {
			t.Fatal(err)
		}
		select {
		case event := <-events:
			s, ok := event.(*bine.StreamEvent)
			if !ok || s.Status != status || s.StreamID == "" || s.StreamID == "0" {
				t.Fatal("流事件状态或编号不符", status)
			}
			return s
		default:
			t.Fatal("未收到流事件")
			return nil
		}
	}
	ctrl := instance.Control
	status := func(key string) string {
		t.Helper()
		info, err := ctrl.GetInfo(key)
		if err != nil || len(info) != 1 {
			t.Fatal("状态查询失败", key, err)
		}
		return info[0].Val
	}
	request := func(command, want string) {
		t.Helper()
		resp, err := ctrl.SendRequest("%s", command)
		if want == "250" {
			if err != nil || strings.Join(resp.RawLines, "|") != "250 OK" {
				t.Fatal("关闭命令失败", err)
			}
		} else if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Fatal("应拒绝无效关闭命令", want, err)
		}
	}

	conn, err := dialer.DialContext(ctx, "tcp", "check.torproject.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	start, opened := next("NEW"), next("SUCCEEDED")
	if start.StreamID != opened.StreamID || start.CircuitID != opened.CircuitID || !strings.HasPrefix(status("stream-status"), opened.StreamID+" SUCCEEDED "+opened.CircuitID+" ") {
		t.Fatal("流事件与状态查询不一致")
	}
	request("CLOSESTREAM "+opened.StreamID+" 256", "552")
	request("CLOSESTREAM "+opened.StreamID+" 6 ignored", "250")
	closed := next("CLOSED")
	if closed.StreamID != opened.StreamID || closed.CircuitID != opened.CircuitID || closed.Reason != "DONE" {
		t.Fatal("关闭事件没有保留原编号和原因")
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("关闭流后应用端未收到 EOF", err)
	}
	request("CLOSESTREAM "+opened.StreamID+" 6", "552")
	if status("stream-status") != "" {
		t.Fatal("已关闭的流仍在状态列表中")
	}
	t.Log("已核对真实流事件、状态、关闭原因、应用端 EOF 和重复关闭返回码")
}
