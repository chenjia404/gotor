package main

import (
	"context"
	"net"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/cretz/bine/tor"
)

// 由独立认证连接观察事件，避免把普通成功应答误判为变更通知。
func checkControllerChanges(t *testing.T, owner *bine.Conn, addr string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	listener := bine.NewConn(textproto.NewConn(raw))
	if err := listener.Authenticate(""); err != nil {
		t.Fatal(err)
	}
	events := make(chan bine.Event, 8)
	if err := listener.AddEventListener(events, bine.EventCodeConfChanged); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.SendRequest("SETCONF SafeSocks=1 TestSocks=2"); err == nil {
		t.Fatal("错误配置被接受")
	}
	for _, cmd := range []string{"SETCONF SafeSocks=0", "SETCONF SafeSocks=1 TestSocks=1", "SETCONF TestSocks=1", "RESETCONF SafeSocks TestSocks"} {
		if _, err := owner.SendRequest("%s", cmd); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"1", "0"} {
		if err := listener.HandleNextEvent(); err != nil {
			t.Fatal("未收到配置事件", err)
		}
		select {
		case event := <-events:
			conf, ok := event.(*bine.ConfChangedEvent)
			if !ok || len(conf.Raw) != 2 || !slices.Contains(conf.Raw, "SafeSocks="+v) || !slices.Contains(conf.Raw, "TestSocks="+v) {
				t.Fatal("配置通知的顺序、数量或取值有误", event)
			}
		default:
			t.Fatal("未解析配置事件")
		}
	}
}

// 对两个独立进程发送完全相同的控制命令，全程保持 DisableNetwork=1。
func checkControllerConfig(t *testing.T, ctrl *bine.Conn) {
	t.Helper()
	meta, err := ctrl.GetInfo("config/names", "config/defaults")
	if err != nil || len(meta) != 2 {
		t.Fatal("查询配置目录失败", err)
	}
	for i, want := range [][]string{
		{"SocksPort Dependent", "NewCircuitPeriod TimeInterval", "SafeSocks Boolean", "HiddenServiceOptions Virtual", "HiddenServicePort Dependent", "ExitNodes RouterList", "DataDirectory Filename"},
		{"SafeSocks \"0\"", "ClientRejectInternalAddresses \"1\"", "MaxCircuitDirtiness \"10 minutes\"", "NewCircuitPeriod \"30 seconds\"", "DisableNetwork \"0\""},
	} {
		lines := strings.Split(meta[i].Val, "\n")
		for _, line := range want {
			if !slices.Contains(lines, line) {
				t.Fatal("配置目录缺少", line)
			}
		}
	}
	for _, tc := range []struct{ line, expect string }{
		{"CLOSESTREAM", "512"},
		{"CLOSESTREAM 123", "512"},
		{"CLOSESTREAM bad 6", "552"},
		{"CLOSESTREAM 123 6 ignored", "552"},
		{"CLOSESTREAM 123 256", "552"},
		{"CLOSECIRCUIT", "512"},
		{"CLOSECIRCUIT 0 IfUnused", "552"},
		{"CLOSECIRCUIT 123 ignored", "552"},
		{"CLOSECIRCUIT bogus", "552"},
		{"GETCONF", "250 OK"},
		{"GETCONF HiddenServiceOptions HiddenServiceDir HiddenServicePort", "250-HiddenServiceOptions|250-HiddenServiceDir|250 HiddenServicePort"},
		{"GETCONF SocksPortLines ControlPortLines", "250-SocksPort=auto|250 ControlPort=auto"},
		{"SETCONF", "250 OK"},
		{"RESETCONF", "250 OK"},
		{"GETCONF disableNETWORK testsoCKs SOCKSPORT", "250-DisableNetwork=1|250-TestSocks=0|250 SocksPort=auto"},
		{"SETCONF SafeSocks=1 UnknownGotorOption=1", "552"},
		{"SETCONF SafeSocks=1 TestSocks=invalid", "513"},
		{"SETCONF SafeSocks=\"1", "512"},
		{"GETCONF SafeSocks UnknownGotorOption", "552"},
		{"GETCONF SafeSocks", "250 SafeSocks=0"},
		{"GETCONF ClientRejectInternalAddresses", "250 ClientRejectInternalAddresses=1"},
		{"SETCONF ClientRejectInternalAddresses=0", "250 OK"},
		{"GETCONF ClientRejectInternalAddresses", "250 ClientRejectInternalAddresses=0"},
		{"RESETCONF ClientRejectInternalAddresses", "250 OK"},
		{"GETCONF ClientRejectInternalAddresses", "250 ClientRejectInternalAddresses=1"},
		{"SETCONF MaxCircuitDirtiness=\"2.5 minutes\" NewCircuitPeriod=5 TestSocks=1", "250 OK"},
		{"GETCONF MaxCircuitDirtiness NewCircuitPeriod TestSocks", "250-MaxCircuitDirtiness=150|250-NewCircuitPeriod=5|250 TestSocks=1"},
		{"SETCONF TestSocks", "250 OK"},
		{"GETCONF TestSocks", "250 TestSocks=0"},
		{"RESETCONF MaxCircuitDirtiness NewCircuitPeriod", "250 OK"},
		{"GETCONF MaxCircuitDirtiness NewCircuitPeriod", "250-MaxCircuitDirtiness=600|250 NewCircuitPeriod=30"},
		{"SETCONF SocksPort=0", "250 OK"},
		{"GETCONF SocksPort", "250 SocksPort=0"},
		{"GETCONF SocksPortLines", "250 SocksPort=0"},
		{`SETCONF SocksPort=auto SocksPort="127.0.0.1:auto IsolateDestAddr IsolateDestPort"`, "250 OK"},
		{"GETCONF SocksPort", "250-SocksPort=auto|250 SocksPort=127.0.0.1:auto IsolateDestAddr IsolateDestPort"},
		{"SETCONF SocksPort=0 SocksPort=auto", "513"},
		{"GETCONF SocksPortLines", "250-SocksPort=auto|250 SocksPort=127.0.0.1:auto IsolateDestAddr IsolateDestPort"},
		{"SETCONF SocksPort=auto SocksPort=auto", "250 OK"},
		{"GETCONF SocksPort", "250-SocksPort=auto|250 SocksPort=auto"},
		{`SETCONF SocksPort="auto IPv6Traffic PreferIPv6 NoIPv4Traffic" SocksPort="auto NoIPv6Traffic NoPreferIPv6Automap"`, "250 OK"},
		{`SETCONF SocksPort="auto NoIPv4Traffic NoIPv6Traffic"`, "513"},
		{"GETCONF SocksPort", "250-SocksPort=auto IPv6Traffic PreferIPv6 NoIPv4Traffic|250 SocksPort=auto NoIPv6Traffic NoPreferIPv6Automap"},
		{`SETCONF SocksPort="auto NoIPv4Traffic NoIPv6Traffic NoDNSRequest"`, "250 OK"},
		{"GETCONF SocksPortLines", "250 SocksPort=auto NoIPv4Traffic NoIPv6Traffic NoDNSRequest"},
		{"RESETCONF SocksPort", "250 OK"},
		{"GETCONF SocksPort SocksPortLines", "250-SocksPort|250 SocksPortLines"},
		{"SETCONF SocksPort=9050", "250 OK"},
		{"GETCONF SocksPort", "250 SocksPort=9050"},
		{"SETCONF SocksPort", "250 OK"},
		{"GETCONF SocksPort", "250 SocksPort"},
		{"SETCONF SocksPort=127.0.0.1:auto", "250 OK"},
		{"GETCONF SocksPort", "250 SocksPort=127.0.0.1:auto"},
		{"SETCONF SocksPort=auto", "250 OK"},
		{"GETCONF SocksPort", "250 SocksPort=auto"},
	} {
		resp, err := ctrl.SendRequest("%s", tc.line)
		if len(tc.expect) == 3 {
			if err == nil || !strings.HasPrefix(err.Error(), tc.expect) {
				t.Fatalf("%s 应返回 %s，实际错误为 %v", tc.line, tc.expect, err)
			}
		} else if err != nil || strings.Join(resp.RawLines, "|") != tc.expect {
			t.Fatalf("%s 期望 %s，实际 %v %v", tc.line, tc.expect, resp, err)
		}
	}
}

func testStaticServiceOptions(t *testing.T, exe string) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	one, two := filepath.Join(dir, "one"), filepath.Join(dir, "two")
	p, err := tor.Start(ctx, &tor.StartConf{ExePath: exe, DataDir: dir, ExtraArgs: []string{
		"--HiddenServiceDir", one, "--HiddenServicePort", "80 127.0.0.1:1", "--HiddenServiceVersion", "3",
		"--HiddenServicePort", "443", "--HiddenServiceMaxStreams", "4", "--HiddenServiceMaxStreamsCloseCircuit", "1",
		"--HiddenServiceDir", two, "--HiddenServicePort", "80 8080",
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	}()
	want := []string{"HiddenServiceDir=" + one, "HiddenServicePort=80 127.0.0.1:1", "HiddenServiceVersion=3", "HiddenServicePort=443", "HiddenServiceMaxStreams=4", "HiddenServiceMaxStreamsCloseCircuit=1", "HiddenServiceDir=" + two, "HiddenServicePort=80 8080"}
	for key, items := range map[string][]string{"HiddenServiceOptions": want, "HiddenServiceDir": {want[0], want[6]}, "HiddenServicePort": {want[1], want[3], want[7]}} {
		resp, err := p.Control.GetConf(key)
		if err != nil || len(resp) != len(items) {
			t.Fatalf("%s 返回了 %d 项，期望 %d 项，错误 %v", key, len(resp), len(items), err)
		}
		for i, item := range resp {
			if item.Key+"="+item.Val != items[i] {
				t.Fatalf("%s 的第 %d 项与原配置顺序或值不符", key, i+1)
			}
		}
	}
}
