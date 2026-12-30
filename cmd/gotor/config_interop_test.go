package main

import (
	"net"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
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
	for _, tc := range []struct{ line, expect string }{
		{"GETCONF", "250 OK"},
		{"SETCONF", "250 OK"},
		{"RESETCONF", "250 OK"},
		{"GETCONF disableNETWORK testsoCKs SOCKSPORT", "250-DisableNetwork=1|250-TestSocks=0|250 SocksPort=auto"},
		{"SETCONF SafeSocks=1 UnknownGotorOption=1", "552"},
		{"SETCONF SafeSocks=1 TestSocks=invalid", "513"},
		{"SETCONF SafeSocks=\"1", "512"},
		{"GETCONF SafeSocks UnknownGotorOption", "552"},
		{"GETCONF SafeSocks", "250 SafeSocks=0"},
		{"SETCONF MaxCircuitDirtiness=\"2.5 minutes\" NewCircuitPeriod=5 TestSocks=1", "250 OK"},
		{"GETCONF MaxCircuitDirtiness NewCircuitPeriod TestSocks", "250-MaxCircuitDirtiness=150|250-NewCircuitPeriod=5|250 TestSocks=1"},
		{"SETCONF TestSocks", "250 OK"},
		{"GETCONF TestSocks", "250 TestSocks=0"},
		{"RESETCONF MaxCircuitDirtiness NewCircuitPeriod", "250 OK"},
		{"GETCONF MaxCircuitDirtiness NewCircuitPeriod", "250-MaxCircuitDirtiness=600|250 NewCircuitPeriod=30"},
		{"SETCONF SocksPort=0", "250 OK"},
		{"GETCONF SocksPort", "250 SocksPort=0"},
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
