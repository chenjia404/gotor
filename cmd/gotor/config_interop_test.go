package main

import (
	"strings"
	"testing"

	bine "github.com/cretz/bine/control"
)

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
