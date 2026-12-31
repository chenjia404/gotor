package circuit

import (
	"net"
	"testing"

	"github.com/opd-ai/go-tor/pkg/directory"
)

var _ ExitFilter = (*directory.Relay)(nil)

type stubExitFilter struct {
	allow bool
}

func (s stubExitFilter) AllowsExit(net.IP, int) bool { return s.allow }

func TestCircuitAllowsExitNilFilter(t *testing.T) {
	c := NewCircuit(1)
	if !c.AllowsExit(net.ParseIP("192.0.2.1"), 443) {
		t.Fatal("nil filter should allow IPv4 for test stubs")
	}
	if !c.AllowsExit(nil, 80) {
		t.Fatal("nil filter should allow hostname")
	}
	if c.AllowsExit(net.ParseIP("2001:db8::1"), 443) {
		t.Fatal("nil filter must reject IPv6 (missing p6)")
	}
	if c.AllowsExit(net.ParseIP("192.0.2.1"), 0) {
		t.Fatal("port 0 never allowed")
	}
}

func TestCircuitIPv6Hostname(t *testing.T) {
	c := NewCircuit(2)
	if c.AllowsIPv6Exit(443) {
		t.Fatal("未附加出口时不能推断 IPv6 策略")
	}
	c.SetExitFilter(stubExitFilter{allow: true})
	if c.AllowsIPv6Exit(443) {
		t.Fatal("仅支持旧接口时不能推断 IPv6 策略")
	}
	p6, err := directory.ParseExitPolicySummary("p6 accept 443")
	if err != nil {
		t.Fatal(err)
	}
	c.SetExitFilter(&directory.Relay{ExitPolicyIPv6: p6})
	if !c.AllowsIPv6Exit(443) || c.AllowsIPv6Exit(80) || c.AllowsExit(nil, 443) {
		t.Fatal("IPv6 摘要错误地应用到其他端口或地址族")
	}
	rules, _, err := directory.ParseExitPolicyLines([]string{"reject *:*", "accept *6:80", "reject *6:*"})
	if err != nil {
		t.Fatal(err)
	}
	c.SetExitFilter(&directory.Relay{ExitRules: rules, ExitPolicyIPv6: p6})
	if c.AllowsIPv6Exit(443) || !c.AllowsIPv6Exit(80) || c.AllowsExit(nil, 80) {
		t.Fatal("完整规则没有按地址族覆盖摘要")
	}
}

func TestCircuitSetExitFilter(t *testing.T) {
	c := NewCircuit(2)
	c.SetExitFilter(stubExitFilter{allow: false})
	if c.AllowsExit(net.ParseIP("192.0.2.1"), 443) {
		t.Fatal("filter reject must win")
	}
	c.SetExitFilter(stubExitFilter{allow: true})
	if !c.AllowsExit(net.ParseIP("2001:db8::1"), 443) {
		t.Fatal("filter accept must win for IPv6")
	}
}
