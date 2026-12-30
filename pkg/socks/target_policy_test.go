package socks

import (
	"sync"
	"testing"
)

func TestTargetPolicyAddresses(t *testing.T) {
	p := TargetPolicy{RejectInternal: true}
	for _, host := range []string{"localhost", "service.Localhost.", "PRINTER.LOCAL.", "127.0.0.1", "::ffff:10.1.2.3", "fe80::1%eth0", "fc00::1", "::"} {
		if p.Check(host, nil) == nil {
			t.Error("放行了本地目标", host)
		}
	}
	for _, host := range []string{"notlocal.test", "localhost.test", "my.local.test", "192.0.2.1", "2001:db8::1"} {
		if err := p.Check(host, nil); err != nil {
			t.Error("误拒绝目标", host, err)
		}
	}
}

func TestTargetPolicyAtomic(t *testing.T) {
	s := new(Server)
	s.SetTargetPolicy(TargetPolicy{RejectInternal: true})
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			s.SetTargetPolicy(TargetPolicy{SafeSocks: true})
			s.SetTargetPolicy(TargetPolicy{RejectInternal: true})
		}
	})
	for range 1000 {
		if s.CheckTarget("127.0.0.1") == nil {
			t.Fatal("检查目标时读到了不完整的策略")
		}
	}
	wg.Wait()
}
