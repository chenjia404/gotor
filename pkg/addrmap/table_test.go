package addrmap

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func TestVirtualAllocation(t *testing.T) {
	tab, err := New("10.192.0.0/11", "[fc00::]/7", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"0.0.0.0", "::0", "."} {
		addr, _, err := tab.SetControl(kind, "Host.Test")
		if err != nil {
			t.Fatal(err)
		}
		switch kind {
		case ".":
			if !strings.HasSuffix(addr, ".virtual") {
				t.Fatal(addr)
			}
		case "::0":
			if !tab.v6.Contains(netip.MustParseAddr(addr)) {
				t.Fatal(addr)
			}
		default:
			if !tab.v4.Contains(netip.MustParseAddr(addr)) {
				t.Fatal(addr)
			}
		}
		if next, _, err := tab.SetControl(kind, "host.test"); err != nil || next != addr {
			t.Fatal(next, err)
		}
		if _, _, err := tab.SetControl(addr, addr); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tab.Rewrite(addr, "443"); err != ErrUnmapped {
			t.Fatal(err)
		}
	}
	if tab.List("all") != "" {
		t.Fatal(tab.List("all"))
	}
}

func TestInvalidAndCircular(t *testing.T) {
	for _, bad := range [][2]string{{"192.168.0.0/24", ""}, {"", "[fe80::]/105"}, {"::/8", ""}, {"", "bad"}} {
		if _, err := New(bad[0], bad[1], nil); err == nil {
			t.Fatal(bad)
		}
	}
	tab, _ := New("", "", map[string]string{"a.test": "b.test:1234"})
	for _, bad := range []string{"", "@@@", "bad=bad", "a..test", "bad:80", "x\r\ny", "fe80::1%zone"} {
		if _, _, err := tab.SetControl("b.test", bad); err != ErrInvalid {
			t.Fatal(bad, err)
		}
	}
	if h, p, err := tab.Rewrite("A.TEST.", "80"); h != "b.test" || p != "1234" || err != nil {
		t.Fatal(h, p, err)
	}
	if _, _, err := tab.SetControl("b.test", "a.test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tab.Rewrite("a.test", "80"); err != ErrLoop {
		t.Fatal(err)
	}
}

func TestConcurrentAllocation(t *testing.T) {
	tab, _ := New("", "", nil)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			addr, _, err := tab.SetControl("::", "target.test")
			if err != nil {
				t.Error(err)
				return
			}
			if h, _, err := tab.Rewrite(addr, "80"); err != nil || h != "target.test" {
				t.Error(h, err)
			}
		})
	}
	wg.Wait()
	if strings.Count(tab.List("all"), " NEVER") != 1 {
		t.Fatal(tab.List("all"))
	}
}
