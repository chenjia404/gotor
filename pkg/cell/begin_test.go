package cell

import (
	"net"
	"strings"
	"testing"
)

func TestBeginWire(t *testing.T) {
	for _, tc := range []struct {
		host  string
		flags BeginFlags
		want  string
	}{
		{"", BeginIPv6OK, ":443\x00"},
		{"192.0.2.1", 3, "192.0.2.1:443\x00"},
		{"2001:db8::1", 0, "[2001:db8::1]:443\x00"},
		{"Example.COM", 0, "example.com:443\x00"},
		{"example.com", BeginIPv6OK, "example.com:443\x00\x00\x00\x00\x01"},
		{"example.com", BeginIPv6OK | BeginIPv4NotOK, "example.com:443\x00\x00\x00\x00\x03"},
		{"example.com", BeginIPv6Preferred, "example.com:443\x00\x00\x00\x00\x05"},
	} {
		got, err := EncodeBegin(tc.host, 443, tc.flags)
		if err != nil || string(got) != tc.want {
			t.Fatal(tc.host, got, err)
		}
		h, port, flags, err := ParseExitBegin(got)
		if tc.host == "" {
			if err == nil {
				t.Fatal("普通出口接受了空地址")
			}
			continue
		}
		want := tc.flags
		if net.ParseIP(h) != nil {
			want = 0
		} else if want&BeginIPv6Preferred != 0 {
			want |= BeginIPv6OK
		}
		if err != nil || h != strings.ToLower(tc.host) || port != 443 || flags != want {
			t.Fatal("解析标志或地址错误", h, port, flags, err)
		}
	}
}

func TestBeginInvalid(t *testing.T) {
	for _, host := range []string{"x:80\x00y", "a b", strings.Repeat("a", 256), "x/y"} {
		if _, err := EncodeBegin(host, 80, 0); err == nil {
			t.Fatal("接受非法主机名")
		}
	}
	for _, flags := range []BeginFlags{2, 8, 0x80000001} {
		if _, err := EncodeBegin("example.org", 80, flags); err == nil {
			t.Fatal("发出了非法标志", flags)
		}
	}
	for _, payload := range []string{"a:80", "a:80\x00\x01", "a:0\x00", "a:80\x00\x00\x00\x00"} {
		if _, _, _, err := ParseExitBegin([]byte(payload)); err == nil {
			t.Fatal("解析接受非法载荷")
		}
	}
	_, _, flags, err := ParseExitBegin([]byte("example.net:443\x00\x80\x00\x00\x05"))
	if err != nil || flags != 5 {
		t.Fatal("出口未忽略保留位")
	}
	_, _, flags, err = ParseExitBegin([]byte("192.0.2.1:443\x00\x00\x00\x00\x03"))
	if err != nil || flags != 0 {
		t.Fatal("字面量未忽略标志")
	}
}

func TestBeginAddressOrder(t *testing.T) {
	v4, v6 := net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")
	for flags, want := range map[BeginFlags]string{0: "44", 1: "446", 2: "", 3: "6", 4: "644", 5: "644", 7: "6"} {
		var got string
		for _, ip := range flags.SelectIPs([]net.IP{nil, v6, v4, {1}, v4}) {
			if ip.To4() != nil {
				got += "4"
			} else {
				got += "6"
			}
		}
		if got != want {
			t.Fatal(flags, got, want)
		}
	}
}
