package cell

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// BeginFlags 是 RELAY_BEGIN 的可选大端字段。省略字段与零值都表示域名只用 IPv4。
type BeginFlags uint32

const (
	BeginIPv6OK BeginFlags = 1 << iota
	BeginIPv4NotOK
	BeginIPv6Preferred
)

func (f BeginFlags) AllowsIPv6() bool { return f&(BeginIPv6OK|BeginIPv6Preferred) != 0 }
func (f BeginFlags) AllowsIPv4() bool { return f&BeginIPv4NotOK == 0 }

// SelectIPs 按允许的地址族筛选 DNS 结果，同一族内保留原顺序。
func (f BeginFlags) SelectIPs(ips []net.IP) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			if f.AllowsIPv4() {
				v4 = append(v4, ip)
			}
		} else if ip.To16() != nil && f.AllowsIPv6() {
			v6 = append(v6, ip)
		}
	}
	if f&BeginIPv6Preferred != 0 {
		return append(v6, v4...)
	}
	return append(v4, v6...)
}

func validBeginHost(host string) bool {
	if len(host) > 255 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// EncodeBegin 保留洋葱服务使用的空地址。字面量和空地址均不附加域名解析标志。
func EncodeBegin(host string, port uint16, flags BeginFlags) ([]byte, error) {
	if port == 0 || !validBeginHost(host) {
		return nil, fmt.Errorf("RELAY_BEGIN 地址或端口无效")
	}
	payload := append([]byte(net.JoinHostPort(strings.ToLower(host), strconv.Itoa(int(port)))), 0)
	if host == "" || net.ParseIP(host) != nil || flags == 0 {
		return payload, nil
	}
	if flags & ^(BeginIPv6OK|BeginIPv4NotOK|BeginIPv6Preferred) != 0 || !flags.AllowsIPv4() && !flags.AllowsIPv6() {
		return nil, fmt.Errorf("RELAY_BEGIN 地址族标志无效")
	}
	if flags&BeginIPv6Preferred != 0 {
		flags |= BeginIPv6OK
	}
	return binary.BigEndian.AppendUint32(payload, uint32(flags)), nil
}

// ParseExitBegin 解析普通出口流，拒绝地址内的分隔符和被截断的标志。忽略未知位。
func ParseExitBegin(data []byte) (string, uint16, BeginFlags, error) {
	addr, rest, ok := bytes.Cut(data, []byte{0})
	if !ok || len(rest) != 0 && len(rest) < 4 {
		return "", 0, 0, fmt.Errorf("RELAY_BEGIN 载荷不完整")
	}
	host, value, err := net.SplitHostPort(string(addr))
	if err != nil || host == "" || !validBeginHost(host) {
		return "", 0, 0, fmt.Errorf("RELAY_BEGIN 地址无效")
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 {
		return "", 0, 0, fmt.Errorf("RELAY_BEGIN 端口无效")
	}
	var flags BeginFlags
	if len(rest) >= 4 && net.ParseIP(host) == nil {
		flags = BeginFlags(binary.BigEndian.Uint32(rest)) & (BeginIPv6OK | BeginIPv4NotOK | BeginIPv6Preferred)
	}
	return host, uint16(port), flags, nil
}
