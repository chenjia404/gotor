// Package addrmap 维护单个 Tor 客户端的地址映射，供控制器和各代理入口共用。
package addrmap

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

const (
	DefaultIPv4 = "127.192.0.0/10"
	DefaultIPv6 = "[FE80::]/10"
	maxEntries  = 65536
)

var (
	ErrInvalid   = errors.New("地址格式无效")
	ErrExhausted = errors.New("虚拟地址资源不足")
	ErrUnmapped  = errors.New("虚拟地址没有对应的映射")
	ErrLoop      = errors.New("地址映射循环或层数过多")
)

type entry struct {
	to      string
	source  string
	virtual string
}

type allocation struct {
	kind string
	to   string
}

// Table 属于单个客户端。关闭控制连接不清除映射，退出后不持久化。
type Table struct {
	mu        sync.RWMutex
	entries   map[string]entry
	allocated map[allocation]string
	v4, v6    netip.Prefix
	suffixes  []string
}

// Networks 校验 torrc 中的虚拟网段，兼容方括号包裹的 IPv6。
func Networks(v4, v6 string) (netip.Prefix, netip.Prefix, error) {
	if v4 == "" {
		v4 = DefaultIPv4
	}
	if v6 == "" {
		v6 = DefaultIPv6
	}
	if strings.HasPrefix(v6, "[") {
		if host, bits, ok := strings.Cut(v6[1:], "]/"); ok {
			v6 = host + "/" + bits
		}
	}
	a, err := netip.ParsePrefix(v4)
	if err != nil || !a.Addr().Is4() || a.Bits() > 16 {
		return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("VirtualAddrNetworkIPv4 需要前缀长度不超过 16 的 IPv4 网段")
	}
	b, err := netip.ParsePrefix(v6)
	if err != nil || !b.Addr().Is6() || b.Addr().Is4In6() || b.Bits() > 104 {
		return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("VirtualAddrNetworkIPv6 需要前缀长度不超过 104 的 IPv6 网段")
	}
	return a.Masked(), b.Masked(), nil
}

// New 复制 torrc 中的静态映射。配置中的目标可额外指定端口。
func New(v4, v6 string, static map[string]string) (*Table, error) {
	a, b, err := Networks(v4, v6)
	if err != nil {
		return nil, err
	}
	t := &Table{entries: make(map[string]entry), allocated: make(map[allocation]string), v4: a, v6: b}
	for from, to := range static {
		if strings.ContainsAny(from+to, "\r\n\x00") {
			return nil, ErrInvalid
		}
		t.entries[canonical(from)] = entry{to: to, source: "config"}
	}
	return t, nil
}

func canonical(s string) string {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && strings.Contains(s, ":") {
		s = s[1 : len(s)-1]
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// SetControl 处理一个 MAPADDRESS 参数。相同源、目标表示删除。
func (t *Table) SetControl(from, to string) (string, string, error) {
	to = canonical(to)
	if from != "." {
		from = canonical(from)
	}
	if !validHost(to) || (from != "." && !validHost(from)) {
		return "", "", ErrInvalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch from {
	case "0.0.0.0", "::", ".":
		addr, err := t.allocate(from, to, "control")
		return addr, to, err
	}
	old, exists := t.entries[from]
	if !exists && from != to && len(t.entries) >= maxEntries {
		return "", "", ErrExhausted
	}
	if old.virtual != "" {
		delete(t.allocated, allocation{old.virtual, old.to})
	}
	if from == to {
		delete(t.entries, from)
	} else {
		t.entries[from] = entry{to: to, source: "control"}
	}
	return from, to, nil
}

// allocate 必须持有写锁。随机选择未占用地址，限制冲突重试次数。
func (t *Table) allocate(kind, to, source string) (string, error) {
	key := allocation{kind, to}
	if addr, ok := t.allocated[key]; ok {
		if source == "control" {
			t.entries[addr] = entry{to: to, source: source, virtual: kind}
		}
		return addr, nil
	}
	if len(t.entries) >= maxEntries {
		return "", ErrExhausted
	}
	for range 128 {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", ErrExhausted
		}
		var addr string
		if kind == "." {
			addr = strings.ToLower(base32.StdEncoding.EncodeToString(buf[:10])) + ".virtual"
		} else {
			prefix := t.v4
			if kind == "::" {
				prefix = t.v6
			}
			ip := prefix.Addr().AsSlice()
			for i := prefix.Bits(); i < len(ip)*8; i++ {
				ip[i/8] |= buf[i/8] & (0x80 >> (i % 8))
			}
			if prefix.Addr().Is4() && (ip[3] == 0 || ip[3] == 255) {
				continue
			}
			addr = net.IP(ip).String()
		}
		if _, used := t.entries[addr]; used || addr == to {
			continue
		}
		t.entries[addr] = entry{to: to, source: source, virtual: kind}
		t.allocated[key] = addr
		return addr, nil
	}
	return "", ErrExhausted
}

// Rewrite 在同一份映射快照中展开目标。未分配或已删除的虚拟地址不能交给出口。
func (t *Table) Rewrite(host, port string) (string, string, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.rewrite(host, port)
}

func (t *Table) rewrite(host, port string) (string, string, error) {
	for range 16 {
		host = canonical(host)
		e, ok := t.entries[host]
		if !ok {
			ip, _ := netip.ParseAddr(host)
			// 目前没有指定出口的 .exit 路由，不能将其当作普通域名转交出口。
			if t.v4.Contains(ip) || t.v6.Contains(ip) || strings.HasSuffix(host, ".virtual") || strings.HasSuffix(host, ".exit") {
				return "", "", ErrUnmapped
			}
			return host, port, nil
		}
		host = e.to
		if h, p, err := net.SplitHostPort(host); err == nil {
			host, port = h, p
		}
	}
	return "", "", ErrLoop
}

// EnableAutomap 设置本地自动映射后缀，空列表表示关闭。单个点匹配全部域名。
func (t *Table) EnableAutomap(suffixes []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.suffixes = nil
	for _, suffix := range suffixes {
		if suffix = strings.ToLower(strings.TrimSpace(suffix)); suffix != "" {
			t.suffixes = append(t.suffixes, suffix)
		}
	}
}

// Resolve 返回本地答案或仍需经电路解析的名称。分配和查表在同一把锁内完成。
func (t *Table) Resolve(name string, ipv6 bool) (string, net.IP, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	host, _, err := t.rewrite(name, "")
	if err != nil {
		return "", nil, err
	}
	if !validHost(host) {
		return "", nil, ErrInvalid
	}
	if ip := net.ParseIP(host); ip != nil {
		return host, ip, nil
	}
	for _, suffix := range t.suffixes {
		if suffix == "." || strings.HasSuffix(host, suffix) {
			kind := "0.0.0.0"
			if ipv6 {
				kind = "::"
			}
			addr, err := t.allocate(kind, host, "cache")
			return host, net.ParseIP(addr), err
		}
	}
	if strings.HasSuffix(host, ".onion") {
		return "", nil, ErrUnmapped
	}
	return host, nil, nil
}

// List 按来源生成稳定排序的 GETINFO 地址记录。
func (t *Table) List(source string) string {
	t.mu.RLock()
	var lines []string
	for from, e := range t.entries {
		if source == "all" || e.source == source {
			lines = append(lines, from+" "+e.to+" NEVER")
		}
	}
	t.mu.RUnlock()
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}
