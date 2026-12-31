package config

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// SocksEndpoint 记录一行 SocksPort。各行独立，后续行不能继承前一行的绑定地址或隔离标志。
type SocksEndpoint struct {
	Host, UnixPath                                                   string
	Port                                                             int
	Auto, Explicit                                                   bool
	Flags                                                            string
	IsolateClientAddr, IsolateAuth, IsolateDestAddr, IsolateDestPort bool
	IsolateClientPort, IsolateProtocol                               bool
	SessionGroup                                                     string
	NoDNS, NoOnion, OnionOnly, GroupWritable                         bool
	NoIPv4, NoIPv6, PreferIPv6, NoPreferIPv6Automap                  bool
}

func (p SocksEndpoint) Address() string {
	if p.UnixPath != "" {
		return p.UnixPath
	}
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func (p SocksEndpoint) String() string {
	value := strconv.Itoa(p.Port)
	if p.Auto {
		value = "auto"
	}
	if p.UnixPath != "" {
		value = "unix:" + p.UnixPath
		if strings.ContainsAny(p.UnixPath, " \t#\"") {
			value = "unix:" + strconv.Quote(p.UnixPath)
		}
	} else if p.Explicit || p.Host != "127.0.0.1" {
		value = net.JoinHostPort(p.Host, value)
	}
	if p.Flags != "" {
		value += " " + p.Flags
	}
	return value
}

func (p SocksEndpoint) Enabled() bool {
	return p.Port != 0 || p.Auto || p.UnixPath != ""
}

// TorSocksEndpoints 供代理服务使用。未加载 torrc 的旧库调用保留其原隔离策略。
func (c *Config) TorSocksEndpoints() []SocksEndpoint {
	if !c.torSocksDefaults && len(c.socksPorts) == 0 {
		return nil
	}
	return c.SocksEndpoints()
}

// SocksEndpoints 返回独立副本。旧的单端口字段继续代表第一项。
func (c *Config) SocksEndpoints() []SocksEndpoint {
	ports := slices.Clone(c.socksPorts)
	if len(ports) == 0 {
		ports = []SocksEndpoint{{IsolateAuth: c.torSocksDefaults || c.IsolateSOCKSAuth, IsolateClientAddr: c.torSocksDefaults,
			IsolateDestAddr: c.IsolateDestinations, IsolateDestPort: c.IsolateDestinations,
			IsolateClientPort: c.IsolateClientPort, IsolateProtocol: c.IsolateClientProtocol}}
	}
	first := &ports[0]
	first.Port, first.Host, first.Auto = c.SocksPort, c.SocksListenAddr, c.SocksPortAuto
	first.UnixPath, first.Explicit = c.SocksUnixPath, c.SocksAddressExplicit
	if first.Host == "" {
		first.Host = "127.0.0.1"
	}
	return ports
}

func parseSocksEndpoint(value string) (SocksEndpoint, error) {
	p := SocksEndpoint{Host: "127.0.0.1", IsolateClientAddr: true, IsolateAuth: true}
	fields, err := tokenizeQuoted(value)
	if err != nil || len(fields) == 0 || strings.ContainsAny(value, "\x00\r\n") {
		return p, fmt.Errorf("SocksPort 格式无效")
	}
	addr := fields[0]
	if path, unix := strings.CutPrefix(addr, "unix:"); unix {
		if path == "" {
			return p, fmt.Errorf("SocksPort 缺少套接字路径")
		}
		p.UnixPath, p.IsolateClientAddr = path, false
	} else {
		if strings.Contains(addr, ":") {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return p, fmt.Errorf("SocksPort 地址格式无效")
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return p, fmt.Errorf("SocksPort 必须指定 IP 地址")
			}
			p.Host, p.Explicit, addr = ip.String(), true, port
		}
		if strings.EqualFold(addr, "auto") {
			p.Auto = true
		} else {
			n, err := strconv.ParseUint(addr, 10, 16)
			if err != nil {
				return p, fmt.Errorf("SocksPort 端口无效")
			}
			p.Port = int(n)
		}
	}
	p.Flags = strings.Join(fields[1:], " ")
	for _, flag := range fields[1:] {
		lower := strings.ToLower(flag)
		opt, neg := strings.CutPrefix(lower, "no")
		switch opt {
		case "isolateclientaddr":
			p.IsolateClientAddr = !neg && p.UnixPath == ""
		case "isolatesocksauth":
			p.IsolateAuth = !neg
		case "isolatedestaddr":
			p.IsolateDestAddr = !neg
		case "isolatedestport":
			p.IsolateDestPort = !neg
		case "isolatedestinations":
			p.IsolateDestAddr, p.IsolateDestPort = !neg, !neg
		case "isolateclientprotocol":
			p.IsolateProtocol = !neg
		case "isolateclientport":
			p.IsolateClientPort = !neg
		case "ipv4traffic":
			p.NoIPv4 = neg
		case "ipv6traffic":
			p.NoIPv6 = neg
		case "preferipv6":
			p.PreferIPv6 = !neg
		case "preferipv6automap":
			p.NoPreferIPv6Automap = neg
		case "dnsrequest":
			p.NoDNS = neg
		case "oniontraffic":
			p.NoOnion = neg
		case "oniontrafficonly":
			if neg {
				return p, fmt.Errorf("不支持 NoOnionTrafficOnly")
			}
			p.NoIPv4, p.NoIPv6, p.NoDNS = true, true, true
		case "groupwritable":
			if p.UnixPath == "" {
				return p, fmt.Errorf("GroupWritable 只适用于 Unix 套接字")
			}
			p.GroupWritable = !neg
		default:
			v, ok := strings.CutPrefix(lower, "sessiongroup=")
			if !ok {
				return p, fmt.Errorf("不支持的 SocksPort 标志 %q", flag)
			}
			n, err := strconv.ParseUint(v, 10, 31)
			if err != nil || p.SessionGroup != "" {
				return p, fmt.Errorf("SessionGroup 无效或重复")
			}
			p.SessionGroup = strconv.FormatUint(n, 10)
		}
	}
	p.OnionOnly = p.NoIPv4 && p.NoIPv6
	if p.OnionOnly && (p.NoOnion || !p.NoDNS) {
		return p, fmt.Errorf("禁用两种 IP 地址族时必须允许洋葱服务并禁用 DNS")
	}
	return p, nil
}

// SocksPortLines 返回控制口可见的显式配置，默认监听仍生效但不占用配置行。
func (c *Config) SocksPortLines() []string {
	ports := c.SocksEndpoints()
	if len(c.socksPorts) == 0 && c.torSocksDefaults && ports[0].String() == "9050" {
		return nil
	}
	lines := make([]string, len(ports))
	for i, port := range ports {
		lines[i] = port.String()
	}
	return lines
}

// ResetSocksPorts 清除显式端口及其策略，恢复控制器启动时采用的命令行默认值。
func (c *Config) ResetSocksPorts() {
	c.installSocksPorts(DefaultCLIConfig().SocksEndpoints())
	c.socksPorts = nil
	c.torSocksDefaults = true
}

// SetSocksPorts 先解析整组，任一行出错时不改变配置。
func (c *Config) SetSocksPorts(values []string) error {
	if len(values) == 0 {
		return fmt.Errorf("缺少 SocksPort")
	}
	ports := make([]SocksEndpoint, 0, len(values))
	for _, value := range values {
		p, err := parseSocksEndpoint(value)
		if err != nil {
			return err
		}
		if len(values) > 1 && !p.Enabled() {
			return fmt.Errorf("SocksPort 0 不能与其他端口共用")
		}
		ports = append(ports, p)
	}
	c.installSocksPorts(ports)
	return nil
}

func (c *Config) installSocksPorts(ports []SocksEndpoint) {
	c.socksPorts = ports
	p := ports[0]
	c.SocksPort, c.SocksListenAddr, c.SocksPortAuto = p.Port, p.Host, p.Auto
	c.SocksUnixPath, c.SocksAddressExplicit = p.UnixPath, p.Explicit
	c.IsolateDestinations = p.IsolateDestAddr && p.IsolateDestPort
	c.IsolateSOCKSAuth = p.IsolateAuth && slices.ContainsFunc(strings.Fields(p.Flags), func(s string) bool { return strings.EqualFold(s, "IsolateSOCKSAuth") })
	c.IsolateClientPort, c.IsolateClientProtocol = p.IsolateClientPort, p.IsolateProtocol
}

func (c *Config) addSocksPort(value string, st *loadState) error {
	p, err := parseSocksEndpoint(value)
	if err != nil {
		return err
	}
	if st != nil && st.socksSeen {
		if !p.Enabled() || !c.SocksEnabled() {
			return fmt.Errorf("SocksPort 0 不能与其他端口共用")
		}
		c.socksPorts = append(c.socksPorts, p)
		return nil
	}
	if st != nil {
		st.socksSeen = true
	}
	c.installSocksPorts([]SocksEndpoint{p})
	return nil
}
