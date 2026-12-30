package config

import (
	"fmt"
	"sort"
	"strings"
)

// DeprecatedTorrcOptions 是已识别但弃用的键（--list-deprecated-options）。
func DeprecatedTorrcOptions() []string {
	return []string{
		"SocksListenAddress",
		"ControlListenAddress",
		"ORListenAddress",
		"DirListenAddress",
		"DNSListenAddress",
		"NatdListenAddress",
		"TransListenAddress",
	}
}

// ModuleStatus 描述可选模块是否具备生产路径。
type ModuleStatus struct {
	Name    string
	Enabled bool
	Note    string
}

// ListModules 列出 drop-in 模块状态：relay 有、pt/exit 无生产。
func ListModules() []ModuleStatus {
	return []ModuleStatus{
		{Name: "relay", Enabled: true, Note: "ORPort 中继（含出口）"},
		{Name: "pt", Enabled: false, Note: "仅解析 UseBridges/Bridge/ClientTransportPlugin，无生产路径"},
		{Name: "exit", Enabled: true, Note: "ExitRelay 1 + ExitPolicy 出口中继"},
	}
}

// FormatModules 生成 --list-modules 输出。
func FormatModules() string {
	var b strings.Builder
	for _, m := range ListModules() {
		yn := "no"
		if m.Enabled {
			yn = "yes"
		}
		fmt.Fprintf(&b, "%s: %s (%s)\n", m.Name, yn, m.Note)
	}
	return b.String()
}

// SocksEnabled 表示需要启动 SOCKS（TCP 端口或 unix socket）。
func (c *Config) SocksEnabled() bool {
	return c != nil && (c.SocksPortAuto || c.SocksPort > 0 || c.SocksUnixPath != "")
}

// HTTPTunnelEnabled 表示需要启动 HTTP CONNECT 隧道。
func (c *Config) HTTPTunnelEnabled() bool {
	return c != nil && (c.HTTPTunnelPort > 0 || c.HTTPTunnelUnixPath != "")
}

// ControlEnabled 表示需要启动控制口（TCP 端口或 ControlSocket）。
func (c *Config) ControlEnabled() bool {
	return c != nil && (c.ControlPortAuto || c.ControlPort > 0 || c.ControlSocket != "")
}

// SocksPortValue 和 ControlPortValue 返回配置值，运行端口由 GETINFO 单独查询。
func (c *Config) SocksPortValue() string {
	if c.SocksPortAuto {
		return "auto"
	}
	return fmt.Sprint(c.SocksPort)
}

func (c *Config) ControlPortValue() string {
	if c.ControlPortAuto {
		return "auto"
	}
	return fmt.Sprint(c.ControlPort)
}

// EnsureControlAuth 在 CLI 路径上：只要控制口会监听且尚无认证，就启用 CookieAuthentication。
// 库 DefaultConfig()（AllowUnauthenticatedControl=true）不改动。
func (c *Config) EnsureControlAuth() {
	if c == nil || !c.ControlEnabled() || c.AllowUnauthenticatedControl {
		return
	}
	if !c.CookieAuthentication && c.ControlPassword == "" && c.HashedControlPassword == "" {
		c.CookieAuthentication = true
	}
}

// EffectiveCacheDirectory 返回 CacheDirectory，空则回退 DataDirectory。
func (c *Config) EffectiveCacheDirectory() string {
	if c == nil {
		return ""
	}
	if c.CacheDirectory != "" {
		return c.CacheDirectory
	}
	return c.DataDirectory
}

// CheckDropInConstraints 检查 drop-in 二进制不允许的组合（不改变 Validate 库行为）。
func (c *Config) CheckDropInConstraints() error {
	if c == nil {
		return fmt.Errorf("config cannot be nil")
	}
	if c.ClientOnly && (c.ORPort > 0 || c.ExitRelay) {
		return fmt.Errorf("ClientOnly 1 与 ORPort/ExitRelay 冲突：客户端模式不会启动中继或出口")
	}
	if c.ExitRelay && c.ORPort <= 0 {
		return fmt.Errorf("ExitRelay 1 需要 ORPort > 0")
	}
	if c.TransPort != 0 {
		return fmt.Errorf("TransPort 未实现（gotor 不提供透明代理）")
	}
	if c.NATDPort != 0 {
		return fmt.Errorf("NATDPort 未实现")
	}
	return nil
}

// DumpConfig 输出 --dump-config short|full。
func DumpConfig(cfg *Config, mode string) string {
	if cfg == nil {
		return ""
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "short"
	}
	defaults := DefaultCLIConfig()
	type pair struct {
		k, v string
	}
	all := []pair{
		{"SocksPort", cfg.SocksPortValue()},
		{"SocksListenAddr", cfg.SocksListenAddr},
		{"ControlPort", cfg.ControlPortValue()},
		{"ControlPortWriteToFile", cfg.ControlPortWriteToFile},
		{"ControlListenAddr", cfg.ControlListenAddr},
		{"ControlSocket", cfg.ControlSocket},
		{"SocksUnixPath", cfg.SocksUnixPath},
		{"DataDirectory", cfg.DataDirectory},
		{"CacheDirectory", cfg.EffectiveCacheDirectory()},
		{"PidFile", cfg.PidFile},
		{"RunAsDaemon", formatBool(cfg.RunAsDaemon)},
		{"ClientOnly", formatBool(cfg.ClientOnly)},
		{"DisableNetwork", formatBool(cfg.DisableNetwork)},
		{"HTTPTunnelPort", fmt.Sprintf("%d", cfg.HTTPTunnelPort)},
		{"HTTPTunnelUnixPath", cfg.HTTPTunnelUnixPath},
		{"DNSPort", fmt.Sprintf("%d", cfg.DNSPort)},
		{"CookieAuthentication", formatBool(cfg.CookieAuthentication)},
		{"CookieAuthFile", cfg.CookieAuthFile},
		{"HashedControlPassword", cfg.HashedControlPassword},
		{"LogLevel", cfg.LogLevel},
		{"LogFile", cfg.LogFile},
		{"CircuitBuildTimeout", formatDuration(cfg.CircuitBuildTimeout)},
		{"MaxCircuitDirtiness", formatDuration(cfg.MaxCircuitDirtiness)},
		{"NewCircuitPeriod", formatDuration(cfg.NewCircuitPeriod)},
		{"NumEntryGuards", fmt.Sprintf("%d", cfg.NumEntryGuards)},
		{"UseEntryGuards", formatBool(cfg.UseEntryGuards)},
		{"ClientUseIPv4", formatBool(cfg.ClientUseIPv4)},
		{"ClientUseIPv6", formatBool(cfg.ClientUseIPv6)},
		{"ClientPreferIPv6ORPort", formatBool(cfg.ClientPreferIPv6ORPort)},
		{"AutomapHostsOnResolve", formatBool(cfg.AutomapHostsOnResolve)},
		{"VirtualAddrNetworkIPv4", cfg.VirtualAddrNetworkIPv4},
		{"VirtualAddrNetworkIPv6", cfg.VirtualAddrNetworkIPv6},
		{"SafeSocks", formatBool(cfg.SafeSocks)},
		{"TestSocks", formatBool(cfg.TestSocks)},
		{"ClientRejectInternalAddresses", formatBool(cfg.ClientRejectInternalAddresses)},
		{"CircuitPadding", formatBool(cfg.EnableCircuitPadding)},
		{"ReducedCircuitPadding", formatBool(cfg.ReducedCircuitPadding)},
		{"ConnectionPadding", cfg.ConnectionPadding},
		{"SocksTimeout", formatDuration(cfg.SocksTimeout)},
		{"UseDefaultFallbackDirs", formatBool(cfg.UseDefaultFallbackDirs)},
		{"AvoidDiskWrites", formatBool(cfg.AvoidDiskWrites)},
		{"ORPort", fmt.Sprintf("%d", cfg.ORPort)},
		{"DirPort", fmt.Sprintf("%d", cfg.DirPort)},
		{"DirCache", formatBool(cfg.DirCache)},
		{"Nickname", cfg.Nickname},
		{"ExitRelay", formatBool(cfg.ExitRelay)},
		{"IPv6Exit", formatBool(cfg.IPv6Exit)},
		{"ReduceExitPolicy", formatBool(cfg.ReduceExitPolicy)},
		{"ExitPolicyRejectPrivate", formatBool(cfg.ExitPolicyRejectPrivate)},
		{"ExitPolicyRejectLocalInterfaces", formatBool(cfg.ExitPolicyRejectLocalInterfaces)},
		{"UseBridges", formatBool(cfg.UseBridges)},
		{"DoSCircuitCreationEnabled", FormatDoSEnabled(cfg.DoSCircuitCreationEnabled)},
		{"DoSCircuitCreationMinConnections", fmt.Sprintf("%d", cfg.DoSCircuitCreationMinConnections)},
		{"DoSCircuitCreationRate", fmt.Sprintf("%d", cfg.DoSCircuitCreationRate)},
		{"DoSCircuitCreationBurst", fmt.Sprintf("%d", cfg.DoSCircuitCreationBurst)},
		{"DoSCircuitCreationDefenseTimePeriod", formatDuration(cfg.DoSCircuitCreationDefenseTime)},
		{"DoSCircuitCreationDefenseType", fmt.Sprintf("%d", cfg.DoSCircuitCreationDefenseType)},
		{"DoSConnectionEnabled", FormatDoSEnabled(cfg.DoSConnectionEnabled)},
		{"DoSConnectionMaxConcurrentCount", fmt.Sprintf("%d", cfg.DoSConnectionMaxConcurrentCount)},
		{"DoSConnectionConnectRate", fmt.Sprintf("%d", cfg.DoSConnectionConnectRate)},
		{"DoSConnectionConnectBurst", fmt.Sprintf("%d", cfg.DoSConnectionConnectBurst)},
		{"DoSConnectionConnectDefenseTimePeriod", formatDuration(cfg.DoSConnectionConnectDefenseTime)},
		{"DoSStreamCreationEnabled", FormatDoSEnabled(cfg.DoSStreamCreationEnabled)},
		{"DoSStreamCreationRate", fmt.Sprintf("%d", cfg.DoSStreamCreationRate)},
		{"DoSStreamCreationBurst", fmt.Sprintf("%d", cfg.DoSStreamCreationBurst)},
		{"DoSStreamCreationDefenseType", fmt.Sprintf("%d", cfg.DoSStreamCreationDefenseType)},
		{"DoSRefuseSingleHopClient", formatBool(cfg.DoSRefuseSingleHopClient)},
	}
	defMap := map[string]string{
		"SocksPort":                             fmt.Sprintf("%d", defaults.SocksPort),
		"SocksListenAddr":                       defaults.SocksListenAddr,
		"ControlPort":                           fmt.Sprintf("%d", defaults.ControlPort),
		"ControlListenAddr":                     defaults.ControlListenAddr,
		"ControlSocket":                         defaults.ControlSocket,
		"SocksUnixPath":                         defaults.SocksUnixPath,
		"DataDirectory":                         defaults.DataDirectory,
		"CacheDirectory":                        defaults.EffectiveCacheDirectory(),
		"PidFile":                               defaults.PidFile,
		"RunAsDaemon":                           formatBool(defaults.RunAsDaemon),
		"ClientOnly":                            formatBool(defaults.ClientOnly),
		"DisableNetwork":                        formatBool(defaults.DisableNetwork),
		"HTTPTunnelPort":                        fmt.Sprintf("%d", defaults.HTTPTunnelPort),
		"HTTPTunnelUnixPath":                    defaults.HTTPTunnelUnixPath,
		"DNSPort":                               fmt.Sprintf("%d", defaults.DNSPort),
		"CookieAuthentication":                  formatBool(defaults.CookieAuthentication),
		"CookieAuthFile":                        defaults.CookieAuthFile,
		"HashedControlPassword":                 defaults.HashedControlPassword,
		"LogLevel":                              defaults.LogLevel,
		"LogFile":                               defaults.LogFile,
		"CircuitBuildTimeout":                   formatDuration(defaults.CircuitBuildTimeout),
		"MaxCircuitDirtiness":                   formatDuration(defaults.MaxCircuitDirtiness),
		"NewCircuitPeriod":                      formatDuration(defaults.NewCircuitPeriod),
		"NumEntryGuards":                        fmt.Sprintf("%d", defaults.NumEntryGuards),
		"UseEntryGuards":                        formatBool(defaults.UseEntryGuards),
		"ClientUseIPv4":                         formatBool(defaults.ClientUseIPv4),
		"ClientUseIPv6":                         formatBool(defaults.ClientUseIPv6),
		"ClientPreferIPv6ORPort":                formatBool(defaults.ClientPreferIPv6ORPort),
		"AutomapHostsOnResolve":                 formatBool(defaults.AutomapHostsOnResolve),
		"VirtualAddrNetworkIPv4":                defaults.VirtualAddrNetworkIPv4,
		"VirtualAddrNetworkIPv6":                defaults.VirtualAddrNetworkIPv6,
		"SafeSocks":                             formatBool(defaults.SafeSocks),
		"TestSocks":                             formatBool(defaults.TestSocks),
		"ClientRejectInternalAddresses":         formatBool(defaults.ClientRejectInternalAddresses),
		"CircuitPadding":                        formatBool(defaults.EnableCircuitPadding),
		"ReducedCircuitPadding":                 formatBool(defaults.ReducedCircuitPadding),
		"ConnectionPadding":                     defaults.ConnectionPadding,
		"SocksTimeout":                          formatDuration(defaults.SocksTimeout),
		"UseDefaultFallbackDirs":                formatBool(defaults.UseDefaultFallbackDirs),
		"AvoidDiskWrites":                       formatBool(defaults.AvoidDiskWrites),
		"ORPort":                                fmt.Sprintf("%d", defaults.ORPort),
		"DirPort":                               fmt.Sprintf("%d", defaults.DirPort),
		"DirCache":                              formatBool(defaults.DirCache),
		"Nickname":                              defaults.Nickname,
		"ExitRelay":                             formatBool(defaults.ExitRelay),
		"IPv6Exit":                              formatBool(defaults.IPv6Exit),
		"ReduceExitPolicy":                      formatBool(defaults.ReduceExitPolicy),
		"ExitPolicyRejectPrivate":               formatBool(defaults.ExitPolicyRejectPrivate),
		"ExitPolicyRejectLocalInterfaces":       formatBool(defaults.ExitPolicyRejectLocalInterfaces),
		"UseBridges":                            formatBool(defaults.UseBridges),
		"DoSCircuitCreationEnabled":             FormatDoSEnabled(defaults.DoSCircuitCreationEnabled),
		"DoSCircuitCreationMinConnections":      fmt.Sprintf("%d", defaults.DoSCircuitCreationMinConnections),
		"DoSCircuitCreationRate":                fmt.Sprintf("%d", defaults.DoSCircuitCreationRate),
		"DoSCircuitCreationBurst":               fmt.Sprintf("%d", defaults.DoSCircuitCreationBurst),
		"DoSCircuitCreationDefenseTimePeriod":   formatDuration(defaults.DoSCircuitCreationDefenseTime),
		"DoSCircuitCreationDefenseType":         fmt.Sprintf("%d", defaults.DoSCircuitCreationDefenseType),
		"DoSConnectionEnabled":                  FormatDoSEnabled(defaults.DoSConnectionEnabled),
		"DoSConnectionMaxConcurrentCount":       fmt.Sprintf("%d", defaults.DoSConnectionMaxConcurrentCount),
		"DoSConnectionConnectRate":              fmt.Sprintf("%d", defaults.DoSConnectionConnectRate),
		"DoSConnectionConnectBurst":             fmt.Sprintf("%d", defaults.DoSConnectionConnectBurst),
		"DoSConnectionConnectDefenseTimePeriod": formatDuration(defaults.DoSConnectionConnectDefenseTime),
		"DoSStreamCreationEnabled":              FormatDoSEnabled(defaults.DoSStreamCreationEnabled),
		"DoSStreamCreationRate":                 fmt.Sprintf("%d", defaults.DoSStreamCreationRate),
		"DoSStreamCreationBurst":                fmt.Sprintf("%d", defaults.DoSStreamCreationBurst),
		"DoSStreamCreationDefenseType":          fmt.Sprintf("%d", defaults.DoSStreamCreationDefenseType),
		"DoSRefuseSingleHopClient":              formatBool(defaults.DoSRefuseSingleHopClient),
	}

	var lines []string
	for _, p := range all {
		if mode == "full" || p.v != defMap[p.k] {
			if p.v == "" && mode != "full" {
				continue
			}
			lines = append(lines, p.k+" "+quoteTorrcValue(p.v))
		}
	}
	for _, m := range cfg.MapAddress {
		lines = append(lines, "MapAddress "+m.From+" "+m.To)
	}
	suffixes := strings.Join(cfg.AutomapHostsSuffixes, ",")
	if mode == "full" || suffixes != strings.Join(defaults.AutomapHostsSuffixes, ",") {
		lines = append(lines, "AutomapHostsSuffixes "+suffixes)
	}
	for _, f := range cfg.FallbackDirs {
		lines = append(lines, "FallbackDir "+f)
	}
	for _, p := range cfg.ExitPolicyLines {
		lines = append(lines, "ExitPolicy "+p)
	}
	for _, f := range cfg.MyFamily {
		lines = append(lines, "MyFamily "+f)
	}
	for _, f := range cfg.FamilyIDs {
		lines = append(lines, "FamilyID "+f)
	}
	sort.Strings(lines)
	// 服务端口属于最近的目录，不能按键排序后再输出。
	for _, item := range cfg.HiddenServiceLines() {
		lines = append(lines, item.Name+" "+quoteTorrcValue(item.Value))
	}
	return strings.Join(lines, "\n") + "\n"
}

// 引号内的井号不能被下次加载当作行尾注释。
func quoteTorrcValue(value string) string {
	if !strings.ContainsAny(value, "#\"") && strings.TrimSpace(value) == value {
		return value
	}
	value = strings.ReplaceAll(value, "\\", "\\\\")
	return "\"" + strings.ReplaceAll(value, "\"", "\\\"") + "\""
}
