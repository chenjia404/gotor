package client

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/opd-ai/go-tor/pkg/config"
	"github.com/opd-ai/go-tor/pkg/control"
)

// 只列出控制器确实能读取的配置。选项类型与命令行是否允许在线修改无关。
var optionTypes = func() map[string]string {
	out := map[string]string{}
	for kind, names := range map[string]string{
		"Boolean":      "AssumeReachable AutomapHostsOnResolve AvoidDiskWrites CircuitPadding ClientOnly ClientRejectInternalAddresses ClientUseIPv4 ClientUseIPv6 CookieAuthentication DirCache DisableNetwork ExitPolicyRejectLocalInterfaces ExitPolicyRejectPrivate IPv6Exit ReduceExitPolicy ReducedCircuitPadding RunAsDaemon SafeSocks StrictNodes TestSocks UseBridges UseDefaultFallbackDirs UseEntryGuards",
		"Boolean+Auto": "ConnectionPadding ClientPreferIPv6ORPort ExitRelay",
		"Integer":      "ConnLimit NumEntryGuards",
		"Filename":     "DataDirectory CacheDirectory ClientOnionAuthDir CookieAuthFile PidFile ControlPortWriteToFile",
		"CommaList":    "AutomapHostsSuffixes PublishServerDescriptor",
		"LineList":     "Address ControlSocket ExitPolicy FallbackDir MapAddress MyFamily FamilyID",
		"String":       "ContactInfo Nickname VirtualAddrNetworkIPv4 VirtualAddrNetworkIPv6",
		"RouterList":   "EntryNodes ExitNodes ExcludeNodes ExcludeExitNodes",
		"TimeInterval": "CircuitBuildTimeout MaxCircuitDirtiness NewCircuitPeriod SocksTimeout",
		"DataSize":     "BandwidthRate BandwidthBurst RelayBandwidthRate RelayBandwidthBurst",
		"Dependent":    "SocksPort ControlPort DNSPort HTTPTunnelPort ORPort DirPort HiddenServiceDir HiddenServicePort HiddenServiceVersion HiddenServiceMaxStreams HiddenServiceMaxStreamsCloseCircuit HiddenServicePoWDefensesEnabled",
		"Virtual":      "HiddenServiceOptions SocksPortLines ControlPortLines DNSPortLines HTTPTunnelPortLines ORPortLines DirPortLines",
	} {
		for _, name := range strings.Fields(names) {
			out[name] = kind
		}
	}
	return out
}()

// ConfigCatalog 使用程序默认值，不包含当前进程的端口、用户目录和认证材料。
func (s *networkController) ConfigCatalog(defaults bool) string {
	cfg := config.DefaultCLIConfig()
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(optionTypes)) {
		kind := optionTypes[name]
		if !defaults {
			lines = append(lines, name+" "+kind)
			continue
		}
		switch kind {
		case "Filename", "Virtual", "LineList", "RouterList", "Dependent":
			continue
		}
		value, known := controlValue(cfg, name)
		if !known || value == "" {
			continue
		}
		if kind == "TimeInterval" {
			secs, _ := strconv.Atoi(value)
			switch {
			case secs == 0:
			case secs%60 == 0:
				value = fmt.Sprintf("%d minutes", secs/60)
			default:
				value = fmt.Sprintf("%d seconds", secs)
			}
		}
		lines = append(lines, name+" "+strconv.Quote(value))
	}
	return strings.Join(lines, "\n")
}

func configLines(cfg *config.Config, name string) ([]control.ConfigEntry, bool) {
	var out []control.ConfigEntry
	add := func(key, value string) {
		out = append(out, control.ConfigEntry{Name: key, Value: value, HasValue: true})
	}
	switch {
	case name == "SocksPort" || name == "SocksPortLines":
		for _, line := range cfg.SocksPortLines() {
			add("SocksPort", line)
		}
	case strings.HasPrefix(name, "HiddenService") && optionTypes[name] != "":
		for _, line := range cfg.HiddenServiceLines() {
			if name == "HiddenServiceOptions" || name == line.Name {
				add(line.Name, line.Value)
			}
		}
	case optionTypes[name] == "Virtual" && strings.HasSuffix(name, "PortLines"):
		port := strings.TrimSuffix(name, "Lines")
		if value, ok := controlValue(cfg, port); ok && value != "0" {
			add(port, value)
		}
	case name == "MapAddress":
		for _, mapping := range cfg.MapAddress {
			add(name, mapping.From+" "+mapping.To)
		}
	case name == "FallbackDir":
		for _, dir := range cfg.FallbackDirs {
			add(name, dir)
		}
	case name == "ExitPolicy":
		for _, policy := range cfg.ExitPolicyLines {
			add(name, policy)
		}
	default:
		return nil, false
	}
	return out, true
}
