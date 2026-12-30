package client

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/opd-ai/go-tor/pkg/config"
	"github.com/opd-ai/go-tor/pkg/control"
)

// torrc 中的标准选项不区分大小写。旧库的自定义选项继续使用原名。
var controlOptionNames = func() map[string]string {
	names := map[string]string{}
	for _, name := range config.KnownTorrcOptions() {
		names[strings.ToLower(name)] = name
	}
	for name := range optionTypes {
		names[strings.ToLower(name)] = name
	}
	return names
}()

func canonicalOption(name string) string {
	if key, ok := controlOptionNames[strings.ToLower(name)]; ok {
		return key
	}
	return name
}

func configFailure(code int, message string) *control.ConfigError {
	return &control.ConfigError{Code: code, Message: message}
}

func (s *networkController) GetConfigValue(key string) (string, bool) {
	items, err := s.QueryConfig([]string{key})
	if err != nil || len(items) != 1 {
		return "", false
	}
	return items[0].Value, true
}

func (s *networkController) SetConfigValue(key, value string) error {
	if err := s.ApplyConfig([]control.ConfigEntry{{Name: key, Value: value, HasValue: true}}, false); err != nil {
		return err
	}
	return nil
}

// 控制协议按秒报告时长。旧版库接口继续返回 Go 时长字符串。
func controlValue(cfg *config.Config, name string) (string, bool) {
	seconds := func(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }
	switch name {
	case "SocksPort":
		if cfg.SocksUnixPath != "" {
			return "unix:" + cfg.SocksUnixPath, true
		}
		if cfg.SocksListenAddr != "" && (cfg.SocksAddressExplicit || cfg.SocksListenAddr != "127.0.0.1") {
			return net.JoinHostPort(cfg.SocksListenAddr, cfg.SocksPortValue()), true
		}
	case "MaxCircuitDirtiness":
		return seconds(cfg.MaxCircuitDirtiness), true
	case "NewCircuitPeriod":
		return seconds(cfg.NewCircuitPeriod), true
	case "CircuitBuildTimeout":
		return seconds(cfg.CircuitBuildTimeout), true
	case "SocksTimeout":
		return seconds(cfg.SocksTimeout), true
	case "DormantTimeout":
		return seconds(cfg.DormantTimeout), true
	case "CacheDirectory":
		return cfg.EffectiveCacheDirectory(), true
	case "RunAsDaemon":
		return boolControlValue(cfg.RunAsDaemon), true
	case "UseDefaultFallbackDirs":
		return boolControlValue(cfg.UseDefaultFallbackDirs), true
	case "ClientOnionAuthDir":
		return cfg.ClientOnionAuthDir, true
	case "PidFile":
		return cfg.PidFile, true
	case "ControlSocket":
		return cfg.ControlSocket, true
	case "CookieAuthFile":
		return cfg.CookieAuthFile, true
	case "CookieAuthentication":
		return boolControlValue(cfg.CookieAuthentication), true
	case "AvoidDiskWrites":
		return boolControlValue(cfg.AvoidDiskWrites), true
	case "StrictNodes":
		return boolControlValue(cfg.StrictNodes), true
	case "EntryNodes":
		return strings.Join(cfg.EntryNodes, ","), true
	case "ExitNodes":
		return strings.Join(cfg.ExitNodes, ","), true
	}
	return configValue(cfg, name)
}

func boolControlValue(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func (s *networkController) QueryConfig(keys []string) ([]control.ConfigEntry, *control.ConfigError) {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	cfg := *s.settings
	cfg.DisableNetwork = s.current.Load() == nil
	items := make([]control.ConfigEntry, 0, len(keys))
	for _, key := range keys {
		name := canonicalOption(key)
		if lines, ok := configLines(&cfg, name); ok {
			if len(lines) == 0 {
				lines = []control.ConfigEntry{{Name: name}}
			}
			items = append(items, lines...)
			continue
		}
		value, ok := controlValue(&cfg, name)
		if !ok {
			return nil, configFailure(552, fmt.Sprintf("Unrecognized configuration key %q", key))
		}
		items = append(items, control.ConfigEntry{Name: name, Value: value, HasValue: value != "" || optionTypes[name] == "RouterList" || optionTypes[name] == "CommaList"})
	}
	return items, nil
}

// ApplyConfig 只把完整校验和同步监听均成功的配置交给后续网络实例。
// 操作锁串行化多个控制器的写入，配置锁保证读者看不到一半的新值。
func (s *networkController) ApplyConfig(entries []control.ConfigEntry, reset bool) *control.ConfigError {
	s.op.Lock()
	defer s.op.Unlock()
	if s.closed || s.ctx.Err() != nil {
		return configFailure(553, "客户端正在退出")
	}
	previous := *s.settings
	online := s.current.Load() != nil
	previous.DisableNetwork = !online
	next := previous.Clone()
	defaults := config.DefaultCLIConfig()
	needsRestart := false
	hasNetwork := false
	hasExtension := false
	seenSocks := false
	for _, entry := range entries {
		name := canonicalOption(entry.Name)
		if _, known := controlValue(next, name); !known {
			return configFailure(552, fmt.Sprintf("Unrecognized option %q", entry.Name))
		}
		switch name {
		case "DisableNetwork":
			hasNetwork = true
		case "SafeSocks", "TestSocks", "ClientRejectInternalAddresses":
			// 连接目标策略在下一次请求时读取，可整批在线替换。
		default:
			needsRestart = true
		}
		if name == "SocksPort" {
			if seenSocks {
				return configFailure(553, "暂不支持同时设置多个 SocksPort")
			}
			seenSocks = true
		}
		value := entry.Value
		if !entry.HasValue && reset {
			value, _ = controlValue(defaults, name)
		}
		switch name {
		case "SafeSocks", "TestSocks", "ClientRejectInternalAddresses", "CircuitPadding", "ReducedCircuitPadding", "DisableNetwork", "AvoidDiskWrites":
			if value == "" {
				value = "0"
			}
			if value != "0" && value != "1" {
				return configFailure(513, name+" 必须为 0 或 1")
			}
			b := value == "1"
			switch name {
			case "DisableNetwork":
				next.DisableNetwork = b
			case "SafeSocks":
				next.SafeSocks = b
			case "TestSocks":
				next.TestSocks = b
			case "ClientRejectInternalAddresses":
				next.ClientRejectInternalAddresses = b
			case "CircuitPadding":
				next.EnableCircuitPadding = b
			case "ReducedCircuitPadding":
				next.ReducedCircuitPadding = b
			case "AvoidDiskWrites":
				next.AvoidDiskWrites = b
			}
		case "SocksPort":
			if value == "" {
				value = defaults.SocksPortValue()
			}
			if err := setControlledSocksPort(next, value); err != nil {
				return err
			}
		case "MaxCircuitDirtiness", "NewCircuitPeriod", "CircuitBuildTimeout":
			if value == "" {
				value = "0"
			}
			d, err := config.ParseInterval(value)
			if err != nil {
				// 兼容已使用 Go 时长字符串的本地控制器。
				d, err = time.ParseDuration(value)
			}
			if err != nil || d < 0 || d%time.Second != 0 {
				return configFailure(513, name+" 时间格式无效")
			}
			switch name {
			case "MaxCircuitDirtiness":
				next.MaxCircuitDirtiness = max(10*time.Second, d)
			case "NewCircuitPeriod":
				next.NewCircuitPeriod = max(time.Second, d)
			case "CircuitBuildTimeout":
				next.CircuitBuildTimeout = d
			}
		default:
			hasExtension = true
			if err := setConfigValue(next, name, value); err != nil {
				return configFailure(553, "无法应用配置 "+name)
			}
		}
	}
	if hasNetwork && hasExtension {
		return configFailure(553, "扩展选项需与网络开关分开设置")
	}
	if online && !next.DisableNetwork && needsRestart {
		return configFailure(553, "更改网络配置时请先禁用网络，或在同一条命令中指定 DisableNetwork=1")
	}
	if err := next.Validate(); err != nil {
		return configFailure(553, "配置组合无效")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if next.DisableNetwork {
		if online {
			s.disableLocked()
		}
	} else if !online {
		if err := s.enableLocked(next); err != nil {
			if next.UseBridges {
				return configFailure(553, "网桥尚未接通，禁止回退为直连")
			}
			return configFailure(553, "无法启动网络或绑定代理监听")
		}
	} else if n := s.current.Load(); n != nil {
		n.client.socksServer.SetTargetPolicy(targetPolicy(next))
	} else {
		return configFailure(553, "网络实例已退出")
	}
	s.settings = next
	// 仍持有操作锁，此处排队保证并发控制器看到的变更顺序等于提交顺序。
	var changes control.ConfigChangedEvent
	seen := make(map[string]bool)
	for _, entry := range entries {
		name := canonicalOption(entry.Name)
		if seen[name] {
			continue
		}
		seen[name] = true
		old, _ := controlValue(&previous, name)
		value, _ := controlValue(next, name)
		if old != value {
			changes = append(changes, control.ConfigEntry{Name: name, Value: value, HasValue: true})
		}
	}
	if len(changes) > 0 {
		s.host.PublishEvent(changes)
	}
	return nil
}

// 动态端口只接受单个 TCP 监听地址，避免静默忽略隔离标志或额外端口。
func setControlledSocksPort(cfg *config.Config, value string) *control.ConfigError {
	host, port := "127.0.0.1", value
	if strings.Contains(value, ":") {
		var err error
		host, port, err = net.SplitHostPort(value)
		if err != nil || net.ParseIP(host) == nil {
			return configFailure(513, "SocksPort 地址无效")
		}
	}
	auto := strings.EqualFold(port, "auto")
	var n uint64
	if !auto {
		var err error
		n, err = strconv.ParseUint(port, 10, 16)
		if err != nil {
			return configFailure(513, "SocksPort 端口无效")
		}
	}
	cfg.SocksUnixPath = ""
	cfg.SocksAddressExplicit = strings.Contains(value, ":")
	cfg.SocksListenAddr = host
	cfg.SocksPort = int(n)
	cfg.SocksPortAuto = auto
	return nil
}
