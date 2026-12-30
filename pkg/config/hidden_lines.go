package config

import (
	"fmt"
	"slices"
)

// HiddenServiceLine 保存受支持的服务配置行，保留多端口和目录级选项的顺序。
type HiddenServiceLine struct {
	Name  string
	Value string
}

// HiddenServiceLines 返回控制器查询用的独立副本，不从服务目录读取任何密钥。
func (c *Config) HiddenServiceLines() []HiddenServiceLine {
	if len(c.hiddenServiceLines) > 0 {
		return slices.Clone(c.hiddenServiceLines)
	}
	// 库调用者可能直接设置结构体，此时按服务分组还原有效配置。
	var lines []HiddenServiceLine
	for i, s := range c.OnionServices {
		if i == 0 || c.OnionServices[i-1].ServiceDir != s.ServiceDir {
			lines = append(lines, HiddenServiceLine{"HiddenServiceDir", s.ServiceDir})
		}
		value := fmt.Sprint(s.VirtualPort)
		if s.TargetAddr != "" {
			value += " " + s.TargetAddr
		}
		lines = append(lines, HiddenServiceLine{"HiddenServicePort", value})
		if i+1 < len(c.OnionServices) && c.OnionServices[i+1].ServiceDir == s.ServiceDir {
			continue
		}
		if s.MaxStreams != 0 {
			lines = append(lines, HiddenServiceLine{"HiddenServiceMaxStreams", fmt.Sprint(s.MaxStreams)})
		}
		if s.MaxStreamsCloseCircuit {
			lines = append(lines, HiddenServiceLine{"HiddenServiceMaxStreamsCloseCircuit", "1"})
		}
		if s.PoWDefensesEnabled {
			lines = append(lines, HiddenServiceLine{"HiddenServicePoWDefensesEnabled", "1"})
		}
	}
	return lines
}
