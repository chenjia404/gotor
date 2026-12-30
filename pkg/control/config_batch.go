package control

import (
	"fmt"
	"strconv"
	"strings"
)

// ConfigEntry 区分省略值和显式空字符串，保留重复项的输入顺序。
type ConfigEntry struct {
	Name     string
	Value    string
	HasValue bool
}

func (entry ConfigEntry) wire() string {
	if !entry.HasValue {
		return entry.Name
	}
	value := entry.Value
	if strings.ContainsAny(value, "\r\n\x00") {
		value = strconv.Quote(value)
	}
	return entry.Name + "=" + value
}

// ConfigChangedEvent 用一条完整的多行消息描述一次提交。
type ConfigChangedEvent []ConfigEntry

func (ConfigChangedEvent) Type() EventType { return EventConfChanged }
func (event ConfigChangedEvent) Format() string {
	var b strings.Builder
	b.WriteString("650-CONF_CHANGED\r\n")
	for _, item := range event {
		b.WriteString("650-")
		b.WriteString(item.wire())
		b.WriteString("\r\n")
	}
	b.WriteString("650 OK")
	return b.String()
}

// ConfigError 提供控制协议的错误码和适合回送控制器的简短说明。
type ConfigError struct {
	Code    int
	Message string
}

func (e *ConfigError) Error() string { return e.Message }

// BatchConfigProvider 由受控客户端实现，每条命令只能读取或提交一份配置快照。
type BatchConfigProvider interface {
	QueryConfig(keys []string) ([]ConfigEntry, *ConfigError)
	ApplyConfig(entries []ConfigEntry, reset bool) *ConfigError
}

func parseConfigEntries(raw string) ([]ConfigEntry, error) {
	var entries []ConfigEntry
	for raw = strings.TrimSpace(raw); raw != ""; raw = strings.TrimLeft(raw, " \t") {
		n := strings.IndexAny(raw, "= \t")
		if n < 0 {
			n = len(raw)
		}
		if n == 0 || strings.ContainsAny(raw[:n], "\"\r\n\x00") {
			return nil, fmt.Errorf("配置键无效")
		}
		item := ConfigEntry{Name: raw[:n]}
		raw = raw[n:]
		if strings.HasPrefix(raw, "=") {
			item.HasValue = true
			raw = raw[1:]
			if strings.HasPrefix(raw, "\"") {
				quoted, err := strconv.QuotedPrefix(raw)
				if err != nil {
					return nil, err
				}
				item.Value, err = strconv.Unquote(quoted)
				if err != nil {
					return nil, err
				}
				raw = raw[len(quoted):]
				if len(raw) > 0 && raw[0] != ' ' && raw[0] != '\t' {
					return nil, fmt.Errorf("引号后缺少分隔符")
				}
			} else {
				n = strings.IndexAny(raw, " \t")
				if n < 0 {
					n = len(raw)
				}
				item.Value, raw = raw[:n], raw[n:]
			}
			if strings.ContainsAny(item.Value, "\r\n\x00") {
				return nil, fmt.Errorf("配置值含非法字符")
			}
		}
		entries = append(entries, item)
	}
	return entries, nil
}

func (s *Server) handleConfigBatch(conn *connection, provider BatchConfigProvider, cmd, raw string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if cmd == "GETCONF" {
		items, err := provider.QueryConfig(strings.Fields(raw))
		if err != nil {
			conn.writeReply(err.Code, err.Message)
			return
		}
		if len(items) == 0 {
			conn.writeReply(250, "OK")
			return
		}
		lines := make([]string, len(items))
		for i, item := range items {
			prefix := "250-"
			if i == len(items)-1 {
				prefix = "250 "
			}
			lines[i] = prefix + item.wire()
		}
		conn.writeDataReply(lines)
		return
	}
	items, err := parseConfigEntries(raw)
	if err != nil {
		conn.writeReply(512, "Bad arguments to "+cmd)
		return
	}
	if len(items) > 0 {
		if failure := provider.ApplyConfig(items, cmd == "RESETCONF"); failure != nil {
			conn.writeReply(failure.Code, failure.Message)
			return
		}
	}
	conn.writeReply(250, "OK")
}
