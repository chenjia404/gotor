package directory

import (
	"encoding/base64"
	"strings"
)

// VerifiedMicroConsensus 只返回已通过验签的快照，不因控制口查询访问网络。
func (c *Client) VerifiedMicroConsensus() string {
	return c.copyLastConsensusRaw()
}

// RouterStatuses 从同一份共识切出中继记录，保留协议版本和未知扩展行。
// 不读取建路过程中可能被微描述符更新的中继字段。
func (c *Client) RouterStatuses() string {
	doc := c.VerifiedMicroConsensus()
	start := strings.Index(doc, "\nr ")
	if start < 0 {
		return ""
	}
	body := doc[start+1:]
	for _, marker := range []string{"\ndirectory-footer", "\nbandwidth-weights ", "\ndirectory-signature "} {
		if i := strings.Index(body, marker); i >= 0 {
			body = body[:i]
		}
	}
	return strings.TrimRight(body, "\r\n")
}

// RouterStatus 根据 RSA 身份或唯一昵称查询。重复昵称不能唯一指定中继。
func (c *Client) RouterStatus(value string, byName bool) (string, bool) {
	if value == "" {
		return "", false
	}
	if !byName {
		raw, err := DecodeRSAIdentity(strings.TrimPrefix(value, "$"))
		if err != nil {
			return "", false
		}
		value = base64.RawStdEncoding.EncodeToString(raw)
	}
	body := c.RouterStatuses()
	var match string
	for body != "" {
		start := len(body)
		if i := strings.Index(body, "\nr "); i >= 0 {
			start = i
		}
		entry := body[:start]
		body = strings.TrimPrefix(body[start:], "\n")
		line, _, _ := strings.Cut(entry, "\n")
		name, rest, ok := strings.Cut(strings.TrimPrefix(line, "r "), " ")
		if !ok {
			continue
		}
		id, _, _ := strings.Cut(rest, " ")
		if byName {
			if !strings.EqualFold(name, value) {
				continue
			}
			if match != "" {
				return "", false
			}
			match = entry
		} else if strings.TrimRight(id, "=") == value {
			return entry, true
		}
	}
	return match, match != ""
}

// CachedMicrodescriptors 只输出所给共识记录引用、且摘要匹配的本地正文。
// 不包含磁盘注解、已过期共识独有的文档，也不为控制器触发下载。
func (c *Client) CachedMicrodescriptors(statuses string) string {
	c.mu.RLock()
	cache := c.microdescDisk
	c.mu.RUnlock()
	if cache == nil || statuses == "" {
		return ""
	}
	var documents strings.Builder
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(statuses, "\n") {
		digest, ok := strings.CutPrefix(line, "m ")
		if !ok {
			continue
		}
		digest = strings.TrimRight(strings.TrimSpace(digest), "=")
		if seen[digest] {
			continue
		}
		body := cache.lookup(digest)
		if len(body) == 0 || microdescriptorDigest(body) != digest {
			continue
		}
		seen[digest] = true
		documents.Write(body)
	}
	return documents.String()
}
