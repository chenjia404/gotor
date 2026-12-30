package directory

import (
	"context"
	"fmt"
	"strings"
)

// HostingRelays 为一次洋葱服务访问或托管构造独立的中继快照。普通浏览只按需取少数节点，
// 建立服务目录环则需要共识中的 HSDir 身份，不能只看之前选中过的几跳。
func (c *Client) HostingRelays(ctx context.Context) ([]*Relay, error) {
	c.mu.Lock()
	if c.hostingGate == nil {
		c.hostingGate = make(chan struct{}, 1)
	}
	gate := c.hostingGate
	c.mu.Unlock()
	// 多个服务同时上线时，后来的任务先复用已下载的文档。
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	doc := c.VerifiedMicroConsensus()
	if doc == "" {
		return nil, fmt.Errorf("洋葱服务缺少已验签共识")
	}
	all, err := c.parseConsensus(strings.NewReader(doc))
	if err != nil {
		return nil, err
	}
	relays := make([]*Relay, 0, len(all))
	var dirs []*Relay
	for _, r := range all {
		if !r.IsRunning() || !r.IsValid() {
			continue
		}
		relays = append(relays, r)
		if r.HasFlag("HSDir") {
			dirs = append(dirs, r)
		}
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("共识中没有可用的洋葱服务目录")
	}
	if err := c.FetchMicrodescriptorsFor(ctx, dirs); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, r := range dirs {
		if !r.HasExtendKeys() {
			return nil, fmt.Errorf("服务目录环缺少已验证的中继身份")
		}
	}
	if doc != c.VerifiedMicroConsensus() {
		return nil, fmt.Errorf("补齐洋葱服务目录期间共识已更新，请重试")
	}
	return relays, nil
}
