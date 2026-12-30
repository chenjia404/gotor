package client

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/config"
	"github.com/opd-ai/go-tor/pkg/control"
)

// 控制口、目录锁、PID 和地址映射归宿主所有。每次启用网络都创建独立实例，
// 禁用时等旧实例完全停止，避免下一次启用复用旧电路或已取消的上下文。
type networkController struct {
	host    *Client
	ctx     context.Context
	op      sync.Mutex
	cfgMu   sync.RWMutex
	closed  bool
	current atomic.Pointer[networkInstance]
}

type networkInstance struct {
	client  *Client
	done    chan struct{}
	started atomic.Bool
}

// StartControlled 供配置控制端口的客户端命令行使用。库的 Start 保留同步建路行为。
func (c *Client) StartControlled(ctx context.Context) error {
	if !c.config.ControlEnabled() || (c.config.ORPort != 0 && !c.config.ClientOnly) {
		return fmt.Errorf("动态网络控制要求启用控制口并使用客户端模式")
	}
	c.controller = &networkController{host: c}
	return c.Start(ctx)
}

func (c *Client) eventServer() *control.Server {
	if c.owner != nil {
		return c.owner.controlServer
	}
	return c.controlServer
}

func (c *Client) activeClient() *Client {
	if c.controller != nil {
		if n := c.controller.current.Load(); n != nil && n.started.Load() {
			return n.client
		}
	}
	return c
}

func (s *networkController) start(ctx context.Context) error {
	s.ctx = ctx
	if err := s.host.prepareOfflineOnionIdentities(); err != nil {
		return err
	}
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.host.controlServer.Start(); err != nil {
		return fmt.Errorf("启动控制口失败: %w", err)
	}
	if !s.host.config.DisableNetwork {
		return s.enableLocked()
	}
	return nil
}

func (s *networkController) close() {
	s.op.Lock()
	defer s.op.Unlock()
	s.closed = true
	s.disableLocked()
}

func (s *networkController) setDisabled(disabled bool) error {
	s.op.Lock()
	defer s.op.Unlock()
	if s.closed || s.ctx.Err() != nil {
		return fmt.Errorf("客户端正在退出")
	}
	if disabled {
		s.disableLocked()
		return nil
	}
	return s.enableLocked()
}

func (s *networkController) disableLocked() {
	if n := s.current.Swap(nil); n != nil {
		n.client.cancel()
		<-n.done
	}
	s.host.controlServer.ResetBootstrap()
}

func (s *networkController) enableLocked() error {
	if s.current.Load() != nil {
		return nil
	}
	cfg := s.host.config.Clone()
	if cfg.UseBridges {
		return fmt.Errorf("尚未接通网桥传输，禁止回退为直连")
	}
	cfg.DisableNetwork = false
	child, err := newClient(cfg, s.host.logger, s.host)
	if err != nil {
		return err
	}
	child.pidFile = ""
	ctx := child.mergeContexts(s.ctx, child.ctx)
	if cfg.SocksEnabled() {
		if err := child.socksServer.Start(ctx); err != nil {
			_ = child.Stop()
			return fmt.Errorf("启动 SOCKS5 监听失败: %w", err)
		}
	}
	n := &networkInstance{client: child, done: make(chan struct{})}
	s.host.controlServer.ResetBootstrap()
	s.current.Store(n)
	go n.run(ctx)
	return nil
}

func (n *networkInstance) run(ctx context.Context) {
	defer close(n.done)
	c := n.client
	defer c.owner.controller.current.CompareAndSwap(n, nil)
	defer c.Stop()
	if err := c.startServices(ctx); err != nil {
		if ctx.Err() == nil {
			c.logger.Error("受控客户端启动失败", "error", err)
			c.eventServer().BootstrapFailed()
		}
		return
	}
	n.started.Store(true)
	// 预建池在后台工作。只有确实存在开放的通用电路才能宣告完成。
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if c.hasOpenCircuit() {
			c.eventServer().BootstrapDone()
			c.eventServer().SetOnionHost(ctx, c.hostEphemeralOnion)
			defer c.eventServer().SetOnionHost(nil, nil)
			<-ctx.Done()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Client) hasOpenCircuit() bool {
	c.circuitsMu.RLock()
	defer c.circuitsMu.RUnlock()
	for _, circ := range c.circuits {
		if circ != nil && circ.GetState() == circuit.StateOpen {
			return true
		}
	}
	return false
}

func (c *Client) loadInitialConsensus(ctx context.Context) error {
	if c.owner != nil {
		c.eventServer().BootstrapRequesting()
	}
	for delay := time.Second; ; delay = min(60*time.Second, delay*2) {
		err := c.pathSelector.UpdateConsensus(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			if c.owner != nil {
				c.eventServer().BootstrapDirectoryReady()
			}
			return nil
		}
		if c.owner == nil {
			return fmt.Errorf("failed to update consensus: %w", err)
		}
		c.logger.Warn("初始共识不可用，稍后重试", "delay", delay, "error", err)
		c.eventServer().BootstrapRetry()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (s *networkController) stats() Stats {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	base := s.host.localStats()
	n := s.current.Load()
	if n != nil && n.started.Load() {
		stats := n.client.localStats()
		stats.ControlPort, stats.ControlListener = base.ControlPort, base.ControlListener
		return stats
	}
	// 初始化期间只有控制口和已绑定的 SOCKS 可报告，不读取正在变更的建路字段。
	base.SocksPort = 0
	base.SocksListener, base.DNSListener, base.HTTPTunnelListener = "", "", ""
	if n != nil {
		if a := n.client.socksServer.BoundAddr(); a != nil {
			base.SocksListener = a.String()
			base.SocksPort = n.client.config.SocksPort
			if n.client.config.SocksPortAuto {
				base.SocksPort = a.(*net.TCPAddr).Port
			}
		}
	}
	cfg := *s.host.config
	cfg.DisableNetwork = n == nil
	base.ConfigText = config.DumpConfig(&cfg, "short")
	return base
}
