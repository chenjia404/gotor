// Package onion — 电路构建 / cell 发送适配器（对接 pkg/circuit）。
package onion

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/opd-ai/go-tor/pkg/cell"
	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/logger"
	"github.com/opd-ai/go-tor/pkg/path"
)

// CircuitAdapter 实现 CircuitBuilder + CellSender，用 3-hop（或 vanguards 四跳）到达目标 OR。
type CircuitAdapter struct {
	builder   *circuit.Builder
	manager   *circuit.Manager
	relays    []*directory.Relay
	logger    *logger.Logger
	mu        sync.RWMutex
	circs     map[uint32]*circuit.Circuit
	vanguards *path.VanguardSet
	guards    *path.GuardManager
	keys      PathMicrodescLoader
}

// NewCircuitAdapter 创建适配器。
func NewCircuitAdapter(builder *circuit.Builder, manager *circuit.Manager, relays []*directory.Relay, log *logger.Logger) *CircuitAdapter {
	if log == nil {
		log = logger.NewDefault()
	}
	return &CircuitAdapter{
		builder: builder,
		manager: manager,
		relays:  relays,
		logger:  log.Component("onion-circ"),
		circs:   make(map[uint32]*circuit.Circuit),
	}
}

// SetVanguards 注入客户端 vanguards（nil 则 HS 选路退回随机中间跳）。
func (a *CircuitAdapter) SetVanguards(v *path.VanguardSet, gm *path.GuardManager) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.vanguards = v
	a.guards = gm
	a.mu.Unlock()
}

// SetMicrodescLoader 在建路前拉取路径 hop 的 microdesc。
func (a *CircuitAdapter) SetMicrodescLoader(l PathMicrodescLoader) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.keys = l
	a.mu.Unlock()
}

// SetRelays 更新共识节点池。
func (a *CircuitAdapter) SetRelays(relays []*directory.Relay) {
	a.mu.Lock()
	a.relays = relays
	a.mu.Unlock()
}

// BuildCircuitToRelay 建 Guard→Middle[→L3]→relay。
func (a *CircuitAdapter) BuildCircuitToRelay(ctx context.Context, target *HSDirectory, timeout time.Duration) (uint32, error) {
	if a == nil || a.builder == nil {
		return 0, fmt.Errorf("circuit adapter not configured")
	}
	exit := a.resolveTarget(target)
	// 介绍点不一定也是 HSDir。共识中只有摘要时，建路前先补齐对应微描述符。
	if exit != nil && !exit.HasExtendKeys() && exit.MicrodescDigest != "" {
		a.mu.RLock()
		keys := a.keys
		a.mu.RUnlock()
		if keys != nil {
			if err := keys.FetchMicrodescriptorsFor(ctx, []*directory.Relay{exit}); err != nil {
				return 0, fmt.Errorf("补齐会合或介绍点资料失败: %w", err)
			}
		}
	}
	if exit == nil || !exit.HasExtendKeys() {
		return 0, fmt.Errorf("target relay missing extend keys")
	}
	p, err := a.pickPath(exit)
	if err != nil {
		return 0, err
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	var circ *circuit.Circuit
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			p, err = a.pickPath(exit)
			if err != nil {
				return 0, err
			}
		}
		a.mu.RLock()
		keys := a.keys
		a.mu.RUnlock()
		if err := ensurePathKeys(ctx, keys, p); err != nil {
			last = fmt.Errorf("microdescriptors for onion path: %w", err)
			a.logger.Debug("path microdescriptors failed", "attempt", attempt+1, "error", last)
			continue
		}
		circ, last = a.builder.BuildCircuit(ctx, p, timeout)
		if last == nil {
			break
		}
		a.logger.Debug("path build failed", "attempt", attempt+1, "error", last)
	}
	if circ == nil {
		return 0, fmt.Errorf("build circuit to %s: %w", exit.Nickname, last)
	}
	a.mu.Lock()
	a.circs[circ.ID] = circ
	a.mu.Unlock()
	return circ.ID, nil
}

func (a *CircuitAdapter) resolveTarget(h *HSDirectory) *directory.Relay {
	if h == nil {
		return nil
	}
	if h.Relay != nil && h.Relay.HasExtendKeys() {
		return h.Relay
	}
	a.mu.RLock()
	relays := a.relays
	a.mu.RUnlock()
	for _, r := range relays {
		if r == nil {
			continue
		}
		fp := r.GetFingerprintHex()
		if h.Fingerprint != "" && (fp == h.Fingerprint || r.Fingerprint == h.Fingerprint) {
			return r
		}
		if h.Address != "" && r.Address == h.Address && (h.ORPort == 0 || r.ORPort == h.ORPort) {
			return r
		}
	}
	return nil
}

func (a *CircuitAdapter) pickPath(exit *directory.Relay) (*path.Path, error) {
	a.mu.RLock()
	relays := a.relays
	v := a.vanguards
	gm := a.guards
	a.mu.RUnlock()
	return selectOnionPath(v, gm, relays, exit)
}

func (a *CircuitAdapter) lookup(circuitID uint32) *circuit.Circuit {
	a.mu.RLock()
	c := a.circs[circuitID]
	a.mu.RUnlock()
	if c != nil {
		return c
	}
	if a.manager != nil {
		if c, err := a.manager.GetCircuit(circuitID); err == nil {
			return c
		}
	}
	return nil
}

// SendRelayCell 在已建电路上发送 relay cell。
func (a *CircuitAdapter) SendRelayCell(ctx context.Context, circuitID uint32, command uint8, data []byte) error {
	circ := a.lookup(circuitID)
	if circ == nil {
		return fmt.Errorf("circuit %d not found", circuitID)
	}
	rc, err := cell.NewRelayCell(0, command, data)
	if err != nil {
		return err
	}
	return circ.SendRelayCell(rc)
}

// ReceiveRelayCellCommand 等待指定命令的 relay cell，返回其 Data。
func (a *CircuitAdapter) ReceiveRelayCellCommand(ctx context.Context, circuitID uint32, wantCmd byte, timeout time.Duration) ([]byte, error) {
	circ := a.lookup(circuitID)
	if circ == nil {
		return nil, fmt.Errorf("circuit %d not found", circuitID)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	for {
		rc, err := circ.ReceiveRelayCell(ctx)
		if err != nil {
			return nil, err
		}
		a.logger.Debug("relay cell",
			"circuit_id", circuitID,
			"cmd", rc.Command,
			"len", len(rc.Data),
			"want", wantCmd)
		if rc.Command == wantCmd {
			return rc.Data, nil
		}
		// 跳过 padding / SENDME 等
		if rc.Command == cell.RelayDrop || rc.Command == cell.RelaySendme ||
			rc.Command == cell.RelayPaddingNegotiate || rc.Command == cell.RelayPaddingNegotiated {
			continue
		}
		// 其他命令也记录后继续等（避免误吞 RENDEZVOUS2）
		a.logger.Debug("skipping unexpected relay cmd while waiting",
			"got", rc.Command, "want", wantCmd, "len", len(rc.Data))
	}
}

// ReceiveRelayCell 等待指定电路上的下一则 relay cell 载荷（任意命令）。
func (a *CircuitAdapter) ReceiveRelayCell(ctx context.Context, circuitID uint32, timeout time.Duration) ([]byte, error) {
	circ := a.lookup(circuitID)
	if circ == nil {
		return nil, fmt.Errorf("circuit %d not found", circuitID)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	rc, err := circ.ReceiveRelayCell(ctx)
	if err != nil {
		return nil, err
	}
	return rc.Data, nil
}

// InstallHSHop 在会合电路末尾安装 hs-ntor 派生的加密层。
func (a *CircuitAdapter) InstallHSHop(circuitID uint32, keyMaterial []byte) error {
	circ := a.lookup(circuitID)
	if circ == nil {
		return fmt.Errorf("circuit %d not found", circuitID)
	}
	hop, err := circuit.NewHopFromHSKeyMaterial(keyMaterial)
	if err != nil {
		return err
	}
	if err := circ.AddHSHop(hop); err != nil {
		return fmt.Errorf("add HS hop: %w", err)
	}
	a.logger.Info("Installed HS rendezvous crypto hop", "circuit_id", circuitID)
	return nil
}

// GetCircuit 返回本地缓存的电路。
func (a *CircuitAdapter) GetCircuit(id uint32) *circuit.Circuit {
	return a.lookup(id)
}

// ReleaseSessionCircuits 在独立拨号结束后释放介绍点和未完成的会合电路。
// 成功时保留交给应用的电路，传入 0 则全部释放。不要用于多个拨号共享的适配器。
func (c *Client) ReleaseSessionCircuits(keep uint32) {
	a, ok := c.circuitBuilder.(*CircuitAdapter)
	if !ok {
		return
	}
	a.mu.Lock()
	circs := a.circs
	a.circs = make(map[uint32]*circuit.Circuit)
	a.mu.Unlock()
	for id, circ := range circs {
		if id == keep {
			continue
		}
		if a.manager != nil {
			if current, err := a.manager.GetCircuit(id); err == nil && current == circ {
				_ = a.manager.CloseCircuit(id)
				continue
			}
		}
		circ.Close()
	}
}
