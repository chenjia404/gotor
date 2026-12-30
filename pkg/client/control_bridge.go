package client

import (
	"fmt"
	"slices"

	"github.com/opd-ai/go-tor/pkg/cell"
	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/control"
)

func (a *clientStatsAdapter) CloseControlCircuit(id uint32, ifUnused bool) bool {
	c := a.client.activeClient()
	if c.circuitMgr == nil {
		return false
	}
	closed, known := c.circuitMgr.CloseControlCircuit(id, ifUnused)
	if len(closed) == 0 {
		return known
	}
	// 即便应用侧阻塞于读写，也要唤醒被强制拆除的电路上的所有代理连接。
	if !ifUnused {
		for _, sn := range c.socksServer.ListStreamSnapshots() {
			for _, leg := range closed {
				if sn.CircuitID == leg.ID {
					c.socksServer.CloseControlStream(sn.ControlID, cell.EndReasonDestroy)
				}
			}
		}
	}
	if c.circuitPool != nil {
		c.circuitPool.DiscardClosed()
	}
	c.circuitsMu.Lock()
	c.circuits = slices.DeleteFunc(c.circuits, func(item *circuit.Circuit) bool {
		return slices.Contains(closed, item)
	})
	c.metrics.ActiveCircuits.Set(int64(len(c.circuits)))
	c.circuitsMu.Unlock()
	for _, leg := range closed {
		_, flags, purpose := controlCircuitMeta(circuit.StateClosed, leg.GetHops())
		c.PublishEvent(&control.CircuitEvent{CircuitID: leg.ID, Status: "CLOSED", BuildFlags: flags, Purpose: purpose, TimeCreated: leg.CreatedAt, Reason: "REQUESTED"})
	}
	return true
}

func (a *clientStatsAdapter) CloseControlStream(id uint32, reason byte) bool {
	return a.client.activeClient().socksServer.CloseControlStream(id, reason)
}

func (b *controlEventBridge) PublishStreamClosed(id, cid uint32, target string, reason byte) {
	if b == nil || b.dispatcher == nil {
		return
	}
	names := [...]string{"", "MISC", "RESOLVEFAILED", "CONNECTREFUSED", "EXITPOLICY", "DESTROY", "DONE", "TIMEOUT", "NOROUTE", "HIBERNATING", "INTERNAL", "RESOURCELIMIT", "CONNRESET", "TORPROTOCOL", "NOTDIRECTORY"}
	label := fmt.Sprintf("UNKNOWN_%d", reason)
	if reason > 0 && int(reason) < len(names) {
		label = names[reason]
	}
	b.dispatcher.Dispatch(&control.StreamEvent{StreamID: id, CircuitID: cid, Status: "CLOSED", Target: target, Reason: label})
}

// controlEventBridge 把 SOCKS 流事件桥接到 Control EventDispatcher。
type controlEventBridge struct {
	dispatcher *control.EventDispatcher
}

func (b *controlEventBridge) PublishStream(streamID, circuitID uint32, status, target string) {
	if b == nil || b.dispatcher == nil {
		return
	}
	b.dispatcher.Dispatch(&control.StreamEvent{
		StreamID:  streamID,
		Status:    status,
		CircuitID: circuitID,
		Target:    target,
	})
}

func (b *controlEventBridge) PublishNotice(msg string) {
	if b == nil || b.dispatcher == nil {
		return
	}
	b.dispatcher.Dispatch(&control.NoticeEvent{Message: msg})
}
