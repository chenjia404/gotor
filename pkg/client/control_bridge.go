package client

import (
	"fmt"

	"github.com/opd-ai/go-tor/pkg/control"
)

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
