package circuit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/cell"
)

func TestRelayQueueConcurrentClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for i := range 100 {
		c := NewCircuit(uint32(i + 1))
		for range cap(c.relayReceiveChan) {
			if err := c.enqueueRelayCell(&cell.RelayCell{}); err != nil {
				t.Fatal(err)
			}
		}
		var workers sync.WaitGroup
		start := make(chan struct{})
		workers.Go(func() { <-start; _ = c.enqueueRelayCell(&cell.RelayCell{}) })
		workers.Go(func() { <-start; _, _ = c.ReceiveRelayCell(ctx) })
		workers.Go(func() { <-start; c.Close() })
		close(start)
		workers.Wait()
		if err := c.enqueueRelayCell(&cell.RelayCell{}); err == nil {
			t.Fatal("已关闭的电路接受了信元")
		}
		if _, err := c.ReceiveRelayCell(ctx); err == nil || ctx.Err() != nil {
			t.Fatal("关闭后读取应立即失败")
		}
	}
}
