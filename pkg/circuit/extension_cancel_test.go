package circuit

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/opd-ai/go-tor/pkg/cell"
)

// 让建路协程确实阻塞在接收操作上，再取消；虚拟时钟不得推进到旧的一秒轮询点。
func TestExtended2Cancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCircuit(1)
		defer c.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := NewExtension(c, nil).receiveExtended2(ctx)
			done <- err
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal("未保留取消原因", err)
			}
		default:
			t.Fatal("建路取消后仍在等待 EXTENDED2")
		}
	})
}

func TestExtended2Deadline(t *testing.T) {
	for _, limit := range []time.Duration{50 * time.Millisecond, time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			c := NewCircuit(1)
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			c.relayReceiveChan <- &cell.RelayCell{Command: cell.RelayDrop}
			start := time.Now()
			_, err := NewExtension(c, nil).receiveExtended2(ctx)
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != min(limit, 30*time.Second) {
				t.Fatalf("等待时间 %v，未遵循调用方和建路超时的较小值 %v", time.Since(start), err)
			}
		})
	}
}
