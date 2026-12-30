package stream

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/logger"
)

func TestNewStream(t *testing.T) {
	log := logger.NewDefault()
	stream := NewStream(1, 100, "example.com", 80, log)

	if stream.ID != 1 {
		t.Errorf("Expected stream ID 1, got %d", stream.ID)
	}
	if stream.CircuitID != 100 {
		t.Errorf("Expected circuit ID 100, got %d", stream.CircuitID)
	}
	if stream.Target != "example.com" {
		t.Errorf("Expected target example.com, got %s", stream.Target)
	}
	if stream.Port != 80 {
		t.Errorf("Expected port 80, got %d", stream.Port)
	}
	if stream.State != StateNew {
		t.Errorf("Expected state NEW, got %s", stream.State)
	}
}

func TestStreamStateTransitions(t *testing.T) {
	log := logger.NewDefault()
	stream := NewStream(1, 100, "example.com", 80, log)

	states := []State{StateConnecting, StateConnected, StateClosed}
	for _, state := range states {
		stream.SetState(state)
		if stream.GetState() != state {
			t.Errorf("Expected state %s, got %s", state, stream.GetState())
		}
	}
}

func TestStreamSendReceive(t *testing.T) {
	log := logger.NewDefault()
	stream := NewStream(1, 100, "example.com", 80, log)
	stream.SetState(StateConnected)

	testData := []byte("Hello, Tor!")

	// Test send
	if err := stream.Send(testData); err != nil {
		t.Fatalf("Failed to send data: %v", err)
	}

	// Test receive from send queue (simulating circuit layer)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	data, err := stream.SendData(ctx)
	if err != nil {
		t.Fatalf("Failed to receive from send queue: %v", err)
	}

	if string(data) != string(testData) {
		t.Errorf("Expected data %s, got %s", testData, data)
	}
}

func TestStreamReceiveData(t *testing.T) {
	log := logger.NewDefault()
	stream := NewStream(1, 100, "example.com", 80, log)
	stream.SetState(StateConnected)

	testData := []byte("Data from circuit")

	// Simulate circuit layer delivering data
	if err := stream.ReceiveData(testData); err != nil {
		t.Fatalf("Failed to deliver data: %v", err)
	}

	// Application receives data
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	data, err := stream.Receive(ctx)
	if err != nil {
		t.Fatalf("Failed to receive data: %v", err)
	}

	if string(data) != string(testData) {
		t.Errorf("Expected data %s, got %s", testData, data)
	}
}

func TestStreamSendBeforeConnected(t *testing.T) {
	log := logger.NewDefault()
	stream := NewStream(1, 100, "example.com", 80, log)

	// Try to send before connected
	err := stream.Send([]byte("data"))
	if err == nil {
		t.Error("Expected error when sending on non-connected stream")
	}
}

func TestStreamClose(t *testing.T) {
	log := logger.NewDefault()
	stream := NewStream(1, 100, "example.com", 80, log)
	stream.SetState(StateConnected)

	// Close stream
	if err := stream.Close(); err != nil {
		t.Fatalf("Failed to close stream: %v", err)
	}

	if stream.GetState() != StateClosed {
		t.Errorf("Expected state CLOSED, got %s", stream.GetState())
	}

	// Try to receive after close
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err := stream.Receive(ctx)
	if err != io.EOF {
		t.Errorf("Expected EOF after close, got %v", err)
	}
}

func TestNewManager(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	if mgr == nil {
		t.Fatal("Expected manager to be created")
	}

	if mgr.Count() != 0 {
		t.Errorf("Expected 0 streams, got %d", mgr.Count())
	}
}

func TestManagerCreateStream(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	stream, err := mgr.CreateStream(100, "example.com", 80)
	if err != nil {
		t.Fatalf("Failed to create stream: %v", err)
	}

	if stream.ID == 0 {
		t.Error("Expected non-zero stream ID")
	}

	if mgr.Count() != 1 {
		t.Errorf("Expected 1 stream, got %d", mgr.Count())
	}
}

func TestManagerCreateStreamWithID(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	if _, err := mgr.CreateStreamWithID(0, 100, "example.com", 80); err == nil {
		t.Fatal("stream ID 0 must be rejected")
	}

	stream, err := mgr.CreateStreamWithID(7, 100, "example.com", 80)
	if err != nil {
		t.Fatalf("CreateStreamWithID: %v", err)
	}
	if stream.ID != 7 {
		t.Fatalf("ID = %d, want 7", stream.ID)
	}

	if _, err := mgr.CreateStreamWithID(7, 100, "other.com", 443); err == nil {
		t.Fatal("duplicate stream ID on same circuit must be rejected")
	}

	// 不同电路可复用同一 StreamID（Tor 语义）
	other, err := mgr.CreateStreamWithID(7, 200, "other.com", 443)
	if err != nil {
		t.Fatalf("same stream ID on different circuit: %v", err)
	}
	if other.CircuitID != 200 || other.ID != 7 {
		t.Fatalf("got circuit=%d id=%d", other.CircuitID, other.ID)
	}
	if mgr.Count() != 2 {
		t.Fatalf("Count=%d want 2", mgr.Count())
	}
}

func TestManagerGetStream(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	stream1, err := mgr.CreateStream(100, "example.com", 80)
	if err != nil {
		t.Fatalf("Failed to create stream: %v", err)
	}

	stream2, err := mgr.GetStream(100, stream1.ID)
	if err != nil {
		t.Fatalf("Failed to get stream: %v", err)
	}

	if stream1.ID != stream2.ID {
		t.Errorf("Expected same stream, got IDs %d and %d", stream1.ID, stream2.ID)
	}
}

func TestManagerGetNonExistentStream(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	_, err := mgr.GetStream(100, 999)
	if err == nil {
		t.Error("Expected error when getting non-existent stream")
	}
}

func TestManagerRemoveStream(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	stream, err := mgr.CreateStream(100, "example.com", 80)
	if err != nil {
		t.Fatalf("Failed to create stream: %v", err)
	}

	if err := mgr.RemoveStream(100, stream.ID); err != nil {
		t.Fatalf("Failed to remove stream: %v", err)
	}

	if mgr.Count() != 0 {
		t.Errorf("Expected 0 streams after removal, got %d", mgr.Count())
	}
}

func TestManagerGetStreamsForCircuit(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	// Create streams on different circuits
	mgr.CreateStream(100, "example1.com", 80)
	mgr.CreateStream(100, "example2.com", 443)
	mgr.CreateStream(200, "example3.com", 80)

	streams := mgr.GetStreamsForCircuit(100)
	if len(streams) != 2 {
		t.Errorf("Expected 2 streams on circuit 100, got %d", len(streams))
	}

	streams = mgr.GetStreamsForCircuit(200)
	if len(streams) != 1 {
		t.Errorf("Expected 1 stream on circuit 200, got %d", len(streams))
	}
}

func TestManagerClose(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	// Create some streams
	mgr.CreateStream(100, "example1.com", 80)
	mgr.CreateStream(100, "example2.com", 443)

	// Close manager
	if err := mgr.Close(); err != nil {
		t.Fatalf("Failed to close manager: %v", err)
	}

	// Should not be able to create streams after close
	_, err := mgr.CreateStream(100, "example3.com", 80)
	if err == nil {
		t.Error("Expected error when creating stream after manager closed")
	}
}

func TestManagerConcurrentOperations(t *testing.T) {
	log := logger.NewDefault()
	mgr := NewManager(log)

	// Create streams concurrently
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(n int) {
			_, err := mgr.CreateStream(uint32(n%3), "example.com", 80)
			if err != nil {
				t.Errorf("Failed to create stream: %v", err)
			}
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}

	if mgr.Count() != 10 {
		t.Errorf("Expected 10 streams, got %d", mgr.Count())
	}
}

func TestControlStreamCloseOnce(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	a, err := m.CreateStreamWithID(1, 10, "example.org", 443)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.CreateStreamWithID(1, 11, "example.org", 443)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ControlledSnapshots()) != 0 {
		t.Fatal("尚未就绪的连接不应可见")
	}
	var wins atomic.Int32
	m.BindControl(a, func() {
		if reason, ok := a.ControlCloseReason(); !ok || reason != 6 {
			t.Error("没有保留关闭原因")
		}
		if err := m.RemoveStream(10, 1); err != nil {
			t.Error(err)
		}
	})
	m.BindControl(b, func() { t.Error("误关其他电路上的流") })
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if m.CloseByControlID(a.ControlID, 6) {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	left := m.ControlledSnapshots()
	if wins.Load() != 1 || len(left) != 1 || left[0].ControlID != b.ControlID || m.CloseByControlID(a.ControlID, 6) {
		t.Fatal("指定流必须恰好关闭一次，不能影响其他流")
	}
}

func TestControlStreamIDs(t *testing.T) {
	seen := map[uint32]bool{}
	for range 2 {
		m := NewManager(nil)
		for _, cid := range []uint32{10, 11} {
			s, err := m.CreateStreamWithID(1, cid, "example.org", 443)
			if err != nil || s.ID != 1 || s.ControlID == 0 || seen[s.ControlID] {
				t.Fatal("跨电路或重启后流编号冲突", err)
			}
			seen[s.ControlID] = true
		}
		snaps := m.ListSnapshots()
		if len(snaps) != 2 || snaps[0].ControlID == snaps[1].ControlID || !seen[snaps[0].ControlID] || !seen[snaps[1].ControlID] {
			t.Fatal("状态快照使用了错误的编号")
		}
		if err := m.RemoveStream(10, 1); err != nil || len(m.byControl) != 1 {
			t.Fatal("未移除控制口编号", err)
		}
		if err := m.Close(); err != nil || len(m.byControl) != 0 {
			t.Fatal("管理器关闭后仍有流", err)
		}
	}
}

func TestListSnapshotsSkipsClosed(t *testing.T) {
	mgr := NewManager(logger.NewDefault())
	a, err := mgr.CreateStreamWithID(1, 10, "example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	b, err := mgr.CreateStreamWithID(2, 10, "example.net", 443)
	if err != nil {
		t.Fatal(err)
	}
	a.SetState(StateConnected)
	b.SetState(StateClosed)
	got := mgr.ListSnapshots()
	if len(got) != 1 || got[0].ID != 1 || got[0].State != StateConnected {
		t.Fatalf("%+v", got)
	}
}

func TestStateString(t *testing.T) {
	tests := []struct {
		state    State
		expected string
	}{
		{StateNew, "NEW"},
		{StateConnecting, "CONNECTING"},
		{StateConnected, "CONNECTED"},
		{StateClosed, "CLOSED"},
		{StateFailed, "FAILED"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if tt.state.String() != tt.expected {
				t.Errorf("Expected %s, got %s", tt.expected, tt.state.String())
			}
		})
	}
}
