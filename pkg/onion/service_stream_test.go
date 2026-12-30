// Package onion - Stream Handling Tests
package onion

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/cell"
	"github.com/opd-ai/go-tor/pkg/logger"
)

type limitedTestCircuit struct {
	*mockCircuit
	closed bool
}

func (c *limitedTestCircuit) Close() { c.closed = true }

type smallPayloadCircuit struct{ *mockCircuit }

func (*smallPayloadCircuit) RelayDataMax() int { return 488 }

func (c *smallPayloadCircuit) SendRelayCell(msg *cell.RelayCell) error {
	// 保存每次发送时的字节，避免后续读取复用缓冲区。
	copyMsg := *msg
	copyMsg.Data = bytes.Clone(msg.Data)
	return c.mockCircuit.SendRelayCell(&copyMsg)
}

func TestRendezvousStreamPayload(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = ln.SetDeadline(deadline)
	svc, err := NewService(&ServiceConfig{Ports: map[int]string{443: ln.Addr().String()}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.cancel()
	sm := svc.streamManager
	defer sm.CloseAll()
	c := &smallPayloadCircuit{newMockCircuit(1)}
	if err := sm.HandleRelayBegin(c.id, 7, []byte("ignored.invalid:443\x00\xff\xff\xff\xff"), c); err != nil {
		t.Fatal(err)
	}
	if msg := c.getSentCell(0); msg == nil || msg.Command != cell.RelayConnected || msg.Length != 0 || len(msg.Data) != 0 {
		t.Fatal("会合流 CONNECTED 应为空载荷")
	}
	backend, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	_ = backend.SetDeadline(deadline)
	want := bytes.Repeat([]byte("abcdefg"), 1000)
	if _, err := backend.Write(want); err != nil {
		t.Fatal(err)
	}
	_ = backend.Close()
	for sm.GetActiveStreamCount() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("未收到结束信元")
		}
		time.Sleep(time.Millisecond)
	}
	msgs := c.snapshotSent()
	if len(msgs) < 3 || msgs[len(msgs)-1].Command != cell.RelayEnd {
		t.Fatal("未完成数据转发")
	}
	var got []byte
	for _, msg := range msgs[1 : len(msgs)-1] {
		if msg.StreamID != 7 || msg.Command != cell.RelayData || len(msg.Data) > 488 || len(msg.Data) == 0 {
			t.Fatal("分片不符合会合电路格式")
		}
		got = append(got, msg.Data...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("分片后数据发生变化")
	}
}

func TestRendezvousStreamLimit(t *testing.T) {
	for _, closeCircuit := range []bool{false, true} {
		t.Run(fmt.Sprintf("关闭电路=%t", closeCircuit), func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			svc, err := NewService(&ServiceConfig{Ports: map[int]string{80: ln.Addr().String()}, MaxStreams: 1, MaxStreamsCloseCircuit: closeCircuit}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer svc.cancel()
			sm := svc.streamManager
			defer sm.CloseAll()
			a := &limitedTestCircuit{mockCircuit: newMockCircuit(1)}
			b := &limitedTestCircuit{mockCircuit: newMockCircuit(2)}
			begin := func(c *limitedTestCircuit, id uint16) {
				t.Helper()
				if err := sm.HandleRelayBegin(c.id, id, []byte(":80\x00"), c); err != nil {
					t.Fatal(err)
				}
			}
			begin(a, 1)
			begin(b, 1)
			begin(a, 2)
			if a.sentCount() != 1 || b.sentCount() != 1 || a.closed != closeCircuit || b.closed {
				t.Fatal("流上限未按电路单独执行")
			}
			if closeCircuit {
				if sm.GetActiveStreamCount() != 1 {
					t.Fatal("超限电路没有释放后端")
				}
			} else {
				if sm.GetActiveStreamCount() != 2 {
					t.Fatal("超限请求影响了已有流")
				}
				if err := sm.HandleCircuitEnd(a.id, 1); err != nil {
					t.Fatal(err)
				}
				begin(a, 3)
				if a.sentCount() != 2 || sm.GetActiveStreamCount() != 2 {
					t.Fatal("流结束后没有释放名额")
				}
			}
		})
	}
}

func TestRendezvousStreamLimitConcurrent(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	svc, err := NewService(&ServiceConfig{
		Ports:      map[int]string{80: ln.Addr().String(), 81: "127.0.0.1:65536"},
		MaxStreams: 3,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.cancel()
	sm := svc.streamManager
	defer sm.CloseAll()
	c := newMockCircuit(1)
	if err := sm.HandleRelayBegin(c.id, 51, []byte(":81\x00"), c); err != nil {
		t.Fatal(err)
	}
	if end := c.getSentCell(0); end == nil || end.Command != cell.RelayEnd || len(end.Data) != 1 || end.Data[0] != cell.EndReasonDone {
		t.Fatal("后端拨号失败时未结束流")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for id := uint16(1); id <= 50; id++ {
		wg.Go(func() {
			<-start
			if err := sm.HandleRelayBegin(c.id, id, []byte(":80\x00"), c); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if sm.GetActiveStreamCount() != 3 || c.sentCount() != 4 {
		t.Fatal("拨号失败占用了名额，或并发连接突破了限制")
	}
	sm.CloseCircuit(c.id)
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if len(sm.inUse) != 0 || len(sm.pending) != 0 || len(sm.streams) != 0 {
		t.Fatal("关闭电路后仍有流或预留名额")
	}
}

func TestRendezvousStreamIsolation(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = listener.SetDeadline(deadline)
	svc, err := NewService(&ServiceConfig{PortTargets: map[int][]string{80: {listener.Addr().String()}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.cancel()
	sm := svc.streamManager
	defer sm.CloseAll()
	begin := func(c *mockCircuit) net.Conn {
		t.Helper()
		if err := sm.HandleRelayBegin(c.id, 1, []byte(":80\x00"), c); err != nil {
			t.Fatal(err)
		}
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(deadline)
		return conn
	}
	a, b := newMockCircuit(17), newMockCircuit(29)
	left, right := begin(a), begin(b)
	if sm.GetActiveStreamCount() != 2 {
		t.Fatal("相同编号覆盖了其他会合电路")
	}
	if sm.HandleRelayData(1, []byte("x")) == nil || sm.HandleRelayEnd(1) == nil {
		t.Fatal("旧接口误选了同号流")
	}
	if err := sm.HandleRelayBegin(a.id, 1, []byte(":80\x00"), a); err == nil {
		t.Fatal("同一电路允许覆盖已打开的流")
	}
	send := func(c *mockCircuit, conn net.Conn, msg string) {
		t.Helper()
		if err := sm.HandleCircuitData(c.id, 1, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
			t.Fatal("数据未发往对应电路的后端", err)
		}
	}
	send(a, left, "left")
	send(b, right, "right")
	sm.CloseCircuit(a.id)
	if _, err := left.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("电路关闭后后端仍保持连接", err)
	}
	if sm.GetActiveStreamCount() != 1 || sm.HandleCircuitData(a.id, 1, []byte("x")) == nil {
		t.Fatal("已结束电路的同号流仍可访问")
	}
	send(b, right, "alive")
	if err := right.Close(); err != nil {
		t.Fatal(err)
	}
	for sm.GetActiveStreamCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("后端退出后未清理会合流")
		}
		time.Sleep(time.Millisecond)
	}
	end := b.getSentCell(1)
	if end == nil || end.Command != cell.RelayEnd || end.StreamID != 1 || len(end.Data) != 1 || end.Data[0] != cell.EndReasonDone {
		t.Fatal("后端关闭未向对应电路返回正常结束信元")
	}
}

// mockCircuit implements CircuitInterface for testing
type mockCircuit struct {
	mu               sync.Mutex
	id               uint32
	sentCells        []*cell.RelayCell
	receiveCellsChan chan *cell.RelayCell
}

func newMockCircuit(id uint32) *mockCircuit {
	return &mockCircuit{
		id:               id,
		sentCells:        make([]*cell.RelayCell, 0),
		receiveCellsChan: make(chan *cell.RelayCell, 10),
	}
}

func (m *mockCircuit) SendRelayCell(relayCell *cell.RelayCell) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sentCells = append(m.sentCells, relayCell)
	return nil
}

func (m *mockCircuit) ReceiveRelayCell(ctx context.Context) (*cell.RelayCell, error) {
	select {
	case c := <-m.receiveCellsChan:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *mockCircuit) GetID() uint32 {
	return m.id
}

func (m *mockCircuit) getSentCell(index int) *cell.RelayCell {
	m.mu.Lock()
	defer m.mu.Unlock()
	if index < 0 || index >= len(m.sentCells) {
		return nil
	}
	return m.sentCells[index]
}

func (m *mockCircuit) sentCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sentCells)
}

func (m *mockCircuit) snapshotSent() []*cell.RelayCell {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*cell.RelayCell, len(m.sentCells))
	copy(out, m.sentCells)
	return out
}

func TestParseAddrPort(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantHost    string
		wantPort    int
		expectError bool
	}{
		{
			name:     "host and port",
			input:    "example.com:80",
			wantHost: "example.com",
			wantPort: 80,
		},
		{
			name:     "IP and port",
			input:    "127.0.0.1:8080",
			wantHost: "127.0.0.1",
			wantPort: 8080,
		},
		{
			name:     "IPv6 and port",
			input:    "[::1]:9050",
			wantHost: "::1",
			wantPort: 9050,
		},
		{
			name:     "host only",
			input:    "example.com",
			wantHost: "example.com",
			wantPort: 0,
		},
		{
			name:        "invalid port",
			input:       "example.com:99999",
			expectError: true,
		},
		{
			name:        "invalid port characters",
			input:       "example.com:abc",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, err := parseAddrPort(tt.input)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if host != tt.wantHost {
				t.Errorf("Host mismatch: got %q, want %q", host, tt.wantHost)
			}

			if port != tt.wantPort {
				t.Errorf("Port mismatch: got %d, want %d", port, tt.wantPort)
			}
		})
	}
}

func TestServiceStreamManager_HandleRelayBegin(t *testing.T) {
	log := logger.NewDefault()

	// Start a test TCP server on localhost
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	testServerAddr := listener.Addr().String()
	t.Logf("Test server listening on %s", testServerAddr)

	// Accept connections in background
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Echo server
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					c.Write(buf[:n])
				}
			}(conn)
		}
	}()

	// Create service with port mapping
	config := &ServiceConfig{
		Ports: map[int]string{
			80: testServerAddr,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	service := &Service{
		config: config,
		ctx:    ctx,
		logger: log,
	}

	streamManager := NewServiceStreamManager(service, log)
	circuit := newMockCircuit(1)

	// Test successful RELAY_BEGIN
	t.Run("successful begin", func(t *testing.T) {
		// Build RELAY_BEGIN payload: "example.com:80\x00"
		addrPort := "example.com:80"
		payload := append([]byte(addrPort), 0) // Add null terminator

		err := streamManager.HandleRelayBegin(circuit.id, 1, payload, circuit)
		if err != nil {
			t.Fatalf("HandleRelayBegin failed: %v", err)
		}

		// Verify RELAY_CONNECTED was sent
		if len(circuit.sentCells) != 1 {
			t.Fatalf("Expected 1 sent cell, got %d", len(circuit.sentCells))
		}

		connectedCell := circuit.getSentCell(0)
		if connectedCell.Command != cell.RelayConnected {
			t.Errorf("Expected RELAY_CONNECTED, got command %d", connectedCell.Command)
		}

		if connectedCell.StreamID != 1 {
			t.Errorf("Expected stream ID 1, got %d", connectedCell.StreamID)
		}

		// Verify stream was created
		if streamManager.GetActiveStreamCount() != 1 {
			t.Errorf("Expected 1 active stream, got %d", streamManager.GetActiveStreamCount())
		}
	})

	// Test RELAY_BEGIN with no null terminator
	t.Run("no null terminator", func(t *testing.T) {
		circuit2 := newMockCircuit(2)
		payload := []byte("example.com:80") // No null terminator

		err := streamManager.HandleRelayBegin(circuit2.id, 2, payload, circuit2)
		if err != nil {
			t.Logf("HandleRelayBegin returned error (expected): %v", err)
		}

		// Should send RELAY_END
		if len(circuit2.sentCells) != 1 {
			t.Fatalf("Expected 1 sent cell (RELAY_END), got %d", len(circuit2.sentCells))
		}

		endCell := circuit2.getSentCell(0)
		if endCell.Command != cell.RelayEnd {
			t.Errorf("Expected RELAY_END, got command %d", endCell.Command)
		}
	})

	// Test RELAY_BEGIN with unmapped port
	t.Run("unmapped port", func(t *testing.T) {
		circuit3 := newMockCircuit(3)
		payload := append([]byte("example.com:443"), 0) // Port 443 not in config

		err := streamManager.HandleRelayBegin(circuit3.id, 3, payload, circuit3)
		if err != nil {
			t.Logf("HandleRelayBegin returned error (expected): %v", err)
		}

		// 保留电路时，端口未映射和拨号失败对客户端的应答应当一致。
		if len(circuit3.sentCells) != 1 {
			t.Fatalf("Expected 1 sent cell (RELAY_END), got %d", len(circuit3.sentCells))
		}

		endCell := circuit3.getSentCell(0)
		if endCell.Command != cell.RelayEnd {
			t.Errorf("Expected RELAY_END, got command %d", endCell.Command)
		}

		if len(endCell.Data) != 1 || endCell.Data[0] != cell.EndReasonDone {
			t.Error("未映射端口应返回 DONE")
		}
	})
}

func TestServiceStreamManager_HandleRelayData(t *testing.T) {
	log := logger.NewDefault()

	// Start a test TCP server
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	testServerAddr := listener.Addr().String()
	receivedData := make(chan []byte, 1)

	// Accept and read from connection
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 1024)
		n, _ := conn.Read(buf)
		if n > 0 {
			receivedData <- buf[:n]
		}
	}()

	// Create service and stream manager
	config := &ServiceConfig{
		Ports: map[int]string{
			80: testServerAddr,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	service := &Service{
		config: config,
		ctx:    ctx,
		logger: log,
	}

	streamManager := NewServiceStreamManager(service, log)
	circuit := newMockCircuit(1)

	// Establish stream first
	payload := append([]byte("example.com:80"), 0)
	err = streamManager.HandleRelayBegin(circuit.id, 1, payload, circuit)
	if err != nil {
		t.Fatalf("HandleRelayBegin failed: %v", err)
	}

	// Wait a bit for connection to establish
	time.Sleep(100 * time.Millisecond)

	// Send data through stream
	testData := []byte("Hello, service!")
	err = streamManager.HandleRelayData(1, testData)
	if err != nil {
		t.Fatalf("HandleRelayData failed: %v", err)
	}

	// Verify data was forwarded to backend
	select {
	case data := <-receivedData:
		if string(data) != string(testData) {
			t.Errorf("Data mismatch: got %q, want %q", string(data), string(testData))
		}
	case <-time.After(2 * time.Second):
		t.Error("Timeout waiting for data from backend")
	}
}

func TestServiceStreamManager_HandleRelayEnd(t *testing.T) {
	log := logger.NewDefault()

	// Create service
	config := &ServiceConfig{
		Ports: map[int]string{
			80: "localhost:8080",
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	service := &Service{
		config: config,
		ctx:    ctx,
		logger: log,
	}

	streamManager := NewServiceStreamManager(service, log)

	// Add a mock stream directly
	mockStream := &ServiceStream{
		manager:   streamManager,
		StreamID:  1,
		CircuitID: 1,
		logger:    log,
	}
	streamManager.streams[serviceStreamKey{1, 1}] = mockStream

	// Handle RELAY_END
	err := streamManager.HandleRelayEnd(1)
	if err != nil {
		t.Fatalf("HandleRelayEnd failed: %v", err)
	}

	// Verify stream was removed
	if streamManager.GetActiveStreamCount() != 0 {
		t.Errorf("Expected 0 active streams after RELAY_END, got %d",
			streamManager.GetActiveStreamCount())
	}

	// Handling unknown stream should not error
	err = streamManager.HandleRelayEnd(999)
	if err != nil {
		t.Errorf("HandleRelayEnd for unknown stream should not error, got: %v", err)
	}
}

func TestParseRelayBeginCell(t *testing.T) {
	tests := []struct {
		name         string
		payload      []byte
		wantAddrPort string
		wantFlags    uint32
		expectError  bool
	}{
		{
			name:         "simple address",
			payload:      append([]byte("example.com:80"), 0, 0, 0, 0, 0),
			wantAddrPort: "example.com:80",
			wantFlags:    0,
		},
		{
			name:         "address with flags",
			payload:      append([]byte("example.com:80"), 0, 0x00, 0x00, 0x00, 0x01),
			wantAddrPort: "example.com:80",
			wantFlags:    1,
		},
		{
			name:        "no null terminator",
			payload:     []byte("example.com:80"),
			expectError: true,
		},
		{
			name:         "minimal",
			payload:      append([]byte("a"), 0),
			wantAddrPort: "a",
			wantFlags:    0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addrPort, flags, err := ParseRelayBeginCell(tt.payload)

			if tt.expectError {
				if err == nil {
					t.Error("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if addrPort != tt.wantAddrPort {
				t.Errorf("AddrPort mismatch: got %q, want %q", addrPort, tt.wantAddrPort)
			}

			if flags != tt.wantFlags {
				t.Errorf("Flags mismatch: got 0x%08x, want 0x%08x", flags, tt.wantFlags)
			}
		})
	}
}

func TestServiceStreamManager_CloseAll(t *testing.T) {
	log := logger.NewDefault()

	config := &ServiceConfig{
		Ports: map[int]string{},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	service := &Service{
		config: config,
		ctx:    ctx,
		logger: log,
	}

	streamManager := NewServiceStreamManager(service, log)

	// Add multiple mock streams
	for i := uint16(1); i <= 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		streamManager.streams[serviceStreamKey{1, i}] = &ServiceStream{
			StreamID:  i,
			CircuitID: 1,
			logger:    log,
			ctx:       ctx,
			cancel:    cancel,
		}
	}

	if streamManager.GetActiveStreamCount() != 5 {
		t.Fatalf("Expected 5 active streams, got %d", streamManager.GetActiveStreamCount())
	}

	// Close all streams
	streamManager.CloseAll()

	// Verify all streams were removed
	if streamManager.GetActiveStreamCount() != 0 {
		t.Errorf("Expected 0 active streams after CloseAll, got %d",
			streamManager.GetActiveStreamCount())
	}
}

func TestServiceStream_Bidirectional(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping bidirectional test in short mode")
	}

	log := logger.NewDefault()

	// Start echo server
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	testServerAddr := listener.Addr().String()

	// Echo server
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					c.Write(buf[:n])
				}
			}(conn)
		}
	}()

	// Create service
	config := &ServiceConfig{
		Ports: map[int]string{
			80: testServerAddr,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	service := &Service{
		config: config,
		ctx:    ctx,
		logger: log,
	}

	streamManager := NewServiceStreamManager(service, log)
	circuit := newMockCircuit(1)

	// Establish stream
	payload := append([]byte(fmt.Sprintf("localhost:%d", 80)), 0)
	err = streamManager.HandleRelayBegin(circuit.id, 1, payload, circuit)
	if err != nil {
		t.Fatalf("HandleRelayBegin failed: %v", err)
	}

	// Wait for RELAY_CONNECTED
	time.Sleep(100 * time.Millisecond)

	// Send data to service
	testMsg := []byte("ping")
	err = streamManager.HandleRelayData(1, testMsg)
	if err != nil {
		t.Fatalf("HandleRelayData failed: %v", err)
	}

	// The echo should come back as RELAY_DATA
	// Wait for stream to forward response
	time.Sleep(200 * time.Millisecond)

	// Check for RELAY_DATA cells sent back
	foundEcho := false
	for _, sentCell := range circuit.snapshotSent() {
		if sentCell.Command == cell.RelayData && string(sentCell.Data) == string(testMsg) {
			foundEcho = true
			break
		}
	}

	if !foundEcho {
		t.Errorf("Expected echo response via RELAY_DATA, but didn't find it")
	}
}
