package pool

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/logger"
)

// Mock circuit builder for testing
func mockCircuitBuilder(ctx context.Context) (*circuit.Circuit, error) {
	circ := &circuit.Circuit{
		ID: uint32(time.Now().UnixNano() % 65536),
	}
	circ.SetState(circuit.StateOpen)
	return circ, nil
}

func TestPrebuiltIsolationAssignment(t *testing.T) {
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false
	cfg.MinCircuits = 1
	var builds uint32
	p := NewCircuitPool(cfg, func(context.Context) (*circuit.Circuit, error) {
		builds++
		c := circuit.NewCircuit(builds)
		c.SetState(circuit.StateOpen)
		return c, nil
	}, nil)
	defer p.Close()
	p.ensureMinCircuits()
	key := func(name string) *circuit.IsolationKey {
		return circuit.NewIsolationKey(circuit.IsolationSession).WithSessionToken(name)
	}
	a, err := p.GetWithIsolation(t.Context(), key("a"))
	if err != nil || builds != 1 || !a.GetIsolationKey().Equals(key("a")) {
		t.Fatal("未使用空闲预建电路", err)
	}
	p.Put(a)
	b, err := p.GetWithIsolation(t.Context(), key("b"))
	if err != nil || b == a {
		t.Fatal("不同隔离组复用了电路", err)
	}
	p.Put(b)
	again, err := p.GetWithIsolation(t.Context(), key("a"))
	if err != nil || again != a {
		t.Fatal("同一隔离组未取回自己的电路", err)
	}
	p.Put(again)
	p.ensureMinCircuits()
	ordinary, err := p.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p.Put(ordinary)
	other, err := p.GetWithIsolation(t.Context(), key("c"))
	if err != nil || other == ordinary {
		t.Fatal("已使用的通用电路被分给新隔离组", err)
	}
	p.Put(other)
}

func TestPrebuiltIsolationExpiry(t *testing.T) {
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false
	cfg.MinCircuits = 1
	var builds uint32
	p := NewCircuitPool(cfg, func(context.Context) (*circuit.Circuit, error) {
		builds++
		c := circuit.NewCircuit(builds)
		c.SetState(circuit.StateOpen)
		return c, nil
	}, nil)
	defer p.Close()
	p.ensureMinCircuits()
	expired := p.circuits[0]
	closed := circuit.NewCircuit(99)
	closed.SetState(circuit.StateOpen)
	closed.SetIsolationKey(circuit.NewIsolationKey(circuit.IsolationSession).WithSessionToken("old"))
	p.Put(closed)
	// 模拟电路自然到期，已移除的代理入口不会再次访问其隔离组。
	expired.Close()
	closed.Close()
	p.ensureMinCircuits()
	if builds != 2 || len(p.circuits) != 1 || p.circuits[0] == expired || !p.fresh[p.circuits[0]] {
		t.Fatal("已关闭的通用电路仍占用预建名额")
	}
	if len(p.fresh) != 1 || len(p.isolatedCircuits) != 0 {
		t.Fatal("预建标记或废弃入口的隔离组未清理")
	}
}

func TestPrebuildStopsWithParent(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	p := NewCircuitPoolWithContext(ctx, DefaultCircuitPoolConfig(), func(build context.Context) (*circuit.Circuit, error) {
		close(started)
		<-build.Done()
		close(stopped)
		return nil, build.Err()
	}, nil)
	defer p.Close()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("预建未启动")
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("预建任务仍在等待电路池关闭")
	}
}

func TestCircuitPoolCreation(t *testing.T) {
	log := logger.NewDefault()
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false // Disable prebuilding for testing

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	if pool == nil {
		t.Fatal("Expected non-nil circuit pool")
	}

	defer pool.Close()

	stats := pool.Stats()
	if stats.MinCircuits != 2 {
		t.Errorf("Expected min circuits 2, got %d", stats.MinCircuits)
	}
	if stats.MaxCircuits != 10 {
		t.Errorf("Expected max circuits 10, got %d", stats.MaxCircuits)
	}
}

func TestCircuitPoolGetPut(t *testing.T) {
	log := logger.NewDefault()
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer pool.Close()

	ctx := context.Background()

	// Get a circuit (will build new one)
	circ1, err := pool.Get(ctx)
	if err != nil {
		t.Fatalf("Failed to get circuit: %v", err)
	}

	// Return it to pool
	pool.Put(circ1)

	stats := pool.Stats()
	if stats.Total != 1 {
		t.Errorf("Expected 1 circuit in pool, got %d", stats.Total)
	}

	// Get it again (should reuse)
	circ2, err := pool.Get(ctx)
	if err != nil {
		t.Fatalf("Failed to get circuit: %v", err)
	}

	if circ2.ID != circ1.ID {
		t.Errorf("Expected to reuse circuit %d, got %d", circ1.ID, circ2.ID)
	}
}

type allowAllExit struct{}

func (allowAllExit) AllowsExit(net.IP, int) bool { return true }

func TestCircuitPoolGetIf(t *testing.T) {
	log := logger.NewDefault()
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false

	p := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer p.Close()

	reject := &circuit.Circuit{ID: 11}
	reject.SetState(circuit.StateOpen)
	accept := &circuit.Circuit{ID: 22}
	accept.SetState(circuit.StateOpen)
	accept.SetExitFilter(allowAllExit{})
	p.Put(reject)
	p.Put(accept)

	dest := net.ParseIP("2001:db8::1")
	got, err := p.GetIf(context.Background(), nil, func(c *circuit.Circuit) bool {
		return c.AllowsExit(dest, 443)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != accept.ID {
		t.Fatalf("GetIf should skip IPv6-rejecting circuit, got %d want %d", got.ID, accept.ID)
	}
	if p.Stats().Total != 1 {
		t.Fatalf("non-matching circuit should remain in pool, got %d", p.Stats().Total)
	}
}

func TestCircuitPoolMaxCapacity(t *testing.T) {
	log := logger.NewDefault()
	cfg := &CircuitPoolConfig{
		MinCircuits:     1,
		MaxCircuits:     3,
		PrebuildEnabled: false,
	}

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer pool.Close()

	ctx := context.Background()

	// Build and return circuits up to max capacity
	circuits := make([]*circuit.Circuit, 5)
	for i := 0; i < 5; i++ {
		circ, err := pool.Get(ctx)
		if err != nil {
			t.Fatalf("Failed to get circuit: %v", err)
		}
		circuits[i] = circ
		pool.Put(circ)
	}

	stats := pool.Stats()
	if stats.Total > cfg.MaxCircuits {
		t.Errorf("Expected max %d circuits, got %d", cfg.MaxCircuits, stats.Total)
	}
}

func TestCircuitPoolClosedCircuit(t *testing.T) {
	log := logger.NewDefault()
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer pool.Close()

	ctx := context.Background()

	// Get a circuit
	circ, err := pool.Get(ctx)
	if err != nil {
		t.Fatalf("Failed to get circuit: %v", err)
	}

	// Close it
	circ.SetState(circuit.StateClosed)

	// Try to return it (should be rejected)
	pool.Put(circ)

	stats := pool.Stats()
	if stats.Total != 0 {
		t.Errorf("Expected 0 circuits in pool (closed circuit rejected), got %d", stats.Total)
	}
}

func TestCircuitPoolStats(t *testing.T) {
	log := logger.NewDefault()
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer pool.Close()

	ctx := context.Background()

	// Add some circuits by getting and immediately returning them
	circuits := make([]*circuit.Circuit, 3)
	for i := 0; i < 3; i++ {
		circ, err := pool.Get(ctx)
		if err != nil {
			t.Fatalf("Failed to get circuit: %v", err)
		}
		circuits[i] = circ
	}

	// Return all circuits to pool
	for _, circ := range circuits {
		pool.Put(circ)
	}

	stats := pool.Stats()
	if stats.Total != 3 {
		t.Errorf("Expected 3 circuits, got %d", stats.Total)
	}
	if stats.Open != 3 {
		t.Errorf("Expected 3 open circuits, got %d", stats.Open)
	}
}

func TestCircuitPoolClose(t *testing.T) {
	log := logger.NewDefault()
	cfg := DefaultCircuitPoolConfig()
	cfg.PrebuildEnabled = false

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)

	ctx := context.Background()

	// Add some circuits
	for i := 0; i < 2; i++ {
		circ, err := pool.Get(ctx)
		if err != nil {
			t.Fatalf("Failed to get circuit: %v", err)
		}
		pool.Put(circ)
	}

	// Close pool
	if err := pool.Close(); err != nil {
		t.Errorf("Failed to close pool: %v", err)
	}

	stats := pool.Stats()
	if stats.Total != 0 {
		t.Errorf("Expected 0 circuits after close, got %d", stats.Total)
	}
}

func TestCircuitPoolPrebuildDisabled(t *testing.T) {
	log := logger.NewDefault()
	cfg := &CircuitPoolConfig{
		MinCircuits:     5,
		MaxCircuits:     10,
		PrebuildEnabled: false,
		RebuildInterval: 10 * time.Millisecond,
	}

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer pool.Close()

	// Wait a bit to ensure prebuild doesn't run
	time.Sleep(50 * time.Millisecond)

	stats := pool.Stats()
	if stats.Total != 0 {
		t.Errorf("Expected 0 circuits (prebuild disabled), got %d", stats.Total)
	}
}

func TestCircuitPoolImmediatePrebuild(t *testing.T) {
	log := logger.NewDefault()
	cfg := &CircuitPoolConfig{
		MinCircuits:     2,
		MaxCircuits:     4,
		PrebuildEnabled: true,
		RebuildInterval: time.Hour,
	}

	pool := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer pool.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pool.Stats().Open >= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("prebuild did not start immediately: %+v", pool.Stats())
}

func TestCircuitPoolRotateKeepsPoolAlive(t *testing.T) {
	log := logger.NewDefault()
	cfg := &CircuitPoolConfig{
		MinCircuits:     1,
		MaxCircuits:     4,
		PrebuildEnabled: false,
		RebuildInterval: time.Hour,
	}
	p := NewCircuitPool(cfg, mockCircuitBuilder, log)
	defer p.Close()

	ctx := context.Background()
	c1, err := p.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.Put(c1)
	if p.Stats().Total < 1 {
		t.Fatal("expected pooled circuit")
	}
	p.Rotate()
	if p.Stats().Total != 0 {
		t.Fatalf("after Rotate expect 0 pooled, got %d", p.Stats().Total)
	}
	c2, err := p.Get(ctx)
	if err != nil {
		t.Fatalf("Get after Rotate must work: %v", err)
	}
	if c2 == nil {
		t.Fatal("nil circuit after Rotate")
	}
	p.Put(c2)
}
