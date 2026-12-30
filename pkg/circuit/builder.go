// Package circuit provides circuit building functionality for the Tor protocol.
package circuit

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/opd-ai/go-tor/pkg/connection"
	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/logger"
	"github.com/opd-ai/go-tor/pkg/path"
	"github.com/opd-ai/go-tor/pkg/protocol"
	"github.com/opd-ai/go-tor/pkg/ratelimit"
)

// MetricsRecorder is an interface for recording circuit building metrics
type MetricsRecorder interface {
	RecordRateLimitWait(duration time.Duration)
	RecordRateLimitedCircuit()
}

// Builder constructs Tor circuits through the network
type Builder struct {
	logger          *logger.Logger
	manager         *Manager
	rateLimiter     *ratelimit.RateLimiter  // Rate limiter for circuit creation
	metricsRecorder MetricsRecorder         // Metrics recorder for rate limiting stats
	ccParams        CCParams                // 已验签共识的 FlowCtrl=2 参数
	wrapConn        func(net.Conn) net.Conn // 入口 OR 在 TLS 前包一层；nil 则不包
	wrapConnMu      sync.Mutex
	mu              sync.Mutex
}

// NewBuilder creates a new circuit builder
func NewBuilder(manager *Manager, log *logger.Logger) *Builder {
	if log == nil {
		log = logger.NewDefault()
	}

	return &Builder{
		logger:          log.Component("builder"),
		manager:         manager,
		rateLimiter:     nil, // Disabled by default, enabled via SetRateLimiter
		metricsRecorder: nil, // Disabled by default, enabled via SetMetricsRecorder
		ccParams:        DefaultCCParams(),
	}
}

// SetCCParams 写入从已验签共识解析的 FlowCtrl=2 参数。
func (b *Builder) SetCCParams(p CCParams) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ccParams = p
}

// SetRateLimiter sets the rate limiter for circuit creation.
// If nil, rate limiting is disabled.
func (b *Builder) SetRateLimiter(limiter *ratelimit.RateLimiter) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rateLimiter = limiter
}

// SetMetricsRecorder sets the metrics recorder for circuit building stats.
// If nil, metrics recording is disabled.
func (b *Builder) SetMetricsRecorder(recorder MetricsRecorder) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.metricsRecorder = recorder
}

// SetWrapConn 在拨入入口 OR 时、TLS 之前包一层。客户端用来累计 GETINFO traffic 字节。
func (b *Builder) SetWrapConn(fn func(net.Conn) net.Conn) {
	b.wrapConnMu.Lock()
	defer b.wrapConnMu.Unlock()
	b.wrapConn = fn
}

// BuildCircuit builds a circuit (3 hops, or 4 when Path.Middle2 为 HS L3).
func (b *Builder) BuildCircuit(ctx context.Context, p *path.Path, timeout time.Duration) (*Circuit, error) {
	// Check rate limit before acquiring the build lock
	// This prevents queuing up too many circuit builds
	if b.rateLimiter != nil {
		waitStart := time.Now()
		if err := b.rateLimiter.Wait(ctx); err != nil {
			// Record that circuit was rate limited
			if b.metricsRecorder != nil {
				b.metricsRecorder.RecordRateLimitedCircuit()
			}
			return nil, fmt.Errorf("circuit creation rate limited: %w", err)
		}
		// Record wait time if we had to wait
		waitDuration := time.Since(waitStart)
		if waitDuration > 0 && b.metricsRecorder != nil {
			b.metricsRecorder.RecordRateLimitWait(waitDuration)
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	// Validate path
	if p == nil || p.Guard == nil || p.Middle == nil || p.Exit == nil {
		return nil, fmt.Errorf("invalid path: missing relays")
	}

	b.logger.Info("Building circuit",
		"guard", p.Guard.Nickname,
		"middle", p.Middle.Nickname,
		"middle2", nicknameOrEmpty(p.Middle2),
		"exit", p.Exit.Nickname)

	// Create the circuit
	circuit, err := b.manager.CreateCircuit()
	if err != nil {
		return nil, fmt.Errorf("failed to create circuit: %w", err)
	}
	circuit.SetCCParams(b.ccParams)

	// Build with timeout
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !circuit.beginBuild(cancel) {
		return nil, fmt.Errorf("电路已在建路前关闭")
	}

	if !p.Guard.HasNtorKeys() {
		circuit.SetState(StateFailed)
		return nil, fmt.Errorf("guard %s missing ntor keys (no zero-key fallback)", p.Guard.Nickname)
	}
	if !p.Middle.HasExtendKeys() {
		circuit.SetState(StateFailed)
		return nil, fmt.Errorf("middle %s missing extend keys", p.Middle.Nickname)
	}
	if p.Middle2 != nil && !p.Middle2.HasExtendKeys() {
		circuit.SetState(StateFailed)
		return nil, fmt.Errorf("middle2 %s missing extend keys", p.Middle2.Nickname)
	}
	if !p.Exit.HasExtendKeys() {
		circuit.SetState(StateFailed)
		return nil, fmt.Errorf("exit %s missing extend keys", p.Exit.Nickname)
	}

	ext, err := b.handshakeAndCreateGuard(buildCtx, circuit, p.Guard)
	if err != nil {
		circuit.Close()
		return nil, err
	}

	// Extend to middle relay using EXTEND2 protocol
	ext.SetTargetRelay(p.Middle)
	middleAddr := fmt.Sprintf("%s:%d", p.Middle.Address, p.Middle.ORPort)
	if err := ext.ExtendCircuit(buildCtx, middleAddr, HandshakeTypeFor(p.Middle)); err != nil {
		circuit.Close()
		return nil, fmt.Errorf("failed to extend to middle hop: %w", err)
	}

	b.logger.Info("Extended to middle", "middle", p.Middle.Nickname)

	if p.Middle2 != nil {
		ext.SetTargetRelay(p.Middle2)
		addr := fmt.Sprintf("%s:%d", p.Middle2.Address, p.Middle2.ORPort)
		if err := ext.ExtendCircuit(buildCtx, addr, HandshakeTypeFor(p.Middle2)); err != nil {
			circuit.Close()
			return nil, fmt.Errorf("failed to extend to L3 hop: %w", err)
		}
		b.logger.Info("Extended to L3", "middle2", p.Middle2.Nickname)
	}

	// Extend to exit relay using EXTEND2 protocol
	ext.SetTargetRelay(p.Exit)
	exitAddr := fmt.Sprintf("%s:%d", p.Exit.Address, p.Exit.ORPort)
	if err := ext.ExtendCircuit(buildCtx, exitAddr, HandshakeTypeFor(p.Exit)); err != nil {
		circuit.Close()
		return nil, fmt.Errorf("failed to extend to exit hop: %w", err)
	}

	b.logger.Info("Extended to exit", "exit", p.Exit.Nickname)

	if !circuit.finishBuild() {
		return nil, fmt.Errorf("电路已在建路期间关闭")
	}
	circuit.SetExitFilter(p.Exit)

	b.logger.Info("Circuit built successfully", "circuit_id", circuit.ID, "hops", circuit.Length())

	return circuit, nil
}

func nicknameOrEmpty(r *directory.Relay) string {
	if r == nil {
		return ""
	}
	return r.Nickname
}

// BuildFirstHop 只做 TLS + link handshake + Guard CREATE2/ntor。
// 用于真实网络验收 CREATE2，不继续 EXTEND2。
func (b *Builder) BuildFirstHop(ctx context.Context, guard *directory.Relay, timeout time.Duration) (*Circuit, error) {
	if guard == nil || !guard.HasNtorKeys() {
		return nil, fmt.Errorf("guard missing ntor keys (no zero-key fallback)")
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	circuit, err := b.manager.CreateCircuit()
	if err != nil {
		return nil, fmt.Errorf("failed to create circuit: %w", err)
	}
	circuit.SetCCParams(b.ccParams)
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !circuit.beginBuild(cancel) {
		return nil, fmt.Errorf("电路已在建路前关闭")
	}

	if _, err := b.handshakeAndCreateGuard(buildCtx, circuit, guard); err != nil {
		circuit.Close()
		return nil, err
	}
	if !circuit.finishBuild() {
		return nil, fmt.Errorf("电路已在建路期间关闭")
	}
	return circuit, nil
}

func (b *Builder) handshakeAndCreateGuard(ctx context.Context, circuit *Circuit, guard *directory.Relay) (*Extension, error) {
	guardAddr := fmt.Sprintf("%s:%d", guard.Address, guard.ORPort)
	guardConn, err := b.connectToRelay(ctx, guardAddr, guard)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to guard: %w", err)
	}

	hs := protocol.NewHandshake(guardConn, b.logger)
	if err := hs.PerformHandshake(ctx); err != nil {
		_ = guardConn.Close()
		return nil, fmt.Errorf("link handshake with guard %s failed: %w", guard.Nickname, err)
	}

	mux := NewCellMux(guardConn, b.logger)
	circuit.mu.Lock()
	if circuit.controlClosing || circuit.State == StateClosed {
		circuit.mu.Unlock()
		mux.Close()
		return nil, fmt.Errorf("电路已在握手期间关闭")
	}
	circuit.conn, circuit.mux = guardConn, mux
	circuit.mu.Unlock()
	mux.RegisterCircuit(circuit)
	mux.Start()

	b.logger.Info("Connected to guard", "guard", guard.Nickname, "link_version", hs.NegotiatedVersion())

	ext := NewExtension(circuit, b.logger)
	ext.SetTargetRelay(guard)
	if err := ext.CreateFirstHop(ctx, HandshakeTypeFor(guard)); err != nil {
		circuit.Close()
		return nil, fmt.Errorf("failed to create first hop: %w", err)
	}
	b.logger.Info("First hop created", "guard", guard.Nickname, "handshake", HandshakeTypeFor(guard))
	return ext, nil
}

// connectToRelay establishes a connection to a relay with certificate pinning.
// This implements enhanced certificate validation per tor-spec.txt §2 by:
// 1. Setting expected Ed25519 identity from directory consensus
// 2. Setting expected RSA fingerprint from directory consensus
// 3. Enabling CERTS cell validation in the link protocol handshake
// This prevents MITM attacks where an adversary presents a valid self-signed
// certificate for a different relay's identity.
func (b *Builder) connectToRelay(ctx context.Context, address string, relay *directory.Relay) (*connection.Connection, error) {
	cfg := connection.DefaultConfig(address)
	// Apply the connection timeout when callers pass a context without a deadline
	// so connect and handshake waits stay bounded even outside BuildCircuit.
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}

	// AUDIT-004: Enhanced certificate pinning with relay identity from consensus
	if relay != nil {
		// Set expected Ed25519 identity key from consensus (32 bytes)
		if len(relay.IdentityKey) == 32 {
			cfg.ExpectedIdentity = relay.IdentityKey
			b.logger.Debug("Certificate pinning enabled",
				"relay", relay.Nickname,
				"fingerprint", relay.Fingerprint)
		}

		if hex := relay.GetFingerprintHex(); hex != "" && len(hex) == 40 {
			cfg.ExpectedFingerprint = hex
		}

		// Enable strict CERTS validation mode for defense-in-depth
		// This will fail the handshake if CERTS validation fails
		cfg.RequireCERTS = true
	}

	b.wrapConnMu.Lock()
	wrap := b.wrapConn
	b.wrapConnMu.Unlock()
	if wrap != nil {
		cfg.WrapConn = wrap
	}

	conn := connection.New(cfg, b.logger)

	if err := conn.Connect(ctx, cfg); err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}

	// AUDIT-MED-3 FIX: Wait for connection to be ready using Ready() channel
	// instead of a fixed 100ms timeout
	select {
	case <-ctx.Done():
		if err := conn.Close(); err != nil {
			b.logger.Error("Failed to close connection on context cancellation", "function", "connectToRelay", "error", err)
		}
		return nil, ctx.Err()
	case <-conn.Ready():
		if !conn.IsOpen() {
			return nil, fmt.Errorf("connection did not reach open state: %s", conn.GetState())
		}
	}

	return conn, nil
}
