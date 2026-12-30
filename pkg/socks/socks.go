// Package socks provides SOCKS5 proxy server functionality.
// This package implements a SOCKS5 server that routes connections through Tor circuits.
package socks

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opd-ai/go-tor/pkg/addrmap"
	"github.com/opd-ai/go-tor/pkg/cell"
	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/logger"
	"github.com/opd-ai/go-tor/pkg/metrics"
	"github.com/opd-ai/go-tor/pkg/onion"
	"github.com/opd-ai/go-tor/pkg/path"
	"github.com/opd-ai/go-tor/pkg/pool"
	"github.com/opd-ai/go-tor/pkg/ratelimit"
	"github.com/opd-ai/go-tor/pkg/security"
	"github.com/opd-ai/go-tor/pkg/stream"
)

const (
	// SOCKS version
	socks5Version = 0x05

	// Authentication methods
	authNone     = 0x00
	authPassword = 0x02
	authNoAccept = 0xFF

	// Address types
	addrIPv4   = 0x01
	addrDomain = 0x03
	addrIPv6   = 0x04

	// Commands
	cmdConnect = 0x01
	cmdBind    = 0x02
	cmdUDP     = 0x03

	// Tor-specific commands for DNS leak prevention (RFC 1928 extensions)
	// These commands allow DNS queries to be routed through Tor circuits
	cmdResolve    = 0xF0 // RESOLVE: DNS hostname to IP address
	cmdResolvePTR = 0xF1 // RESOLVE_PTR: Reverse DNS (IP to hostname)

	// Reply codes
	replySuccess              = 0x00
	replyGeneralFailure       = 0x01
	replyConnectionNotAllowed = 0x02
	replyNetworkUnreachable   = 0x03
	replyHostUnreachable      = 0x04
	replyConnectionRefused    = 0x05
	replyTTLExpired           = 0x06
	replyCommandNotSupported  = 0x07
	replyAddressNotSupported  = 0x08

	// SEC-L006: Default connection limit (configurable via Config)
	defaultMaxConnections = 1000
)

// requestInfo contains parsed SOCKS5 request information
type requestInfo struct {
	cmd        byte   // Command: CONNECT, RESOLVE, or RESOLVE_PTR
	targetAddr string // Target address (host:port for CONNECT, hostname for RESOLVE, IP for RESOLVE_PTR)
}

// Config holds configuration for the SOCKS5 server
type Config struct {
	// MaxConnections limits concurrent SOCKS5 connections
	// SEC-L006: Configurable for resource-constrained embedded systems
	// Set to 0 for unlimited (not recommended for production)
	MaxConnections int

	// DNS leak prevention (ROADMAP Phase 1.2)
	// EnableDNSResolution allows DNS queries through SOCKS5 RESOLVE/RESOLVE_PTR
	// When enabled, clients can perform DNS lookups through Tor circuits
	EnableDNSResolution bool
	// DNSTimeout specifies the timeout for DNS resolution operations
	DNSTimeout time.Duration
	// TorDNSReply 使用标准 SOCKS5 两字节端口，关闭时兼容旧库的四字节 TTL。
	TorDNSReply bool

	// Circuit isolation configuration
	IsolationLevel      circuit.IsolationLevel // Isolation level to use
	IsolateDestinations bool                   // Isolate by destination
	IsolateSOCKSAuth    bool                   // Isolate by SOCKS5 credentials
	IsolateClientPort   bool                   // Isolate by client port
	// Network 为 "unix" 时 Listen unix socket；Address 为路径。
	Network string
	// UnixGroupWritable 为 true 时 unix socket 权限 0660，否则 0600。
	UnixGroupWritable bool
	// SafeSocks 拒绝以 IP 字面量为目标的 CONNECT（要求主机名）。
	SafeSocks bool
	// TestSocks 记录目标是否为 IP 字面量（便于发现 DNS 泄漏测试）。
	TestSocks bool
	// RejectInternal 拒绝 RFC1918 / loopback / link-local。
	RejectInternal bool
	// AddressMap 是 MapAddress 主机名映射（小写 key）。
	AddressMap map[string]string
	// Mappings 与控制口共享，设置时优先于旧的静态 AddressMap。
	Mappings *addrmap.Table

	// Stream isolation enforcement (ROADMAP Phase 2.2)
	// IsolationMode controls how isolation violations are handled.
	// Options: "off" (default), "warn" (log violations), "strict" (reject violations)
	IsolationMode string
	// EnforceOnExistingCircuits checks isolation when reusing circuits
	EnforceOnExistingCircuits bool

	// Rate limiting configuration (ROADMAP Phase 2.3)
	// EnableRateLimiting enables rate limiting for SOCKS connections
	EnableRateLimiting bool
	// ConnectionsPerSecond is the rate limit for new connections per second
	ConnectionsPerSecond float64
	// ConnectionsBurst is the burst capacity for connection rate limiting
	ConnectionsBurst int
	// EnablePerClientRateLimiting enables per-client rate limiting
	EnablePerClientRateLimiting bool
	// PerClientConnectionsPerSecond is the per-client connection rate limit
	PerClientConnectionsPerSecond float64
	// PerClientConnectionsBurst is the per-client burst capacity
	PerClientConnectionsBurst int
}

// DefaultConfig returns default SOCKS5 server configuration
func DefaultConfig() *Config {
	return &Config{
		MaxConnections:                defaultMaxConnections,
		EnableDNSResolution:           true,                  // DNS leak prevention enabled by default
		DNSTimeout:                    30 * time.Second,      // Standard DNS timeout
		IsolationLevel:                circuit.IsolationNone, // Backward compatible default
		IsolateDestinations:           false,
		IsolateSOCKSAuth:              false,
		IsolateClientPort:             false,
		IsolationMode:                 "off", // Default: no enforcement for backward compatibility
		EnforceOnExistingCircuits:     true,
		EnableRateLimiting:            true,  // Rate limiting enabled by default
		ConnectionsPerSecond:          100.0, // 100 connections/second
		ConnectionsBurst:              50,    // Burst of 50 connections
		EnablePerClientRateLimiting:   false, // Per-client limiting disabled by default
		PerClientConnectionsPerSecond: 10.0,  // 10 connections/second per client
		PerClientConnectionsBurst:     5,     // Burst of 5 per client
	}
}

// Server is a SOCKS5 proxy server
// SEC-M001/MED-004: Circuit isolation for different SOCKS5 connections
type Server struct {
	address           string
	listener          net.Listener
	circuitMgr        *circuit.Manager
	circuitPool       *pool.CircuitPool         // Optional: for circuit isolation support
	circuitForExit    CircuitForExit            // IPv6 / 指定端口：池中无合格 exit 时按目标建路
	streamMgr         *stream.Manager           // Stream manager for multiplexing
	isolationEnforcer *stream.IsolationEnforcer // Stream isolation enforcement (ROADMAP 2.2)
	onionClient       *onion.Client
	logger            *logger.Logger
	config            *Config // SEC-L006: Configurable server settings
	mu                sync.Mutex
	activeConns       map[net.Conn]struct{}
	shutdown          chan struct{}
	shutdownOnce      sync.Once
	closeListener     sync.Once
	listenerReady     chan struct{} // Signals when listener is ready

	// Rate limiting (ROADMAP Phase 2.3)
	rateLimiter      *ratelimit.RateLimiter      // Global connection rate limiter
	perClientLimiter *ratelimit.KeyedRateLimiter // Per-client rate limiter
	metrics          *metrics.Metrics            // Optional metrics for recording rate limit events

	circpadCfg     circuit.CircpadConfig
	circpadCfgSet  bool
	onionRelays    []*directory.Relay // 用于检查中间跳 Padding=2
	onionVanguards *path.VanguardSet
	onionGuards    *path.GuardManager

	eventPub EventPublisher
}

// EventPublisher 向 Control 口推送 STREAM/NOTICE 等事件（可选）。
type EventPublisher interface {
	PublishStream(streamID, circuitID uint32, status, target string)
	PublishNotice(msg string)
}

// NewServer creates a new SOCKS5 proxy server
// SEC-L006: Accepts optional Config for configurable settings
func NewServer(address string, circuitMgr *circuit.Manager, log *logger.Logger) *Server {
	return NewServerWithConfig(address, circuitMgr, log, nil)
}

// NewServerWithConfig creates a new SOCKS5 proxy server with custom configuration
// SEC-L006: Allows customization of connection limits and other settings
func NewServerWithConfig(address string, circuitMgr *circuit.Manager, log *logger.Logger, cfg *Config) *Server {
	if log == nil {
		log = logger.NewDefault()
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}

	// Create isolation policy from configuration (ROADMAP Phase 2.2)
	isolationPolicy := buildIsolationPolicy(cfg, log)
	isolationEnforcer := stream.NewIsolationEnforcer(isolationPolicy, log)

	// Create rate limiters if enabled (ROADMAP Phase 2.3)
	var rateLimiter *ratelimit.RateLimiter
	var perClientLimiter *ratelimit.KeyedRateLimiter
	if cfg.EnableRateLimiting {
		rateLimiter = ratelimit.NewRateLimiter(cfg.ConnectionsPerSecond, cfg.ConnectionsBurst)
		log.Info("Rate limiting enabled",
			"connections_per_second", cfg.ConnectionsPerSecond,
			"burst", cfg.ConnectionsBurst)
	}
	if cfg.EnablePerClientRateLimiting {
		if !cfg.EnableRateLimiting {
			log.Warn("Per-client rate limiting requested but global rate limiting is disabled; per-client limits will not be applied. Enable global rate limiting to use per-client limits.")
		} else {
			perClientLimiter = ratelimit.NewKeyedRateLimiter(
				cfg.PerClientConnectionsPerSecond,
				cfg.PerClientConnectionsBurst,
			)
			log.Info("Per-client rate limiting enabled",
				"per_client_rate", cfg.PerClientConnectionsPerSecond,
				"per_client_burst", cfg.PerClientConnectionsBurst)
		}
	}

	srv := &Server{
		address:           address,
		circuitMgr:        circuitMgr,
		streamMgr:         stream.NewManager(log),
		isolationEnforcer: isolationEnforcer,
		onionClient:       onion.NewClient(log),
		logger:            log.Component("socks5"),
		config:            cfg,
		activeConns:       make(map[net.Conn]struct{}),
		shutdown:          make(chan struct{}),
		listenerReady:     make(chan struct{}),
		rateLimiter:       rateLimiter,
		perClientLimiter:  perClientLimiter,
	}
	srv.wireOnionCircpad()
	return srv
}

// wireOnionCircpad 在 INTRODUCE1 后尝试启动 Padding=2 HS setup 机。
func (s *Server) wireOnionCircpad() {
	if s.onionClient == nil || s.circuitMgr == nil {
		return
	}
	s.onionClient.AfterIntroduce1 = func(ctx context.Context, introCircuitID uint32) error {
		circ, err := s.circuitMgr.GetCircuit(introCircuitID)
		if err != nil || circ == nil {
			return fmt.Errorf("intro circuit %d not found: %w", introCircuitID, err)
		}
		cfg := circuit.CircpadConfig{}
		s.mu.Lock()
		if s.circpadCfgSet {
			cfg = s.circpadCfg
		}
		relays := s.onionRelays
		s.mu.Unlock()
		if cfg.Disabled {
			return nil
		}
		middleSupports := middleHopSupportsPadding2(circ, relays)
		return circ.StartHSSetupPadding(circuit.HSSetupIntro, middleSupports, cfg)
	}
}

// middleHopSupportsPadding2 检查电路中间跳是否宣告 Padding=2。
func middleHopSupportsPadding2(circ *circuit.Circuit, relays []*directory.Relay) bool {
	if circ == nil {
		return false
	}
	hops := circ.GetHops()
	if len(hops) < 2 || hops[1] == nil || hops[1].Fingerprint == "" {
		return false
	}
	fp := hops[1].Fingerprint
	for _, r := range relays {
		if r == nil {
			continue
		}
		if r.Fingerprint == fp || r.GetFingerprintHex() == fp {
			return r.Supports("Padding", 2)
		}
	}
	return false
}

// SetEventPublisher 注入 Control 事件发布器。
func (s *Server) SetEventPublisher(p EventPublisher) {
	s.mu.Lock()
	s.eventPub = p
	s.mu.Unlock()
}

func (s *Server) publishStream(streamID, circuitID uint32, status, target string) {
	s.mu.Lock()
	p := s.eventPub
	s.mu.Unlock()
	if p != nil {
		p.PublishStream(streamID, circuitID, status, target)
	}
}

// SetCircpadConfig 注入共识 circpad_*（由 Tor client 在拉共识后调用）。
func (s *Server) SetCircpadConfig(cfg circuit.CircpadConfig) {
	s.mu.Lock()
	s.circpadCfg = cfg
	s.circpadCfgSet = true
	s.mu.Unlock()
	s.wireOnionCircpad()
}

// SetOnionNetwork 配置洋葱服务客户端：HSDir、SRV、BEGIN_DIR、电路适配器。
func (s *Server) SetOnionNetwork(
	relays []*directory.Relay,
	builder *circuit.Builder,
	mgr *circuit.Manager,
	dirClient *directory.Client,
) {
	if s == nil || s.onionClient == nil {
		return
	}
	hsdirs := onion.HSDirectoriesFromRelays(relays)
	s.mu.Lock()
	s.onionRelays = relays
	s.mu.Unlock()
	s.onionClient.UpdateHSDirs(hsdirs)
	s.onionClient.SetNetworkRelays(relays)
	if dirClient != nil {
		identities := dirClient.HydrateRelayMicrodescs(relays)
		s.logger.Info("HSDir identities from microdesc cache",
			"with_ed25519", identities,
			"relays", len(relays))
		cur, prev := dirClient.SharedRandomValues()
		s.onionClient.SetSharedRandom(cur, prev)
		params := dirClient.LastConsensusParams()
		s.onionClient.SetHSDirRingParams(onion.HSDirRingParamsFromConsensus(params))
		s.onionClient.SetFlowControlConfig(
			params["cc_alg"],
			circuit.ConsensusSendmeInc(params),
			circuit.CCParamsOnionFromConsensus(params),
		)
	}
	if builder != nil {
		begindir := onion.NewBegindirFetcher(builder, s.logger)
		begindir.SetRelays(relays)
		begindir.SetVanguards(s.onionVanguards, s.onionGuards)
		begindir.SetMicrodescLoader(dirClient)
		s.onionClient.SetBegindir(begindir)
		adapter := onion.NewCircuitAdapter(builder, mgr, relays, s.logger)
		adapter.SetVanguards(s.onionVanguards, s.onionGuards)
		adapter.SetMicrodescLoader(dirClient)
		s.onionClient.SetCircuitBuilder(adapter)
		s.onionClient.SetCellSender(adapter)
	}
	s.logger.Info("Onion network configured",
		"hsdirs", len(hsdirs),
		"relays", len(relays),
		"vanguards_lite", s.onionVanguards != nil)
}

// SetOnionPathDefense 注入 vanguards-lite 与入口 Guard 持久化（须在 SetOnionNetwork 之前或同时调用）。
func (s *Server) SetOnionPathDefense(v *path.VanguardSet, gm *path.GuardManager) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onionVanguards = v
	s.onionGuards = gm
	s.mu.Unlock()
}

// LoadOnionAuthDir 加载 ClientOnionAuthDir。
func (s *Server) LoadOnionAuthDir(dir string) (int, error) {
	if s == nil || s.onionClient == nil || dir == "" {
		return 0, nil
	}
	return s.onionClient.LoadClientAuthDir(dir)
}

// buildIsolationPolicy creates an isolation policy from SOCKS server config.
func buildIsolationPolicy(cfg *Config, log *logger.Logger) *stream.IsolationPolicy {
	mode, err := stream.ParseIsolationMode(cfg.IsolationMode)
	if err != nil {
		log.Warn("Invalid isolation mode in configuration, defaulting to 'off'",
			"configured_mode", cfg.IsolationMode,
			"error", err)
		mode = stream.IsolationModeOff
	}

	return &stream.IsolationPolicy{
		Mode:                      mode,
		IsolateBySOCKSAuth:        cfg.IsolateSOCKSAuth,
		IsolateByDestination:      cfg.IsolateDestinations,
		IsolateBySourcePort:       cfg.IsolateClientPort,
		IsolateBySession:          false, // Session tokens are set programmatically
		EnforceOnExistingCircuits: cfg.EnforceOnExistingCircuits,
	}
}

// CircuitForExit 在池里没有允许该目标的电路时，按目的地址族建一条新路。
type CircuitForExit func(ctx context.Context, ip net.IP, port int) (*circuit.Circuit, error)

// SetCircuitPool sets the circuit pool for isolated circuit selection
// This should be called after the pool is initialized (usually by the client)
func (s *Server) SetCircuitPool(pool *pool.CircuitPool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.circuitPool = pool
}

// SetCircuitForExit 设置按出口目标建路的回调（IPv6 必须走 p6）。
func (s *Server) SetCircuitForExit(fn CircuitForExit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.circuitForExit = fn
}

func replaceIfExitRejected(ctx context.Context, circ *circuit.Circuit, ip net.IP, port int, circuitPool *pool.CircuitPool, build CircuitForExit, isolationKey *circuit.IsolationKey) (*circuit.Circuit, error) {
	if circ != nil && circ.AllowsExit(ip, port) {
		return circ, nil
	}
	if circ != nil && circuitPool != nil {
		circuitPool.Put(circ)
	}
	if build == nil {
		return nil, fmt.Errorf("no exit allows target and no targeted builder")
	}
	built, err := build(ctx, ip, port)
	if err != nil {
		return nil, err
	}
	if built == nil || !built.AllowsExit(ip, port) {
		if built != nil {
			built.Close()
		}
		return nil, fmt.Errorf("newly built circuit rejects exit target")
	}
	if isolationKey != nil {
		built.SetIsolationKey(isolationKey)
	}
	return built, nil
}

// SetMetrics sets the metrics instance for recording rate limit events
func (s *Server) SetMetrics(m *metrics.Metrics) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metrics = m
}

// ListenAndServe starts the SOCKS5 server
func (s *Server) ListenAndServe(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	return s.Shutdown(context.Background())
}

// Start 同步绑定再启动接收协程，地址冲突必须在主程序报告就绪前返回。
func (s *Server) Start(ctx context.Context) error {
	s.logger.Info("Starting SOCKS5 server", "address", s.address)

	network := "tcp"
	if s.config != nil && s.config.Network != "" {
		network = s.config.Network
	}
	if network == "unix" {
		if err := os.Remove(s.address); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale socks socket: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(s.address), 0o700); err != nil {
			return fmt.Errorf("socks unix dir: %w", err)
		}
	}
	listener, err := net.Listen(network, s.address)
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}
	if network == "unix" {
		mode := os.FileMode(0o600)
		if s.config != nil && s.config.UnixGroupWritable {
			mode = 0o660
		}
		if err := os.Chmod(s.address, mode); err != nil {
			_ = listener.Close()
			return fmt.Errorf("chmod socks unix socket: %w", err)
		}
	}

	s.mu.Lock()
	select {
	case <-s.shutdown:
		s.mu.Unlock()
		_ = listener.Close()
		return net.ErrClosed
	default:
	}
	if s.listener != nil {
		s.mu.Unlock()
		_ = listener.Close()
		return fmt.Errorf("SOCKS 已启动")
	}
	s.listener = listener
	s.mu.Unlock()

	// Signal that listener is ready
	close(s.listenerReady)

	s.logger.Info("SOCKS5 server listening", "address", listener.Addr())

	// Accept connections
	go s.acceptLoop(ctx)

	context.AfterFunc(ctx, func() { _ = s.Shutdown(context.Background()) })
	return nil
}

// acceptLoop accepts incoming connections
func (s *Server) acceptLoop(ctx context.Context) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.shutdown:
				return
			default:
				s.logger.Error("Failed to accept connection", "error", err)
				continue
			}
		}

		// LOW-003 Fix: Check for shutdown even after successful Accept
		// This prevents goroutine leaks when shutdown occurs during Accept
		select {
		case <-s.shutdown:
			// Shutdown signaled while Accept was returning - close connection and exit
			if err := conn.Close(); err != nil {
				s.logger.Debug("Failed to close connection during shutdown", "error", err)
			}
			return
		default:
			// Not shutting down, continue processing
		}

		// Check connection limit (SEC-L006: configurable limit)
		s.mu.Lock()
		maxConns := s.config.MaxConnections
		currentConns := len(s.activeConns)
		if maxConns > 0 && currentConns >= maxConns {
			s.mu.Unlock()
			s.logger.Warn("Connection limit reached, rejecting connection",
				"limit", maxConns, "current", currentConns, "remote", conn.RemoteAddr())
			if err := conn.Close(); err != nil {
				s.logger.Error("Failed to close rejected connection", "function", "acceptLoop", "error", err)
			}
			continue
		}
		s.mu.Unlock()

		// Rate limiting check (ROADMAP Phase 2.3)
		// Check rate limit after releasing mutex - rate limiters are thread-safe
		if !s.checkRateLimit(conn) {
			continue // Connection already closed in checkRateLimit
		}

		// Track connection
		s.mu.Lock()
		s.activeConns[conn] = struct{}{}
		s.mu.Unlock()

		// Handle connection
		go s.handleConnection(ctx, conn)
	}
}

// checkRateLimit checks if the connection should be rate limited.
// Returns true if allowed, false if rate limited.
// If rate limited, the connection is closed and metrics are recorded.
func (s *Server) checkRateLimit(conn net.Conn) bool {
	// Skip if rate limiting is disabled
	if s.rateLimiter == nil && s.perClientLimiter == nil {
		return true
	}

	remoteAddr := conn.RemoteAddr().String()
	clientIP := extractClientIP(remoteAddr)

	// Check global rate limit first - it's a shared resource that should be
	// protected before per-client limits to prevent one client exhausting
	// the global limit for all clients.
	if s.rateLimiter != nil {
		if !s.rateLimiter.Allow() {
			s.logger.Warn("Global rate limit exceeded",
				"remote", remoteAddr)
			s.recordRateLimited()
			if err := conn.Close(); err != nil {
				s.logger.Debug("Failed to close rate-limited connection", "error", err)
			}
			return false
		}
	}

	// Check per-client rate limit
	if s.perClientLimiter != nil {
		if !s.perClientLimiter.Allow(clientIP) {
			s.logger.Warn("Per-client rate limit exceeded",
				"client_ip", clientIP,
				"remote", remoteAddr)
			s.recordRateLimited()
			if err := conn.Close(); err != nil {
				s.logger.Debug("Failed to close rate-limited connection", "error", err)
			}
			return false
		}
	}

	return true
}

// recordRateLimited records a rate-limited connection in metrics.
func (s *Server) recordRateLimited() {
	s.mu.Lock()
	m := s.metrics
	s.mu.Unlock()
	if m != nil {
		m.RecordRateLimitedConnection()
	}
}

// extractClientIP extracts the IP address from a remote address string.
func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		// If split fails, use the whole address
		return remoteAddr
	}
	return host
}

// handleConnection handles a SOCKS5 connection
func (s *Server) handleConnection(ctx context.Context, conn net.Conn) {
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.logger.Error("Failed to close connection", "function", "handleConnection", "error", err)
		}
		s.mu.Lock()
		delete(s.activeConns, conn)
		s.mu.Unlock()
	}()

	// Set read deadline
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		s.logger.Error("Failed to set read deadline", "function", "handleConnection", "error", err)
		return
	}

	// Handshake - returns username if password auth was used
	username, err := s.handshake(conn)
	if err != nil {
		s.logger.Error("Handshake failed", "error", err, "remote", conn.RemoteAddr())
		return
	}

	// Read request
	request, err := s.readRequest(conn)
	if err != nil {
		s.logger.Error("Failed to read request", "error", err, "remote", conn.RemoteAddr())
		return
	}

	s.logger.Info("SOCKS5 request", "command", fmt.Sprintf("0x%02X", request.cmd), "target", request.targetAddr, "remote", conn.RemoteAddr(), "username", username)

	// Handle DNS resolution commands
	switch request.cmd {
	case cmdResolve:
		s.handleResolve(ctx, conn, request.targetAddr)
		return
	case cmdResolvePTR:
		s.handleResolvePTR(ctx, conn, request.targetAddr)
		return
	case cmdConnect:
		// Continue with normal CONNECT handling below
	default:
		s.logger.Error("Unsupported command", "command", fmt.Sprintf("0x%02X", request.cmd))
		s.trySendReply(conn, replyCommandNotSupported, nil)
		return
	}

	// CONNECT command handling
	targetAddr := request.targetAddr
	if s.config != nil && s.config.Mappings != nil {
		h, p, err := net.SplitHostPort(targetAddr)
		if err != nil {
			s.trySendReply(conn, replyAddressNotSupported, nil)
			return
		}
		h, p, err = s.config.Mappings.Rewrite(h, p)
		if err != nil {
			s.trySendReply(conn, replyHostUnreachable, nil)
			return
		}
		targetAddr = net.JoinHostPort(h, p)
	} else if s.config != nil && len(s.config.AddressMap) > 0 {
		if mapped := applyAddressMap(s.config.AddressMap, targetAddr); mapped != "" {
			targetAddr = mapped
		}
	}

	// Extract hostname from targetAddr（IPv6 必须是 [addr]:port）
	host := targetAddr
	if h, _, err := net.SplitHostPort(targetAddr); err == nil {
		host = h
	}

	// Check if this is an onion address
	isOnion := onion.IsOnionAddress(host)
	if isOnion {
		// Parse and validate the onion address
		addr, err := onion.ParseAddress(host)
		if err != nil {
			s.logger.Warn("Invalid onion address", "address", host, "error", err)
			s.trySendReply(conn, replyHostUnreachable, nil)
			return
		}

		s.logger.Info("Onion service connection requested", "address", host)

		// 整段会合限制在 85 秒内，留在 curl 的 90 秒里面；数据中继不套这个截止时间。
		onionCtx, onionCancel := context.WithTimeout(ctx, 85*time.Second)
		circuitID, err := s.onionClient.ConnectToOnionService(onionCtx, addr)
		onionCancel()
		if err != nil {
			s.logger.Error("Failed to connect to onion service", "address", host, "error", err)
			s.trySendReply(conn, replyHostUnreachable, nil)
			return
		}

		s.logger.Info("Successfully connected to onion service",
			"address", host,
			"circuit_id", circuitID)
		s.publishStream(0, circuitID, "SUCCEEDED", targetAddr)

		// 解析端口（默认 80）
		onionPort := uint16(80)
		if _, pstr, err := net.SplitHostPort(targetAddr); err == nil {
			if p, e := strconv.Atoi(pstr); e == nil && p > 0 && p < 65536 {
				onionPort = uint16(p)
			}
		}

		// Send success reply
		s.trySendReply(conn, replySuccess, conn.LocalAddr())

		// Relay data through the rendezvous circuit
		s.logger.Info("Starting onion service data relay", "circuit_id", circuitID, "port", onionPort)
		if err := s.relayOnionServiceData(ctx, conn, circuitID, host, onionPort); err != nil {
			s.logger.Error("Onion service data relay failed", "circuit_id", circuitID, "error", err)
		}
		return
	}

	// For regular addresses, use circuit isolation if configured
	// Use isolation enforcer to validate and build isolation key (ROADMAP Phase 2.2)
	hostStr, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		s.logger.Error("Failed to parse target address", "target", targetAddr, "error", err)
		s.trySendReply(conn, replyGeneralFailure, nil)
		return
	}
	var port uint16
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port < 1 {
		s.logger.Error("Failed to parse port", "port", portStr, "error", err)
		s.trySendReply(conn, replyGeneralFailure, nil)
		return
	}
	destIP := net.ParseIP(hostStr)
	if s.config != nil {
		if s.config.TestSocks && destIP != nil {
			s.logger.Info("TestSocks: destination is an IP literal", "target", targetAddr)
		}
		if s.config.SafeSocks && destIP != nil {
			s.logger.Warn("SafeSocks rejected IP literal", "target", targetAddr)
			s.trySendReply(conn, replyConnectionNotAllowed, nil)
			return
		}
		if s.config.RejectInternal && destIP != nil && isInternalIP(destIP) {
			s.logger.Warn("ClientRejectInternalAddresses", "target", targetAddr)
			s.trySendReply(conn, replyConnectionNotAllowed, nil)
			return
		}
	}

	s.mu.Lock()
	circuitPool := s.circuitPool
	circuitForExit := s.circuitForExit
	s.mu.Unlock()

	// Build stream request for isolation validation
	streamReq := &stream.StreamRequest{
		Target:        targetAddr,
		SourceAddr:    conn.RemoteAddr(),
		SOCKSUsername: username,
	}

	// Validate stream request with isolation enforcer
	isolationResult := s.isolationEnforcer.ValidateStreamRequest(streamReq)
	if !isolationResult.Allowed {
		s.logger.Error("Stream isolation violation",
			"reason", isolationResult.Reason,
			"target", targetAddr,
			"username", username,
			"remote", conn.RemoteAddr())
		s.trySendReply(conn, replyConnectionNotAllowed, nil)
		return
	}

	// Log any warnings from isolation validation
	for _, warning := range isolationResult.Warnings {
		s.logger.Warn("Stream isolation warning", "warning", warning)
	}

	isolationKey := isolationResult.Key

	// If circuit pool is available, request a circuit (isolated or not)
	var circ *circuit.Circuit
	if circuitPool != nil {
		// AUDIT-HIGH-5: Use the parent context with timeout instead of creating a detached context
		// This ensures that server shutdown properly cancels in-flight circuit acquisitions
		timeoutCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		var err error
		allowExit := func(c *circuit.Circuit) bool {
			return c.AllowsExit(destIP, int(port))
		}
		circ, err = circuitPool.GetIf(timeoutCtx, isolationKey, allowExit)
		if err != nil {
			s.logger.Error("Failed to get circuit from pool", "error", err, "isolation_key", isolationKey)
			s.trySendReply(conn, replyGeneralFailure, nil)
			return
		}
		circ, err = replaceIfExitRejected(timeoutCtx, circ, destIP, int(port), circuitPool, circuitForExit, isolationKey)
		if err != nil {
			s.logger.Error("Exit policy rejects target", "target", targetAddr, "error", err)
			s.trySendReply(conn, replyNetworkUnreachable, nil)
			return
		}

		if isolationKey != nil {
			compatible, reason := s.isolationEnforcer.CheckCircuitCompatibility(circ.ID, isolationKey)
			if !compatible {
				s.logger.Error("Circuit isolation incompatibility",
					"circuit_id", circ.ID,
					"isolation_key", isolationKey.String(),
					"reason", reason)
				circuitPool.Put(circ)
				s.trySendReply(conn, replyConnectionNotAllowed, nil)
				return
			}
			s.isolationEnforcer.RegisterCircuit(circ.ID, isolationKey)
			s.logger.Info("Using isolated circuit",
				"circuit_id", circ.ID,
				"isolation_key", isolationKey.String(),
				"target", targetAddr)
		} else {
			s.logger.Info("Using non-isolated circuit",
				"circuit_id", circ.ID,
				"target", targetAddr)
		}

		defer circuitPool.Put(circ)
	} else {
		s.logger.Error("No circuit pool available for connection")
		s.trySendReply(conn, replyGeneralFailure, nil)
		return
	}

	// StreamID 由电路分配，与 RELAY_RESOLVE 共用，避免撞号。
	streamID, err := circ.AllocateStreamID()
	if err != nil {
		s.logger.Error("Failed to allocate stream ID", "error", err)
		s.trySendReply(conn, replyGeneralFailure, nil)
		return
	}
	defer circ.ReleaseStreamID(streamID)

	strm, err := s.streamMgr.CreateStreamWithID(streamID, circ.ID, hostStr, port)
	if err != nil {
		s.logger.Error("Failed to create stream", "error", err)
		s.trySendReply(conn, replyGeneralFailure, nil)
		return
	}
	defer s.streamMgr.RemoveStream(circ.ID, strm.ID)

	// Set isolation key on stream and register with enforcer (ROADMAP Phase 2.2)
	if isolationKey != nil {
		strm.SetIsolationKey(isolationKey)
		s.isolationEnforcer.RegisterStream(circ.ID, strm.ID)
		defer s.isolationEnforcer.UnregisterStream(circ.ID, strm.ID)
	}

	s.logger.Info("Created stream",
		"stream_id", strm.ID,
		"circuit_id", circ.ID,
		"target", targetAddr)
	s.publishStream(uint32(strm.ID), circ.ID, "NEW", targetAddr)

	// Update stream state
	strm.SetState(stream.StateConnecting)

	// Open the stream on the circuit (sends RELAY_BEGIN and waits for RELAY_CONNECTED)
	// AUDIT-MED-2 FIX: Pass ctx to respect connection-scoped context
	if err := circ.OpenStream(ctx, strm.ID, hostStr, port); err != nil {
		s.logger.Error("Failed to open stream", "stream_id", strm.ID, "error", err)
		s.publishStream(uint32(strm.ID), circ.ID, "FAILED", targetAddr)
		s.trySendReply(conn, replyHostUnreachable, nil)
		return
	}

	// Stream is now connected
	strm.SetState(stream.StateConnected)
	s.publishStream(uint32(strm.ID), circ.ID, "SUCCEEDED", targetAddr)

	s.logger.Info("Stream connected",
		"stream_id", strm.ID,
		"target", targetAddr)

	// Send SOCKS5 success reply
	s.trySendReply(conn, replySuccess, conn.LocalAddr())

	// Relay data bidirectionally between SOCKS client and Tor circuit
	s.relayDataThroughCircuit(ctx, conn, circ, strm)
	s.publishStream(uint32(strm.ID), circ.ID, "CLOSED", targetAddr)
}

// handshake performs SOCKS5 handshake and returns optional username for isolation
func (s *Server) handshake(conn net.Conn) (string, error) {
	// Read version and methods
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", fmt.Errorf("failed to read handshake header: %w", err)
	}

	version := header[0]
	nmethods := header[1]

	if version != socks5Version {
		// LOW-005 Fix: Version mismatch handling
		// Do not send a SOCKS5-formatted response to a non-SOCKS5 client.
		// Simply close the connection to avoid confusing clients speaking other protocols.
		// The connection will be closed by the caller when we return an error.
		return "", fmt.Errorf("unsupported SOCKS version: %d", version)
	}

	// Read methods
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", fmt.Errorf("failed to read methods: %w", err)
	}

	// Check which methods are supported
	supportsNoAuth := false
	supportsPassword := false
	for _, method := range methods {
		if method == authNone {
			supportsNoAuth = true
		}
		if method == authPassword {
			supportsPassword = true
		}
	}

	// Prefer password auth for isolation support, fall back to no auth
	var selectedMethod byte
	var username string
	if supportsPassword {
		selectedMethod = authPassword
	} else if supportsNoAuth {
		selectedMethod = authNone
	} else {
		// No acceptable methods
		response := []byte{socks5Version, authNoAccept}
		if _, err := conn.Write(response); err != nil {
			return "", fmt.Errorf("failed to write auth rejection: %w", err)
		}
		return "", fmt.Errorf("no acceptable authentication methods")
	}

	// Send method selection
	response := []byte{socks5Version, selectedMethod}
	if _, err := conn.Write(response); err != nil {
		return "", fmt.Errorf("failed to write method selection: %w", err)
	}

	// Perform username/password authentication if selected
	if selectedMethod == authPassword {
		var err error
		username, err = s.authenticatePassword(conn)
		if err != nil {
			return "", err
		}
	}

	return username, nil
}

// authenticatePassword performs username/password authentication (RFC 1929)
// Returns the username for circuit isolation purposes
func (s *Server) authenticatePassword(conn net.Conn) (string, error) {
	// Read version
	version := make([]byte, 1)
	if _, err := io.ReadFull(conn, version); err != nil {
		return "", fmt.Errorf("failed to read auth version: %w", err)
	}

	if version[0] != 0x01 {
		return "", fmt.Errorf("unsupported auth version: %d", version[0])
	}

	// Read username length
	ulenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, ulenBuf); err != nil {
		return "", fmt.Errorf("failed to read username length: %w", err)
	}
	ulen := int(ulenBuf[0])

	// Read username
	username := make([]byte, ulen)
	if _, err := io.ReadFull(conn, username); err != nil {
		return "", fmt.Errorf("failed to read username: %w", err)
	}

	// Read password length
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, plenBuf); err != nil {
		return "", fmt.Errorf("failed to read password length: %w", err)
	}
	plen := int(plenBuf[0])

	// Read password (we don't validate it, just use for isolation)
	password := make([]byte, plen)
	if _, err := io.ReadFull(conn, password); err != nil {
		return "", fmt.Errorf("failed to read password: %w", err)
	}

	// Send success response (version=1, status=0 for success)
	response := []byte{0x01, 0x00}
	if _, err := conn.Write(response); err != nil {
		return "", fmt.Errorf("failed to write auth response: %w", err)
	}

	return string(username), nil
}

// readRequest reads a SOCKS5 request and returns command type and target
func (s *Server) readRequest(conn net.Conn) (*requestInfo, error) {
	// Read request header
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("failed to read request header: %w", err)
	}

	version := header[0]
	cmd := header[1]
	// reserved := header[2]
	addrType := header[3]

	if version != socks5Version {
		s.trySendReply(conn, replyGeneralFailure, nil)
		return nil, fmt.Errorf("unsupported SOCKS version: %d", version)
	}

	// Validate command
	switch cmd {
	case cmdConnect:
		// Always supported
	case cmdResolve, cmdResolvePTR:
		// DNS resolution commands - check if enabled
		if !s.config.EnableDNSResolution {
			s.trySendReply(conn, replyCommandNotSupported, nil)
			return nil, fmt.Errorf("DNS resolution disabled (command: 0x%02X)", cmd)
		}
	case cmdBind, cmdUDP:
		// Not supported
		s.trySendReply(conn, replyCommandNotSupported, nil)
		return nil, fmt.Errorf("unsupported command: 0x%02X", cmd)
	default:
		s.trySendReply(conn, replyCommandNotSupported, nil)
		return nil, fmt.Errorf("unknown command: 0x%02X", cmd)
	}

	// Read address
	var addr string
	switch addrType {
	case addrIPv4:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			s.trySendReply(conn, replyGeneralFailure, nil)
			return nil, fmt.Errorf("failed to read IPv4 address: %w", err)
		}
		addr = net.IP(ip).String()

	case addrDomain:
		domainLen := make([]byte, 1)
		if _, err := io.ReadFull(conn, domainLen); err != nil {
			s.trySendReply(conn, replyGeneralFailure, nil)
			return nil, fmt.Errorf("failed to read domain length: %w", err)
		}

		domain := make([]byte, domainLen[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			s.trySendReply(conn, replyGeneralFailure, nil)
			return nil, fmt.Errorf("failed to read domain: %w", err)
		}
		addr = string(domain)

	case addrIPv6:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			s.trySendReply(conn, replyGeneralFailure, nil)
			return nil, fmt.Errorf("failed to read IPv6 address: %w", err)
		}
		addr = net.IP(ip).String()

	default:
		s.trySendReply(conn, replyAddressNotSupported, nil)
		return nil, fmt.Errorf("unsupported address type: %d", addrType)
	}

	// Read port
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		s.trySendReply(conn, replyGeneralFailure, nil)
		return nil, fmt.Errorf("failed to read port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBytes)

	// Format target address based on command
	var targetAddr string
	if cmd == cmdResolve {
		// For RESOLVE, we only need the hostname (port is ignored but must be read)
		targetAddr = addr
	} else if cmd == cmdResolvePTR {
		// For RESOLVE_PTR, we need the IP address (port is ignored)
		targetAddr = addr
	} else {
		// IPv6 必须是 [addr]:port，否则 SplitHostPort 失败，无法按 p6 选路
		targetAddr = net.JoinHostPort(addr, strconv.Itoa(int(port)))
	}

	return &requestInfo{
		cmd:        cmd,
		targetAddr: targetAddr,
	}, nil
}

// trySendReply 尽力把 SOCKS5 应答写给客户端；对端已断开时只记日志。
func (s *Server) trySendReply(conn net.Conn, reply byte, bindAddr net.Addr) {
	if err := s.sendReply(conn, reply, bindAddr); err != nil {
		s.logger.Debug("SOCKS reply not sent", "error", err)
	}
}

// sendReply sends a SOCKS5 reply
func (s *Server) sendReply(conn net.Conn, reply byte, bindAddr net.Addr) error {
	// Build reply
	response := make([]byte, 4)
	response[0] = socks5Version
	response[1] = reply
	response[2] = 0x00 // Reserved

	// Add bind address
	if bindAddr != nil {
		host, portStr, err := net.SplitHostPort(bindAddr.String())
		if err != nil {
			// Use default
			response[3] = addrIPv4
			response = append(response, 0, 0, 0, 0, 0, 0)
		} else {
			ip := net.ParseIP(host)
			if ip == nil {
				response[3] = addrIPv4
				response = append(response, 0, 0, 0, 0)
			} else if ip4 := ip.To4(); ip4 != nil {
				response[3] = addrIPv4
				response = append(response, ip4...)
			} else {
				response[3] = addrIPv6
				response = append(response, ip...)
			}

			// Add port
			var port uint16
			if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
				port = 0
			}
			portBytes := make([]byte, 2)
			binary.BigEndian.PutUint16(portBytes, port)
			response = append(response, portBytes...)
		}
	} else {
		// No bind address
		response[3] = addrIPv4
		response = append(response, 0, 0, 0, 0, 0, 0)
	}

	if _, err := conn.Write(response); err != nil {
		return fmt.Errorf("failed to write reply: %w", err)
	}

	return nil
}

// relayDataThroughCircuit relays data bidirectionally between SOCKS client and Tor circuit
// This implements the core stream protocol: reading from the SOCKS connection and sending
// RELAY_DATA cells to the circuit, and vice versa.
func (s *Server) relayDataThroughCircuit(ctx context.Context, socksConn net.Conn, circ *circuit.Circuit, strm *stream.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)

	// SOCKS client -> Tor circuit (RELAY_DATA cells)
	// Read data from the SOCKS connection and send it through the circuit
	go func() {
		defer wg.Done()

		maxDataSize := circ.RelayDataMax()
		buf := make([]byte, maxDataSize)

		for {
			// Set read deadline to detect idle connections
			if err := socksConn.SetReadDeadline(time.Now().Add(5 * time.Minute)); err != nil {
				s.logger.Debug("Failed to set read deadline", "error", err)
			}

			n, err := socksConn.Read(buf)
			if err != nil {
				if err != io.EOF {
					s.logger.Debug("SOCKS read error", "stream_id", strm.ID, "error", err)
				}
				// Send RELAY_END to exit node
				endReason := byte(6) // REASON_DONE
				if err := circ.EndStream(strm.ID, endReason); err != nil {
					s.logger.Debug("Failed to send RELAY_END", "stream_id", strm.ID, "error", err)
				}
				return
			}

			if n == 0 {
				continue
			}

			// Send data as RELAY_DATA cell
			if err := circ.WriteToStream(strm.ID, buf[:n]); err != nil {
				s.logger.Error("Failed to send RELAY_DATA", "stream_id", strm.ID, "error", err)
				return
			}

			s.logger.Debug("Sent data to circuit",
				"stream_id", strm.ID,
				"bytes", n)
		}
	}()

	// Tor circuit -> SOCKS client (RELAY_DATA cells)
	// Read relay cells from the circuit and write data to the SOCKS connection
	go func() {
		defer wg.Done()

		for {
			// Read data from circuit for this stream
			data, err := circ.ReadFromStream(ctx, strm.ID)
			if err != nil {
				if err == io.EOF {
					s.logger.Debug("Circuit closed", "stream_id", strm.ID)
				} else {
					s.logger.Debug("Circuit receive error", "stream_id", strm.ID, "error", err)
				}
				// Close SOCKS connection
				if err := socksConn.Close(); err != nil {
					s.logger.Debug("Failed to close SOCKS connection", "stream_id", strm.ID, "error", err)
				}
				return
			}

			// Write to SOCKS client
			if _, err := socksConn.Write(data); err != nil {
				s.logger.Error("Failed to write to SOCKS client", "stream_id", strm.ID, "error", err)
				// Send RELAY_END to exit node
				endReason := byte(6) // REASON_DONE
				if err := circ.EndStream(strm.ID, endReason); err != nil {
					s.logger.Debug("Failed to send RELAY_END", "stream_id", strm.ID, "error", err)
				}
				return
			}

			s.logger.Debug("Sent data to SOCKS client",
				"stream_id", strm.ID,
				"bytes", len(data))
		}
	}()

	// Wait for both goroutines to finish
	wg.Wait()

	s.logger.Info("Data relay finished", "stream_id", strm.ID)
}

// relayOnionServiceData 在会合电路上 RELAY_BEGIN 后双向转发应用数据。
func (s *Server) relayOnionServiceData(ctx context.Context, socksConn net.Conn, circuitID uint32, onionHost string, port uint16) error {
	circ, err := s.circuitMgr.GetCircuit(circuitID)
	if err != nil {
		return fmt.Errorf("failed to get rendezvous circuit %d: %w", circuitID, err)
	}

	streamID, err := circ.AllocateStreamID()
	if err != nil {
		return fmt.Errorf("allocate stream: %w", err)
	}
	defer circ.ReleaseStreamID(streamID)

	beginTarget := onionHost
	if beginTarget == "" {
		beginTarget = "0.0.0.0"
	}
	if err := circ.OpenStream(ctx, streamID, beginTarget, port); err != nil {
		return fmt.Errorf("RELAY_BEGIN to onion: %w", err)
	}
	s.logger.Info("Onion stream connected",
		"circuit_id", circuitID, "stream_id", streamID, "port", port)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		maxDataSize := circ.RelayDataMax()
		buf := make([]byte, maxDataSize)
		for {
			if err := socksConn.SetReadDeadline(time.Now().Add(5 * time.Minute)); err != nil {
				s.logger.Debug("Failed to set read deadline", "error", err)
			}
			n, err := socksConn.Read(buf)
			if err != nil {
				endCell := &cell.RelayCell{Command: cell.RelayEnd, StreamID: streamID, Data: []byte{6}}
				_ = circ.SendRelayCell(endCell)
				return
			}
			if n == 0 {
				continue
			}
			dataCell := &cell.RelayCell{Command: cell.RelayData, StreamID: streamID, Data: buf[:n]}
			if err := circ.SendRelayCell(dataCell); err != nil {
				s.logger.Error("Failed to send RELAY_DATA (onion)", "error", err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			relayCell, err := circ.ReceiveRelayCell(ctx)
			if err != nil {
				_ = socksConn.Close()
				return
			}
			if relayCell.StreamID != streamID {
				continue
			}
			switch relayCell.Command {
			case cell.RelayData:
				if _, err := socksConn.Write(relayCell.Data); err != nil {
					return
				}
			case cell.RelayEnd:
				reason := byte(0)
				if len(relayCell.Data) > 0 {
					reason = relayCell.Data[0]
				}
				s.logger.Info("Onion stream RELAY_END",
					"circuit_id", circuitID, "stream_id", streamID, "reason", reason)
				_ = socksConn.Close()
				return
			}
		}
	}()

	wg.Wait()
	s.logger.Info("Onion service data relay finished", "circuit_id", circuitID)
	return nil
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	var err error
	s.shutdownOnce.Do(func() {
		s.logger.Info("Shutting down SOCKS5 server")
		close(s.shutdown)

		// Close listener
		s.closeListener.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.listener != nil {
				if err := s.listener.Close(); err != nil {
					s.logger.Error("Failed to close listener", "function", "Shutdown", "error", err)
				}
			}
		})

		// Close active connections
		s.mu.Lock()
		for conn := range s.activeConns {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.logger.Error("Failed to close active connection", "function", "Shutdown", "error", err)
			}
		}
		s.mu.Unlock()

		s.logger.Info("SOCKS5 server shutdown complete")
	})
	return err
}

// Address returns the server address
func (s *Server) Address() string {
	return s.address
}

// handleResolve handles SOCKS5 RESOLVE command (0xF0)
// Resolves a hostname to IP address(es) through the Tor network
func (s *Server) handleResolve(ctx context.Context, conn net.Conn, hostname string) {
	if s.config.Mappings != nil {
		name, ip, err := s.config.Mappings.Resolve(hostname, false)
		if err != nil {
			s.trySendDNSReply(conn, replyHostUnreachable, nil, 0)
			return
		}
		if ip != nil {
			s.trySendDNSReply(conn, replySuccess, []net.IP{ip}, 0)
			return
		}
		hostname = name
	}
	s.logger.Info("DNS RESOLVE request", "hostname", hostname)

	// Set timeout for DNS resolution
	resolveCtx, cancel := context.WithTimeout(ctx, s.config.DNSTimeout)
	defer cancel()

	// Get or create a circuit for the resolution
	s.mu.Lock()
	circuitPool := s.circuitPool
	s.mu.Unlock()

	if circuitPool == nil {
		s.logger.Error("No circuit pool available for DNS resolution")
		s.trySendDNSReply(conn, replyGeneralFailure, nil, 0)
		return
	}

	circ, err := circuitPool.Get(resolveCtx)
	if err != nil || circ == nil {
		s.logger.Error("Failed to get circuit for DNS resolution", "error", err)
		s.trySendDNSReply(conn, replyGeneralFailure, nil, 0)
		return
	}
	defer circuitPool.Put(circ)

	// Perform DNS resolution through Tor circuit using RELAY_RESOLVE cells
	s.logger.Debug("Resolving hostname through Tor circuit",
		"hostname", hostname,
		"circuit_id", circ.ID)

	result, err := circ.ResolveHostname(resolveCtx, hostname)
	if err != nil {
		s.logger.Error("DNS resolution failed",
			"hostname", hostname,
			"circuit_id", circ.ID,
			"error", err)
		s.trySendDNSReply(conn, replyHostUnreachable, nil, 0)
		return
	}

	// Check if we got IP addresses
	if len(result.Addresses) == 0 {
		s.logger.Warn("DNS resolution returned no addresses",
			"hostname", hostname,
			"circuit_id", circ.ID)
		s.trySendDNSReply(conn, replyHostUnreachable, nil, 0)
		return
	}

	s.logger.Info("DNS resolution successful",
		"hostname", hostname,
		"ip", result.Addresses[0],
		"ttl", result.TTL,
		"circuit_id", circ.ID)

	// Send success response with resolved IP addresses
	s.trySendDNSReply(conn, replySuccess, result.Addresses, result.TTL)
}

// handleResolvePTR handles SOCKS5 RESOLVE_PTR command (0xF1)
// Performs reverse DNS lookup (IP to hostname) through the Tor network
func (s *Server) handleResolvePTR(ctx context.Context, conn net.Conn, ipAddr string) {
	s.logger.Info("DNS RESOLVE_PTR request", "ip", ipAddr)

	// Set timeout for DNS resolution
	resolveCtx, cancel := context.WithTimeout(ctx, s.config.DNSTimeout)
	defer cancel()

	// Validate IP address
	ip := net.ParseIP(ipAddr)
	if ip == nil {
		s.logger.Error("Invalid IP address for RESOLVE_PTR", "ip", ipAddr)
		s.trySendDNSReply(conn, replyAddressNotSupported, nil, 0)
		return
	}
	if s.config.Mappings != nil {
		host, _, err := s.config.Mappings.Rewrite(ipAddr, "")
		if err != nil {
			s.trySendDNSReply(conn, replyHostUnreachable, nil, 0)
			return
		}
		if ip = net.ParseIP(host); ip == nil {
			s.trySendDNSReplyHostname(conn, replySuccess, host, 0)
			return
		}
	}

	// Get or create a circuit for the resolution
	s.mu.Lock()
	circuitPool := s.circuitPool
	s.mu.Unlock()

	if circuitPool == nil {
		s.logger.Error("No circuit pool available for reverse DNS")
		s.trySendDNSReply(conn, replyGeneralFailure, nil, 0)
		return
	}

	circ, err := circuitPool.Get(resolveCtx)
	if err != nil {
		s.logger.Error("Failed to get circuit for reverse DNS", "error", err)
		s.trySendDNSReply(conn, replyGeneralFailure, nil, 0)
		return
	}
	if circ == nil {
		s.logger.Error("Failed to get circuit for reverse DNS: circuit is nil")
		s.trySendDNSReply(conn, replyGeneralFailure, nil, 0)
		return
	}
	defer circuitPool.Put(circ)

	// Perform reverse DNS lookup through Tor circuit using RELAY_RESOLVE cells
	s.logger.Debug("Performing reverse DNS lookup through Tor circuit",
		"ip", ipAddr,
		"circuit_id", circ.ID)

	result, err := circ.ResolveIP(resolveCtx, ip)
	if err != nil {
		s.logger.Error("Reverse DNS lookup failed",
			"ip", ipAddr,
			"circuit_id", circ.ID,
			"error", err)
		s.trySendDNSReply(conn, replyHostUnreachable, nil, 0)
		return
	}

	// For reverse DNS, we expect a hostname result
	if result.Hostname == "" {
		s.logger.Warn("Reverse DNS lookup returned no hostname",
			"ip", ipAddr,
			"circuit_id", circ.ID)
		s.trySendDNSReply(conn, replyHostUnreachable, nil, 0)
		return
	}

	s.logger.Info("Reverse DNS lookup successful",
		"ip", ipAddr,
		"hostname", result.Hostname,
		"ttl", result.TTL,
		"circuit_id", circ.ID)

	// For RESOLVE_PTR, we send back the hostname as an address
	// The SOCKS5 protocol extension uses the same format but with domain type
	s.trySendDNSReplyHostname(conn, replySuccess, result.Hostname, result.TTL)
}

// trySendDNSReply 只返回首个地址，符合 Tor SOCKS5 的单地址应答格式。
func (s *Server) trySendDNSReply(conn net.Conn, status byte, addresses []net.IP, ttl uint32) {
	if err := s.sendDNSReply(conn, status, addresses, ttl); err != nil {
		s.logger.Debug("SOCKS DNS reply not sent", "error", err)
	}
}

func (s *Server) sendDNSReply(conn net.Conn, status byte, addresses []net.IP, ttl uint32) error {
	// Build basic reply header
	response := make([]byte, 4)
	response[0] = socks5Version
	response[1] = status
	response[2] = 0x00 // Reserved

	if status != replySuccess || len(addresses) == 0 {
		// Error response - no address
		response[3] = addrIPv4
		response = append(response, 0, 0, 0, 0) // Null IPv4
		ttl = 0
	} else {
		// Success response with first address
		// (Multiple addresses would require extensions)
		ip := addresses[0]
		if ip4 := ip.To4(); ip4 != nil {
			response[3] = addrIPv4
			response = append(response, ip4...)
		} else {
			response[3] = addrIPv6
			response = append(response, ip.To16()...)
		}
	}

	_, err := conn.Write(s.finishDNSReply(response, ttl))
	return err
}

func (s *Server) finishDNSReply(response []byte, ttl uint32) []byte {
	if s.config != nil && s.config.TorDNSReply {
		return append(response, 0, 0)
	}
	return binary.BigEndian.AppendUint32(response, ttl)
}

// trySendDNSReplyHostname 使用域名地址类型返回反向查询结果。
func (s *Server) trySendDNSReplyHostname(conn net.Conn, status byte, hostname string, ttl uint32) {
	if err := s.sendDNSReplyHostname(conn, status, hostname, ttl); err != nil {
		s.logger.Debug("SOCKS reverse DNS reply not sent", "error", err)
	}
}

func (s *Server) sendDNSReplyHostname(conn net.Conn, status byte, hostname string, ttl uint32) error {
	// Build basic reply header
	response := make([]byte, 4)
	response[0] = socks5Version
	response[1] = status
	response[2] = 0x00       // Reserved
	response[3] = addrDomain // Address type = domain name

	if status != replySuccess || hostname == "" {
		// Error response - empty hostname
		response = append(response, 0) // Length = 0
		ttl = 0
	} else {
		// Success response with hostname
		hostnameBytes := []byte(hostname)

		// Validate hostname length doesn't exceed 255 bytes (SOCKS5 protocol limit)
		if len(hostnameBytes) > 255 {
			s.logger.Error("Hostname too long for SOCKS5 protocol",
				"hostname", hostname,
				"length", len(hostnameBytes))
			// Send error response
			response[1] = replyGeneralFailure
			response = append(response, 0) // Length = 0
			if _, writeErr := conn.Write(s.finishDNSReply(response, 0)); writeErr != nil {
				return fmt.Errorf("hostname length %d exceeds 255 byte limit: write error: %w", len(hostnameBytes), writeErr)
			}
			return fmt.Errorf("hostname length %d exceeds 255 byte limit", len(hostnameBytes))
		}

		response = append(response, security.ByteLen(len(hostnameBytes)))
		response = append(response, hostnameBytes...)
	}

	_, err := conn.Write(s.finishDNSReply(response, ttl))
	return err
}

// ListenerAddr returns the actual listener address once the server is ready.
// This method blocks until the listener is initialized.
func (s *Server) ListenerAddr() net.Addr {
	// Wait for listener to be ready
	<-s.listenerReady
	return s.BoundAddr()
}

// BoundAddr 在监听前返回 nil，查询状态时不等待启动。
func (s *Server) BoundAddr() net.Addr {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.listener != nil {
		return s.listener.Addr()
	}
	return nil
}

// ApplyAddressMap 按 C Tor MapAddress 查找（主机名大小写不敏感）。
func ApplyAddressMap(m map[string]string, targetAddr string) string {
	return applyAddressMap(m, targetAddr)
}

func applyAddressMap(m map[string]string, targetAddr string) string {
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		if to, ok := m[strings.ToLower(targetAddr)]; ok {
			return to
		}
		return ""
	}
	if to, ok := m[strings.ToLower(host)]; ok {
		if _, _, err := net.SplitHostPort(to); err == nil {
			return to
		}
		return net.JoinHostPort(to, port)
	}
	return ""
}

// IsInternalIP 判断是否为回环/私网/链路本地/未指定地址。
func IsInternalIP(ip net.IP) bool {
	return isInternalIP(ip)
}

func isInternalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
