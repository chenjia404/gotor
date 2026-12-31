// Package client provides the high-level Tor client orchestration.
// This package integrates all components (directory, circuit, socks) into a functional client.
package client

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opd-ai/go-tor/pkg/addrmap"
	"github.com/opd-ai/go-tor/pkg/autoconfig"
	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/config"
	"github.com/opd-ai/go-tor/pkg/control"
	"github.com/opd-ai/go-tor/pkg/datadir"
	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/dnsport"
	"github.com/opd-ai/go-tor/pkg/health"
	"github.com/opd-ai/go-tor/pkg/httpmetrics"
	"github.com/opd-ai/go-tor/pkg/httptunnel"
	"github.com/opd-ai/go-tor/pkg/logger"
	"github.com/opd-ai/go-tor/pkg/metrics"
	"github.com/opd-ai/go-tor/pkg/onion"
	"github.com/opd-ai/go-tor/pkg/path"
	"github.com/opd-ai/go-tor/pkg/pool"
	"github.com/opd-ai/go-tor/pkg/ratelimit"
	"github.com/opd-ai/go-tor/pkg/socks"
)

// parseIsolationLevel converts a string isolation level to circuit.IsolationLevel
func parseIsolationLevel(level string) circuit.IsolationLevel {
	parsed, err := circuit.ParseIsolationLevel(level)
	if err != nil {
		return circuit.IsolationNone
	}
	return parsed
}

// isolationModeFor 在配置了电路隔离时启用 SOCKS 侧强制，否则保持 off。
func isolationModeFor(cfg *config.Config) string {
	if cfg == nil {
		return "off"
	}
	if cfg.IsolationLevel != "" && cfg.IsolationLevel != "none" {
		return "strict"
	}
	if cfg.IsolateDestinations || cfg.IsolateSOCKSAuth || cfg.IsolateClientPort || cfg.IsolateClientProtocol {
		return "strict"
	}
	return "off"
}

// Client represents a Tor client instance
type Client struct {
	controller    *networkController
	owner         *Client // 受控网络实例共用宿主的地址映射和事件订阅
	config        *config.Config
	logger        *logger.Logger
	directory     *directory.Client
	circuitMgr    *circuit.Manager
	socksServer   *socks.Server
	addresses     *addrmap.Table
	controlServer *control.Server
	metricsServer *httpmetrics.Server
	healthMonitor *health.Monitor
	pathSelector  *path.Selector
	guardManager  *path.GuardManager
	vanguards     *path.VanguardSet
	metrics       *metrics.Metrics
	dirLock       *datadir.Lock
	dirLockMu     sync.Mutex
	httpTunnel    *httptunnel.Server
	dnsServer     *dnsport.Server
	pidFile       string

	// Circuit management with advanced pooling (Phase 9.4)
	circuitPool        *pool.CircuitPool
	circuitRateLimiter *ratelimit.RateLimiter // Rate limiter for circuit creation
	circuits           []*circuit.Circuit     // Legacy circuit list for backward compatibility
	circuitsMu         sync.RWMutex

	// Bandwidth tracking (for BW events)
	bytesRead    uint64
	bytesWritten uint64
	bwMu         sync.Mutex

	// Lifecycle management
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	shutdown     chan struct{}
	shutdownOnce sync.Once

	// Padding=2 / proposal 302：共识 circpad_* 缓存，供 HS setup 机使用
	circpadCfg   circuit.CircpadConfig
	circpadCfgMu sync.RWMutex

	hostedMu       sync.Mutex
	hostedServices []*onion.Service
}

// New creates a new Tor client
func New(cfg *config.Config, log *logger.Logger) (*Client, error) {
	return newClient(cfg, log, nil)
}

func newClient(cfg *config.Config, log *logger.Logger, owner *Client) (*Client, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if log == nil {
		log = logger.NewDefault()
	}

	addresses, err := addrmap.New(cfg.VirtualAddrNetworkIPv4, cfg.VirtualAddrNetworkIPv6, mapAddressToMap(cfg.MapAddress))
	if err != nil {
		return nil, err
	}
	if cfg.AutomapHostsOnResolve {
		addresses.EnableAutomap(cfg.AutomapHostsSuffixes)
	}
	if owner != nil {
		addresses = owner.addresses
	}

	// Ensure data directory exists with proper permissions
	if err := autoconfig.EnsureDataDir(cfg.DataDirectory); err != nil {
		return nil, fmt.Errorf("failed to create data directory: %w", err)
	}

	// DataDirectory lock 在 Start 获取，避免仅 New() 的测试在 Windows 上无法删除 lock 文件。

	// Cleanup any temporary files from previous runs
	if err := autoconfig.CleanupTempFiles(cfg.DataDirectory); err != nil {
		log.Warn("Failed to cleanup temporary files", "error", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Initialize directory client
	dirClient := directory.NewClient(log)
	cacheDir := cfg.EffectiveCacheDirectory()
	if err := dirClient.EnableCertDiskCache(cfg.DataDirectory); err != nil {
		cancel()
		return nil, fmt.Errorf("failed to enable authority cert disk cache: %w", err)
	}
	if err := dirClient.EnableConsensusDiskCache(cacheDir); err != nil {
		cancel()
		return nil, fmt.Errorf("failed to enable consensus disk cache: %w", err)
	}
	if cfg.ORPort > 0 && !cfg.ClientOnly && (cfg.DirCache || cfg.DirPort > 0) {
		if err := dirClient.EnableNSConsensusDiskCache(cacheDir); err != nil {
			cancel()
			return nil, fmt.Errorf("failed to enable ns consensus disk cache: %w", err)
		}
	}
	if err := dirClient.EnableMicrodescDiskCache(cacheDir); err != nil {
		cancel()
		return nil, fmt.Errorf("failed to enable microdesc disk cache: %w", err)
	}
	dirClient.SetAvoidDiskWrites(cfg.AvoidDiskWrites)
	dirClient.ApplyFallbackDirs(cfg.FallbackDirs, cfg.UseDefaultFallbackDirs)

	// Initialize circuit manager
	circuitMgr := circuit.NewManager()

	// Initialize circuit rate limiter if configured
	var circuitRateLimiter *ratelimit.RateLimiter
	if cfg.CircuitCreationsPerSecond > 0 && cfg.CircuitCreationsBurst > 0 {
		circuitRateLimiter = ratelimit.NewRateLimiter(cfg.CircuitCreationsPerSecond, cfg.CircuitCreationsBurst)
		log.Info("Circuit rate limiting enabled",
			"rate", cfg.CircuitCreationsPerSecond,
			"burst", cfg.CircuitCreationsBurst)
	}

	// Initialize SOCKS5 server with isolation config
	listenAddr := cfg.SocksListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1"
	}
	socksAddr := net.JoinHostPort(listenAddr, strconv.Itoa(cfg.SocksPort))
	socksMaxConns := cfg.ConnLimit
	if socksMaxConns < 1 {
		socksMaxConns = 1000
	}
	socksConfig := &socks.Config{
		Endpoints:           cfg.TorSocksEndpoints(),
		UnixGroupWritable:   cfg.UnixSocksGroupWritable,
		MaxConnections:      socksMaxConns,
		IsolationLevel:      parseIsolationLevel(cfg.IsolationLevel),
		IsolateDestinations: cfg.IsolateDestinations,
		IsolateSOCKSAuth:    cfg.IsolateSOCKSAuth,
		IsolateClientPort:   cfg.IsolateClientPort,
		IsolationMode:       isolationModeFor(cfg),
		SafeSocks:           cfg.SafeSocks,
		TestSocks:           cfg.TestSocks,
		RejectInternal:      cfg.ClientRejectInternalAddresses,
		Mappings:            addresses,
		EnableDNSResolution: true,
		DNSTimeout:          socks.DefaultConfig().DNSTimeout,
		TorDNSReply:         true,
	}
	if cfg.SocksUnixPath != "" {
		socksAddr = cfg.SocksUnixPath
		socksConfig.Network = "unix"
	}
	socksServer := socks.NewServerWithConfig(socksAddr, circuitMgr, log, socksConfig)

	// Initialize guard manager for persistent guard nodes
	guardMgr, err := path.NewGuardManager(cfg.DataDirectory, log)
	if err != nil {
		cancel() // Clean up context on error
		return nil, fmt.Errorf("failed to create guard manager: %w", err)
	}

	vset := path.NewVanguardSet(path.VanguardConfig{
		StatePath: filepath.Join(cfg.DataDirectory, datadir.StateFileName),
		AvoidDisk: cfg.AvoidDiskWrites,
	}, log)
	if err := vset.Load(); err != nil {
		log.Warn("vanguards load failed", "error", err)
	}

	client := &Client{
		owner:              owner,
		config:             cfg,
		logger:             log.Component("client"),
		directory:          dirClient,
		circuitMgr:         circuitMgr,
		circuitRateLimiter: circuitRateLimiter,
		socksServer:        socksServer,
		addresses:          addresses,
		guardManager:       guardMgr,
		vanguards:          vset,
		metrics:            metrics.New(),
		healthMonitor:      health.NewMonitor(),
		circuits:           make([]*circuit.Circuit, 0),
		ctx:                ctx,
		cancel:             cancel,
		shutdown:           make(chan struct{}),
		pidFile:            cfg.PidFile,
	}

	// Initialize control protocol server
	controlHost := cfg.ControlListenAddr
	if controlHost == "" {
		controlHost = "127.0.0.1"
	}
	controlAddr := net.JoinHostPort(controlHost, strconv.Itoa(cfg.ControlPort))
	if cfg.ControlSocket != "" && !cfg.ControlPortAuto && cfg.ControlPort <= 0 {
		controlAddr = cfg.ControlSocket
	}
	if ip := net.ParseIP(controlHost); ip != nil && !ip.IsLoopback() && (cfg.ControlPort > 0 || cfg.ControlPortAuto) {
		log.Warn("ControlPort 绑定非回环地址，必须启用 Cookie 或口令认证", "addr", controlAddr)
	}
	cfg.EnsureControlAuth()
	auth := control.AuthOptions{
		Password:              cfg.ControlPassword,
		HashedControlPassword: cfg.HashedControlPassword,
		CookieAuthentication:  cfg.CookieAuthentication,
		CookieAuthFile:        cfg.CookieAuthFile,
		RequireAuth:           !cfg.AllowUnauthenticatedControl,
	}
	if auth.CookieAuthFile == "" && cfg.CookieAuthentication && cfg.DataDirectory != "" {
		auth.CookieAuthFile = filepath.Join(cfg.DataDirectory, "control_auth_cookie")
	}
	client.controlServer = control.NewTorServer(controlAddr, &clientStatsAdapter{client: client}, auth, log)
	client.controlServer.SetAddressMap(addresses)
	client.controlServer.SetPortFile(cfg.ControlPortWriteToFile)
	if cfg.ControlSocket != "" && !cfg.ControlPortAuto && cfg.ControlPort <= 0 {
		client.controlServer.SetNetwork("unix")
	}
	client.controlServer.SetNewnymHandler(func() {
		client.activeClient().handleNewnym()
	})
	client.controlServer.SetShutdownHandler(func() {
		_ = client.Stop()
	})
	client.socksServer.SetEventPublisher(&controlEventBridge{dispatcher: client.eventServer().GetEventDispatcher()})

	// Initialize HTTP metrics server if enabled
	if cfg.EnableMetrics && cfg.MetricsPort > 0 {
		metricsHost := cfg.MetricsListenAddr
		if metricsHost == "" {
			metricsHost = "127.0.0.1"
		}
		metricsAddr := net.JoinHostPort(metricsHost, strconv.Itoa(cfg.MetricsPort))
		client.metricsServer = httpmetrics.NewServer(metricsAddr, client.metrics, client.healthMonitor, log)
	}

	return client, nil
}

// SetControlShutdownHandler 将控制口的关闭请求交给宿主处理，须在 Start 前设置。
// 默认由客户端自行停止，接管后宿主负责调用 Stop 并释放其余资源。
func (c *Client) SetControlShutdownHandler(handler func()) {
	if handler != nil {
		c.controlServer.SetShutdownHandler(handler)
	}
}

// Start starts the Tor client and all its components
func (c *Client) Start(ctx context.Context) error {
	c.logger.Info("Starting Tor client")

	// Merge contexts - respect both parent context and internal context
	ctx = c.mergeContexts(ctx, c.ctx)

	lock, err := datadir.TryLock(c.config.DataDirectory)
	if err != nil {
		return err
	}
	c.dirLockMu.Lock()
	c.dirLock = lock
	c.dirLockMu.Unlock()
	started := false
	defer func() {
		if !started {
			if c.pidFile != "" {
				_ = datadir.RemovePidFile(c.pidFile)
			}
			c.releaseDirLock()
		}
	}()

	if c.pidFile != "" {
		if err := datadir.WritePidFile(c.pidFile); err != nil {
			return fmt.Errorf("write PidFile: %w", err)
		}
	}

	if c.controller != nil {
		err = c.controller.start(ctx)
	} else {
		err = c.startServices(ctx)
	}
	started = err == nil
	return err
}

func (c *Client) startServices(ctx context.Context) error {
	if c.config.UseBridges && !c.config.DisableNetwork {
		return fmt.Errorf("尚未接通网桥传输，禁止回退为直连")
	}
	// Step 1: Fetch network consensus (path selector will do this)
	c.logger.Info("Initializing path selector...")

	// Step 2: Initialize path selector with guard persistence and update consensus
	c.pathSelector = path.NewSelectorWithGuards(c.directory, c.guardManager, c.logger)
	if c.config.DisableNetwork {
		c.logger.Info("DisableNetwork: skipping consensus and circuit build")
		if err := c.prepareOfflineOnionIdentities(); err != nil {
			return err
		}
	} else if err := c.loadInitialConsensus(ctx); err != nil {
		return err
	}
	if !c.config.DisableNetwork && c.directory != nil && c.directory.NSConsensusCacheEnabled() {
		if err := c.directory.FetchNSConsensusDocument(ctx); err != nil {
			c.logger.Warn("ns consensus for DirCache not stored", "error", err)
		}
	}
	if !c.config.DisableNetwork {
		c.refreshCircpadConfig()
		c.refreshVanguardParams()
	}
	c.logger.Info("Path selector initialized")

	// 配置 SOCKS 侧洋葱客户端（HSDir / BEGIN_DIR / 电路适配器）
	if !c.config.DisableNetwork {
		if relays := c.pathSelector.GetRelays(); len(relays) > 0 {
			onionBuilder := circuit.NewBuilder(c.circuitMgr, c.logger)
			onionBuilder.SetCCParams(circuit.CCParamsFromConsensus(c.directory.LastConsensusParams()))
			c.attachORTrafficCount(onionBuilder)
			c.socksServer.SetOnionPathDefense(c.vanguards, c.guardManager)
			c.socksServer.SetOnionNetwork(relays, onionBuilder, c.circuitMgr, c.directory)
		}
		if c.config.ClientOnionAuthDir != "" && c.socksServer != nil {
			if n, err := c.socksServer.LoadOnionAuthDir(c.config.ClientOnionAuthDir); err != nil {
				c.logger.Warn("ClientOnionAuthDir", "error", err)
			} else if n > 0 {
				c.logger.Info("loaded onion client auth", "count", n)
			}
		}

		// Publish NS and NEWDESC events for the new consensus
		if relays := c.pathSelector.GetRelays(); len(relays) > 0 {
			c.publishNewDescEvents(relays)
			c.publishConsensusEvents(relays)
		}
	}

	// Step 3: Clean up expired guards
	c.guardManager.CleanupExpired()

	// Step 3.5: Update guard metrics
	guardStats := c.guardManager.GetStats()
	c.metrics.GuardsActive.Set(int64(guardStats.TotalGuards))
	c.metrics.GuardsConfirmed.Set(int64(guardStats.ConfirmedGuards))

	// Step 3.6: Initialize circuit pool if prebuilding is enabled (Phase 9.4)
	if c.config.EnableCircuitPrebuilding && !c.config.DisableNetwork {
		c.logger.Info("Initializing circuit pool with prebuilding",
			"min_size", c.config.CircuitPoolMinSize,
			"max_size", c.config.CircuitPoolMaxSize)

		poolCfg := &pool.CircuitPoolConfig{
			MinCircuits:     c.config.CircuitPoolMinSize,
			MaxCircuits:     c.config.CircuitPoolMaxSize,
			PrebuildEnabled: true,
			RebuildInterval: c.circuitCheckPeriod(),
		}
		c.circuitPool = pool.NewCircuitPoolWithContext(ctx, poolCfg, c.circuitBuilderFunc(), c.logger)

		// Wire circuit pool to SOCKS server for stream isolation
		c.socksServer.SetCircuitPool(c.circuitPool)
		c.socksServer.SetCircuitForExit(func(ctx context.Context, ip net.IP, port int) (*circuit.Circuit, error) {
			return c.buildCircuitForTarget(ctx, path.ExitTarget{IP: ip, Port: port})
		})
	}

	// Step 4: Build initial circuits
	if !c.config.DisableNetwork {
		c.logger.Info("Building initial circuits...")
		if err := c.buildInitialCircuits(ctx); err != nil {
			return fmt.Errorf("failed to build initial circuits: %w", err)
		}
		c.logger.Info("Initial circuits built successfully")

		// Step 4.5: 托管洋葱服务（HiddenServiceDir/Port）
		if err := c.startConfiguredOnionServices(ctx); err != nil {
			return fmt.Errorf("onion service: %w", err)
		}
	}

	// 受控实例在请求共识前已同步绑定 SOCKS，控制口由宿主持有。
	if c.owner == nil && c.config.SocksEnabled() {
		if err := c.socksServer.Start(ctx); err != nil {
			_ = c.Stop()
			return fmt.Errorf("启动 SOCKS5 监听失败: %w", err)
		}
	}

	// Step 6: Start control protocol server（ControlPort=0 且无 ControlSocket 则不监听）
	if c.owner == nil && c.config.ControlEnabled() {
		c.logger.Info("Starting control protocol server", "port", c.config.ControlPort, "socket", c.config.ControlSocket)
		if err := c.controlServer.Start(); err != nil {
			_ = c.Stop()
			return fmt.Errorf("failed to start control server: %w", err)
		}
	}

	c.startExtraListeners(ctx)

	// Step 6.5: Start HTTP metrics server if enabled
	if c.metricsServer != nil {
		c.logger.Info("Starting HTTP metrics server", "port", c.config.MetricsPort, "addr", c.config.MetricsListenAddr)
		if err := c.metricsServer.Start(); err != nil {
			_ = c.Stop()
			return fmt.Errorf("failed to start metrics server: %w", err)
		}
	}
	c.startHeapReclaim(ctx)

	// Step 7: Start circuit maintenance loop
	if !c.config.DisableNetwork {
		c.wg.Add(1)
		go func() {
			// AUDIT-R-005: Add panic recovery for goroutine resilience
			defer func() {
				if r := recover(); r != nil {
					c.logger.Error("Circuit maintenance goroutine panic recovered", "panic", r)
					// Log full stack trace at Debug level only to avoid information disclosure
					c.logger.Debug("Panic stack trace", "stack", string(debug.Stack()))
				}
			}()
			defer c.wg.Done()
			c.maintainCircuits(ctx)
		}()

		// Step 8: Start bandwidth monitoring (publishes BW events)
		c.wg.Add(1)
		go func() {
			// AUDIT-R-005: Add panic recovery for goroutine resilience
			defer func() {
				if r := recover(); r != nil {
					c.logger.Error("Bandwidth monitoring goroutine panic recovered", "panic", r)
					// Log full stack trace at Debug level only to avoid information disclosure
					c.logger.Debug("Panic stack trace", "stack", string(debug.Stack()))
				}
			}()
			defer c.wg.Done()
			c.monitorBandwidth(ctx)
		}()
	}

	c.logger.Info("Tor client started successfully")
	return nil
}

func (c *Client) releaseDirLock() {
	c.dirLockMu.Lock()
	lock := c.dirLock
	c.dirLock = nil
	c.dirLockMu.Unlock()
	if lock == nil {
		return
	}
	if err := lock.Unlock(); err != nil {
		c.logger.Warn("Failed to release DataDirectory lock", "error", err)
	}
}

// handleNewnym 实现 SIGNAL NEWNYM：轮换预建/遗留电路，迫使后续流新建。
func (c *Client) handleNewnym() {
	c.logger.Info("SIGNAL NEWNYM: rotating circuits")
	if c.circuitPool != nil {
		c.circuitPool.Rotate()
	}
	c.circuitsMu.Lock()
	legacy := append([]*circuit.Circuit(nil), c.circuits...)
	c.circuits = c.circuits[:0]
	c.circuitsMu.Unlock()
	for _, circ := range legacy {
		if circ == nil {
			continue
		}
		if err := c.circuitMgr.CloseCircuit(circ.ID); err != nil {
			c.logger.Debug("NEWNYM close circuit", "id", circ.ID, "error", err)
		}
	}
}

// Stop gracefully stops the Tor client
// startHeapReclaim 定期把空闲堆还给操作系统。
// 中继在 cgroup 上限附近会把历史高水位一直占着，看起来像泄漏。
func (c *Client) startHeapReclaim(ctx context.Context) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.ctx.Done():
				return
			case <-ticker.C:
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				if ms.HeapIdle < 256<<20 {
					continue
				}
				before := ms.HeapIdle
				debug.FreeOSMemory()
				runtime.ReadMemStats(&ms)
				c.logger.Info("returned idle heap to OS",
					"idle_before", before,
					"heap_alloc", ms.HeapAlloc,
					"heap_inuse", ms.HeapInuse,
					"goroutines", runtime.NumGoroutine())
			}
		}
	}()
}

func (c *Client) Stop() error {
	c.shutdownOnce.Do(func() {
		c.logger.Info("Stopping Tor client...")
		if c.controller != nil {
			c.controller.close()
		}
		c.hostedMu.Lock()
		svcs := append([]*onion.Service(nil), c.hostedServices...)
		c.hostedMu.Unlock()
		for _, svc := range svcs {
			if svc != nil {
				if err := svc.Stop(); err != nil {
					c.logger.Warn("Failed to stop onion service", "error", err)
				}
			}
		}
		close(c.shutdown)
		c.cancel()
	})

	// Wait for goroutines to finish (with timeout)
	done := make(chan struct{})
	// AUDIT-R-010: Launch helper goroutine (not tracked in WaitGroup as it waits on the group itself)
	go func() {
		c.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		c.logger.Info("Tor client stopped successfully")
	case <-time.After(30 * time.Second):
		c.logger.Warn("Shutdown timeout exceeded")
	}

	// Close circuit pool if enabled (Phase 9.4)
	if c.circuitPool != nil {
		if err := c.circuitPool.Close(); err != nil {
			c.logger.Warn("Failed to close circuit pool", "error", err)
		}
	}

	// 池只持有部分电路。统一释放建路中和已交给流的电路，避免逐条重复关闭。
	if c.circuitMgr != nil && !c.circuitMgr.IsClosed() {
		_ = c.circuitMgr.Close(context.Background())
	}
	c.circuitsMu.Lock()
	c.circuits = nil
	c.circuitsMu.Unlock()
	if c.directory != nil {
		c.directory.CloseIdleConnections()
	}

	// Stop SOCKS server
	// AUDIT-R-009: Use timeout context for shutdown instead of Background
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if c.socksServer != nil {
		if err := c.socksServer.Shutdown(shutdownCtx); err != nil {
			c.logger.Warn("Failed to shutdown SOCKS server", "error", err)
		}
	}

	// Stop control server
	if c.controlServer != nil {
		if err := c.controlServer.Stop(); err != nil {
			c.logger.Warn("Failed to stop control server", "error", err)
		}
	}
	if c.httpTunnel != nil {
		if err := c.httpTunnel.Close(); err != nil {
			c.logger.Warn("Failed to stop HTTP tunnel", "error", err)
		}
	}
	if c.dnsServer != nil {
		if err := c.dnsServer.Close(); err != nil {
			c.logger.Warn("Failed to stop DNSPort", "error", err)
		}
	}
	if c.pidFile != "" {
		_ = datadir.RemovePidFile(c.pidFile)
	}
	c.releaseDirLock()

	// Stop metrics server
	if c.metricsServer != nil {
		if err := c.metricsServer.Stop(); err != nil {
			c.logger.Warn("Failed to stop metrics server", "error", err)
		}
	}

	return nil
}

// circuitBuilderFunc returns a circuit builder function for the circuit pool
func (c *Client) circuitBuilderFunc() pool.CircuitBuilder {
	return func(ctx context.Context) (*circuit.Circuit, error) {
		return c.buildCircuitForTarget(ctx, path.ExitTarget{Port: generalPurposeExitPort})
	}
}

// generalPurposeExitPort 是预建电路的默认出口端口。
// HTTPS（含 check.torproject.org）走 443；只看 Exit flag / 按 80 选路会误选只放行 80 的 exit。
const generalPurposeExitPort = 443
const maxCircuitPathAttempts = 5
const exitPolicyPrefetchLimit = 96

func ipv6Literal(ip net.IP) bool {
	return ip != nil && ip.To4() == nil && ip.To16() != nil
}

func (c *Client) anyRelayAllows(target path.ExitTarget) bool {
	if c == nil || c.pathSelector == nil {
		return false
	}
	for _, r := range c.pathSelector.GetRelays() {
		if r != nil && r.UsableAsExit() && r.AllowsExitTarget(target.Port, target.IP) {
			return true
		}
	}
	return false
}

// prefetchExitPolicies 给一批 Exit 拉 microdesc，补齐 p/p6。失败只记日志，由后续按路径拉取兜底。
func (c *Client) prefetchExitPolicies(ctx context.Context, limit int) {
	if c == nil || c.pathSelector == nil || c.directory == nil || limit <= 0 {
		return
	}
	need := make([]*directory.Relay, 0, limit)
	for _, r := range c.pathSelector.GetRelays() {
		if r == nil || !r.IsExit() || !r.UsableAsExit() {
			continue
		}
		if r.MicrodescDigest == "" || r.HasExtendKeys() {
			continue
		}
		need = append(need, r)
		if len(need) >= limit {
			break
		}
	}
	if len(need) == 0 {
		return
	}
	if err := c.directory.FetchMicrodescriptorsFor(ctx, need); err != nil {
		c.logger.Debug("prefetch exit microdescriptors", "error", err, "count", len(need))
	}
}

// buildInitialCircuits builds a pool of circuits for use
func (c *Client) buildInitialCircuits(ctx context.Context) error {
	// 预建由 circuit pool 后台立即开始；这里不再 sleep 1s 后谎称已建好。
	if c.config.EnableCircuitPrebuilding && c.circuitPool != nil {
		c.logger.Info("Circuit pool is prebuilding circuits in the background")
		return nil
	}

	// Legacy mode: Build 3 initial circuits manually
	const initialCircuitCount = 3

	for i := 0; i < initialCircuitCount; i++ {
		if _, err := c.buildCircuitForPool(ctx); err != nil {
			c.logger.Warn("Failed to build circuit", "attempt", i+1, "error", err)
			// Continue trying - we need at least one circuit
			if i == initialCircuitCount-1 {
				return fmt.Errorf("failed to build any circuits")
			}
		}
	}

	return nil
}

// buildCircuitForPool 预建通用电路（IPv4/主机名 443）。
func (c *Client) buildCircuitForPool(ctx context.Context) (*circuit.Circuit, error) {
	return c.buildCircuitForTarget(ctx, path.ExitTarget{Port: generalPurposeExitPort})
}

// buildCircuitForTarget 按出口目标选路并建路。IPv6 字面量只接受 p6 放行的 exit。
func (c *Client) buildCircuitForTarget(ctx context.Context, target path.ExitTarget) (*circuit.Circuit, error) {
	if target.Port < 1 || target.Port > 65535 {
		return nil, fmt.Errorf("invalid exit port %d", target.Port)
	}
	// IPv6 选路依赖 microdesc 的 p6；共识阶段通常还没有。先补一批 exit 的策略。
	if ipv6Literal(target.IP) {
		c.prefetchExitPolicies(ctx, 96)
	}
	var selectedPath *path.Path
	var err error
	for attempt := 1; attempt <= maxCircuitPathAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pick := target
		if ipv6Literal(target.IP) && !c.anyRelayAllows(target) {
			pick = path.ExitTarget{Port: target.Port}
		}
		selectedPath, err = c.pathSelector.SelectConfluxPathFor(pick)
		if err != nil {
			c.logger.Debug("Conflux-capable path unavailable, falling back", "error", err, "attempt", attempt)
			selectedPath, err = c.pathSelector.SelectPathFor(pick)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to select path: %w", err)
		}

		c.logger.Info("Building circuit",
			"guard", selectedPath.Guard.Nickname,
			"middle", selectedPath.Middle.Nickname,
			"exit", selectedPath.Exit.Nickname,
			"exit_target", target.String(),
			"attempt", attempt)

		if err := c.directory.FetchMicrodescriptorsFor(ctx, []*directory.Relay{
			selectedPath.Guard, selectedPath.Middle, selectedPath.Exit,
		}); err != nil {
			return nil, fmt.Errorf("failed to fetch path microdescriptors: %w", err)
		}

		// microdesc 补齐 family-ids / family 后，同家族 hop 必须重选。
		if path.PathHopsShareFamily(c.directory, selectedPath) {
			c.logger.Warn("path hops share family, selecting another path",
				"guard", selectedPath.Guard.Nickname,
				"middle", selectedPath.Middle.Nickname,
				"exit", selectedPath.Exit.Nickname,
				"attempt", attempt)
			if attempt == maxCircuitPathAttempts {
				return nil, fmt.Errorf("no family-diverse path after %d attempts", maxCircuitPathAttempts)
			}
			continue
		}

		// microdesc 补齐 p/p6 后，丢掉不允许该目标的 exit 并重选。
		if !selectedPath.Exit.AllowsExitTarget(target.Port, target.IP) {
			c.logger.Warn("Exit policy rejects target, selecting another path",
				"exit", selectedPath.Exit.Nickname,
				"target", target.String(),
				"attempt", attempt)
			if attempt == maxCircuitPathAttempts {
				return nil, fmt.Errorf("no exit allows %s after %d attempts", target.String(), maxCircuitPathAttempts)
			}
			continue
		}
		break
	}

	// Create circuit builder
	builder := circuit.NewBuilder(c.circuitMgr, c.logger)
	builder.SetCCParams(circuit.CCParamsFromConsensus(c.directory.LastConsensusParams()))
	c.attachORTrafficCount(builder)

	// Configure rate limiter if enabled
	if c.circuitRateLimiter != nil {
		builder.SetRateLimiter(c.circuitRateLimiter)
		builder.SetMetricsRecorder(c.metrics)
	}

	// Track circuit build time
	startTime := time.Now()

	// Build the circuit with configured timeout
	circ, err := builder.BuildCircuit(ctx, selectedPath, c.config.CircuitBuildTimeout)
	buildDuration := time.Since(startTime)

	// Record metrics
	c.metrics.RecordCircuitBuild(err == nil, buildDuration)

	if err != nil {
		// Publish circuit failure event
		if circ != nil {
			c.PublishEvent(&control.CircuitEvent{
				CircuitID:   circ.ID,
				Status:      "FAILED",
				Purpose:     "GENERAL",
				TimeCreated: startTime,
			})
		}
		return nil, fmt.Errorf("failed to build circuit: %w", err)
	}

	// Publish circuit built event
	c.PublishEvent(&control.CircuitEvent{
		CircuitID:   circ.ID,
		Status:      "BUILT",
		Path:        circuitEventPath(selectedPath.Guard, selectedPath.Middle, selectedPath.Middle2, selectedPath.Exit),
		Purpose:     "GENERAL",
		BuildFlags:  "NEED_CAPACITY",
		TimeCreated: startTime,
	})

	if path.PathAdvertisesConflux(selectedPath) && circ.CongestionControlEnabled() {
		if err := c.tryLinkConflux(ctx, builder, selectedPath, circ); err != nil {
			if circ.GetState() != circuit.StateOpen {
				return nil, fmt.Errorf("conflux handshake consumed circuit: %w", err)
			}
			c.logger.Info("Conflux not linked, using single circuit", "error", err)
		}
	}

	// Confirm the guard node as working (for persistence)
	c.pathSelector.ConfirmGuard(selectedPath.Guard.GetFingerprintHex())

	// Publish GUARD event for confirmed guard
	c.PublishEvent(&control.GuardEvent{
		GuardType: "ENTRY",
		Name:      fmt.Sprintf("$%s~%s", selectedPath.Guard.GetFingerprintHex(), selectedPath.Guard.Nickname),
		Status:    "GOOD",
	})

	// Add to legacy circuit list for backward compatibility
	c.circuitsMu.Lock()
	if circ.GetState() != circuit.StateOpen {
		c.circuitsMu.Unlock()
		return nil, fmt.Errorf("建路完成前电路已被关闭")
	}
	c.circuits = append(c.circuits, circ)
	c.metrics.ActiveCircuits.Set(int64(len(c.circuits)))
	c.circuitsMu.Unlock()

	c.logger.Info("Circuit built successfully", "circuit_id", circ.ID, "duration", buildDuration, "conflux", circ.ConfluxLinked())
	return circ, nil
}

// tryLinkConflux 在第一路已建好且三跳均宣告 Conflux 时按需建第二腿并做 LINK。
// 第二腿建路失败：保持单电路，不标 Conflux。握手已发 LINK 后失败：两条都关。
func (c *Client) tryLinkConflux(ctx context.Context, builder *circuit.Builder, first *path.Path, primary *circuit.Circuit) error {
	var secondPath *path.Path
	for attempt := 1; attempt <= maxCircuitPathAttempts; attempt++ {
		var err error
		secondPath, err = c.pathSelector.SelectConfluxSecondPath(first)
		if err != nil {
			return err
		}
		if err := c.directory.FetchMicrodescriptorsFor(ctx, []*directory.Relay{
			secondPath.Guard, secondPath.Middle, secondPath.Exit,
		}); err != nil {
			return fmt.Errorf("conflux second path microdescriptors: %w", err)
		}
		if path.PathHopsShareFamily(c.directory, secondPath) || path.ConfluxLegsShareFamily(c.directory, first, secondPath) {
			c.logger.Warn("conflux second path shares family, selecting another",
				"guard", secondPath.Guard.Nickname,
				"middle", secondPath.Middle.Nickname,
				"attempt", attempt)
			if attempt == maxCircuitPathAttempts {
				return fmt.Errorf("conflux second path shares family after %d attempts", maxCircuitPathAttempts)
			}
			continue
		}
		break
	}

	c.logger.Info("Building Conflux second leg",
		"guard", secondPath.Guard.Nickname,
		"middle", secondPath.Middle.Nickname,
		"exit", secondPath.Exit.Nickname)

	secondary, err := builder.BuildCircuit(ctx, secondPath, c.config.CircuitBuildTimeout)
	if err != nil {
		return fmt.Errorf("conflux second circuit: %w", err)
	}
	if !secondary.CongestionControlEnabled() {
		secondary.Close()
		return fmt.Errorf("conflux second leg missing FlowCtrl=2")
	}

	if _, err := circuit.LinkConflux(ctx, primary, secondary, c.config.CircuitBuildTimeout, c.logger); err != nil {
		secondary.Close()
		primary.Close()
		return fmt.Errorf("conflux handshake: %w", err)
	}

	// 第二腿也纳入列表，dirtiness / Stop 才能走到 Close 并拆套。
	c.pathSelector.ConfirmGuard(secondPath.Guard.GetFingerprintHex())
	c.circuitsMu.Lock()
	if secondary.GetState() != circuit.StateOpen {
		c.circuitsMu.Unlock()
		return fmt.Errorf("配对完成前电路已被关闭")
	}
	c.circuits = append(c.circuits, secondary)
	c.metrics.ActiveCircuits.Set(int64(len(c.circuits)))
	c.circuitsMu.Unlock()

	info := primary.ConfluxInfo()
	c.logger.Info("Conflux linked",
		"primary", primary.ID,
		"secondary", secondary.ID,
		"legs", len(info.Legs))
	return nil
}

// 预建与常规巡检使用同一配置。旧版库调用者未指定周期时使用默认值。
func (c *Client) circuitCheckPeriod() time.Duration {
	if c.config.NewCircuitPeriod > 0 {
		return max(time.Second, c.config.NewCircuitPeriod)
	}
	return 30 * time.Second
}

// maintainCircuits 定期检查当前电路并按需补建。
func (c *Client) maintainCircuits(ctx context.Context) {
	ticker := time.NewTicker(c.circuitCheckPeriod())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-c.shutdown:
			return
		case <-ticker.C:
			c.checkAndRebuildCircuits(ctx)
		}
	}
}

// checkAndRebuildCircuits checks circuit health and rebuilds if needed
// SEC-L008: Enforces MaxCircuitDirtiness to prevent long-lived circuits
// that increase linkability risk per tor-spec.txt §6.1
func (c *Client) checkAndRebuildCircuits(ctx context.Context) {
	c.circuitsMu.Lock()

	// Remove failed/closed circuits and enforce max circuit age (SEC-L008)
	// Circuits older than MaxCircuitDirtiness are closed to prevent linkability attacks
	activeCircuits := make([]*circuit.Circuit, 0)
	maxAge := c.config.MaxCircuitDirtiness
	for _, circ := range c.circuits {
		state := circ.GetState()
		age := circ.Age()

		// Remove circuits that are not open or too old
		if state != circuit.StateOpen {
			c.logger.Info("Removing inactive circuit", "circuit_id", circ.ID, "state", state.String())
			// 可能已被 Conflux 对腿拆掉；再走一遍 CloseCircuit 清 manager。
			_ = c.circuitMgr.CloseCircuit(circ.ID)
			continue
		}

		if age > maxAge {
			c.logger.Info("Removing old circuit", "circuit_id", circ.ID, "age", age, "max_age", maxAge)
			if err := c.circuitMgr.CloseCircuit(circ.ID); err != nil {
				c.logger.Warn("Failed to close old circuit", "circuit_id", circ.ID, "error", err)
			}
			// Publish circuit closed event
			c.PublishEvent(&control.CircuitEvent{
				CircuitID:   circ.ID,
				Status:      "CLOSED",
				Purpose:     "GENERAL",
				TimeCreated: circ.CreatedAt,
			})
			continue
		}

		activeCircuits = append(activeCircuits, circ)
	}
	c.circuits = activeCircuits
	c.metrics.ActiveCircuits.Set(int64(len(c.circuits)))

	// Rebuild if needed (only in legacy mode; circuit pool handles its own rebuilding)
	if !c.config.EnableCircuitPrebuilding || c.circuitPool == nil {
		const minCircuitCount = 2
		if len(c.circuits) < minCircuitCount {
			c.logger.Info("Circuit pool low, rebuilding", "current", len(c.circuits), "min", minCircuitCount)
			// 在锁内确定缺口，建路时释放锁，避免和其他建路任务并发读取切片头。
			needed := minCircuitCount - len(c.circuits)
			c.circuitsMu.Unlock()
			for i := 0; i < needed; i++ {
				if _, err := c.buildCircuitForPool(ctx); err != nil {
					c.logger.Warn("Failed to rebuild circuit", "error", err)
				}
			}

			// Re-acquire lock for defer
			c.circuitsMu.Lock()
		}
	}

	c.circuitsMu.Unlock()
}

// GetCircuit returns a circuit using adaptive selection strategy (Phase 9.4)
// This method implements intelligent circuit selection:
// - If circuit pool is enabled, get from pool (prebuilt circuits)
// - Otherwise, use legacy mode (select from circuit list)
func (c *Client) GetCircuit(ctx context.Context) (*circuit.Circuit, error) {
	// Strategy 1: Use circuit pool if enabled (Phase 9.4)
	if c.config.EnableCircuitPrebuilding && c.circuitPool != nil {
		circ, err := c.circuitPool.Get(ctx)
		if err != nil {
			c.logger.Debug("Failed to get circuit from pool, falling back to legacy", "error", err)
			// Fall through to legacy mode
		} else {
			c.logger.Debug("Retrieved circuit from pool", "circuit_id", circ.ID)
			return circ, nil
		}
	}

	// Strategy 2: Legacy mode - select from circuit list
	c.circuitsMu.RLock()
	defer c.circuitsMu.RUnlock()

	if len(c.circuits) == 0 {
		return nil, fmt.Errorf("no circuits available")
	}

	// Select the youngest healthy circuit for better performance
	var bestCircuit *circuit.Circuit
	var bestAge time.Duration = 1<<63 - 1 // Max duration

	for _, circ := range c.circuits {
		if circ.GetState() == circuit.StateOpen && circ.GetIsolationKey() == nil {
			age := circ.Age()
			if age < bestAge {
				bestCircuit = circ
				bestAge = age
			}
		}
	}

	if bestCircuit == nil {
		return nil, fmt.Errorf("no healthy circuits available")
	}

	c.logger.Debug("Selected circuit from legacy pool",
		"circuit_id", bestCircuit.ID,
		"age", bestAge)

	return bestCircuit, nil
}

// ReturnCircuit returns a circuit to the pool if pooling is enabled (Phase 9.4)
func (c *Client) ReturnCircuit(circ *circuit.Circuit) {
	if c.config.EnableCircuitPrebuilding && c.circuitPool != nil {
		c.circuitPool.Put(circ)
		c.logger.Debug("Returned circuit to pool", "circuit_id", circ.ID)
	}
	// In legacy mode, circuits stay in the list and are managed by maintainCircuits
}

// GetStats returns client statistics
func (c *Client) GetStats() Stats {
	if c.controller != nil {
		return c.controller.stats()
	}
	return c.localStats()
}

func (c *Client) localStats() Stats {
	c.circuitsMu.RLock()
	defer c.circuitsMu.RUnlock()

	// Get guard statistics
	guardStats := c.guardManager.GetStats()

	// 控制口只需要电路、连接和运行时间，避免每次查询都采集全进程内存统计。
	m := c.metrics
	m.UpdateUptime()

	orPort, dirPort := 0, 0
	if c.config != nil && !c.config.ClientOnly {
		orPort = c.config.ORPort
		dirPort = c.config.DirPort
	}

	socksPort, controlPort := c.config.SocksPort, c.config.ControlPort
	if c.config.ControlPortAuto {
		if a, ok := c.controlServer.BoundAddr().(*net.TCPAddr); ok {
			controlPort = a.Port
		}
	}
	open := 0
	for _, circ := range c.circuits {
		if circ != nil && circ.GetState() == circuit.StateOpen {
			open++
		}
	}
	stats := Stats{
		ActiveCircuits:      open,
		SocksPort:           socksPort,
		ControlPort:         controlPort,
		DataDir:             c.config.DataDirectory,
		CircuitBuilds:       m.CircuitBuilds.Value(),
		CircuitBuildSuccess: m.CircuitBuildSuccess.Value(),
		CircuitBuildFailure: m.CircuitBuildFailure.Value(),
		CircuitBuildTimeAvg: m.CircuitBuildTime.Mean(),
		CircuitBuildTimeP95: m.CircuitBuildTime.Percentile(0.95),
		GuardsActive:        guardStats.TotalGuards,
		GuardsConfirmed:     guardStats.ConfirmedGuards,
		ConnectionAttempts:  m.ConnectionAttempts.Value(),
		ConnectionRetries:   m.ConnectionRetries.Value(),
		UptimeSeconds:       m.Uptime.Value(),
		SocksListener:       listenerFromConfig(c.config.SocksListenAddr, socksPort, c.config.SocksUnixPath, c.config.SocksUnixPath != ""),
		ControlListener:     listenerFromConfig(c.config.ControlListenAddr, controlPort, c.config.ControlSocket, c.config.ControlSocket != "" && controlPort <= 0),
		HTTPTunnelListener:  c.httpTunnelListener(),
		DNSListener:         listenerFromConfig(c.config.DNSPortListenAddr, c.config.DNSPort, "", false),
		ORListener:          orDirListener(c.config.ORListenAddr, orPort),
		DirListener:         orDirListener(c.config.DirListenAddr, dirPort),
		ConfigFile:          c.config.ConfigFile,
		ConfigText:          config.DumpConfig(c.config, "short"),
	}

	if c.owner != nil {
		// 受控实例可以在线移除全部入口，不能回退到启动时的端口。
		stats.SocksPort, stats.SocksListener = 0, ""
	}
	stats.setSocksListeners(c.socksServer.BoundAddrs())
	if c.pathSelector != nil {
		stats.EnoughDirInfo = c.pathSelector.HasMinimumDirInfo()
	}

	c.bwMu.Lock()
	stats.TrafficRead = c.bytesRead
	stats.TrafficWritten = c.bytesWritten
	c.bwMu.Unlock()

	// Add circuit pool statistics if enabled (Phase 9.4)
	if c.circuitPool != nil {
		poolStats := c.circuitPool.Stats()
		stats.CircuitPoolEnabled = true
		stats.CircuitPoolTotal = poolStats.Total
		stats.CircuitPoolOpen = poolStats.Open
		stats.CircuitPoolMin = poolStats.MinCircuits
		stats.CircuitPoolMax = poolStats.MaxCircuits
	}

	return stats
}

// Stats represents client statistics
type Stats struct {
	// Basic stats
	ActiveCircuits int
	SocksPort      int
	ControlPort    int
	DataDir        string

	// Circuit metrics
	CircuitBuilds       int64
	CircuitBuildSuccess int64
	CircuitBuildFailure int64
	CircuitBuildTimeAvg time.Duration
	CircuitBuildTimeP95 time.Duration

	// Circuit pool metrics (Phase 9.4)
	CircuitPoolEnabled bool
	CircuitPoolTotal   int
	CircuitPoolOpen    int
	CircuitPoolMin     int
	CircuitPoolMax     int

	// Guard metrics
	GuardsActive    int
	GuardsConfirmed int

	// Connection metrics
	ConnectionAttempts int64
	ConnectionRetries  int64

	// OR 套接字累计字节（GETINFO traffic/*）
	TrafficRead    uint64
	TrafficWritten uint64

	// GETINFO status/enough-dir-info：已有验签共识且能选路
	EnoughDirInfo bool

	// GETINFO net/listeners/*：实际绑定地址（TCP host:port 或 unix 路径）
	SocksListener      string
	SocksListeners     []string
	ControlListener    string
	HTTPTunnelListener string
	DNSListener        string
	ORListener         string
	DirListener        string

	// GETINFO config-file：torrc 路径；未用文件则为空（不得用 DataDirectory 冒充）
	ConfigFile string
	// GETINFO config-text：--dump-config short（非默认项），不是编造完整 torrc
	ConfigText string

	// System metrics
	UptimeSeconds int64
}

// GetActiveCircuits returns the number of active circuits
func (s Stats) GetActiveCircuits() int {
	return s.ActiveCircuits
}

// GetSocksPort returns the SOCKS proxy port
func (s Stats) GetSocksPort() int {
	return s.SocksPort
}

// GetControlPort returns the control protocol port
func (s Stats) GetControlPort() int {
	return s.ControlPort
}

// GetCircuitBuilds returns the total number of circuit build attempts
func (s Stats) GetCircuitBuilds() int64 {
	return s.CircuitBuilds
}

// GetCircuitBuildSuccess returns the number of successful circuit builds
func (s Stats) GetCircuitBuildSuccess() int64 {
	return s.CircuitBuildSuccess
}

// GetCircuitBuildFailure returns the number of failed circuit builds
func (s Stats) GetCircuitBuildFailure() int64 {
	return s.CircuitBuildFailure
}

// GetGuardsActive returns the number of active guards
func (s Stats) GetGuardsActive() int {
	return s.GuardsActive
}

// GetGuardsConfirmed returns the number of confirmed guards
func (s Stats) GetGuardsConfirmed() int {
	return s.GuardsConfirmed
}

// GetUptimeSeconds returns the uptime in seconds
func (s Stats) GetUptimeSeconds() int64 {
	return s.UptimeSeconds
}

// GetConnectionAttempts returns the total number of connection attempts
func (s Stats) GetConnectionAttempts() int64 {
	return s.ConnectionAttempts
}

// GetDataDir returns the data directory path
func (s Stats) GetDataDir() string {
	return s.DataDir
}

// GetTrafficRead 返回入口 OR TLS 之下已读字节。
func (s Stats) GetTrafficRead() uint64 {
	return s.TrafficRead
}

// GetTrafficWritten 返回入口 OR TLS 之下已写字节。
func (s Stats) GetTrafficWritten() uint64 {
	return s.TrafficWritten
}

// GetEnoughDirInfo 为 true 时 GETINFO status/enough-dir-info 返回 1。
func (s Stats) GetEnoughDirInfo() bool {
	return s.EnoughDirInfo
}

// GetSocksListener 返回 SOCKS 实际绑定（TCP 或 unix 路径）。
func (s Stats) GetSocksListener() string {
	return s.SocksListener
}

func (s Stats) GetSocksListeners() []string {
	return s.SocksListeners
}

// 保留旧库的首个监听字段，另为控制器提供完整的实际绑定列表。
func (s *Stats) setSocksListeners(addrs []net.Addr) {
	s.SocksListeners = nil
	for i, addr := range addrs {
		if i == 0 {
			s.SocksListener = addr.String()
			if tcp, ok := addr.(*net.TCPAddr); ok {
				s.SocksPort = tcp.Port
			}
		}
		v := addr.String()
		if addr.Network() == "unix" {
			v = "unix:" + v
		}
		s.SocksListeners = append(s.SocksListeners, v)
	}
}

// GetControlListener 返回控制口实际绑定（TCP 或 unix 路径）。
func (s Stats) GetControlListener() string {
	return s.ControlListener
}

// GetHTTPTunnelListener 返回 HTTPTunnelPort 实际绑定；未开则为空。
func (s Stats) GetHTTPTunnelListener() string {
	return s.HTTPTunnelListener
}

// GetDNSListener 返回 DNSPort 实际绑定；未开则为空。
func (s Stats) GetDNSListener() string {
	return s.DNSListener
}

// GetORListener 返回 ORPort 实际绑定；未开或 ClientOnly 则为空。
func (s Stats) GetORListener() string {
	return s.ORListener
}

// GetDirListener 返回 DirPort 实际绑定；未开或 ClientOnly 则为空。
func (s Stats) GetDirListener() string {
	return s.DirListener
}

// GetConfigFile 返回实际 torrc 路径；空表示未从文件加载。
func (s Stats) GetConfigFile() string {
	return s.ConfigFile
}

// GetConfigText 返回 dump-config short 文本；全为默认时可能为空。
func (s Stats) GetConfigText() string {
	return s.ConfigText
}

// orDirListener 生成 GETINFO net/listeners/or 与 dir。空 host 视为 0.0.0.0（C Tor OR/Dir 默认）。
func orDirListener(host string, port int) string {
	if host == "" {
		host = "0.0.0.0"
	}
	return listenerFromConfig(host, port, "", false)
}

// listenerFromConfig 生成 GETINFO net/listeners 值。unix 优先时只写路径；TCP 空 host 视为 127.0.0.1。
func listenerFromConfig(host string, port int, unixPath string, unixTakesOver bool) string {
	if unixTakesOver && unixPath != "" {
		return unixPath
	}
	if port <= 0 {
		return ""
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (c *Client) httpTunnelListener() string {
	if c.httpTunnel != nil {
		if a := c.httpTunnel.Addr(); a != nil {
			return a.String()
		}
	}
	if c.config == nil {
		return ""
	}
	return listenerFromConfig(c.config.HTTPTunnelListenAddr, c.config.HTTPTunnelPort, c.config.HTTPTunnelUnixPath, c.config.HTTPTunnelUnixPath != "")
}

// PublishEvent publishes an event to the control protocol
func (c *Client) PublishEvent(event control.Event) {
	if srv := c.eventServer(); srv != nil {
		srv.GetEventDispatcher().Dispatch(event)
	}
}

// publishConsensusEvents publishes NS events for relays in the consensus
func (c *Client) publishConsensusEvents(relays []*directory.Relay) {
	// Only publish a subset to avoid flooding - publish events for guards and exits
	count := 0
	maxEvents := 50 // Limit to avoid overwhelming subscribers

	for _, relay := range relays {
		if count >= maxEvents {
			break
		}

		// Only publish for guards and exits (most interesting nodes)
		// Use short-circuit evaluation to avoid redundant method calls
		if !(relay.IsGuard() || relay.IsExit()) {
			continue
		}

		c.PublishEvent(&control.NSEvent{
			LongName:    fmt.Sprintf("$%s~%s", relay.Fingerprint, relay.Nickname),
			Fingerprint: fmt.Sprintf("$%s", relay.Fingerprint),
			Published:   relay.Published.Format(time.RFC3339),
			IP:          relay.Address,
			ORPort:      relay.ORPort,
			DirPort:     relay.DirPort,
			Flags:       relay.Flags,
		})
		count++
	}

	c.logger.Debug("Published NS events", "count", count)
}

// publishNewDescEvents publishes NEWDESC events for new relay descriptors
func (c *Client) publishNewDescEvents(relays []*directory.Relay) {
	// Collect fingerprints for NEWDESC event
	descriptors := make([]string, 0, len(relays))

	// Limit to avoid huge events
	maxDescriptors := 100
	for i, relay := range relays {
		if i >= maxDescriptors {
			break
		}
		descriptors = append(descriptors, fmt.Sprintf("$%s~%s", relay.Fingerprint, relay.Nickname))
	}

	if len(descriptors) > 0 {
		c.PublishEvent(&control.NewDescEvent{
			Descriptors: descriptors,
		})
		c.logger.Debug("Published NEWDESC event", "count", len(descriptors))
	}
}

// monitorBandwidth periodically publishes BW events
func (c *Client) monitorBandwidth(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second) // BW events every second
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-c.shutdown:
			return
		case <-ticker.C:
			c.publishBandwidthEvent()
		}
	}
}

// publishBandwidthEvent publishes a bandwidth usage event
func (c *Client) publishBandwidthEvent() {
	c.bwMu.Lock()
	bytesRead := c.bytesRead
	bytesWritten := c.bytesWritten
	c.bwMu.Unlock()

	c.PublishEvent(&control.BWEvent{
		BytesRead:    bytesRead,
		BytesWritten: bytesWritten,
	})
}

// RecordBytesRead 累计入口 OR 已读字节（wrapORConn / 测试）。
func (c *Client) RecordBytesRead(n uint64) {
	c.bwMu.Lock()
	c.bytesRead += n
	c.bwMu.Unlock()
}

// RecordBytesWritten records bytes written (called by stream/circuit layers)
func (c *Client) RecordBytesWritten(n uint64) {
	c.bwMu.Lock()
	c.bytesWritten += n
	c.bwMu.Unlock()
}

// attachORTrafficCount 让该 Builder 拨出的入口 OR 计入 GETINFO traffic。
func (c *Client) attachORTrafficCount(b *circuit.Builder) {
	if c == nil || b == nil {
		return
	}
	b.SetWrapConn(c.wrapORConn)
}

func (c *Client) wrapORConn(conn net.Conn) net.Conn {
	if c == nil || conn == nil {
		return conn
	}
	return &orTrafficConn{Conn: conn, client: c}
}

// orTrafficConn 在 TLS 之下统计入口 OR 套接字字节。
type orTrafficConn struct {
	net.Conn
	client *Client
}

func (c *orTrafficConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.client != nil {
		c.client.RecordBytesRead(uint64(n))
	}
	return n, err
}

func (c *orTrafficConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.client != nil {
		c.client.RecordBytesWritten(uint64(n))
	}
	return n, err
}

// clientStatsAdapter adapts Client to control.ClientInfoGetter
type clientStatsAdapter struct {
	client *Client
}

func (a *clientStatsAdapter) GetStats() control.StatsProvider {
	return a.client.GetStats()
}

func (a *clientStatsAdapter) GetConfig() control.ConfigProvider {
	if ctl := a.client.controller; ctl != nil {
		return ctl
	}
	return &clientConfigProvider{client: a.client}
}

// clientConfigProvider implements control.ConfigProvider
type clientConfigProvider struct {
	client *Client
}

func (p *clientConfigProvider) GetConfigValue(key string) (string, bool) {
	if ctl := p.client.controller; ctl != nil {
		return ctl.GetConfigValue(key)
	}
	return configValue(p.client.config, key)
}

func configValue(cfg *config.Config, key string) (string, bool) {
	if cfg == nil {
		return "", false
	}

	// Helper for boolean values
	boolStr := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}

	switch key {
	// Network settings
	case "SocksPort":
		return cfg.SocksPortValue(), true
	case "ControlPort":
		return cfg.ControlPortValue(), true
	case "ControlPortWriteToFile":
		return cfg.ControlPortWriteToFile, true
	case "HTTPTunnelPort":
		return fmt.Sprintf("%d", cfg.HTTPTunnelPort), true
	case "DNSPort":
		return fmt.Sprintf("%d", cfg.DNSPort), true
	case "AutomapHostsOnResolve":
		return boolStr(cfg.AutomapHostsOnResolve), true
	case "AutomapHostsSuffixes":
		return strings.Join(cfg.AutomapHostsSuffixes, ","), true
	case "VirtualAddrNetworkIPv4":
		return cfg.VirtualAddrNetworkIPv4, true
	case "VirtualAddrNetworkIPv6":
		return cfg.VirtualAddrNetworkIPv6, true
	case "DisableNetwork":
		return boolStr(cfg.DisableNetwork), true
	case "ClientOnly":
		return boolStr(cfg.ClientOnly), true
	case "ORPort":
		return fmt.Sprintf("%d", cfg.ORPort), true
	case "DirPort":
		return fmt.Sprintf("%d", cfg.DirPort), true
	case "Nickname":
		return cfg.Nickname, true
	case "ExitRelay":
		return boolStr(cfg.ExitRelay), true
	case "ContactInfo":
		return cfg.ContactInfo, true
	case "Address":
		return cfg.RelayAddress, true
	case "PublishServerDescriptor":
		return boolStr(cfg.PublishServerDescriptor), true
	case "AssumeReachable":
		return boolStr(cfg.AssumeReachable), true
	case "DirCache":
		return boolStr(cfg.DirCache), true
	case "IPv6Exit":
		return boolStr(cfg.IPv6Exit), true
	case "ReduceExitPolicy":
		return boolStr(cfg.ReduceExitPolicy), true
	case "BandwidthRate", "RelayBandwidthRate":
		return fmt.Sprintf("%d", cfg.RelayBandwidthRate), true
	case "BandwidthBurst", "RelayBandwidthBurst":
		return fmt.Sprintf("%d", cfg.RelayBandwidthBurst), true
	case "ExitPolicy":
		return strings.Join(cfg.ExitPolicyLines, ","), true
	case "ExitPolicyRejectPrivate":
		return boolStr(cfg.ExitPolicyRejectPrivate), true
	case "ExitPolicyRejectLocalInterfaces":
		return boolStr(cfg.ExitPolicyRejectLocalInterfaces), true
	case "MyFamily":
		return strings.Join(cfg.MyFamily, ","), true
	case "FamilyID":
		return strings.Join(cfg.FamilyIDs, ","), true
	case "DataDirectory":
		return cfg.DataDirectory, true
	case "ConnLimit":
		return fmt.Sprintf("%d", cfg.ConnLimit), true
	case "DormantTimeout":
		return cfg.DormantTimeout.String(), true

	// Circuit settings
	case "CircuitBuildTimeout":
		return cfg.CircuitBuildTimeout.String(), true
	case "MaxCircuitDirtiness":
		return cfg.MaxCircuitDirtiness.String(), true
	case "NewCircuitPeriod":
		return cfg.NewCircuitPeriod.String(), true
	case "NumEntryGuards":
		return fmt.Sprintf("%d", cfg.NumEntryGuards), true

	// Path selection
	case "UseEntryGuards":
		return boolStr(cfg.UseEntryGuards), true
	case "UseBridges":
		return boolStr(cfg.UseBridges), true
	case "ExcludeNodes":
		return strings.Join(cfg.ExcludeNodes, ","), true
	case "ExcludeExitNodes":
		return strings.Join(cfg.ExcludeExitNodes, ","), true

	// Logging
	case "LogLevel":
		return cfg.LogLevel, true

	// Monitoring
	case "MetricsPort":
		return fmt.Sprintf("%d", cfg.MetricsPort), true
	case "EnableMetrics":
		return boolStr(cfg.EnableMetrics), true

	// Performance tuning
	case "EnableConnectionPooling":
		return boolStr(cfg.EnableConnectionPooling), true
	case "ConnectionPoolMaxIdle":
		return fmt.Sprintf("%d", cfg.ConnectionPoolMaxIdle), true
	case "ConnectionPoolMaxLife":
		return cfg.ConnectionPoolMaxLife.String(), true
	case "EnableCircuitPrebuilding":
		return boolStr(cfg.EnableCircuitPrebuilding), true
	case "CircuitPoolMinSize":
		return fmt.Sprintf("%d", cfg.CircuitPoolMinSize), true
	case "CircuitPoolMaxSize":
		return fmt.Sprintf("%d", cfg.CircuitPoolMaxSize), true
	case "EnableBufferPooling":
		return boolStr(cfg.EnableBufferPooling), true

	// Circuit isolation
	case "IsolationLevel":
		return cfg.IsolationLevel, true
	case "IsolateDestinations":
		return boolStr(cfg.IsolateDestinations), true
	case "IsolateSOCKSAuth":
		return boolStr(cfg.IsolateSOCKSAuth), true
	case "IsolateClientPort":
		return boolStr(cfg.IsolateClientPort), true
	case "IsolateClientProtocol":
		return boolStr(cfg.IsolateClientProtocol), true

	// Circuit padding
	case "EnableCircuitPadding", "CircuitPadding":
		return boolStr(cfg.EnableCircuitPadding), true
	case "ReducedCircuitPadding":
		return boolStr(cfg.ReducedCircuitPadding), true
	case "ConnectionPadding":
		return cfg.ConnectionPadding, true
	case "SafeSocks":
		return boolStr(cfg.SafeSocks), true
	case "TestSocks":
		return boolStr(cfg.TestSocks), true
	case "ClientUseIPv4":
		return boolStr(cfg.ClientUseIPv4), true
	case "ClientUseIPv6":
		return boolStr(cfg.ClientUseIPv6), true
	case "ClientPreferIPv6ORPort":
		return boolStr(cfg.ClientPreferIPv6ORPort), true
	case "ClientRejectInternalAddresses":
		return boolStr(cfg.ClientRejectInternalAddresses), true
	case "PaddingStrategy":
		return cfg.PaddingStrategy, true
	case "PaddingMinInterval":
		return cfg.PaddingMinInterval.String(), true
	case "PaddingMaxInterval":
		return cfg.PaddingMaxInterval.String(), true
	case "PaddingIdleTimeout":
		return cfg.PaddingIdleTimeout.String(), true
	case "PaddingDummyTraffic":
		return boolStr(cfg.PaddingDummyTraffic), true
	case "PaddingBurstSize":
		return fmt.Sprintf("%d", cfg.PaddingBurstSize), true

	// Rate limiting
	case "EnableRateLimiting":
		return boolStr(cfg.EnableRateLimiting), true
	case "SOCKSConnectionsPerSecond":
		return fmt.Sprintf("%.2f", cfg.SOCKSConnectionsPerSecond), true
	case "SOCKSConnectionsBurst":
		return fmt.Sprintf("%d", cfg.SOCKSConnectionsBurst), true
	case "MaxConcurrentConnections":
		return fmt.Sprintf("%d", cfg.MaxConcurrentConnections), true
	case "EnablePerClientRateLimiting":
		return boolStr(cfg.EnablePerClientRateLimiting), true
	case "PerClientConnectionsPerSecond":
		return fmt.Sprintf("%.2f", cfg.PerClientConnectionsPerSecond), true
	case "PerClientConnectionsBurst":
		return fmt.Sprintf("%d", cfg.PerClientConnectionsBurst), true
	case "RateLimitCleanupInterval":
		return fmt.Sprintf("%d", cfg.RateLimitCleanupInterval), true

	// Guard persistence
	case "GuardStateBackupCount":
		return fmt.Sprintf("%d", cfg.GuardStateBackupCount), true
	case "GuardStateSnapshotInterval":
		return fmt.Sprintf("%d", cfg.GuardStateSnapshotInterval), true
	case "GuardStateLockTimeout":
		return fmt.Sprintf("%d", cfg.GuardStateLockTimeout), true

	// Distributed tracing
	case "EnableTracing":
		return boolStr(cfg.EnableTracing), true
	case "TracingEndpoint":
		return cfg.TracingEndpoint, true
	case "TracingSampleRate":
		return fmt.Sprintf("%.2f", cfg.TracingSampleRate), true
	case "TracingExporter":
		return cfg.TracingExporter, true
	case "TracingInsecure":
		return boolStr(cfg.TracingInsecure), true
	case "TracingTimeout":
		return cfg.TracingTimeout.String(), true

	// Memory monitoring
	case "EnableMemoryMonitoring":
		return boolStr(cfg.EnableMemoryMonitoring), true
	case "MemoryHighWaterMark":
		return fmt.Sprintf("%d", cfg.MemoryHighWaterMark), true
	case "MemoryCriticalMark":
		return fmt.Sprintf("%d", cfg.MemoryCriticalMark), true
	case "MemoryMaxGoroutines":
		return fmt.Sprintf("%d", cfg.MemoryMaxGoroutines), true
	case "MemoryCheckInterval":
		return fmt.Sprintf("%d", cfg.MemoryCheckInterval), true
	case "MemoryTriggerGCOnCritical":
		return boolStr(cfg.MemoryTriggerGCOnCritical), true

	// Crash recovery
	case "EnableCrashRecovery":
		return boolStr(cfg.EnableCrashRecovery), true
	case "CrashRecoveryCheckpointPath":
		return cfg.CrashRecoveryCheckpointPath, true
	case "CrashRecoveryInterval":
		return fmt.Sprintf("%d", cfg.CrashRecoveryInterval), true
	case "CrashRecoveryBackupCount":
		return fmt.Sprintf("%d", cfg.CrashRecoveryBackupCount), true

	// Profiling
	case "EnableProfiling":
		return boolStr(cfg.EnableProfiling), true
	case "ProfilingPort":
		return fmt.Sprintf("%d", cfg.ProfilingPort), true
	case "ProfilingPath":
		return cfg.ProfilingPath, true
	case "EnableCPUProfiling":
		return boolStr(cfg.EnableCPUProfiling), true
	case "EnableHeapProfiling":
		return boolStr(cfg.EnableHeapProfiling), true
	case "EnableMutexProfile":
		return boolStr(cfg.EnableMutexProfile), true
	case "EnableBlockProfile":
		return boolStr(cfg.EnableBlockProfile), true

	default:
		return "", false
	}
}

func (p *clientConfigProvider) SetConfigValue(key, value string) error {
	if ctl := p.client.controller; ctl != nil {
		return ctl.SetConfigValue(key, value)
	}
	return setConfigValue(p.client.config, key, value)
}

func setConfigValue(cfg *config.Config, key, value string) error {
	if cfg == nil {
		return fmt.Errorf("configuration not available")
	}

	// Helper for parsing boolean values
	parseBool := func(s string) (bool, error) {
		switch s {
		case "1", "true", "True", "TRUE", "yes", "Yes", "YES":
			return true, nil
		case "0", "false", "False", "FALSE", "no", "No", "NO":
			return false, nil
		default:
			return false, fmt.Errorf("invalid boolean value: %s", s)
		}
	}

	// Helper for parsing integer values
	parseInt := func(s string) (int, error) {
		var val int
		_, err := fmt.Sscanf(s, "%d", &val)
		return val, err
	}

	// Helper for parsing float values
	parseFloat := func(s string) (float64, error) {
		var val float64
		_, err := fmt.Sscanf(s, "%f", &val)
		return val, err
	}

	// Parse and set configuration values
	// Note: Some config changes require restart to take effect
	switch key {
	// Logging (requires restart to take effect)
	case "LogLevel":
		validLevels := map[string]bool{
			"debug": true,
			"info":  true,
			"warn":  true,
			"error": true,
		}
		if !validLevels[value] {
			return fmt.Errorf("invalid log level: %s", value)
		}
		cfg.LogLevel = value
		return nil

	// Circuit settings (runtime configurable)
	case "MaxCircuitDirtiness":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for MaxCircuitDirtiness: %w", err)
		}
		if duration < 30*time.Second {
			return fmt.Errorf("MaxCircuitDirtiness must be at least 30 seconds")
		}
		cfg.MaxCircuitDirtiness = duration
		return nil

	case "NewCircuitPeriod":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for NewCircuitPeriod: %w", err)
		}
		if duration < 10*time.Second {
			return fmt.Errorf("NewCircuitPeriod must be at least 10 seconds")
		}
		cfg.NewCircuitPeriod = duration
		return nil

	case "CircuitBuildTimeout":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for CircuitBuildTimeout: %w", err)
		}
		if duration < 10*time.Second {
			return fmt.Errorf("CircuitBuildTimeout must be at least 10 seconds")
		}
		if duration > 5*time.Minute {
			return fmt.Errorf("CircuitBuildTimeout must not exceed 5 minutes")
		}
		cfg.CircuitBuildTimeout = duration
		return nil

	case "DormantTimeout":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for DormantTimeout: %w", err)
		}
		if duration < 1*time.Minute {
			return fmt.Errorf("DormantTimeout must be at least 1 minute")
		}
		cfg.DormantTimeout = duration
		return nil

	// Path selection (runtime configurable)
	case "ExcludeNodes":
		if value == "" {
			cfg.ExcludeNodes = nil
		} else {
			cfg.ExcludeNodes = strings.Split(value, ",")
		}
		return nil

	case "ExcludeExitNodes":
		if value == "" {
			cfg.ExcludeExitNodes = nil
		} else {
			cfg.ExcludeExitNodes = strings.Split(value, ",")
		}
		return nil

	// Circuit padding (runtime configurable)
	case "EnableCircuitPadding", "CircuitPadding":
		val, err := parseBool(value)
		if err != nil {
			return err
		}
		cfg.EnableCircuitPadding = val
		return nil

	case "PaddingStrategy":
		validStrategies := map[string]bool{
			"none":     true,
			"fixed":    true,
			"random":   true,
			"adaptive": true,
		}
		if !validStrategies[value] {
			return fmt.Errorf("invalid padding strategy: %s", value)
		}
		cfg.PaddingStrategy = value
		return nil

	case "PaddingMinInterval":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for PaddingMinInterval: %w", err)
		}
		if duration < 100*time.Millisecond {
			return fmt.Errorf("PaddingMinInterval must be at least 100ms")
		}
		cfg.PaddingMinInterval = duration
		return nil

	case "PaddingMaxInterval":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for PaddingMaxInterval: %w", err)
		}
		if duration < 1*time.Second {
			return fmt.Errorf("PaddingMaxInterval must be at least 1 second")
		}
		cfg.PaddingMaxInterval = duration
		return nil

	case "PaddingIdleTimeout":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration for PaddingIdleTimeout: %w", err)
		}
		if duration < 100*time.Millisecond {
			return fmt.Errorf("PaddingIdleTimeout must be at least 100ms")
		}
		cfg.PaddingIdleTimeout = duration
		return nil

	case "PaddingBurstSize":
		val, err := parseInt(value)
		if err != nil {
			return fmt.Errorf("invalid integer for PaddingBurstSize: %w", err)
		}
		if val < 1 || val > 100 {
			return fmt.Errorf("PaddingBurstSize must be between 1 and 100")
		}
		cfg.PaddingBurstSize = val
		return nil

	// Rate limiting (runtime configurable)
	case "EnableRateLimiting":
		val, err := parseBool(value)
		if err != nil {
			return err
		}
		cfg.EnableRateLimiting = val
		return nil

	case "SOCKSConnectionsPerSecond":
		val, err := parseFloat(value)
		if err != nil {
			return fmt.Errorf("invalid float for SOCKSConnectionsPerSecond: %w", err)
		}
		if val <= 0 {
			return fmt.Errorf("SOCKSConnectionsPerSecond must be positive")
		}
		cfg.SOCKSConnectionsPerSecond = val
		return nil

	case "SOCKSConnectionsBurst":
		val, err := parseInt(value)
		if err != nil {
			return fmt.Errorf("invalid integer for SOCKSConnectionsBurst: %w", err)
		}
		if val < 1 {
			return fmt.Errorf("SOCKSConnectionsBurst must be at least 1")
		}
		cfg.SOCKSConnectionsBurst = val
		return nil

	case "MaxConcurrentConnections":
		val, err := parseInt(value)
		if err != nil {
			return fmt.Errorf("invalid integer for MaxConcurrentConnections: %w", err)
		}
		if val < 10 {
			return fmt.Errorf("MaxConcurrentConnections must be at least 10")
		}
		cfg.MaxConcurrentConnections = val
		return nil

	case "EnablePerClientRateLimiting":
		val, err := parseBool(value)
		if err != nil {
			return err
		}
		cfg.EnablePerClientRateLimiting = val
		return nil

	case "PerClientConnectionsPerSecond":
		val, err := parseFloat(value)
		if err != nil {
			return fmt.Errorf("invalid float for PerClientConnectionsPerSecond: %w", err)
		}
		if val <= 0 {
			return fmt.Errorf("PerClientConnectionsPerSecond must be positive")
		}
		cfg.PerClientConnectionsPerSecond = val
		return nil

	case "PerClientConnectionsBurst":
		val, err := parseInt(value)
		if err != nil {
			return fmt.Errorf("invalid integer for PerClientConnectionsBurst: %w", err)
		}
		if val < 1 {
			return fmt.Errorf("PerClientConnectionsBurst must be at least 1")
		}
		cfg.PerClientConnectionsBurst = val
		return nil

	// Tracing (runtime configurable)
	case "EnableTracing":
		val, err := parseBool(value)
		if err != nil {
			return err
		}
		cfg.EnableTracing = val
		return nil

	case "TracingSampleRate":
		val, err := parseFloat(value)
		if err != nil {
			return fmt.Errorf("invalid float for TracingSampleRate: %w", err)
		}
		if val < 0.0 || val > 1.0 {
			return fmt.Errorf("TracingSampleRate must be between 0.0 and 1.0")
		}
		cfg.TracingSampleRate = val
		return nil

	// Memory monitoring (runtime configurable)
	case "EnableMemoryMonitoring":
		val, err := parseBool(value)
		if err != nil {
			return err
		}
		cfg.EnableMemoryMonitoring = val
		return nil

	case "MemoryTriggerGCOnCritical":
		val, err := parseBool(value)
		if err != nil {
			return err
		}
		cfg.MemoryTriggerGCOnCritical = val
		return nil

	// Settings that require restart
	case "SocksPort", "ControlPort", "HTTPTunnelPort", "DNSPort", "DisableNetwork", "ClientOnly", "ORPort", "DirPort", "Nickname", "ExitRelay", "ContactInfo", "Address", "PublishServerDescriptor", "AssumeReachable", "DirCache", "IPv6Exit", "ReduceExitPolicy", "BandwidthRate", "BandwidthBurst", "RelayBandwidthRate", "RelayBandwidthBurst", "ExitPolicy", "ExitPolicyRejectPrivate", "ExitPolicyRejectLocalInterfaces", "MyFamily", "FamilyID", "DataDirectory", "NumEntryGuards",
		"UseEntryGuards", "UseBridges", "MetricsPort", "EnableMetrics",
		"AutomapHostsOnResolve", "AutomapHostsSuffixes", "VirtualAddrNetworkIPv4", "VirtualAddrNetworkIPv6",
		"ConnLimit", "EnableConnectionPooling", "ConnectionPoolMaxIdle",
		"ConnectionPoolMaxLife", "EnableCircuitPrebuilding", "CircuitPoolMinSize",
		"CircuitPoolMaxSize", "EnableBufferPooling", "IsolationLevel",
		"IsolateDestinations", "IsolateSOCKSAuth", "IsolateClientPort",
		"IsolateClientProtocol", "PaddingDummyTraffic", "RateLimitCleanupInterval",
		"SafeSocks", "TestSocks", "ReducedCircuitPadding", "ConnectionPadding",
		"ClientUseIPv4", "ClientUseIPv6", "ClientPreferIPv6ORPort", "ClientRejectInternalAddresses",
		"GuardStateBackupCount", "GuardStateSnapshotInterval", "GuardStateLockTimeout",
		"TracingEndpoint", "TracingExporter", "TracingInsecure", "TracingTimeout",
		"MemoryHighWaterMark", "MemoryCriticalMark", "MemoryMaxGoroutines",
		"MemoryCheckInterval", "EnableCrashRecovery", "CrashRecoveryCheckpointPath",
		"CrashRecoveryInterval", "CrashRecoveryBackupCount", "EnableProfiling",
		"ProfilingPort", "ProfilingPath", "EnableCPUProfiling", "EnableHeapProfiling",
		"EnableMutexProfile", "EnableBlockProfile":
		return fmt.Errorf("configuration option %s requires restart", key)

	default:
		return fmt.Errorf("unknown configuration option: %s", key)
	}
}

// mergeContexts creates a context that respects both parent and child cancellation
func (c *Client) mergeContexts(parent, child context.Context) context.Context {
	ctx, cancel := context.WithCancel(parent)

	// Launch goroutine that cancels when either parent or child completes
	// The goroutine will terminate once cancel() is called
	go func() {
		defer cancel()
		select {
		case <-parent.Done():
		case <-child.Done():
		}
	}()

	return ctx
}

// refreshCircpadConfig 从最近共识 params 刷新 Padding=2 配置。
func (c *Client) refreshCircpadConfig() {
	if c == nil || c.directory == nil {
		return
	}
	pp := directory.GetPaddingParams(&directory.ConsensusMetadata{Params: c.directory.LastConsensusParams()})
	cfg := circuit.CircpadConfigFromParams(pp.PaddingDisabled, pp.GlobalAllowedCells)
	c.circpadCfgMu.Lock()
	c.circpadCfg = cfg
	c.circpadCfgMu.Unlock()
	if c.socksServer != nil {
		c.socksServer.SetCircpadConfig(cfg)
	}
	if cfg.Disabled {
		c.logger.Info("circuit padding disabled by consensus circpad_padding_disabled")
	}
}

func (c *Client) refreshVanguardParams() {
	if c == nil || c.vanguards == nil || c.directory == nil {
		return
	}
	c.vanguards.ApplyConsensusParams(path.VanguardParamsFromConsensus(c.directory.LastConsensusParams()))
}

// HSDirRingSnapshot 返回最近共识的 HSDir 环材料（中继 DirCache POST 责任判定）。
func (c *Client) HSDirRingSnapshot() (relays []*directory.Relay, current, prev []byte, params map[string]int) {
	if c == nil {
		return nil, nil, nil, nil
	}
	if c.pathSelector != nil {
		relays = c.pathSelector.GetRelays()
	}
	if c.directory != nil {
		current, prev = c.directory.SharedRandomValues()
		params = c.directory.LastConsensusParams()
	}
	return relays, current, prev, params
}

// CircpadConfig 返回共识驱动的 circpad 配置副本（供 onion HS setup 使用）。
func (c *Client) CircpadConfig() circuit.CircpadConfig {
	c.circpadCfgMu.RLock()
	defer c.circpadCfgMu.RUnlock()
	return c.circpadCfg
}

// StartHSSetupPaddingOn 在已建好的电路上启动 Padding=2 HS setup 机。
// middle 须宣告 Padding=2；共识 circpad_padding_disabled=1 时拒绝。
func (c *Client) StartHSSetupPaddingOn(circ *circuit.Circuit, kind circuit.HSSetupKind, middle *directory.Relay) error {
	if circ == nil {
		return fmt.Errorf("circuit is nil")
	}
	cfg := c.CircpadConfig()
	supports := middle != nil && middle.Supports("Padding", 2)
	return circ.StartHSSetupPadding(kind, supports, cfg)
}
