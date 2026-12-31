// Package control provides Tor control protocol functionality.
// This package implements a subset of the Tor control protocol relevant to client operations.
// See: https://spec.torproject.org/control-spec
package control

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opd-ai/go-tor/internal/privatefile"
	"github.com/opd-ai/go-tor/pkg/addrmap"
	"github.com/opd-ai/go-tor/pkg/config"
	"github.com/opd-ai/go-tor/pkg/logger"
)

// Server represents a Tor control protocol server
type Server struct {
	address      string
	network      string // tcp 或 unix
	listener     net.Listener
	portFile     string
	portFileInfo os.FileInfo
	logger       *logger.Logger
	clientGetter ClientInfoGetter
	password     string // 明文口令（非标准扩展）
	hashedPass   string // HashedControlPassword（16:...）
	cookieAuth   bool
	cookieFile   string
	cookieBytes  []byte
	requireAuth  bool // CLI：无认证方式时拒绝空 AUTHENTICATE
	torProtocol  bool // 旧库入口保留主动问候及末行直接返回值的行为。
	addresses    *addrmap.Table
	onions       onionRegistry

	// Connection management
	conns   map[net.Conn]*connection
	connsMu sync.RWMutex

	// Event management
	dispatcher *EventDispatcher
	bootstrap  atomic.Pointer[StatusClientEvent]

	// Authentication rate limiting (per-IP)
	authAttempts   map[string]*authRateLimiter
	authAttemptsMu sync.Mutex

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// SIGNAL hooks（可选）
	onNewnym   func()
	onShutdown func()
}

// AuthOptions 控制口认证选项（C Tor 兼容）。
type AuthOptions struct {
	Password              string // 明文（扩展）
	HashedControlPassword string // 16:...
	CookieAuthentication  bool
	CookieAuthFile        string
	// RequireAuth 为 true 时，无 cookie/口令不得接受空 AUTHENTICATE（CLI drop-in）。
	// 库 NewServer / DefaultConfig 保持 false。
	RequireAuth bool
}

// authRateLimiter tracks authentication attempts per IP
type authRateLimiter struct {
	attempts  int
	lastTime  time.Time
	backoffMs int
}

// ClientInfoGetter provides access to client information for control commands
type ClientInfoGetter interface {
	GetStats() StatsProvider
	GetConfig() ConfigProvider
}

// CircuitStatusSource 提供 GETINFO circuit-status。未实现则返回空（无电路）。
type CircuitStatusSource interface {
	GetCircuitStatus() string
}

// StreamStatusSource 提供 GETINFO stream-status。未实现则返回空（无流）。
type StreamStatusSource interface {
	GetStreamStatus() string
}

// RouterDocSource 提供 GETINFO ns/id 与 desc/id。未找到对应文档时调用方回 551。
type RouterDocSource interface {
	LookupNS(id string) (string, bool)
	LookupDesc(id string) (string, bool)
}

// DirectoryInfoSource 供客户端读取已验签目录及本地微描述符。
type DirectoryInfoSource interface {
	LookupDirectoryInfo(key string) string
}

// StatsProvider provides statistics information
type StatsProvider interface {
	GetActiveCircuits() int
	GetSocksPort() int
	GetControlPort() int
	GetCircuitBuilds() int64
	GetCircuitBuildSuccess() int64
	GetCircuitBuildFailure() int64
	GetGuardsActive() int
	GetGuardsConfirmed() int
	GetUptimeSeconds() int64
	GetConnectionAttempts() int64
	GetDataDir() string
	GetTrafficRead() uint64
	GetTrafficWritten() uint64
	GetEnoughDirInfo() bool
	GetSocksListener() string
	GetControlListener() string
	GetHTTPTunnelListener() string
	GetDNSListener() string
	GetORListener() string
	GetDirListener() string
	GetConfigFile() string
	GetConfigText() string
}

// ConfigProvider provides access to configuration values
type ConfigProvider interface {
	GetConfigValue(key string) (string, bool)
	SetConfigValue(key, value string) error
}

// connection represents a single control protocol connection
type connection struct {
	conn                 net.Conn
	reader               *bufio.Reader
	writer               *bufio.Writer
	authenticated        bool
	ownsProcess          bool
	events               map[string]bool // subscribed events
	safeCookieClientHash []byte          // AUTHCHALLENGE 后期望的 ClientHash
	orderedEvents        chan string
	mu                   sync.Mutex
}

// NewServer creates a new control protocol server
func NewServer(address string, clientGetter ClientInfoGetter, log *logger.Logger) *Server {
	return NewServerWithPassword(address, clientGetter, "", log)
}

// NewServerWithPassword creates a new control protocol server with authentication
func NewServerWithPassword(address string, clientGetter ClientInfoGetter, password string, log *logger.Logger) *Server {
	return NewServerWithAuth(address, clientGetter, AuthOptions{Password: password}, log)
}

// NewServerWithAuth 创建带 Cookie / HashedControlPassword 的控制口。
func NewServerWithAuth(address string, clientGetter ClientInfoGetter, auth AuthOptions, log *logger.Logger) *Server {
	if log == nil {
		log = logger.NewDefault()
	}
	ctx, cancel := context.WithCancel(context.Background())
	addresses, _ := addrmap.New("", "", nil)
	return &Server{
		address:      address,
		addresses:    addresses,
		logger:       log.Component("control"),
		clientGetter: clientGetter,
		password:     auth.Password,
		hashedPass:   auth.HashedControlPassword,
		cookieAuth:   auth.CookieAuthentication,
		cookieFile:   auth.CookieAuthFile,
		requireAuth:  auth.RequireAuth,
		conns:        make(map[net.Conn]*connection),
		dispatcher:   NewEventDispatcher(),
		authAttempts: make(map[string]*authRateLimiter),
		ctx:          ctx,
		cancel:       cancel,
	}
}

// NewTorServer 创建遵循 Tor 控制协议的监听器，等待控制器先发命令。
func NewTorServer(address string, getter ClientInfoGetter, auth AuthOptions, log *logger.Logger) *Server {
	s := NewServerWithAuth(address, getter, auth, log)
	s.torProtocol = true
	return s
}

// GetEventDispatcher returns the event dispatcher for publishing events
func (s *Server) GetEventDispatcher() *EventDispatcher {
	return s.dispatcher
}

// SetNetwork 设置监听网络（tcp 或 unix）。须在 Start 前调用。
func (s *Server) SetNetwork(network string) {
	s.network = network
}

// Start starts the control protocol server
func (s *Server) Start() error {
	if s.cookieAuth {
		if err := s.ensureCookieFile(); err != nil {
			return fmt.Errorf("control cookie: %w", err)
		}
	}

	network := s.network
	if network == "" {
		network = "tcp"
	}
	if network == "unix" {
		if err := os.Remove(s.address); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale control socket: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(s.address), 0o700); err != nil {
			return fmt.Errorf("control unix dir: %w", err)
		}
	}
	listener, err := net.Listen(network, s.address)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.address, err)
	}
	if network == "unix" {
		if err := os.Chmod(s.address, 0o600); err != nil {
			_ = listener.Close()
			return fmt.Errorf("chmod control socket 0600: %w", err)
		}
	}

	if err := s.writePortFile(listener.Addr()); err != nil {
		_ = listener.Close()
		return fmt.Errorf("写入控制端口文件失败: %w", err)
	}
	s.connsMu.Lock()
	s.listener = listener
	s.connsMu.Unlock()
	s.logger.Info("Control protocol server listening", "address", listener.Addr())

	// Accept connections in background
	s.wg.Add(1)
	go s.acceptLoop()

	return nil
}

func (s *Server) ensureCookieFile() error {
	path := s.cookieFile
	if path == "" && s.clientGetter != nil {
		if stats := s.clientGetter.GetStats(); stats != nil {
			if dd := stats.GetDataDir(); dd != "" {
				path = filepath.Join(dd, "control_auth_cookie")
			}
		}
	}
	if path == "" {
		return fmt.Errorf("CookieAuthentication enabled but no CookieAuthFile/DataDirectory")
	}
	// 控制器可能从其他目录启动，PROTOCOLINFO 应给出实际写入的绝对路径。
	if s.torProtocol {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		path = absolute
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	cookie := make([]byte, 32)
	if _, err := rand.Read(cookie); err != nil {
		return err
	}
	if err := privatefile.Replace(path, cookie); err != nil {
		return err
	}
	s.cookieBytes = cookie
	s.cookieFile = path
	s.logger.Info("wrote control_auth_cookie", "path", path)
	return nil
}

// Stop stops the control protocol server
func (s *Server) Stop() error {
	s.logger.Info("Stopping control protocol server")

	// Cancel context
	s.cancel()

	// Close listener (AUDIT-013)
	if s.listener != nil {
		if err := s.listener.Close(); err != nil {
			s.logger.Error("Failed to close control protocol listener", "error", err)
		}
	}

	// Close all connections (AUDIT-013)
	s.connsMu.Lock()
	for conn := range s.conns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.logger.Error("Failed to close control protocol connection", "error", err)
		}
	}
	s.connsMu.Unlock()

	// Wait for goroutines
	s.wg.Wait()
	s.onions.close()
	s.removePortFile()

	s.logger.Info("Control protocol server stopped")
	return nil
}

// acceptLoop accepts incoming connections
func (s *Server) acceptLoop() {
	defer s.wg.Done()

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.ctx.Done():
				return
			default:
				s.logger.Warn("Failed to accept connection", "error", err)
				continue
			}
		}

		s.logger.Info("New control connection", "remote", conn.RemoteAddr())

		// Handle connection in background
		s.wg.Add(1)
		go s.handleConnection(conn)
	}
}

// handleConnection handles a single control protocol connection
func (s *Server) handleConnection(netConn net.Conn) {
	defer s.wg.Done()
	defer netConn.Close()

	// Create connection state
	conn := &connection{
		conn:          netConn,
		reader:        bufio.NewReader(netConn),
		writer:        bufio.NewWriter(netConn),
		authenticated: false,
		events:        make(map[string]bool),
		orderedEvents: make(chan string, 128),
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for msg := range conn.orderedEvents {
			conn.mu.Lock()
			_, err := conn.writer.WriteString(msg + "\r\n")
			if err == nil {
				err = conn.writer.Flush()
			}
			conn.mu.Unlock()
			if err != nil {
				_ = netConn.Close()
				return
			}
		}
	}()

	// Register connection
	s.connsMu.Lock()
	s.conns[netConn] = conn
	s.connsMu.Unlock()

	// Unregister on exit
	defer func() {
		// Unsubscribe from events
		s.dispatcher.Unsubscribe(conn)
		close(conn.orderedEvents)
		s.onions.disconnect(conn)

		s.connsMu.Lock()
		delete(s.conns, netConn)
		s.connsMu.Unlock()
		if conn.ownsProcess && s.ctx.Err() == nil && s.onShutdown != nil {
			go s.onShutdown()
		}
	}()

	if !s.torProtocol {
		conn.writeReply(250, "OK")
	}

	// Process commands
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		// 已认证的控制器可能长时间只订阅事件，不能因空闲而丢失进程所有权。
		deadline := time.Now().Add(30 * time.Second)
		if s.torProtocol && conn.isAuthenticated() {
			deadline = time.Time{}
		}
		if err := netConn.SetReadDeadline(deadline); err != nil {
			s.logger.Error("Failed to set read deadline", "error", err)
			return
		}

		// Read command
		line, err := conn.reader.ReadString('\n')
		if err != nil {
			if err.Error() != "EOF" {
				s.logger.Debug("Connection read error", "error", err)
			}
			return
		}

		// Parse and handle command
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		s.handleCommand(conn, line)
		if strings.EqualFold(strings.Fields(line)[0], "QUIT") {
			return
		}
	}
}

// handleCommand processes a control protocol command
func (s *Server) handleCommand(conn *connection, line string) {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		conn.writeReply(500, "Syntax error: empty command")
		return
	}

	cmd := strings.ToUpper(parts[0])
	// 参数可能包含控制口令、Cookie 或私有地址。
	s.logger.Debug("收到控制命令", "command", cmd)
	args := parts[1:]
	if cmd == "GETCONF" || cmd == "SETCONF" || cmd == "RESETCONF" {
		if provider, ok := s.clientGetter.GetConfig().(BatchConfigProvider); ok {
			s.handleConfigBatch(conn, provider, cmd, strings.TrimSpace(line)[len(parts[0]):])
			return
		}
	}

	switch cmd {
	case "AUTHENTICATE":
		if s.torProtocol && len(args) != 0 {
			args = []string{strings.TrimSpace(strings.TrimSpace(line)[len(parts[0]):])}
		}
		s.handleAuthenticate(conn, args)
	case "AUTHCHALLENGE":
		s.handleAuthChallenge(conn, args)
	case "GETINFO":
		s.handleGetInfo(conn, args)
	case "GETCONF":
		s.handleGetConf(conn, args)
	case "SETCONF":
		s.handleSetConf(conn, args)
	case "SETEVENTS":
		s.handleSetEvents(conn, args)
	case "USEFEATURE":
		s.handleUseFeature(conn, args)
	case "QUIT":
		conn.writeReply(250, "closing connection")
		// Handle Close error (AUDIT-013)
		if err := conn.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.logger.Error("Failed to close connection on QUIT", "error", err)
		}
	case "PROTOCOLINFO":
		s.handleProtocolInfo(conn, args)
	case "SIGNAL":
		s.handleSignal(conn, args)
	case "TAKEOWNERSHIP", "DROPOWNERSHIP":
		if !conn.isAuthenticated() {
			conn.writeReply(514, "Authentication required")
		} else if len(args) != 0 {
			conn.writeReply(512, "Unexpected argument")
		} else {
			conn.ownsProcess = cmd == "TAKEOWNERSHIP"
			conn.writeReply(250, "OK")
		}
	case "MAPADDRESS":
		s.handleMapAddress(conn, args)
	case "CLOSESTREAM":
		s.handleCloseStream(conn, args)
	case "CLOSECIRCUIT":
		s.handleCloseCircuit(conn, args)
	case "ADD_ONION":
		s.handleAddOnion(conn, args)
	case "DEL_ONION":
		s.handleDelOnion(conn, args)
	default:
		conn.writeReply(510, fmt.Sprintf("Unrecognized command %q", cmd))
	}
}

// SetNewnymHandler 设置 SIGNAL NEWNYM 回调（例如刷新流隔离）。
func (s *Server) SetNewnymHandler(fn func()) {
	s.onNewnym = fn
}

// SetShutdownHandler 设置 SIGNAL SHUTDOWN/HALT 回调。
func (s *Server) SetShutdownHandler(fn func()) {
	s.onShutdown = fn
}

// handleSignal 处理 SIGNAL（control-spec §3.7）。
func (s *Server) handleSignal(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if len(args) == 0 {
		conn.writeReply(512, "Syntax error: SIGNAL requires an argument")
		return
	}
	sig := strings.ToUpper(args[0])
	switch sig {
	case "NEWNYM":
		if s.onNewnym != nil {
			s.onNewnym()
		}
		conn.writeReply(250, "OK")
		s.logger.Info("SIGNAL NEWNYM")
	case "CLEARDNSCACHE":
		// 纯客户端无本地 DNS 缓存时仍返回 OK（兼容 Stem/nyx）
		conn.writeReply(250, "OK")
		s.logger.Info("SIGNAL CLEARDNSCACHE")
	case "HEARTBEAT":
		conn.writeReply(250, "OK")
	case "SHUTDOWN", "HALT", "INT", "TERM":
		conn.writeReply(250, "OK")
		s.logger.Info("SIGNAL " + sig)
		if s.onShutdown != nil {
			go s.onShutdown()
		}
	case "RELOAD", "HUP":
		conn.writeReply(250, "OK")
		s.logger.Info("SIGNAL RELOAD (no-op for client)")
	default:
		conn.writeReply(552, fmt.Sprintf("Unrecognized signal %q", sig))
	}
}

// SetAddressMap 在启动前接入客户端的共享地址表。
func (s *Server) SetAddressMap(table *addrmap.Table) {
	if table != nil {
		s.addresses = table
	}
}

// handleMapAddress 每项独立处理，允许成功和失败出现在同一个回复中。
func (s *Server) handleMapAddress(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if len(args) == 0 {
		conn.writeReply(512, "Syntax error: MAPADDRESS requires arguments")
		return
	}
	lines := make([]string, 0, len(args))
	var events []*AddrMapEvent
	for i, a := range args {
		from, to, _ := strings.Cut(a, "=")
		from, to, err := s.addresses.SetControl(from, to)
		code, msg := 250, from+"="+to
		switch err {
		case addrmap.ErrInvalid:
			code, msg = 512, "syntax error in command argument"
		case nil:
			events = append(events, &AddrMapEvent{Address: from, NewAddress: to, Expiry: "NEVER"})
		default:
			code, msg = 451, "resource exhausted"
		}
		sep := "-"
		if i == len(args)-1 {
			sep = " "
		}
		lines = append(lines, fmt.Sprintf("%d%s%s", code, sep, msg))
	}
	conn.writeDataReply(lines)
	for _, event := range events {
		s.dispatcher.Dispatch(event)
	}
}

// handleAuthenticate handles AUTHENTICATE command
func (s *Server) handleAuthenticate(conn *connection, args []string) {
	needAuth := s.password != "" || s.hashedPass != "" || s.cookieAuth
	if !needAuth {
		if s.requireAuth {
			conn.writeReply(515, "Authentication required")
			s.logger.Warn("拒绝空 AUTHENTICATE：控制口已监听但未配置认证", "remote", conn.conn.RemoteAddr())
			return
		}
		conn.mu.Lock()
		conn.authenticated = true
		conn.mu.Unlock()
		conn.writeReply(250, "OK")
		s.logger.Info("Client authenticated (no password required)", "remote", conn.conn.RemoteAddr())
		return
	}

	if len(args) == 0 {
		conn.writeReply(515, "Authentication failed: password required")
		s.logger.Warn("Authentication failed: no password provided", "remote", conn.conn.RemoteAddr())
		return
	}

	remoteIP := conn.conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(remoteIP); err == nil {
		remoteIP = host
	}
	if !s.checkAuthRateLimit(remoteIP) {
		conn.writeReply(515, "Authentication failed: too many attempts, try again later")
		s.logger.Warn("Authentication rate limited", "remote", remoteIP)
		return
	}

	token := strings.Join(args, " ")
	token = strings.Trim(token, `"`)
	raw, _ := decodeAuthToken(token)
	if s.torProtocol {
		// 控制器可以发送带引号的明文，或未加引号的十六进制字节。
		var err error
		if strings.HasPrefix(args[0], "\"") {
			token, err = strconv.Unquote(args[0])
			raw = []byte(token)
		} else {
			raw, err = hex.DecodeString(args[0])
			token = string(raw)
		}
		if err != nil {
			conn.writeReply(551, "Invalid authentication encoding")
			return
		}
	}

	ok := false
	if s.cookieAuth && len(s.cookieBytes) > 0 && len(raw) > 0 {
		if s.trySafeCookieAuthenticate(conn, raw) {
			ok = true
		} else if subtle.ConstantTimeCompare(raw, s.cookieBytes) == 1 {
			ok = true // COOKIE：原始 cookie 十六进制
		}
	}
	if !ok && s.hashedPass != "" && token != "" {
		if config.VerifyHashedControlPassword(token, s.hashedPass) {
			ok = true
		}
	}
	if !ok && s.password != "" && token != "" {
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.password)) == 1 {
			ok = true
		}
	}

	if !ok {
		s.recordFailedAuth(remoteIP)
		conn.writeReply(515, "Authentication failed: incorrect password")
		s.logger.Warn("Authentication failed: incorrect password", "remote", remoteIP)
		return
	}

	s.resetAuthRateLimit(remoteIP)
	conn.mu.Lock()
	conn.authenticated = true
	conn.safeCookieClientHash = nil
	conn.mu.Unlock()
	conn.writeReply(250, "OK")
	s.logger.Info("Client authenticated", "remote", conn.conn.RemoteAddr())
}

// handleProtocolInfo handles PROTOCOLINFO command
func (s *Server) handleProtocolInfo(conn *connection, args []string) {
	methods := []string{}
	if s.cookieAuth {
		methods = append(methods, "COOKIE", "SAFECOOKIE")
	}
	if s.hashedPass != "" {
		methods = append(methods, "HASHEDPASSWORD")
	}
	if s.password != "" && s.hashedPass == "" {
		methods = append(methods, "HASHEDPASSWORD") // 明文扩展仍宣告此方法名以兼容控制器
	}
	authMethods := "NULL"
	if len(methods) > 0 {
		authMethods = strings.Join(methods, ",")
	} else if s.password == "" && s.hashedPass == "" && !s.cookieAuth {
		authMethods = "NULL"
	}

	lines := []string{
		"250-PROTOCOLINFO 1",
		fmt.Sprintf("250-AUTH METHODS=%s", authMethods),
	}
	if s.cookieAuth && s.cookieFile != "" {
		if s.torProtocol {
			lines[1] += fmt.Sprintf(" COOKIEFILE=%q", s.cookieFile)
		} else {
			lines = append(lines, fmt.Sprintf("250-AUTH COOKIEFILE=\"%s\"", s.cookieFile))
		}
	}
	version := config.CompatTorVersion
	if !s.torProtocol {
		version += " (gotor)"
	}
	lines = append(lines,
		fmt.Sprintf("250-VERSION Tor=%q", version),
		"250 OK",
	)
	conn.writeDataReply(lines)
}

// handleGetInfo handles GETINFO command
func (s *Server) handleGetInfo(conn *connection, args []string) {
	if !conn.authenticated {
		conn.writeReply(514, "Authentication required")
		return
	}

	if len(args) == 0 {
		conn.writeReply(552, "Missing argument")
		return
	}

	// Get client stats
	stats := s.clientGetter.GetStats()

	// 先解析全部键，保证错误应答前没有部分成功数据。相同的大文档只读取一次。
	values := make(map[string]string, len(args))
	for _, key := range args {
		if _, ok := values[key]; ok {
			continue
		}
		if key == "onions/current" || key == "onions/detached" {
			owner := conn
			if key == "onions/detached" {
				owner = nil
			}
			values[key] = s.onions.list(owner)
			continue
		}
		value, code, msg := s.lookupGetInfo(key, stats)
		if code != 250 {
			conn.writeReply(code, msg)
			return
		}
		if src, ok := stats.(interface{ GetSocksListeners() []string }); ok && s.torProtocol && key == "net/listeners/socks" {
			var quoted []string
			for _, addr := range src.GetSocksListeners() {
				quoted = append(quoted, strconv.Quote(addr))
			}
			value = strings.Join(quoted, " ")
		} else if s.torProtocol && strings.HasPrefix(key, "net/listeners/") && value != "" {
			if filepath.IsAbs(value) {
				value = "unix:" + value
			}
			value = strconv.Quote(value)
		}
		values[key] = value
	}
	conn.writeInfo(args, values, s.torProtocol)
}

// 共识可能有数万行。逐行写入缓冲区，避免为每行同时分配切片和 CRLF 副本。
func (c *connection) writeInfo(keys []string, values map[string]string, torProtocol bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	defer c.conn.SetWriteDeadline(time.Time{})
	for i, key := range keys {
		value := values[key]
		if strings.Contains(value, "\n") {
			_, _ = c.writer.WriteString("250+" + key + "=\r\n")
			for line := range strings.SplitSeq(strings.TrimRight(value, "\r\n"), "\n") {
				if strings.HasPrefix(line, ".") {
					_ = c.writer.WriteByte('.')
				}
				_, _ = c.writer.WriteString(strings.TrimSuffix(line, "\r"))
				if _, err := c.writer.WriteString("\r\n"); err != nil {
					_ = c.conn.Close()
					return
				}
			}
			_, _ = c.writer.WriteString(".\r\n")
			continue
		}
		prefix := "250-"
		if !torProtocol && i == len(keys)-1 {
			prefix = "250 "
		}
		_, _ = c.writer.WriteString(prefix + key + "=" + value + "\r\n")
	}
	if torProtocol {
		_, _ = c.writer.WriteString("250 OK\r\n")
	}
	if err := c.writer.Flush(); err != nil {
		_ = c.conn.Close()
	}
}

// lookupGetInfo 分辨 250 / 551（键认识但没有值）/ 552（未知键）。
func (s *Server) lookupGetInfo(key string, stats StatsProvider) (string, int, string) {
	const consensusKey = "dir/status-vote/current/consensus-microdesc"
	if key == "ns/all" || key == "md/all" || key == consensusKey || strings.HasPrefix(key, "ns/name/") ||
		strings.HasPrefix(key, "md/id/") || strings.HasPrefix(key, "md/name/") {
		var value string
		if src, ok := s.clientGetter.(DirectoryInfoSource); ok {
			value = src.LookupDirectoryInfo(key)
		}
		if value == "" {
			if key == consensusKey {
				return "", 551, "Could not open cached consensus"
			}
			if strings.HasPrefix(key, "md/") && key != "md/all" {
				return "", 552, fmt.Sprintf("Unrecognized key %q", key)
			}
		}
		return value, 250, ""
	}
	switch key {
	case "address-mappings/all", "address-mappings/control", "address-mappings/config", "address-mappings/cache":
		return s.addresses.List(strings.TrimPrefix(key, "address-mappings/")), 250, ""
	}
	if key == "circuit-status" {
		if src, ok := s.clientGetter.(CircuitStatusSource); ok {
			return src.GetCircuitStatus(), 250, ""
		}
		return "", 250, ""
	}
	if key == "stream-status" {
		if src, ok := s.clientGetter.(StreamStatusSource); ok {
			return src.GetStreamStatus(), 250, ""
		}
		return "", 250, ""
	}
	if rest, ok := strings.CutPrefix(key, "ns/id/"); ok {
		if src, ok := s.clientGetter.(RouterDocSource); ok {
			if v, found := src.LookupNS(rest); found {
				return v, 250, ""
			}
		}
		if s.torProtocol {
			return "", 250, ""
		}
		return "", 551, "Not found"
	}
	if rest, ok := strings.CutPrefix(key, "desc/id/"); ok {
		if rest == "" {
			return "", 551, "Descriptor is not available"
		}
		if src, ok := s.clientGetter.(RouterDocSource); ok {
			if v, found := src.LookupDesc(rest); found && v != "" {
				return v, 250, ""
			}
		}
		return "", 551, "Descriptor is not available"
	}
	value, ok := s.getInfoValue(key, stats)
	if !ok {
		return "", 552, fmt.Sprintf("Unrecognized key %q", key)
	}
	return value, 250, ""
}

// getInfoValue gets the value for a GETINFO key
func (s *Server) getInfoValue(key string, stats StatsProvider) (string, bool) {
	switch key {
	case "version":
		return config.SoftwareVersion(), true
	case "traffic/read":
		return fmt.Sprintf("%d", stats.GetTrafficRead()), true
	case "traffic/written":
		return fmt.Sprintf("%d", stats.GetTrafficWritten()), true
	case "status/bootstrap-phase":
		return s.bootstrapStatus(), true
	case "status/circuit-established":
		// Check if we have any circuits
		if stats.GetActiveCircuits() > 0 {
			return "1", true
		}
		return "0", true
	case "status/enough-dir-info":
		if stats.GetEnoughDirInfo() {
			return "1", true
		}
		return "0", true

	// Circuit statistics
	case "status/circuits":
		return fmt.Sprintf("%d", stats.GetActiveCircuits()), true
	case "status/circuit-builds":
		return fmt.Sprintf("%d", stats.GetCircuitBuilds()), true
	case "status/circuit-build-success":
		return fmt.Sprintf("%d", stats.GetCircuitBuildSuccess()), true
	case "status/circuit-build-failure":
		return fmt.Sprintf("%d", stats.GetCircuitBuildFailure()), true

	// Guard statistics
	case "status/guards/active":
		return fmt.Sprintf("%d", stats.GetGuardsActive()), true
	case "status/guards/confirmed":
		return fmt.Sprintf("%d", stats.GetGuardsConfirmed()), true

	// Connection statistics
	case "status/connection-attempts":
		return fmt.Sprintf("%d", stats.GetConnectionAttempts()), true

	// System information
	case "status/uptime":
		return fmt.Sprintf("%d", stats.GetUptimeSeconds()), true
	case "config-file":
		return stats.GetConfigFile(), true
	case "config-text":
		return stats.GetConfigText(), true
	case "config/names", "config/defaults":
		if catalog, ok := s.clientGetter.GetConfig().(configCatalog); ok {
			return catalog.ConfigCatalog(key == "config/defaults"), true
		}
		return "", false

	// Port information
	case "net/listeners/socks":
		return stats.GetSocksListener(), true
	case "net/listeners/control":
		return stats.GetControlListener(), true
	case "net/listeners/httptunnel":
		return stats.GetHTTPTunnelListener(), true
	case "net/listeners/dns":
		return stats.GetDNSListener(), true
	case "net/listeners/or":
		return stats.GetORListener(), true
	case "net/listeners/dir":
		return stats.GetDirListener(), true

	// Help information
	case "info/names":
		return s.getInfoNames(), true
	case "features/names":
		return strings.Join(controlFeatures, " "), true
	case "signal/names":
		return "RELOAD HUP SHUTDOWN HALT TERM INT NEWNYM CLEARDNSCACHE HEARTBEAT", true
	case "process/pid":
		return strconv.Itoa(os.Getpid()), true
	case "process/uid":
		return strconv.Itoa(os.Geteuid()), true
	case "process/user":
		return processUser(), true
	case "process/descriptor-limit":
		return descriptorLimit(), true
	case "events/names":
		names := make([]string, 0, len(KnownEventTypes()))
		for _, e := range KnownEventTypes() {
			names = append(names, string(e))
		}
		return strings.Join(names, " "), true

	default:
		return "", false
	}
}

// handleGetConf handles GETCONF command per control-spec.txt §3.1
func (s *Server) handleGetConf(conn *connection, args []string) {
	if !conn.authenticated {
		conn.writeReply(514, "Authentication required")
		return
	}

	if len(args) == 0 {
		conn.writeReply(552, "Missing argument")
		return
	}

	configProvider := s.clientGetter.GetConfig()
	if configProvider == nil {
		// Fallback to empty values if config is not available
		var replies []string
		for _, key := range args {
			replies = append(replies, fmt.Sprintf("250-%s=", key))
		}
		if len(replies) > 0 {
			replies[len(replies)-1] = strings.Replace(replies[len(replies)-1], "250-", "250 ", 1)
		}
		conn.writeDataReply(replies)
		return
	}

	var replies []string
	for _, key := range args {
		value, exists := configProvider.GetConfigValue(key)
		if !exists {
			// Per control-spec.txt, unknown config keys return empty value
			replies = append(replies, fmt.Sprintf("250-%s=", key))
		} else {
			replies = append(replies, fmt.Sprintf("250-%s=%s", key, value))
		}
	}

	if len(replies) > 0 {
		replies[len(replies)-1] = strings.Replace(replies[len(replies)-1], "250-", "250 ", 1)
	}

	conn.writeDataReply(replies)
}

// handleSetConf handles SETCONF command per control-spec.txt §3.1
func (s *Server) handleSetConf(conn *connection, args []string) {
	if !conn.authenticated {
		conn.writeReply(514, "Authentication required")
		return
	}

	if len(args) == 0 {
		conn.writeReply(552, "Missing argument")
		return
	}

	configProvider := s.clientGetter.GetConfig()
	if configProvider == nil {
		// If config is not available, just acknowledge
		conn.writeReply(250, "OK")
		return
	}

	// 整条命令先检查，避免遇到网络开关时已经应用了前面的配置。
	if len(args) > 1 {
		for _, arg := range args {
			if strings.HasPrefix(arg, "DisableNetwork=") {
				conn.writeReply(553, "DisableNetwork requires a separate command")
				return
			}
		}
	}
	for _, arg := range args {
		parts := strings.SplitN(arg, "=", 2)
		if len(parts) != 2 {
			conn.writeReply(552, fmt.Sprintf("Invalid argument: %s", arg))
			return
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if key == "DisableNetwork" {
			if value == "\"0\"" || value == "\"1\"" {
				value = value[1:2]
			}
		}

		if err := configProvider.SetConfigValue(key, value); err != nil {
			conn.writeReply(553, fmt.Sprintf("Failed to set %s: %v", key, err))
			return
		}
	}

	conn.writeReply(250, "OK")
}

// handleSetEvents handles SETEVENTS command
func (s *Server) handleSetEvents(conn *connection, args []string) {
	if !conn.authenticated {
		conn.writeReply(514, "Authentication required")
		return
	}

	known := make(map[EventType]bool)
	for _, e := range KnownEventTypes() {
		known[e] = true
	}
	var eventTypes []EventType
	for _, event := range args {
		eventUpper := strings.ToUpper(event)
		// 扩展格式始终启用，旧版订阅参数本身不占用事件名。
		if eventUpper == "EXTENDED" {
			continue
		}
		et := EventType(eventUpper)
		if !known[et] {
			conn.writeReply(552, fmt.Sprintf("Unrecognized event %q", eventUpper))
			return
		}
		eventTypes = append(eventTypes, et)
	}

	conn.mu.Lock()
	conn.events = make(map[string]bool)
	for _, et := range eventTypes {
		conn.events[string(et)] = true
	}
	conn.mu.Unlock()

	s.dispatcher.Subscribe(conn, eventTypes)

	conn.writeReply(250, "OK")
	s.logger.Debug("Events subscribed", "events", args, "remote", conn.conn.RemoteAddr())
}

// writeReply writes a simple reply
func (c *connection) writeReply(code int, message string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	line := fmt.Sprintf("%d %s\r\n", code, message)
	// Handle WriteString error (AUDIT-012)
	// Note: Errors are intentionally ignored here as they indicate a broken connection
	// which will be detected on the next read. Logging would require access to the server's logger.
	_, _ = c.writer.WriteString(line)
	// Handle Flush error (AUDIT-012)
	_ = c.writer.Flush()
}

func (c *connection) isAuthenticated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authenticated
}

// writeDataReply writes a multi-line reply
func (c *connection) writeDataReply(lines []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, line := range lines {
		// Handle WriteString error (AUDIT-012)
		// Note: Errors are intentionally ignored here as they indicate a broken connection
		// which will be detected on the next read. Logging would require access to the server's logger.
		_, _ = c.writer.WriteString(line + "\r\n")
	}
	// Handle Flush error (AUDIT-012)
	_ = c.writer.Flush()
}

// checkAuthRateLimit checks if authentication attempts should be rate limited
// Returns true if authentication attempt is allowed, false if rate limited
func (s *Server) checkAuthRateLimit(remoteIP string) bool {
	s.authAttemptsMu.Lock()
	defer s.authAttemptsMu.Unlock()

	limiter, exists := s.authAttempts[remoteIP]
	if !exists {
		// First attempt, allow
		return true
	}

	// Check if backoff period has elapsed
	elapsed := time.Since(limiter.lastTime)
	backoffDuration := time.Duration(limiter.backoffMs) * time.Millisecond

	if elapsed < backoffDuration {
		// Still in backoff period
		return false
	}

	// Backoff period elapsed, allow new attempt
	return true
}

// recordFailedAuth records a failed authentication attempt
func (s *Server) recordFailedAuth(remoteIP string) {
	s.authAttemptsMu.Lock()
	defer s.authAttemptsMu.Unlock()

	limiter, exists := s.authAttempts[remoteIP]
	if !exists {
		limiter = &authRateLimiter{
			attempts:  1,
			lastTime:  time.Now(),
			backoffMs: 1000, // 1 second initial backoff
		}
		s.authAttempts[remoteIP] = limiter
		return
	}

	// Update attempt count and backoff with exponential backoff
	limiter.attempts++
	limiter.lastTime = time.Now()

	// Exponential backoff: 1s, 2s, 4s, 8s, ..., max 60s
	limiter.backoffMs = limiter.backoffMs * 2
	if limiter.backoffMs > 60000 {
		limiter.backoffMs = 60000
	}
}

// resetAuthRateLimit resets rate limiting for an IP on successful authentication
func (s *Server) resetAuthRateLimit(remoteIP string) {
	s.authAttemptsMu.Lock()
	defer s.authAttemptsMu.Unlock()

	delete(s.authAttempts, remoteIP)
}
