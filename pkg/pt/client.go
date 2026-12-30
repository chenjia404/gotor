package pt

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/opd-ai/go-tor/pkg/errors"
	"github.com/opd-ai/go-tor/pkg/logger"
)

// ManagedClient 通过版本 1 的 IPC 协议管理客户端传输插件。
type ManagedClient struct {
	lifecycle sync.Mutex
	done      chan struct{}
	config    TransportConfig
	cmd       *exec.Cmd
	stdout    io.ReadCloser
	stderr    io.ReadCloser

	methods map[string]*MethodInfo
	mu      sync.RWMutex
	running bool

	log *logger.Logger
}

// NewManagedClient creates a new managed PT client.
func NewManagedClient(config TransportConfig) (*ManagedClient, error) {
	if config.BinaryPath == "" {
		return nil, errors.New(errors.CategoryConfiguration, errors.SeverityHigh, "PT binary path is required")
	}

	if config.StateDir == "" {
		config.StateDir = os.TempDir() + "/go-tor-pt"
	}

	return &ManagedClient{
		config:  config,
		methods: make(map[string]*MethodInfo),
		log:     logger.New(slog.LevelInfo, os.Stdout),
	}, nil
}

// Name returns the transport name (derived from binary name).
func (mc *ManagedClient) Name() string {
	name := filepath.Base(mc.config.BinaryPath)
	return strings.TrimSuffix(name, ".exe")
}

// Start 只在协商成功后开放拨号，失败或退出后清除上一进程的端口。
func (mc *ManagedClient) Start(ctx context.Context) error {
	return mc.start(ctx, ctx)
}

func (mc *ManagedClient) start(ctx, lifetime context.Context) error {
	mc.lifecycle.Lock()
	defer mc.lifecycle.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if mc.IsRunning() {
		return nil
	}
	if err := os.MkdirAll(mc.config.StateDir, 0o700); err != nil {
		return fmt.Errorf("创建 PT 状态目录失败: %w", err)
	}
	cmd := exec.CommandContext(lifetime, mc.config.BinaryPath) // #nosec G204 -- PT 二进制由配置指定
	cmd.Env = mc.buildEnvironment()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdout.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		return errors.Wrap(errors.CategoryNetwork, errors.SeverityHigh, "failed to start PT process", err)
	}
	mc.stdout, mc.stderr = stdout, stderr
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		mc.readStderr()
	}()
	if err := mc.performHandshake(ctx); err != nil {
		_ = cmd.Process.Kill()
		<-stderrDone
		_ = cmd.Wait()
		mc.mu.Lock()
		clear(mc.methods)
		mc.mu.Unlock()
		return errors.Wrap(errors.CategoryProtocol, errors.SeverityHigh, "PT handshake failed", err)
	}
	done := make(chan struct{})
	mc.mu.Lock()
	mc.cmd, mc.done, mc.running = cmd, done, true
	mc.mu.Unlock()
	go func() {
		// 握手后插件仍可输出状态。持续排空管道，避免插件因输出阻塞。
		_, _ = io.Copy(io.Discard, stdout)
		<-stderrDone
		_ = cmd.Wait()
		mc.mu.Lock()
		mc.running = false
		clear(mc.methods)
		close(done)
		mc.mu.Unlock()
	}()
	return nil
}

// 连接参数随 SOCKS 请求发送，避免写入进程环境或继承上层的服务端配置。
func (mc *ManagedClient) buildEnvironment() []string {
	method := mc.config.Method
	if method == "" {
		method = "*"
	}
	var env []string
	for _, entry := range os.Environ() {
		if len(entry) < 7 || !strings.EqualFold(entry[:7], "TOR_PT_") {
			env = append(env, entry)
		}
	}
	env = append(env,
		"TOR_PT_MANAGED_TRANSPORT_VER=1",
		"TOR_PT_STATE_LOCATION="+mc.config.StateDir,
		"TOR_PT_CLIENT_TRANSPORTS="+method,
	)
	if mc.config.ProxyURL != "" {
		env = append(env, "TOR_PT_PROXY="+mc.config.ProxyURL)
	}
	return env
}

// performHandshake 对单个方法的失败容许其他方法继续协商。
func (mc *ManagedClient) performHandshake(ctx context.Context) error {
	timeoutCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stdout := mc.stdout
	stop := context.AfterFunc(timeoutCtx, func() { _ = stdout.Close() })
	defer stop()
	scanner := bufio.NewScanner(stdout)
	version, proxy := false, mc.config.ProxyURL == ""
	for scanner.Scan() {
		line := scanner.Text()
		kind, rest, _ := strings.Cut(line, " ")
		switch kind {
		case "VERSION-ERROR", "ENV-ERROR", "PROXY-ERROR":
			return fmt.Errorf("PT 协商失败: %s", kind)
		case "VERSION":
			if version || rest != "1" {
				return fmt.Errorf("无效的 PT 协议版本")
			}
			version = true
		case "PROXY":
			if !version || rest != "DONE" {
				return fmt.Errorf("PT 上游代理未就绪")
			}
			proxy = true
		case "CMETHOD":
			if !version || !proxy {
				return fmt.Errorf("PT 协商顺序错误")
			}
			if err := mc.parseCMethod(line); err != nil {
				return err
			}
		case "CMETHOD-ERROR":
			name, _, _ := strings.Cut(rest, " ")
			if name == mc.config.Method {
				return fmt.Errorf("PT 指定的方法启动失败")
			}
		case "CMETHODS":
			if rest != "DONE" || !version || !proxy || len(mc.Methods()) == 0 {
				return fmt.Errorf("PT 未提供可用的传输方法")
			}
			return timeoutCtx.Err()
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if timeoutCtx.Err() != nil {
		return fmt.Errorf("PT handshake timeout")
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// parseCMethod parses a CMETHOD line: CMETHOD <methodname> socks5 <address>
func (mc *ManagedClient) parseCMethod(line string) error {
	parts := strings.Fields(line)
	if len(parts) < 4 {
		return fmt.Errorf("invalid CMETHOD format: %s", line)
	}

	if mc.config.Method != "" && parts[1] != mc.config.Method {
		return nil
	}
	addr, err := netip.ParseAddrPort(parts[3])
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return fmt.Errorf("PT 客户端须提供本机回环地址及有效端口")
	}
	method := &MethodInfo{
		Name:    parts[1],
		Address: parts[3],
		Args:    make(map[string]string),
		Options: make(map[string]string),
	}

	socksType := parts[2]
	switch socksType {
	case "socks4":
		method.SOCKSVersion = 4
	case "socks5":
		method.SOCKSVersion = 5
	default:
		return fmt.Errorf("unsupported SOCKS version: %s", socksType)
	}

	for i := 4; i < len(parts); i++ {
		kv := strings.SplitN(parts[i], "=", 2)
		if len(kv) == 2 {
			method.Args[kv[0]] = kv[1]
		}
	}

	mc.mu.Lock()
	mc.methods[method.Name] = method
	mc.mu.Unlock()

	mc.log.Info("Registered PT method", "name", method.Name, "socks", method.SOCKSVersion, "address", method.Address)
	return nil
}

// 持续消费标准错误，避免将插件输出中的敏感参数写入日志。
func (mc *ManagedClient) readStderr() {
	_, _ = io.Copy(io.Discard, mc.stderr)
}

// StartAndDial 按需启动共享插件。单次拨号上下文只约束启动握手和拨号，
// 连接返回后由 Close 管理进程，取消一次拨号不应关闭其他连接。
func (mc *ManagedClient) StartAndDial(ctx context.Context, address string) (net.Conn, error) {
	if err := mc.start(ctx, context.WithoutCancel(ctx)); err != nil {
		return nil, err
	}
	return mc.Dial(ctx, address)
}

// Dial connects through the pluggable transport.
func (mc *ManagedClient) Dial(ctx context.Context, address string) (net.Conn, error) {
	mc.mu.RLock()
	if !mc.running || len(mc.methods) == 0 {
		mc.mu.RUnlock()
		return nil, fmt.Errorf("PT not ready")
	}

	if len(mc.methods) != 1 {
		mc.mu.RUnlock()
		return nil, fmt.Errorf("PT 返回多个方法，请显式指定 Method")
	}
	var method *MethodInfo
	for _, m := range mc.methods {
		method = m
	}
	mc.mu.RUnlock()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", method.Address)
	if err != nil {
		return nil, errors.Wrap(errors.CategoryNetwork, errors.SeverityHigh, "failed to connect to PT SOCKS", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	switch method.SOCKSVersion {
	case 5:
		err = mc.socks5Handshake(conn, address)
	case 4:
		err = mc.socks4Handshake(conn, address)
	default:
		err = fmt.Errorf("不支持的 PT SOCKS 版本")
	}
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Methods returns available transport method names.
func (mc *ManagedClient) Methods() []string {
	mc.mu.RLock()
	defer mc.mu.RUnlock()

	methods := make([]string, 0, len(mc.methods))
	for name := range mc.methods {
		methods = append(methods, name)
	}
	return methods
}

// GetMethod returns full method info for a transport method.
func (mc *ManagedClient) GetMethod(name string) *MethodInfo {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return mc.methods[name]
}

// GetAllMethods returns all method info.
func (mc *ManagedClient) GetAllMethods() []*MethodInfo {
	mc.mu.RLock()
	defer mc.mu.RUnlock()

	methods := make([]*MethodInfo, 0, len(mc.methods))
	for _, method := range mc.methods {
		methods = append(methods, method)
	}
	return methods
}

// IsRunning reports whether the PT process is running.
func (mc *ManagedClient) IsRunning() bool {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	return mc.running
}

// Close 等待子进程和管道读协程结束，允许之后重新启动。
func (mc *ManagedClient) Close() error {
	mc.lifecycle.Lock()
	defer mc.lifecycle.Unlock()
	mc.mu.Lock()
	cmd, done := mc.cmd, mc.done
	mc.cmd, mc.done, mc.running = nil, nil, false
	clear(mc.methods)
	mc.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		<-done
	}
	return nil
}
