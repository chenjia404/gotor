// Package obfs4 使用托管的外部传输插件建立 obfs4 连接。
package obfs4

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/opd-ai/go-tor/pkg/pt"
)

// Client implements an obfs4 client transport using external obfs4proxy binary.
type Client struct {
	config        ClientConfig
	managedClient *pt.ManagedClient
}

// ClientConfig holds configuration for obfs4 client.
type ClientConfig struct {
	// BinaryPath 留空时依次查找 obfs4proxy 和 Lyrebird。
	BinaryPath string

	// Cert is the bridge's obfs4 certificate (node-id and public-key).
	// This is a base64-encoded string provided in the bridge line.
	Cert string

	// IATMode controls inter-arrival time obfuscation.
	// 0: disabled, 1: enabled, 2: paranoid (more padding).
	IATMode int

	// StateDir is the directory for PT state files.
	StateDir string

	// DialTimeout is the timeout for establishing connections.
	DialTimeout time.Duration
}

// NewClient creates a new obfs4 client transport.
func NewClient(config ClientConfig) (*Client, error) {
	if config.Cert == "" {
		return nil, fmt.Errorf("obfs4: certificate is required")
	}

	// 优先使用已有的独立插件，也支持 Tor Expert Bundle 中的 Lyrebird。
	if config.BinaryPath == "" {
		discovered := pt.DiscoverCommonPTs()
		config.BinaryPath = discovered["obfs4proxy"]
		if config.BinaryPath == "" {
			config.BinaryPath = discovered["lyrebird"]
		}
		if config.BinaryPath == "" {
			return nil, fmt.Errorf("obfs4: 未找到 obfs4proxy 或 lyrebird")
		}
	}

	if config.StateDir == "" {
		config.StateDir = filepath.Join(os.TempDir(), "obfs4-state")
	}
	if config.DialTimeout == 0 {
		config.DialTimeout = 30 * time.Second
	}

	// Build PT options
	options := make(map[string]string)
	options["cert"] = config.Cert
	options["iat-mode"] = fmt.Sprintf("%d", config.IATMode)

	// Create managed PT client
	ptConfig := pt.TransportConfig{
		Method:     "obfs4",
		BinaryPath: config.BinaryPath,
		StateDir:   config.StateDir,
		Options:    options,
	}

	managedClient, err := pt.NewManagedClient(ptConfig)
	if err != nil {
		return nil, fmt.Errorf("obfs4: failed to create managed client: %w", err)
	}

	return &Client{
		config:        config,
		managedClient: managedClient,
	}, nil
}

// Name returns the transport name.
func (c *Client) Name() string {
	return "obfs4"
}

// Start initializes the obfs4 transport by launching obfs4proxy.
func (c *Client) Start(ctx context.Context) error {
	if err := c.managedClient.Start(ctx); err != nil {
		return fmt.Errorf("obfs4: failed to start PT process: %w", err)
	}

	return nil
}

// Dial 按需启动插件，拨号超时只约束当前连接。
func (c *Client) Dial(ctx context.Context, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.config.DialTimeout)
	defer cancel()
	conn, err := c.managedClient.StartAndDial(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("obfs4: dial failed: %w", err)
	}

	return conn, nil
}

// Close closes the client transport and terminates obfs4proxy process.
func (c *Client) Close() error {
	return c.managedClient.Close()
}

// IsRunning reports whether the obfs4proxy process is running.
func (c *Client) IsRunning() bool {
	return c.managedClient.IsRunning()
}

// Methods returns the available transport methods.
func (c *Client) Methods() []string {
	return c.managedClient.Methods()
}
