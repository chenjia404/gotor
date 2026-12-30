// Package onion provides Onion Service (hidden service) functionality.
// This package implements both client and server functionality for .onion addresses.
// Supports v3 onion services (ed25519-based, 56-character addresses).
package onion

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"github.com/opd-ai/go-tor/pkg/cell"
	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/crypto"
	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/logger"
	"github.com/opd-ai/go-tor/pkg/security"
)

const (
	// V3AddressLength is the length of a v3 onion address in base32 characters
	V3AddressLength = 56 // 56 base32 characters
	// V3Suffix is the domain suffix for onion addresses
	V3Suffix = ".onion"
	// V3Version is the version byte for v3 onion addresses
	V3Version = 0x03
	// V3ChecksumLen is the length of the checksum in v3 onion addresses
	V3ChecksumLen = 2
	// V3PubkeyLen is the length of the ed25519 public key in bytes
	V3PubkeyLen = 32 // ed25519 public key

	// MaxDescriptorSize is the maximum descriptor size to prevent resource exhaustion.
	// Per rend-spec-v3.txt, descriptors are typically under 50KB.
	// We set a generous limit of 100KB to allow for padding and extensions (LOW-006 FIX).
	MaxDescriptorSize = 100 * 1024 // 100 KB
)

// AddressVersion represents the onion service version
type AddressVersion int

const (
	// V3 represents version 3 onion services (ed25519-based)
	V3 AddressVersion = 3
)

// Address represents a parsed .onion address
type Address struct {
	Version AddressVersion
	Pubkey  []byte // Public key (32 bytes for v3)
	Raw     string // Original address string
}

// ParseAddress parses and validates a .onion address
// Supports v3 addresses only (56 characters + .onion)
func ParseAddress(addr string) (*Address, error) {
	// Remove trailing .onion if present
	addr = strings.TrimSuffix(addr, V3Suffix)

	// Check if it's a v3 address (56 characters)
	if len(addr) == V3AddressLength {
		return parseV3Address(addr)
	}

	return nil, fmt.Errorf("unsupported onion address format: must be 56 characters (v3)")
}

// parseV3Address parses a v3 onion address
// Format: <base32 encoded: pubkey (32 bytes) || checksum (2 bytes) || version (1 byte)>.onion
func parseV3Address(addr string) (*Address, error) {
	// Decode base32
	// SEC-L005: Use bytes for efficient uppercase conversion
	decoder := base32.StdEncoding.WithPadding(base32.NoPadding)
	addrBytes := []byte(addr)
	for i := range addrBytes {
		if addrBytes[i] >= 'a' && addrBytes[i] <= 'z' {
			addrBytes[i] -= 32 // Convert to uppercase in-place
		}
	}
	decoded, err := decoder.DecodeString(string(addrBytes))
	if err != nil {
		return nil, fmt.Errorf("invalid base32 encoding: %w", err)
	}

	// Check length: 32 bytes pubkey + 2 bytes checksum + 1 byte version = 35 bytes
	if len(decoded) != V3PubkeyLen+V3ChecksumLen+1 {
		return nil, fmt.Errorf("invalid v3 address length: expected 35 bytes, got %d", len(decoded))
	}

	// Extract components
	pubkey := decoded[0:V3PubkeyLen]
	checksum := decoded[V3PubkeyLen : V3PubkeyLen+V3ChecksumLen]
	version := decoded[V3PubkeyLen+V3ChecksumLen]

	// Verify version
	if version != V3Version {
		return nil, fmt.Errorf("invalid version byte: expected 0x03, got 0x%02x", version)
	}

	// Verify checksum
	// checksum = H(".onion checksum" || pubkey || version)[:2]
	expectedChecksum := computeV3Checksum(pubkey, version)
	if checksum[0] != expectedChecksum[0] || checksum[1] != expectedChecksum[1] {
		return nil, fmt.Errorf("invalid checksum")
	}

	return &Address{
		Version: V3,
		Pubkey:  pubkey,
		Raw:     addr + V3Suffix,
	}, nil
}

// computeV3Checksum computes the checksum for a v3 onion address
func computeV3Checksum(pubkey []byte, version byte) []byte {
	// SHA3-256(".onion checksum" || pubkey || version)[:2]
	h := sha3.New256()
	_, _ = h.Write([]byte(".onion checksum"))
	_, _ = h.Write(pubkey)
	_, _ = h.Write([]byte{version})
	hash := h.Sum(nil)
	return hash[:2]
}

// String returns the full .onion address
func (a *Address) String() string {
	if a.Raw != "" {
		return a.Raw
	}
	return a.Encode()
}

// Encode encodes the address back to .onion format
func (a *Address) Encode() string {
	if a.Version != V3 {
		return ""
	}

	// Construct: pubkey || checksum || version
	checksum := computeV3Checksum(a.Pubkey, V3Version)
	data := make([]byte, 0, V3PubkeyLen+V3ChecksumLen+1)
	data = append(data, a.Pubkey...)
	data = append(data, checksum...)
	data = append(data, V3Version)

	// Encode to base32
	encoder := base32.StdEncoding.WithPadding(base32.NoPadding)
	encoded := strings.ToLower(encoder.EncodeToString(data))

	return encoded + V3Suffix
}

// IsOnionAddress checks if a string looks like an onion address
func IsOnionAddress(addr string) bool {
	return strings.HasSuffix(addr, V3Suffix)
}

// Descriptor represents an onion service descriptor (v3)
type Descriptor struct {
	Version                  int                 // Descriptor version (3)
	Address                  *Address            // Onion service address
	IntroPoints              []IntroductionPoint // Introduction points
	DescriptorID             []byte              // Descriptor identifier (32 bytes)
	BlindedPubkey            []byte              // Blinded ed25519 public key (32 bytes)
	RevisionCounter          uint64              // Revision counter for freshness
	Signature                []byte              // Descriptor signature
	DescriptorSigningKeyCert []byte              // Descriptor signing key certificate (AUDIT-002)
	SuperencryptedBlob       []byte              // 已密封的 superencrypted 二进制（盐||密文||MAC）
	RawDescriptor            []byte              // Raw descriptor content
	CreatedAt                time.Time           // When descriptor was created
	Lifetime                 time.Duration       // Descriptor validity lifetime
	PoWParams                *PoWParams          // 第二层明文 pow-params v1（可选）
	FlowControl              *FlowControlParams  // 第二层明文 flow-control（可选，prop324）
}

// IntroductionPoint represents an introduction point
type IntroductionPoint struct {
	LinkSpecifiers []LinkSpecifier
	OnionKey       []byte // ed25519 public key
	AuthKey        []byte // ed25519 public key
	EncKey         []byte // curve25519 public key
	EncKeyCert     []byte // cross-certification
	LegacyKeyID    []byte // RSA key digest (20 bytes)
}

// LinkSpecifier represents a way to reach a relay
type LinkSpecifier struct {
	Type uint8  // Link specifier type
	Data []byte // Link specifier data
}

// DescriptorCache manages cached onion service descriptors
type DescriptorCache struct {
	mu          sync.RWMutex
	descriptors map[string]*CachedDescriptor // key: base32 onion address
	logger      *logger.Logger
}

// CachedDescriptor wraps a descriptor with cache metadata
type CachedDescriptor struct {
	Descriptor *Descriptor
	FetchedAt  time.Time
	ExpiresAt  time.Time
}

// NewDescriptorCache creates a new descriptor cache
func NewDescriptorCache(log *logger.Logger) *DescriptorCache {
	if log == nil {
		log = logger.NewDefault()
	}

	cache := &DescriptorCache{
		descriptors: make(map[string]*CachedDescriptor),
		logger:      log.Component("descriptor-cache"),
	}

	return cache
}

// Get retrieves a descriptor from the cache
func (c *DescriptorCache) Get(addr *Address) (*Descriptor, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	key := addr.String()
	cached, exists := c.descriptors[key]
	if !exists {
		return nil, false
	}

	// Check if expired
	if time.Now().After(cached.ExpiresAt) {
		c.logger.Debug("Descriptor expired", "address", key)
		return nil, false
	}

	c.logger.Debug("Descriptor cache hit", "address", key)
	return cached.Descriptor, true
}

// Put stores a descriptor in the cache
func (c *DescriptorCache) Put(addr *Address, desc *Descriptor) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := addr.String()
	expiresAt := time.Now().Add(desc.Lifetime)

	c.descriptors[key] = &CachedDescriptor{
		Descriptor: desc,
		FetchedAt:  time.Now(),
		ExpiresAt:  expiresAt,
	}

	c.logger.Debug("Descriptor cached", "address", key, "expires_at", expiresAt)
}

// Remove removes a descriptor from the cache
func (c *DescriptorCache) Remove(addr *Address) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := addr.String()
	delete(c.descriptors, key)
	c.logger.Debug("Descriptor removed from cache", "address", key)
}

// Clear removes all descriptors from the cache
func (c *DescriptorCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.descriptors = make(map[string]*CachedDescriptor)
	c.logger.Debug("Descriptor cache cleared")
}

// Size returns the number of descriptors in the cache
func (c *DescriptorCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.descriptors)
}

// CleanExpired removes expired descriptors from the cache
func (c *DescriptorCache) CleanExpired() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	count := 0

	for key, cached := range c.descriptors {
		if now.After(cached.ExpiresAt) {
			delete(c.descriptors, key)
			count++
		}
	}

	if count > 0 {
		c.logger.Debug("Cleaned expired descriptors", "count", count)
	}

	return count
}

// CircuitBuilder defines the interface for building circuits
type CircuitBuilder interface {
	BuildCircuitToRelay(ctx context.Context, relay *HSDirectory, timeout time.Duration) (uint32, error)
}

// CellSender defines the interface for sending relay cells
type CellSender interface {
	SendRelayCell(ctx context.Context, circuitID uint32, command uint8, data []byte) error
	ReceiveRelayCell(ctx context.Context, circuitID uint32, timeout time.Duration) ([]byte, error)
}

// CellSenderWithCommand 可选：按命令过滤接收。
type CellSenderWithCommand interface {
	CellSender
	ReceiveRelayCellCommand(ctx context.Context, circuitID uint32, wantCmd byte, timeout time.Duration) ([]byte, error)
}

// RendezvousState stores the cryptographic state for a rendezvous in progress.
// hs-ntor：客户端持有 x、B（intro EncKey 公钥）、AUTH_KEY、subcred。
type RendezvousState struct {
	EphemeralPrivate [32]byte // Client's ephemeral private key (x)
	EphemeralPublic  [32]byte // Client's ephemeral public key (X)
	IntroEncKeyB     [32]byte // Introduction point ENC_KEY public (B)
	IntroAuthKey     [32]byte // Introduction point AUTH_KEY (Ed25519)
	Subcredential    [32]byte // N_hs_subcred
	CircuitID        uint32   // Rendezvous circuit ID
	NegotiateCC      bool     // INTRODUCE 已带 CC_FIELD_REQUEST
	SendmeInc        int      // 描述符 flow-control 的 sendme-inc
}

// Client provides onion service client functionality for connecting to .onion addresses.
// It manages descriptor fetching, caching, rendezvous protocol, and introduction point selection.
type Client struct {
	cache           *DescriptorCache
	logger          *logger.Logger
	hsdir           *HSDir
	consensus       []*HSDirectory              // Available HSDirs from consensus
	networkRelays   []*directory.Relay          // 全网共识（引言/会合匹配用）
	circuitBuilder  CircuitBuilder              // Circuit builder for creating circuits
	cellSender      CellSender                  // Cell sender for relay communication
	rendezvousState map[uint32]*RendezvousState // AUDIT-006: Track ephemeral keys per circuit
	rendezvousMu    sync.Mutex                  // Protects rendezvousState map
	authStore       *ClientAuthStore            // Client authorization credentials for private onion services
	// AfterIntroduce1 在 INTRODUCE1 发送成功后调用（用于 Padding=2 HS setup 机）。
	// introCircuitID 为引言点电路；失败只记日志，不中断连接。
	AfterIntroduce1 func(ctx context.Context, introCircuitID uint32) error

	ccAlg         int              // 共识 cc_alg；0 表示全网关闭拥塞控制
	ccSendmeInc   int              // 共识 cc_sendme_inc（默认 31）
	onionCCParams circuit.CCParams // 洋葱会合用 Vegas 参数
}

// NewClient creates a new onion service client
func NewClient(log *logger.Logger) *Client {
	if log == nil {
		log = logger.NewDefault()
	}

	return &Client{
		cache:           NewDescriptorCache(log),
		logger:          log.Component("onion-client"),
		hsdir:           NewHSDir(log),
		consensus:       make([]*HSDirectory, 0),
		rendezvousState: make(map[uint32]*RendezvousState), // AUDIT-006
		authStore:       NewClientAuthStore(),              // Client authorization support
		ccSendmeInc:     31,
		onionCCParams:   circuit.DefaultOnionCCParams(),
	}
}

// NewSession 复用授权和描述符缓存，但不共享会合状态、中继对象和电路适配器。
func (c *Client) NewSession() *Client {
	session := NewClient(c.logger)
	session.cache = c.cache
	session.authStore = c.authStore
	session.AfterIntroduce1 = c.AfterIntroduce1
	return session
}

// SetFlowControlConfig 注入共识拥塞控制参数，供 INTRODUCE CC 协商与会合窗使用。
func (c *Client) SetFlowControlConfig(ccAlg, sendmeInc int, onionParams circuit.CCParams) {
	if c == nil {
		return
	}
	c.ccAlg = ccAlg
	if sendmeInc >= 1 && sendmeInc <= 250 {
		c.ccSendmeInc = sendmeInc
	}
	if onionParams.CwndInit > 0 {
		c.onionCCParams = onionParams
	}
}

// SetCircuitBuilder sets the circuit builder for creating real circuits
func (c *Client) SetCircuitBuilder(builder CircuitBuilder) {
	c.circuitBuilder = builder
}

// SetCellSender sets the cell sender for relay communication
func (c *Client) SetCellSender(sender CellSender) {
	c.cellSender = sender
}

// SetBegindir 为底层 HSDir 启用 BEGIN_DIR 拉取。
func (c *Client) SetBegindir(f *BegindirFetcher) {
	if c != nil && c.hsdir != nil {
		c.hsdir.SetBegindir(f)
	}
}

// SetSharedRandom 注入共识 shared-rand（供 HSDir 哈希环）。
func (c *Client) SetSharedRandom(current, previous []byte) {
	if c != nil && c.hsdir != nil {
		c.hsdir.SetSharedRandom(current, previous)
	}
}

// SetHSDirRingParams 注入共识 hsdir_n_replicas / spread_fetch。
func (c *Client) SetHSDirRingParams(p HSDirRingParams) {
	if c != nil && c.hsdir != nil {
		c.hsdir.SetRingParams(p)
	}
}

// UpdateHSDirs updates the list of available HSDirs from consensus
func (c *Client) UpdateHSDirs(relays []*HSDirectory) {
	c.consensus = relays
	c.logger.Info("Updated HSDir list", "count", len(relays))
}

// SetNetworkRelays 注入共识 relay（供会合点选择与引言点匹配）。
func (c *Client) SetNetworkRelays(relays []*directory.Relay) {
	c.networkRelays = relays
}

// NetworkRelays 返回已注入的共识节点。
func (c *Client) NetworkRelays() []*directory.Relay {
	return c.networkRelays
}

// StoreRendezvousState stores the ephemeral key state for a rendezvous (AUDIT-006)
func (c *Client) StoreRendezvousState(circuitID uint32, state *RendezvousState) {
	c.rendezvousMu.Lock()
	defer c.rendezvousMu.Unlock()
	c.rendezvousState[circuitID] = state
	c.logger.Debug("Stored rendezvous state", "circuit_id", circuitID)
}

// GetRendezvousState retrieves the ephemeral key state for a rendezvous (AUDIT-006)
func (c *Client) GetRendezvousState(circuitID uint32) (*RendezvousState, bool) {
	c.rendezvousMu.Lock()
	defer c.rendezvousMu.Unlock()
	state, ok := c.rendezvousState[circuitID]
	return state, ok
}

// RemoveRendezvousState removes the ephemeral key state after use (AUDIT-006)
func (c *Client) RemoveRendezvousState(circuitID uint32) {
	c.rendezvousMu.Lock()
	defer c.rendezvousMu.Unlock()
	if state, ok := c.rendezvousState[circuitID]; ok {
		// AUDIT-006: Securely zero the private key before removing
		security.SecureZeroMemory(state.EphemeralPrivate[:])
		delete(c.rendezvousState, circuitID)
		c.logger.Debug("Removed rendezvous state", "circuit_id", circuitID)
	}
}

// AddClientAuth adds a client authorization credential for a private onion service
// The privateKey should be a 32-byte x25519 private key provided by the onion service operator
// LoadClientAuthDir 从 ClientOnionAuthDir 加载 *.auth_private。
func (c *Client) LoadClientAuthDir(dir string) (int, error) {
	if c.authStore == nil {
		c.authStore = NewClientAuthStore()
	}
	return LoadClientAuthDir(dir, c.authStore)
}

func (c *Client) AddClientAuth(onionAddress string, privateKey [32]byte) error {
	if c.authStore == nil {
		c.authStore = NewClientAuthStore()
	}

	if err := c.authStore.AddCredential(onionAddress, privateKey); err != nil {
		c.logger.Error("Failed to add client auth credential",
			"address", onionAddress,
			"error", err)
		return err
	}

	c.logger.Info("Client authorization credential added", "address", onionAddress)
	return nil
}

// RemoveClientAuth removes a client authorization credential
func (c *Client) RemoveClientAuth(onionAddress string) {
	if c.authStore != nil {
		c.authStore.RemoveCredential(onionAddress)
		c.logger.Info("Client authorization credential removed", "address", onionAddress)
	}
}

// HasClientAuth checks if a client authorization credential exists for an address
func (c *Client) HasClientAuth(onionAddress string) bool {
	if c.authStore == nil {
		return false
	}
	_, exists := c.authStore.GetCredential(onionAddress)
	return exists
}

// CacheDescriptor caches a descriptor for testing or manual management
func (c *Client) CacheDescriptor(addr *Address, desc *Descriptor) {
	c.cache.Put(addr, desc)
	c.logger.Debug("Descriptor manually cached", "address", addr.String())
}

// GetDescriptor retrieves a descriptor for an onion address
// First checks cache, then fetches from HSDirs if needed
func (c *Client) GetDescriptor(ctx context.Context, addr *Address) (*Descriptor, error) {
	// Check cache first
	if desc, found := c.cache.Get(addr); found {
		c.logger.Debug("Descriptor found in cache", "address", addr.String())
		return desc, nil
	}

	// Cache miss - need to fetch from HSDirs
	c.logger.Info("Descriptor not in cache, fetching from HSDirs", "address", addr.String())
	desc, err := c.fetchDescriptor(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch descriptor: %w", err)
	}

	// Try client authorization if descriptor appears to be authorized
	// This happens when normal decryption fails in fetchDescriptor
	if len(desc.IntroPoints) == 0 && c.authStore != nil {
		c.logger.Debug("Descriptor has no intro points, trying client authorization",
			"address", addr.String())

		authDesc, authErr := c.TryClientAuth(desc, addr)
		if authErr != nil {
			c.logger.Warn("Client authorization failed",
				"address", addr.String(),
				"error", authErr)
			// Return original descriptor if auth fails
		} else if len(authDesc.IntroPoints) > 0 {
			c.logger.Info("Successfully decrypted authorized descriptor",
				"address", addr.String(),
				"intro_points", len(authDesc.IntroPoints))
			desc = authDesc
		}
	}

	// Cache the descriptor
	c.cache.Put(addr, desc)

	return desc, nil
}

// fetchDescriptor fetches a descriptor from HSDirs
// AUDIT-003 FIX: Removed mock fallbacks, now returns proper errors
func (c *Client) fetchDescriptor(ctx context.Context, addr *Address) (*Descriptor, error) {
	c.logger.Debug("Computing descriptor ID for address", "address", addr.String())

	// Use HSDir protocol to fetch descriptor
	if len(c.consensus) == 0 {
		return nil, fmt.Errorf("no HSDirs available in consensus - cannot fetch descriptor")
	}

	// Fetch from HSDirs using the protocol with retry logic
	desc, err := c.hsdir.FetchDescriptor(ctx, addr, c.consensus)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch descriptor from HSDirs: %w", err)
	}

	return desc, nil
}

// computeDescriptorID computes the descriptor ID from a blinded public key
func computeDescriptorID(blindedPubkey []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(blindedPubkey)
	return h.Sum(nil)
}

// ComputeDescriptorID 导出供集成测试计算负责 HSDir。
func ComputeDescriptorID(blindedPubkey []byte) []byte {
	return computeDescriptorID(blindedPubkey)
}

// ComputeBlindedPubkey / GetTimePeriod 见 keyblind.go（完整 KEYBLIND）。

// ParseDescriptor parses a raw v3 onion service descriptor
// Implements parsing according to rend-spec-v3.txt section 2.4
func ParseDescriptor(raw []byte) (*Descriptor, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty descriptor")
	}

	desc := &Descriptor{
		Version:       3,
		RawDescriptor: raw,
		CreatedAt:     time.Now(),
		Lifetime:      3 * time.Hour,
		IntroPoints:   make([]IntroductionPoint, 0),
	}

	// Parse descriptor fields line by line
	lines := bytes.Split(raw, []byte("\n"))
	var currentIntroPoint *IntroductionPoint
	var inIntroPointBlock bool

	for i, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		// Split into keyword and arguments
		parts := bytes.SplitN(line, []byte(" "), 2)
		if len(parts) < 1 {
			continue
		}

		keyword := string(parts[0])
		var args string
		if len(parts) > 1 {
			args = string(parts[1])
		}

		switch keyword {
		case "hs-descriptor":
			// Version line: "hs-descriptor 3"
			if args != "3" {
				return nil, fmt.Errorf("unsupported descriptor version: %s", args)
			}
			desc.Version = 3

		case "descriptor-lifetime":
			// Lifetime in minutes
			var lifetimeMinutes int
			if _, err := fmt.Sscanf(args, "%d", &lifetimeMinutes); err != nil {
				return nil, fmt.Errorf("invalid descriptor-lifetime at line %d: %w", i+1, err)
			}
			desc.Lifetime = time.Duration(lifetimeMinutes) * time.Minute

		case "descriptor-signing-key-cert":
			// AUDIT-002 FIX: Parse the Ed25519 certificate
			// Certificate is a multi-line base64 block following this keyword
			// Format per cert-spec.txt:
			// descriptor-signing-key-cert
			// -----BEGIN ED25519 CERT-----
			// <base64 data>
			// -----END ED25519 CERT-----
			certLines := make([]string, 0)
			inCert := false
			for j := i + 1; j < len(lines); j++ {
				line := strings.TrimSpace(string(lines[j]))
				if strings.HasPrefix(line, "-----BEGIN") {
					inCert = true
					continue
				}
				if strings.HasPrefix(line, "-----END") {
					break
				}
				if inCert && line != "" {
					certLines = append(certLines, line)
				}
			}
			if len(certLines) > 0 {
				certB64 := strings.Join(certLines, "")
				certData, err := decodeDescriptorBase64(certB64)
				if err == nil {
					desc.DescriptorSigningKeyCert = certData
				}
			}

		case "revision-counter":
			// Parse revision counter
			if _, err := fmt.Sscanf(args, "%d", &desc.RevisionCounter); err != nil {
				return nil, fmt.Errorf("invalid revision-counter at line %d: %w", i+1, err)
			}

		case "superencrypted":
			// Marks start of encrypted portion - not parsed in this basic implementation
			// A full implementation would decrypt this section

		case "introduction-point":
			// Start of introduction point block
			// 格式：introduction-point SP base64(link-specifiers)
			if inIntroPointBlock && currentIntroPoint != nil {
				desc.IntroPoints = append(desc.IntroPoints, *currentIntroPoint)
			}
			inIntroPointBlock = true
			currentIntroPoint = &IntroductionPoint{
				LinkSpecifiers: make([]LinkSpecifier, 0),
			}
			if args != "" {
				if linkData, err := decodeDescriptorBase64(args); err == nil {
					parseLinkSpecifiers(linkData, currentIntroPoint)
				}
			}

		case "onion-key":
			// Introduction point onion key
			if inIntroPointBlock && currentIntroPoint != nil {
				// 同行：onion-key ntor <b64>
				keyParts := strings.Fields(args)
				if len(keyParts) >= 2 && keyParts[0] == "ntor" {
					if decoded, err := decodeDescriptorBase64(keyParts[1]); err == nil {
						currentIntroPoint.OnionKey = decoded
					}
				} else if i+1 < len(lines) {
					keyType := strings.TrimSpace(string(lines[i+1]))
					if strings.HasPrefix(keyType, "ntor ") {
						keyData := strings.TrimPrefix(keyType, "ntor ")
						if decoded, err := decodeDescriptorBase64(keyData); err == nil {
							currentIntroPoint.OnionKey = decoded
						}
					}
				}
			}

		case "auth-key":
			// auth-key 后跟 ED25519 CERT；提取 certified_key
			if inIntroPointBlock && currentIntroPoint != nil {
				if cert := extractFollowingEd25519Cert(lines, i+1); len(cert) > 0 {
					if parsed, err := parseCertificate(cert); err == nil && len(parsed.SigningKey) == 32 {
						currentIntroPoint.AuthKey = parsed.SigningKey
					}
				}
			}

		case "enc-key":
			// Introduction point encryption key
			if inIntroPointBlock && currentIntroPoint != nil {
				keyParts := strings.Fields(args)
				if len(keyParts) >= 2 && keyParts[0] == "ntor" {
					decoded, err := decodeDescriptorBase64(keyParts[1])
					if err == nil {
						currentIntroPoint.EncKey = decoded
					}
				}
			}

		case "legacy-key":
			// Legacy RSA key ID
			if inIntroPointBlock && currentIntroPoint != nil {
				decoded, err := base64.StdEncoding.DecodeString(args)
				if err == nil {
					currentIntroPoint.LegacyKeyID = decoded
				}
			}

		case "signature":
			// Descriptor signature - marks end of descriptor（常无 padding）
			decoded, err := decodeDescriptorBase64(args)
			if err == nil {
				desc.Signature = decoded
			}

			// End of introduction point block if we were in one
			if inIntroPointBlock && currentIntroPoint != nil {
				desc.IntroPoints = append(desc.IntroPoints, *currentIntroPoint)
				currentIntroPoint = nil
				inIntroPointBlock = false
			}
		}
	}

	// Add final introduction point if we were building one
	if inIntroPointBlock && currentIntroPoint != nil {
		desc.IntroPoints = append(desc.IntroPoints, *currentIntroPoint)
	}

	return desc, nil
}

const (
	// HSDescriptorSignaturePrefix 描述符 Ed25519 签名前缀（rend-spec）。
	HSDescriptorSignaturePrefix = "Tor onion service descriptor sig v3"
)

// HSDescriptorSignedMaterial 返回验签/签名用的完整消息。
func HSDescriptorSignedMaterial(bodyBeforeSignatureLine []byte) []byte {
	out := make([]byte, 0, len(HSDescriptorSignaturePrefix)+len(bodyBeforeSignatureLine))
	out = append(out, HSDescriptorSignaturePrefix...)
	out = append(out, bodyBeforeSignatureLine...)
	return out
}

// decodeDescriptorBase64 尝试 Std / RawStd，并去掉空白。
func decodeDescriptorBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	if s == "" {
		return nil, fmt.Errorf("empty base64")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	// 补 padding
	pad := (4 - len(s)%4) % 4
	if pad > 0 {
		s2 := s + strings.Repeat("=", pad)
		if b, err := base64.StdEncoding.DecodeString(s2); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

// extractFollowingEd25519Cert 从 lines[start:] 提取 PEM 风格 ED25519 CERT 正文并解码。
func extractFollowingEd25519Cert(lines [][]byte, start int) []byte {
	certLines := make([]string, 0)
	inCert := false
	for j := start; j < len(lines); j++ {
		line := strings.TrimSpace(string(lines[j]))
		if strings.HasPrefix(line, "-----BEGIN") {
			inCert = true
			continue
		}
		if strings.HasPrefix(line, "-----END") {
			break
		}
		if inCert && line != "" {
			certLines = append(certLines, line)
		}
		// 非证书块且已遇到其他关键词则停止
		if !inCert && line != "" && !strings.HasPrefix(line, "-----") {
			break
		}
	}
	if len(certLines) == 0 {
		return nil
	}
	b, err := decodeDescriptorBase64(strings.Join(certLines, ""))
	if err != nil {
		return nil
	}
	return b
}

// deriveDescriptorKeys derives keys for descriptor encryption/decryption
// Per rend-spec-v3.txt: Uses HKDF-SHA256 with provided salt and info
func deriveDescriptorKeys(secret, salt []byte, info string) ([]byte, error) {
	// Create HKDF with SHA256
	kdf := hkdf.New(sha256.New, secret, salt, []byte(info))

	// Derive 32 bytes for the key material
	key := make([]byte, 32)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, fmt.Errorf("HKDF derivation failed: %w", err)
	}

	return key, nil
}

// parseDecryptedLayer parses the decrypted descriptor layer
// This contains the introduction-point blocks per rend-spec-v3.txt
func parseDecryptedLayer(data []byte) (*Descriptor, error) {
	desc := &Descriptor{
		IntroPoints: make([]IntroductionPoint, 0),
	}

	lines := bytes.Split(data, []byte("\n"))
	var currentIntroPoint *IntroductionPoint
	var inIntroPointBlock bool

	for i, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		// Split into keyword and arguments
		parts := bytes.SplitN(line, []byte(" "), 2)
		if len(parts) < 1 {
			continue
		}

		keyword := string(parts[0])
		var args string
		if len(parts) > 1 {
			args = string(parts[1])
		}

		switch keyword {
		case "introduction-point":
			// Start of introduction point block
			inIntroPointBlock = true
			if currentIntroPoint != nil {
				desc.IntroPoints = append(desc.IntroPoints, *currentIntroPoint)
			}
			currentIntroPoint = &IntroductionPoint{
				LinkSpecifiers: make([]LinkSpecifier, 0),
			}
			if args != "" {
				if linkData, err := decodeDescriptorBase64(args); err == nil {
					parseLinkSpecifiers(linkData, currentIntroPoint)
				}
			}

		case "link-specifiers":
			// Link specifiers are base64-encoded
			if inIntroPointBlock && currentIntroPoint != nil && args != "" {
				linkData, err := decodeDescriptorBase64(args)
				if err == nil {
					parseLinkSpecifiers(linkData, currentIntroPoint)
				}
			}

		case "onion-key":
			// Introduction point onion key (ntor)
			if inIntroPointBlock && currentIntroPoint != nil {
				keyParts := strings.Fields(args)
				if len(keyParts) >= 2 && keyParts[0] == "ntor" {
					if decoded, err := decodeDescriptorBase64(keyParts[1]); err == nil && len(decoded) == 32 {
						currentIntroPoint.OnionKey = decoded
					}
				} else if i+1 < len(lines) {
					keyLine := strings.TrimSpace(string(lines[i+1]))
					if strings.HasPrefix(keyLine, "ntor ") {
						keyData := strings.TrimPrefix(keyLine, "ntor ")
						decoded, err := decodeDescriptorBase64(keyData)
						if err == nil && len(decoded) == 32 {
							currentIntroPoint.OnionKey = decoded
						}
					}
				}
			}

		case "auth-key":
			// Introduction point authentication key（ED25519 CERT）
			if inIntroPointBlock && currentIntroPoint != nil {
				if cert := extractFollowingEd25519Cert(lines, i+1); len(cert) > 0 {
					if parsed, err := parseCertificate(cert); err == nil && len(parsed.SigningKey) == 32 {
						currentIntroPoint.AuthKey = parsed.SigningKey
					}
				}
			}

		case "enc-key":
			// Introduction point encryption key (ntor)
			if inIntroPointBlock && currentIntroPoint != nil {
				keyParts := strings.Fields(args)
				if len(keyParts) >= 2 && keyParts[0] == "ntor" {
					decoded, err := decodeDescriptorBase64(keyParts[1])
					if err == nil && len(decoded) == 32 {
						currentIntroPoint.EncKey = decoded
					}
				}
			}

		case "legacy-key":
			// Legacy RSA key ID (20 bytes)
			if inIntroPointBlock && currentIntroPoint != nil && args != "" {
				decoded, err := base64.StdEncoding.DecodeString(args)
				if err == nil && len(decoded) == 20 {
					currentIntroPoint.LegacyKeyID = decoded
				}
			}

		case "pow-params":
			if p := parsePoWParamsLine(args); p != nil {
				desc.PoWParams = p
			}

		case "flow-control":
			if p := parseFlowControlLine(args); p != nil {
				desc.FlowControl = p
			}
		}
	}

	// Add final introduction point if we were building one
	if inIntroPointBlock && currentIntroPoint != nil {
		desc.IntroPoints = append(desc.IntroPoints, *currentIntroPoint)
	}

	return desc, nil
}

// parseLinkSpecifiers parses link specifier data into LinkSpecifier structs
// Per tor-spec.txt section 4.1: NSPEC [1 byte] || LINK_SPEC_1 || ... || LINK_SPEC_N
// Each LINK_SPEC: LSTYPE [1 byte] || LSLEN [1 byte] || LSPEC [LSLEN bytes]
func parseLinkSpecifiers(data []byte, intro *IntroductionPoint) {
	if len(data) < 1 {
		return
	}

	const maxLinkSpecs = 16
	nspec := int(data[0])
	if nspec > maxLinkSpecs {
		nspec = maxLinkSpecs
	}
	offset := 1

	for i := 0; i < nspec && offset < len(data); i++ {
		if offset+2 > len(data) {
			break
		}

		lstype := data[offset]
		lslen := int(data[offset+1])
		offset += 2
		rest := data[offset:]
		if lslen < 0 || lslen > len(rest) {
			break
		}
		// 分配长度取自已夹紧的 rest 子切片，不按用户 LSLEN 直接 make。
		chunk := rest[:lslen]
		lsdata := make([]byte, len(chunk))
		copy(lsdata, chunk)
		offset += len(chunk)

		intro.LinkSpecifiers = append(intro.LinkSpecifiers, LinkSpecifier{
			Type: lstype,
			Data: lsdata,
		})
	}
}

// VerifyDescriptorSignature verifies the Ed25519 signature on an onion service descriptor
// This implements signature verification per rend-spec-v3.txt section 2.1
//
// Parameters:
//   - descriptor: The parsed descriptor to verify
//   - address: The onion address (contains the public key)
//
// Returns:
//   - error if verification fails, nil if signature is valid
func VerifyDescriptorSignature(descriptor *Descriptor, address *Address) error {
	if descriptor == nil {
		return fmt.Errorf("nil descriptor")
	}
	if address == nil {
		return fmt.Errorf("nil address")
	}
	if len(address.Pubkey) != 32 {
		return fmt.Errorf("invalid public key length: %d", len(address.Pubkey))
	}
	if len(descriptor.Signature) == 0 {
		return fmt.Errorf("descriptor has no signature")
	}
	if len(descriptor.Signature) != 64 {
		return fmt.Errorf("invalid signature length: %d, expected 64", len(descriptor.Signature))
	}

	// The signature covers the descriptor from "hs-descriptor" to "signature"
	// We need to extract the signed portion from the raw descriptor
	raw := descriptor.RawDescriptor
	if len(raw) == 0 {
		return fmt.Errorf("descriptor has no raw data")
	}

	// Find the signature line to determine what was signed
	signatureMarker := []byte("signature ")
	signatureIdx := bytes.Index(raw, signatureMarker)
	if signatureIdx == -1 {
		return fmt.Errorf("signature line not found in descriptor")
	}

	// 签名覆盖：PREFIX || (signature 行之前的全部原文)
	signedMessage := HSDescriptorSignedMaterial(raw[:signatureIdx])

	// AUDIT-002 FIX: Implement full certificate chain validation
	// Per rend-spec-v3.txt section 2.1:
	// 1. Parse the descriptor-signing-key-cert from the descriptor
	// 2. Verify certificate signature with identity key (onion address public key)
	// 3. Extract descriptor signing key from certificate
	// 4. Verify descriptor signature with the extracted signing key

	// Step 1: Parse the certificate
	if len(descriptor.DescriptorSigningKeyCert) == 0 {
		return fmt.Errorf("descriptor has no signing key certificate")
	}

	cert, err := parseCertificate(descriptor.DescriptorSigningKeyCert)
	if err != nil {
		return fmt.Errorf("failed to parse descriptor signing key certificate: %w", err)
	}

	// Cert type 8 = BLINDED_ID_V_SIGNING（HS 外层）；4 = 旧测试用 IDENTITY_V_SIGNING
	if cert.CertType != 8 && cert.CertType != 4 {
		return fmt.Errorf("invalid certificate type: %d, expected 8 (HS blinded) or 4", cert.CertType)
	}

	// Check certificate expiration
	if time.Now().After(cert.ExpiresAt) {
		return fmt.Errorf("certificate expired at %v", cert.ExpiresAt)
	}

	// Step 2: 证书由致盲身份公钥（type 8）或主身份（type 4）签名
	// type 8 尝试当前/上一/下一周期（HSDir 旋转窗口）
	var signer ed25519.PublicKey
	if cert.CertType == 8 {
		nowPeriod := GetTimePeriod(time.Now())
		periods := []uint64{nowPeriod, nowPeriod + 1}
		if nowPeriod > 0 {
			periods = append(periods, nowPeriod-1)
		}
		var matched []byte
		seenBlind := false
		for _, p := range periods {
			b := ComputeBlindedPubkey(ed25519.PublicKey(address.Pubkey), p)
			if len(descriptor.BlindedPubkey) == 32 {
				if !bytes.Equal(descriptor.BlindedPubkey, b) {
					continue
				}
				seenBlind = true
			}
			if ed25519.Verify(ed25519.PublicKey(b), cert.SignedData, cert.Signature) {
				matched = b
				break
			}
		}
		if len(descriptor.BlindedPubkey) == 32 && !seenBlind {
			return fmt.Errorf("descriptor BlindedPubkey does not match address")
		}
		if matched == nil {
			return fmt.Errorf("certificate signature verification failed: no matching blinded period")
		}
		signer = ed25519.PublicKey(matched)
	} else {
		signer = ed25519.PublicKey(address.Pubkey)
		if !ed25519.Verify(signer, cert.SignedData, cert.Signature) {
			return fmt.Errorf("certificate signature verification failed: signer did not sign certificate")
		}
	}

	// Step 3: Extract the descriptor signing key from the certificate
	// This is the certified_key field in the certificate
	descriptorSigningKey := cert.SigningKey
	if len(descriptorSigningKey) != 32 {
		return fmt.Errorf("invalid descriptor signing key length in certificate: %d", len(descriptorSigningKey))
	}

	// Step 4: Verify descriptor signature with the extracted signing key
	if !ed25519.Verify(ed25519.PublicKey(descriptorSigningKey), signedMessage, descriptor.Signature) {
		return fmt.Errorf("descriptor signature verification failed: signing key did not sign descriptor")
	}

	return nil
}

// parseCertificate parses a Tor Ed25519 certificate per cert-spec.txt
// AUDIT-002 FIX: Full certificate parsing implementation
func parseCertificate(certData []byte) (*Certificate, error) {
	if len(certData) < 40 { // Minimum: version(1) + type(1) + expiry(4) + key_type(1) + key(32) + n_ext(1)
		return nil, fmt.Errorf("certificate too short: %d bytes", len(certData))
	}

	cert := &Certificate{}
	offset := 0

	// [1 byte] version (must be 1)
	cert.Version = certData[offset]
	if cert.Version != 1 {
		return nil, fmt.Errorf("unsupported certificate version: %d", cert.Version)
	}
	offset++

	// [1 byte] cert_type
	// Type 4 = Ed25519 signing key signed with Ed25519 identity key
	// Type 5 = TLS link certificate signed with Ed25519 signing key
	// Type 8 = Ed25519 identity key signed with RSA identity key
	cert.CertType = certData[offset]
	offset++

	// [4 bytes] expiration_date (hours since epoch)
	if offset+4 > len(certData) {
		return nil, fmt.Errorf("certificate truncated at expiration field")
	}
	expiryHours := binary.BigEndian.Uint32(certData[offset : offset+4])
	offset += 4
	// Convert hours since epoch to time.Time
	cert.ExpiresAt = time.Unix(int64(expiryHours)*3600, 0)

	// [1 byte] cert_key_type (1 = Ed25519)
	if offset >= len(certData) {
		return nil, fmt.Errorf("certificate truncated at key_type field")
	}
	keyType := certData[offset]
	offset++
	if keyType != 1 { // Must be Ed25519
		return nil, fmt.Errorf("unsupported key type: %d (expected 1 for Ed25519)", keyType)
	}

	// [32 bytes] certified_key (the Ed25519 public key being certified)
	if offset+32 > len(certData) {
		return nil, fmt.Errorf("certificate truncated at certified_key field")
	}
	cert.SigningKey = make([]byte, 32)
	copy(cert.SigningKey, certData[offset:offset+32])
	offset += 32

	// [1 byte] n_extensions
	if offset >= len(certData) {
		return nil, fmt.Errorf("certificate truncated at n_extensions field")
	}
	nExtensions := certData[offset]
	offset++

	for i := uint8(0); i < nExtensions; i++ {
		if offset+2 > len(certData) {
			return nil, fmt.Errorf("certificate truncated in extension %d", i)
		}
		extLen := binary.BigEndian.Uint16(certData[offset : offset+2])
		offset += 2
		// Extension type (1 byte) + flags (1 byte) + data (extLen bytes)
		if offset+2+int(extLen) > len(certData) {
			return nil, fmt.Errorf("certificate truncated in extension %d data", i)
		}
		extType := certData[offset]
		extData := certData[offset+2 : offset+2+int(extLen)]
		if extType == 0x04 && extLen == 32 && len(extData) == 32 {
			cert.SignedWithKey = append([]byte(nil), extData...)
		}
		offset += 2 + int(extLen)
	}

	// [64 bytes] signature (Ed25519 signature of all preceding fields)
	if offset+64 > len(certData) {
		return nil, fmt.Errorf("certificate truncated at signature field")
	}
	cert.Signature = make([]byte, 64)
	copy(cert.Signature, certData[offset:offset+64])

	// Store the signed portion (everything before signature)
	cert.SignedData = make([]byte, offset)
	copy(cert.SignedData, certData[:offset])

	return cert, nil
}

// Certificate represents a Tor Ed25519 certificate per cert-spec.txt
// AUDIT-002 FIX: Complete certificate structure
type Certificate struct {
	Version       uint8     // Certificate version (must be 1)
	CertType      uint8     // Certificate type (4 = signing key cert)
	ExpiresAt     time.Time // Expiration time
	SigningKey    []byte    // The certified Ed25519 public key (32 bytes)
	Signature     []byte    // Ed25519 signature (64 bytes)
	SignedData    []byte    // All data that was signed (for verification)
	SignedWithKey []byte    // ExtType 4 signed-with-ed25519-key（type-8 为致盲公钥）
}

// VerifyDescriptorSignatureWithCertChain performs full certificate chain validation
// This is a placeholder for full cert-spec.txt implementation
func VerifyDescriptorSignatureWithCertChain(descriptor *Descriptor, address *Address) error {
	// This would implement full certificate chain validation:
	// 1. Parse descriptor-signing-key-cert from raw descriptor
	// 2. Verify cert signature with identity key
	// 3. Extract signing key from cert
	// 4. Verify descriptor signature with signing key
	//
	// For now, we use the simplified approach in VerifyDescriptorSignature
	// which verifies directly with the identity key

	return VerifyDescriptorSignature(descriptor, address)
}

// ParseDescriptorWithVerification parses and verifies a descriptor in one step
func ParseDescriptorWithVerification(raw []byte, address *Address) (*Descriptor, error) {
	desc, err := ParseDescriptor(raw)
	if err != nil {
		return nil, fmt.Errorf("descriptor parsing failed: %w", err)
	}

	if err := VerifyDescriptorSignature(desc, address); err != nil {
		return nil, fmt.Errorf("descriptor signature verification failed: %w", err)
	}

	return desc, nil
}

// EncodeDescriptor encodes a descriptor to its wire format
// Implements encoding according to rend-spec-v3.txt section 2.4
func EncodeDescriptor(desc *Descriptor) ([]byte, error) {
	if desc == nil {
		return nil, fmt.Errorf("descriptor is nil")
	}

	var buf bytes.Buffer

	fmt.Fprintf(&buf, "hs-descriptor %d\n", desc.Version)

	lifetimeMinutes := int(desc.Lifetime.Minutes())
	if lifetimeMinutes <= 0 {
		lifetimeMinutes = 180
	}
	fmt.Fprintf(&buf, "descriptor-lifetime %d\n", lifetimeMinutes)

	if len(desc.DescriptorSigningKeyCert) > 0 {
		fmt.Fprintf(&buf, "descriptor-signing-key-cert\n")
		fmt.Fprintf(&buf, "-----BEGIN ED25519 CERT-----\n")
		writeB64Lines(&buf, desc.DescriptorSigningKeyCert)
		fmt.Fprintf(&buf, "-----END ED25519 CERT-----\n")
	}

	fmt.Fprintf(&buf, "revision-counter %d\n", desc.RevisionCounter)

	fmt.Fprintf(&buf, "superencrypted\n")
	fmt.Fprintf(&buf, "-----BEGIN MESSAGE-----\n")
	if len(desc.SuperencryptedBlob) > 0 {
		writeB64Lines(&buf, desc.SuperencryptedBlob)
	} else {
		for i, intro := range desc.IntroPoints {
			fmt.Fprintf(&buf, "introduction-point %d\n", i)
			for _, ls := range intro.LinkSpecifiers {
				dlen := len(ls.Data)
				if dlen > 255 {
					dlen = 255
				}
				lsEncoded := base64.StdEncoding.EncodeToString(append([]byte{ls.Type, byte(dlen)}, ls.Data[:dlen]...)) // #nosec G115 -- LSLEN 1 字节
				fmt.Fprintf(&buf, "link-specifier %s\n", lsEncoded)
			}
			if len(intro.OnionKey) > 0 {
				fmt.Fprintf(&buf, "onion-key ntor %s\n", base64.StdEncoding.EncodeToString(intro.OnionKey))
			}
			if len(intro.AuthKey) > 0 {
				fmt.Fprintf(&buf, "auth-key\n")
				fmt.Fprintf(&buf, "%s\n", base64.StdEncoding.EncodeToString(intro.AuthKey))
			}
			if len(intro.EncKey) > 0 {
				fmt.Fprintf(&buf, "enc-key ntor %s\n", base64.StdEncoding.EncodeToString(intro.EncKey))
			}
			if len(intro.EncKeyCert) > 0 {
				fmt.Fprintf(&buf, "enc-key-cert\n")
				fmt.Fprintf(&buf, "-----BEGIN ED25519 CERT-----\n")
				writeB64Lines(&buf, intro.EncKeyCert)
				fmt.Fprintf(&buf, "-----END ED25519 CERT-----\n")
			}
			if len(intro.LegacyKeyID) > 0 {
				fmt.Fprintf(&buf, "legacy-key %s\n", base64.StdEncoding.EncodeToString(intro.LegacyKeyID))
			}
		}
	}
	fmt.Fprintf(&buf, "-----END MESSAGE-----\n")

	if len(desc.Signature) > 0 {
		// C Tor desc_sig_is_valid：strlen 必须等于 ED25519_SIG_BASE64_LEN（86，无 padding）。
		// StdEncoding 会写成 88 字符带 "=="，真网 HSDir 直接 HTTP 400。
		fmt.Fprintf(&buf, "signature %s\n", base64.RawStdEncoding.EncodeToString(desc.Signature))
	}

	return buf.Bytes(), nil
}

// descriptorSignatureBase64Len 返回 C Tor 线格式签名行长度（无 padding，64 字节签名应为 86）。
func descriptorSignatureBase64Len(desc *Descriptor) int {
	if desc == nil {
		return 0
	}
	return base64.RawStdEncoding.EncodedLen(len(desc.Signature))
}

// HSDirectory represents a Hidden Service Directory capable of storing descriptors
type HSDirectory struct {
	Fingerprint string
	Address     string
	ORPort      int
	DirPort     int              // Directory port for HTTP requests；0 表示仅 ORPort（需 BEGIN_DIR）
	HSDir       bool             // Has HSDir flag
	Relay       *directory.Relay // 可选：共识条目，供 BEGIN_DIR 取密钥
}

// HSDir provides Hidden Service Directory operations
type HSDir struct {
	logger            *logger.Logger
	begindir          *BegindirFetcher
	sharedRandCurrent []byte
	sharedRandPrev    []byte
	ringParams        HSDirRingParams
}

// NewHSDir creates a new HSDir protocol handler
func NewHSDir(log *logger.Logger) *HSDir {
	if log == nil {
		log = logger.NewDefault()
	}

	return &HSDir{
		logger: log.Component("hsdir"),
	}
}

// SetSharedRandom 注入共识 SRV（各 32 字节）。
func (h *HSDir) SetSharedRandom(current, previous []byte) {
	if h == nil {
		return
	}
	h.sharedRandCurrent = append([]byte(nil), current...)
	h.sharedRandPrev = append([]byte(nil), previous...)
}

// SetRingParams 注入共识 hsdir_*（拉取 spread_fetch）。
func (h *HSDir) SetRingParams(p HSDirRingParams) {
	if h == nil {
		return
	}
	h.ringParams = p.WithDefaults()
}

// SetBegindir 启用经 ORPort 的 BEGIN_DIR 拉取（现代网络几乎必需）。
func (h *HSDir) SetBegindir(f *BegindirFetcher) {
	if h != nil {
		h.begindir = f
	}
}

// SelectHSDirs 旧 XOR 启发式（仅兼容单测）；生产请用 SelectResponsibleHSDirs。
// Per Tor spec (rend-spec-v3.txt section 2.2.3):
// The responsible HSDirs are chosen by:
// 1. Computing descriptor_id = H(blinded_pubkey || time_period || replica)
// 2. Finding the 3 relays with fingerprints closest to descriptor_id
func (h *HSDir) SelectHSDirs(descriptorID []byte, hsdirs []*HSDirectory, replica int) []*HSDirectory {
	if len(hsdirs) == 0 {
		h.logger.Warn("No HSDirs available")
		return nil
	}

	// Need at least 3 HSDirs, or use all available if less
	numHSDirs := 3
	if len(hsdirs) < numHSDirs {
		numHSDirs = len(hsdirs)
		h.logger.Debug("Using all available HSDirs", "count", numHSDirs)
	}

	// Compute descriptor ID for this replica
	replicaDescID := ComputeReplicaDescriptorID(descriptorID, replica)

	// Sort HSDirs by distance from descriptor ID
	type hsdirDistance struct {
		hsdir    *HSDirectory
		distance []byte
	}

	distances := make([]hsdirDistance, 0, len(hsdirs))
	for _, hsdir := range hsdirs {
		// Compute XOR distance between HSDir fingerprint and descriptor ID
		distance := computeXORDistance([]byte(hsdir.Fingerprint), replicaDescID)
		distances = append(distances, hsdirDistance{hsdir: hsdir, distance: distance})
	}

	// Sort by distance (closest first)
	// Simple bubble sort since we typically have a small number
	for i := 0; i < len(distances)-1; i++ {
		for j := i + 1; j < len(distances); j++ {
			if compareBytes(distances[i].distance, distances[j].distance) > 0 {
				distances[i], distances[j] = distances[j], distances[i]
			}
		}
	}

	// Select the closest HSDirs
	selected := make([]*HSDirectory, 0, numHSDirs)
	for i := 0; i < numHSDirs && i < len(distances); i++ {
		selected = append(selected, distances[i].hsdir)
	}

	h.logger.Debug("Selected HSDirs for descriptor",
		"descriptor_id_prefix", fmt.Sprintf("%x", replicaDescID[:8]),
		"replica", replica,
		"count", len(selected))

	return selected
}

// ComputeReplicaDescriptorID computes the descriptor ID for a specific replica
// descriptor_id = H(blinded_pubkey || INT_8(replica))
func ComputeReplicaDescriptorID(baseDescriptorID []byte, replica int) []byte {
	h := sha3.New256()
	_, _ = h.Write(baseDescriptorID)
	_, _ = h.Write([]byte{security.ByteLen(replica)})
	return h.Sum(nil)
}

// computeXORDistance computes the XOR distance between two byte arrays
// Used for DHT-style routing to find closest HSDirs
func computeXORDistance(a, b []byte) []byte {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}

	distance := make([]byte, minLen)
	for i := 0; i < minLen; i++ {
		distance[i] = a[i] ^ b[i]
	}
	return distance
}

// compareBytes compares two byte arrays lexicographically
// Returns: -1 if a < b, 0 if a == b, 1 if a > b
func compareBytes(a, b []byte) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}

	for i := 0; i < minLen; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}

	// All compared bytes are equal, compare lengths
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// FetchDescriptor fetches a descriptor from responsible HSDirs
// This implements the actual network protocol for descriptor retrieval
func (h *HSDir) FetchDescriptor(ctx context.Context, addr *Address, hsdirs []*HSDirectory) (*Descriptor, error) {
	if len(hsdirs) == 0 {
		return nil, fmt.Errorf("no HSDirs available")
	}

	// Compute current time period
	now := time.Now()
	timePeriod := GetTimePeriod(now)

	// Compute blinded public key
	blindedPubkey := ComputeBlindedPubkey(ed25519.PublicKey(addr.Pubkey), timePeriod)

	// Compute descriptor ID
	descriptorID := computeDescriptorID(blindedPubkey)

	rp := h.ringParams.WithDefaults()
	srv := SelectSRVForFetch(now, timePeriod, h.sharedRandCurrent, h.sharedRandPrev)
	selectedHSDirs := SelectResponsibleHSDirs(blindedPubkey, hsdirs, srv, timePeriod, rp.NReplicas, rp.SpreadFetch)
	if len(selectedHSDirs) == 0 {
		// 尝试另一份 SRV
		alt := h.sharedRandPrev
		if UseCurrentSRVForFetch(now) {
			alt = h.sharedRandCurrent
		}
		if len(alt) == 32 && (len(srv) != 32 || string(alt) != string(srv)) {
			selectedHSDirs = SelectResponsibleHSDirs(blindedPubkey, hsdirs, alt, timePeriod, rp.NReplicas, rp.SpreadFetch)
			srv = alt
		}
	}
	if len(selectedHSDirs) == 0 {
		// 无 Ed25519 身份时回退旧启发式（仍可能 503）
		h.logger.Warn("HSDir ring empty (need microdesc identities); falling back to XOR select")
		for replica := 0; replica < 2; replica++ {
			selectedHSDirs = append(selectedHSDirs, h.SelectHSDirs(descriptorID, hsdirs, replica)...)
		}
	} else {
		// 合并另一 SRV 的负责节点，提高命中率（重叠描述符窗口）
		var alt []byte
		if UseCurrentSRVForFetch(now) {
			alt = h.sharedRandPrev
		} else {
			alt = h.sharedRandCurrent
		}
		if len(alt) == 32 {
			extra := SelectResponsibleHSDirs(blindedPubkey, hsdirs, alt, timePeriod, rp.NReplicas, rp.SpreadFetch)
			seen := map[string]struct{}{}
			for _, d := range selectedHSDirs {
				seen[d.Fingerprint] = struct{}{}
			}
			for _, d := range extra {
				if _, ok := seen[d.Fingerprint]; !ok {
					selectedHSDirs = append(selectedHSDirs, d)
					seen[d.Fingerprint] = struct{}{}
				}
			}
		}
	}

	srvSource := "consensus"
	if len(h.sharedRandCurrent) != 32 && len(h.sharedRandPrev) != 32 {
		srvSource = "disaster"
	}
	h.logger.Info("Fetching onion descriptor",
		"address", addr.String(),
		"time_period", timePeriod,
		"responsible", len(selectedHSDirs),
		"srv", srvSource)

	// AUDIT-003 FIX: Add retry backoff logic
	var lastErr error
	maxRetries := 1
	baseBackoff := 100 * time.Millisecond

	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := baseBackoff * time.Duration(1<<uint(attempt-1))
			h.logger.Debug("Retrying after backoff",
				"attempt", attempt+1,
				"backoff", backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, fmt.Errorf("context cancelled during backoff: %w", ctx.Err())
			}
		}

		var encryptedFallback *Descriptor
		for _, hsdir := range selectedHSDirs {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("context cancelled during HSDir fetch: %w", err)
			}
			desc, err := h.fetchFromHSDir(ctx, hsdir, blindedPubkey, -1)
			if err != nil {
				h.logger.Info("HSDir descriptor miss",
					"hsdir", hsdir.Fingerprint,
					"attempt", attempt+1,
					"error", err)
				lastErr = err
				continue
			}

			h.logger.Info("Successfully fetched descriptor",
				"address", addr.String(),
				"hsdir", hsdir.Fingerprint,
				"revision", desc.RevisionCounter,
				"attempt", attempt+1)

			desc.Address = addr
			desc.BlindedPubkey = blindedPubkey
			desc.DescriptorID = descriptorID

			if err := VerifyDescriptorSignature(desc, addr); err != nil {
				h.logger.Warn("Descriptor signature verification failed",
					"address", addr.String(),
					"hsdir", hsdir.Fingerprint,
					"error", err)
				lastErr = fmt.Errorf("descriptor signature verification failed: %w", err)
				continue
			}

			decryptedDesc, err := DecryptDescriptor(desc, addr, timePeriod)
			if err != nil {
				h.logger.Warn("Descriptor decryption failed (may need client auth)",
					"address", addr.String(),
					"hsdir", hsdir.Fingerprint,
					"revision", desc.RevisionCounter,
					"error", err)
				encryptedFallback = desc
				lastErr = err
				continue
			}

			if len(decryptedDesc.IntroPoints) == 0 {
				h.logger.Warn("Descriptor decrypted without intro points",
					"address", addr.String(),
					"hsdir", hsdir.Fingerprint,
					"revision", decryptedDesc.RevisionCounter)
				encryptedFallback = decryptedDesc
				continue
			}

			// 已有带引入点的描述符就返回。继续把其余 HSDir 逐个建路会占满 SOCKS 超时，
			// 客户端先断开，描述符也写不进缓存，下一次又从头拉。
			h.logger.Info("Selected onion descriptor",
				"address", addr.String(),
				"hsdir", hsdir.Fingerprint,
				"revision", decryptedDesc.RevisionCounter,
				"intro_points", len(decryptedDesc.IntroPoints),
				"pow_effort", powEffortLog(decryptedDesc.PoWParams))
			return decryptedDesc, nil
		}
		if encryptedFallback != nil {
			return encryptedFallback, nil
		}
	}

	// Failed after all retries
	if lastErr != nil {
		return nil, fmt.Errorf("failed to fetch descriptor after %d retries: %w", maxRetries, lastErr)
	}
	return nil, fmt.Errorf("failed to fetch descriptor from any HSDir")
}

// fetchFromHSDir 仅经 BEGIN_DIR（匿名电路）拉取描述符。
// 禁止明文 DirPort HTTP：会把客户端真实出口 IP 与盲化洋葱身份绑定在同一请求中。
func (h *HSDir) fetchFromHSDir(ctx context.Context, hsdir *HSDirectory, blindedPubkey []byte, replica int) (*Descriptor, error) {
	if len(blindedPubkey) != 32 {
		return nil, fmt.Errorf("blinded pubkey must be 32 bytes")
	}
	// URL：/tor/hs/3/<base64(blinded-public-key)>（rend-spec 2.2.6）
	blindedB64 := base64.RawStdEncoding.EncodeToString(blindedPubkey)
	httpPath := "/tor/hs/3/" + blindedB64

	h.logger.Debug("Fetching descriptor from HSDir",
		"hsdir", hsdir.Fingerprint,
		"blinded_b64", blindedB64[:minInt(16, len(blindedB64))],
		"replica", replica)

	if h.begindir == nil {
		return nil, fmt.Errorf("HSDir %s: BEGIN_DIR unavailable (required for anonymous descriptor fetch)", hsdir.Fingerprint)
	}
	if hsdir.Relay == nil || !hsdir.Relay.HasNtorKeys() {
		return nil, fmt.Errorf("HSDir %s: missing relay microdesc keys for BEGIN_DIR", hsdir.Fingerprint)
	}

	body, err := h.begindir.Fetch(ctx, hsdir.Relay, httpPath)
	if err != nil {
		return nil, fmt.Errorf("BEGIN_DIR fetch from %s: %w", hsdir.Fingerprint, err)
	}
	if body == nil {
		return nil, fmt.Errorf("HSDir %s: empty BEGIN_DIR response", hsdir.Fingerprint)
	}

	if len(body) > MaxDescriptorSize {
		return nil, fmt.Errorf("descriptor from %s exceeds maximum size (%d > %d bytes)",
			hsdir.Fingerprint, len(body), MaxDescriptorSize)
	}

	desc, err := ParseDescriptor(body)
	if err != nil {
		return nil, fmt.Errorf("failed to parse descriptor from %s: %w", hsdir.Fingerprint, err)
	}
	desc.DescriptorID = computeDescriptorID(blindedPubkey)
	h.logger.Info("Successfully fetched descriptor",
		"hsdir", hsdir.Fingerprint,
		"intro_points", len(desc.IntroPoints),
		"revision", desc.RevisionCounter,
		"via", "BEGIN_DIR")
	return desc, nil
}

// IntroductionProtocol handles introduction point operations for onion services
type IntroductionProtocol struct {
	logger *logger.Logger
}

// NewIntroductionProtocol creates a new introduction protocol handler
func NewIntroductionProtocol(log *logger.Logger) *IntroductionProtocol {
	if log == nil {
		log = logger.NewDefault()
	}

	return &IntroductionProtocol{
		logger: log.Component("intro-protocol"),
	}
}

// SelectIntroductionPoint selects an appropriate introduction point from a descriptor
// Per Tor spec (rend-spec-v3.txt): Clients should pick a random introduction point
// SPEC-005: Implements random selection to avoid predictable behavior
func (ip *IntroductionProtocol) SelectIntroductionPoint(desc *Descriptor) (*IntroductionPoint, error) {
	if desc == nil {
		return nil, fmt.Errorf("descriptor is nil")
	}

	if len(desc.IntroPoints) == 0 {
		return nil, fmt.Errorf("no introduction points available in descriptor")
	}

	// SPEC-005: Randomly select from available introduction points
	// In a full implementation, this would also:
	// 1. Filter out introduction points we've tried and failed
	// 2. Consider network conditions and performance

	// Validate intro points count (AUDIT-007)
	numIntroPoints := len(desc.IntroPoints)
	if numIntroPoints == 0 {
		return nil, fmt.Errorf("no introduction points available")
	}
	// Check for uint32 overflow before conversion
	if numIntroPoints > int(^uint32(0)) {
		return nil, fmt.Errorf("too many introduction points: %d (max: %d)", numIntroPoints, ^uint32(0))
	}

	// Generate random index using crypto/rand for security
	var randomBytes [4]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return nil, fmt.Errorf("failed to generate random index: %w", err)
	}

	// Convert to uint32 and mod by length to get index (now safe after validation)
	randomValue := binary.BigEndian.Uint32(randomBytes[:])
	selectedIndex := int(randomValue % uint32(numIntroPoints))

	selected := &desc.IntroPoints[selectedIndex]

	ip.logger.Debug("Selected introduction point",
		"intro_points_available", numIntroPoints,
		"selected_index", selectedIndex)

	return selected, nil
}

// IntroduceRequest represents an INTRODUCE1 request
type IntroduceRequest struct {
	IntroPoint          *IntroductionPoint // Target introduction point
	RendezvousCookie    []byte             // Rendezvous cookie (20 bytes)
	RendezvousPoint     string             // Rendezvous point fingerprint
	RendezvousCircuitID uint32             // Circuit ID for storing handshake state
	RendezvousOnionKey  []byte             // RP ntor onion key (32 bytes)
	RendezvousLinkSpecs []LinkSpecifier    // RP link specs for service EXTEND
	OnionKey            []byte             // Legacy field; hs-ntor 用 EphemeralPublic
	EphemeralPrivate    [32]byte           // Client's ephemeral private key x
	EphemeralPublic     [32]byte           // Client's ephemeral public key X
	Subcredential       []byte             // N_hs_subcred（32 字节）
	PoW                 *PoWProof          // 可选；描述符宣告 pow-params 时由客户端填入
	RequestCC           bool               // INTRODUCE 加密段带 CC_FIELD_REQUEST
}

// BuildIntroduce1Cell constructs an INTRODUCE1 cell for the introduction protocol
// Per Tor spec (rend-spec-v3.txt section 3.2):
//
//	INTRODUCE1 {
//	  LEGACY_KEY_ID     [20 bytes]
//	  AUTH_KEY_TYPE     [1 byte]
//	  AUTH_KEY_LEN      [2 bytes]
//	  AUTH_KEY          [AUTH_KEY_LEN bytes]
//	  EXTENSIONS        [N bytes]
//	  ENCRYPTED_DATA    [remaining bytes]
//	}
func (ip *IntroductionProtocol) BuildIntroduce1Cell(req *IntroduceRequest) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("introduce request is nil")
	}
	if req.IntroPoint == nil {
		return nil, fmt.Errorf("introduction point is nil")
	}
	if len(req.RendezvousCookie) != 20 {
		return nil, fmt.Errorf("invalid rendezvous cookie length: %d, expected 20", len(req.RendezvousCookie))
	}

	ip.logger.Debug("Building INTRODUCE1 cell",
		"rendezvous_point", req.RendezvousPoint)

	var buf bytes.Buffer

	// LEGACY_KEY_ID (20 bytes) - set to zero for v3
	legacyKeyID := make([]byte, 20)
	buf.Write(legacyKeyID)

	// AUTH_KEY_TYPE (1 byte) - 0x02 for ed25519
	buf.WriteByte(0x02)

	// AUTH_KEY_LEN (2 bytes) - 32 bytes for ed25519
	authKeyLen := uint16(32)
	if len(req.IntroPoint.AuthKey) > 0 {
		// Safely convert length to uint16
		keyLen, err := security.SafeLenToUint16(req.IntroPoint.AuthKey)
		if err != nil {
			return nil, fmt.Errorf("auth key too large: %v", err)
		}
		authKeyLen = keyLen
	}
	binary.BigEndian.PutUint16(buf.Bytes()[len(buf.Bytes()):len(buf.Bytes())+2], authKeyLen)
	buf.Write(make([]byte, 2)) // placeholder, then overwrite
	buf.Truncate(buf.Len() - 2)
	authKeyLenBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(authKeyLenBytes, authKeyLen)
	buf.Write(authKeyLenBytes)

	// AUTH_KEY (AUTH_KEY_LEN bytes)
	// AUDIT-003: Auth key is required for INTRODUCE1 cells per Tor spec
	if len(req.IntroPoint.AuthKey) == 0 {
		return nil, fmt.Errorf("introduction point auth key is required")
	}
	buf.Write(req.IntroPoint.AuthKey)

	// EXTENSIONS (N bytes) - empty for now
	buf.WriteByte(0) // N_EXTENSIONS = 0

	// ENCRYPTED_DATA would contain:
	// - RENDEZVOUS_COOKIE (20 bytes)
	// - ONION_KEY (32 bytes for x25519)
	// - LINK_SPECIFIERS for rendezvous point
	encryptedData, err := ip.buildEncryptedData(req)
	if err != nil {
		return nil, fmt.Errorf("failed to build encrypted data: %w", err)
	}
	buf.Write(encryptedData)

	ip.logger.Debug("Built INTRODUCE1 cell",
		"total_size", buf.Len(),
		"encrypted_data_size", len(encryptedData))

	return buf.Bytes(), nil
}

// buildEncryptedData 构造 INTRODUCE1 的 ENCRYPTED = X || C || M（hs-ntor）。
// 明文（rend-spec PROCESS_INTRO2）：
//
//	COOKIE | N_EXT | [PoW EXT] | ONION_KEY_TYPE=1 | LEN | KEY | NSPEC | LSPECs
func (ip *IntroductionProtocol) buildEncryptedData(req *IntroduceRequest) ([]byte, error) {
	if req.IntroPoint == nil {
		return nil, fmt.Errorf("introduction point is required")
	}
	if len(req.IntroPoint.EncKey) != 32 {
		return nil, fmt.Errorf("introduction point encryption key must be 32 bytes, got %d", len(req.IntroPoint.EncKey))
	}
	if len(req.IntroPoint.AuthKey) != 32 {
		return nil, fmt.Errorf("introduction point auth key must be 32 bytes")
	}
	if len(req.Subcredential) != 32 {
		return nil, fmt.Errorf("subcredential must be 32 bytes")
	}
	if len(req.RendezvousOnionKey) != 32 {
		return nil, fmt.Errorf("rendezvous onion key must be 32 bytes")
	}
	if len(req.RendezvousLinkSpecs) == 0 {
		return nil, fmt.Errorf("rendezvous link specifiers required")
	}

	xPriv, err := crypto.GenerateCurve25519PrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral x: %w", err)
	}
	copy(req.EphemeralPrivate[:], xPriv)

	var plaintext bytes.Buffer
	plaintext.Write(req.RendezvousCookie)
	var exts [][]byte
	if req.RequestCC {
		exts = append(exts, encodeCCRequestExtension())
	}
	if req.PoW != nil {
		exts = append(exts, encodePoWExtension(req.PoW))
	}
	if len(exts) > 255 {
		return nil, fmt.Errorf("too many INTRODUCE extensions")
	}
	plaintext.WriteByte(byte(len(exts)))
	for _, ext := range exts {
		plaintext.Write(ext)
	}
	plaintext.WriteByte(0x01)           // ONION_KEY_TYPE = NTOR
	plaintext.Write([]byte{0x00, 0x20}) // ONION_KEY_LEN = 32
	plaintext.Write(req.RendezvousOnionKey)
	if len(req.RendezvousLinkSpecs) > 255 {
		return nil, fmt.Errorf("too many link specifiers")
	}
	plaintext.WriteByte(security.ByteLen(len(req.RendezvousLinkSpecs)))
	for _, ls := range req.RendezvousLinkSpecs {
		if len(ls.Data) > 255 {
			return nil, fmt.Errorf("link specifier too long")
		}
		plaintext.WriteByte(ls.Type)
		plaintext.WriteByte(security.ByteLen(len(ls.Data)))
		plaintext.Write(ls.Data)
	}
	// 填充到约 246 字节（与当前 Tor 行为接近）
	for plaintext.Len() < 246 {
		plaintext.WriteByte(0)
	}

	var header bytes.Buffer
	header.Write(make([]byte, 20))
	header.WriteByte(0x02)
	header.Write([]byte{0x00, 0x20})
	header.Write(req.IntroPoint.AuthKey)
	header.WriteByte(0)

	encrypted, err := BuildIntroduce1Encrypted(
		header.Bytes(), plaintext.Bytes(), xPriv,
		req.IntroPoint.EncKey, req.IntroPoint.AuthKey, req.Subcredential,
	)
	if err != nil {
		return nil, err
	}
	copy(req.EphemeralPublic[:], encrypted[:32])

	ip.logger.Debug("INTRODUCE1 encrypted (hs-ntor)",
		"plaintext_len", plaintext.Len(),
		"encrypted_len", len(encrypted),
		"rp_lspecs", len(req.RendezvousLinkSpecs))
	return encrypted, nil
}

// encryptIntroduce1Data encrypts the INTRODUCE1 data using the introduction point's public key
// Implements the encryption scheme from rend-spec-v3.txt §3.2.3
//
// AUDIT-006: Now returns ephemeral private key for later handshake verification
//
// Returns:
//   - encryptedData: The encrypted payload
//   - clientPubKey: The client's ephemeral public key (for intro point to decrypt)
//   - clientPrivKey: The client's ephemeral private key (for handshake completion)
//   - error: Any error that occurred during encryption
func (ip *IntroductionProtocol) encryptIntroduce1Data(plaintext, introPointPubKey []byte) ([]byte, []byte, []byte, error) {
	if len(introPointPubKey) != 32 {
		return nil, nil, nil, fmt.Errorf("invalid intro point public key length: %d", len(introPointPubKey))
	}

	// Step 1: Generate ephemeral key pair for client
	var clientPrivate, clientPublic [32]byte
	if _, err := rand.Read(clientPrivate[:]); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate ephemeral key: %w", err)
	}

	// Compute public key from private key
	// Uses curve25519 scalar multiplication with base point
	basePoint := [32]byte{9} // Curve25519 base point
	curve25519.ScalarMult(&clientPublic, &clientPrivate, &basePoint)

	// Step 2: Perform Diffie-Hellman to get shared secret
	var introPointKey [32]byte
	copy(introPointKey[:], introPointPubKey)

	var sharedSecret [32]byte
	curve25519.ScalarMult(&sharedSecret, &clientPrivate, &introPointKey)

	// Step 3: Derive encryption key using HKDF-SHA256
	// Per rend-spec-v3.txt, we derive a key for AES-CTR encryption
	// Info string identifies this as an INTRODUCE1 encryption key
	info := []byte("tor-hs-intro-encryption")
	encryptionKey, err := deriveKey(sharedSecret[:], info, 32) // 32 bytes for AES-256
	if err != nil {
		return nil, nil, nil, fmt.Errorf("key derivation failed: %w", err)
	}

	// Derive IV for AES-CTR (16 bytes)
	ivInfo := []byte("tor-hs-intro-iv")
	iv, err := deriveKey(sharedSecret[:], ivInfo, 16)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("IV derivation failed: %w", err)
	}

	// Step 4: Encrypt plaintext using AES-CTR
	encryptedData := make([]byte, len(plaintext))
	copy(encryptedData, plaintext)

	// Create AES-CTR cipher
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(encryptedData, encryptedData)

	ip.logger.Debug("Data encrypted successfully",
		"plaintext_len", len(plaintext),
		"encrypted_len", len(encryptedData))

	// AUDIT-006: Return private key for later handshake verification
	return encryptedData, clientPublic[:], clientPrivate[:], nil
}

// deriveKey derives key material using HKDF-SHA256
// This is a helper function for introduction point encryption
// Per Tor specification, HKDF-SHA256 is used for key derivation in ntor-based protocols
func deriveKey(secret, info []byte, length int) ([]byte, error) {
	hkdfReader := hkdf.New(sha256.New, secret, nil, info)
	key := make([]byte, length)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, fmt.Errorf("HKDF derivation failed: %w", err)
	}
	return key, nil
}

// CreateIntroductionCircuit creates a circuit to an introduction point
func (ip *IntroductionProtocol) CreateIntroductionCircuit(ctx context.Context, introPoint *IntroductionPoint, circuitBuilder CircuitBuilder) (uint32, error) {
	if introPoint == nil {
		return 0, fmt.Errorf("introduction point is nil")
	}

	ip.logger.Info("Creating introduction circuit",
		"link_specifiers_count", len(introPoint.LinkSpecifiers))

	if circuitBuilder == nil {
		return 0, fmt.Errorf("circuit builder is required to create introduction circuit")
	}

	resolved, err := ResolveFromIntroPoint(introPoint)
	if err != nil {
		return 0, fmt.Errorf("resolve intro link specs: %w", err)
	}
	relay := resolved.ToHSDirectory()
	if adapter, ok := circuitBuilder.(*CircuitAdapter); ok {
		if matched := MatchConsensusRelay(resolved, adapter.relays); matched != nil {
			relay = &HSDirectory{
				Fingerprint: matched.GetFingerprintHex(),
				Address:     matched.Address,
				ORPort:      matched.ORPort,
				Relay:       matched,
			}
		}
	}
	if relay == nil || relay.Address == "" {
		return 0, fmt.Errorf("could not resolve introduction point address")
	}

	circuitID, err := circuitBuilder.BuildCircuitToRelay(ctx, relay, 90*time.Second)
	if err != nil {
		ip.logger.Error("Failed to build introduction circuit", "error", err)
		return 0, fmt.Errorf("failed to build circuit: %w", err)
	}

	ip.logger.Info("Introduction circuit created", "circuit_id", circuitID)
	return circuitID, nil
}

// SendIntroduce1 sends an INTRODUCE1 cell over a circuit
func (ip *IntroductionProtocol) SendIntroduce1(ctx context.Context, circuitID uint32, introduce1Data []byte, cellSender CellSender) error {
	if len(introduce1Data) == 0 {
		return fmt.Errorf("introduce1 data is empty")
	}

	ip.logger.Info("Sending INTRODUCE1 cell",
		"circuit_id", circuitID,
		"data_size", len(introduce1Data))

	if cellSender == nil {
		return fmt.Errorf("cell sender is required to send INTRODUCE1 cell")
	}

	if err := cellSender.SendRelayCell(ctx, circuitID, cell.RelayIntroduce1, introduce1Data); err != nil {
		ip.logger.Error("Failed to send INTRODUCE1 cell", "error", err)
		return fmt.Errorf("failed to send INTRODUCE1: %w", err)
	}

	ip.logger.Info("INTRODUCE1 cell sent successfully")
	return nil
}

// establishIntroductionCircuit 打乱顺序后依次尝试描述符中的引言点。
func (c *Client) establishIntroductionCircuit(ctx context.Context, intro *IntroductionProtocol, desc *Descriptor) (*IntroductionPoint, uint32, error) {
	if desc == nil || len(desc.IntroPoints) == 0 {
		return nil, 0, fmt.Errorf("no introduction points available")
	}
	order := shuffledIndices(len(desc.IntroPoints))
	var lastErr error
	for pos, i := range order {
		candidate := &desc.IntroPoints[i]
		circuitID, err := intro.CreateIntroductionCircuit(ctx, candidate, c.circuitBuilder)
		if err == nil {
			return candidate, circuitID, nil
		}
		lastErr = err
		c.logger.Warn("Introduction circuit failed, trying next intro point",
			"index", i,
			"remaining", len(order)-pos-1,
			"error", err)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no introduction points available")
	}
	return nil, 0, lastErr
}

func shuffledIndices(n int) []int {
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	for i := n - 1; i > 0; i-- {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return order
		}
		j := int(binary.BigEndian.Uint64(b[:]) % uint64(i+1))
		order[i], order[j] = order[j], order[i]
	}
	return order
}

// ConnectToOnionService orchestrates the full connection process to an onion service
// This combines descriptor fetching, introduction, and rendezvous protocols
func (c *Client) ConnectToOnionService(ctx context.Context, addr *Address) (uint32, error) {
	c.logger.Info("Connecting to onion service", "address", addr.String())

	desc, err := c.GetDescriptor(ctx, addr)
	if err != nil {
		return 0, fmt.Errorf("failed to get descriptor: %w", err)
	}

	c.logger.Info("Descriptor retrieved",
		"intro_points", len(desc.IntroPoints),
		"revision", desc.RevisionCounter,
		"pow_effort", powEffortLog(desc.PoWParams),
		"flow_ctrl", flowControlLog(desc.FlowControl))

	wantCC := false
	sendmeInc := 0
	if err := validateFlowControlForRequest(desc.FlowControl, c.ccAlg, c.ccSendmeInc); err == nil {
		wantCC = true
		sendmeInc = desc.FlowControl.SendmeInc
	} else if desc.FlowControl != nil {
		c.logger.Info("Onion FlowCtrl=2 not requested", "reason", err.Error())
	}

	rendezvousCookie := make([]byte, 20)
	if _, err := rand.Read(rendezvousCookie); err != nil {
		return 0, fmt.Errorf("failed to generate rendezvous cookie: %w", err)
	}

	rendCandidates := c.rendezvousCandidates()
	rendezvousCircuitID, rendezvousPoint, err := c.EstablishRendezvousPoint(ctx, rendezvousCookie, rendCandidates)
	if err != nil {
		return 0, fmt.Errorf("failed to establish rendezvous point: %w", err)
	}

	c.logger.Debug("Rendezvous point established",
		"circuit_id", rendezvousCircuitID,
		"fingerprint", rendezvousPoint.Fingerprint)

	timePeriod := GetTimePeriod(time.Now())
	blinded := ComputeBlindedPubkey(ed25519.PublicKey(addr.Pubkey), timePeriod)
	subcred := ComputeHSSubcredential(addr.Pubkey, blinded)

	rpOnionKey, rpLinkSpecs, err := linkSpecsForRelay(rendezvousPoint)
	if err != nil {
		return 0, fmt.Errorf("rendezvous link specs: %w", err)
	}

	proof, err := SolveOnionPoW(ctx, desc.PoWParams, blinded)
	if err != nil {
		return 0, fmt.Errorf("onion pow: %w", err)
	}
	if desc.PoWParams != nil && desc.PoWParams.SuggestedEffort > 0 {
		if proof == nil {
			return 0, fmt.Errorf("onion pow: suggested-effort %d 但未得到证明", desc.PoWParams.SuggestedEffort)
		}
		c.logger.Info("Onion PoW solved",
			"effort", proof.Effort,
			"suggested", desc.PoWParams.SuggestedEffort)
	}

	intro := NewIntroductionProtocol(c.logger)
	order := shuffledIndices(len(desc.IntroPoints))
	var lastErr error
	for pos, idx := range order {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		introPoint := &desc.IntroPoints[idx]
		introCircuitID, err := intro.CreateIntroductionCircuit(ctx, introPoint, c.circuitBuilder)
		if err != nil {
			lastErr = err
			c.logger.Warn("Introduction circuit failed, trying next intro point",
				"index", idx, "remaining", len(order)-pos-1, "error", err)
			continue
		}

		req := &IntroduceRequest{
			IntroPoint:          introPoint,
			RendezvousCookie:    rendezvousCookie,
			RendezvousPoint:     rendezvousPoint.Fingerprint,
			RendezvousCircuitID: rendezvousCircuitID,
			Subcredential:       subcred,
			RendezvousOnionKey:  rpOnionKey,
			RendezvousLinkSpecs: rpLinkSpecs,
			PoW:                 proof,
			RequestCC:           wantCC,
		}

		introduce1Data, err := intro.BuildIntroduce1Cell(req)
		if err != nil {
			lastErr = err
			c.logger.Warn("Build INTRODUCE1 failed", "index", idx, "error", err)
			continue
		}

		if len(introPoint.EncKey) == 32 && len(introPoint.AuthKey) == 32 {
			st := &RendezvousState{
				CircuitID:   rendezvousCircuitID,
				NegotiateCC: wantCC,
				SendmeInc:   sendmeInc,
			}
			copy(st.EphemeralPrivate[:], req.EphemeralPrivate[:])
			copy(st.EphemeralPublic[:], req.EphemeralPublic[:])
			copy(st.IntroEncKeyB[:], introPoint.EncKey)
			copy(st.IntroAuthKey[:], introPoint.AuthKey)
			copy(st.Subcredential[:], subcred)
			c.StoreRendezvousState(rendezvousCircuitID, st)
		}

		if err := intro.SendIntroduce1(ctx, introCircuitID, introduce1Data, c.cellSender); err != nil {
			c.RemoveRendezvousState(rendezvousCircuitID)
			lastErr = err
			c.logger.Warn("Send INTRODUCE1 failed", "index", idx, "error", err)
			continue
		}

		if c.AfterIntroduce1 != nil {
			if err := c.AfterIntroduce1(ctx, introCircuitID); err != nil {
				c.logger.Warn("AfterIntroduce1 circpad hook failed",
					"circuit_id", introCircuitID, "error", err)
			}
		}

		if err := c.CompleteRendezvous(ctx, rendezvousCircuitID); err != nil {
			c.RemoveRendezvousState(rendezvousCircuitID)
			lastErr = err
			c.logger.Warn("Rendezvous failed, trying next intro point",
				"index", idx, "remaining", len(order)-pos-1, "error", err)
			continue
		}

		c.logger.Info("Successfully connected to onion service",
			"address", addr.String(),
			"rendezvous_circuit_id", rendezvousCircuitID,
			"intro_index", idx)
		return rendezvousCircuitID, nil
	}

	c.cache.Remove(addr)
	if lastErr == nil {
		lastErr = fmt.Errorf("no introduction points available")
	}
	return 0, fmt.Errorf("failed to connect via introduction points: %w", lastErr)
}

func flowControlLog(p *FlowControlParams) string {
	if p == nil {
		return "none"
	}
	return fmt.Sprintf("%d-%d/%d", p.VersionMin, p.VersionMax, p.SendmeInc)
}

// RendezvousProtocol handles rendezvous point operations for onion services
type RendezvousProtocol struct {
	logger *logger.Logger
}

// NewRendezvousProtocol creates a new rendezvous protocol handler
func NewRendezvousProtocol(log *logger.Logger) *RendezvousProtocol {
	if log == nil {
		log = logger.NewDefault()
	}

	return &RendezvousProtocol{
		logger: log.Component("rendezvous-protocol"),
	}
}

// SelectRendezvousPoint selects a suitable rendezvous point from available relays
// Per Tor spec (rend-spec-v3.txt section 3.3):
// The client selects a rendezvous point randomly from available relays
func (rp *RendezvousProtocol) SelectRendezvousPoint(relays []*HSDirectory) (*HSDirectory, error) {
	if len(relays) == 0 {
		return nil, fmt.Errorf("no relays available for rendezvous point selection")
	}

	candidates := make([]*HSDirectory, 0, len(relays))
	for _, r := range relays {
		if r == nil || r.ORPort <= 0 || r.Address == "" {
			continue
		}
		if r.Relay != nil {
			if !r.Relay.IsRunning() || !r.Relay.IsValid() || !r.Relay.HasExtendKeys() {
				continue
			}
			// 会合点通常选 Fast；有 Stable 更佳
			if !r.Relay.HasFlag("Fast") {
				continue
			}
		}
		candidates = append(candidates, r)
	}
	if len(candidates) == 0 {
		// 回退：任意有 ORPort 的条目
		for _, r := range relays {
			if r != nil && r.ORPort > 0 && r.Address != "" {
				candidates = append(candidates, r)
			}
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable rendezvous candidates")
	}
	selected := candidates[cryptoIntn(len(candidates))]

	rp.logger.Debug("Selected rendezvous point",
		"candidates", len(candidates),
		"selected_fingerprint", selected.Fingerprint)

	return selected, nil
}

// EstablishRendezvousRequest represents a request to establish a rendezvous point
type EstablishRendezvousRequest struct {
	RendezvousCookie []byte // Rendezvous cookie (20 bytes)
}

// BuildEstablishRendezvousCell constructs an ESTABLISH_RENDEZVOUS cell
// Per Tor spec (rend-spec-v3.txt section 3.3):
//
//	ESTABLISH_RENDEZVOUS {
//	  RENDEZVOUS_COOKIE [20 bytes]
//	}
func (rp *RendezvousProtocol) BuildEstablishRendezvousCell(req *EstablishRendezvousRequest) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("establish rendezvous request is nil")
	}
	if len(req.RendezvousCookie) != 20 {
		return nil, fmt.Errorf("invalid rendezvous cookie length: %d, expected 20", len(req.RendezvousCookie))
	}

	rp.logger.Debug("Building ESTABLISH_RENDEZVOUS cell",
		"cookie_len", len(req.RendezvousCookie))

	// The cell contains only the rendezvous cookie
	data := make([]byte, 20)
	copy(data, req.RendezvousCookie)

	rp.logger.Debug("Built ESTABLISH_RENDEZVOUS cell", "size", len(data))

	return data, nil
}

// CreateRendezvousCircuit creates a circuit to a rendezvous point
func (rp *RendezvousProtocol) CreateRendezvousCircuit(ctx context.Context, rendezvousPoint *HSDirectory, circuitBuilder CircuitBuilder) (uint32, error) {
	if rendezvousPoint == nil {
		return 0, fmt.Errorf("rendezvous point is nil")
	}

	rp.logger.Info("Creating rendezvous circuit",
		"rendezvous_point", rendezvousPoint.Fingerprint)

	// If we have a circuit builder, use it to create a real circuit
	if circuitBuilder != nil {
		// Build circuit to the rendezvous point with 5 second timeout
		circuitID, err := circuitBuilder.BuildCircuitToRelay(ctx, rendezvousPoint, 90*time.Second)
		if err != nil {
			rp.logger.Error("Failed to build rendezvous circuit", "error", err)
			return 0, fmt.Errorf("failed to build circuit: %w", err)
		}

		rp.logger.Info("Rendezvous circuit created",
			"circuit_id", circuitID)
		return circuitID, nil
	}

	// AUDIT-003: No mock fallbacks in production code
	// A circuit builder is required to create a rendezvous circuit
	return 0, fmt.Errorf("circuit builder is required to create rendezvous circuit")
}

// SendEstablishRendezvous sends an ESTABLISH_RENDEZVOUS cell over a circuit
func (rp *RendezvousProtocol) SendEstablishRendezvous(ctx context.Context, circuitID uint32, establishData []byte, cellSender CellSender) error {
	if len(establishData) == 0 {
		return fmt.Errorf("establish rendezvous data is empty")
	}

	rp.logger.Info("Sending ESTABLISH_RENDEZVOUS cell",
		"circuit_id", circuitID,
		"data_size", len(establishData))

	if cellSender == nil {
		return fmt.Errorf("cell sender is required to send ESTABLISH_RENDEZVOUS cell")
	}

	if err := cellSender.SendRelayCell(ctx, circuitID, cell.RelayEstablishRendezvous, establishData); err != nil {
		rp.logger.Error("Failed to send ESTABLISH_RENDEZVOUS cell", "error", err)
		return fmt.Errorf("failed to send ESTABLISH_RENDEZVOUS: %w", err)
	}

	ackCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ackData, err := cellSender.ReceiveRelayCell(ackCtx, circuitID, 30*time.Second)
	if err != nil {
		rp.logger.Warn("Did not receive RENDEZVOUS_ESTABLISHED (continuing anyway)", "error", err)
	} else {
		rp.logger.Debug("Received RENDEZVOUS_ESTABLISHED", "data_len", len(ackData))
	}

	rp.logger.Info("ESTABLISH_RENDEZVOUS completed successfully")
	return nil
}

// Rendezvous1Request represents a RENDEZVOUS1 request
type Rendezvous1Request struct {
	RendezvousCookie []byte // Rendezvous cookie (20 bytes)
	HandshakeData    []byte // Handshake data from INTRODUCE2
}

// BuildRendezvous1Cell constructs a RENDEZVOUS1 cell
// Per Tor spec (rend-spec-v3.txt section 3.4):
//
//	RENDEZVOUS1 {
//	  RENDEZVOUS_COOKIE [20 bytes]
//	  HANDSHAKE_DATA    [remaining bytes]
//	}
//
// Note: RENDEZVOUS1 is sent by the hidden service, not the client.
// This function is included for completeness but won't be used in client-only implementation.
func (rp *RendezvousProtocol) BuildRendezvous1Cell(req *Rendezvous1Request) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("rendezvous1 request is nil")
	}
	if len(req.RendezvousCookie) != 20 {
		return nil, fmt.Errorf("invalid rendezvous cookie length: %d, expected 20", len(req.RendezvousCookie))
	}

	rp.logger.Debug("Building RENDEZVOUS1 cell",
		"cookie_len", len(req.RendezvousCookie),
		"handshake_data_len", len(req.HandshakeData))

	var buf bytes.Buffer

	// RENDEZVOUS_COOKIE (20 bytes)
	buf.Write(req.RendezvousCookie)

	// HANDSHAKE_DATA
	if len(req.HandshakeData) > 0 {
		buf.Write(req.HandshakeData)
	}

	rp.logger.Debug("Built RENDEZVOUS1 cell", "size", buf.Len())

	return buf.Bytes(), nil
}

// ParseRendezvous2Cell parses a RENDEZVOUS2 cell
// Per Tor spec (rend-spec-v3.txt section 3.4):
//
//	RENDEZVOUS2 {
//	  HANDSHAKE_DATA [remaining bytes]
//	}
func (rp *RendezvousProtocol) ParseRendezvous2Cell(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("rendezvous2 data is empty")
	}

	rp.logger.Debug("Parsing RENDEZVOUS2 cell", "size", len(data))

	// The entire cell is handshake data
	handshakeData := make([]byte, len(data))
	copy(handshakeData, data)

	rp.logger.Debug("Parsed RENDEZVOUS2 cell", "handshake_data_len", len(handshakeData))

	return handshakeData, nil
}

// WaitForRendezvous2 waits for a RENDEZVOUS2 cell on a circuit
func (rp *RendezvousProtocol) WaitForRendezvous2(ctx context.Context, circuitID uint32, cellSender CellSender) ([]byte, error) {
	rp.logger.Info("Waiting for RENDEZVOUS2 cell", "circuit_id", circuitID)

	if cellSender == nil {
		return nil, fmt.Errorf("cell sender is required to receive RENDEZVOUS2 cell")
	}

	waitCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	var handshakeData []byte
	var err error
	if sc, ok := cellSender.(CellSenderWithCommand); ok {
		handshakeData, err = sc.ReceiveRelayCellCommand(waitCtx, circuitID, cell.RelayRendezvous2, 60*time.Second)
	} else {
		handshakeData, err = cellSender.ReceiveRelayCell(waitCtx, circuitID, 60*time.Second)
	}
	if err != nil {
		rp.logger.Error("Failed to receive RENDEZVOUS2 cell", "error", err)
		return nil, fmt.Errorf("failed to receive RENDEZVOUS2: %w", err)
	}

	parsedData, err := rp.ParseRendezvous2Cell(handshakeData)
	if err != nil {
		rp.logger.Error("Failed to parse RENDEZVOUS2 cell", "error", err)
		return nil, fmt.Errorf("failed to parse RENDEZVOUS2: %w", err)
	}

	rp.logger.Info("Received RENDEZVOUS2 cell", "handshake_data_len", len(parsedData))
	return parsedData, nil
}

// rendezvousCandidates 从全网 Fast 节点构造会合候选（带 Relay 指针）。
func (c *Client) rendezvousCandidates() []*HSDirectory {
	out := make([]*HSDirectory, 0, 64)
	seen := make(map[string]struct{})
	for _, r := range c.networkRelays {
		if r == nil || !r.IsRunning() || !r.IsValid() || !r.HasExtendKeys() {
			continue
		}
		if !r.HasFlag("Fast") {
			continue
		}
		fp := r.GetFingerprintHex()
		if fp == "" {
			fp = r.Fingerprint
		}
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, &HSDirectory{
			Fingerprint: fp,
			Address:     r.Address,
			ORPort:      r.ORPort,
			Relay:       r,
		})
	}
	return out
}

// linkSpecsForRelay 为会合点构造 INTRODUCE 明文所需的 ntor 密钥与 link-specifiers。
func linkSpecsForRelay(h *HSDirectory) ([]byte, []LinkSpecifier, error) {
	if h == nil || h.Relay == nil {
		return nil, nil, fmt.Errorf("rendezvous relay missing")
	}
	r := h.Relay
	if !r.HasNtorKeys() {
		return nil, nil, fmt.Errorf("rendezvous relay missing ntor key")
	}
	specs := make([]LinkSpecifier, 0, 4)
	if ip := net.ParseIP(r.Address); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			payload := make([]byte, 6)
			copy(payload, v4)
			binary.BigEndian.PutUint16(payload[4:], security.PortUint16(r.ORPort))
			specs = append(specs, LinkSpecifier{Type: LSTypeIPv4, Data: payload})
		}
	}
	if r.IPv6 != "" {
		if ip6 := net.ParseIP(r.IPv6); ip6 != nil {
			payload := make([]byte, 18)
			copy(payload, ip6.To16())
			port := r.IPv6Port
			if port == 0 {
				port = r.ORPort
			}
			binary.BigEndian.PutUint16(payload[16:], security.PortUint16(port))
			specs = append(specs, LinkSpecifier{Type: LSTypeIPv6, Data: payload})
		}
	}
	if len(r.RSAIdentity) == 20 {
		specs = append(specs, LinkSpecifier{Type: LSTypeLegacyID, Data: append([]byte(nil), r.RSAIdentity...)})
	}
	if len(r.IdentityKey) == 32 {
		specs = append(specs, LinkSpecifier{Type: LSTypeEd25519ID, Data: append([]byte(nil), r.IdentityKey...)})
	}
	if len(specs) == 0 {
		return nil, nil, fmt.Errorf("no link specifiers for rendezvous")
	}
	return append([]byte(nil), r.NtorOnionKey...), specs, nil
}

// EstablishRendezvousPoint orchestrates establishing a rendezvous point
// This combines rendezvous point selection, circuit creation, and ESTABLISH_RENDEZVOUS
func (c *Client) EstablishRendezvousPoint(ctx context.Context, rendezvousCookie []byte, relays []*HSDirectory) (uint32, *HSDirectory, error) {
	c.logger.Info("Establishing rendezvous point")

	// Step 1: Select rendezvous point
	rendezvous := NewRendezvousProtocol(c.logger)
	rendezvousPoint, err := rendezvous.SelectRendezvousPoint(relays)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to select rendezvous point: %w", err)
	}

	c.logger.Debug("Rendezvous point selected", "fingerprint", rendezvousPoint.Fingerprint)

	// Step 2: Create circuit to rendezvous point
	circuitID, err := rendezvous.CreateRendezvousCircuit(ctx, rendezvousPoint, c.circuitBuilder)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to create rendezvous circuit: %w", err)
	}

	c.logger.Debug("Rendezvous circuit created", "circuit_id", circuitID)

	// Step 3: Build and send ESTABLISH_RENDEZVOUS cell
	req := &EstablishRendezvousRequest{
		RendezvousCookie: rendezvousCookie,
	}

	establishData, err := rendezvous.BuildEstablishRendezvousCell(req)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to build ESTABLISH_RENDEZVOUS cell: %w", err)
	}

	if err := rendezvous.SendEstablishRendezvous(ctx, circuitID, establishData, c.cellSender); err != nil {
		return 0, nil, fmt.Errorf("failed to send ESTABLISH_RENDEZVOUS: %w", err)
	}

	c.logger.Info("Successfully established rendezvous point",
		"circuit_id", circuitID,
		"fingerprint", rendezvousPoint.Fingerprint)

	return circuitID, rendezvousPoint, nil
}

// CompleteRendezvous completes the rendezvous protocol with hs-ntor.
func (c *Client) CompleteRendezvous(ctx context.Context, rendezvousCircuitID uint32) error {
	c.logger.Info("Completing rendezvous protocol", "circuit_id", rendezvousCircuitID)

	state, ok := c.GetRendezvousState(rendezvousCircuitID)
	if !ok || state == nil {
		return fmt.Errorf("no rendezvous hs-ntor state for circuit %d", rendezvousCircuitID)
	}

	rendezvous := NewRendezvousProtocol(c.logger)
	handshakeData, err := rendezvous.WaitForRendezvous2(ctx, rendezvousCircuitID, c.cellSender)
	if err != nil {
		c.RemoveRendezvousState(rendezvousCircuitID)
		return fmt.Errorf("failed to receive RENDEZVOUS2: %w", err)
	}

	c.logger.Debug("Received RENDEZVOUS2", "handshake_data_len", len(handshakeData))
	if len(handshakeData) < crypto.HsNtorResponseLen {
		c.RemoveRendezvousState(rendezvousCircuitID)
		return fmt.Errorf("invalid RENDEZVOUS2 length: %d, want >= %d", len(handshakeData), crypto.HsNtorResponseLen)
	}

	tryRend := func(r []byte) ([]byte, error) {
		return crypto.HsNtorClientRend(
			state.EphemeralPrivate[:],
			state.IntroEncKeyB[:],
			state.IntroAuthKey[:],
			r,
		)
	}
	// HANDSHAKE_INFO = Y||AUTH（64）；兼容多余前/后缀
	candidates := [][]byte{handshakeData[:crypto.HsNtorResponseLen]}
	if len(handshakeData) > crypto.HsNtorResponseLen {
		candidates = append(candidates, handshakeData[len(handshakeData)-crypto.HsNtorResponseLen:])
	}
	if len(handshakeData) == crypto.HsNtorResponseLen {
		candidates = [][]byte{handshakeData}
	}
	var seed []byte
	var rendErr error
	for _, resp := range candidates {
		seed, rendErr = tryRend(resp)
		if rendErr == nil {
			break
		}
	}
	if rendErr != nil {
		c.RemoveRendezvousState(rendezvousCircuitID)
		return fmt.Errorf("hs-ntor client rend (len=%d): %w", len(handshakeData), rendErr)
	}

	keyMaterial, err := crypto.HsNtorExpandCircuitKeys(seed)
	if err != nil {
		c.RemoveRendezvousState(rendezvousCircuitID)
		return fmt.Errorf("hs-ntor expand keys: %w", err)
	}
	defer security.SecureZeroMemory(keyMaterial)
	defer security.SecureZeroMemory(seed)

	c.logger.Info("hs-ntor rendezvous verified",
		"key_material_len", len(keyMaterial),
		"circuit_id", rendezvousCircuitID)

	c.applyOnionFlowControl(rendezvousCircuitID, state)

	// 安装会合末跳加密（SHA3-256 + AES-256）
	if installer, ok := c.circuitBuilder.(interface {
		InstallHSHop(circuitID uint32, keyMaterial []byte) error
	}); ok {
		kmCopy := append([]byte(nil), keyMaterial...)
		if err := installer.InstallHSHop(rendezvousCircuitID, kmCopy); err != nil {
			c.RemoveRendezvousState(rendezvousCircuitID)
			return fmt.Errorf("install HS hop: %w", err)
		}
	} else if adapter, ok := c.cellSender.(*CircuitAdapter); ok {
		kmCopy := append([]byte(nil), keyMaterial...)
		if err := adapter.InstallHSHop(rendezvousCircuitID, kmCopy); err != nil {
			c.RemoveRendezvousState(rendezvousCircuitID)
			return fmt.Errorf("install HS hop: %w", err)
		}
	}

	c.RemoveRendezvousState(rendezvousCircuitID)
	c.logger.Info("Rendezvous protocol completed successfully")
	return nil
}

// applyOnionFlowControl 在安装 HS 跳之前对齐与洋葱服务的电路窗。
// 已在 INTRODUCE 协商 CC：启用洋葱 Vegas；否则清掉建路时从中间跳继承的 FlowCtrl=2。
func (c *Client) applyOnionFlowControl(circuitID uint32, state *RendezvousState) {
	circ := c.lookupCircuit(circuitID)
	if circ == nil {
		return
	}
	if state != nil && state.NegotiateCC && state.SendmeInc >= 1 {
		circ.SetCCParams(c.onionCCParams)
		circ.EnableCongestionControl(state.SendmeInc)
		c.logger.Info("Onion FlowCtrl=2 enabled",
			"circuit_id", circuitID, "sendme_inc", state.SendmeInc)
		return
	}
	if circ.CongestionControlEnabled() {
		circ.DisableCongestionControl()
		c.logger.Info("Onion classic flow control",
			"circuit_id", circuitID, "reason", "no INTRODUCE CC_FIELD_REQUEST")
	}
}

func (c *Client) lookupCircuit(circuitID uint32) *circuit.Circuit {
	if adapter, ok := c.circuitBuilder.(*CircuitAdapter); ok {
		return adapter.GetCircuit(circuitID)
	}
	if adapter, ok := c.cellSender.(*CircuitAdapter); ok {
		return adapter.GetCircuit(circuitID)
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
