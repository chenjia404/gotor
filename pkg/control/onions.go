package control

import (
	"context"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opd-ai/go-tor/pkg/onion"
)

// OnionHost 在一轮网络实例中托管临时服务，直到上下文取消或启动失败。
type OnionHost func(context.Context, *onion.ServiceConfig) error

type onionUploadEvent string

func (onionUploadEvent) Type() EventType  { return EventHSDesc }
func (e onionUploadEvent) Format() string { return string(e) }

// ReportOnionUpload 仅用于真实的描述符上传，不随 ADD_ONION 的本地注册触发。
func (s *Server) ReportOnionUpload(action, id, dir string) {
	if action != "UPLOAD" && action != "UPLOADED" && action != "FAILED" {
		return
	}
	if _, err := onion.ParseAddress(id); err != nil || len(id) != onion.V3AddressLength {
		return
	}
	fp := LongName(dir, "")
	if fp == "" {
		fp = "UNKNOWN"
	}
	line := "650 HS_DESC " + action + " " + id + " NO_AUTH " + fp
	if action == "FAILED" {
		line += " REASON=UNEXPECTED"
	}
	s.dispatcher.Dispatch(onionUploadEvent(line))
}

type onionRegistration struct {
	owner        *connection // nil 表示 Detach
	identity     *onion.EphemeralIdentity
	ports        map[int][]string
	maxStreams   int
	closeCircuit bool
	cancel       context.CancelFunc
	done         chan struct{}
}

// 注册记录属于控制口。网络实例只负责当前一轮的托管，不持有控制连接。
type onionRegistry struct {
	mu       sync.Mutex
	entries  map[string]*onionRegistration
	reserved map[string]bool
	ctx      context.Context
	host     OnionHost
}

// EnableOnionControl 仅由支持动态托管的客户端在开始接受控制连接之前调用。
func (s *Server) EnableOnionControl(configuredIDs []string) {
	r := &s.onions
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = make(map[string]*onionRegistration)
	r.reserved = make(map[string]bool)
	for _, id := range configuredIDs {
		r.reserved[id] = true
	}
}

// SetOnionHost 切换当前网络实例。传入 nil 时停止全部托管任务，保留注册记录。
func (s *Server) SetOnionHost(ctx context.Context, host OnionHost) {
	r := &s.onions
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopAll()
	if s.ctx.Err() != nil || host == nil {
		return
	}
	r.ctx, r.host = ctx, host
	for _, entry := range r.entries {
		r.start(entry)
	}
}

func (r *onionRegistry) start(entry *onionRegistration) {
	if r.host == nil || r.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	entry.cancel = cancel
	entry.done = make(chan struct{})
	host := r.host
	go func() {
		defer close(entry.done)
		for delay := 30 * time.Second; ctx.Err() == nil; delay = min(delay*2, 10*time.Minute) {
			cfg := &onion.ServiceConfig{EphemeralIdentity: entry.identity, PortTargets: entry.ports, MaxStreams: entry.maxStreams, MaxStreamsCloseCircuit: entry.closeCircuit}
			if err := host(ctx, cfg); err == nil || ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}()
}

func (e *onionRegistration) stop() {
	if e.cancel != nil {
		e.cancel()
		<-e.done
		e.cancel = nil
		e.done = nil
	}
}

func (r *onionRegistry) stopAll() {
	for _, e := range r.entries {
		if e.cancel != nil {
			e.cancel()
		}
	}
	for _, e := range r.entries {
		e.stop()
	}
	r.ctx, r.host = nil, nil
}

func (r *onionRegistry) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopAll()
	r.entries = nil
	r.reserved = nil
}

func (r *onionRegistry) disconnect(conn *connection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, e := range r.entries {
		if e.owner == conn {
			e.stop()
			delete(r.entries, id)
		}
	}
}

func (r *onionRegistry) list(conn *connection) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for id, e := range r.entries {
		if e.owner == conn {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, "\n")
}

func onionPort(value string) (int, string, bool) {
	virt, target, explicit := strings.Cut(value, ",")
	port, err := strconv.ParseUint(virt, 10, 16)
	if err != nil || port == 0 {
		return 0, "", false
	}
	if !explicit {
		target = virt
	}
	if path, ok := strings.CutPrefix(target, "unix:"); ok {
		return int(port), target, filepath.IsAbs(path) && !strings.ContainsRune(path, 0)
	}
	host, backend := "127.0.0.1", target
	if strings.Contains(target, ":") {
		host, backend, err = net.SplitHostPort(target)
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		if err != nil || net.ParseIP(host) == nil {
			return 0, "", false
		}
	}
	dest, err := strconv.ParseUint(backend, 10, 16)
	if err != nil || dest == 0 {
		return 0, "", false
	}
	return int(port), net.JoinHostPort(host, strconv.Itoa(int(dest))), true
}

func (s *Server) handleAddOnion(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if len(args) < 2 {
		conn.writeReply(512, "Missing key or Port argument")
		return
	}
	entry := &onionRegistration{owner: conn, ports: make(map[int][]string)}
	discard := false
	for _, arg := range args[1:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok || v == "" {
			conn.writeReply(512, "Invalid argument")
			return
		}
		switch strings.ToLower(k) {
		case "port":
			p, dest, valid := onionPort(v)
			if !valid {
				conn.writeReply(512, "Invalid VIRTPORT/TARGET")
				return
			}
			entry.ports[p] = append(entry.ports[p], dest)
		case "flags":
			for flag := range strings.SplitSeq(v, ",") {
				switch strings.ToLower(flag) {
				case "discardpk":
					discard = true
				case "detach":
					entry.owner = nil
				case "maxstreamsclosecircuit":
					entry.closeCircuit = true
				default:
					conn.writeReply(512, "Invalid or unsupported Flags argument")
					return
				}
			}
		case "maxstreams":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				conn.writeReply(512, "Invalid MaxStreams argument")
				return
			}
			entry.maxStreams = int(n)
		default:
			conn.writeReply(512, "Unsupported ADD_ONION argument")
			return
		}
	}
	if len(entry.ports) == 0 {
		conn.writeReply(512, "Missing Port argument")
		return
	}
	kind, blob, _ := strings.Cut(args[0], ":")
	generate := strings.EqualFold(kind, "NEW")
	var err error
	switch {
	case generate && (strings.EqualFold(blob, "BEST") || strings.EqualFold(blob, "ED25519-V3")):
		entry.identity, err = onion.GenerateEphemeralIdentity()
		if err != nil {
			conn.writeReply(551, "Failed to generate onion identity")
			return
		}
	case strings.EqualFold(kind, "ED25519-V3"):
		entry.identity, err = onion.ImportEphemeralIdentity(blob)
		if err != nil {
			conn.writeReply(512, "Failed to decode ED25519-V3 key")
			return
		}
	default:
		conn.writeReply(513, "Invalid key type")
		return
	}
	id := entry.identity.ServiceID()
	r := &s.onions
	r.mu.Lock()
	if r.entries == nil || s.ctx.Err() != nil {
		r.mu.Unlock()
		conn.writeReply(550, "Onion services unavailable")
		return
	}
	if r.entries[id] != nil || r.reserved[id] {
		r.mu.Unlock()
		conn.writeReply(550, "Onion address collision")
		return
	}
	r.entries[id] = entry
	r.start(entry)
	r.mu.Unlock()
	lines := []string{"250-ServiceID=" + id}
	if generate && !discard {
		lines = append(lines, "250-PrivateKey=ED25519-V3:"+entry.identity.PrivateKeyBlob())
	}
	conn.writeDataReply(append(lines, "250 OK"))
}

func (s *Server) handleDelOnion(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if len(args) != 1 || len(args[0]) != onion.V3AddressLength {
		conn.writeReply(512, "Malformed Onion Service id")
		return
	}
	id := strings.ToLower(args[0])
	if _, err := onion.ParseAddress(id); err != nil {
		conn.writeReply(512, "Malformed Onion Service id")
		return
	}
	r := &s.onions
	r.mu.Lock()
	entry := r.entries[id]
	if entry == nil || (entry.owner != nil && entry.owner != conn) {
		r.mu.Unlock()
		conn.writeReply(552, "Unknown Onion Service id")
		return
	}
	entry.stop()
	delete(r.entries, id)
	r.mu.Unlock()
	conn.writeReply(250, "OK")
}
