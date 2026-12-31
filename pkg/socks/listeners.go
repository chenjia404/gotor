package socks

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/opd-ai/go-tor/pkg/cell"
	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/config"
	"github.com/opd-ai/go-tor/pkg/onion"
)

type listenerPolicy struct {
	port  config.SocksEndpoint
	group string
}

func policyFor(port config.SocksEndpoint, index int) listenerPolicy {
	group := "port:" + strconv.Itoa(index)
	if port.SessionGroup != "" {
		group = "group:" + port.SessionGroup
	}
	return listenerPolicy{port: port, group: group}
}

// 各维度组合后再生成会话键。不能因为有认证信息就忽略同时要求的目标隔离。
func (p listenerPolicy) isolation(remote net.Addr, auth, host string, port uint16) *circuit.IsolationKey {
	if p.group == "" {
		return nil
	}
	var token strings.Builder
	token.WriteString(p.group)
	if p.port.IsolateAuth {
		fmt.Fprintf(&token, " auth=%q", auth)
	}
	if p.port.IsolateClientAddr {
		fmt.Fprintf(&token, " client=%q", extractClientIP(remote.String()))
	}
	if p.port.IsolateClientPort {
		_, src, _ := net.SplitHostPort(remote.String())
		fmt.Fprintf(&token, " src=%q", src)
	}
	if p.port.IsolateProtocol {
		token.WriteString(" protocol=socks5")
	}
	if p.port.IsolateDestAddr {
		fmt.Fprintf(&token, " host=%q", strings.ToLower(host))
	}
	if p.port.IsolateDestPort {
		fmt.Fprintf(&token, " port=%d", port)
	}
	return circuit.NewIsolationKey(circuit.IsolationSession).WithSessionToken(token.String())
}

func (p listenerPolicy) allowsHost(host string) bool {
	if onion.IsOnionAddress(host) {
		return !p.port.NoOnion
	}
	if p.port.OnionOnly {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return p.allowsIP(ip)
	}
	return !p.port.NoDNS
}

func (p listenerPolicy) allowsIP(ip net.IP) bool {
	if ip.To4() != nil {
		return !p.port.NoIPv4
	}
	return ip.To16() != nil && !p.port.NoIPv6
}

// SOCKS5 默认接受双栈。只有同时允许两种地址族时才有必要表达偏好。
func (p listenerPolicy) flags() cell.BeginFlags {
	var flags cell.BeginFlags
	if p.port.NoIPv4 {
		flags |= cell.BeginIPv4NotOK
	}
	if !p.port.NoIPv6 {
		flags |= cell.BeginIPv6OK
		if !p.port.NoIPv4 && p.port.PreferIPv6 {
			flags |= cell.BeginIPv6Preferred
		}
	}
	return flags
}

func (p listenerPolicy) automapIPv6() bool {
	// 自动映射的偏好独立于普通出口的偏好，返回前仍需验证地址族。
	return p.port.NoIPv4 || !p.port.NoIPv6 && p.port.PreferIPv6 || p.group != "" && !p.port.NoPreferIPv6Automap
}

// Start 首次启动可使用旧库的单地址配置。
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listenerPolicies != nil {
		return fmt.Errorf("SOCKS 已启动")
	}
	return s.replaceLocked(ctx, s.config.Endpoints, nil)
}

// ReplaceListeners 在同一网络实例内更新监听和目标策略。已登记的连接继续使用原入口。
func (s *Server) ReplaceListeners(ctx context.Context, ports []config.SocksEndpoint, target TargetPolicy) error {
	if len(ports) == 0 {
		return fmt.Errorf("缺少 SocksPort 配置")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceLocked(ctx, ports, &target)
}

// 新地址全部绑定成功后才切换接入策略。失败时只清理本次新增的监听。
func (s *Server) replaceLocked(ctx context.Context, ports []config.SocksEndpoint, target *TargetPolicy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.shutdown:
		return net.ErrClosed
	default:
	}
	var added, ordered []net.Listener
	defer func() {
		for _, l := range added {
			_ = l.Close()
		}
	}()
	next := make(map[net.Listener]listenerPolicy)
	// 显式地址优先占用对应的旧套接字，即使原先由 auto 分配。
	fixed := make(map[string]bool)
	for _, p := range ports {
		if !p.Auto {
			fixed[p.Address()] = true
		}
	}
	seq := s.nextListenerID
	bind := func(network, address string, port config.SocksEndpoint) error {
		if network == "" {
			network = "tcp"
		}
		var policy listenerPolicy
		if port.Enabled() {
			seq++
			policy = policyFor(port, seq)
		}
		for _, l := range s.listeners {
			if _, used := next[l]; used || l.Addr().Network() != network {
				continue
			}
			old := s.listenerPolicies[l]
			if port.Auto {
				if fixed[l.Addr().String()] || old.port != port {
					continue
				}
			} else if l.Addr().String() != address {
				continue
			}
			if network == "unix" && old.port.GroupWritable != port.GroupWritable && !s.config.UnixGroupWritable {
				return fmt.Errorf("修改已有套接字权限需先关闭该监听")
			}
			if old.port == port {
				policy = old
			}
			ordered = append(ordered, l)
			next[l] = policy
			return nil
		}
		if network == "unix" {
			if err := os.MkdirAll(filepath.Dir(address), 0700); err != nil {
				return err
			}
		}
		l, err := net.Listen(network, address)
		if err != nil {
			return fmt.Errorf("绑定 SOCKS 监听失败: %w", err)
		}
		added = append(added, l)
		if network == "unix" {
			mode := os.FileMode(0600)
			if port.GroupWritable || s.config.UnixGroupWritable {
				mode = 0660
			}
			if err := os.Chmod(address, mode); err != nil {
				return fmt.Errorf("设置 SOCKS 套接字权限失败: %w", err)
			}
		}
		ordered = append(ordered, l)
		next[l] = policy
		return nil
	}
	if len(ports) == 0 {
		if err := bind(s.config.Network, s.address, config.SocksEndpoint{}); err != nil {
			return err
		}
	}
	for _, p := range ports {
		if !p.Enabled() {
			if len(ports) == 1 {
				break
			}
			return fmt.Errorf("禁用的 SOCKS 端口不能与其他地址混用")
		}
		network := "tcp"
		if p.UnixPath != "" {
			network = "unix"
		}
		if err := bind(network, p.Address(), p); err != nil {
			return err
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.shutdown:
		return net.ErrClosed
	default:
	}
	if s.listenerPolicies == nil {
		context.AfterFunc(ctx, func() { _ = s.Shutdown(context.Background()) })
	}
	if target != nil {
		s.SetTargetPolicy(*target)
	}
	for _, l := range s.listeners {
		if _, keep := next[l]; !keep {
			_ = l.Close()
		}
	}
	s.listeners, s.listenerPolicies, s.nextListenerID = ordered, next, seq
	if len(ordered) > 0 {
		select {
		case <-s.listenerReady:
		default:
			close(s.listenerReady)
		}
	}
	for _, l := range added {
		go s.acceptLoop(ctx, l)
	}
	added = nil
	return nil
}

// BoundAddrs 返回监听器的实际地址，顺序与配置一致。
func (s *Server) BoundAddrs() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	var addrs []net.Addr
	for _, l := range s.listeners {
		addrs = append(addrs, l.Addr())
	}
	return addrs
}
