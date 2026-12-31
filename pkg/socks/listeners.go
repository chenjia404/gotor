package socks

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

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
	_, err := netip.ParseAddr(host)
	return !p.port.NoDNS || err == nil
}

// 先绑定整组，再开始接收连接。失败时同步释放本次已绑定的所有端口。
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.listeners) != 0 {
		return fmt.Errorf("SOCKS 已启动")
	}
	listeners := make([]net.Listener, 0, max(1, len(s.config.Endpoints)))
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	var policies []listenerPolicy
	bind := func(network, address string, groupWritable bool, p listenerPolicy) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.shutdown:
			return net.ErrClosed
		default:
		}
		if network == "" {
			network = "tcp"
		}
		if network == "unix" {
			if err := os.MkdirAll(filepath.Dir(address), 0700); err != nil {
				return err
			}
			// 已有的文件或正在监听的套接字都不属于本次启动，交给系统拒绝绑定。
		}
		l, err := net.Listen(network, address)
		if err != nil {
			return fmt.Errorf("绑定 SOCKS 监听失败: %w", err)
		}
		listeners = append(listeners, l)
		if network == "unix" {
			mode := os.FileMode(0600)
			if groupWritable {
				mode = 0660
			}
			if err := os.Chmod(address, mode); err != nil {
				return fmt.Errorf("设置 SOCKS 套接字权限失败: %w", err)
			}
		}
		policies = append(policies, p)
		return nil
	}
	if len(s.config.Endpoints) == 0 {
		if err := bind(s.config.Network, s.address, s.config.UnixGroupWritable, listenerPolicy{}); err != nil {
			return err
		}
	} else {
		for i, p := range s.config.Endpoints {
			if !p.Enabled() {
				return fmt.Errorf("不能监听已禁用的 SOCKS 端口")
			}
			network := "tcp"
			if p.UnixPath != "" {
				network = "unix"
			}
			if err := bind(network, p.Address(), p.GroupWritable || s.config.UnixGroupWritable, policyFor(p, i)); err != nil {
				return err
			}
		}
	}
	s.listeners = listeners
	listeners = nil
	close(s.listenerReady)
	for i, l := range s.listeners {
		go s.acceptLoop(ctx, l, policies[i])
	}
	context.AfterFunc(ctx, func() { _ = s.Shutdown(context.Background()) })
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
