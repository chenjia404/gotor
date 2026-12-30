package socks

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/opd-ai/go-tor/pkg/logger"
)

// TargetPolicy 用一份快照检查映射后的连接目标，供 SOCKS 和 HTTP CONNECT 共用。
type TargetPolicy struct {
	SafeSocks      bool
	TestSocks      bool
	RejectInternal bool
}

// SetTargetPolicy 只影响之后的连接请求，不停止已有连接和监听器。
func (s *Server) SetTargetPolicy(p TargetPolicy) {
	s.targetPolicy.Store(&p)
}

func (s *Server) CheckTarget(host string) error {
	if policy := s.targetPolicy.Load(); policy != nil {
		return policy.Check(host, s.logger)
	}
	if s.config == nil {
		return nil
	}
	return (TargetPolicy{SafeSocks: s.config.SafeSocks, TestSocks: s.config.TestSocks, RejectInternal: s.config.RejectInternal}).Check(host, s.logger)
}

func (p TargetPolicy) Check(host string, log *logger.Logger) error {
	if !p.TestSocks && !p.SafeSocks && !p.RejectInternal {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if addr, err := netip.ParseAddr(name); err == nil {
		if p.TestSocks && log != nil {
			log.Info("TestSocks 检测到 IP 字面量")
		}
		if p.SafeSocks {
			return fmt.Errorf("SafeSocks 拒绝 IP 字面量")
		}
		if p.RejectInternal && isInternalIP(net.IP(addr.Unmap().AsSlice())) {
			return fmt.Errorf("ClientRejectInternalAddresses 拒绝内网地址")
		}
	} else if p.RejectInternal && (name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local")) {
		return fmt.Errorf("ClientRejectInternalAddresses 拒绝本地主机名")
	}
	return nil
}
