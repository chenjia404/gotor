package socks

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/onion"
	"github.com/opd-ai/go-tor/pkg/stream"
)

// Dial 经 Tor 打开 host:port。成功返回时已收到 RELAY_CONNECTED。
// HTTPTunnelPort 与 SOCKS CONNECT 共用。禁止本机 DNS。
func (s *Server) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if s == nil {
		return nil, fmt.Errorf("socks server is nil")
	}
	if port < 1 {
		return nil, fmt.Errorf("invalid port")
	}
	if onion.IsOnionAddress(host) {
		return s.dialOnion(ctx, host, port)
	}
	return s.dialExit(ctx, host, port)
}

func (s *Server) dialOnion(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if s.onionClient == nil || s.circuitMgr == nil {
		return nil, fmt.Errorf("onion client not configured")
	}
	addr, err := onion.ParseAddress(host)
	if err != nil {
		return nil, fmt.Errorf("invalid onion address: %w", err)
	}
	s.mu.Lock()
	session := s.onionSession
	s.mu.Unlock()
	client := s.onionClient
	if session != nil {
		client, err = session(ctx)
		if err != nil {
			return nil, err
		}
	}
	circuitID, err := client.ConnectToOnionService(ctx, addr)
	if err != nil {
		if session != nil {
			client.ReleaseSessionCircuits(0)
		}
		return nil, err
	}
	if session != nil {
		client.ReleaseSessionCircuits(circuitID)
	}
	circ, err := s.circuitMgr.GetCircuit(circuitID)
	if err != nil {
		return nil, fmt.Errorf("rendezvous circuit %d: %w", circuitID, err)
	}
	// 会合电路已选定服务，BEGIN 只发送冒号和端口，不携带洋葱地址。
	// 本次拨号独占会合电路，端口拒绝或应用关闭后都不再复用。
	release := func() { _ = s.circuitMgr.CloseCircuit(circuitID) }
	sc, err := circuit.OpenStreamConn(ctx, circ, "", port, release)
	if err != nil {
		release()
		return nil, fmt.Errorf("RELAY_BEGIN to onion: %w", err)
	}
	s.trackDialStream(sc, circ.ID, host, port)
	return sc, nil
}

func (s *Server) dialExit(ctx context.Context, host string, port uint16) (net.Conn, error) {
	s.mu.Lock()
	circuitPool := s.circuitPool
	circuitForExit := s.circuitForExit
	s.mu.Unlock()
	if circuitPool == nil {
		return nil, fmt.Errorf("no circuit pool available")
	}
	timeoutCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	destIP := net.ParseIP(host)
	allowExit := func(c *circuit.Circuit) bool {
		return c.AllowsExit(destIP, int(port))
	}
	circ, err := circuitPool.GetIf(timeoutCtx, nil, allowExit)
	if err != nil {
		return nil, err
	}
	circ, err = replaceIfExitRejected(timeoutCtx, circ, destIP, int(port), circuitPool, circuitForExit, nil)
	if err != nil {
		return nil, err
	}
	sc, err := circuit.OpenStreamConn(timeoutCtx, circ, host, port, func() {
		circuitPool.Put(circ)
	})
	if err != nil {
		circuitPool.Put(circ)
		return nil, err
	}
	s.trackDialStream(sc, circ.ID, host, port)
	return sc, nil
}

// trackDialStream 把 HTTP CONNECT / Dial 成功的流登记进 streamMgr，供 GETINFO stream-status。
func (s *Server) trackDialStream(sc *circuit.StreamConn, circuitID uint32, host string, port uint16) {
	if s == nil || sc == nil || s.streamMgr == nil {
		return
	}
	sid := sc.StreamID()
	if sid == 0 {
		return
	}
	strm, err := s.streamMgr.CreateStreamWithID(sid, circuitID, host, port)
	if err != nil {
		s.logger.Debug("stream-status 未登记 Dial 流", "error", err)
		return
	}
	strm.SetState(stream.StateConnected)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	sc.AfterClose(func() {
		_ = s.streamMgr.RemoveStream(circuitID, sid)
		s.publishClosed(strm, target)
	})
	s.streamMgr.BindControl(strm, func() { _ = sc.Close() })
	s.publishStream(strm.ControlID, circuitID, "SUCCEEDED", target)
}

// ListStreamSnapshots 返回 SOCKS / HTTP CONNECT 当前未关闭的流。
func (s *Server) ListStreamSnapshots() []stream.StreamSnapshot {
	if s == nil || s.streamMgr == nil {
		return nil
	}
	return s.streamMgr.ControlledSnapshots()
}

// CloseControlStream 关闭具体连接，不影响同一电路中的其他流。
func (s *Server) CloseControlStream(id uint32, reason byte) bool {
	return s != nil && s.streamMgr != nil && s.streamMgr.CloseByControlID(id, reason)
}

func (s *Server) publishClosed(strm *stream.Stream, target string) {
	if reason, ok := strm.ControlCloseReason(); ok {
		s.mu.Lock()
		p, supports := s.eventPub.(interface {
			PublishStreamClosed(uint32, uint32, string, byte)
		})
		s.mu.Unlock()
		if supports {
			p.PublishStreamClosed(strm.ControlID, strm.CircuitID, target, reason)
			return
		}
	}
	s.publishStream(strm.ControlID, strm.CircuitID, "CLOSED", target)
}
