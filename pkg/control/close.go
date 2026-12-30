package control

import (
	"strconv"
	"strings"
)

type circuitCloser interface {
	CloseControlCircuit(id uint32, ifUnused bool) bool
}

func (s *Server) handleCloseCircuit(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if len(args) == 0 {
		conn.writeReply(512, "Bad arguments to CLOSECIRCUIT: Need at least 1 argument(s)")
		return
	}
	ifUnused := false
	for _, flag := range args[1:] {
		if strings.EqualFold(flag, "IfUnused") {
			ifUnused = true
		}
	}
	id, err := strconv.ParseUint(args[0], 10, 32)
	closer, ok := s.clientGetter.(circuitCloser)
	if err != nil || id == 0 || !ok || !closer.CloseControlCircuit(uint32(id), ifUnused) {
		conn.writeReply(552, "Unknown circuit")
		return
	}
	conn.writeReply(250, "OK")
}

// 控制命令使用进程级流编号，不能拿电路内部的流号直接关闭连接。
type streamCloser interface {
	CloseControlStream(id uint32, reason byte) bool
}

func (s *Server) handleCloseStream(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	if len(args) < 2 {
		conn.writeReply(512, "Bad arguments to CLOSESTREAM: Need at least 2 argument(s)")
		return
	}
	id, idErr := strconv.ParseUint(args[0], 10, 32)
	reason, reasonErr := strconv.ParseUint(args[1], 10, 8)
	closer, ok := s.clientGetter.(streamCloser)
	switch {
	case idErr != nil || id == 0 || !ok:
		conn.writeReply(552, "Unknown stream")
	case reasonErr != nil:
		conn.writeReply(552, "Unknown reason")
	case !closer.CloseControlStream(uint32(id), byte(reason)):
		conn.writeReply(552, "Unknown stream")
	default:
		conn.writeReply(250, "OK")
	}
}
