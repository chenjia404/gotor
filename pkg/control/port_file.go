package control

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	"github.com/opd-ai/go-tor/internal/privatefile"
)

// SetPortFile 指定控制器读取监听地址的文件，须在启动前调用。
func (s *Server) SetPortFile(path string) {
	s.portFile = path
}

// BoundAddr 返回内核分配的实际地址，监听前返回 nil。
func (s *Server) BoundAddr() net.Addr {
	s.connsMu.RLock()
	defer s.connsMu.RUnlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func portFileContents(addr net.Addr) string {
	prefix := "PORT="
	if addr.Network() == "unix" {
		prefix = "UNIX_PORT="
	}
	newline := "\n"
	if runtime.GOOS == "windows" {
		newline = "\r\n"
	}
	return prefix + addr.String() + newline
}

func (s *Server) writePortFile(addr net.Addr) error {
	path := s.portFile
	if path == "" {
		return nil
	}
	if strings.ContainsAny(addr.String(), "\r\n") {
		return fmt.Errorf("控制端口地址不能包含换行")
	}
	// bine 预先创建空文件。允许重启后更新旧端口记录，拒绝覆盖私钥或其他文件。
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if !info.Mode().IsRegular() || info.Size() > 4096 {
			return fmt.Errorf("无效的控制端口文件")
		}
		if info.Size() != 0 {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			line := strings.TrimSpace(string(data))
			if strings.ContainsAny(line, "\r\n") || (!strings.HasPrefix(line, "PORT=") && !strings.HasPrefix(line, "UNIX_PORT=")) {
				return fmt.Errorf("拒绝覆盖非控制端口文件")
			}
		}
		err = privatefile.Replace(path, []byte(portFileContents(addr)))
	case errors.Is(err, os.ErrNotExist):
		err = privatefile.Create(path, []byte(portFileContents(addr)))
	}
	if err != nil {
		return err
	}
	s.portFileInfo, err = os.Lstat(path)
	return err
}

func (s *Server) removePortFile() {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.portFileInfo == nil || s.listener == nil {
		return
	}
	// 控制器可能已经删除、重新创建或更新该路径，不能误删其他进程的记录。
	info, err := os.Lstat(s.portFile)
	if err != nil || !os.SameFile(info, s.portFileInfo) || info.Size() != s.portFileInfo.Size() {
		return
	}
	data, err := os.ReadFile(s.portFile)
	if err == nil && string(data) == portFileContents(s.listener.Addr()) {
		if err := os.Remove(s.portFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logger.Warn("清理控制端口文件失败", "error", err)
		}
	}
}
