package control

import (
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/logger"
)

func TestControllerOwnership(t *testing.T) {
	file := filepath.Join(t.TempDir(), "port")
	s := NewTorServer("127.0.0.1:0", nil, AuthOptions{}, logger.NewDefault())
	s.SetPortFile(file)
	shutdown := make(chan struct{}, 2)
	s.SetShutdownHandler(func() { shutdown <- struct{}{} })
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	dial := func() *textproto.Conn {
		c, err := net.DialTimeout("tcp", s.BoundAddr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return textproto.NewConn(c)
	}
	check := func(c *textproto.Conn, cmd string, want int) {
		t.Helper()
		if err := c.PrintfLine("%s", cmd); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.ReadResponse(want); err != nil {
			t.Fatal(err)
		}
	}
	a, b := dial(), dial()
	defer a.Close()
	defer b.Close()
	check(a, "TAKEOWNERSHIP", 514)
	check(a, "CLOSESTREAM 1 6", 514)
	check(a, "CLOSECIRCUIT 1", 514)
	for _, c := range []*textproto.Conn{a, b} {
		check(c, "AUTHENTICATE", 250)
		check(c, "TAKEOWNERSHIP", 250)
	}
	check(a, "DROPOWNERSHIP", 250)
	check(a, "QUIT", 250)
	_ = a.Close()
	check(b, "TAKEOWNERSHIP extra", 512)
	select {
	case <-shutdown:
		t.Fatal("放弃所有权后仍触发了关闭")
	default:
	}
	_ = b.Close()
	select {
	case <-shutdown:
	case <-time.After(3 * time.Second):
		t.Fatal("所有者断开未触发关闭")
	}
	if err := os.WriteFile(file, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "other" {
		t.Fatal("不应删除已被改写的文件")
	}
}

func TestControllerPortFileCollision(t *testing.T) {
	file := filepath.Join(t.TempDir(), "port")
	if err := os.WriteFile(file, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewTorServer("127.0.0.1:0", nil, AuthOptions{}, logger.NewDefault())
	s.SetPortFile(file)
	defer s.Stop()
	if err := s.Start(); err == nil {
		t.Fatal("端口文件路径冲突时应拒绝启动")
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "other" {
		t.Fatal("不应覆盖现有文件")
	}
}
