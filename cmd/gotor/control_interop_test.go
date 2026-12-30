package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
)

// 从二进制入口验证控制器与代理共用一个客户端，退出时不能残留进程或 PID 文件。
func TestGotorControllerLifecycle(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "gotor.exe")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("构建 gotor 失败 %v %s", err, out)
	}
	for _, signal := range []string{"SHUTDOWN", "HALT"} {
		t.Run(signal, func(t *testing.T) {
			testControllerLifecycle(t, exe, signal)
		})
	}
}

func testControllerLifecycle(t *testing.T, exe, signal string) {
	dir := t.TempDir()
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	socks, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	cfg := fmt.Sprintf("DisableNetwork 1\nClientOnly 1\nDataDirectory data\nPidFile pid\nControlPort %s\nSocksPort %s\nAutomapHostsOnResolve 1\n", control.Addr(), socks.Addr())
	if err := os.WriteFile(filepath.Join(dir, "torrc"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-f", "torrc")
	cmd.Dir = dir
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	_ = control.Close()
	_ = socks.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	defer func() {
		cancel()
		<-done
		if t.Failed() {
			t.Log(logs.String())
		}
	}()
	dial := func(address string) net.Conn {
		t.Helper()
		for {
			conn, err := net.DialTimeout("tcp4", address, 500*time.Millisecond)
			if err == nil {
				t.Cleanup(func() { _ = conn.Close() })
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			select {
			case <-done:
				t.Fatalf("监听启动失败 %v %v", err, waitErr)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	ctrl := bine.NewConn(textproto.NewConn(dial(control.Addr().String())))
	if err := ctrl.Authenticate(""); err != nil {
		t.Fatal(err)
	}
	conn := dial(socks.Addr().String())
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var hello [2]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil || hello != [2]byte{5, 0} {
		t.Fatal(hello, err)
	}
	const host = "check.onion"
	req := append([]byte{5, 0xf0, 0, 3, byte(len(host))}, host...)
	if _, err := conn.Write(append(req, 0, 0)); err != nil {
		t.Fatal(err)
	}
	res, err := io.ReadAll(conn)
	if err != nil || len(res) != 10 || res[1] != 0 || res[3] != 1 {
		t.Fatalf("解析失败 %x %v", res, err)
	}
	addr := net.IP(res[4:8]).String()
	records, err := ctrl.GetInfo("address-mappings/cache")
	if err != nil || len(records) != 1 || records[0].Val != addr+" "+host+" NEVER" {
		t.Fatalf("缓存不一致 %v %v", records, err)
	}
	if _, err := ctrl.MapAddresses(&bine.KeyVal{Key: addr, Val: addr}); err != nil {
		t.Fatal(err)
	}
	records, err = ctrl.GetInfo("address-mappings/all")
	if err != nil || len(records) != 1 || records[0].Val != "" {
		t.Fatal(records, err)
	}
	pid := filepath.Join(dir, "pid")
	if _, err := os.Stat(pid); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Signal(signal); err != nil {
		t.Fatal(err)
	}
	<-done
	if waitErr != nil || ctx.Err() != nil {
		t.Fatalf("进程未正常退出 %v %v", waitErr, ctx.Err())
	}
	if _, err := os.Stat(pid); !os.IsNotExist(err) {
		t.Fatalf("PID 文件未清理 %v", err)
	}
}
