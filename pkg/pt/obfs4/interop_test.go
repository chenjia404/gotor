package obfs4

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 仅用本机回环和临时身份验证官方插件的双向字节流，不访问公共网桥。
func TestLyrebirdLoopback(t *testing.T) {
	exe := os.Getenv("GOTOR_TEST_LYREBIRD")
	if exe == "" {
		t.Skip("设置 GOTOR_TEST_LYREBIRD 可启用官方插件互操作测试")
	}
	exe, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	_ = target.SetDeadline(deadline)

	cmd := exec.CommandContext(ctx, exe) // #nosec G204 -- 由测试环境指定本地插件
	cmd.Dir = t.TempDir()
	for _, entry := range os.Environ() {
		if len(entry) < 7 || !strings.EqualFold(entry[:7], "TOR_PT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env,
		"TOR_PT_MANAGED_TRANSPORT_VER=1",
		"TOR_PT_STATE_LOCATION="+cmd.Dir,
		"TOR_PT_SERVER_TRANSPORTS=obfs4",
		"TOR_PT_SERVER_BINDADDR=obfs4-127.0.0.1:0",
		"TOR_PT_ORPORT="+target.Addr().String(),
	)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()
	var addr, cert string
	var ready bool
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "SMETHODS DONE" {
			ready = true
			break
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "SMETHOD" && fields[1] == "obfs4" {
			addr = fields[2]
			for _, arg := range strings.Split(strings.TrimPrefix(fields[3], "ARGS:"), ",") {
				if value, ok := strings.CutPrefix(arg, "cert="); ok {
					cert = value
				}
			}
		}
	}
	endpoint, err := netip.ParseAddrPort(addr)
	if !ready || err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || cert == "" {
		t.Fatal("Lyrebird 未提供可用的本机 obfs4 服务")
	}
	client, err := NewClient(ClientConfig{BinaryPath: exe, StateDir: t.TempDir(), Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := client.Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	peer, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	var buf [4]byte
	if _, err := io.ReadFull(peer, buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("上行数据不一致: %v", err)
	}
	if _, err := io.WriteString(peer, "pong"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "pong" {
		t.Fatalf("下行数据不一致: %v", err)
	}
}
