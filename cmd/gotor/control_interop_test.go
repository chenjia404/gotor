package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/cretz/bine/tor"
	"github.com/opd-ai/go-tor/internal/privatefile"
)

// 从二进制入口验证控制器与代理共用一个客户端，退出时不能残留进程或 PID 文件。
func TestGotorControllerLifecycle(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "gotor.exe")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("构建 gotor 失败 %v %s", err, out)
	}
	t.Run("AutoPort", func(t *testing.T) {
		testControllerDiscovery(t, exe)
	})
	t.Run("EphemeralOnion", func(t *testing.T) {
		testControllerOnions(t, exe)
	})
	t.Run("StaticOptions", func(t *testing.T) { testStaticServiceOptions(t, exe) })
	t.Run("MixedCase", func(t *testing.T) { testMixedTorrc(t, exe) })
	t.Run("SocksFamilies", func(t *testing.T) { testSocksFamilies(t, exe, false) })
	if official := os.Getenv("GOTOR_TEST_TOR"); official != "" {
		t.Run("OfficialSocksFamilies", func(t *testing.T) { testSocksFamilies(t, official, true) })
		t.Run("OfficialMixedCase", func(t *testing.T) { testMixedTorrc(t, official) })
		t.Run("OfficialStaticOptions", func(t *testing.T) { testStaticServiceOptions(t, official) })
		t.Run("OfficialAutoPort", func(t *testing.T) {
			testControllerDiscovery(t, official)
		})
	}
	for _, signal := range []string{"SHUTDOWN", "HALT"} {
		t.Run(signal, func(t *testing.T) {
			testControllerLifecycle(t, exe, signal)
		})
	}
	t.Run("离线身份", func(t *testing.T) {
		dir := t.TempDir()
		conf := "DisableNetwork 1\nDataDirectory data\nSocksPort 0\nControlPort 0\nHiddenServiceDir hs\nHiddenServicePort 80 127.0.0.1:1\nHiddenServicePort 443 127.0.0.1:2\n"
		if err := os.WriteFile(filepath.Join(dir, "torrc"), []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		command := func(args ...string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, exe, append([]string{"-f", "torrc"}, args...)...)
			cmd.Dir = dir
			return cmd
		}
		hsDir := filepath.Join(dir, "hs")
		if out, err := command("--verify-config").CombinedOutput(); err != nil {
			t.Fatalf("验证配置失败 %v %s", err, out)
		}
		if _, err := os.Stat(hsDir); !os.IsNotExist(err) {
			t.Fatal("验证配置不应创建洋葱服务目录")
		}
		hostname := filepath.Join(hsDir, "hostname")
		secret := filepath.Join(hsDir, "hs_ed25519_secret_key")
		func() {
			run, stop := context.WithCancel(ctx)
			defer stop()
			cmd := exec.CommandContext(run, exe, "-f", "torrc")
			cmd.Dir = dir
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			for {
				if host, err := os.ReadFile(hostname); err == nil && len(bytes.TrimSpace(host)) == 62 {
					stop()
					<-done
					return
				}
				select {
				case err := <-done:
					t.Fatalf("未能离线生成地址 %v", err)
				case <-time.After(25 * time.Millisecond):
				}
			}
		}()
		key, err := os.ReadFile(secret)
		if err != nil || len(key) != 96 {
			t.Fatal("离线创建的服务私钥无效")
		}
		if err := os.WriteFile(hostname, []byte("invalid\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := command().CombinedOutput(); err == nil || ctx.Err() != nil || !bytes.Contains(out, []byte("hostname")) {
			t.Fatalf("地址冲突时应终止启动 %v %s", err, out)
		}
		if current, err := os.ReadFile(secret); err != nil || !bytes.Equal(key, current) {
			t.Fatal("启动失败时原身份被改写")
		}
	})
}

func testMixedTorrc(t *testing.T, exe string) {
	dir := t.TempDir()
	conf := "dISablenetWork 1 # \"注释\nsocksPORT 0\nControlport 0\ndatadirectory \"test # Dir\"\ncLiEnTReJeCtINTERNALAdDRESSES 0#注释\nsaFEsocks 1 #注释\n"
	if err := os.WriteFile(filepath.Join(dir, "torrc"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-f", "torrc", "--testSOCKS", "1", "--dump-config", "short")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("导出配置失败", err)
	}
	lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	for _, want := range []string{"DisableNetwork 1", "ClientRejectInternalAddresses 0", "SafeSocks 1", "TestSocks 1", "DataDirectory \"test # Dir\"", "SocksPort 0"} {
		if !slices.Contains(lines, want) {
			t.Error("导出配置缺少", want)
		}
	}
}

// 直接使用外部控制器的启动流程，不预留端口，不代生成控制口文件。
func testControllerDiscovery(t *testing.T, exe string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "controller data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	proc, err := tor.Start(ctx, &tor.StartConf{ExePath: exe, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if proc.Process != nil {
			_ = proc.Close()
		}
	}()
	files, err := filepath.Glob(filepath.Join(dir, "control-port-*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("控制端口文件数量不符 %d %v", len(files), err)
	}
	data, err := os.ReadFile(files[0])
	addr := fmt.Sprintf("127.0.0.1:%d", proc.ControlPort)
	if err != nil || proc.ControlPort == 0 || strings.TrimSpace(string(data)) != "PORT="+addr {
		t.Fatalf("控制端口文件与实际连接不一致 %v", err)
	}
	if exe != os.Getenv("GOTOR_TEST_TOR") {
		if err := privatefile.Check(files[0]); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := proc.Control.GetConf("ControlPort", "SocksPort", "DisableNetwork")
	if err != nil || len(cfg) != 3 || cfg[0].Val != "auto" || cfg[1].Val != "auto" || cfg[2].Val != "1" {
		t.Fatalf("控制器配置回读失败 %v %v", cfg, err)
	}
	info, err := proc.Control.GetInfo("net/listeners/control", "net/listeners/socks", "status/bootstrap-phase", "status/circuit-established")
	if err != nil || len(info) != 4 || info[0].Val != addr || info[1].Val != "" ||
		!strings.Contains(info[2].Val, "PROGRESS=0 TAG=starting") || info[3].Val != "0" {
		t.Fatalf("离线控制状态不匹配 %v %v", info, err)
	}
	const unknown = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	checkControllerConfig(t, proc.Control)
	checkControllerChanges(t, proc.Control, addr)
	for _, cmd := range []string{"USEFEATURE", "USEFEATURE extended_events VERBOSE_NAMES", "SETEVENTS HS_DESC EXTENDED", "SETEVENTS"} {
		if _, err := proc.Control.SendRequest("%s", cmd); err != nil {
			t.Fatalf("协议特性协商失败 %s %v", cmd, err)
		}
	}
	if _, err := proc.Control.SendRequest("USEFEATURE VERBOSE_NAMES UNKNOWN"); err == nil || !strings.HasPrefix(err.Error(), "552") {
		t.Fatal("未拒绝未知特性")
	}
	caps, err := proc.Control.GetInfo("features/names", "signal/names", "process/pid", "process/uid", "process/user", "process/descriptor-limit", "info/names")
	if err != nil || len(caps) != 7 || caps[0].Val != "VERBOSE_NAMES EXTENDED_EVENTS" || !strings.Contains(caps[1].Val, "NEWNYM") {
		t.Fatal("控制器能力查询失败", err)
	}
	if pid, err := strconv.Atoi(caps[2].Val); err != nil || pid <= 0 || pid == os.Getpid() {
		t.Fatal("未返回受控进程编号")
	}
	if _, err := strconv.Atoi(caps[3].Val); err != nil {
		t.Fatal("用户编号格式错误")
	}
	if limit, err := strconv.ParseInt(caps[5].Val, 10, 64); err != nil || limit < -1 || limit == 0 {
		t.Fatal("描述符上限格式错误")
	}
	for _, key := range []string{"process/pid", "features/names", "onions/current", "onions/detached", "events/names"} {
		if !strings.Contains("\n"+caps[6].Val, "\n"+key+" ") {
			t.Fatal("多行信息索引缺少键或说明", key)
		}
	}
	info, err = proc.Control.GetInfo("ns/all", "md/all", "ns/id/"+unknown, "ns/name/Unknown")
	if err != nil || len(info) != 4 {
		t.Fatalf("离线目录查询失败 %v", err)
	}
	for _, item := range info {
		if item.Val != "" {
			t.Fatal("全新离线目录应为空")
		}
	}
	for key, code := range map[string]string{"md/id/" + unknown: "552", "md/name/Unknown": "552", "dir/status-vote/current/consensus-microdesc": "551"} {
		if _, err := proc.Control.GetInfo(key); err == nil || !strings.HasPrefix(err.Error(), code) {
			t.Fatalf("缺失目录文档 %s 应答有误 %v", key, err)
		}
	}
	for _, cmd := range []string{"TAKEOWNERSHIP", "DROPOWNERSHIP", "DROPOWNERSHIP"} {
		if _, err := proc.Control.SendRequest("%s", cmd); err != nil {
			t.Fatal(err)
		}
	}
	if err := proc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Fatal("正常退出后残留控制端口文件")
	}
}

func testControllerLifecycle(t *testing.T, exe, signal string) {
	dir := t.TempDir()
	var round atomic.Int32
	requests := [2]chan context.Context{make(chan context.Context, 1), make(chan context.Context, 1)}
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 同轮可能并发请求多个目录文档，只跟踪首个请求的取消信号。
		select {
		case requests[round.Load()] <- r.Context():
		default:
		}
		<-r.Context().Done()
	}))
	defer directory.Close()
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
	cfg := fmt.Sprintf("DisableNetwork 1\nClientOnly 1\nDataDirectory data\nPidFile pid\nControlPort %s\nSocksPort %s NoPreferIPv6Automap\nAutomapHostsOnResolve 1\n", control.Addr(), socks.Addr())
	cfg += "UseDefaultFallbackDirs 0\nFallbackDir " + directory.URL + "\n"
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
	for i := 0; i < 2; i++ {
		round.Store(int32(i))
		if err := ctrl.SetConf(bine.KeyVals("DisableNetwork", "0")...); err != nil {
			t.Fatal(err)
		}
		var request context.Context
		select {
		case request = <-requests[i]:
		case <-time.After(4 * time.Second):
			t.Fatal("启用网络后未请求本机目录")
		}
		info, err := ctrl.GetInfo("status/bootstrap-phase", "net/listeners/socks", "status/circuit-established")
		if err != nil || len(info) != 3 || !strings.Contains(info[0].Val, "TAG=requesting_status") || info[1].Val != socks.Addr().String() || info[2].Val != "0" {
			t.Fatalf("请求共识时的控制状态错误 %v %v", info, err)
		}
		if i == 1 {
			break
		}
		if err := ctrl.SetConf(bine.KeyVals("DisableNetwork", "1")...); err != nil {
			t.Fatal(err)
		}
		select {
		case <-request.Done():
		case <-time.After(4 * time.Second):
			t.Fatal("禁用网络后未取消目录请求")
		}
		check, err := net.Listen("tcp4", socks.Addr().String())
		if err != nil {
			t.Fatal("禁用网络后 SOCKS 端口仍被占用", err)
		}
		_ = check.Close()
		info, err = ctrl.GetInfo("status/bootstrap-phase", "net/listeners/socks")
		if err != nil || len(info) != 2 || !strings.Contains(info[0].Val, "PROGRESS=0") || info[1].Val != "" {
			t.Fatalf("关闭网络后残留状态 %v %v", info, err)
		}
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
