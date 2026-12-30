package main

import (
	"context"
	"net"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/cretz/bine/tor"
)

// 只在全新目录的 DisableNetwork 模式下交换临时身份，不发布任何服务。
func testControllerOnions(t *testing.T, exe string) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	launch := func(binary string) *tor.Tor {
		t.Helper()
		p, err := tor.Start(ctx, &tor.StartConf{ExePath: binary, DataDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		conf, err := p.Control.GetConf("DisableNetwork")
		if err != nil || len(conf) != 1 || conf[0].Val != "1" {
			_ = p.Close()
			t.Fatal("临时服务测试必须保持离线")
		}
		return p
	}
	closeProcess := func(p *tor.Tor) {
		if err := p.Close(); err != nil {
			t.Errorf("关闭控制器失败 %v", err)
		}
	}
	local := launch(exe)
	defer closeProcess(local)
	owner := local.Control
	other := func() *bine.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(local.ControlPort)), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		ctrl := bine.NewConn(textproto.NewConn(conn))
		if _, err := ctrl.SendRequest("ADD_ONION NEW:BEST Port=80"); err == nil || !strings.HasPrefix(err.Error(), "514") {
			t.Fatal("未认证控制连接可创建服务")
		}
		if err := ctrl.Authenticate(""); err != nil {
			t.Fatal(err)
		}
		return ctrl
	}
	add := func(ctrl *bine.Conn, key bine.Key, flags ...string) *bine.AddOnionResponse {
		t.Helper()
		resp, err := ctrl.AddOnion(&bine.AddOnionRequest{Key: key, Flags: flags, Ports: bine.KeyVals("80", "127.0.0.1:1", "443", "8080")})
		if err != nil || len(resp.ServiceID) != 56 {
			t.Fatal("创建临时服务失败")
		}
		return resp
	}
	check := func(ctrl *bine.Conn, current, detached string) {
		t.Helper()
		info, err := ctrl.GetInfo("onions/current", "onions/detached")
		if err != nil || len(info) != 2 || strings.TrimSpace(info[0].Val) != current || strings.TrimSpace(info[1].Val) != detached {
			t.Fatal("临时服务查询与所属控制连接不符")
		}
	}
	check(owner, "", "")
	for line, code := range map[string]string{
		"ADD_ONION NEW:BEST Port=0": "512", "ADD_ONION NEW:BEST Flags=NonAnonymous Port=80": "512",
		"ADD_ONION NEW:BEST Flags=DiscardPK": "512", "ADD_ONION ED25519-V3:BAD Port=80": "512",
		"ADD_ONION NEW:RSA1024 Port=80": "513", "DEL_ONION invalid": "512",
	} {
		if _, err := owner.SendRequest("%s", line); err == nil || !strings.HasPrefix(err.Error(), code) {
			t.Fatal("未按协议拒绝无效请求", line)
		}
	}
	ctrl := other()
	key := bine.GenKey(bine.KeyAlgoBest)
	a := add(ctrl, key)
	if a.Key == nil || a.Key.Type() != bine.KeyTypeED25519V3 {
		t.Fatal("缺少新生成的 v3 密钥")
	}
	check(owner, "", "")
	check(ctrl, a.ServiceID, "")
	if err := owner.DelOnion(a.ServiceID); err == nil || !strings.HasPrefix(err.Error(), "552") {
		t.Fatal("允许越权删除服务")
	}
	if _, err := owner.AddOnion(&bine.AddOnionRequest{Key: a.Key, Ports: bine.KeyVals("80", "1")}); err == nil || !strings.HasPrefix(err.Error(), "550") {
		t.Fatal("未阻止重复注册")
	}
	b := add(ctrl, key, "Detach", "DiscardPK")
	if b.Key != nil {
		t.Fatal("DiscardPK 返回了密钥")
	}
	check(ctrl, a.ServiceID, b.ServiceID)
	check(owner, "", b.ServiceID)
	_ = ctrl.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		reloaded, err := owner.AddOnion(&bine.AddOnionRequest{Key: a.Key, Ports: bine.KeyVals("80", "1")})
		if err == nil {
			if reloaded.Key != nil || reloaded.ServiceID != a.ServiceID {
				t.Fatal("重新导入身份不一致或回显了密钥")
			}
			break
		}
		if time.Now().After(deadline) || !strings.HasPrefix(err.Error(), "550") {
			t.Fatal("控制连接关闭后仍保留未分离服务")
		}
		time.Sleep(10 * time.Millisecond)
	}
	check(owner, a.ServiceID, b.ServiceID)
	if err := owner.DelOnion(b.ServiceID); err != nil {
		t.Fatal("分离服务不能由其他连接删除")
	}
	if err := owner.DelOnion(a.ServiceID); err != nil {
		t.Fatal("服务删除失败")
	}
	check(owner, "", "")
	svc, err := local.Listen(ctx, &tor.ListenConf{Version3: true, NoWait: true, RemotePorts: []int{80, 443}, MaxStreams: 4, MaxStreamsCloseCircuit: true})
	if err != nil {
		t.Fatal("bine Listen 离线注册失败")
	}
	check(owner, svc.ID, "")
	if err := svc.Close(); err != nil {
		t.Fatal("bine 服务关闭失败")
	}
	check(owner, "", "")
	if official := os.Getenv("GOTOR_TEST_TOR"); official != "" {
		ref := launch(official)
		defer closeProcess(ref)
		imported := add(ref.Control, a.Key)
		if imported.Key != nil || imported.ServiceID != a.ServiceID {
			t.Fatal("官方程序未识别 gotor 身份")
		}
		generated := add(ref.Control, bine.GenKey(bine.KeyAlgoED25519V3))
		if generated.Key == nil {
			t.Fatal("官方程序未返回身份")
		}
		reloaded := add(owner, generated.Key)
		if reloaded.Key != nil || reloaded.ServiceID != generated.ServiceID {
			t.Fatal("gotor 未识别官方身份")
		}
		t.Log("官方 Tor 和 gotor 双向导入临时服务身份后地址一致")
	}
}
