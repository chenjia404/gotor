package control

import (
	"context"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/opd-ai/go-tor/pkg/onion"
)

func TestOnionUploadEvents(t *testing.T) {
	server, _ := setupTestServer(t)
	raw := connectToServer(t, server)
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	wire := textproto.NewConn(raw)
	if _, _, err := wire.ReadResponse(250); err != nil {
		t.Fatal(err)
	}
	if err := wire.PrintfLine("USEFEATURE VERBOSE_NAMES"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wire.ReadResponse(514); err != nil {
		t.Fatal("未认证连接不应启用特性", err)
	}
	for _, cmd := range []string{"AUTHENTICATE", "USEFEATURE EXTENDED_EVENTS", "SETEVENTS extended HS_DESC"} {
		if err := wire.PrintfLine("%s", cmd); err != nil {
			t.Fatal(err)
		}
		if _, _, err := wire.ReadResponse(250); err != nil {
			t.Fatal(err)
		}
	}
	key, err := onion.GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	id, fp := key.ServiceID(), strings.Repeat("AB", 20)
	actions := []string{"UPLOAD", "FAILED", "UPLOAD", "UPLOADED"}
	for _, action := range actions {
		server.ReportOnionUpload(action, id, fp)
	}
	for _, action := range actions {
		line, err := wire.ReadLine()
		if err != nil || !strings.HasPrefix(line, "650 HS_DESC ") {
			t.Fatal("未收到上传事件", err)
		}
		event := bine.ParseHSDescEvent(strings.TrimPrefix(line, "650 HS_DESC "))
		if event.Action != action || event.Address != id || event.AuthType != "NO_AUTH" || event.HSDir != "$"+fp || (action == "FAILED") != (event.Reason != "") {
			t.Fatal("上传事件顺序或内容不符")
		}
	}
}

func TestOnionNetworkLifetime(t *testing.T) {
	server, _ := setupTestServer(t)
	reserved, err := onion.GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	server.EnableOnionControl([]string{reserved.ServiceID()})
	raw := connectToServer(t, server)
	if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	wire := textproto.NewConn(raw)
	if _, _, err := wire.ReadResponse(250); err != nil {
		t.Fatal(err)
	}
	ctrl := bine.NewConn(wire)
	defer ctrl.Close()
	if _, err := ctrl.SendRequest("AUTHENTICATE"); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.SendRequest("ADD_ONION ED25519-V3:%s Port=80", reserved.PrivateKeyBlob()); err == nil {
		t.Fatal("未阻止覆盖静态服务")
	}
	svc, err := ctrl.AddOnion(&bine.AddOnionRequest{Key: bine.GenKey(bine.KeyAlgoBest), Flags: []string{"Detach", "DiscardPK", "MaxStreamsCloseCircuit"}, MaxStreams: 12, Ports: bine.KeyVals("80", "", "80", "8080", "443", "[::1]:444")})
	if err != nil {
		t.Fatal(err)
	}
	type running struct {
		id    string
		ports map[int][]string
		done  chan struct{}
	}
	runs := make(chan running, 2)
	host := func(ctx context.Context, cfg *onion.ServiceConfig) error {
		if cfg.MaxStreams != 12 || !cfg.MaxStreamsCloseCircuit {
			t.Error("流限制未传递到托管实例")
		}
		task := running{cfg.EphemeralIdentity.ServiceID(), cfg.PortTargets, make(chan struct{})}
		runs <- task
		<-ctx.Done()
		close(task.done)
		return nil
	}
	for i := range 2 {
		server.SetOnionHost(t.Context(), host)
		var task running
		select {
		case task = <-runs:
		case <-time.After(2 * time.Second):
			t.Fatal("未启动临时服务")
		}
		if task.id != svc.ServiceID || !slices.Equal(task.ports[80], []string{"127.0.0.1:80", "127.0.0.1:8080"}) || !slices.Equal(task.ports[443], []string{"[::1]:444"}) {
			t.Fatal("切换网络时身份或后端变化")
		}
		if i == 0 {
			server.SetOnionHost(nil, nil)
		} else if err := ctrl.DelOnion(task.id); err != nil {
			t.Fatal(err)
		}
		select {
		case <-task.done:
		default:
			t.Fatal("停止操作返回后仍有托管任务运行")
		}
	}
	if server.onions.list(nil) != "" {
		t.Fatal("删除后仍有分离记录")
	}
}

func TestOnionPortValidation(t *testing.T) {
	for _, invalid := range []string{"-1", "0", "65536", "80,", "80,65536", "80,example.test:80", "80,unix:relative", "80,[::1]:-1"} {
		if _, _, ok := onionPort(invalid); ok {
			t.Errorf("未拒绝目标 %q", invalid)
		}
	}
	port, target, ok := onionPort("8080,localhost:9111")
	if _, _, err := net.SplitHostPort(target); err != nil || !ok || port != 8080 || target != "127.0.0.1:9111" {
		t.Fatal("本机目标解析失败")
	}
}
