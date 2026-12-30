package control

import (
	"bufio"
	"bytes"
	"net"
	"net/textproto"
	"path/filepath"
	"testing"
	"time"

	bine "github.com/cretz/bine/control"
	"github.com/opd-ai/go-tor/pkg/config"
)

func TestMapAddressMixedReply(t *testing.T) {
	srv := NewTorServer("", &mockClientGetter{}, AuthOptions{}, nil)
	defer srv.Stop()
	var buf bytes.Buffer
	c := &connection{writer: bufio.NewWriter(&buf)}
	srv.handleMapAddress(c, []string{"hidden.test=x.test"})
	if buf.String() != "514 Authentication required\r\n" || srv.addresses.List("all") != "" {
		t.Fatal(buf.String())
	}
	buf.Reset()
	c.authenticated = true
	srv.handleMapAddress(c, []string{"bad=@@@", "a.test=b.test", "missing"})
	const want = "512-syntax error in command argument\r\n250-a.test=b.test\r\n512 syntax error in command argument\r\n"
	if buf.String() != want || srv.addresses.List("control") != "a.test b.test NEVER" {
		t.Fatal(buf.String())
	}
}

// 使用独立控制器读取真实 TCP 应答，避免测试端和服务端共享错误的分帧假设。
func connectBine(t *testing.T, srv *Server) *bine.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", srv.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return bine.NewConn(textproto.NewConn(c))
}

func TestTorControlBine(t *testing.T) {
	password := "test  123"
	hash, err := config.HashControlPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	for name, auth := range map[string]AuthOptions{
		"SAFECOOKIE":     {CookieAuthentication: true, CookieAuthFile: filepath.Join(t.TempDir(), "cookie file")},
		"HASHEDPASSWORD": {HashedControlPassword: hash},
	} {
		t.Run(name, func(t *testing.T) {
			srv := NewTorServer("127.0.0.1:0", &mockClientGetter{circuitStatus: "1 BUILT\n2 BUILT"}, auth, nil)
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Stop() })
			c := connectBine(t, srv)
			info, err := c.ProtocolInfo()
			if err != nil || !info.HasAuthMethod(name) || info.TorVersion != config.CompatTorVersion || info.CookieFile != auth.CookieAuthFile {
				t.Fatalf("协议协商失败 %+v %v", info, err)
			}
			if err := c.Authenticate(password); err != nil {
				t.Fatal(err)
			}
			for _, keys := range [][]string{{"version"}, {"traffic/read", "circuit-status"}, {"traffic/written"}} {
				values, err := c.GetInfo(keys...)
				if err != nil || len(values) != len(keys) {
					t.Fatalf("查询 %v 得到 %v %v", keys, values, err)
				}
				for i, v := range values {
					if v.Key != keys[i] || v.Val == "" {
						t.Fatalf("回复错位 %+v", v)
					}
				}
			}
		})
	}
}
