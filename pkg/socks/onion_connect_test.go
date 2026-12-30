package socks

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/pkg/directory"
	"github.com/opd-ai/go-tor/pkg/logger"
)

func TestOnionSessionNeedsVerifiedDirectory(t *testing.T) {
	s := NewServer("127.0.0.1:0", nil, nil)
	s.SetOnionNetwork([]*directory.Relay{{Nickname: "partial"}}, nil, nil, directory.NewClient(nil))
	if _, err := s.onionSession(t.Context()); err == nil {
		t.Fatal("缺少验签共识时仍使用不完整的节点列表")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.onionSession(ctx); err != context.Canceled {
		t.Fatal("目录准备未响应取消")
	}
}

// 通过本机连接检查 SOCKS 应答时序，拨号回调在收到放行信号之前不返回。
func TestOnionConnectReply(t *testing.T) {
	for _, mode := range []string{"拒绝", "客户端退出", "服务端退出", "取消"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			deadline, _ := ctx.Deadline()
			_ = ln.SetDeadline(deadline)
			client, proxy := net.Pipe()
			defer client.Close()
			defer proxy.Close()
			ready := make(chan struct{})
			proceed := make(chan struct{})
			dial := func(dialCtx context.Context, host string, port uint16) (net.Conn, error) {
				close(ready)
				select {
				case <-dialCtx.Done():
					return nil, dialCtx.Err()
				case <-proceed:
				}
				if mode == "拒绝" {
					return nil, io.ErrClosedPipe
				}
				return (&net.Dialer{}).DialContext(dialCtx, "tcp4", ln.Addr().String())
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				(&Server{logger: logger.NewDefault()}).relayOnionServiceData(ctx, proxy, "", 443, dial)
			}()
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatal("未拨号就尝试回送应答")
			}
			_ = client.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
			reply := make([]byte, 10)
			if n, err := client.Read(reply); n != 0 || err == nil {
				t.Fatal("拨号完成前已回送应答")
			}
			_ = client.SetDeadline(deadline)
			close(proceed)
			if _, err := io.ReadFull(client, reply); err != nil || reply[0] != 5 {
				t.Fatal("SOCKS 应答无效", err)
			}
			if mode == "拒绝" {
				if reply[1] != replyHostUnreachable {
					t.Fatal("端口未接通却报告成功")
				}
			} else {
				if reply[1] != replySuccess {
					t.Fatal("拨号成功但应答失败")
				}
				backend, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer backend.Close()
				_ = backend.SetDeadline(deadline)
				send := func(from, to net.Conn, payload []byte) {
					t.Helper()
					sent := make(chan error, 1)
					go func() { _, err := from.Write(payload); sent <- err }()
					got := make([]byte, len(payload))
					if _, err := io.ReadFull(to, got); err != nil || !bytes.Equal(got, payload) {
						t.Fatal("转发数据不符", err)
					}
					if err := <-sent; err != nil {
						t.Fatal(err)
					}
				}
				send(client, backend, bytes.Repeat([]byte("abc"), 25000))
				send(backend, client, bytes.Repeat([]byte("123"), 24000))
				switch mode {
				case "客户端退出":
					_ = client.Close()
				case "服务端退出":
					_ = backend.Close()
				case "取消":
					cancel()
				}
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("转发仍在等待另一端关闭")
			}
		})
	}
}
