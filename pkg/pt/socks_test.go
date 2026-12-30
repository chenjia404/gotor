package pt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPTSOCKS5Frames(t *testing.T) {
	for _, tc := range []struct {
		addr  string
		field []byte
	}{
		{"127.0.0.1:443", []byte{1, 127, 0, 0, 1}},
		{"[::1]:443", append([]byte{4}, net.IPv6loopback...)},
		{"test.invalid:443", append([]byte{3, 12}, "test.invalid"...)},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			reply := append([]byte{5, 0, 5, 0, 0}, tc.field...)
			conn := newMockConn(append(reply, 0, 80, 'o', 'k'))
			if err := new(ManagedClient).socks5Handshake(conn, tc.addr); err != nil {
				t.Fatal(err)
			}
			want := append([]byte{5, 1, 0, 5, 1, 0}, tc.field...)
			if !bytes.Equal(conn.writeBuf.Bytes(), append(want, 1, 187)) || conn.readBuf.String() != "ok" {
				t.Fatal("请求编码错误或协议数据与业务数据的边界错误")
			}
		})
	}
	for _, tail := range [][]byte{
		{5, 0, 0, 1, 0, 0, 0, 0, 0}, {5, 0, 0, 4, 1}, {5, 0, 0, 3, 0, 0, 0},
		{5, 0, 0, 3, 2, 'a', 'b', 0}, {5, 0, 0, 8}, {4, 0, 0, 1, 0, 0, 0, 0, 0, 0}, {5, 0, 1, 1, 0, 0, 0, 0, 0, 0},
	} {
		conn := newMockConn(append([]byte{5, 0}, tail...))
		if new(ManagedClient).socks5Handshake(conn, "test.invalid:443") == nil {
			t.Fatalf("错误接受了无效回复 %v", tail)
		}
	}
}

func TestPTArguments(t *testing.T) {
	mc := &ManagedClient{config: TransportConfig{Options: map[string]string{"b": "x;y=z\\", "a": "1"}}}
	args := "a=1;b=x\\;y\\=z\\\\"
	encoded, err := encodeArguments(mc.config.Options)
	if err != nil || encoded != args {
		t.Fatalf("参数转义出错 %q", encoded)
	}
	conn := newMockConn([]byte{0, 90, 0, 0, 0, 0, 0, 0, 1})
	if err := mc.socks4Handshake(conn, "test.invalid:80"); err != nil {
		t.Fatal(err)
	}
	if conn.writeBuf.String() != "\x04\x01\x00\x50\x00\x00\x00\x01"+args+"\x00test.invalid\x00" || conn.readBuf.Len() != 1 {
		t.Fatal("SOCKS4a 参数或域名错误")
	}
	for _, reply := range [][]byte{{5, 0}, {5, 2, 1, 1}} {
		if mc.socks5Handshake(newMockConn(reply), "test.invalid:80") == nil {
			t.Error("带连接参数时不允许降级或忽略认证失败")
		}
	}
	for _, size := range []int{254, 255, 256, 510, 511} {
		value := strings.Repeat("x", size-2)
		mc.config.Options = map[string]string{"a": value}
		conn := newMockConn([]byte{5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		err := mc.socks5Handshake(conn, "test.invalid:80")
		if size > 510 {
			if err == nil || conn.writeBuf.Len() != 0 {
				t.Fatal("过长参数应在握手前报错")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		data := conn.writeBuf.Bytes()
		user := min(255, size)
		if !bytes.Equal(data[:4], []byte{5, 1, 2, 1}) || int(data[4]) != user || int(data[5+user]) != max(1, size-user) {
			t.Fatalf("认证字段长度错误 %d", size)
		}
		payload := string(data[5:5+user]) + string(data[6+user:6+user+int(data[5+user])])
		if strings.TrimSuffix(payload, "\x00") != "a="+value || (size <= 255 && payload[size] != 0) {
			t.Fatal("认证字段内容错误")
		}
	}
}

func TestPTClientIPC(t *testing.T) {
	const method = "CMETHOD obfs4 socks5 127.0.0.1:1234\n"
	const done = "CMETHODS DONE\n"
	for _, tc := range []struct {
		input string
		ok    bool
	}{
		{"VERSION 1\nCMETHOD-ERROR other failed\n" + method + done, true},
		{method + done, false},
		{"VERSION 2\n" + method + done, false},
		{"VERSION 1\n" + done, false},
		{"VERSION 1\nCMETHOD other socks5 127.0.0.1:1234\n" + done, false},
		{"VERSION 1\nCMETHOD obfs4 socks5 192.0.2.1:1234\n" + done, false},
		{"VERSION 1\n" + method + "CMETHODS DONE extra\n", false},
		{"VERSION 1\nPROXY-ERROR failed\n" + method + done, false},
	} {
		mc, err := NewManagedClient(TransportConfig{Method: "obfs4", BinaryPath: "test"})
		if err != nil {
			t.Fatal(err)
		}
		mc.stdout = io.NopCloser(strings.NewReader(tc.input))
		if err := mc.performHandshake(t.Context()); (err == nil) != tc.ok {
			t.Errorf("握手结果错误 %q, %v", tc.input, err)
		}
	}
}

func TestPTDialCancel(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mc, err := NewManagedClient(TransportConfig{BinaryPath: "test"})
	if err != nil {
		t.Fatal(err)
	}
	mc.running = true
	if err := mc.parseCMethod("CMETHOD obfs4 socks5 " + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		peer, err := ln.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
		var hello [3]byte
		if _, err := io.ReadFull(peer, hello[:]); err == nil {
			cancel()
			_, _ = io.Copy(io.Discard, peer)
		}
	}()
	if _, err := mc.Dial(ctx, "test.invalid:80"); !errors.Is(err, context.Canceled) {
		t.Fatalf("等待握手时未响应取消: %v", err)
	}
}
