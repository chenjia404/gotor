//go:build integration

package integration

import (
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/tor"
	"golang.org/x/net/proxy"
)

// 串行建立流并回收，避免把同时占用两条电路误判为端口隔离生效。
func TestRealControlledMultiSocks(t *testing.T) {
	ctx, instance := startControlledProcess(t)
	ctrl := instance.Control
	if _, err := ctrl.SendRequest("SETCONF SocksPort=auto SocksPort=\"auto SessionGroup=7\" SocksPort=\"auto SessionGroup=7\""); err != nil {
		t.Fatal(err)
	}
	if err := instance.EnableNetwork(ctx, true); err != nil {
		t.Fatal(err)
	}
	resp, err := ctrl.SendRequest("GETINFO net/listeners/socks")
	if err != nil || len(resp.RawLines) != 2 {
		t.Fatal("查询实际监听地址失败", err)
	}
	fields := strings.Fields(strings.TrimPrefix(resp.RawLines[0], "250-net/listeners/socks="))
	if len(fields) != 3 {
		t.Fatal("未报告三个监听地址")
	}
	seen := make(map[string]bool)
	for i, field := range fields {
		addr, err := strconv.Unquote(field)
		host, port, parseErr := net.SplitHostPort(addr)
		if err != nil || parseErr != nil || seen[addr] || host != "127.0.0.1" || port == "0" {
			t.Fatal("地址未加引号、重复或不是本机监听")
		}
		seen[addr], fields[i] = true, addr
	}
	status := func(key string) string {
		t.Helper()
		items, err := ctrl.GetInfo(key)
		if err != nil || len(items) != 1 {
			t.Fatal("查询状态失败", key, err)
		}
		return items[0].Val
	}
	checkOpen := func(id string) {
		t.Helper()
		for _, line := range strings.Split(status("circuit-status"), "\n") {
			if strings.HasPrefix(line, id+" BUILT ") {
				return
			}
		}
		t.Fatal("作为对照的空闲电路已退出，无法判断复用结果")
	}
	dial := func(index int, password string) string {
		t.Helper()
		d, err := instance.Dialer(ctx, &tor.DialConf{
			SkipEnableNetwork: true, ProxyAddress: fields[index],
			ProxyAuth: &proxy.Auth{User: "test", Password: password},
		})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(ctx, "tcp", "check.torproject.org:443")
		if err != nil {
			t.Fatal("建立出口流失败", index, err)
		}
		defer conn.Close()
		stream := strings.Fields(status("stream-status"))
		if len(stream) < 4 || stream[1] != "SUCCEEDED" || stream[2] == "0" {
			t.Fatal("未找到已建立的流")
		}
		if _, err := ctrl.SendRequest("CLOSESTREAM %s 6", stream[0]); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("未收到应用端关闭通知", err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for status("stream-status") != "" {
			if time.Now().After(deadline) {
				t.Fatal("上一条流未释放")
			}
			time.Sleep(10 * time.Millisecond)
		}
		checkOpen(stream[2])
		return stream[2]
	}
	first := dial(0, "a")
	shared := dial(1, "a")
	checkOpen(first)
	if shared == first || dial(0, "a") != first {
		t.Fatal("不同监听组发生串用或原入口未复用空闲电路")
	}
	if dial(2, "a") != shared {
		t.Fatal("相同会话组和认证信息未复用空闲电路")
	}
	other := dial(2, "b")
	checkOpen(shared)
	if other == first || other == shared {
		t.Fatal("密码变更后仍使用原有电路")
	}
	t.Log("已核对三个监听、五条串行出口流的端口隔离、组内复用和密码隔离")
}
