package directory

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestHostingRelays(t *testing.T) {
	encode := func(n int, b byte) string { return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{b}, n)) }
	doc := []byte("onion-key\nntor-onion-key " + encode(32, 42) + "\nid ed25519 " + encode(32, 21) + "\n")
	digest := microdescriptorDigest(doc)
	var requests atomic.Int32
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/tor/micro/d/"+digest {
			t.Error("请求了非目录节点的微描述符")
			http.Error(w, "invalid", 400)
			return
		}
		_, _ = w.Write(doc)
	}))
	defer dir.Close()
	c := NewClient(nil)
	c.ApplyFallbackDirs([]string{dir.URL}, false)
	if err := c.EnableMicrodescDiskCache(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	c.SetAvoidDiskWrites(true)
	if _, err := c.HostingRelays(t.Context()); err == nil {
		t.Fatal("没有共识时启动了托管")
	}
	entry := func(nick, flags, id, digest string) string {
		return fmt.Sprintf("r %s %s 2026-01-01 00:00:00 192.0.2.1 9001 0\nm %s\ns Fast Valid Running %s\n", nick, id, digest, flags)
	}
	consensus := "network-status-version 3 microdesc\n" + entry("Dir", "HSDir", encode(20, 7), digest) + entry("Normal", "Stable", encode(20, 10), encode(32, 17))
	c.rememberVerifiedConsensus(consensus, "", nil)
	var wg sync.WaitGroup
	var copies [2][]*Relay
	for i := range copies {
		wg.Go(func() {
			relays, err := c.HostingRelays(t.Context())
			if err != nil || len(relays) != 2 || !relays[0].HasExtendKeys() || relays[1].HasExtendKeys() {
				t.Errorf("托管目录资料不完整 %v", err)
				return
			}
			copies[i] = relays
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	if requests.Load() != 1 || copies[0][0] == copies[1][0] {
		t.Fatal("并发托管应共享下载并隔离中继对象")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.HostingRelays(ctx); err != context.Canceled {
		t.Fatal("未响应取消")
	}
}
