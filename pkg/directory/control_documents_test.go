package directory

import (
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestControlDirectoryDocuments(t *testing.T) {
	c := NewClient(nil)
	dir := t.TempDir()
	if err := c.EnableMicrodescDiskCache(dir); err != nil {
		t.Fatal(err)
	}
	c.SetAvoidDiskWrites(true)
	key := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x34}, 32))
	doc := []byte("onion-key\nntor-onion-key " + key + "\n")
	digest := microdescriptorDigest(doc)
	first := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 20))
	id := strings.Repeat("AB", 20)
	second := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xcd}, 20))
	entry := "r Example " + first + " 2026-12-31 00:00:00 192.0.2.1 9001 0\nm " + digest + "\ns Fast Guard Running\npr Relay=4\nw Bandwidth=9"
	other := strings.Replace(strings.Replace(entry, first, second, 1), "Example", "Example2", 1)
	body := entry + "\n" + other
	c.rememberVerifiedConsensus("network-status-version 3 microdesc\n"+body+"\ndirectory-footer\nbandwidth-weights Wgg=1\ndirectory-signature test\n", "", nil)
	if c.RouterStatuses() != body {
		t.Fatal("中继状态混入了共识头或签名")
	}
	for _, query := range []string{id, "$" + strings.ToLower(id), first} {
		if got, ok := c.RouterStatus(query, false); !ok || got != entry {
			t.Fatal("按身份查询返回的记录不一致")
		}
	}
	if got, ok := c.RouterStatus("example2", true); !ok || got != other {
		t.Fatal("按昵称查询失败")
	}
	if _, ok := c.RouterStatus(strings.ToUpper(first), false); ok {
		t.Fatal("Base64 身份必须区分大小写")
	}
	if c.CachedMicrodescriptors(body) != "" {
		t.Fatal("不应为缺失的微描述符生成内容")
	}
	relay := &Relay{MicrodescDigest: digest + "=", microdescRaw: doc}
	c.persistFetchedMicrodescs([]*Relay{relay})
	if docs := c.CachedMicrodescriptors(body); docs != string(doc) {
		t.Fatal("未按摘要读取或去重")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("禁止写盘时仍产生了文件")
	}
	c.microdescDisk.remember(digest, []byte("invalid\n"))
	if c.CachedMicrodescriptors(body) != "" {
		t.Fatal("返回了摘要不匹配的缓存")
	}
	c.rememberVerifiedConsensus("header\n"+entry+"\n"+entry+"\ndirectory-signature test\n", "", nil)
	if _, ok := c.RouterStatus("Example", true); ok {
		t.Fatal("重名记录不应只返回第一项")
	}
}
