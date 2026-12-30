package onion

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opd-ai/go-tor/internal/privatefile"
)

func identityFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkServiceIdentity(t *testing.T, dir string) {
	t.Helper()
	secret := identityFile(t, dir, identityKeyFile)
	pub := identityFile(t, dir, publicKeyFile)
	host := identityFile(t, dir, hostnameFile)
	if len(secret) != 96 || len(pub) != 64 {
		t.Fatal("官方身份文件长度不符")
	}
	s, err := NewService(&ServiceConfig{DataDirectory: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if !s.persistence.KeysExist() {
		t.Fatal("无法识别官方身份文件")
	}
	if s.GetAddress() != strings.TrimSpace(string(host)) || !bytes.Equal(s.publicKey, pub[32:]) {
		t.Fatal("服务地址或公钥发生变化")
	}
	for name, want := range map[string][]byte{identityKeyFile: secret, publicKeyFile: pub, hostnameFile: host} {
		if !bytes.Equal(identityFile(t, dir, name), want) {
			t.Fatalf("覆盖了 %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ntorKeyFile)); !os.IsNotExist(err) {
		t.Fatal("官方目录中不应创建 gotor 专用密钥")
	}
	checkIdentityDescriptor(t, s, pub[32:])
}

func checkIdentityDescriptor(t *testing.T, s *Service, public []byte) {
	t.Helper()
	// 使用实际托管流程签发描述符，再从公开地址验签和解密。
	period := GetTimePeriod(time.Now())
	desc := &Descriptor{Version: 3, Address: s.address, Lifetime: time.Hour, RevisionCounter: 1,
		IntroPoints: []IntroductionPoint{{LinkSpecifiers: []LinkSpecifier{{Type: 0, Data: []byte{127, 0, 0, 1, 0, 80}}}, OnionKey: s.publicKey, AuthKey: s.publicKey, EncKey: s.publicKey}}}
	if err := s.signDescriptor(desc); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDescriptor(desc.RawDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	parsed.BlindedPubkey = ComputeBlindedPubkey(ed25519.PublicKey(public), period)
	if err := VerifyDescriptorSignature(parsed, s.address); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptDescriptor(parsed, s.address, period); err != nil {
		t.Fatal(err)
	}
}

func TestEphemeralIdentity(t *testing.T) {
	key, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := ImportEphemeralIdentity(key.PrivateKeyBlob())
	if err != nil || reloaded.ServiceID() != key.ServiceID() || len(key.ServiceID()) != 56 {
		t.Fatal("临时身份导入后地址变化")
	}
	s, err := NewService(&ServiceConfig{EphemeralIdentity: reloaded, Ports: map[int]string{80: "127.0.0.1:1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if s.GetAddress() != key.ServiceID()+".onion" || s.persistence != nil {
		t.Fatal("临时服务身份或持久化配置有误")
	}
	checkIdentityDescriptor(t, s, key.public)
	for _, blob := range []string{"", strings.Repeat("!", 88), base64.StdEncoding.EncodeToString(make([]byte, 64))} {
		if _, err := ImportEphemeralIdentity(blob); err == nil {
			t.Fatal("未拒绝无效身份")
		}
	}
	dir := t.TempDir()
	if _, err := NewService(&ServiceConfig{EphemeralIdentity: key, DataDirectory: dir}, nil); err == nil {
		t.Fatal("临时身份不应允许指定服务目录")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("临时身份写入了磁盘")
	}
}

func TestTorServiceIdentity(t *testing.T) {
	dir := t.TempDir()
	s, err := NewService(&ServiceConfig{DataDirectory: dir, TorKeyFormat: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, name := range []string{identityKeyFile, publicKeyFile, hostnameFile} {
		if err := privatefile.Check(filepath.Join(dir, name)); err != nil {
			t.Fatal(name, err)
		}
	}
	checkServiceIdentity(t, dir)
}

func TestPreserveExistingServiceIdentity(t *testing.T) {
	for _, name := range []string{identityKeyFile, publicKeyFile, hostnameFile, ntorKeyFile, stateFile, "private_key"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			original := []byte("invalid")
			if err := os.WriteFile(filepath.Join(dir, name), original, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewService(&ServiceConfig{DataDirectory: dir, TorKeyFormat: true}, nil); err == nil {
				t.Fatal("应拒绝不完整的目录")
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || !bytes.Equal(original, identityFile(t, dir, name)) {
				t.Fatal("原文件被改写")
			}
		})
	}
	for _, name := range []string{identityKeyFile, publicKeyFile, hostnameFile} {
		dir := t.TempDir()
		cfg := &ServiceConfig{DataDirectory: dir, TorKeyFormat: true}
		s, err := NewService(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Stop()
		damaged := identityFile(t, dir, name)
		damaged[0] ^= 1
		if err := os.WriteFile(filepath.Join(dir, name), damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewService(cfg, nil); err == nil || !bytes.Equal(damaged, identityFile(t, dir, name)) {
			t.Fatal("未保护损坏的文件", name)
		}
	}
}

func TestLegacyServiceIdentity(t *testing.T) {
	dir := t.TempDir()
	s, err := NewService(&ServiceConfig{DataDirectory: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	legacy := identityFile(t, dir, identityKeyFile)
	s2, err := NewService(&ServiceConfig{DataDirectory: dir, TorKeyFormat: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Stop()
	if s.GetAddress() != s2.GetAddress() || !bytes.Equal(legacy, identityFile(t, dir, identityKeyFile)) {
		t.Fatal("旧版身份发生变化")
	}
}

// TestOfficialTorServiceIdentity 使用指定的 C Tor 二进制，所有密钥仅在临时目录创建。
func TestOfficialTorServiceIdentity(t *testing.T) {
	exe := os.Getenv("GOTOR_TEST_TOR")
	if exe == "" {
		t.Skip("未指定本地 C Tor 二进制")
	}
	for _, fromTor := range []bool{true, false} {
		root := t.TempDir()
		dir := filepath.Join(root, "hs")
		var want string
		if !fromTor {
			s, err := NewService(&ServiceConfig{DataDirectory: dir, TorKeyFormat: true}, nil)
			if err != nil {
				t.Fatal(err)
			}
			want = s.GetAddress()
			s.Stop()
			// 让 C Tor 独立写回 hostname，避免读取 gotor 自己的结果。
			if err := os.Remove(filepath.Join(dir, hostnameFile)); err != nil {
				t.Fatal(err)
			}
		}
		cfg := "DisableNetwork 1\nSocksPort 0\nControlPort 0\nDataDirectory data\nHiddenServiceDir hs\nHiddenServicePort 80 127.0.0.1:1\n"
		if err := os.WriteFile(filepath.Join(root, "torrc"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, exe, "-f", "torrc")
		cmd.Dir = root
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		for {
			data, err := os.ReadFile(filepath.Join(dir, hostnameFile))
			if err == nil && len(bytes.TrimSpace(data)) == 62 {
				break
			}
			select {
			case <-done:
				cancel()
				t.Fatalf("C Tor 未生成 hostname：%s", out.String())
			case <-time.After(25 * time.Millisecond):
			}
		}
		cancel()
		<-done
		if !fromTor && strings.TrimSpace(string(identityFile(t, dir, hostnameFile))) != want {
			t.Fatal("C Tor 从 gotor 私钥得到的地址不一致")
		}
		checkServiceIdentity(t, dir)
	}
}
