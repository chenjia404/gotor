package onion

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/edwards25519"
	"github.com/opd-ai/go-tor/internal/privatefile"
	"github.com/opd-ai/go-tor/pkg/crypto"
)

const (
	publicKeyFile = "hs_ed25519_public_key"
	hostnameFile  = "hostname"
	secretTag     = "== ed25519v1-secret: type0 ==\x00\x00\x00"
	publicTag     = "== ed25519v1-public: type0 ==\x00\x00\x00"
)

// C Tor 保存扩展后的标量与签名前缀。旧版 gotor 则保存种子与公钥。
// 两者虽然都是 64 字节，但不能直接互换或对扩展私钥再次做种子展开。
type serviceKeys struct {
	private  ed25519.PrivateKey
	expanded *[64]byte
	public   ed25519.PublicKey
	ntor     []byte
}

// EphemeralIdentity 是控制器持有的 v3 身份，不能与磁盘目录或 Go 种子混用。
type EphemeralIdentity struct {
	expanded [64]byte
	public   ed25519.PublicKey
	id       string
}

// GenerateEphemeralIdentity 使用与官方格式身份目录相同的扩展方式生成临时身份。
func GenerateEphemeralIdentity() (*EphemeralIdentity, error) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return ephemeralIdentity(expandTorIdentity(key))
}

// ImportEphemeralIdentity 接收控制协议 ED25519-V3 冒号之后的内容。
func ImportEphemeralIdentity(blob string) (*EphemeralIdentity, error) {
	if len(blob) != base64.StdEncoding.EncodedLen(64) {
		return nil, fmt.Errorf("临时身份长度无效")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(blob)
	defer clear(raw)
	if err != nil || len(raw) != 64 {
		return nil, fmt.Errorf("临时身份编码无效")
	}
	return ephemeralIdentity((*[64]byte)(raw))
}

func ephemeralIdentity(key *[64]byte) (*EphemeralIdentity, error) {
	pub, err := expandedPublicKey(key)
	if err != nil {
		return nil, err
	}
	addr, err := addressFromPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &EphemeralIdentity{expanded: *key, public: pub, id: strings.TrimSuffix(addr.String(), ".onion")}, nil
}

// ServiceID 返回不含 .onion 后缀的控制协议地址。
func (k *EphemeralIdentity) ServiceID() string { return k.id }

// PrivateKeyBlob 仅用于控制器要求返回新生成的密钥时。
func (k *EphemeralIdentity) PrivateKeyBlob() string {
	return base64.StdEncoding.EncodeToString(k.expanded[:])
}

func expandTorIdentity(key ed25519.PrivateKey) *[64]byte {
	h := sha512.Sum512(key.Seed())
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64
	return &h
}

func parseTorIdentity(data []byte) (*[64]byte, ed25519.PublicKey, error) {
	if len(data) != len(secretTag)+64 || !bytes.HasPrefix(data, []byte(secretTag)) {
		return nil, nil, fmt.Errorf("洋葱服务身份密钥头或长度无效")
	}
	key := (*[64]byte)(data[len(secretTag):])
	pub, err := expandedPublicKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pub, nil
}

func expandedPublicKey(key *[64]byte) (ed25519.PublicKey, error) {
	if key[0]&7 != 0 || key[31]&0xc0 != 0x40 {
		return nil, fmt.Errorf("洋葱服务扩展密钥格式错误")
	}
	scalar, err := new(edwards25519.Scalar).SetBytesWithClamping(key[:32])
	if err != nil {
		return nil, err
	}
	pub := new(edwards25519.Point).ScalarBaseMult(scalar).Bytes()
	return ed25519.PublicKey(pub), nil
}

func (sp *ServicePersistence) readOptional(name string) ([]byte, error) {
	path := filepath.Join(sp.dataDir, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return nil, fmt.Errorf("无效的洋葱服务文件 %s", name)
	}
	return os.ReadFile(path) // #nosec G304 -- 文件名由本包固定，目录来自 HiddenServiceDir
}

// PrepareTorIdentity 离线校验已有身份，或在新目录初始化官方格式的身份。
func (sp *ServicePersistence) PrepareTorIdentity() error {
	_, err := sp.PrepareTorServiceID()
	return err
}

// PrepareTorServiceID 同时返回已校验的身份，供控制口防止与静态服务重名。
func (sp *ServicePersistence) PrepareTorServiceID() (string, error) {
	keys, err := sp.serviceKeys(true)
	if err != nil {
		return "", err
	}
	addr, err := addressFromPublicKey(keys.public)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(addr.String(), ".onion"), nil
}

func (sp *ServicePersistence) serviceKeys(torFormat bool) (*serviceKeys, error) {
	raw, err := sp.readOptional(identityKeyFile)
	if err != nil {
		return nil, err
	}
	pub, err := sp.readOptional(publicKeyFile)
	if err != nil {
		return nil, err
	}
	host, err := sp.readOptional(hostnameFile)
	if err != nil {
		return nil, err
	}
	k := &serviceKeys{}
	fresh := raw == nil
	switch {
	case fresh:
		// 只有确实没有旧身份痕迹时才允许创建。公钥离线托管等目录不能重新生成身份。
		if pub != nil || host != nil {
			return nil, fmt.Errorf("洋葱服务缺少身份私钥，已保留原目录")
		}
		for _, name := range []string{ntorKeyFile, stateFile, "private_key"} {
			if _, statErr := os.Lstat(filepath.Join(sp.dataDir, name)); !errors.Is(statErr, os.ErrNotExist) {
				return nil, fmt.Errorf("已有 %s 或无法确认其状态，拒绝重新生成身份", name)
			}
		}
		k.public, k.private, err = ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		if torFormat {
			k.expanded = expandTorIdentity(k.private)
			k.private = nil
		}
	case bytes.HasPrefix(raw, []byte("ed25519-v1:")):
		k.private, err = decodeLegacyIdentity(raw)
		if err != nil {
			return nil, err
		}
		k.public = k.private.Public().(ed25519.PublicKey)
		k.ntor, err = sp.LoadNtorKey()
		if err != nil {
			return nil, fmt.Errorf("旧版洋葱服务 ntor 密钥不可用，拒绝覆盖身份: %w", err)
		}
	default:
		k.expanded, k.public, err = parseTorIdentity(raw)
		if err != nil {
			return nil, err
		}
	}
	addr, err := addressFromPublicKey(k.public)
	if err != nil {
		return nil, err
	}
	expectedPub := append([]byte(publicTag), k.public...)
	if pub != nil && !bytes.Equal(pub, expectedPub) {
		return nil, fmt.Errorf("洋葱服务公钥与私钥不匹配")
	}
	if host != nil && !strings.EqualFold(strings.TrimSpace(string(host)), addr.String()) {
		return nil, fmt.Errorf("hostname 与洋葱服务身份不匹配")
	}
	if k.ntor == nil {
		// C Tor 目录没有 gotor 专用的 ntor 文件，运行期临时生成，不修改原目录。
		pair, err := crypto.GenerateNtorKeyPair()
		if err != nil {
			return nil, err
		}
		k.ntor = pair.Private[:]
	}
	if !fresh {
		if err := privatefile.Check(filepath.Join(sp.dataDir, identityKeyFile)); err != nil {
			sp.logger.Warn("现有身份密钥未使用 gotor 的私有文件权限，保留原权限", "error", err)
		}
		return k, nil
	}

	create := func(name string, data []byte) error {
		return privatefile.Create(filepath.Join(sp.dataDir, name), data)
	}
	if k.expanded != nil {
		if err := create(identityKeyFile, append([]byte(secretTag), k.expanded[:]...)); err != nil {
			return nil, err
		}
		if err := create(publicKeyFile, expectedPub); err != nil {
			return nil, err
		}
	} else {
		if err := create(identityKeyFile, []byte("ed25519-v1:"+hex.EncodeToString(k.private)+"\n")); err != nil {
			return nil, err
		}
		if err := create(ntorKeyFile, []byte("curve25519-v1:"+hex.EncodeToString(k.ntor)+"\n")); err != nil {
			return nil, err
		}
	}
	if torFormat {
		if err := create(hostnameFile, []byte(addr.String()+"\n")); err != nil {
			return nil, err
		}
	}
	return k, nil
}
