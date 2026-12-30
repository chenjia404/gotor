package pt

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/opd-ai/go-tor/pkg/security"
)

// 每条连接的参数通过 SOCKS 认证字段传递，分隔符只在键和值内部转义。
// https://spec.torproject.org/pt-spec/per-connection-args.html
func encodeArguments(options map[string]string) (string, error) {
	if len(options) == 0 {
		return "", nil
	}
	escape := strings.NewReplacer("\\", "\\\\", ";", "\\;", "=", "\\=")
	var args []string
	for _, key := range slices.Sorted(maps.Keys(options)) {
		value := options[key]
		if key == "" || strings.ContainsRune(key, 0) || strings.ContainsRune(value, 0) {
			return "", fmt.Errorf("PT 连接参数无效")
		}
		args = append(args, escape.Replace(key)+"="+escape.Replace(value))
	}
	return strings.Join(args, ";"), nil
}

func splitDestination(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	if host == "" || len(host) > 255 || strings.ContainsRune(host, 0) {
		return "", 0, fmt.Errorf("无效的 SOCKS 目标主机")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", 0, fmt.Errorf("无效的 SOCKS 目标端口")
	}
	return host, uint16(p), nil
}

func (mc *ManagedClient) socks5Handshake(conn net.Conn, address string) error {
	host, port, err := splitDestination(address)
	if err != nil {
		return err
	}
	args, err := encodeArguments(mc.config.Options)
	if err != nil {
		return err
	}
	if len(args) > 510 {
		return fmt.Errorf("PT 连接参数超过 SOCKS5 容量")
	}
	var auth byte
	if args != "" {
		auth = 2
	}
	if _, err := conn.Write([]byte{5, 1, auth}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp != [2]byte{5, auth} {
		return fmt.Errorf("SOCKS5 auth failed")
	}
	if auth == 2 {
		n := min(len(args), 255)
		data := append([]byte{1, security.ByteLen(n)}, args[:n]...)
		if n == len(args) {
			// 参数全部放入用户名时，密码字段必须包含一个空字节。
			data = append(data, 1, 0)
		} else {
			data = append(data, security.ByteLen(len(args)-n))
			data = append(data, args[n:]...)
		}
		if _, err := conn.Write(data); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			return err
		}
		if resp != [2]byte{1, 0} {
			return fmt.Errorf("PT 拒绝连接参数")
		}
	}

	req := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	switch {
	case ip.To4() != nil:
		req = append(append(req, 1), ip.To4()...)
	case ip != nil:
		req = append(append(req, 4), ip...)
	default:
		req = append(append(req, 3, security.ByteLen(len(host))), host...)
	}
	if _, err := conn.Write(binary.BigEndian.AppendUint16(req, port)); err != nil {
		return err
	}

	// 读完绑定地址与端口，不能留下协议字节，也不能读走后续应用数据。
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[2] != 0 {
		return fmt.Errorf("SOCKS5 回复头无效")
	}
	if reply[1] != 0 {
		return fmt.Errorf("SOCKS5 connect failed: %d", reply[1])
	}
	var size int
	switch reply[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(conn, reply[:1]); err != nil {
			return err
		}
		size = int(reply[0])
		if size == 0 {
			return fmt.Errorf("SOCKS5 绑定域名为空")
		}
	default:
		return fmt.Errorf("SOCKS5 绑定地址类型无效")
	}
	var tail [257]byte
	_, err = io.ReadFull(conn, tail[:size+2])
	return err
}

// SOCKS4a 将域名交给插件解析，不触发本地 DNS 查询。
func (mc *ManagedClient) socks4Handshake(conn net.Conn, address string) error {
	host, port, err := splitDestination(address)
	if err != nil {
		return err
	}
	args, err := encodeArguments(mc.config.Options)
	if err != nil {
		return err
	}
	req := binary.BigEndian.AppendUint16([]byte{4, 1}, port)
	ip := net.ParseIP(host)
	switch {
	case ip == nil:
		req = append(req, 0, 0, 0, 1)
	case ip.To4() != nil:
		req = append(req, ip.To4()...)
	default:
		return fmt.Errorf("SOCKS4 不支持 IPv6 目标")
	}
	req = append(append(req, args...), 0)
	if ip == nil {
		req = append(append(req, host...), 0)
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var reply [8]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 0 || reply[1] != 90 {
		return fmt.Errorf("SOCKS4 连接被拒绝")
	}
	return nil
}
