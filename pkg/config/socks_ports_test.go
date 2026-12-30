package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSocksPortSources(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	defaults := write("defaults", "SocksPort 0\n")
	write("ports", "SocksPort auto NoIsolateSOCKSAuth IsolateDestPort\n")
	main := write("torrc", "SocksPort 0.0.0.0:9052 IsolateDestAddr\n%include ports\nSocksPort [::1]:auto SessionGroup=7\n")
	args := []string{"--defaults-torrc", defaults, "-f", main}
	r, err := ParseCLI(args)
	if err != nil {
		t.Fatal(err)
	}
	ports := r.Config.SocksEndpoints()
	if len(ports) != 3 || !ports[0].IsolateDestAddr || !ports[0].IsolateAuth || ports[1].Host != "127.0.0.1" || ports[1].IsolateDestAddr || ports[1].IsolateAuth || !ports[1].IsolateDestPort || ports[2].SessionGroup != "7" || ports[2].Address() != "[::1]:0" {
		t.Fatal("包含文件的端口、地址或隔离设置串到了其他监听", ports)
	}
	roundTrip := DefaultCLIConfig()
	if err := LoadFromReader(strings.NewReader(DumpConfig(r.Config, "short")), roundTrip); err != nil || !slices.Equal(ports, roundTrip.SocksEndpoints()) {
		t.Fatal("导出再加载改变了端口顺序或标志", err)
	}
	r, err = ParseCLI(append(args, "--SocksPort", "auto", "--socksport=auto"))
	if err != nil || len(r.Config.SocksEndpoints()) != 2 || !r.Config.SocksPortAuto || r.Config.SocksListenAddr != "127.0.0.1" {
		t.Fatal("命令行未整组覆盖文件", err)
	}
}

func TestSocksPortGroupValidation(t *testing.T) {
	cfg := DefaultCLIConfig()
	if err := cfg.SetSocksPorts([]string{"auto", "127.0.0.1:auto IsolateClientAddr"}); err != nil {
		t.Fatal(err)
	}
	before := cfg.SocksEndpoints()
	for _, values := range [][]string{{"0", "auto"}, {"auto", "0"}, {"auto", "127.0.0.1:99999"}, {"unix:"}, {"auto SessionGroup=-1"}, {"auto UnknownOption"}, {"auto OnionTrafficOnly NoOnionTraffic"}} {
		if err := cfg.SetSocksPorts(values); err == nil || !slices.Equal(before, cfg.SocksEndpoints()) {
			t.Fatal("错误设置没有整组回滚", values)
		}
	}
	clone := cfg.Clone()
	if err := clone.SetSocksPorts([]string{"0"}); err != nil || clone.SocksEnabled() || !slices.Equal(before, cfg.SocksEndpoints()) {
		t.Fatal("修改副本改变了原配置", err)
	}
	cfg.ControlPort = 9151
	if err := cfg.SetSocksPorts([]string{"auto", "9151"}); err != nil || cfg.Validate() == nil {
		t.Fatal("第二个端口与控制口冲突未识别")
	}
}

func TestSocksPortUnixQuoted(t *testing.T) {
	c := DefaultCLIConfig()
	line := "SocksPort unix:\"/tmp/Test # sock\" GroupWritable\nSocksPort auto\n"
	if err := LoadFromReader(strings.NewReader(line), c); err != nil {
		t.Fatal(err)
	}
	p := c.SocksEndpoints()
	if len(p) != 2 || p[0].UnixPath != "/tmp/Test # sock" || !p[0].GroupWritable || p[0].IsolateClientAddr || !strings.Contains(DumpConfig(c, "short"), line) {
		t.Fatal("带空格和井号的套接字路径未保留")
	}
}
