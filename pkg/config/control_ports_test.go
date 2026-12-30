package config

import (
	"strings"
	"testing"
)

func TestControllerCLI(t *testing.T) {
	args := []string{"--DataDirectory", "Test Data", "--ControlPort", "127.0.0.1:auto", "--SocksPort=auto", "-f", "-", "--ControlPortWriteToFile", "Controller File", "--hush"}
	result, err := ParseCLIWithStdin(args, strings.NewReader("SocksPort 0\nControlPort 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := result.Config
	if !cfg.SocksEnabled() || !cfg.ControlEnabled() || cfg.SocksPort != 0 || cfg.ControlPort != 0 || !cfg.CookieAuthentication {
		t.Fatal("auto 应在监听时分配端口并启用认证")
	}
	if cfg.DataDirectory != "Test Data" || cfg.ControlPortWriteToFile != "Controller File" {
		t.Fatal("命令行参数中的空格未保留")
	}
	dump := DumpConfig(cfg, "short")
	for _, line := range []string{"SocksPort auto", "ControlPort auto", "ControlPortWriteToFile Controller File"} {
		if !strings.Contains(dump, line) {
			t.Errorf("配置缺失 %q", line)
		}
	}
	result, err = ParseCLIWithStdin([]string{"-f", "-", "--SocksPort", "0", "--ControlPort", "0"}, strings.NewReader("ControlPort auto\nSocksPort auto\n"))
	if err != nil || result.Config.ControlEnabled() || result.Config.SocksEnabled() {
		t.Fatal("显式禁用端口未覆盖 auto", err)
	}
	for _, bad := range [][]string{{"--UnknownOption", "1"}, {"--ControlPort"}, {"--ControlPort", "--hush"}} {
		if _, err := ParseCLI(bad); err == nil {
			t.Error("接受了非法参数", bad)
		}
	}
}
