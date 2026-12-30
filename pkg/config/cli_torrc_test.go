package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTorrcMixedCase(t *testing.T) {
	args := []string{"-f", "-", "--TESTsocks=1", "socksPORT", "0", "controlPORT", "0", "safesocks", "ON"}
	body := "DisABleNetwork 1 # \"注释\nclientrejectinternaladdresses 0#行尾\nDataDirectory \"My # Dir\" #注释\n"
	res, err := ParseCLIWithStdin(args, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	cfg := res.Config
	if !cfg.DisableNetwork || cfg.ClientRejectInternalAddresses || !cfg.SafeSocks || !cfg.TestSocks || cfg.SocksEnabled() || cfg.ControlEnabled() || cfg.DataDirectory != "My # Dir" {
		t.Fatal("混写配置键、行尾注释或引号导致选项丢失")
	}
	for _, key := range []string{"disablenetwork", "USEBRIDGES", "CookieAuthentication", "clientonly"} {
		if err := LoadFromReader(strings.NewReader(key+" bad"), cfg); err == nil {
			t.Fatal("错误的网络布尔值被接受", key)
		}
	}
}

func TestTorrcIncludedService(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("ports#1", "hiddenserviceport 80 127.0.0.1:8080 # 端口一\n")
	path := write("torrc", "hiddenservicedir \"Site # A\"\n%include \"ports#1\" # 导入\nHiddenServicePort 443 127.0.0.1:8443\nHiddenServiceDir B\nHIDDENSERVICEPORT 22 127.0.0.1:2222\n")
	cfg := DefaultCLIConfig()
	if err := LoadFromFile(path, cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.OnionServices) != 3 || cfg.OnionServices[1].ServiceDir != "Site # A" || cfg.OnionServices[2].ServiceDir != "B" {
		t.Fatal("包含文件破坏了服务分组")
	}
	restored := DefaultCLIConfig()
	if err := LoadFromReader(strings.NewReader(DumpConfig(cfg, "short")), restored); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.HiddenServiceLines(), restored.HiddenServiceLines()) {
		t.Fatal("服务配置重新加载后顺序或取值改变")
	}
}

func TestParseCLI_FlagsAndPositional(t *testing.T) {
	dir := t.TempDir()
	torrc := filepath.Join(dir, "torrc")
	content := "SocksPort 9055\nControlPort 9056\nCookieAuthentication 1\nUnknownOption foo\n"
	if err := os.WriteFile(torrc, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ParseCLI([]string{"-f", torrc, "SocksPort", "9150"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Config.SocksPort != 9150 {
		t.Fatalf("SocksPort override: got %d", res.Config.SocksPort)
	}
	if res.Config.ControlPort != 9056 {
		t.Fatalf("ControlPort: got %d", res.Config.ControlPort)
	}
	if !res.Config.CookieAuthentication {
		t.Fatal("CookieAuthentication expected")
	}
	if res.Config.ConfigFile != torrc {
		t.Fatalf("Config.ConfigFile=%q want %q", res.Config.ConfigFile, torrc)
	}
}

func TestControlPortAddrPort(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		line, host string
		port       int
	}{
		{"ControlPort 127.0.0.1:9151\n", "127.0.0.1", 9151},
		{"ControlPort 9051\n", "127.0.0.1", 9051},
		{"ControlPort [::1]:9152\n", "::1", 9152},
	}
	for _, tc := range cases {
		torrc := filepath.Join(dir, "torrc")
		if err := os.WriteFile(torrc, []byte(tc.line), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		if err := LoadFromFile(torrc, cfg); err != nil {
			t.Fatalf("%q: %v", tc.line, err)
		}
		if cfg.ControlPort != tc.port || cfg.ControlListenAddr != tc.host {
			t.Fatalf("%q -> %s:%d, want %s:%d", tc.line, cfg.ControlListenAddr, cfg.ControlPort, tc.host, tc.port)
		}
	}
}

func TestLoadTorrcClientOptions(t *testing.T) {
	dir := t.TempDir()
	hsDir := filepath.Join(dir, "hs")
	torrc := filepath.Join(dir, "torrc")
	body := "SocksPort 127.0.0.1:9060 IsolateDestinations\n" +
		"Log notice file " + filepath.Join(dir, "tor.log") + "\n" +
		"HiddenServiceDir " + hsDir + "\n" +
		"HiddenServicePort 80 127.0.0.1:8080\n" +
		"ExitNodes $AAAA,$BBBB\n" +
		"StrictNodes 1\n" +
		"HashedControlPassword 16:660537E3E1CD49996044A3BF558097A981F539FEA2F9DA662B4626C1C2\n"
	if err := os.WriteFile(torrc, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	if err := LoadFromFile(torrc, cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.SocksPort != 9060 || cfg.SocksListenAddr != "127.0.0.1" {
		t.Fatalf("socks %s:%d", cfg.SocksListenAddr, cfg.SocksPort)
	}
	if !cfg.IsolateDestinations {
		t.Fatal("IsolateDestinations")
	}
	if cfg.LogLevel != "info" || cfg.LogFile == "" {
		t.Fatalf("log %s %s", cfg.LogLevel, cfg.LogFile)
	}
	if len(cfg.OnionServices) != 1 {
		t.Fatalf("onion services %d", len(cfg.OnionServices))
	}
	osvc := cfg.OnionServices[0]
	if osvc.ServiceDir != hsDir || osvc.VirtualPort != 80 || osvc.TargetAddr != "127.0.0.1:8080" {
		t.Fatalf("%+v", osvc)
	}
	if osvc.PoWDefensesEnabled {
		t.Fatal("PoW 默认应关闭")
	}
	if len(cfg.ExitNodes) != 2 || !cfg.StrictNodes {
		t.Fatalf("exitnodes %+v strict %v", cfg.ExitNodes, cfg.StrictNodes)
	}
	if cfg.HashedControlPassword == "" {
		t.Fatal("hashed password")
	}
}

func TestIncludeTorrc(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "extra.torrc")
	main := filepath.Join(dir, "torrc")
	if err := os.WriteFile(inc, []byte("ControlPort 9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte("%include extra.torrc\nSocksPort 9050\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	if err := LoadFromFile(main, cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ControlPort != 9999 {
		t.Fatalf("ControlPort %d", cfg.ControlPort)
	}
}

func TestParseCLI_LegacyFlagsOverrideTorrc(t *testing.T) {
	dir := t.TempDir()
	torrc := filepath.Join(dir, "torrc")
	if err := os.WriteFile(torrc, []byte("SocksPort 9055\nControlPort 9056\nDataDirectory /tmp/from-torrc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ParseCLI([]string{"-f", torrc, "-socks-port", "9150", "-control-port", "9151", "-data-dir", "/tmp/from-cli"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Config.SocksPort != 9150 || res.Config.ControlPort != 9151 {
		t.Fatalf("legacy flags must override torrc: socks=%d control=%d", res.Config.SocksPort, res.Config.ControlPort)
	}
	if res.Config.DataDirectory != "/tmp/from-cli" {
		t.Fatalf("data-dir override: %s", res.Config.DataDirectory)
	}
}

func TestParseCLI_HiddenServicePositional(t *testing.T) {
	dir := t.TempDir()
	hs := filepath.Join(dir, "hs")
	res, err := ParseCLI([]string{
		"SocksPort", "9070",
		"HiddenServiceDir", hs,
		"HiddenServicePort", "80", "127.0.0.1:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Config.OnionServices) != 1 {
		t.Fatalf("onion services: %d", len(res.Config.OnionServices))
	}
	osvc := res.Config.OnionServices[0]
	if osvc.ServiceDir != hs || osvc.VirtualPort != 80 || osvc.TargetAddr != "127.0.0.1:8080" {
		t.Fatalf("%+v", osvc)
	}
}

func TestParseCLI_MetricsAddr(t *testing.T) {
	res, err := ParseCLI([]string{"-metrics-port", "9052", "-metrics-addr", "0.0.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Config.EnableMetrics || res.Config.MetricsPort != 9052 {
		t.Fatalf("metrics port: enabled=%v port=%d", res.Config.EnableMetrics, res.Config.MetricsPort)
	}
	if res.Config.MetricsListenAddr != "0.0.0.0" {
		t.Fatalf("metrics addr: %q", res.Config.MetricsListenAddr)
	}
}

func TestParseCLI_HiddenServicePoWDefensesEnabled(t *testing.T) {
	dir := t.TempDir()
	hs := filepath.Join(dir, "hs")
	res, err := ParseCLI([]string{
		"HiddenServiceDir", hs,
		"HiddenServicePoWDefensesEnabled", "1",
		"HiddenServicePort", "80", "127.0.0.1:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Config.OnionServices) != 1 || !res.Config.OnionServices[0].PoWDefensesEnabled {
		t.Fatalf("%+v", res.Config.OnionServices)
	}
}
