package client

import (
	"strings"
	"testing"

	"github.com/opd-ai/go-tor/pkg/config"
)

func TestConfiguredOnionLimits(t *testing.T) {
	cfg := config.DefaultCLIConfig()
	text := "HiddenServiceDir one\nHiddenServicePort 80 127.0.0.1:1\nHiddenServicePort 80 127.0.0.1:2\nHiddenServiceMaxStreams 7\nHiddenServiceMaxStreamsCloseCircuit 1\nHiddenServiceDir two\nHiddenServicePort 443 127.0.0.1:3\n"
	if err := config.LoadFromReader(strings.NewReader(text), cfg); err != nil {
		t.Fatal(err)
	}
	services := (&Client{config: cfg}).configuredOnionServices()
	if len(services) != 2 || len(services[0].PortTargets[80]) != 2 || services[0].MaxStreams != 7 || !services[0].MaxStreamsCloseCircuit || services[1].MaxStreams != 0 || services[1].MaxStreamsCloseCircuit {
		t.Fatal("服务目录的端口映射或流限制合并有误")
	}
	for _, setting := range []string{"HiddenServiceMaxStreams -1", "HiddenServiceMaxStreams 65536", "HiddenServiceMaxStreamsCloseCircuit 2"} {
		if err := config.LoadFromReader(strings.NewReader(text+setting+"\n"), config.DefaultCLIConfig()); err == nil {
			t.Fatal("无效流限制被接受", setting)
		}
	}
}
