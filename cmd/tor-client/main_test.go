// Package main provides tests for the Tor client executable.
package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestVersionFlag tests the -version flag
func TestVersionFlag(t *testing.T) {
	cmd := exec.Command(buildClientBinary(t), "-version")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	if err := cmd.Run(); err != nil {
		t.Fatalf("Failed to run with -version: %v", err)
	}

	output := stdout.String()
	if !strings.Contains(output, "go-tor version") {
		t.Errorf("Version output missing version string, got: %s", output)
	}
	if !strings.Contains(output, "Pure Go Tor client implementation") {
		t.Errorf("Version output missing description, got: %s", output)
	}
}

// TestInvalidConfigFile tests behavior with invalid config file
func TestInvalidConfigFile(t *testing.T) {
	cmd := exec.Command(buildClientBinary(t), "-config", "/nonexistent/config.torrc")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		t.Error("Expected error for non-existent config file, got nil")
	}

	output := stderr.String()
	if !strings.Contains(output, "Failed to load config file") {
		t.Errorf("Expected config file error message, got: %s", output)
	}
}

// TestInvalidLogLevel tests behavior with invalid log level
func TestInvalidLogLevel(t *testing.T) {
	cmd := exec.Command(buildClientBinary(t), "-log-level", "invalid")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		t.Error("Expected error for invalid log level, got nil")
	}

	output := stderr.String()
	if !strings.Contains(output, "Invalid configuration") && !strings.Contains(output, "invalid LogLevel") {
		t.Errorf("Expected log level error message, got: %s", output)
	}
}

// TestFlagParsing tests that flags are properly parsed
func TestFlagParsing(t *testing.T) {
	// Reset flags for testing
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)

	// Test default values
	configFile := flag.String("config", "", "Path to configuration file (torrc format)")
	socksPort := flag.Int("socks-port", 0, "SOCKS5 proxy port (default: auto-detect or 9050)")
	controlPort := flag.Int("control-port", 0, "Control protocol port (default: 9051)")
	metricsPort := flag.Int("metrics-port", 0, "HTTP metrics server port (default: 0 = disabled)")
	dataDir := flag.String("data-dir", "", "Data directory for persistent state (default: auto-detect)")
	logLevel := flag.String("log-level", "info", "Log level (debug, info, warn, error)")
	showVersion := flag.Bool("version", false, "Show version information")

	// Parse empty args (defaults)
	flag.CommandLine.Parse([]string{})

	if *configFile != "" {
		t.Errorf("Expected empty config file, got: %s", *configFile)
	}
	if *socksPort != 0 {
		t.Errorf("Expected socks port 0, got: %d", *socksPort)
	}
	if *controlPort != 0 {
		t.Errorf("Expected control port 0, got: %d", *controlPort)
	}
	if *metricsPort != 0 {
		t.Errorf("Expected metrics port 0, got: %d", *metricsPort)
	}
	if *dataDir != "" {
		t.Errorf("Expected empty data dir, got: %s", *dataDir)
	}
	if *logLevel != "info" {
		t.Errorf("Expected log level 'info', got: %s", *logLevel)
	}
	if *showVersion {
		t.Error("Expected version flag false, got true")
	}
}

// TestFlagParsingWithValues tests flag parsing with custom values
func TestFlagParsingWithValues(t *testing.T) {
	// Reset flags for testing
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)

	configFile := flag.String("config", "", "Path to configuration file (torrc format)")
	socksPort := flag.Int("socks-port", 0, "SOCKS5 proxy port")
	controlPort := flag.Int("control-port", 0, "Control protocol port")
	metricsPort := flag.Int("metrics-port", 0, "HTTP metrics server port")
	dataDir := flag.String("data-dir", "", "Data directory")
	logLevel := flag.String("log-level", "info", "Log level")

	// Parse with custom values
	args := []string{
		"-config", "/tmp/torrc",
		"-socks-port", "9150",
		"-control-port", "9151",
		"-metrics-port", "9152",
		"-data-dir", "/tmp/tor-data",
		"-log-level", "debug",
	}
	flag.CommandLine.Parse(args)

	if *configFile != "/tmp/torrc" {
		t.Errorf("Expected config file '/tmp/torrc', got: %s", *configFile)
	}
	if *socksPort != 9150 {
		t.Errorf("Expected socks port 9150, got: %d", *socksPort)
	}
	if *controlPort != 9151 {
		t.Errorf("Expected control port 9151, got: %d", *controlPort)
	}
	if *metricsPort != 9152 {
		t.Errorf("Expected metrics port 9152, got: %d", *metricsPort)
	}
	if *dataDir != "/tmp/tor-data" {
		t.Errorf("Expected data dir '/tmp/tor-data', got: %s", *dataDir)
	}
	if *logLevel != "debug" {
		t.Errorf("Expected log level 'debug', got: %s", *logLevel)
	}
}

// TestVersionVariable tests that version variables exist
func TestVersionVariable(t *testing.T) {
	if version == "" {
		t.Error("version variable should not be empty")
	}
	if buildTime == "" {
		t.Error("buildTime variable should not be empty")
	}
}

// buildClientBinary 在 Windows 上要显式指定扩展名，否则无法通过 os/exec 启动。
func buildClientBinary(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tor-client-test")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", path, ".").CombinedOutput(); err != nil {
		t.Fatalf("构建客户端失败 %v %s", err, out)
	}
	return path
}

// startOfflineClient 等待真实初始化完成，避免按固定时长猜测启动结果。
func startOfflineClient(t *testing.T, path string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		output.WriteString(line + "\n")
		if strings.HasPrefix(line, "DisableNetwork 1：") {
			cancel()
			_ = cmd.Wait()
			return output.String()
		}
	}
	err = cmd.Wait()
	t.Fatalf("客户端未完成离线初始化 %v %s %s", err, output.String(), stderr.String())
	return ""
}

func TestValidConfigFile(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "test.torrc")
	if err := os.WriteFile(configPath, []byte("DisableNetwork 1\nSocksPort 0\nControlPort 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	startOfflineClient(t, buildClientBinary(t), "-config", configPath, "-data-dir", dir)
}

func TestZeroConfigMode(t *testing.T) {
	out := startOfflineClient(t, buildClientBinary(t), "-disable-network", "-data-dir", t.TempDir())
	if !strings.Contains(out, "Using zero-configuration mode") || strings.Contains(out, "Connected to Tor network") {
		t.Fatalf("零配置模式状态错误 %s", out)
	}
}

func TestCustomPorts(t *testing.T) {
	out := startOfflineClient(t, buildClientBinary(t), "-disable-network", "-data-dir", t.TempDir(), "-socks-port", "19050", "-control-port", "19051")
	if !strings.Contains(out, "socks_port=19050") || !strings.Contains(out, "control_port=19051") {
		t.Fatal(out)
	}
}

func TestMetricsPortFlag(t *testing.T) {
	out := startOfflineClient(t, buildClientBinary(t), "-disable-network", "-data-dir", t.TempDir(), "-metrics-port", "19052")
	if !strings.Contains(out, "metrics_port=19052") {
		t.Fatal(out)
	}
}

func TestDataDirFlag(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custom-tor-data")
	startOfflineClient(t, buildClientBinary(t), "-disable-network", "-data-dir", dir)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Fatalf("未创建指定的数据目录 %s %v", dir, err)
	}
}

func TestAllLogLevels(t *testing.T) {
	path := buildClientBinary(t)
	for _, level := range []string{"debug", "info", "warn", "error"} {
		t.Run(level, func(t *testing.T) {
			startOfflineClient(t, path, "-disable-network", "-data-dir", t.TempDir(), "-log-level", level)
		})
	}
}
