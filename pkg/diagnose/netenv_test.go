package diagnose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestCheckHostsFileForTargets_ScopedOnlyToTargets(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	content := strings.Join([]string{
		"# comment",
		"127.0.0.1 localhost secret-internal.corp",
		"10.0.0.99 login.game.example # old accelerator entry",
		"192.168.1.5 unrelated.private.lan",
	}, "\n")
	if err := os.WriteFile(hostsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	profile := &model.DiagProfile{
		Name: "test",
		Targets: []model.DiagTarget{
			{Name: "login", Host: "login.game.example"},
			{Name: "cdn", Host: "cdn.game.example"},
		},
	}
	matches := checkHostsFileForTargets(hostsPath, profile)
	if len(matches) != 1 || matches[0].Host != "login.game.example" || matches[0].MappedIP != "10.0.0.99" {
		t.Fatalf("expected only target host override, got %+v", matches)
	}
}

func TestCollectClientNetEnv_MobilePlatformInjectionAndSanitization(t *testing.T) {
	clientCtx := &model.ClientContext{
		Source:  "android-sdk",
		OS:      "android",
		Arch:    "arm64",
		HasIPv4: true,
	}
	injected := &model.ClientNetEnv{
		Platform:          "android",
		DeviceModel:       "Pixel 9",
		OSVersion:         "Android 15",
		ActiveNetworkType: "wifi",
		DefaultGateway:    "192.168.1.1",
		DefaultInterface:  "wlan0",
		DNSServers:        []string{"223.5.5.5", "114.114.114.114"},
		Interfaces: []model.NetworkInterfaceInfo{
			{Name: "wlan0", Type: "wifi", MTU: 1500, IPv4s: []string{"192.168.1.42"}, IsUp: true},
			{Name: "tun0", Type: "vpn", MTU: 1400, IPv4s: []string{"10.8.0.2"}, IsUp: true, IsVPN: true},
		},
		SystemProxy: &model.SystemProxyInfo{
			Enabled:   true,
			HTTPProxy: "http://alice:secretpass@127.0.0.1:7890",
			PACURL:    "http://proxy.local/auto.pac?token=abc123",
			Source:    "android-linkprops",
		},
	}

	env := CollectClientNetEnv(&model.DiagProfile{Name: "mobile"}, clientCtx, injected)
	if env.Platform != "android" || env.DeviceModel != "Pixel 9" {
		t.Fatalf("unexpected injected env: %+v", env)
	}
	if strings.Contains(env.SystemProxy.HTTPProxy, "secretpass") || strings.Contains(env.SystemProxy.PACURL, "abc123") {
		t.Fatalf("proxy credentials/tokens leaked: %+v", env.SystemProxy)
	}
	if !clientCtx.ProxyDetected || !clientCtx.VPNDetected || clientCtx.NetworkType != "wifi" {
		t.Fatalf("expected synced ClientContext proxy/VPN/networkType, got %+v", clientCtx)
	}
	if len(clientCtx.LocalResolvers) != 2 || clientCtx.LocalResolvers[0] != "223.5.5.5" {
		t.Fatalf("expected synced DNS servers, got %+v", clientCtx.LocalResolvers)
	}
	if len(env.Checks) == 0 {
		t.Fatalf("expected populated environment checks")
	}
}

func TestComputeHealthScore(t *testing.T) {
	if s := ComputeHealthScore([]model.TargetDiagResult{{Healthy: true}}, nil); s != 100 {
		t.Fatalf("expected 100 for healthy report, got %d", s)
	}
	s := ComputeHealthScore(
		[]model.TargetDiagResult{
			{Healthy: false, Verdicts: []model.Verdict{{Severity: model.SeverityCritical}}},
		},
		[]model.Verdict{{Severity: model.SeverityWarning}},
	)
	if s != 65 {
		t.Fatalf("expected 65 (100 - 25 - 10), got %d", s)
	}
}
