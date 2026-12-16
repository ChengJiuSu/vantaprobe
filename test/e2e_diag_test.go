package test_test

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/dns"
	httpprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/http"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/tcp"
	tlsprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/tls"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestEndToEnd_GlobalGameOpsFaultSimulation(t *testing.T) {
	bundle := sim.GenerateCertBundle(
		t,
		[]string{"blocked-ru.game.test", "control.game.test", "stall-ru.game.test", "waf-edge.game.test", "healthy.game.test", "localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
	)

	// 1. RU TSPU SNI RST Simulator
	dpiIP, dpiPort := sim.StartSNIDPISimulator(t, []string{"blocked-ru.game.test"}, bundle)

	// 2. RU 16KB Stall Simulator
	stallSrv := sim.Start16KBStallServer(t, bundle)
	stallURL, _ := url.Parse(stallSrv.URL)
	stallPort, _ := strconv.Atoi(stallURL.Port())

	// 3. Edge WAF 451 Simulator
	wafSrv := sim.StartWAFServer(t, bundle, 451)
	wafURL, _ := url.Parse(wafSrv.URL)
	wafPort, _ := strconv.Atoi(wafURL.Port())

	// 4. Healthy Origin Simulator
	okSrv := sim.StartHealthyHTTPSServer(t, bundle)
	okURL, _ := url.Parse(okSrv.URL)
	okPort, _ := strconv.Atoi(okURL.Port())

	// 5. Mock Local ISP DNS (poisons "poisoned-sea.game.test") vs Control DoH
	ispDNS := sim.StartMockDNSServer(t, map[string][]string{
		"poisoned-sea.game.test": {"10.10.10.10"},
		"blocked-ru.game.test":   {dpiIP},
		"stall-ru.game.test":     {"127.0.0.1"},
		"waf-edge.game.test":     {"127.0.0.1"},
		"healthy.game.test":      {"127.0.0.1"},
	}, nil)
	dohSrv := sim.StartMockDoHServer(t, map[string][]string{
		"poisoned-sea.game.test": {"203.0.113.88"},
		"blocked-ru.game.test":   {dpiIP},
		"stall-ru.game.test":     {"127.0.0.1"},
		"waf-edge.game.test":     {"127.0.0.1"},
		"healthy.game.test":      {"127.0.0.1"},
	}, nil)

	reg := probe.NewRegistry()
	reg.Register(dns.New())
	reg.Register(tcp.New())
	reg.Register(&tlsprobe.Prober{RootCAs: bundle.RootPool})
	reg.Register(&httpprobe.Prober{RootCAs: bundle.RootPool})

	profile := &model.DiagProfile{
		SchemaVersion: model.SchemaVersion,
		Name:          "sim-global-game-ops",
		Region:        "GLOBAL",
		Timeout:       "500ms",
		DNS: &model.ProfileDNS{
			LocalResolver: ispDNS,
			ControlDoHURL: dohSrv.URL,
		},
		Targets: []model.DiagTarget{
			{
				Name:       "ru-sni-dpi",
				Host:       "blocked-ru.game.test",
				Port:       dpiPort,
				ControlSNI: "control.game.test",
			},
			{
				Name:           "ru-16kb-throttle",
				Host:           "stall-ru.game.test",
				Port:           stallPort,
				URL:            "https://stall-ru.game.test:" + strconv.Itoa(stallPort) + "/patch.bin",
				Check16KBStall: true,
			},
			{
				Name: "sea-dns-poison",
				Host: "poisoned-sea.game.test",
				Port: okPort,
			},
			{
				Name: "edge-waf-451",
				Host: "waf-edge.game.test",
				Port: wafPort,
				URL:  "https://waf-edge.game.test:" + strconv.Itoa(wafPort) + "/v1/login",
			},
			{
				Name:         "healthy-login",
				Host:         "healthy.game.test",
				Port:         okPort,
				URL:          "https://healthy.game.test:" + strconv.Itoa(okPort) + "/healthz",
				ExpectedSPKI: bundle.SPKI,
			},
		},
	}

	runner := diagnose.NewRunner(reg)
	report, err := runner.RunProfile(context.Background(), profile)
	if err != nil {
		t.Fatalf("RunProfile failed: %v", err)
	}
	if report.OverallStatus != "CRITICAL" {
		t.Fatalf("expected overall status CRITICAL, got %s", report.OverallStatus)
	}
	if len(report.Results) != 5 {
		t.Fatalf("expected 5 target results, got %d", len(report.Results))
	}

	wantByTarget := map[string]model.VerdictCode{
		"ru-sni-dpi":       model.VerdictTLSDPISNIRST,
		"ru-16kb-throttle": model.VerdictTLSDPIThrottle16KB,
		"sea-dns-poison":   model.VerdictDNSPoisoningOrHijack,
		"edge-waf-451":     model.VerdictL7WAFOrGeoBlock,
		"healthy-login":    model.VerdictHealthy,
	}

	for _, res := range report.Results {
		want := wantByTarget[res.Target.Name]
		found := false
		for _, v := range res.Verdicts {
			if v.Code == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("target %s: expected verdict %s, got %+v", res.Target.Name, want, res.Verdicts)
		}
	}
}
