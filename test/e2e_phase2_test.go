package test_test

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/dns"
	httpprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/http"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/mtr"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/pmtu"
	quicprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/quic"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/tcp"
	tlsprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/tls"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/udp"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestEndToEnd_Phase2DeepDiagnosticsSimulation(t *testing.T) {
	bundle := sim.GenerateCertBundle(
		t,
		[]string{"udp-loss.game.test", "quic-blocked.game.test", "pmtu-blackhole.game.test", "h3-healthy.game.test", "localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
	)

	// Healthy TCP/HTTPS origin for cross-checking UDP/QUIC failures.
	okSrv := sim.StartHealthyHTTPSServer(t, bundle)
	okURL, _ := url.Parse(okSrv.URL)
	okPort, _ := strconv.Atoi(okURL.Port())

	// 1. Degraded UDP game gateway (33% loss + jitter + reorder)
	_, udpPort := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{
		DropEveryN:  3,
		JitterDelay: 20 * time.Millisecond,
		ReorderPair: true,
	})

	// 2. Blocked UDP/QUIC listener (100% drop) while HTTPS over TCP succeeds
	_, blockedQUICPort := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{DropEveryN: 1})

	// 3. EU DS-Lite Path MTU blackhole at 1380 bytes
	_, pmtuPort := sim.StartPMTUBlackholeEcho(t, 1380)

	// 4. Healthy QUIC/HTTP3 server
	_, healthyH3Port := sim.StartQUICHTTP3Server(t, bundle, 200)

	// Mock local DNS and matching control DoH resolving test hosts to 127.0.0.1
	dnsRecords := map[string][]string{
		"udp-loss.game.test":       {"127.0.0.1"},
		"quic-blocked.game.test":   {"127.0.0.1"},
		"pmtu-blackhole.game.test": {"127.0.0.1"},
		"h3-healthy.game.test":     {"127.0.0.1"},
	}
	ispDNS := sim.StartMockDNSServer(t, dnsRecords, nil)
	dohSrv := sim.StartMockDoHServer(t, dnsRecords, nil)

	reg := probe.NewRegistry()
	reg.Register(dns.New())
	reg.Register(tcp.New())
	reg.Register(&tlsprobe.Prober{RootCAs: bundle.RootPool})
	reg.Register(&httpprobe.Prober{RootCAs: bundle.RootPool})
	reg.Register(udp.New())
	reg.Register(&quicprobe.Prober{RootCAs: bundle.RootPool})
	reg.Register(mtr.New(nil))
	reg.Register(pmtu.New())

	profile := &model.DiagProfile{
		SchemaVersion: model.SchemaVersion,
		Name:          "sim-phase2-deep-diag",
		Region:        "RU-SEA-EU",
		Timeout:       "1500ms",
		DNS:           &model.ProfileDNS{LocalResolver: ispDNS, ControlDoHURL: dohSrv.URL},
		Targets: []model.DiagTarget{
			{
				Name:      "sea-udp-loss",
				Host:      "udp-loss.game.test",
				Port:      okPort,
				ResolveIP: "127.0.0.1",
				CheckUDP:  true,
				UDPPort:   udpPort,
			},
			{
				Name:      "ru-quic-blocked",
				Host:      "quic-blocked.game.test",
				Port:      okPort,
				URL:       "https://quic-blocked.game.test:" + strconv.Itoa(okPort) + "/health",
				ResolveIP: "127.0.0.1",
				CheckQUIC: true,
				QUICPort:  blockedQUICPort,
			},
			{
				Name:            "eu-pmtu-blackhole",
				Host:            "pmtu-blackhole.game.test",
				Port:            okPort,
				ResolveIP:       "127.0.0.1",
				CheckPMTU:       true,
				PMTUPort:        pmtuPort,
				PMTUExpectReply: true,
			},
			{
				Name:      "healthy-h3",
				Host:      "h3-healthy.game.test",
				Port:      okPort,
				ResolveIP: "127.0.0.1",
				CheckQUIC: true,
				QUICPort:  healthyH3Port,
			},
		},
	}

	runner := diagnose.NewRunner(reg)
	report, err := runner.RunProfile(context.Background(), profile)
	if err != nil {
		t.Fatalf("RunProfile failed: %v", err)
	}

	want := map[string]model.VerdictCode{
		"sea-udp-loss":      model.VerdictUDPBlockedOrThrottled,
		"ru-quic-blocked":   model.VerdictQUICBlockedOrFailed,
		"eu-pmtu-blackhole": model.VerdictPathMTUBlackhole,
		"healthy-h3":        model.VerdictHealthy,
	}
	for _, r := range report.Results {
		expected := want[r.Target.Name]
		found := false
		for _, v := range r.Verdicts {
			if v.Code == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("target %s: expected verdict %s, got %+v", r.Target.Name, expected, r.Verdicts)
		}
	}
}
