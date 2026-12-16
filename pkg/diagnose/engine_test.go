package diagnose_test

import (
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestAnalyze_RUTSPUSNIRST(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "ru-login", Host: "login.game.example", Port: 443},
		DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DNS: &model.DNSDetails{QueryHost: "login.game.example", LocalIPs: []string{"198.51.100.10"}}},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "198.51.100.10", DurationMS: 22.4},
		TLS: &model.ProbeResult{
			Protocol:     "tls",
			Success:      false,
			ErrorCode:    model.ErrTLSHandshakeRST,
			ErrorMessage: "read: connection reset by peer",
			TLS: &model.TLSDetails{
				ServerName:   "login.game.example",
				RemoteAddr:   "198.51.100.10:443",
				TCPConnectMS: 21.8,
				ControlSNIResult: &model.SNICtrlDiff{
					ControlSNI:   "control.example.com",
					TCPConnected: true,
					TLSResponded: true,
					HandshakeMS:  48.2,
				},
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if healthy {
		t.Fatalf("expected unhealthy verdict")
	}
	assertHasVerdict(t, verdicts, model.VerdictTLSDPISNIRST, 0.90)
}

func TestAnalyze_RU16KBThrottle(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "ru-patch-cdn", Host: "patch.game.example", Port: 443},
		DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DNS: &model.DNSDetails{QueryHost: "patch.game.example", LocalIPs: []string{"198.51.100.20"}}},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "198.51.100.20"},
		TLS:    &model.ProbeResult{Protocol: "tls", Success: true, TLS: &model.TLSDetails{ServerName: "patch.game.example"}},
		HTTP: &model.ProbeResult{
			Protocol:     "http",
			Success:      false,
			ErrorCode:    model.ErrHTTPBodyStall,
			ErrorMessage: "context deadline exceeded",
			HTTP: &model.HTTPDetails{
				URL:            "https://patch.game.example/manifest.bin",
				StatusCode:     200,
				TTFBMS:         38.0,
				BytesRead:      16384,
				StalledAtBytes: 16384,
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if healthy {
		t.Fatalf("expected unhealthy verdict")
	}
	assertHasVerdict(t, verdicts, model.VerdictTLSDPIThrottle16KB, 0.85)
}

func TestAnalyze_SEADNSPoisoning(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "id-login", Host: "login.game.example", Port: 443},
		DNS: &model.ProbeResult{
			Protocol: "dns",
			Success:  true,
			DNS: &model.DNSDetails{
				QueryHost:        "login.game.example",
				LocalResolver:    "system",
				ControlResolver:  "https://1.1.1.1/dns-query",
				LocalIPs:         []string{"10.10.10.10"},
				ControlIPs:       []string{"203.0.113.55"},
				HasSinkholeIP:    true,
				Diverged:         true,
				DivergenceReason: "local returned sinkhole IP",
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if healthy {
		t.Fatalf("expected unhealthy verdict")
	}
	assertHasVerdict(t, verdicts, model.VerdictDNSPoisoningOrHijack, 0.90)
}

func TestAnalyze_EUIPv6BrokenDualStack(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "eu-login", Host: "eu.game.example", Port: 443},
		DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DNS: &model.DNSDetails{QueryHost: "eu.game.example", LocalIPs: []string{"203.0.113.1", "2001:db8::1"}}},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "203.0.113.1", DurationMS: 18.0},
		TCPv6:  &model.ProbeResult{Protocol: "tcp", Success: false, ResolvedIP: "2001:db8::1", ErrorCode: model.ErrTCPTimeout, ErrorMessage: "i/o timeout"},
		TLS:    &model.ProbeResult{Protocol: "tls", Success: true, TLS: &model.TLSDetails{ServerName: "eu.game.example"}},
		HTTP:   &model.ProbeResult{Protocol: "http", Success: true, HTTP: &model.HTTPDetails{StatusCode: 200}},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if !healthy {
		t.Fatalf("expected healthy=true (warning-only) when IPv4 succeeds")
	}
	assertHasVerdict(t, verdicts, model.VerdictIPv6BrokenDualStack, 0.85)
}

func TestAnalyze_WAF451GeoBlock(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "api-edge", Host: "api.game.example", Port: 443},
		DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DNS: &model.DNSDetails{QueryHost: "api.game.example", LocalIPs: []string{"198.51.100.30"}}},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "198.51.100.30"},
		TLS:    &model.ProbeResult{Protocol: "tls", Success: true, TLS: &model.TLSDetails{ServerName: "api.game.example"}},
		HTTP: &model.ProbeResult{
			Protocol:  "http",
			Success:   false,
			ErrorCode: model.ErrHTTPBadStatus,
			HTTP: &model.HTTPDetails{
				URL:         "https://api.game.example/v1/login",
				StatusCode:  451,
				SafeHeaders: map[string]string{"Server": "cloudflare", "Cf-Ray": "89abc-DME"},
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if healthy {
		t.Fatalf("expected unhealthy verdict")
	}
	assertHasVerdict(t, verdicts, model.VerdictL7WAFOrGeoBlock, 0.85)
}

func TestAnalyze_Healthy(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "ok-login", Host: "ok.game.example", Port: 443},
		DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DNS: &model.DNSDetails{QueryHost: "ok.game.example", LocalIPs: []string{"203.0.113.1"}}},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "203.0.113.1"},
		TLS:    &model.ProbeResult{Protocol: "tls", Success: true, TLS: &model.TLSDetails{ServerName: "ok.game.example"}},
		HTTP:   &model.ProbeResult{Protocol: "http", Success: true, HTTP: &model.HTTPDetails{StatusCode: 200}},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if !healthy {
		t.Fatalf("expected healthy=true")
	}
	assertHasVerdict(t, verdicts, model.VerdictHealthy, 1.0)
}

func assertHasVerdict(t *testing.T, verdicts []model.Verdict, want model.VerdictCode, minConf float64) {
	t.Helper()
	for _, v := range verdicts {
		if v.Code == want {
			if v.Confidence < minConf {
				t.Fatalf("verdict %s confidence %.2f < %.2f", want, v.Confidence, minConf)
			}
			return
		}
	}
	t.Fatalf("expected verdict %s, got %+v", want, verdicts)
}
