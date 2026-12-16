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

func TestAnalyze_EUPathMTUBlackhole(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "eu-dslite", Host: "eu-login.game.example", Port: 443},
		DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DNS: &model.DNSDetails{QueryHost: "eu-login.game.example", LocalIPs: []string{"203.0.113.10"}}},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "203.0.113.10", DurationMS: 18.0},
		TLS:    &model.ProbeResult{Protocol: "tls", Success: false, ErrorCode: model.ErrTLSHandshakeTimeout, TLS: &model.TLSDetails{ServerName: "eu-login.game.example", TCPConnectMS: 18.0}},
		PMTU: &model.ProbeResult{
			Protocol:  "pmtu",
			Success:   false,
			ErrorCode: model.ErrPMTUReduced,
			PMTU: &model.PMTUDetails{
				MinMTU:        1280,
				MaxMTU:        1500,
				DiscoveredMTU: 1380,
				Method:        "udp-echo",
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if healthy {
		t.Fatalf("expected unhealthy verdict")
	}
	assertHasVerdict(t, verdicts, model.VerdictPathMTUBlackhole, 0.90)
}

func TestAnalyze_UDPBlockedWhileTCPOK(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "ru-battle-udp", Host: "battle.game.example", Port: 9000},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "198.51.100.5", DurationMS: 25.0},
		UDP: &model.ProbeResult{
			Protocol:  "udp",
			Success:   false,
			ErrorCode: model.ErrUDPHighLoss,
			UDP: &model.UDPDetails{
				RemoteAddr:      "198.51.100.5:9000",
				Mode:            "echo",
				Sent:            10,
				Received:        4,
				LossPercent:     60.0,
				JitterMS:        34.2,
				OutOfOrderCount: 2,
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if healthy {
		t.Fatalf("expected unhealthy verdict")
	}
	assertHasVerdict(t, verdicts, model.VerdictUDPBlockedOrThrottled, 0.90)
}

func TestAnalyze_QUICBlockedWhileHTTP2OK(t *testing.T) {
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "ru-h3", Host: "api.game.example", Port: 443},
		TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, ResolvedIP: "198.51.100.8"},
		HTTP:   &model.ProbeResult{Protocol: "http", Success: true, HTTP: &model.HTTPDetails{StatusCode: 200}},
		QUIC: &model.ProbeResult{
			Protocol:     "quic",
			Success:      false,
			ErrorCode:    model.ErrUDPTimeout,
			ErrorMessage: "timeout: no recent network activity",
			QUIC:         &model.QUICDetails{RemoteAddr: "198.51.100.8:443", ServerName: "api.game.example"},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if !healthy {
		t.Fatalf("expected warning-only (healthy=true) when HTTP/TCP works and only QUIC is blocked")
	}
	assertHasVerdict(t, verdicts, model.VerdictQUICBlockedOrFailed, 0.90)
}

func TestAnalyze_MTRSustainedLossAndDetour(t *testing.T) {
	// EU DTAG peaking congestion: loss starts at hop 2 and persists to destination.
	inputLoss := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "eu-dtag", Host: "fra.game.example", Port: 443},
		MTR: &model.ProbeResult{
			Protocol: "mtr",
			Success:  true,
			MTR: &model.MTRDetails{
				RemoteIP:      "203.0.113.50",
				ReachedTarget: true,
				Hops: []model.MTRHop{
					{TTL: 1, IP: "192.0.2.1", ASN: 3320, ISP: "DTAG", Country: "DE", LossPercent: 0, AvgMS: 8},
					{TTL: 2, IP: "192.0.2.2", ASN: 3320, ISP: "DTAG", Country: "DE", LossPercent: 12.0, AvgMS: 42},
					{TTL: 3, IP: "203.0.113.50", ASN: 13335, ISP: "Cloudflare", Country: "DE", ASNChanged: true, LossPercent: 12.0, AvgMS: 45},
				},
			},
		},
	}
	verdicts, healthy := diagnose.Analyze(inputLoss)
	if healthy {
		t.Fatalf("expected critical verdict on >=10%% sustained destination loss")
	}
	assertHasVerdict(t, verdicts, model.VerdictPeeringCongestionDetour, 0.85)

	// SEA -> US -> SG cross-continent detour.
	inputDetour := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "sea-detour", Host: "sg.game.example", Port: 443},
		MTR: &model.ProbeResult{
			Protocol: "mtr",
			Success:  true,
			MTR: &model.MTRDetails{
				RemoteIP:      "203.0.113.60",
				ReachedTarget: true,
				Hops: []model.MTRHop{
					{TTL: 1, IP: "192.0.2.10", ASN: 7713, ISP: "Telkom", Country: "ID", LossPercent: 0, AvgMS: 12},
					{TTL: 2, IP: "192.0.2.20", ASN: 174, ISP: "Cogent", Country: "US", ASNChanged: true, LossPercent: 0, AvgMS: 185},
					{TTL: 3, IP: "203.0.113.60", ASN: 13335, ISP: "Cloudflare", Country: "SG", ASNChanged: true, LossPercent: 0, AvgMS: 215},
				},
			},
		},
	}
	detourVerdicts, _ := diagnose.Analyze(inputDetour)
	assertHasVerdict(t, detourVerdicts, model.VerdictPeeringCongestionDetour, 0.80)
}

func TestAnalyze_MTRIntermediateICMPRateLimitNoFalsePositive(t *testing.T) {
	// Golden Rule: Hop 2 shows 60% loss due to router ICMP CoPP rate-limiting,
	// while destination hop 3 has 0% loss -> MUST be HEALTHY!
	input := &model.TargetDiagResult{
		Target: model.DiagTarget{Name: "copp-safe", Host: "ok.game.example", Port: 443},
		MTR: &model.ProbeResult{
			Protocol: "mtr",
			Success:  true,
			MTR: &model.MTRDetails{
				RemoteIP:      "203.0.113.70",
				ReachedTarget: true,
				Hops: []model.MTRHop{
					{TTL: 1, IP: "192.0.2.1", ASN: 3320, Country: "DE", LossPercent: 0, AvgMS: 5},
					{TTL: 2, IP: "192.0.2.2", ASN: 3356, Country: "DE", ASNChanged: true, LossPercent: 60.0, AvgMS: 12},
					{TTL: 3, IP: "203.0.113.70", ASN: 13335, Country: "DE", ASNChanged: true, LossPercent: 0, AvgMS: 15},
				},
			},
		},
	}

	verdicts, healthy := diagnose.Analyze(input)
	if !healthy {
		t.Fatalf("expected HEALTHY (no false positive on intermediate ICMP rate-limit), got %+v", verdicts)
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
