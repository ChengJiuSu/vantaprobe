package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestAnonymizeIP(t *testing.T) {
	if got := server.AnonymizeIP("95.165.42.199"); got != "95.165.42.0/24" {
		t.Fatalf("unexpected ipv4 anon: %s", got)
	}
	if got := server.AnonymizeIP("2001:db8:85a3:1234::8a2e:370:7334"); got != "2001:db8:85a3::/48" {
		t.Fatalf("unexpected ipv6 anon: %s", got)
	}
}

func TestComputeBaselineDiff_Scopes(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	failingReport := &model.DiagReport{
		ReportID:      "VP-20261216-T001",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "login", Host: "login.game.example"},
				Healthy: false,
				Verdicts: []model.Verdict{
					{Code: model.VerdictTLSDPISNIRST, Severity: model.SeverityCritical},
				},
			},
		},
	}

	// Case 1: No baseline yet
	d1, err := server.ComputeBaselineDiff(ctx, store, failingReport, "RU", 12389, 30*time.Minute)
	if err != nil || d1.Scope != server.ScopeNoBaseline {
		t.Fatalf("expected NO_BASELINE, got %+v err=%v", d1, err)
	}

	// Case 2: Same ASN (AS12389) fails while EU (AS3320) succeeds -> ISP_REGIONAL_OUTAGE
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{TaskID: "t1", AgentID: "ru-1", Country: "RU", ASN: 12389, Target: "login.game.example:443", Protocol: "tls", Success: false, CreatedAt: now})
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{TaskID: "t2", AgentID: "ru-2", Country: "RU", ASN: 12389, Target: "login.game.example:443", Protocol: "tls", Success: false, CreatedAt: now})
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{TaskID: "t3", AgentID: "eu-1", Country: "DE", ASN: 3320, Target: "login.game.example:443", Protocol: "tls", Success: true, CreatedAt: now})
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{TaskID: "t4", AgentID: "eu-2", Country: "DE", ASN: 3320, Target: "login.game.example:443", Protocol: "tls", Success: true, CreatedAt: now})

	d2, err := server.ComputeBaselineDiff(ctx, store, failingReport, "RU", 12389, 30*time.Minute)
	if err != nil || d2.Scope != server.ScopeISPRegionalOutage {
		t.Fatalf("expected ISP_REGIONAL_OUTAGE, got %+v err=%v", d2, err)
	}

	// Case 3: Player on healthy EU ASN (AS3320) reports failure -> SINGLE_USER_LOCAL
	d3, err := server.ComputeBaselineDiff(ctx, store, failingReport, "DE", 3320, 30*time.Minute)
	if err != nil || d3.Scope != server.ScopeSingleUserLocal {
		t.Fatalf("expected SINGLE_USER_LOCAL, got %+v err=%v", d3, err)
	}
}

func TestComputeBaselineDiff_IsolatesProtocols(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// 9 passing TCP baseline probes + 2 failing HTTP baseline probes on the same host/ASN.
	for i := 0; i < 9; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "tcp-ok", AgentID: "eu-1", Country: "DE", ASN: 3320,
			Target: "api.game.example:443", Protocol: "tcp", Success: true, CreatedAt: now,
		})
	}
	for i := 0; i < 2; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "http-fail", AgentID: "eu-1", Country: "DE", ASN: 3320,
			Target: "https://api.game.example/health", Protocol: "http", Success: false, ErrorCode: "HTTP_BAD_STATUS", CreatedAt: now,
		})
	}

	// Player report: TCP OK, HTTP 502 failed.
	report := &model.DiagReport{
		ReportID:      "VP-20261216-ISO1",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "api", Host: "api.game.example"},
				TCPv4:   &model.ProbeResult{Protocol: "tcp", Success: true},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBadStatus},
				Healthy: false,
				Verdicts: []model.Verdict{
					{Code: model.VerdictL7OriginError, Severity: model.SeverityCritical},
				},
			},
		},
	}

	diff, err := server.ComputeBaselineDiff(ctx, store, report, "DE", 3320, 30*time.Minute)
	if err != nil {
		t.Fatalf("ComputeBaselineDiff failed: %v", err)
	}
	if diff.Scope == server.ScopeSingleUserLocal {
		t.Fatalf("protocol mixing bug: 9 passing TCP runs masked failing HTTP baseline! diff=%+v", diff)
	}
	if len(diff.Targets) != 1 || diff.Targets[0].Protocol != "http" {
		t.Fatalf("expected protocol=http baseline comparison, got %+v", diff.Targets)
	}
}

func TestComputeBaselineDiff_IsolatesDomainPortAndHTTPPath(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Insert passing HTTP runs on OTHER domains, ports, and paths that share substring "api.game.example":
	decoyTargets := []string{
		"https://staging-api.game.example/v1/login",
		"https://api.game.example.other.net/v1/login",
		"https://api.game.example:8443/v1/login",
		"https://api.game.example/health",
	}
	for _, dt := range decoyTargets {
		for i := 0; i < 3; i++ {
			_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
				TaskID: "decoy-ok", AgentID: "eu-1", Country: "DE", ASN: 3320,
				Target: dt, Protocol: "http", Success: true, CreatedAt: now,
			})
		}
	}
	// Insert 2 genuine failing runs on the exact endpoint: https://api.game.example/v1/login (port 443)
	for i := 0; i < 2; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "real-fail", AgentID: "eu-1", Country: "DE", ASN: 3320,
			Target: "https://api.game.example/v1/login", Protocol: "http", Success: false, ErrorCode: "HTTP_BAD_STATUS", CreatedAt: now,
		})
	}

	report := &model.DiagReport{
		ReportID:      "VP-20261216-DOM1",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target: model.DiagTarget{
					Name: "login-api",
					Host: "api.game.example",
					Port: 443,
					URL:  "https://api.game.example/v1/login",
				},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBadStatus},
				Healthy: false,
				Verdicts: []model.Verdict{
					{Code: model.VerdictL7OriginError, Severity: model.SeverityCritical},
				},
			},
		},
	}

	diff, err := server.ComputeBaselineDiff(ctx, store, report, "DE", 3320, 30*time.Minute)
	if err != nil {
		t.Fatalf("ComputeBaselineDiff failed: %v", err)
	}
	if diff.Scope == server.ScopeSingleUserLocal {
		t.Fatalf("cross-domain/port/path contamination! diff=%+v", diff)
	}
	if len(diff.Targets) != 1 || diff.Targets[0].GlobalSamples != 2 || diff.Targets[0].SameASNSamples != 2 {
		t.Fatalf("expected exactly 2 matching baseline samples (zero decoys), got %+v", diff.Targets)
	}
}

func TestComputeBaselineDiff_UnverifiablePMTU_IPv6_QueryAndHighTraffic(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Case A (#3): Unverifiable PMTU must NOT override HTTP 503 baseline scope.
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "pmtu-fail", AgentID: "ru-1", Country: "RU", ASN: 12389,
		Target: "svc.game.example:33434", Protocol: "pmtu", Success: false, ErrorCode: "PMTU_UNVERIFIABLE", CreatedAt: now,
	})
	for i := 0; i < 3; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "http-ok", AgentID: "ru-1", Country: "RU", ASN: 12389,
			Target: "https://svc.game.example/v1/login", Protocol: "http", Success: true, CreatedAt: now,
		})
	}
	repA := &model.DiagReport{
		ReportID:      "VP-20261216-PMTU1",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "svc", Host: "svc.game.example", Port: 443, URL: "https://svc.game.example/v1/login"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBadStatus, HTTP: &model.HTTPDetails{StatusCode: 503}},
				PMTU:    &model.ProbeResult{Protocol: "pmtu", Success: false, ErrorCode: model.ErrPMTUUnverifiable, PMTU: &model.PMTUDetails{Unverifiable: true}},
				Healthy: false,
			},
		},
	}
	diffA, err := server.ComputeBaselineDiff(ctx, store, repA, "RU", 12389, 30*time.Minute)
	if err != nil {
		t.Fatalf("Case A diff error: %v", err)
	}
	if diffA.Scope != server.ScopeSingleUserLocal || diffA.Targets[0].Protocol != "http" {
		t.Fatalf("Case A: PMTU_UNVERIFIABLE interfered with HTTP baseline! got scope=%s targets=%+v", diffA.Scope, diffA.Targets)
	}

	// Case B (#4): IPv6 HTTP URL baseline matching (https://[2001:db8::1]/health).
	for i := 0; i < 2; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "v6-fail", AgentID: "eu-1", Country: "DE", ASN: 3320,
			Target: "https://[2001:0db8::0001]/health", Protocol: "http", Success: false, CreatedAt: now,
		})
	}
	repB := &model.DiagReport{
		ReportID:      "VP-20261216-IPV6B",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "v6-http", Host: "2001:db8::1", Port: 443, URL: "https://[2001:db8::1]/health"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBadStatus},
				Healthy: false,
			},
		},
	}
	diffB, err := server.ComputeBaselineDiff(ctx, store, repB, "DE", 3320, 30*time.Minute)
	if err != nil {
		t.Fatalf("Case B diff error: %v", err)
	}
	if diffB.Scope == server.ScopeNoBaseline || diffB.Targets[0].SameASNSamples != 2 {
		t.Fatalf("Case B: IPv6 HTTP baseline failed to match! got %+v", diffB)
	}

	// Case C (#5): URL with query parameters and no trailing slash (https://api.test?region=eu).
	for i := 0; i < 2; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "q-ok", AgentID: "eu-1", Country: "DE", ASN: 3320,
			Target: "https://api.test?region=eu", Protocol: "http", Success: true, CreatedAt: now,
		})
	}
	repC := &model.DiagReport{
		ReportID:      "VP-20261216-QRY1",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "api-q", Host: "api.test", Port: 443, URL: "https://api.test?region=eu"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBadStatus},
				Healthy: false,
			},
		},
	}
	diffC, err := server.ComputeBaselineDiff(ctx, store, repC, "DE", 3320, 30*time.Minute)
	if err != nil {
		t.Fatalf("Case C diff error: %v", err)
	}
	if diffC.Scope != server.ScopeSingleUserLocal || diffC.Targets[0].SameASNSamples != 2 {
		t.Fatalf("Case C: query-param URL failed to match baseline! got %+v", diffC)
	}

	// Case D (#6): High-traffic decoy paths (600 newer runs on /health) must NEVER truncate /v1/login baseline!
	tLogin := now.Add(-2 * time.Minute)
	for i := 0; i < 2; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "login-fail", AgentID: "sea-1", Country: "SG", ASN: 7473,
			Target: "https://busy.game.example/v1/login", Protocol: "http", Success: false, CreatedAt: tLogin,
		})
	}
	tHealth := now.Add(-1 * time.Minute)
	for i := 0; i < 600; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "health-spam", AgentID: "sea-1", Country: "SG", ASN: 7473,
			Target: "https://busy.game.example/health", Protocol: "http", Success: true, CreatedAt: tHealth.Add(time.Duration(i) * time.Millisecond),
		})
	}
	repD := &model.DiagReport{
		ReportID:      "VP-20261216-HIGH1",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "busy-login", Host: "busy.game.example", Port: 443, URL: "https://busy.game.example/v1/login"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBadStatus},
				Healthy: false,
			},
		},
	}
	diffD, err := server.ComputeBaselineDiff(ctx, store, repD, "SG", 7473, 30*time.Minute)
	if err != nil {
		t.Fatalf("Case D diff error: %v", err)
	}
	if diffD.Scope == server.ScopeNoBaseline || diffD.Targets[0].SameASNSamples != 2 {
		t.Fatalf("Case D: high-traffic /health truncated /v1/login baseline! got %+v", diffD)
	}
}

func TestComputeBaselineDiff_ExcludesUnverifiablePMTUBaselineAndPreservesSameASNUnderGlobalLoad(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// 1. PMTU_UNVERIFIABLE baseline runs on AS12389 must NOT be counted as failed baseline samples.
	for i := 0; i < 4; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "pmtu-unv", AgentID: "ru-1", Country: "RU", ASN: 12389,
			Target: "mtu.game.example:33434", Protocol: "pmtu", Success: false, ErrorCode: string(model.ErrPMTUUnverifiable), CreatedAt: now,
		})
	}
	repPMTU := &model.DiagReport{
		ReportID:      "VP-20261216-PMTU2",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "mtu-target", Host: "mtu.game.example", PMTUPort: 33434},
				PMTU:    &model.ProbeResult{Protocol: "pmtu", Success: false, ErrorCode: model.ErrPMTUReduced, PMTU: &model.PMTUDetails{DiscoveredMTU: 1380}},
				Healthy: false,
			},
		},
	}
	diffPMTU, err := server.ComputeBaselineDiff(ctx, store, repPMTU, "RU", 12389, 30*time.Minute)
	if err != nil {
		t.Fatalf("PMTU diff error: %v", err)
	}
	if diffPMTU.Scope != server.ScopeNoBaseline || diffPMTU.Targets[0].GlobalSamples != 0 {
		t.Fatalf("expected PMTU_UNVERIFIABLE runs excluded from baseline (NO_BASELINE, 0 samples), got %+v", diffPMTU)
	}

	// 2. High global traffic (300 newer passing runs from EU AS3320 on the EXACT SAME URL)
	// must NOT evict 2 older failing runs from RU AS12389!
	tRU := now.Add(-5 * time.Minute)
	for i := 0; i < 2; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "ru-fail", AgentID: "ru-1", Country: "RU", ASN: 12389,
			Target: "https://global.game.example/v1/login", Protocol: "http", Success: false, ErrorCode: "HTTP_BODY_STALL", CreatedAt: tRU.Add(time.Duration(i) * time.Second),
		})
	}
	tEU := now.Add(-1 * time.Minute)
	for i := 0; i < 300; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "eu-flood", AgentID: "eu-1", Country: "DE", ASN: 3320,
			Target: "https://global.game.example/v1/login", Protocol: "http", Success: true, CreatedAt: tEU.Add(time.Duration(i) * time.Millisecond),
		})
	}
	repRU := &model.DiagReport{
		ReportID:      "VP-20261216-FLOOD1",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "global-login", Host: "global.game.example", Port: 443, URL: "https://global.game.example/v1/login"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBodyStall},
				Healthy: false,
			},
		},
	}
	diffRU, err := server.ComputeBaselineDiff(ctx, store, repRU, "RU", 12389, 30*time.Minute)
	if err != nil {
		t.Fatalf("RU flood diff error: %v", err)
	}
	if diffRU.Scope != server.ScopeISPRegionalOutage || diffRU.Targets[0].SameASNSamples != 2 {
		t.Fatalf("same-ASN samples truncated under global load! expected ISP_REGIONAL_OUTAGE with 2 same-ASN samples, got %+v", diffRU)
	}
}

func TestComputeBaselineDiff_PeerBaselineAndDefeatsDatacenterBias(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	savePeer := func(id, country string, asn uint, healthy bool) {
		rep := model.DiagReport{
			ReportID:      id,
			ProfileName:   "web-self-check",
			OverallStatus: "HEALTHY",
			Results: []model.TargetDiagResult{
				{
					Target:  model.DiagTarget{Name: "login", Host: "login.peer.example", Port: 443, URL: "https://login.peer.example/health"},
					HTTP:    &model.ProbeResult{Protocol: "http", Success: healthy},
					Healthy: healthy,
				},
			},
		}
		if !healthy {
			rep.OverallStatus = "CRITICAL"
			rep.Results[0].Verdicts = []model.Verdict{{Code: model.VerdictTLSDPIThrottle16KB, Severity: model.SeverityCritical}}
		}
		raw, _ := json.Marshal(rep)
		if err := store.SaveDiagReport(ctx, storage.DiagReportRecord{
			ReportID:      id,
			ProfileName:   rep.ProfileName,
			Country:       country,
			ASN:           asn,
			OverallStatus: rep.OverallStatus,
			ReportJSON:    string(raw),
			CreatedAt:     now,
		}); err != nil {
			t.Fatalf("save peer %s: %v", id, err)
		}
	}

	failingUser := &model.DiagReport{
		ReportID:      "VP-CURR-FAIL",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "login", Host: "login.peer.example", Port: 443, URL: "https://login.peer.example/health"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: false, ErrorCode: model.ErrHTTPBodyStall},
				Healthy: false,
			},
		},
	}

	// 1. Zero-Agent Peer-Only: 3 healthy peers in AS3320 -> failing user in AS3320 is SINGLE_USER_LOCAL (source=peer).
	for i := 0; i < 3; i++ {
		savePeer(fmt.Sprintf("VP-PEER-DE-%d", i), "DE", 3320, true)
	}
	d1, err := server.ComputeBaselineDiff(ctx, store, failingUser, "DE", 3320, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Scope != server.ScopeSingleUserLocal || d1.BaselineSource != "peer" {
		t.Fatalf("expected SINGLE_USER_LOCAL via peer baseline, got %+v", d1)
	}

	// 2. Zero-Agent Peer-Only: 2 failing peers in RU AS12389 while DE AS3320 peers are healthy -> ISP_REGIONAL_OUTAGE.
	savePeer("VP-PEER-RU-1", "RU", 12389, false)
	savePeer("VP-PEER-RU-2", "RU", 12389, false)
	d2, err := server.ComputeBaselineDiff(ctx, store, failingUser, "RU", 12389, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Scope != server.ScopeISPRegionalOutage || d2.BaselineSource != "peer" {
		t.Fatalf("expected ISP_REGIONAL_OUTAGE via peer baseline, got %+v", d2)
	}

	// 3. Defeat Datacenter Bias (peer+pop): Cloud PoP probes are 100% healthy,
	//    but 2 real peer users in RU AS12389 are failing -> must stay ISP_REGIONAL_OUTAGE (source=peer+pop)!
	for i := 0; i < 5; i++ {
		_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
			TaskID: "pop-ok", AgentID: "cloud-eu-1", Country: "DE", ASN: 24940,
			Target: "https://login.peer.example/health", Protocol: "http", Success: true, CreatedAt: now,
		})
	}
	d3, err := server.ComputeBaselineDiff(ctx, store, failingUser, "RU", 12389, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if d3.Scope != server.ScopeISPRegionalOutage || d3.BaselineSource != "peer+pop" {
		t.Fatalf("expected peer+pop ISP_REGIONAL_OUTAGE overriding datacenter bias, got %+v", d3)
	}
}
