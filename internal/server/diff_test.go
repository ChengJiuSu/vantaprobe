package server_test

import (
	"context"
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
