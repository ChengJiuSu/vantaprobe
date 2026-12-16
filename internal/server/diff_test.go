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
