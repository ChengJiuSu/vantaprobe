package storage_test

import (
	"context"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

func TestSQLiteStore_CRUDAndAggregation(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Agents
	err = store.UpsertAgent(ctx, storage.AgentRecord{
		ID:          "agent-ru-1",
		Name:        "moscow-rt",
		Region:      "RU",
		Country:     "RU",
		ASN:         12389,
		ISP:         "Rostelecom",
		Tags:        map[string]string{"region": "ru", "isp": "rostelecom"},
		Status:      "online",
		ConnectedAt: now,
		LastSeenAt:  now,
	})
	if err != nil {
		t.Fatalf("upsert agent: %v", err)
	}
	agents, err := store.ListAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].ASN != 12389 {
		t.Fatalf("unexpected agents: %+v err=%v", agents, err)
	}

	// 2. Probe runs
	err = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID:     "task-1",
		AgentID:    "agent-ru-1",
		Region:     "RU",
		Country:    "RU",
		ASN:        12389,
		Target:     "login.game.example:443",
		Protocol:   "tls",
		Success:    false,
		ErrorCode:  "TLS_HANDSHAKE_RST",
		DurationMS: 24.5,
		ResultJSON: `{"success":false}`,
		CreatedAt:  now,
	})
	if err != nil {
		t.Fatalf("save probe run: %v", err)
	}
	runs, err := store.ListProbeRuns(ctx, storage.ProbeRunFilter{
		Target: "login.game.example",
		ASN:    12389,
		Since:  now.Add(-5 * time.Minute),
	})
	if err != nil || len(runs) != 1 || runs[0].ErrorCode != "TLS_HANDSHAKE_RST" {
		t.Fatalf("unexpected probe runs: %+v err=%v", runs, err)
	}

	// 3. Diagnostic reports & ASN verdict count
	for _, id := range []string{"VP-20261216-0001", "VP-20261216-0002"} {
		err = store.SaveDiagReport(ctx, storage.DiagReportRecord{
			ReportID:      id,
			ProfileName:   "ru-dpi-check",
			Region:        "RU",
			Country:       "RU",
			ASN:           12389,
			ISP:           "Rostelecom",
			ClientIPAnon:  "95.165.10.0/24",
			OverallStatus: "CRITICAL",
			Scope:         "ISP_REGIONAL_OUTAGE",
			VerdictCodes:  []string{"TLS_DPI_SNI_RST"},
			ReportJSON:    `{"report_id":"` + id + `"}`,
			CreatedAt:     now,
		})
		if err != nil {
			t.Fatalf("save diag report: %v", err)
		}
	}

	got, err := store.GetDiagReport(ctx, "VP-20261216-0001")
	if err != nil || got == nil || got.ClientIPAnon != "95.165.10.0/24" {
		t.Fatalf("unexpected report fetch: %+v err=%v", got, err)
	}

	cnt, err := store.CountRecentReportsByASNVerdict(ctx, "RU", 12389, "TLS_DPI_SNI_RST", now.Add(-10*time.Minute))
	if err != nil || cnt != 2 {
		t.Fatalf("expected count=2, got %d err=%v", cnt, err)
	}

	// Duplicate report_id must be rejected instead of silently overwriting.
	dupErr := store.SaveDiagReport(ctx, storage.DiagReportRecord{
		ReportID:      "VP-20261216-0001",
		ProfileName:   "forged",
		OverallStatus: "HEALTHY",
		ReportJSON:    `{}`,
		CreatedAt:     now,
	})
	if dupErr != storage.ErrReportAlreadyExists {
		t.Fatalf("expected ErrReportAlreadyExists on duplicate report_id, got %v", dupErr)
	}
}
