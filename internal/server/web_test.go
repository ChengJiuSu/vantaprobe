package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

func TestWebDashboardAndSummaryAPI(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	_ = store.SaveProbeRun(context.Background(), storage.ProbeRunRecord{
		TaskID: "ok-http", AgentID: "pop-ru-1", Region: "RU", Country: "RU", ASN: 12389,
		Target: "https://login.game.test/health", Protocol: "http", Success: true, CreatedAt: time.Now().UTC(),
	})
	_ = store.SaveProbeRun(context.Background(), storage.ProbeRunRecord{
		TaskID: "unv-pmtu", AgentID: "pop-ru-1", Region: "RU", Country: "RU", ASN: 12389,
		Target: "login.game.test:33434", Protocol: "pmtu", Success: false, ErrorCode: "PMTU_UNVERIFIABLE", CreatedAt: time.Now().UTC(),
	})
	_ = store.SaveDiagReport(context.Background(), storage.DiagReportRecord{
		ReportID:      "VP-20261216-WEB1",
		ProfileName:   "ru-dpi-check",
		Region:        "RU",
		Country:       "RU",
		ASN:           12389,
		ISP:           "Rostelecom",
		OverallStatus: "CRITICAL",
		Scope:         "ISP_REGIONAL_OUTAGE",
		VerdictCodes:  []string{"TLS_DPI_SNI_RST"},
		ReportJSON:    `{"report_id":"VP-20261216-WEB1"}`,
		CreatedAt:     time.Now().UTC(),
	})

	srv := server.New(config.DefaultServerConfig(), store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Embedded HTML dashboard serves at GET /
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "VantaProbe Console") {
		t.Fatalf("expected embedded Web UI at /, status=%d", resp.StatusCode)
	}

	// 1b. Embedded frontend script persists and restores language selection
	jsResp, err := http.Get(ts.URL + "/assets/app.js")
	if err != nil {
		t.Fatalf("GET /assets/app.js failed: %v", err)
	}
	jsBody, _ := io.ReadAll(jsResp.Body)
	_ = jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(jsBody), `LANG_STORAGE_KEY = "vantaprobe.lang"`) ||
		!strings.Contains(string(jsBody), "applyLang(loadSavedLang(), false)") {
		t.Fatalf("expected /assets/app.js to include language persistence, status=%d", jsResp.StatusCode)
	}

	// 2. Summary aggregation API returns ASN cluster
	sResp, err := http.Get(ts.URL + "/api/v1/summary")
	if err != nil {
		t.Fatalf("GET /api/v1/summary failed: %v", err)
	}
	defer sResp.Body.Close()
	var summary struct {
		RecentProbeTotal       int     `json:"recent_probe_total"`
		RecentProbeSuccessRate float64 `json:"recent_probe_success_rate"`
		CriticalReports        int     `json:"critical_reports"`
		ASNIncidents           []struct {
			Country     string `json:"country"`
			ASN         uint   `json:"asn"`
			VerdictCode string `json:"verdict_code"`
			Count       int    `json:"count"`
		} `json:"asn_incidents"`
	}
	if err := json.NewDecoder(sResp.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.RecentProbeTotal != 1 || summary.RecentProbeSuccessRate != 100.0 {
		t.Fatalf("expected PMTU_UNVERIFIABLE excluded from summary probe KPI (1 total, 100%%), got total=%d rate=%.1f",
			summary.RecentProbeTotal, summary.RecentProbeSuccessRate)
	}
	if summary.CriticalReports != 1 || len(summary.ASNIncidents) != 1 || summary.ASNIncidents[0].ASN != 12389 {
		t.Fatalf("unexpected summary payload: %+v", summary)
	}
}
