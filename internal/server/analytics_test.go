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

func TestAnalyticsHeatmapAPI_ProbesReportsAndAssets(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	ctx := context.Background()

	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "hm-1", AgentID: "pop-ru-1", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom",
		Target: "login.game.test:443", Protocol: "tls", Success: false, ErrorCode: "TLS_HANDSHAKE_RST", DurationMS: 45, CreatedAt: now.Add(-10 * time.Minute),
	})
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "hm-2", AgentID: "pop-de-1", Region: "EU", Country: "DE", ASN: 3320, ISP: "DTAG",
		Target: "https://login.game.test/health", Protocol: "http", Success: true, DurationMS: 180, CreatedAt: now.Add(-5 * time.Minute),
	})
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "hm-old", AgentID: "pop-de-1", Region: "EU", Country: "DE", ASN: 3320, ISP: "DTAG",
		Target: "https://login.game.test/health", Protocol: "http", Success: true, DurationMS: 80, CreatedAt: now.Add(-40 * 24 * time.Hour),
	})
	_ = store.SaveDiagReport(ctx, storage.DiagReportRecord{
		ReportID: "VP-HM-1", ProfileName: "ru-dpi", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom",
		OverallStatus: "CRITICAL", Scope: "ISP_REGIONAL_OUTAGE", VerdictCodes: []string{"TLS_DPI_SNI_RST"},
		ReportJSON: `{"report_id":"VP-HM-1"}`, CreatedAt: now.Add(-8 * time.Minute),
	})

	cfg := config.DefaultServerConfig()
	cfg.RetentionDays = 30
	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Verify embedded static assets load with zero external CDN dependencies
	for _, asset := range []string{"/assets/styles.css", "/assets/world_map.js", "/assets/heatmap.js", "/assets/app.js"} {
		resp, err := http.Get(ts.URL + asset)
		if err != nil {
			t.Fatalf("GET %s failed: %v", asset, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) < 100 {
			t.Fatalf("expected valid embedded asset %s, status=%d len=%d", asset, resp.StatusCode, len(body))
		}
		if strings.Contains(string(body), "https://cdn.") || strings.Contains(string(body), "unpkg.com") {
			t.Fatalf("embedded asset %s must not depend on external CDN", asset)
		}
	}

	// 2. Probes layer heatmap
	pResp, err := http.Get(ts.URL + "/api/v1/analytics/heatmap?layer=probes&window=6h")
	if err != nil {
		t.Fatalf("GET probes heatmap failed: %v", err)
	}
	defer pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for probes heatmap, got %d", pResp.StatusCode)
	}
	var probesHM server.HeatmapResponse
	if err := json.NewDecoder(pResp.Body).Decode(&probesHM); err != nil {
		t.Fatalf("decode probes heatmap: %v", err)
	}
	if probesHM.Layer != "probes" || probesHM.Probes == nil || probesHM.Reports != nil {
		t.Fatalf("unexpected probes heatmap envelope: %+v", probesHM)
	}
	if probesHM.Probes.TotalRuns != 2 || len(probesHM.Probes.Geo) != 2 || len(probesHM.Probes.Matrix) != 2 {
		t.Fatalf("unexpected probes heatmap data: %+v", probesHM.Probes)
	}

	// 3. Reports layer heatmap (strictly separated from PoP probe health)
	rResp, err := http.Get(ts.URL + "/api/v1/analytics/heatmap?layer=reports&window=6h&country=RU")
	if err != nil {
		t.Fatalf("GET reports heatmap failed: %v", err)
	}
	defer rResp.Body.Close()
	var reportsHM server.HeatmapResponse
	if err := json.NewDecoder(rResp.Body).Decode(&reportsHM); err != nil {
		t.Fatalf("decode reports heatmap: %v", err)
	}
	if reportsHM.Layer != "reports" || reportsHM.Reports == nil || reportsHM.Probes != nil {
		t.Fatalf("unexpected reports heatmap envelope: %+v", reportsHM)
	}
	if reportsHM.Reports.TotalReports != 1 || reportsHM.Reports.CriticalCount != 1 {
		t.Fatalf("unexpected reports heatmap counts: %+v", reportsHM.Reports)
	}

	// 4. Invalid layer returns 400
	badResp, err := http.Get(ts.URL + "/api/v1/analytics/heatmap?layer=invalid")
	if err != nil {
		t.Fatalf("GET invalid layer failed: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid layer, got %d", badResp.StatusCode)
	}

	// 5. Retention pruner removes 40-day-old row
	pruned, err := srv.RunRetentionPrune(ctx)
	if err != nil {
		t.Fatalf("run retention prune: %v", err)
	}
	if pruned.ProbeRunsDeleted != 1 {
		t.Fatalf("expected 1 expired probe run pruned, got %+v", pruned)
	}
}

func TestAnalyticsHeatmapAPI_MultipleDomainsSameAgent(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	ctx := context.Background()

	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "d1", AgentID: "homelab-chengdu", Region: "Asia", Country: "CN", ASN: 4134, ISP: "China-Telecom",
		Target: "https://consul.monitor.gamesre.net/v1/status/leader", Protocol: "https", Success: true, DurationMS: 120, CreatedAt: now.Add(-2 * time.Minute),
	})
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "d2", AgentID: "homelab-chengdu", Region: "Asia", Country: "CN", ASN: 4134, ISP: "China-Telecom",
		Target: "https://alertmgr.monitor.gamesre.net/-/healthy", Protocol: "https", Success: true, DurationMS: 95, CreatedAt: now.Add(-1 * time.Minute),
	})

	srv := server.New(config.DefaultServerConfig(), store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/analytics/heatmap?layer=probes&window=6h")
	if err != nil {
		t.Fatalf("GET probes heatmap failed: %v", err)
	}
	defer resp.Body.Close()

	var hm server.HeatmapResponse
	if err := json.NewDecoder(resp.Body).Decode(&hm); err != nil {
		t.Fatalf("decode heatmap: %v", err)
	}
	if hm.Probes == nil || hm.Probes.TotalRuns != 2 || len(hm.Probes.Matrix) != 2 {
		t.Fatalf("expected 2 distinct domain matrix cells, got %+v", hm.Probes)
	}
	hosts := map[string]bool{}
	for _, cell := range hm.Probes.Matrix {
		if cell.Protocol != "http" {
			t.Fatalf("expected canonical protocol 'http', got %q", cell.Protocol)
		}
		if cell.LastSeenAt.IsZero() {
			t.Fatalf("expected LastSeenAt populated for matrix cell %+v", cell)
		}
		hosts[cell.TargetHost] = true
	}
	if !hosts["consul.monitor.gamesre.net"] || !hosts["alertmgr.monitor.gamesre.net"] {
		t.Fatalf("expected both configured domains in matrix, got %+v", hosts)
	}
}
