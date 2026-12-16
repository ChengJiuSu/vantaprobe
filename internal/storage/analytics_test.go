package storage_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

func TestSQLiteAnalytics_HeatmapSummaryAndPrune(t *testing.T) {
	// Use a real temp file to exercise SQLite WAL read/write connection pool separation too.
	dbPath := filepath.Join(t.TempDir(), "analytics.db")
	store, err := storage.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("open file-backed sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Minute)

	// Seed diverse probe runs across RU, DE, SG, plus one unverifiable PMTU and one expired old run.
	runs := []storage.ProbeRunRecord{
		{TaskID: "t1", AgentID: "pop-ru-1", Region: "RU", Country: "", ASN: 12389, ISP: "Rostelecom", Target: "login.game.test:443", Protocol: "tls", Success: false, ErrorCode: "TLS_HANDSHAKE_RST", DurationMS: 42, CreatedAt: now.Add(-10 * time.Minute)},
		{TaskID: "t2", AgentID: "pop-ru-1", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom", Target: "login.game.test:443", Protocol: "tls", Success: false, ErrorCode: "TLS_HANDSHAKE_RST", DurationMS: 120, CreatedAt: now.Add(-8 * time.Minute)},
		{TaskID: "t3", AgentID: "pop-ru-2", Region: "RU", Country: "RU", ASN: 3216, ISP: "Beeline", Target: "login.game.test:443", Protocol: "tls", Success: true, DurationMS: 65, CreatedAt: now.Add(-6 * time.Minute)},
		{TaskID: "t4", AgentID: "pop-de-1", Region: "EU", Country: "DE", ASN: 3320, ISP: "DTAG", Target: "https://login.game.test/health", Protocol: "http", Success: true, DurationMS: 220, CreatedAt: now.Add(-5 * time.Minute)},
		{TaskID: "t5", AgentID: "pop-sg-1", Region: "SEA", Country: "SG", ASN: 4775, ISP: "Singtel", Target: "https://login.game.test/health", Protocol: "http", Success: true, DurationMS: 35, CreatedAt: now.Add(-4 * time.Minute)},
		// Must be excluded from summary and heatmaps:
		{TaskID: "t6", AgentID: "pop-de-1", Region: "EU", Country: "DE", ASN: 3320, ISP: "DTAG", Target: "login.game.test:33434", Protocol: "pmtu", Success: false, ErrorCode: "PMTU_UNVERIFIABLE", DurationMS: 1000, CreatedAt: now.Add(-3 * time.Minute)},
		// Expired row (45 days old):
		{TaskID: "old", AgentID: "pop-ru-1", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom", Target: "login.game.test:443", Protocol: "tls", Success: true, DurationMS: 20, CreatedAt: now.Add(-45 * 24 * time.Hour)},
	}
	for _, r := range runs {
		if err := store.SaveProbeRun(ctx, r); err != nil {
			t.Fatalf("save probe run %s: %v", r.TaskID, err)
		}
	}

	// Seed diagnostic reports (recent + expired).
	reports := []storage.DiagReportRecord{
		{ReportID: "VP-1", ProfileName: "ru-dpi", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom", OverallStatus: "CRITICAL", Scope: "ISP_REGIONAL_OUTAGE", VerdictCodes: []string{"TLS_DPI_SNI_RST"}, ReportJSON: "{}", CreatedAt: now.Add(-10 * time.Minute)},
		{ReportID: "VP-2", ProfileName: "ru-dpi", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom", OverallStatus: "CRITICAL", Scope: "ISP_REGIONAL_OUTAGE", VerdictCodes: []string{"TLS_DPI_SNI_RST"}, ReportJSON: "{}", CreatedAt: now.Add(-5 * time.Minute)},
		{ReportID: "VP-3", ProfileName: "eu-login", Region: "EU", Country: "DE", ASN: 3320, ISP: "DTAG", OverallStatus: "DEGRADED", Scope: "SINGLE_USER_LOCAL", VerdictCodes: []string{"IPV6_BROKEN_DUALSTACK"}, ReportJSON: "{}", CreatedAt: now.Add(-4 * time.Minute)},
		{ReportID: "VP-OLD", ProfileName: "ru-dpi", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom", OverallStatus: "CRITICAL", Scope: "ISP_REGIONAL_OUTAGE", VerdictCodes: []string{"TLS_DPI_SNI_RST"}, ReportJSON: "{}", CreatedAt: now.Add(-45 * 24 * time.Hour)},
	}
	for _, rep := range reports {
		if err := store.SaveDiagReport(ctx, rep); err != nil {
			t.Fatalf("save report %s: %v", rep.ReportID, err)
		}
	}

	// 1. Summary excludes PMTU_UNVERIFIABLE and old rows.
	sum, err := store.QueryProbeSummary(ctx, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatalf("query probe summary: %v", err)
	}
	if sum.Total != 5 || sum.Success != 3 || sum.SuccessRate != 60.0 {
		t.Fatalf("unexpected summary: %+v (want total=5, success=3, rate=60.0)", sum)
	}

	// 2. Probe Heatmap: Geo fallback (empty country -> RU), Matrix, Timeseries, LatencyBuckets + EstP95.
	hm, err := store.QueryProbeHeatmap(ctx, storage.HeatmapQuery{
		Since:     now.Add(-1 * time.Hour),
		Until:     now.Add(1 * time.Minute),
		BucketSec: 300,
	})
	if err != nil {
		t.Fatalf("query probe heatmap: %v", err)
	}
	if hm.TotalRuns != 5 {
		t.Fatalf("expected total_runs=5, got %d", hm.TotalRuns)
	}
	// RU should have 3 runs (1 with empty country normalized from region=RU + 2 with country=RU).
	var ruGeo *storage.GeoHeatmapCell
	for i := range hm.Geo {
		if hm.Geo[i].Country == "RU" {
			ruGeo = &hm.Geo[i]
			break
		}
	}
	if ruGeo == nil || ruGeo.Total != 3 || ruGeo.SuccessCount != 1 || ruGeo.FailCount != 2 || ruGeo.TopError != "TLS_HANDSHAKE_RST" {
		t.Fatalf("unexpected RU geo cell: %+v", ruGeo)
	}
	if ruGeo.Buckets.LT50MS != 1 || ruGeo.Buckets.B50_150 != 2 || ruGeo.EstP95MS <= 0 {
		t.Fatalf("unexpected RU latency buckets/p95: %+v", ruGeo)
	}
	if len(hm.Matrix) != 4 {
		t.Fatalf("expected 4 matrix cells, got %d: %+v", len(hm.Matrix), hm.Matrix)
	}
	for _, mc := range hm.Matrix {
		if mc.LastSeenAt.IsZero() {
			t.Fatalf("expected matrix cell LastSeenAt populated, got %+v", mc)
		}
	}
	if len(hm.Timeseries) == 0 {
		t.Fatalf("expected non-empty timeseries cells")
	}

	// Country filter drill-down
	ruOnly, err := store.QueryProbeHeatmap(ctx, storage.HeatmapQuery{
		Since:   now.Add(-1 * time.Hour),
		Until:   now.Add(1 * time.Minute),
		Country: "ru",
	})
	if err != nil {
		t.Fatalf("query RU-filtered probe heatmap: %v", err)
	}
	if ruOnly.TotalRuns != 3 || len(ruOnly.Geo) != 1 {
		t.Fatalf("expected 3 RU runs in filtered query, got total=%d geo=%+v", ruOnly.TotalRuns, ruOnly.Geo)
	}

	// 3. Report Heatmap (separate incident layer)
	rhm, err := store.QueryReportHeatmap(ctx, storage.HeatmapQuery{
		Since:     now.Add(-1 * time.Hour),
		Until:     now.Add(1 * time.Minute),
		BucketSec: 300,
	})
	if err != nil {
		t.Fatalf("query report heatmap: %v", err)
	}
	if rhm.TotalReports != 3 || rhm.CriticalCount != 2 {
		t.Fatalf("unexpected report heatmap totals: %+v", rhm)
	}
	if len(rhm.Geo) != 2 || rhm.Geo[0].Country != "RU" || rhm.Geo[0].TopVerdict != "TLS_DPI_SNI_RST" {
		t.Fatalf("unexpected report geo: %+v", rhm.Geo)
	}

	// 4. PruneExpiredData removes 45-day-old records while keeping recent ones.
	pruned, err := store.PruneExpiredData(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("prune expired data: %v", err)
	}
	if pruned.ProbeRunsDeleted != 1 || pruned.DiagReportsDeleted != 1 {
		t.Fatalf("expected 1 probe run & 1 report pruned, got %+v", pruned)
	}
}

func TestClickHouseHybridStore_AnalyticsAndPrune(t *testing.T) {
	var (
		mu             sync.Mutex
		sawGeoSQL      bool
		sawMatrixSQL   bool
		sawTsSQL       bool
		sawSummarySQL  bool
		sawDeleteMut   bool
	)

	mockCH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.HasPrefix(q, "CREATE TABLE"),
			strings.HasPrefix(q, "ALTER TABLE probe_runs ADD COLUMN"):
			w.WriteHeader(http.StatusOK)
		case strings.Contains(q, "WHERE target_host = ''"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"cnt": 0}}})
		case strings.Contains(q, "ALTER TABLE probe_runs DELETE"):
			sawDeleteMut = true
			w.WriteHeader(http.StatusOK)
		case strings.Contains(q, "countIf(success = 1) AS ok_cnt") && !strings.Contains(q, "GROUP BY"):
			sawSummarySQL = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"total": "10", "ok_cnt": "8", "avg_ms": 95.5}},
			})
		case strings.Contains(q, "GROUP BY eff_country"):
			sawGeoSQL = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"eff_country": "RU", "reg": "RU", "total": "4", "ok_cnt": "1",
					"avg_ms": 110.0, "max_ms": 220.0, "b1": "1", "b2": "2", "b3": "1", "b4": "0", "b5": "0",
					"top_err": "TLS_HANDSHAKE_RST",
				}},
			})
		case strings.Contains(q, "GROUP BY region, eff_country, asn, target_host, protocol"):
			sawMatrixSQL = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"region": "RU", "eff_country": "RU", "asn": 12389, "isp": "Rostelecom",
					"target_host": "login.game.test", "protocol": "tls",
					"total": "4", "ok_cnt": "1", "avg_ms": 110.0, "max_ms": 220.0,
					"b1": "1", "b2": "2", "b3": "1", "b4": "0", "b5": "0", "top_err": "TLS_HANDSHAKE_RST",
					"last_seen_ns": time.Now().UTC().UnixNano(),
				}},
			})
		case strings.Contains(q, "GROUP BY bucket_ns"):
			sawTsSQL = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"bucket_ns": time.Now().UTC().Truncate(5 * time.Minute).UnixNano(),
					"region": "RU", "eff_country": "RU", "asn": 12389, "isp": "Rostelecom",
					"total": "4", "ok_cnt": "1", "avg_ms": 110.0, "max_ms": 220.0,
					"b1": "1", "b2": "2", "b3": "1", "b4": "0", "b5": "0",
				}},
			})
		default:
			http.Error(w, "unexpected query: "+q, http.StatusBadRequest)
		}
	}))
	defer mockCH.Close()

	store, err := storage.Open("sqlite+clickhouse", ":memory:", mockCH.URL)
	if err != nil {
		t.Fatalf("open hybrid store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	sum, err := store.QueryProbeSummary(ctx, time.Now().UTC().Add(-1*time.Hour))
	if err != nil {
		t.Fatalf("hybrid summary: %v", err)
	}
	if sum.Total != 10 || sum.Success != 8 || sum.SuccessRate != 80.0 {
		t.Fatalf("unexpected hybrid summary: %+v", sum)
	}

	hm, err := store.QueryProbeHeatmap(ctx, storage.HeatmapQuery{
		Since:     time.Now().UTC().Add(-1 * time.Hour),
		Until:     time.Now().UTC(),
		BucketSec: 300,
	})
	if err != nil {
		t.Fatalf("hybrid heatmap: %v", err)
	}
	if hm.TotalRuns != 4 || len(hm.Geo) != 1 || len(hm.Matrix) != 1 || len(hm.Timeseries) != 1 || hm.Matrix[0].LastSeenAt.IsZero() {
		t.Fatalf("unexpected hybrid heatmap: %+v", hm)
	}

	if _, err := store.PruneExpiredData(ctx, time.Now().UTC().Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("hybrid prune: %v", err)
	}

	if !sawSummarySQL || !sawGeoSQL || !sawMatrixSQL || !sawTsSQL || !sawDeleteMut {
		t.Fatalf("missing ClickHouse SQL calls: summary=%v geo=%v matrix=%v ts=%v delete=%v",
			sawSummarySQL, sawGeoSQL, sawMatrixSQL, sawTsSQL, sawDeleteMut)
	}
}
