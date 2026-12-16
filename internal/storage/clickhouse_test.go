package storage_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

func TestClickHouseHybridStore_UpgradeBackfillInsertAndQuery(t *testing.T) {
	var (
		mu          sync.Mutex
		migrated    bool
		alterCols   int
		backfilled  bool
		legacyCount = 2 // Simulate an upgraded v0.4.0 table containing 2 legacy rows with empty target_host.
		rows        []map[string]any
	)

	mockCH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.HasPrefix(q, "CREATE TABLE"):
			migrated = true
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(q, "ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS"):
			alterCols++
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(q, "SELECT count() AS cnt FROM probe_runs WHERE target_host = ''"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"cnt": legacyCount}},
			})
		case strings.HasPrefix(q, "ALTER TABLE probe_runs UPDATE"):
			backfilled = true
			legacyCount = 0
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(q, "INSERT INTO probe_runs"):
			var row map[string]any
			if err := json.Unmarshal(body, &row); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			rows = append(rows, row)
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(q, "SELECT"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": rows})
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

	if !migrated {
		t.Fatalf("expected ClickHouse CREATE TABLE migration")
	}
	if alterCols != 3 {
		t.Fatalf("expected 3 ALTER TABLE ADD COLUMN IF NOT EXISTS upgrades, got %d", alterCols)
	}
	if !backfilled {
		t.Fatalf("expected ClickHouse legacy target_host backfill UPDATE to run when legacy rows exist")
	}

	ctx := context.Background()
	now := time.Now().UTC()
	if err := store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID:     "tsk-ch-1",
		AgentID:    "pop-ru-1",
		Region:     "ru",
		Country:    "ru",
		ASN:        12389,
		Target:     "login.game.test:443",
		Protocol:   "TLS",
		Success:    false,
		ErrorCode:  "TLS_HANDSHAKE_RST",
		DurationMS: 33.2,
		ResultJSON: `{"success":false}`,
		CreatedAt:  now,
	}); err != nil {
		t.Fatalf("save probe run to clickhouse: %v", err)
	}

	got, err := store.ListProbeRuns(ctx, storage.ProbeRunFilter{
		TargetHost: "login.game.test",
		TargetPort: 443,
		Protocol:   "tls",
		ASN:        12389,
		Since:      now.Add(-5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("list probe runs from clickhouse: %v", err)
	}
	if len(got) != 1 || got[0].TaskID != "tsk-ch-1" || got[0].TargetHost != "login.game.test" || got[0].Protocol != "tls" {
		t.Fatalf("unexpected ClickHouse probe runs: %+v", got)
	}
}
