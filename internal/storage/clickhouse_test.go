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

func TestClickHouseHybridStore_InsertAndQuery(t *testing.T) {
	var (
		mu       sync.Mutex
		migrated bool
		rows     []map[string]any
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
		t.Fatalf("expected ClickHouse DDL migration on startup")
	}

	ctx := context.Background()
	now := time.Now().UTC()
	if err := store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID:     "tsk-ch-1",
		AgentID:    "pop-ru-1",
		Region:     "RU",
		Country:    "RU",
		ASN:        12389,
		Target:     "login.game.test:443",
		Protocol:   "tls",
		Success:    false,
		ErrorCode:  "TLS_HANDSHAKE_RST",
		DurationMS: 33.2,
		ResultJSON: `{"success":false}`,
		CreatedAt:  now,
	}); err != nil {
		t.Fatalf("save probe run to clickhouse: %v", err)
	}

	got, err := store.ListProbeRuns(ctx, storage.ProbeRunFilter{
		Target: "login.game.test",
		ASN:    12389,
		Since:  now.Add(-5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("list probe runs from clickhouse: %v", err)
	}
	if len(got) != 1 || got[0].TaskID != "tsk-ch-1" || got[0].ErrorCode != "TLS_HANDSHAKE_RST" {
		t.Fatalf("unexpected ClickHouse probe runs: %+v", got)
	}
}
