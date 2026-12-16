package alert_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/alert"
	"github.com/ChengJiuSu/vantaprobe/internal/config"
)

func TestDispatcher_LarkSlackAndCooldown(t *testing.T) {
	var (
		mu       sync.Mutex
		received []map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		received = append(received, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	disp := alert.NewDispatcher(config.AlertConfig{
		Enabled:   true,
		Window:    "10m",
		Threshold: 2,
		Cooldown:  "5m",
		WebhookTargets: []config.WebhookTarget{
			{Name: "lark-ops", Type: "lark", URL: srv.URL},
			{Name: "slack-ops", Type: "slack", URL: srv.URL},
		},
	})

	ev := alert.Event{
		Country:        "RU",
		ASN:            12389,
		ISP:            "Rostelecom",
		VerdictCode:    "TLS_DPI_SNI_RST",
		ReportCount:    3,
		Window:         10 * time.Minute,
		LatestReportID: "VP-20261216-AA11",
		Scope:          "ISP_REGIONAL_OUTAGE",
		Summary:        "3 players on AS12389 hit TLS_DPI_SNI_RST",
	}

	fired, err := disp.MaybeFire(context.Background(), ev)
	if err != nil || !fired {
		t.Fatalf("expected first alert to fire, fired=%v err=%v", fired, err)
	}

	// Second call within cooldown must be suppressed.
	fired2, err := disp.MaybeFire(context.Background(), ev)
	if err != nil || fired2 {
		t.Fatalf("expected cooldown suppression, fired=%v err=%v", fired2, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 webhook deliveries (lark + slack), got %d", len(received))
	}
	if received[0]["msg_type"] != "text" {
		t.Fatalf("expected Lark msg_type=text, got %+v", received[0])
	}
	if _, ok := received[1]["text"]; !ok {
		t.Fatalf("expected Slack text field, got %+v", received[1])
	}
}
