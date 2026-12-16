package mobile

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

type captureProgress struct {
	mu     sync.Mutex
	events []int
}

func (c *captureProgress) OnProgress(percent int, _ string) {
	c.mu.Lock()
	c.events = append(c.events, percent)
	c.mu.Unlock()
}

func TestRunAndUploadJSON_EndToEndLocal(t *testing.T) {
	var uploadedReport model.DiagReport
	var gotTicket string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/echo":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_ip":      "198.51.100.77",
				"ip_version":     "ipv4",
				"country":        "SG",
				"asn":            45102,
				"isp":            "Singtel",
				"server_time_ms": time.Now().UTC().UnixMilli(),
			})
		case "/api/v1/diag/config":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"profile_name": "mobile-self-check",
				"region":       "SEA",
				"targets": []map[string]any{
					{"name": "Edge 4KB", "url": "/api/v1/probe/payload", "expected_status": 200},
				},
			})
		case "/api/v1/probe/payload":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case "/api/v1/reports":
			gotTicket = r.Header.Get("X-VantaProbe-Ticket")
			_ = json.NewDecoder(r.Body).Decode(&uploadedReport)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"report_id":  uploadedReport.ReportID,
				"share_path": "/s/abcdef0123456789",
				"scope":      "HEALTHY",
				"diff": map[string]any{
					"baseline_source": "peer",
					"summary":         "All targets healthy.",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	platformEnv := model.ClientNetEnv{
		Platform:          "ios",
		DeviceModel:       "iPhone16,2",
		OSVersion:         "iOS 18.2",
		ActiveNetworkType: "wifi",
		DefaultInterface:  "en0",
		DNSServers:        []string{"1.1.1.1"},
		Interfaces: []model.NetworkInterfaceInfo{
			{Name: "en0", Type: "wifi", MTU: 1500, IPv4s: []string{"192.168.10.22"}, IsUp: true},
		},
	}
	envJSON, _ := json.Marshal(platformEnv)

	cfg := RunConfig{
		ServerURL:       ts.URL,
		TicketID:        "VP-TKT-MOBILE1234",
		Lang:            "zh",
		Source:          "ios-sdk",
		PlatformEnvJSON: string(envJSON),
		TimeoutSeconds:  10,
	}
	cfgJSON, _ := json.Marshal(cfg)

	prog := &captureProgress{}
	resJSON, err := RunAndUploadJSON(string(cfgJSON), prog)
	if err != nil {
		t.Fatalf("RunAndUploadJSON failed: %v", err)
	}

	var res RunResult
	if err := json.Unmarshal([]byte(resJSON), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Uploaded || res.SharePath != "/s/abcdef0123456789" || res.HealthScore <= 0 {
		t.Fatalf("unexpected RunResult: %+v", res)
	}
	if gotTicket != "VP-TKT-MOBILE1234" {
		t.Fatalf("expected ticket header forwarded, got %q", gotTicket)
	}
	if uploadedReport.NetEnv == nil || uploadedReport.NetEnv.Platform != "ios" || uploadedReport.NetEnv.DeviceModel != "iPhone16,2" {
		t.Fatalf("expected injected iOS NetEnv persisted in uploaded report, got %+v", uploadedReport.NetEnv)
	}
	if len(uploadedReport.Results) != 1 || uploadedReport.Results[0].Ping == nil {
		t.Fatalf("expected ping latency/loss/jitter probe executed on mobile target, got %+v", uploadedReport.Results)
	}
	if len(prog.events) < 3 {
		t.Fatalf("expected progress callbacks, got %v", prog.events)
	}
}
