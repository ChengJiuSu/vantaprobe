package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/alert"
	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestRemoteProfilesDistributionAndTraversalGuard(t *testing.T) {
	dir := t.TempDir()
	profYAML := `schema_version: v1
name: ru-test
description: RU DPI profile
region: RU
targets:
  - name: login
    host: login.game.test
    port: 443
`
	if err := os.WriteFile(filepath.Join(dir, "ru-test.yaml"), []byte(profYAML), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.ProfilesDir = dir
	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. List profiles
	resp, err := http.Get(ts.URL + "/api/v1/profiles")
	if err != nil {
		t.Fatalf("GET /api/v1/profiles failed: %v", err)
	}
	defer resp.Body.Close()
	var listResp struct {
		Profiles []struct {
			Name    string `json:"name"`
			Region  string `json:"region"`
			Targets int    `json:"targets"`
			ETag    string `json:"etag"`
		} `json:"profiles"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		t.Fatalf("decode profiles list: %v", err)
	}
	if len(listResp.Profiles) != 1 || listResp.Profiles[0].Name != "ru-test" || listResp.Profiles[0].Targets != 1 {
		t.Fatalf("unexpected profiles list: %+v", listResp.Profiles)
	}

	// 2. Fetch profile JSON + ETag 304 check
	pResp, err := http.Get(ts.URL + "/api/v1/profiles/ru-test")
	if err != nil {
		t.Fatalf("GET /api/v1/profiles/ru-test failed: %v", err)
	}
	etag := pResp.Header.Get("ETag")
	var prof model.DiagProfile
	_ = json.NewDecoder(pResp.Body).Decode(&prof)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK || prof.Name != "ru-test" || etag == "" {
		t.Fatalf("unexpected profile fetch: status=%d etag=%q prof=%+v", pResp.StatusCode, etag, prof)
	}

	condReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/profiles/ru-test", nil)
	condReq.Header.Set("If-None-Match", etag)
	condResp, err := http.DefaultClient.Do(condReq)
	if err != nil {
		t.Fatalf("conditional GET failed: %v", err)
	}
	_ = condResp.Body.Close()
	if condResp.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got %d", condResp.StatusCode)
	}

	// 3. Reject traversal attempts
	badResp, err := http.Get(ts.URL + "/api/v1/profiles/..%2Fsecret")
	if err != nil {
		t.Fatalf("bad profile GET failed: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest && badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 400/404 for traversal profile name, got %d", badResp.StatusCode)
	}
}

func TestMTRPathDiff_DetectsASNDivergenceDetourAndLossOnset(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Seed healthy baseline PoP MTR run (SG -> SG direct, no US detour, 0% loss)
	basePR := model.ProbeResult{
		Protocol: "mtr",
		Target:   "game.sea.test",
		Success:  true,
		MTR: &model.MTRDetails{
			RemoteIP:      "203.0.113.10",
			ProbeMode:     "icmp",
			ReachedTarget: true,
			Hops: []model.MTRHop{
				{TTL: 1, IP: "10.0.0.1", ASN: 4775, Country: "SG", LossPercent: 0, AvgMS: 5},
				{TTL: 2, IP: "198.51.100.2", ASN: 4775, Country: "SG", LossPercent: 0, AvgMS: 12},
				{TTL: 3, IP: "203.0.113.10", ASN: 13335, Country: "SG", LossPercent: 0, AvgMS: 18},
			},
		},
	}
	baseJSON, _ := json.Marshal(basePR)
	_ = store.SaveProbeRun(ctx, storage.ProbeRunRecord{
		TaskID: "mtr-base", AgentID: "pop-sg-1", Region: "SEA", Country: "SG", ASN: 4775,
		Target: "game.sea.test", Protocol: "mtr", Success: true, DurationMS: 18,
		ResultJSON: string(baseJSON), CreatedAt: now.Add(-5 * time.Minute),
	})

	// Upload player report with ASN divergence at TTL 2, US detour, and 15% packet loss
	playerReport := model.DiagReport{
		ReportID:      "VP-20261216-MTRDIFF",
		ProfileName:   "sea-routing",
		Region:        "SEA",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target: model.DiagTarget{Name: "sea-gw", Host: "game.sea.test", Port: 443},
				MTR: &model.ProbeResult{
					Protocol: "mtr",
					Target:   "game.sea.test",
					Success:  false,
					MTR: &model.MTRDetails{
						RemoteIP:      "203.0.113.10",
						ProbeMode:     "icmp-unpriv",
						ReachedTarget: true,
						Hops: []model.MTRHop{
							{TTL: 1, IP: "192.168.1.1", ASN: 4775, Country: "SG", LossPercent: 0, AvgMS: 6},
							{TTL: 2, IP: "198.51.100.99", ASN: 3356, Country: "US", LossPercent: 15.0, AvgMS: 195},
							{TTL: 3, IP: "203.0.113.10", ASN: 13335, Country: "SG", LossPercent: 15.0, AvgMS: 210},
						},
					},
				},
			},
		},
	}
	rawRep, _ := json.Marshal(playerReport)

	srv := server.New(config.DefaultServerConfig(), store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	upResp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(rawRep))
	if err != nil {
		t.Fatalf("upload report failed: %v", err)
	}
	_ = upResp.Body.Close()

	diffResp, err := http.Get(ts.URL + "/api/v1/reports/VP-20261216-MTRDIFF/mtr-diff")
	if err != nil {
		t.Fatalf("GET mtr-diff failed: %v", err)
	}
	defer diffResp.Body.Close()
	if diffResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for mtr-diff, got %d", diffResp.StatusCode)
	}

	var parsed server.MTRPathDiffResponse
	if err := json.NewDecoder(diffResp.Body).Decode(&parsed); err != nil {
		t.Fatalf("decode mtr-diff: %v", err)
	}
	if len(parsed.Targets) != 1 {
		t.Fatalf("expected 1 target diff, got %d", len(parsed.Targets))
	}
	td := parsed.Targets[0]
	if !td.BaselineFound || td.BaselineAgentID != "pop-sg-1" {
		t.Fatalf("expected baseline pop-sg-1, got %+v", td)
	}
	if td.FirstASNDivergenceTTL != 2 || td.FirstLossOnsetTTL != 2 {
		t.Fatalf("expected ASN divergence & loss onset at TTL 2, got asn=%d loss=%d", td.FirstASNDivergenceTTL, td.FirstLossOnsetTTL)
	}
	if len(td.DetourCountries) != 1 || td.DetourCountries[0] != "US" {
		t.Fatalf("expected US detour country, got %+v", td.DetourCountries)
	}
}

func TestShareLink_TrustedProxies_AndMetricsASNCardinality(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.AdminToken = "admin-secret"
	// Only trust 10.0.0.0/8 (NOT loopback 127.0.0.1) so X-Forwarded-For from httptest client must be ignored.
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	cfg.MetricsMaxASNLabels = 2
	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Upload 3 reports with 3 distinct ASNs and a spoofed X-Forwarded-For header.
	var firstSharePath string
	for i, asn := range []string{"12389", "3216", "3320"} {
		rep := model.DiagReport{
			ReportID:      "VP-SHARE-" + asn,
			ProfileName:   "test<script>alert(1)</script>",
			Region:        "RU",
			OverallStatus: "CRITICAL",
			Results: []model.TargetDiagResult{
				{
					Target: model.DiagTarget{Name: "login", Host: "login.game.test", Port: 443},
					Verdicts: []model.Verdict{
						{Code: model.VerdictTLSDPISNIRST, Severity: model.SeverityCritical, Confidence: 0.95, Summary: "SNI RST"},
					},
				},
			},
		}
		raw, _ := json.Marshal(rep)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/reports", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "203.0.113.99")
		req.Header.Set("X-VantaProbe-Country", "RU")
		req.Header.Set("X-VantaProbe-ASN", asn)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("upload %d failed: %v", i, err)
		}
		var up server.UploadReportResponse
		_ = json.NewDecoder(resp.Body).Decode(&up)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201, got %d", resp.StatusCode)
		}
		// Spoofed X-Forwarded-For must be ignored because 127.0.0.1 is NOT in TrustedProxies.
		if strings.HasPrefix(up.ClientIPAnon, "203.0.113") {
			t.Fatalf("trusted_proxies bypass: spoofed X-Forwarded-For was accepted (%s)", up.ClientIPAnon)
		}
		if i == 0 {
			firstSharePath = up.SharePath
		}
	}

	// Share link must render read-only HTML WITHOUT admin_token and escape <script>.
	if !strings.HasPrefix(firstSharePath, "/s/") {
		t.Fatalf("expected /s/<token> share path, got %q", firstSharePath)
	}
	sResp, err := http.Get(ts.URL + firstSharePath)
	if err != nil {
		t.Fatalf("GET share link failed: %v", err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on share link without admin token, got %d", sResp.StatusCode)
	}
	html := string(sBody)
	if !strings.Contains(html, "VP-SHARE-12389") || strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatalf("unexpected share HTML content or unescaped script tag")
	}

	// Prometheus /metrics must bucket the 3rd ASN (3320) into asn="OTHER" since MetricsMaxASNLabels=2.
	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	if !strings.Contains(mText, `asn="OTHER"`) {
		t.Fatalf("expected overflow ASN bucketed as asn=\"OTHER\" in /metrics, got:\n%s", mText)
	}
	if strings.Contains(mText, `asn="3320"`) {
		t.Fatalf("expected 3rd ASN 3320 not to create a new label beyond cap=2")
	}
}

func TestAlertDispatcher_ProactivePopFiringAndRecovery(t *testing.T) {
	var (
		mu     sync.Mutex
		events []alert.Event
	)
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev alert.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer wh.Close()

	notifyRec := true
	d := alert.NewDispatcher(config.AlertConfig{
		Enabled:               true,
		Cooldown:              "10m",
		ProbeFailureThreshold: 2,
		NotifyRecovery:        &notifyRec,
		WebhookTargets: []config.WebhookTarget{
			{Name: "test", Type: "generic", URL: wh.URL},
		},
	})

	ctx := context.Background()
	key := "pop|RU|12389|login.game.test|tls"
	fired, err := d.MaybeFireKey(ctx, key, alert.Event{
		Source:      "pop_probe",
		Country:     "RU",
		ASN:         12389,
		Target:      "login.game.test",
		Protocol:    "tls",
		VerdictCode: "TLS_HANDSHAKE_RST",
		ReportCount: 2,
		Summary:     "2 consecutive failures",
	})
	if err != nil || !fired {
		t.Fatalf("expected FIRING alert dispatched, fired=%v err=%v", fired, err)
	}

	resolved, err := d.MaybeResolve(ctx, key, alert.Event{
		Source:      "pop_probe",
		Country:     "RU",
		ASN:         12389,
		Target:      "login.game.test",
		Protocol:    "tls",
		VerdictCode: "POP_PROBE_RECOVERED",
		Summary:     "recovered",
	})
	if err != nil || !resolved {
		t.Fatalf("expected RESOLVED alert dispatched, resolved=%v err=%v", resolved, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0].State != "FIRING" || events[1].State != "RESOLVED" {
		t.Fatalf("expected [FIRING, RESOLVED] webhook sequence, got %+v", events)
	}
}

func TestProbeAlertMonitor_FiringAndRecoveryViaServerHub(t *testing.T) {
	var (
		mu     sync.Mutex
		events []alert.Event
	)
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev alert.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer wh.Close()

	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	notifyRec := true
	cfg := config.DefaultServerConfig()
	cfg.Alert = config.AlertConfig{
		Enabled:               true,
		Cooldown:              "10m",
		ProbeFailureThreshold: 2,
		NotifyRecovery:        &notifyRec,
		WebhookTargets:        []config.WebhookTarget{{Name: "test", Type: "generic", URL: wh.URL}},
	}
	srv := server.New(cfg, store, nil, nil)
	ctx := context.Background()

	// Exercise the server's wired ProbeAlertMonitor directly via exported ObserveProbeForAlert helper or hub?
	// Let's use ObserveProbeRun on Server to verify full wiring without spinning a live socket.
	failRec := storage.ProbeRunRecord{
		AgentID: "pop-ru-1", Region: "RU", Country: "RU", ASN: 12389, ISP: "Rostelecom",
		Target: "login.game.test:443", TargetHost: "login.game.test", Protocol: "tls",
		Success: false, ErrorCode: "TLS_HANDSHAKE_RST", DurationMS: 40,
	}
	okRec := failRec
	okRec.Success = true
	okRec.ErrorCode = ""

	srv.ObserveProbeAlert(ctx, failRec) // streak 1 (< threshold 2)
	srv.ObserveProbeAlert(ctx, failRec) // streak 2 -> FIRING
	srv.ObserveProbeAlert(ctx, okRec)   // success -> RESOLVED

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0].State != "FIRING" || events[0].Source != "pop_probe" || events[1].State != "RESOLVED" {
		t.Fatalf("expected [FIRING, RESOLVED] from server ProbeAlertMonitor, got %+v", events)
	}
}

