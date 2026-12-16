package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestSecurity_XSSAuthOverwriteAndRedaction(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.AdminToken = "top-secret-admin-token"
	srv := server.New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// #1a: Embedded Web UI (index.html + assets/app.js) must NOT use inline onclick with string interpolation and must escape single quotes.
	uiResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	uiHTMLBytes, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	uiHTML := string(uiHTMLBytes)

	jsResp, err := http.Get(ts.URL + "/assets/app.js")
	if err != nil {
		t.Fatalf("GET /assets/app.js failed: %v", err)
	}
	jsBytes, _ := io.ReadAll(jsResp.Body)
	_ = jsResp.Body.Close()
	appJS := string(jsBytes)

	if strings.Contains(uiHTML, `onclick="inspectReport`) || strings.Contains(appJS, `onclick="inspectReport`) {
		t.Fatalf("XSS regression: inline onclick handler found in embedded Web UI")
	}
	if !strings.Contains(appJS, `data-report-id=`) || !strings.Contains(appJS, `&#39;`) {
		t.Fatalf("expected delegated data-report-id handler and single-quote escaping in web/assets/app.js")
	}

	// #1b: Malicious report_id payload must be rejected with 400 Bad Request.
	xssReport := model.DiagReport{
		ReportID:      "VP-1');alert(1);//",
		OverallStatus: "CRITICAL",
	}
	xssRaw, _ := json.Marshal(xssReport)
	xssResp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(xssRaw))
	if err != nil {
		t.Fatalf("POST malicious report failed: %v", err)
	}
	_ = xssResp.Body.Close()
	if xssResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for crafted XSS report_id, got %d", xssResp.StatusCode)
	}

	// #3 & #4: Upload a valid report containing sensitive URL userinfo/tokens and Location auth code;
	// server must accept (201), redact all secrets before DB persistence, and reject overwrite (409).
	origReport := model.DiagReport{
		ReportID:      "VP-20261216-SEC01",
		ProfileName:   "sec-test",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target: model.DiagTarget{
					Name: "login",
					Host: "login.game.test",
					URL:  "https://alice:superpass99@login.game.test/auth?access_token=secret_tok_abc&region=eu",
				},
				DNS: &model.ProbeResult{
					Protocol: "dns",
					Success:  true,
					DNS: &model.DNSDetails{
						QueryHost:       "login.game.test",
						LocalResolver:   "https://user:locpwd@dns.local.test/q?token=local_dns_tok",
						ControlResolver: "https://doh.example.test/dns-query?api_key=doh_secret_key_888",
					},
				},
				HTTP: &model.ProbeResult{
					Protocol:     "http",
					Target:       "https://alice:superpass99@[::1/auth?access_token=secret_tok_abc&region=eu",
					Success:      false,
					ErrorMessage: `Get "https://alice:superpass99@login.game.test/auth?access_token=secret_tok_abc": timeout`,
					HTTP: &model.HTTPDetails{
						URL: "https://alice:superpass99@login.game.test/auth?access_token=secret_tok_abc&region=eu",
						SafeHeaders: map[string]string{
							"Server":       "cloudflare",
							"Location":     "https://cb.game.test/done?code=oauth_code_999&ok=1",
							"Set-Cookie":   "sid=must-be-stripped",
							"X-Game-Token": "game_token_secret_777",
						},
					},
				},
				Healthy: false,
			},
		},
	}
	origRaw, _ := json.Marshal(origReport)
	upResp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(origRaw))
	if err != nil {
		t.Fatalf("POST report failed: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", upResp.StatusCode)
	}

	// #3: Attempting to overwrite the same report_id anonymously must return 409 Conflict.
	forged := model.DiagReport{
		ReportID:      "VP-20261216-SEC01",
		ProfileName:   "forged",
		OverallStatus: "HEALTHY",
	}
	forgedRaw, _ := json.Marshal(forged)
	dupResp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(forgedRaw))
	if err != nil {
		t.Fatalf("POST duplicate report failed: %v", err)
	}
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on report_id overwrite attempt, got %d", dupResp.StatusCode)
	}

	// #2: Anonymous requests to read APIs must be rejected with 401 when AdminToken is configured.
	protectedPaths := []string{
		"/api/v1/reports",
		"/api/v1/reports/VP-20261216-SEC01",
		"/api/v1/agents",
		"/api/v1/probes",
		"/api/v1/summary",
		"/api/v1/analytics/heatmap",
	}
	for _, path := range protectedPaths {
		resp, gErr := http.Get(ts.URL + path)
		if gErr != nil {
			t.Fatalf("GET %s failed: %v", path, gErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401 Unauthorized for anonymous GET %s, got %d", path, resp.StatusCode)
		}
	}

	// Authenticated admin fetch must succeed and show original CRITICAL report with ALL secrets scrubbed.
	authReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/reports/VP-20261216-SEC01", nil)
	authReq.Header.Set("Authorization", "Bearer top-secret-admin-token")
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatalf("authenticated GET report failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(authResp.Body)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK with valid AdminToken, got %d", authResp.StatusCode)
	}
	bodyStr := string(bodyBytes)
	if !strings.Contains(bodyStr, `"overall_status":"CRITICAL"`) {
		t.Fatalf("original report was overwritten or corrupted: %s", bodyStr)
	}
	for _, secret := range []string{"superpass99", "alice:", "secret_tok_abc", "oauth_code_999", "must-be-stripped", "game_token_secret_777", "doh_secret_key_888", "local_dns_tok", "locpwd"} {
		if strings.Contains(bodyStr, secret) {
			t.Errorf("privacy regression: secret %q leaked into stored report: %s", secret, bodyStr)
		}
	}
	if !strings.Contains(bodyStr, "region=eu") || !strings.Contains(bodyStr, "ok=1") || !strings.Contains(bodyStr, "cloudflare") {
		t.Errorf("benign query parameters and allowlisted headers should be preserved: %s", bodyStr)
	}

	// #6: Server-generated ReportID (when omitted) must have 128-bit entropy (32 hex chars).
	autoRepRaw, _ := json.Marshal(model.DiagReport{ProfileName: "auto-id", OverallStatus: "HEALTHY"})
	autoResp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(autoRepRaw))
	if err != nil {
		t.Fatalf("POST auto-id report failed: %v", err)
	}
	var upOut server.UploadReportResponse
	_ = json.NewDecoder(autoResp.Body).Decode(&upOut)
	_ = autoResp.Body.Close()
	if len(upOut.ReportID) != len("VP-20261216-")+32 {
		t.Fatalf("expected 128-bit server report ID (44 chars), got %q (len=%d)", upOut.ReportID, len(upOut.ReportID))
	}
}
