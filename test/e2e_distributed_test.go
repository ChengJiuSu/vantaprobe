package test_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/agent"
	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/protocol"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/tcp"
	tlsprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/tls"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestEndToEnd_DistributedServerAgentsBaselineDiffAndAlerting(t *testing.T) {
	// 1. Mock Lark webhook receiver for ASN aggregation alerts.
	var (
		whMu     sync.Mutex
		whEvents []map[string]any
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		whMu.Lock()
		whEvents = append(whEvents, payload)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// 2. Start control plane Server with in-memory SQLite and alert threshold=2.
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	anon := true
	cfg := &config.ServerConfig{
		AgentToken:        "agent-secret",
		AdminToken:        "admin-secret",
		AnonymizeClientIP: &anon,
		BaselineWindow:    "30m",
		Alert: config.AlertConfig{
			Enabled:   true,
			Window:    "10m",
			Threshold: 2,
			Cooldown:  "5m",
			WebhookTargets: []config.WebhookTarget{
				{Name: "lark-test", Type: "lark", URL: whSrv.URL},
			},
		},
	}

	ctrl := server.New(cfg, store, nil, nil)
	httpSrv := httptest.NewServer(ctrl.Handler())
	defer httpSrv.Close()

	// 3. Spin up two local probe targets:
	//    - DPI RST simulator (RU agent will probe blocked SNI -> fails)
	//    - Healthy TLS target (EU agent probes healthy SNI -> succeeds)
	bundle := sim.GenerateCertBundle(t, []string{"login.game.test", "control.game.test"}, []net.IP{net.ParseIP("127.0.0.1")})
	dpiIP, dpiPort := sim.StartSNIDPISimulator(t, []string{"login.game.test"}, bundle)
	okIP, okPort := sim.StartSNIDPISimulator(t, nil, bundle)

	makeReg := func() *probe.Registry {
		r := probe.NewRegistry()
		r.Register(tcp.New())
		r.Register(&tlsprobe.Prober{RootCAs: bundle.RootPool})
		return r
	}

	// 4. Connect 2 distributed outbound Agents (RU AS12389 & EU AS3320) over real WebSocket.
	agentCtx, agentCancel := context.WithCancel(context.Background())
	defer agentCancel()

	ruAgent := agent.New(agent.Config{
		ServerURL:         httpSrv.URL,
		Token:             "agent-secret",
		HeartbeatInterval: 200 * time.Millisecond,
		Info: protocol.AgentInfo{
			ID:      "pop-ru-1",
			Name:    "Moscow Rostelecom",
			Region:  "RU",
			Country: "RU",
			ASN:     12389,
			ISP:     "Rostelecom",
			Tags:    map[string]string{"region": "RU", "isp": "rostelecom"},
		},
	}, makeReg(), nil)

	euAgent := agent.New(agent.Config{
		ServerURL:         httpSrv.URL,
		Token:             "agent-secret",
		HeartbeatInterval: 200 * time.Millisecond,
		Info: protocol.AgentInfo{
			ID:      "pop-eu-1",
			Name:    "Frankfurt DTAG",
			Region:  "EU",
			Country: "DE",
			ASN:     3320,
			ISP:     "DTAG",
			Tags:    map[string]string{"region": "EU", "isp": "dtag"},
		},
	}, makeReg(), nil)

	go func() { _ = ruAgent.Run(agentCtx) }()
	go func() { _ = euAgent.Run(agentCtx) }()

	// Wait for both agents to register online.
	deadline := time.Now().Add(5 * time.Second)
	for ctrl.Hub().OnlineCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if ctrl.Hub().OnlineCount() != 2 {
		t.Fatalf("expected 2 online agents, got %d", ctrl.Hub().OnlineCount())
	}

	// 5. Dispatch targeted on-demand probe to RU agent (fails with TLS_HANDSHAKE_RST) and EU agent (succeeds).
	dispatchAPI(t, httpSrv.URL, "admin-secret", map[string]any{
		"selector": map[string]string{"region": "RU"},
		"request": model.ProbeRequest{
			Protocol:  "tls",
			Target:    "login.game.test",
			Port:      dpiPort,
			ResolveIP: dpiIP,
			TLS:       &model.TLSRequestOptions{ServerName: "login.game.test", ControlSNI: "control.game.test"},
		},
	})
	dispatchAPI(t, httpSrv.URL, "admin-secret", map[string]any{
		"selector": map[string]string{"region": "EU"},
		"request": model.ProbeRequest{
			Protocol:  "tls",
			Target:    "login.game.test",
			Port:      okPort,
			ResolveIP: okIP,
			TLS:       &model.TLSRequestOptions{ServerName: "login.game.test"},
		},
	})

	// 6. Upload 2 failing player reports from RU AS12389 -> expect ISP_REGIONAL_OUTAGE, IP anonymization, and Lark alert on 2nd report!
	var resp1, resp2 server.UploadReportResponse
	resp1 = uploadReportAPI(t, httpSrv.URL, "95.165.42.77", "RU", "12389", "Rostelecom", makeFailingReport("VP-20261216-R001", dpiPort))
	if resp1.ClientIPAnon != "95.165.42.0/24" {
		t.Fatalf("expected /24 anonymized client IP, got %q", resp1.ClientIPAnon)
	}
	if resp1.Scope != server.ScopeISPRegionalOutage {
		t.Fatalf("expected scope %s, got %s (diff=%+v)", server.ScopeISPRegionalOutage, resp1.Scope, resp1.Diff)
	}
	if resp1.AlertFired {
		t.Fatalf("did not expect alert before threshold=2")
	}

	resp2 = uploadReportAPI(t, httpSrv.URL, "95.165.42.88", "RU", "12389", "Rostelecom", makeFailingReport("VP-20261216-R002", dpiPort))
	if !resp2.AlertFired {
		t.Fatalf("expected ASN aggregation alert to fire on 2nd report")
	}

	// 7. Upload failing player report from healthy EU AS3320 -> expect SINGLE_USER_LOCAL!
	respEU := uploadReportAPI(t, httpSrv.URL, "84.150.10.22", "DE", "3320", "DTAG", makeFailingReport("VP-20261216-E001", okPort))
	if respEU.Scope != server.ScopeSingleUserLocal {
		t.Fatalf("expected scope %s for isolated EU user, got %s (diff=%+v)", server.ScopeSingleUserLocal, respEU.Scope, respEU.Diff)
	}

	// 8. Verify Lark webhook received the aggregated alert.
	whMu.Lock()
	whCount := len(whEvents)
	whMu.Unlock()
	if whCount != 1 {
		t.Fatalf("expected 1 Lark alert webhook, got %d", whCount)
	}

	// 9. Verify Prometheus /metrics exports vantaprobe_* collectors.
	mResp, err := http.Get(httpSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if !bytes.Contains(mBody, []byte("vantaprobe_probe_runs_total")) || !bytes.Contains(mBody, []byte("vantaprobe_alerts_fired_total")) {
		t.Fatalf("expected vantaprobe metrics in /metrics output")
	}
}

func makeFailingReport(id string, port int) model.DiagReport {
	return model.DiagReport{
		SchemaVersion: model.SchemaVersion,
		ReportID:      id,
		ProfileName:   "ru-dpi-check",
		Region:        "RU",
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "login", Host: "login.game.test", Port: port},
				Healthy: false,
				Verdicts: []model.Verdict{
					{Code: model.VerdictTLSDPISNIRST, Severity: model.SeverityCritical, Confidence: 0.96},
				},
			},
		},
	}
}

func dispatchAPI(t *testing.T, baseURL, token string, body map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/tasks/dispatch", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("dispatch request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("dispatch status %d: %s", resp.StatusCode, string(b))
	}
}

func uploadReportAPI(t *testing.T, baseURL, clientIP, country, asn, isp string, report model.DiagReport) server.UploadReportResponse {
	t.Helper()
	raw, _ := json.Marshal(report)
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/reports", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", clientIP)
	req.Header.Set("X-VantaProbe-Country", country)
	req.Header.Set("X-VantaProbe-ASN", asn)
	req.Header.Set("X-VantaProbe-ISP", isp)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("upload report failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("upload status %d: %s", resp.StatusCode, string(b))
	}
	var out server.UploadReportResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode upload response: %v", err)
	}
	return out
}
