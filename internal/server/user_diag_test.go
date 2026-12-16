package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/miekg/dns"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

type staticGeoLookup struct {
	entries map[string]probe.GeoInfo
}

func (g staticGeoLookup) LookupIP(ip net.IP) (probe.GeoInfo, bool) {
	if ip == nil {
		return probe.GeoInfo{}, false
	}
	info, ok := g.entries[ip.String()]
	return info, ok
}

func TestUserDiagEchoPayloadWSAndPage(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.TrustedProxies = []string{"127.0.0.1/8", "::1/128"}
	geo := staticGeoLookup{
		entries: map[string]probe.GeoInfo{
			"198.51.100.77": {Country: "DE", ASN: 3320, ISP: "Deutsche Telekom"},
		},
	}
	srv := New(cfg, store, geo, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /diag page renders HTML without admin auth.
	resp, err := http.Get(ts.URL + "/diag")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "diag.js") {
		t.Fatalf("expected /diag HTML, got status=%d", resp.StatusCode)
	}

	// 2. /api/v1/echo returns public IP, Geo/ASN, TAO & CORS headers.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/echo", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Timing-Allow-Origin") != "*" || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("missing TAO/CORS headers on /api/v1/echo: %+v", resp.Header)
	}
	var echo EchoResponse
	if err := json.NewDecoder(resp.Body).Decode(&echo); err != nil {
		t.Fatal(err)
	}
	if echo.ClientIP != "198.51.100.77" || echo.Country != "DE" || echo.ASN != 3320 || echo.IPVersion != "ipv4" {
		t.Fatalf("unexpected echo response: %+v", echo)
	}

	// 3. /api/v1/probe/payload enforces max cap (256KB) and returns requested bytes.
	resp2, err := http.Get(ts.URL + "/api/v1/probe/payload?bytes=65536")
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || len(b2) != 65536 {
		t.Fatalf("expected 65536 bytes, got status=%d len=%d", resp2.StatusCode, len(b2))
	}
	respCap, err := http.Get(ts.URL + "/api/v1/probe/payload?bytes=9999999")
	if err != nil {
		t.Fatal(err)
	}
	bCap, _ := io.ReadAll(respCap.Body)
	respCap.Body.Close()
	if len(bCap) != maxProbePayloadBytes {
		t.Fatalf("expected capped payload %d, got %d", maxProbePayloadBytes, len(bCap))
	}

	// 4. /api/v1/probe/ws echoes ping payloads.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/probe/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer conn.CloseNow()
	if err := conn.Write(ctx, websocket.MessageText, []byte("ping-1")); err != nil {
		t.Fatal(err)
	}
	_, msg, err := conn.Read(ctx)
	if err != nil || string(msg) != "ping-1" {
		t.Fatalf("expected ping-1 echo, got %q err=%v", string(msg), err)
	}
}

func TestDNSEchoResponderAndLookup(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.UserDiag.DNSEchoDomain = "dns-echo.test.local"
	cfg.UserDiag.DNSEchoAnswerIP = "127.0.0.1"
	srv := New(cfg, store, nil, nil)

	// Bind ephemeral local UDP port for deterministic zero-flake DNS echo test.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv := &dns.Server{PacketConn: pc, Handler: srv.dnsEcho}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	defer dnsSrv.Shutdown()

	tok := "abcdef0123456789"
	q := new(dns.Msg)
	q.SetQuestion(tok+".dns-echo.test.local.", dns.TypeA)
	c := new(dns.Client)
	ans, _, err := c.Exchange(q, pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("dns exchange failed: %v", err)
	}
	if len(ans.Answer) == 0 {
		t.Fatalf("expected A answer from dns echo responder")
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/v1/dns-echo/" + tok)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from dns-echo lookup, got %d", resp.StatusCode)
	}
	var obs DNSEchoObservation
	if err := json.NewDecoder(resp.Body).Decode(&obs); err != nil {
		t.Fatal(err)
	}
	if obs.ResolverIP != "127.0.0.1" || obs.Token != tok {
		t.Fatalf("unexpected dns echo observation: %+v", obs)
	}
}

func TestTicketsRateLimitOfflineImportAndAnonymization(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	cfg.AdminToken = "adm-secret"
	cfg.UserDiag.RequireTicket = true
	cfg.UserDiag.UploadRateLimitPerMin = 5
	srv := New(cfg, store, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	makeReport := func(id string) []byte {
		rep := model.DiagReport{
			SchemaVersion: "v1",
			ReportID:      id,
			ProfileName:   "web-self-check",
			Region:        "EU",
			OverallStatus: "HEALTHY",
			Client: model.ClientContext{
				Source:       "web",
				OS:           "Linux",
				Arch:         "web",
				PublicIPv4:   "198.51.100.88",
				LDNSEgressIP: "203.0.113.53",
			},
		}
		b, _ := json.Marshal(rep)
		return b
	}

	// 1. Unticketed public upload is rejected when require_ticket=true.
	resp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(makeReport("VP-NOTKT-1")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without ticket, got %d", resp.StatusCode)
	}

	// 2. Admin creates a single-use ticket.
	tReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tickets", strings.NewReader(`{"region":"EU","note":"Case #42","max_uses":1}`))
	tReq.Header.Set("Authorization", "Bearer adm-secret")
	tResp, err := http.DefaultClient.Do(tReq)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Ticket    DiagTicket `json:"ticket"`
		SharePath string     `json:"share_path"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&created)
	tResp.Body.Close()
	if tResp.StatusCode != http.StatusCreated || created.Ticket.ID == "" {
		t.Fatalf("expected ticket creation 201, got %d (%+v)", tResp.StatusCode, created)
	}

	// 3. Public upload with ticket succeeds and anonymizes PublicIPv4 & LDNSEgressIP.
	uReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/reports", bytes.NewReader(makeReport("VP-TKT-OK-1")))
	uReq.Header.Set("Content-Type", "application/json")
	uReq.Header.Set("X-VantaProbe-Ticket", created.Ticket.ID)
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil {
		t.Fatal(err)
	}
	uResp.Body.Close()
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 with valid ticket, got %d", uResp.StatusCode)
	}

	saved, err := store.GetDiagReport(context.Background(), "VP-TKT-OK-1")
	if err != nil || saved == nil {
		t.Fatalf("expected persisted report, got %v", err)
	}
	if strings.Contains(saved.ReportJSON, "198.51.100.88") || strings.Contains(saved.ReportJSON, "203.0.113.53") {
		t.Fatalf("expected raw IPs anonymized in stored report JSON: %s", saved.ReportJSON)
	}
	if !strings.Contains(saved.ReportJSON, "198.51.100.0/24") {
		t.Fatalf("expected /24 anonymized IP in stored report JSON: %s", saved.ReportJSON)
	}

	// 4. Reusing exhausted ticket returns 410 Gone.
	uReq2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/reports", bytes.NewReader(makeReport("VP-TKT-EX-2")))
	uReq2.Header.Set("Content-Type", "application/json")
	uReq2.Header.Set("X-VantaProbe-Ticket", created.Ticket.ID)
	uResp2, err := http.DefaultClient.Do(uReq2)
	if err != nil {
		t.Fatal(err)
	}
	uResp2.Body.Close()
	if uResp2.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone on exhausted ticket, got %d", uResp2.StatusCode)
	}

	// 5. Admin offline import bypasses public ticket requirement.
	impReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/reports/import", bytes.NewReader(makeReport("VP-OFFLINE-1")))
	impReq.Header.Set("Authorization", "Bearer adm-secret")
	impReq.Header.Set("Content-Type", "application/json")
	impResp, err := http.DefaultClient.Do(impReq)
	if err != nil {
		t.Fatal(err)
	}
	impResp.Body.Close()
	if impResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on admin offline import, got %d", impResp.StatusCode)
	}

	// 6. Rate limiter triggers 429 once public quota is exhausted.
	cfg2 := config.DefaultServerConfig()
	cfg2.UserDiag.UploadRateLimitPerMin = 2
	srv2 := New(cfg2, store, nil, nil)
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	for i := 0; i < 2; i++ {
		r, err := http.Post(ts2.URL+"/api/v1/reports", "application/json", bytes.NewReader(makeReport("VP-RL-"+string(rune('A'+i)))))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 before limit, got %d", r.StatusCode)
		}
	}
	r3, err := http.Post(ts2.URL+"/api/v1/reports", "application/json", bytes.NewReader(makeReport("VP-RL-C")))
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on rate limit exceeded, got %d", r3.StatusCode)
	}
}

func TestExtractClientIP_DockerProxyCloudflareAndSpoofProtection(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	srv := New(cfg, store, nil, nil)

	tests := []struct {
		name       string
		remoteAddr string
		headers    map[string]string
		wantIP     string
		wantPriv   bool
	}{
		{
			name:       "docker bridge with X-Forwarded-For",
			remoteAddr: "172.22.0.1:54321",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.77"},
			wantIP:     "198.51.100.77",
			wantPriv:   false,
		},
		{
			name:       "docker bridge multi-hop skips private LB IP",
			remoteAddr: "172.22.0.1:54321",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.77, 10.0.1.8"},
			wantIP:     "198.51.100.77",
			wantPriv:   false,
		},
		{
			name:       "docker bridge with X-Real-IP only",
			remoteAddr: "172.22.0.1:54321",
			headers:    map[string]string{"X-Real-IP": "203.0.113.55"},
			wantIP:     "203.0.113.55",
			wantPriv:   false,
		},
		{
			name:       "cloudflare behind nginx/docker uses CF-Connecting-IP",
			remoteAddr: "172.22.0.1:54321",
			headers: map[string]string{
				"CF-Ray":           "8abc1234-FRA",
				"CF-Connecting-IP": "198.51.100.99",
				"X-Forwarded-For":  "198.51.100.99, 172.70.1.2",
			},
			wantIP:   "198.51.100.99",
			wantPriv: false,
		},
		{
			name:       "docker bridge missing proxy headers flags private IP",
			remoteAddr: "172.22.0.1:54321",
			headers:    nil,
			wantIP:     "172.22.0.1",
			wantPriv:   true,
		},
		{
			name:       "direct untrusted public client cannot spoof XFF",
			remoteAddr: "203.0.113.9:44321",
			headers:    map[string]string{"X-Forwarded-For": "8.8.8.8", "X-Real-IP": "1.1.1.1"},
			wantIP:     "203.0.113.9",
			wantPriv:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/echo", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			var echo EchoResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &echo); err != nil {
				t.Fatal(err)
			}
			if echo.ClientIP != tc.wantIP || echo.IsPrivateIP != tc.wantPriv {
				t.Fatalf("got ip=%q priv=%v, want ip=%q priv=%v", echo.ClientIP, echo.IsPrivateIP, tc.wantIP, tc.wantPriv)
			}
		})
	}

	// Verify explicit trusted_proxies: ["none"] disables all forwarded IP headers.
	cfgNone := config.DefaultServerConfig()
	cfgNone.TrustedProxies = []string{"none"}
	srvNone := New(cfgNone, store, nil, nil)
	reqNone := httptest.NewRequest(http.MethodGet, "/api/v1/echo", nil)
	reqNone.RemoteAddr = "172.22.0.1:54321"
	reqNone.Header.Set("X-Forwarded-For", "198.51.100.77")
	recNone := httptest.NewRecorder()
	srvNone.Handler().ServeHTTP(recNone, reqNone)
	var echoNone EchoResponse
	_ = json.Unmarshal(recNone.Body.Bytes(), &echoNone)
	if echoNone.ClientIP != "172.22.0.1" || !echoNone.IsPrivateIP {
		t.Fatalf("expected trusted_proxies=[none] to ignore XFF, got %+v", echoNone)
	}

	// Verify DEGRADED report with all targets healthy classifies as HEALTHY (not NO_BASELINE).
	degradedAllTargetsOK := &model.DiagReport{
		ReportID:      "VP-DEG-OK-1",
		OverallStatus: "DEGRADED",
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "edge", Host: "edge.example.com"},
				HTTP:    &model.ProbeResult{Protocol: "http", Success: true},
				Healthy: true,
			},
		},
	}
	diff, err := ComputeBaselineDiff(context.Background(), store, degradedAllTargetsOK, "DE", 3320, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Scope != ScopeHealthy {
		t.Fatalf("expected ScopeHealthy when all targets succeeded, got %+v", diff)
	}
}

func TestServerEnrichesMobileMTRHopsAndSanitizesNetEnvProxy(t *testing.T) {
	store, err := storage.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.DefaultServerConfig()
	geo := staticGeoLookup{
		entries: map[string]probe.GeoInfo{
			"198.51.100.1": {Country: "RU", ASN: 12389, ISP: "Rostelecom"},
			"203.0.113.10": {Country: "DE", ASN: 3320, ISP: "Deutsche Telekom"},
		},
	}
	srv := New(cfg, store, geo, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	rep := model.DiagReport{
		SchemaVersion: "v1",
		ReportID:      "VP-MOB-MTR-1",
		ProfileName:   "mobile-full",
		OverallStatus: "HEALTHY",
		Client:        model.ClientContext{Source: "android-sdk", OS: "android", Arch: "arm64"},
		NetEnv: &model.ClientNetEnv{
			Platform: "android",
			SystemProxy: &model.SystemProxyInfo{
				Enabled:   true,
				HTTPProxy: "http://bob:topsecret@127.0.0.1:7890",
			},
		},
		Results: []model.TargetDiagResult{
			{
				Target:  model.DiagTarget{Name: "login", Host: "login.example.com", Port: 443},
				Healthy: true,
				MTR: &model.ProbeResult{
					Protocol: "mtr",
					Success:  true,
					MTR: &model.MTRDetails{
						ProbeMode: "tcp-fallback",
						Hops: []model.MTRHop{
							{TTL: 1, IP: "198.51.100.1", AvgMS: 12},
							{TTL: 2, IP: "203.0.113.10", AvgMS: 58},
						},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(rep)
	resp, err := http.Post(ts.URL+"/api/v1/reports", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}

	rec, err := store.GetDiagReport(context.Background(), "VP-MOB-MTR-1")
	if err != nil || rec == nil {
		t.Fatalf("get saved report failed: %v", err)
	}
	if strings.Contains(rec.ReportJSON, "topsecret") {
		t.Fatalf("NetEnv proxy secret leaked into stored report: %s", rec.ReportJSON)
	}
	var saved model.DiagReport
	if err := json.Unmarshal([]byte(rec.ReportJSON), &saved); err != nil {
		t.Fatal(err)
	}
	hops := saved.Results[0].MTR.MTR.Hops
	if hops[0].ASN != 12389 || hops[0].Country != "RU" || hops[1].ASN != 3320 || !hops[1].ASNChanged {
		t.Fatalf("expected server-side MTR GeoIP/ASN enrichment & ASNChanged, got %+v", hops)
	}
	if saved.HealthScore != 100 {
		t.Fatalf("expected computed HealthScore=100, got %d", saved.HealthScore)
	}
}
