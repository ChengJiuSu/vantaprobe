package diagnose

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestDiscoverSystemResolvers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	content := "# comment\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 1.1.1.1\nnameserver not-an-ip\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got := discoverSystemResolvers(path)
	if len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "8.8.8.8" {
		t.Fatalf("unexpected resolvers: %v", got)
	}
}

func TestDetectProxyEnvSanitizesCredentials(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://alice:supersecret@proxy.example.local:8080")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("all_proxy", "")

	hints := detectProxyEnv()
	if len(hints) == 0 {
		t.Fatalf("expected proxy hint")
	}
	for _, h := range hints {
		if strings.Contains(h, "supersecret") || strings.Contains(h, "alice") {
			t.Fatalf("proxy credentials leaked in hint: %q", h)
		}
		if !strings.Contains(h, "proxy.example.local:8080") {
			t.Fatalf("expected sanitized host in hint, got %q", h)
		}
	}
}

func TestCollectEnrichedClientContextWithLocalEcho(t *testing.T) {
	// Simulate a server whose clock is 120s behind client clock -> triggers CLOCK_SKEW_TLS_RISK.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/echo" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_ip":      "203.0.113.42",
			"ip_version":     "ipv4",
			"country":        "RU",
			"asn":            12389,
			"isp":            "Rostelecom",
			"server_time_ms": time.Now().UTC().Add(-120 * time.Second).UnixMilli(),
		})
	}))
	defer srv.Close()

	c, meta := collectEnrichedClientContext(context.Background(), nil, ClientContextOptions{
		Source:   "auto-diag",
		TicketID: "VP-TKT-ABCDEF1234",
		EchoURL:  srv.URL,
	})

	if c.Source != "auto-diag" || c.TicketID != "VP-TKT-ABCDEF1234" {
		t.Fatalf("unexpected source/ticket: %+v", c)
	}
	if c.PublicIPv4 != "203.0.113.42" || c.PreferredIPVersion != "ipv4" {
		t.Fatalf("expected echo public IPv4, got %+v", c)
	}
	if meta.Country != "RU" || meta.ASN != 12389 {
		t.Fatalf("unexpected echo meta: %+v", meta)
	}
	if c.ClockOffsetMS < 90000 {
		t.Fatalf("expected ~120000ms clock offset, got %d", c.ClockOffsetMS)
	}

	// Add an out-of-region LDNS egress to verify LDNS mismatch + clock skew + proxy verdicts.
	c.LDNSEgressIP = "8.8.8.8"
	c.LDNSCountry = "US"
	c.LDNSASN = 15169
	c.ProxyDetected = true
	c.ProxyHints = []string{"env:HTTP_PROXY=http://proxy.local:8080"}

	verdicts := AnalyzeClientContext(c, meta.Country, meta.ASN)
	codes := map[model.VerdictCode]bool{}
	for _, v := range verdicts {
		codes[v.Code] = true
	}
	for _, want := range []model.VerdictCode{
		model.VerdictClockSkewTLSRisk,
		model.VerdictLDNSEgressMismatch,
		model.VerdictLocalProxyOrVPN,
	} {
		if !codes[want] {
			t.Fatalf("expected client verdict %s, got %+v", want, verdicts)
		}
	}

	// Verify localization translates ClientVerdicts cleanly in zh & ru.
	rep := &model.DiagReport{Client: c, ClientVerdicts: verdicts}
	LocalizeReport(rep, "zh")
	if !strings.Contains(rep.ClientVerdicts[0].Summary, "时钟") {
		t.Fatalf("expected zh localized summary, got %q", rep.ClientVerdicts[0].Summary)
	}
	LocalizeReport(rep, "ru")
	if !strings.Contains(rep.ClientVerdicts[0].Summary, "часов") {
		t.Fatalf("expected ru localized summary, got %q", rep.ClientVerdicts[0].Summary)
	}
}
