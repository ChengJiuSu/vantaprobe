package diagnose_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestRenderHTMLReport_SelfContainedAndEscaped(t *testing.T) {
	rep := &model.DiagReport{
		SchemaVersion: model.SchemaVersion,
		ReportID:      "VP-HTML-1",
		ProfileName:   "ru-dpi<script>xss()</script>",
		Region:        "RU",
		CompletedAt:   time.Now().UTC(),
		DurationMS:    420.5,
		OverallStatus: "CRITICAL",
		Results: []model.TargetDiagResult{
			{
				Target: model.DiagTarget{Name: "login", Host: "login.game.test", Port: 443},
				DNS:    &model.ProbeResult{Protocol: "dns", Success: true, DurationMS: 18},
				TCPv4:  &model.ProbeResult{Protocol: "tcp", Success: true, DurationMS: 44},
				TLS:    &model.ProbeResult{Protocol: "tls", Success: false, DurationMS: 80, TLS: &model.TLSDetails{HandshakeMS: 36}},
				MTR: &model.ProbeResult{
					Protocol: "mtr",
					MTR: &model.MTRDetails{
						ProbeMode: "icmp",
						Hops:      []model.MTRHop{{TTL: 1, IP: "10.0.0.1", ASN: 12389, Country: "RU", LossPercent: 0, AvgMS: 5.5}},
					},
				},
				Verdicts: []model.Verdict{
					{
						Code:            model.VerdictTLSDPISNIRST,
						Severity:        model.SeverityCritical,
						Confidence:      0.95,
						Summary:         "DPI SNI RST",
						Evidence:        []string{"clienthello reset"},
						Recommendations: []string{"switch ingress"},
					},
				},
			},
		},
	}

	out, err := diagnose.RenderHTMLReport(rep, diagnose.HTMLReportOptions{
		Country:         "RU",
		ASN:             12389,
		BaselineScope:   "ISP_REGIONAL_OUTAGE",
		BaselineSummary: "Same-ASN PoP failing",
	})
	if err != nil {
		t.Fatalf("render html report: %v", err)
	}
	if !strings.Contains(out, "VP-HTML-1") || !strings.Contains(out, "TLS_DPI_SNI_RST") || !strings.Contains(out, "ISP_REGIONAL_OUTAGE") {
		t.Fatalf("expected key report sections in HTML output")
	}
	if strings.Contains(out, "<script>xss()</script>") {
		t.Fatalf("XSS vulnerability: unescaped script tag found in rendered HTML")
	}
	if strings.Contains(out, "https://cdn.") || strings.Contains(out, "unpkg.com") {
		t.Fatalf("offline HTML report must not reference external CDNs")
	}
}
