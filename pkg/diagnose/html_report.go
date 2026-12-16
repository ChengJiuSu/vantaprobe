package diagnose

import (
	"bytes"
	"fmt"
	"html/template"
	"math"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// HTMLReportOptions customizes optional context displayed in a rendered standalone HTML diagnostic report.
type HTMLReportOptions struct {
	Country         string
	ASN             uint
	ISP             string
	ClientIPAnon    string
	BaselineScope   string
	BaselineSummary string
	ShareNote       string
}

type htmlStage struct {
	Label   string
	MS      float64
	Width   float64
	Color   string
}

type htmlTargetView struct {
	Result model.TargetDiagResult
	Stages []htmlStage
}

type htmlReportData struct {
	Report      *model.DiagReport
	Opts        HTMLReportOptions
	GeneratedAt string
	Targets     []htmlTargetView
}

// RenderHTMLReport renders a self-contained, zero-external-dependency, XSS-safe HTML diagnostic report
// suitable for offline player export (`vantaprobe diag --html`) or read-only customer support share links.
func RenderHTMLReport(report *model.DiagReport, opts HTMLReportOptions) (string, error) {
	if report == nil {
		return "", fmt.Errorf("report is nil")
	}
	views := make([]htmlTargetView, 0, len(report.Results))
	for _, tr := range report.Results {
		var stages []htmlStage
		if tr.DNS != nil {
			stages = append(stages, htmlStage{Label: "DNS", MS: tr.DNS.DurationMS, Color: "#38bdf8"})
		}
		if tr.Ping != nil && tr.Ping.Ping != nil {
			stages = append(stages, htmlStage{Label: "Ping P50", MS: tr.Ping.Ping.P50MS, Color: "#06b6d4"})
		}
		if tr.TCPv4 != nil {
			stages = append(stages, htmlStage{Label: "TCPv4", MS: tr.TCPv4.DurationMS, Color: "#4f8cff"})
		}
		if tr.TLS != nil && tr.TLS.TLS != nil {
			stages = append(stages, htmlStage{Label: "TLS HS", MS: tr.TLS.TLS.HandshakeMS, Color: "#a855f7"})
		}
		if tr.HTTP != nil && tr.HTTP.HTTP != nil {
			stages = append(stages, htmlStage{Label: "HTTP TTFB", MS: tr.HTTP.HTTP.TTFBMS, Color: "#22c55e"})
			stages = append(stages, htmlStage{Label: "HTTP Body", MS: tr.HTTP.HTTP.BodyMS, Color: "#f59e0b"})
		}
		if tr.UDP != nil {
			stages = append(stages, htmlStage{Label: "UDP Burst", MS: tr.UDP.DurationMS, Color: "#ec4899"})
		}
		if tr.QUIC != nil {
			stages = append(stages, htmlStage{Label: "QUIC/H3", MS: tr.QUIC.DurationMS, Color: "#14b8a6"})
		}
		maxMS := 1.0
		for _, s := range stages {
			if s.MS > maxMS {
				maxMS = s.MS
			}
		}
		for i := range stages {
			pct := (stages[i].MS / maxMS) * 100
			if pct < 2 {
				pct = 2
			}
			if pct > 100 {
				pct = 100
			}
			stages[i].Width = math.Round(pct*10) / 10
		}
		views = append(views, htmlTargetView{Result: tr, Stages: stages})
	}

	genAt := report.CompletedAt
	if genAt.IsZero() {
		genAt = time.Now().UTC()
	}

	var buf bytes.Buffer
	if err := reportHTMLTmpl.Execute(&buf, htmlReportData{
		Report:      report,
		Opts:        opts,
		GeneratedAt: genAt.UTC().Format(time.RFC3339),
		Targets:     views,
	}); err != nil {
		return "", err
	}
	return buf.String(), nil
}

var reportHTMLFuncs = template.FuncMap{
	"badgeClass": func(v any) string {
		u := strings.ToUpper(fmt.Sprint(v))
		switch u {
		case "HEALTHY", "OK":
			return "b-ok"
		case "DEGRADED", "WARNING", "SINGLE_USER_LOCAL", "NO_BASELINE":
			return "b-warn"
		case "CRITICAL", "ISP_REGIONAL_OUTAGE", "ORIGIN_OR_CDN_OUTAGE":
			return "b-crit"
		default:
			return "b-info"
		}
	},
	"pct": func(c float64) int {
		return int(math.Round(c * 100))
	},
	"f1": func(v float64) string {
		return fmt.Sprintf("%.1f", v)
	},
}

var reportHTMLTmpl = template.Must(template.New("vantaprobe_report").Funcs(reportHTMLFuncs).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>VantaProbe Diagnostic Report — {{.Report.ReportID}}</title>
<style>
  :root { --bg:#080d1a; --panel:#11182c; --alt:#17213b; --border:#253457; --text:#e6eeff; --muted:#8b9dc7; --ok:#22c55e; --warn:#f59e0b; --crit:#ef4444; --accent:#4f8cff; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }
  .wrap { max-width:1080px; margin:0 auto; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:18px 20px; margin-bottom:16px; }
  h1 { margin:0 0 6px; font-size:20px; }
  h2 { margin:0 0 10px; font-size:15px; }
  .meta { display:flex; flex-wrap:wrap; gap:14px; font-size:12px; color:var(--muted); font-family:var(--mono); }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; font-family:var(--mono); }
  .b-ok { background:rgba(34,197,94,.16); color:var(--ok); }
  .b-warn { background:rgba(245,158,11,.18); color:var(--warn); }
  .b-crit { background:rgba(239,68,68,.18); color:var(--crit); }
  .b-info { background:rgba(79,140,255,.18); color:var(--accent); }
  .wf-row { display:grid; grid-template-columns:96px 1fr 72px; align-items:center; gap:10px; margin:6px 0; font-size:12px; font-family:var(--mono); }
  .track { height:10px; background:var(--alt); border-radius:5px; overflow:hidden; }
  .fill { height:100%; border-radius:5px; }
  table { width:100%; border-collapse:collapse; font-size:12px; margin-top:8px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:11px; text-transform:uppercase; }
  .mono { font-family:var(--mono); }
  .verdict { background:var(--alt); border:1px solid var(--border); border-radius:8px; padding:10px 12px; margin-top:10px; font-size:13px; }
  .ev { color:var(--muted); font-family:var(--mono); font-size:12px; }
  .rec { color:#93c5fd; font-size:12px; }
  .foot { text-align:center; font-size:12px; color:var(--muted); margin-top:20px; }
</style>
</head>
<body>
<div class="wrap">
  <section class="card">
    <h1>VantaProbe Diagnostic Report <span class="badge {{badgeClass .Report.OverallStatus}}">{{.Report.OverallStatus}}</span>{{if .Report.HealthScore}} <span class="badge b-info">Score {{.Report.HealthScore}}/100</span>{{end}}{{if .Opts.BaselineScope}} <span class="badge {{badgeClass .Opts.BaselineScope}}">{{.Opts.BaselineScope}}</span>{{end}}</h1>
    <div class="meta">
      <span>Report ID: {{.Report.ReportID}}</span>
      <span>Profile: {{.Report.ProfileName}}</span>
      {{if .Report.Region}}<span>Region: {{.Report.Region}}</span>{{end}}
      {{if .Opts.Country}}<span>Network: {{.Opts.Country}}{{if .Opts.ASN}} AS{{.Opts.ASN}}{{end}}{{if .Opts.ISP}} ({{.Opts.ISP}}){{end}}</span>{{end}}
      {{if .Opts.ClientIPAnon}}<span>Client IP (Anon): {{.Opts.ClientIPAnon}}</span>{{end}}
      {{if .Report.Client.Source}}<span>Source: {{.Report.Client.Source}}</span>{{end}}
      {{if .Report.Client.LDNSEgressIP}}<span>LDNS: {{.Report.Client.LDNSEgressIP}}{{if .Report.Client.LDNSASN}} (AS{{.Report.Client.LDNSASN}} {{.Report.Client.LDNSCountry}}){{end}}</span>{{end}}
      {{if .Report.Client.ClockOffsetMS}}<span>Clock Offset: {{.Report.Client.ClockOffsetMS}}ms</span>{{end}}
      {{if .Report.Client.WSRTTP50MS}}<span>WS P50/Jitter: {{f1 .Report.Client.WSRTTP50MS}}ms / {{f1 .Report.Client.WSJitterMS}}ms</span>{{end}}
      {{if or .Report.Client.ProxyDetected .Report.Client.VPNDetected}}<span>Local Proxy/VPN: Detected</span>{{end}}
      <span>Duration: {{f1 .Report.DurationMS}}ms</span>
      <span>Completed: {{.GeneratedAt}}</span>
    </div>
    {{if .Opts.BaselineSummary}}
    <div class="verdict"><strong>Baseline Diff:</strong> {{.Opts.BaselineSummary}}</div>
    {{end}}
    {{if .Report.ClientVerdicts}}
    <div style="margin-top:10px;">
      {{range .Report.ClientVerdicts}}
      <div class="verdict">
        <div><strong>{{.Code}}</strong> ({{.Severity}}): {{.Summary}}</div>
        {{range .Evidence}}<div class="ev">• {{.}}</div>{{end}}
        {{range .Recommendations}}<div class="rec">→ {{.}}</div>{{end}}
      </div>
      {{end}}
    </div>
    {{end}}
    {{if .Opts.ShareNote}}
    <p style="font-size:12px;color:var(--muted);margin:10px 0 0;">{{.Opts.ShareNote}}</p>
    {{end}}
  </section>

  {{if .Report.NetEnv}}
  <section class="card">
    <h2>Client Network Environment, Local NICs &amp; Proxy Audit</h2>
    <div class="meta">
      {{if .Report.NetEnv.Platform}}<span>Platform: {{.Report.NetEnv.Platform}}</span>{{end}}
      {{if .Report.NetEnv.DeviceModel}}<span>Device: {{.Report.NetEnv.DeviceModel}}</span>{{end}}
      {{if .Report.NetEnv.OSVersion}}<span>OS: {{.Report.NetEnv.OSVersion}}</span>{{end}}
      {{if .Report.NetEnv.ActiveNetworkType}}<span>Network: {{.Report.NetEnv.ActiveNetworkType}}</span>{{end}}
      {{if .Report.NetEnv.DefaultGateway}}<span>Gateway: {{.Report.NetEnv.DefaultGateway}} ({{.Report.NetEnv.DefaultInterface}})</span>{{end}}
      {{if .Report.NetEnv.DNSServers}}<span>DNS: {{range $i, $d := .Report.NetEnv.DNSServers}}{{if $i}}, {{end}}{{$d}}{{end}}</span>{{end}}
    </div>
    {{if .Report.NetEnv.SystemProxy}}
    <div class="verdict" style="font-size:12px;">
      <strong>Proxy &amp; VPN ({{.Report.NetEnv.SystemProxy.Source}}):</strong>
      Proxy={{if .Report.NetEnv.SystemProxy.Enabled}}ON{{else}}OFF{{end}} |
      VPN={{if .Report.NetEnv.SystemProxy.VPNActive}}ACTIVE{{else}}OFF{{end}}
      {{if .Report.NetEnv.SystemProxy.HTTPProxy}} | HTTP={{.Report.NetEnv.SystemProxy.HTTPProxy}}{{end}}
      {{if .Report.NetEnv.SystemProxy.PACURL}} | PAC={{.Report.NetEnv.SystemProxy.PACURL}}{{end}}
    </div>
    {{end}}
    {{if .Report.NetEnv.Interfaces}}
    <table>
      <thead><tr><th>Interface</th><th>Type</th><th>MTU</th><th>IPv4</th><th>IPv6</th><th>VPN</th></tr></thead>
      <tbody>
      {{range .Report.NetEnv.Interfaces}}
        <tr>
          <td class="mono">{{.Name}}</td>
          <td>{{.Type}}</td>
          <td class="mono">{{.MTU}}</td>
          <td class="mono">{{range $i, $ip := .IPv4s}}{{if $i}}, {{end}}{{$ip}}{{end}}</td>
          <td class="mono">{{range $i, $ip := .IPv6s}}{{if $i}}, {{end}}{{$ip}}{{end}}</td>
          <td>{{if .IsVPN}}<span class="badge b-warn">VPN</span>{{else}}-{{end}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{end}}
    {{if .Report.NetEnv.Checks}}
    <table>
      <thead><tr><th>Audit Check</th><th>Status</th><th>Details</th></tr></thead>
      <tbody>
      {{range .Report.NetEnv.Checks}}
        <tr>
          <td>{{.Label}}</td>
          <td><span class="badge {{badgeClass .Status}}">{{.Status}}</span></td>
          <td class="mono">{{.Details}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{end}}
  </section>
  {{end}}

  {{range .Targets}}
  <section class="card">
    <h2>
      {{.Result.Target.Name}}
      <span class="mono" style="font-weight:400;color:var(--muted);">({{.Result.Target.Host}}{{if .Result.Target.Port}}:{{.Result.Target.Port}}{{end}})</span>
      {{range .Result.Verdicts}}
        <span class="badge {{badgeClass .Code}}">{{.Code}} {{pct .Confidence}}%</span>
      {{end}}
    </h2>

    {{if .Stages}}
    <div>
      {{range .Stages}}
      <div class="wf-row">
        <span>{{.Label}}</span>
        <div class="track"><div class="fill" style="width:{{.Width}}%;background:{{.Color}};"></div></div>
        <span>{{f1 .MS}}ms</span>
      </div>
      {{end}}
    </div>
    {{end}}

    {{if and .Result.Ping .Result.Ping.Ping}}
    <div class="meta" style="margin-top:8px;">
      <span>Ping ({{.Result.Ping.Ping.Mode}}): {{.Result.Ping.Ping.Received}}/{{.Result.Ping.Ping.Sent}}</span>
      <span>Loss: {{f1 .Result.Ping.Ping.LossPercent}}%</span>
      <span>Min/P50/P95/Max: {{f1 .Result.Ping.Ping.MinMS}}/{{f1 .Result.Ping.Ping.P50MS}}/{{f1 .Result.Ping.Ping.P95MS}}/{{f1 .Result.Ping.Ping.MaxMS}}ms</span>
      <span>Jitter: {{f1 .Result.Ping.Ping.JitterMS}}ms</span>
    </div>
    {{end}}

    {{if and .Result.TLS .Result.TLS.TLS}}
    <div class="meta" style="margin-top:6px;">
      <span>TLS: {{if .Result.TLS.TLS.TLSVersion}}{{.Result.TLS.TLS.TLSVersion}}{{else}}TLS{{end}}{{if .Result.TLS.TLS.CipherSuite}} ({{.Result.TLS.TLS.CipherSuite}}){{end}}</span>
      {{if .Result.TLS.TLS.ALPN}}<span>ALPN: {{.Result.TLS.TLS.ALPN}}</span>{{end}}
      {{if .Result.TLS.TLS.CertIssuer}}<span>Issuer: {{.Result.TLS.TLS.CertIssuer}}</span>{{end}}
      {{if .Result.TLS.TLS.CertSubject}}<span>Subject: {{.Result.TLS.TLS.CertSubject}}</span>{{end}}
      <span>Cert Verified: {{if .Result.TLS.TLS.CertVerified}}Yes{{else}}No{{end}}</span>
    </div>
    {{end}}

    {{if and .Result.MTR .Result.MTR.MTR .Result.MTR.MTR.Hops}}
    <div style="margin-top:12px;">
      <strong style="font-size:12px;">MTR Route ({{.Result.MTR.MTR.ProbeMode}})</strong>
      <table>
        <thead><tr><th>TTL</th><th>IP</th><th>ASN / ISP</th><th>Country</th><th>Loss</th><th>Avg RTT</th></tr></thead>
        <tbody>
        {{range .Result.MTR.MTR.Hops}}
          <tr>
            <td class="mono">{{.TTL}}</td>
            <td class="mono">{{if .IP}}{{.IP}}{{else}}*{{end}}</td>
            <td>{{if .ASN}}AS{{.ASN}} {{end}}{{.ISP}}{{if .ASNChanged}} <span class="badge b-warn">ASNΔ</span>{{end}}</td>
            <td>{{if .Country}}{{.Country}}{{else}}-{{end}}</td>
            <td class="mono">{{f1 .LossPercent}}%</td>
            <td class="mono">{{f1 .AvgMS}}ms</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{end}}

    {{range .Result.Verdicts}}
      {{if ne .Code "HEALTHY"}}
      <div class="verdict">
        <div><strong>{{.Code}}</strong> ({{.Severity}}): {{.Summary}}</div>
        {{range .Evidence}}<div class="ev">• {{.}}</div>{{end}}
        {{range .Recommendations}}<div class="rec">→ {{.}}</div>{{end}}
      </div>
      {{end}}
    {{end}}
  </section>
  {{end}}

  <div class="foot">Generated by VantaProbe — Privacy-Safe Read-Only Diagnostic Bundle</div>
</div>
</body>
</html>
`))
