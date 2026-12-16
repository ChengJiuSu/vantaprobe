package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ChengJiuSu/vantaprobe/internal/geoip"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/builtin"
)

func newDiagCmd() *cobra.Command {
	var (
		profilePath    string
		serverURL      string
		outPath        string
		htmlOutPath    string
		uploadURL      string
		fallbackUpload string
		echoURL        string
		ticketID       string
		sourceTag      string
		cooldown       time.Duration
		stateFile      string
		lang           string
		jsonOutput     bool
		concurrency    int
		geoipASN       string
		geoipCity      string
	)

	cmd := &cobra.Command{
		Use:   "diag --profile <profile.yaml|remote-name>",
		Short: "Run a multi-layer diagnostic suite and classify root causes",
		Example: `  vantaprobe diag --profile configs/profiles/game-login-global.yaml
  vantaprobe diag -p configs/profiles/ru-dpi-check.yaml -o report.json --html report.html
  vantaprobe diag --server https://diag.example.com --profile quick-auto-diag --upload https://diag.example.com --fallback-upload https://backup-diag.example.net --ticket VP-TKT-XXXX`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if profilePath == "" {
				return fmt.Errorf("--profile is required")
			}

			if cooldown > 0 {
				skip, err := checkDiagCooldown(stateFile, cooldown)
				if err == nil && skip {
					if !jsonOutput {
						fmt.Fprintf(os.Stderr, "vantaprobe: skipped due to active auto-diag cooldown (%s)\n", cooldown)
					}
					return nil
				}
			}

			uploadTargets := collectUploadURLs(uploadURL, fallbackUpload)
			primaryUpload := ""
			if len(uploadTargets) > 0 {
				primaryUpload = uploadTargets[0]
			}

			profile, err := loadLocalOrRemoteProfile(context.Background(), profilePath, serverURL, primaryUpload)
			if err != nil {
				return err
			}

			geoReader, err := geoip.Open(geoipASN, geoipCity)
			if err != nil {
				return err
			}
			defer geoReader.Close()

			resolvedEcho := strings.TrimSpace(echoURL)
			if resolvedEcho == "" {
				if strings.TrimSpace(serverURL) != "" {
					resolvedEcho = serverURL
				} else if primaryUpload != "" {
					resolvedEcho = primaryUpload
				}
			}

			runner := diagnose.NewRunner(builtin.NewRegistryWithGeo(geoReader))
			runner.ClientOptions = diagnose.ClientContextOptions{
				Source:   sourceTag,
				TicketID: ticketID,
				EchoURL:  resolvedEcho,
			}
			if concurrency > 0 {
				runner.Concurrency = concurrency
			}

			report, err := runner.RunProfile(context.Background(), profile)
			if err != nil {
				return err
			}
			if cooldown > 0 {
				_ = touchDiagCooldown(stateFile)
			}
			if lang != "" && !strings.EqualFold(lang, "en") {
				diagnose.LocalizeReport(report, lang)
			}

			if outPath != "" {
				raw, mErr := json.MarshalIndent(report, "", "  ")
				if mErr != nil {
					return fmt.Errorf("marshal report: %w", mErr)
				}
				if wErr := os.WriteFile(outPath, raw, 0o600); wErr != nil {
					return fmt.Errorf("write report %q: %w", outPath, wErr)
				}
			}

			var uploadResp *server.UploadReportResponse
			var usedUploadURL string
			if len(uploadTargets) > 0 {
				uResp, usedURL, uErr := uploadDiagReportWithFallback(context.Background(), uploadTargets, ticketID, report)
				if uErr != nil {
					fmt.Fprintf(os.Stderr, "warning: report upload failed across %d endpoint(s): %v\n", len(uploadTargets), uErr)
				} else {
					uploadResp = uResp
					usedUploadURL = usedURL
				}
			}

			if htmlOutPath != "" {
				opts := diagnose.HTMLReportOptions{}
				if uploadResp != nil {
					opts.Country = uploadResp.Country
					opts.ASN = uploadResp.ASN
					opts.ISP = uploadResp.ISP
					opts.ClientIPAnon = uploadResp.ClientIPAnon
					opts.BaselineScope = string(uploadResp.Scope)
					if uploadResp.Diff != nil {
						opts.BaselineSummary = uploadResp.Diff.Summary
					}
				}
				htmlStr, hErr := diagnose.RenderHTMLReport(report, opts)
				if hErr != nil {
					return fmt.Errorf("render html report: %w", hErr)
				}
				if wErr := os.WriteFile(htmlOutPath, []byte(htmlStr), 0o600); wErr != nil {
					return fmt.Errorf("write html report %q: %w", htmlOutPath, wErr)
				}
			}

			if jsonOutput {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(report)
			}

			printDiagReport(report, outPath, htmlOutPath, usedUploadURL, uploadResp)
			if report.OverallStatus == "CRITICAL" {
				os.Exit(2)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVarP(&profilePath, "profile", "p", "", "Path to local diagnostic profile YAML/JSON file, or remote profile name when --server is set")
	f.StringVar(&serverURL, "server", "", "VantaProbe server base URL to fetch remote diagnostic profiles (e.g. http://server:8080)")
	f.StringVarP(&outPath, "out", "o", "", "Write full structured JSON diagnostic bundle to file")
	f.StringVar(&htmlOutPath, "html", "", "Write standalone offline HTML diagnostic report to file")
	f.StringVar(&uploadURL, "upload", "", "Upload report to VantaProbe server(s), comma-separated for fallback (e.g. https://diag.a.com,https://diag.b.net)")
	f.StringVar(&fallbackUpload, "fallback-upload", "", "Additional comma-separated fallback collector URLs if primary --upload fails")
	f.StringVar(&echoURL, "echo", "", "Optional VantaProbe Echo endpoint/base URL to collect public IP & clock offset (defaults to --server/--upload)")
	f.StringVar(&ticketID, "ticket", "", "Optional support diagnostic ticket ID (e.g. VP-TKT-...) bound to the upload")
	f.StringVar(&sourceTag, "source", "cli", "Diagnostic trigger source label: cli, auto-diag, sdk")
	f.DurationVar(&cooldown, "cooldown", 0, "Optional minimum cooldown between silent auto-diag runs (e.g. 30m)")
	f.StringVar(&stateFile, "state-file", "", "Optional cooldown timestamp file path (defaults to temp dir when --cooldown is set)")
	f.StringVar(&lang, "lang", "en", "Diagnostic output language: en, zh, ru")
	f.BoolVar(&jsonOutput, "json", false, "Print full JSON diagnostic report to stdout")
	f.IntVar(&concurrency, "concurrency", 4, "Maximum targets to probe concurrently")
	f.StringVar(&geoipASN, "geoip-asn", "", "Optional path to MaxMind GeoLite2-ASN.mmdb for MTR ASN annotations")
	f.StringVar(&geoipCity, "geoip-city", "", "Optional path to MaxMind GeoLite2-City.mmdb for MTR country/city annotations")

	return cmd
}

func loadLocalOrRemoteProfile(ctx context.Context, profileArg, serverURL, uploadURL string) (*model.DiagProfile, error) {
	if _, err := os.Stat(profileArg); err == nil {
		return diagnose.LoadProfile(profileArg)
	}
	base := strings.TrimSpace(serverURL)
	if base == "" {
		base = strings.TrimSpace(uploadURL)
	}
	if base == "" {
		return diagnose.LoadProfile(profileArg)
	}
	endpoint := strings.TrimRight(base, "/")
	endpoint = strings.TrimSuffix(endpoint, "/api/v1/reports")
	endpoint += "/api/v1/profiles/" + strings.TrimLeft(profileArg, "/")

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "VantaProbe-CLI/"+appVersion)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch remote profile %q from %s: %w", profileArg, endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch remote profile %q returned HTTP %d: %s", profileArg, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var prof model.DiagProfile
	if err := json.Unmarshal(body, &prof); err != nil {
		return nil, fmt.Errorf("parse remote profile %q: %w", profileArg, err)
	}
	return &prof, nil
}

func printDiagReport(r *model.DiagReport, outPath, htmlOutPath, uploadURL string, uploadResp *server.UploadReportResponse) {
	fmt.Printf("=================================================================\n")
	fmt.Printf("VantaProbe Diagnostic Report  |  ID: %s\n", r.ReportID)
	fmt.Printf("Profile: %s  |  Region: %s  |  Status: %s  |  Duration: %.1fms\n",
		r.ProfileName, fallbackStr(r.Region, "GLOBAL"), r.OverallStatus, r.DurationMS)
	fmt.Printf("Client: %s/%s (%s)  |  IPv4=%v IPv6=%v  |  DNS=%s\n",
		r.Client.OS, r.Client.Arch, fallbackStr(r.Client.Source, "cli"), r.Client.HasIPv4, r.Client.HasIPv6, r.Client.LocalResolver)
	if r.Client.PublicIPv4 != "" || r.Client.PublicIPv6 != "" || r.Client.ClockOffsetMS != 0 || r.Client.ProxyDetected || r.Client.VPNDetected {
		fmt.Printf("Network: PubV4=%s  PubV6=%s  ClockOffset=%dms  Proxy=%v  VPN=%v\n",
			fallbackStr(r.Client.PublicIPv4, "-"),
			fallbackStr(r.Client.PublicIPv6, "-"),
			r.Client.ClockOffsetMS,
			r.Client.ProxyDetected,
			r.Client.VPNDetected,
		)
	}
	fmt.Printf("=================================================================\n\n")

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tDNS\tTCPv4\tTLS\tHTTP\tUDP\tQUIC\tPMTU\tVERDICT")
	for _, res := range r.Results {
		verdictCodes := make([]string, 0, len(res.Verdicts))
		for _, v := range res.Verdicts {
			verdictCodes = append(verdictCodes, string(v.Code))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			res.Target.Name,
			shortProbeCell(res.DNS),
			shortProbeCell(res.TCPv4),
			shortProbeCell(res.TLS),
			shortProbeCell(res.HTTP),
			shortProbeCell(res.UDP),
			shortProbeCell(res.QUIC),
			shortPMTUCell(res.PMTU),
			strings.Join(verdictCodes, ","),
		)
	}
	_ = tw.Flush()
	fmt.Println()

	// Print client-environment verdicts if any.
	for _, v := range r.ClientVerdicts {
		fmt.Printf("[%s] Client Environment -> %s (confidence: %.0f%%)\n",
			strings.ToUpper(string(v.Severity)), v.Code, v.Confidence*100)
		fmt.Printf("  Summary: %s\n", v.Summary)
		for _, ev := range v.Evidence {
			fmt.Printf("  Evidence: %s\n", ev)
		}
		for _, rec := range v.Recommendations {
			fmt.Printf("  Action:   %s\n", rec)
		}
		fmt.Println()
	}

	// Print detailed verdicts for any non-healthy target.
	for _, res := range r.Results {
		for _, v := range res.Verdicts {
			if v.Code == model.VerdictHealthy {
				continue
			}
			fmt.Printf("[%s] %s -> %s (confidence: %.0f%%)\n",
				strings.ToUpper(string(v.Severity)), res.Target.Name, v.Code, v.Confidence*100)
			fmt.Printf("  Summary: %s\n", v.Summary)
			for _, ev := range v.Evidence {
				fmt.Printf("  Evidence: %s\n", ev)
			}
			for _, rec := range v.Recommendations {
				fmt.Printf("  Action:   %s\n", rec)
			}
			fmt.Println()
		}
	}

	if outPath != "" {
		fmt.Printf("Full JSON diagnostic bundle saved to: %s\n", outPath)
	}
	if htmlOutPath != "" {
		fmt.Printf("Offline HTML diagnostic report saved to: %s\n", htmlOutPath)
	}
	if uploadResp != nil {
		fmt.Printf("Uploaded to VantaProbe Server | Report ID: %s | Scope: %s\n", uploadResp.ReportID, uploadResp.Scope)
		if uploadResp.SharePath != "" {
			base := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(uploadURL, "/"), "/api/v1/reports"), "/")
			fmt.Printf("  Read-Only Share Link: %s%s\n", base, uploadResp.SharePath)
		}
		if uploadResp.Diff != nil && uploadResp.Diff.Summary != "" {
			fmt.Printf("  Baseline Diff: %s\n", uploadResp.Diff.Summary)
		}
	}
}

func collectUploadURLs(primary, fallback string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range []string{primary, fallback} {
		for _, part := range strings.Split(raw, ",") {
			u := strings.TrimSpace(part)
			if u != "" && !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

func uploadDiagReportWithFallback(ctx context.Context, urls []string, ticketID string, report *model.DiagReport) (*server.UploadReportResponse, string, error) {
	var lastErr error
	for _, u := range urls {
		resp, err := uploadDiagReport(ctx, u, ticketID, report)
		if err == nil {
			return resp, u, nil
		}
		lastErr = fmt.Errorf("%s: %w", u, err)
	}
	return nil, "", lastErr
}

func uploadDiagReport(ctx context.Context, baseURL, ticketID string, report *model.DiagReport) (*server.UploadReportResponse, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if !strings.HasSuffix(endpoint, "/api/v1/reports") {
		endpoint += "/api/v1/reports"
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VantaProbe-CLI/"+appVersion)
	if strings.TrimSpace(ticketID) != "" {
		req.Header.Set("X-VantaProbe-Ticket", strings.TrimSpace(ticketID))
	}

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out server.UploadReportResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func defaultCooldownStateFile(custom string) string {
	if strings.TrimSpace(custom) != "" {
		return custom
	}
	return os.TempDir() + string(os.PathSeparator) + "vantaprobe-autodiag.stamp"
}

func checkDiagCooldown(stateFile string, cooldown time.Duration) (bool, error) {
	st, err := os.Stat(defaultCooldownStateFile(stateFile))
	if err != nil {
		return false, err
	}
	return time.Since(st.ModTime()) < cooldown, nil
}

func touchDiagCooldown(stateFile string) error {
	path := defaultCooldownStateFile(stateFile)
	return os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

func shortProbeCell(p *model.ProbeResult) string {
	if p == nil {
		return "-"
	}
	if p.Success {
		if p.HTTP != nil && p.HTTP.StatusCode > 0 {
			return fmt.Sprintf("%d(%.0fms)", p.HTTP.StatusCode, p.DurationMS)
		}
		return fmt.Sprintf("OK(%.0fms)", p.DurationMS)
	}
	if p.ErrorCode != "" {
		return string(p.ErrorCode)
	}
	return "FAIL"
}

func shortPMTUCell(p *model.ProbeResult) string {
	if p == nil || p.PMTU == nil {
		return "-"
	}
	if p.ErrorCode == model.ErrPMTUUnverifiable || p.PMTU.Unverifiable {
		return "N/A"
	}
	if p.Success {
		return fmt.Sprintf("%dB", p.PMTU.DiscoveredMTU)
	}
	return fmt.Sprintf("%dB!", p.PMTU.DiscoveredMTU)
}

func fallbackStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
