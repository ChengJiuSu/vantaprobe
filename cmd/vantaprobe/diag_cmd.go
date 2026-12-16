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
		profilePath string
		serverURL   string
		outPath     string
		htmlOutPath string
		uploadURL   string
		lang        string
		jsonOutput  bool
		concurrency int
		geoipASN    string
		geoipCity   string
	)

	cmd := &cobra.Command{
		Use:   "diag --profile <profile.yaml|remote-name>",
		Short: "Run a multi-layer diagnostic suite and classify root causes",
		Example: `  vantaprobe diag --profile configs/profiles/game-login-global.yaml
  vantaprobe diag -p configs/profiles/ru-dpi-check.yaml -o report.json --html report.html
  vantaprobe diag --server http://vp-server:8080 --profile ru-dpi-check --upload http://vp-server:8080`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if profilePath == "" {
				return fmt.Errorf("--profile is required")
			}

			profile, err := loadLocalOrRemoteProfile(context.Background(), profilePath, serverURL, uploadURL)
			if err != nil {
				return err
			}

			geoReader, err := geoip.Open(geoipASN, geoipCity)
			if err != nil {
				return err
			}
			defer geoReader.Close()

			runner := diagnose.NewRunner(builtin.NewRegistryWithGeo(geoReader))
			if concurrency > 0 {
				runner.Concurrency = concurrency
			}

			report, err := runner.RunProfile(context.Background(), profile)
			if err != nil {
				return err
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
			if uploadURL != "" {
				uResp, uErr := uploadDiagReport(context.Background(), uploadURL, report)
				if uErr != nil {
					fmt.Fprintf(os.Stderr, "warning: report upload failed: %v\n", uErr)
				} else {
					uploadResp = uResp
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

			printDiagReport(report, outPath, htmlOutPath, uploadURL, uploadResp)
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
	f.StringVar(&uploadURL, "upload", "", "Upload report to a VantaProbe server (e.g. http://server:8080) for baseline diff")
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
	fmt.Printf("Client: %s/%s  |  IPv4=%v IPv6=%v  |  DNS=%s\n",
		r.Client.OS, r.Client.Arch, r.Client.HasIPv4, r.Client.HasIPv6, r.Client.LocalResolver)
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

func uploadDiagReport(ctx context.Context, baseURL string, report *model.DiagReport) (*server.UploadReportResponse, error) {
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
