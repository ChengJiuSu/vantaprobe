package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/mobile"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

type cliProgressPrinter struct{}

func (cliProgressPrinter) OnProgress(percent int, stage string) {
	fmt.Fprintf(os.Stderr, "[%3d%%] %s\n", percent, stage)
}

func newDoctorCmd() *cobra.Command {
	var (
		serverURL      string
		fallbackUpload string
		profileName    string
		ticketID       string
		lang           string
		htmlOut        string
		jsonOut        string
		skipUpload     bool
		timeoutSec     int
	)

	cmd := &cobra.Command{
		Use:   "doctor --server <https://your-vantaprobe-server>",
		Short: "Run a zero-config 11-module client network audit (NICs, DNS, Ping, TCP, TLS, HTTP, MTR, Proxy) and auto-upload",
		Example: `  vantaprobe doctor --server https://vantaprobe.example.com --lang zh
  vantaprobe doctor --server https://vantaprobe.example.com --ticket VP-TKT-XXXX --html report.html`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(serverURL) == "" {
				return fmt.Errorf("--server is required (e.g. https://vantaprobe.example.com)")
			}

			cfg := &mobile.RunConfig{
				ServerURL:          serverURL,
				FallbackUploadURLs: fallbackUpload,
				ProfileName:        profileName,
				TicketID:           ticketID,
				Lang:               lang,
				Source:             "desktop-doctor",
				FullAudit:          true,
				SkipUpload:         skipUpload,
				TimeoutSeconds:     timeoutSec,
			}

			res, err := mobile.RunAndUpload(cfg, cliProgressPrinter{})
			if err != nil {
				return err
			}

			if jsonOut != "" {
				if err := os.WriteFile(jsonOut, []byte(res.ReportJSON), 0o600); err != nil {
					return fmt.Errorf("write json %q: %w", jsonOut, err)
				}
			}

			var report model.DiagReport
			_ = json.Unmarshal([]byte(res.ReportJSON), &report)

			if htmlOut != "" {
				htmlStr, hErr := diagnose.RenderHTMLReport(&report, diagnose.HTMLReportOptions{
					BaselineScope:   res.Scope,
					BaselineSummary: res.BaselineSummary,
				})
				if hErr != nil {
					return fmt.Errorf("render html: %w", hErr)
				}
				if err := os.WriteFile(htmlOut, []byte(htmlStr), 0o600); err != nil {
					return fmt.Errorf("write html %q: %w", htmlOut, err)
				}
			}

			fmt.Println("\n=================================================================")
			fmt.Printf("VantaProbe Doctor  |  Report ID: %s\n", res.ReportID)
			fmt.Printf("Health Score: %d/100  |  Overall: %s\n", res.HealthScore, res.OverallStatus)
			if report.NetEnv != nil {
				fmt.Printf("Platform: %s  |  Network: %s  |  Gateway: %s (%s)  |  NICs: %d\n",
					report.NetEnv.Platform,
					fallbackStr(report.NetEnv.ActiveNetworkType, "unknown"),
					fallbackStr(report.NetEnv.DefaultGateway, "-"),
					fallbackStr(report.NetEnv.DefaultInterface, "-"),
					len(report.NetEnv.Interfaces),
				)
				if report.NetEnv.SystemProxy != nil {
					fmt.Printf("Proxy Enabled: %v  |  VPN Active: %v  |  Hosts Overrides: %d\n",
						report.NetEnv.SystemProxy.Enabled,
						report.NetEnv.SystemProxy.VPNActive,
						len(report.NetEnv.HostsMatches),
					)
				}
			}
			fmt.Println("=================================================================")

			if res.Uploaded {
				base := strings.TrimRight(strings.TrimSpace(serverURL), "/")
				fmt.Printf("Uploaded OK | Scope: %s | Baseline Source: %s\n", res.Scope, fallbackStr(res.BaselineSource, "none"))
				if res.SharePath != "" {
					fmt.Printf("Shareable Report Link: %s%s\n", base, res.SharePath)
				}
				if res.BaselineSummary != "" {
					fmt.Printf("Baseline Diff: %s\n", res.BaselineSummary)
				}
			} else if !skipUpload {
				fmt.Fprintf(os.Stderr, "Warning: upload failed (%s). Use --out or --html to share offline.\n", res.UploadError)
			}
			if jsonOut != "" {
				fmt.Printf("Offline JSON saved: %s\n", jsonOut)
			}
			if htmlOut != "" {
				fmt.Printf("Offline HTML saved: %s\n", htmlOut)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&serverURL, "server", "", "VantaProbe server URL (e.g. https://vantaprobe.example.com)")
	f.StringVar(&fallbackUpload, "fallback-upload", "", "Comma-separated backup collector URLs if primary upload fails")
	f.StringVarP(&profileName, "profile", "p", "", "Optional remote profile name (defaults to server default)")
	f.StringVar(&ticketID, "ticket", "", "Optional support ticket ID (VP-TKT-...)")
	f.StringVar(&lang, "lang", "en", "Output language: en, zh, ru")
	f.StringVar(&htmlOut, "html", "", "Optional offline HTML diagnostic report output path")
	f.StringVarP(&jsonOut, "out", "o", "", "Optional offline JSON diagnostic report output path")
	f.BoolVar(&skipUpload, "skip-upload", false, "Run locally without uploading to server")
	f.IntVar(&timeoutSec, "timeout", 45, "Overall timeout in seconds")

	return cmd
}
