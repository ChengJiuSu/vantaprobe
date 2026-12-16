// Package mobile exposes a gomobile-compatible facade for embedding VantaProbe's full 11-module
// diagnostic engine into Android (.aar) and iOS (.xcframework) applications and Hybrid WebViews.
//
// All exported types and signatures strictly follow gomobile bind constraints (primitives, simple structs,
// and single-method callback interfaces) with zero internal/ imports and zero CGO requirements.
package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/builtin"
)

// ProgressListener receives incremental progress notifications on Android/iOS UI threads or WebView bridges.
type ProgressListener interface {
	OnProgress(percent int, stage string)
}

// RunConfig configures one mobile diagnostic execution and optional upload.
type RunConfig struct {
	ServerURL          string `json:"server_url"`
	FallbackUploadURLs string `json:"fallback_upload_urls,omitempty"` // comma-separated backup collector URLs
	ProfileName        string `json:"profile_name,omitempty"`
	ProfileJSON        string `json:"profile_json,omitempty"` // optional inline profile JSON/YAML
	TicketID           string `json:"ticket_id,omitempty"`
	Lang               string `json:"lang,omitempty"`              // "en", "zh", "ru"
	PlatformEnvJSON    string `json:"platform_env_json,omitempty"` // injected Android/iOS ClientNetEnv JSON
	Source             string `json:"source,omitempty"`            // e.g. "android-sdk", "ios-sdk"
	FullAudit          bool   `json:"full_audit,omitempty"`        // force ping + MTR on all targets
	SkipUpload         bool   `json:"skip_upload,omitempty"`
	TimeoutSeconds     int    `json:"timeout_seconds,omitempty"`
}

// RunResult is the structured outcome returned to Android/iOS apps or Hybrid WebView JS bridges.
type RunResult struct {
	ReportID        string `json:"report_id"`
	OverallStatus   string `json:"overall_status"`
	HealthScore     int    `json:"health_score"`
	Uploaded        bool   `json:"uploaded"`
	UploadEndpoint  string `json:"upload_endpoint,omitempty"`
	UploadError     string `json:"upload_error,omitempty"`
	SharePath       string `json:"share_path,omitempty"`
	Scope           string `json:"scope,omitempty"`
	BaselineSource  string `json:"baseline_source,omitempty"`
	BaselineSummary string `json:"baseline_summary,omitempty"`
	ReportJSON      string `json:"report_json"`
}

type remoteDiagConfig struct {
	ProfileName        string   `json:"profile_name"`
	Region             string   `json:"region"`
	IPv4EchoURL        string   `json:"ipv4_echo_url"`
	IPv6EchoURL        string   `json:"ipv6_echo_url"`
	DNSEchoDomain      string   `json:"dns_echo_domain"`
	FallbackUploadURLs []string `json:"fallback_upload_urls"`
	Targets            []struct {
		Name           string `json:"name"`
		URL            string `json:"url"`
		Check16KBStall bool   `json:"check_16kb_stall"`
		ExpectedStatus int    `json:"expected_status"`
	} `json:"targets"`
}

type uploadRespPayload struct {
	ReportID  string `json:"report_id"`
	SharePath string `json:"share_path"`
	Scope     string `json:"scope"`
	Diff      *struct {
		BaselineSource string `json:"baseline_source"`
		Summary        string `json:"summary"`
	} `json:"diff"`
}

// RunAndUploadJSON executes a full mobile diagnosis from a JSON-encoded RunConfig and returns JSON-encoded RunResult.
// Ideal for Hybrid WebView bridges (`window.VantaProbeNative.runDiagnosis(configJson)`).
func RunAndUploadJSON(configJSON string, listener ProgressListener) (string, error) {
	var cfg RunConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return "", fmt.Errorf("parse mobile run config: %w", err)
	}
	res, err := RunAndUpload(&cfg, listener)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// RunAndUpload runs the full 11-module VantaProbe diagnostic suite on Android/iOS and uploads the report
// with automatic multi-endpoint fallback.
func RunAndUpload(cfg *RunConfig, listener ProgressListener) (*RunResult, error) {
	if cfg == nil {
		return nil, fmt.Errorf("run config is nil")
	}
	notify := func(pct int, stage string) {
		if listener != nil {
			listener.OnProgress(pct, stage)
		}
	}

	timeout := 45 * time.Second
	if cfg.TimeoutSeconds > 0 {
		timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	httpCli := &http.Client{Timeout: 10 * time.Second}
	serverBase := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")

	notify(10, "Loading diagnostic profile & server config...")
	var remoteCfg *remoteDiagConfig
	if serverBase != "" {
		remoteCfg = fetchRemoteDiagConfig(ctx, httpCli, serverBase, cfg.ProfileName, cfg.TicketID)
	}

	profile, err := resolveMobileProfile(ctx, httpCli, cfg, serverBase, remoteCfg)
	if err != nil {
		return nil, err
	}

	var injectedEnv *model.ClientNetEnv
	if strings.TrimSpace(cfg.PlatformEnvJSON) != "" {
		var env model.ClientNetEnv
		if err := json.Unmarshal([]byte(cfg.PlatformEnvJSON), &env); err == nil {
			injectedEnv = &env
		}
	}

	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		if injectedEnv != nil && injectedEnv.Platform != "" {
			source = injectedEnv.Platform + "-sdk"
		} else {
			source = "mobile-sdk"
		}
	}

	clientOpts := diagnose.ClientContextOptions{
		Source:         source,
		TicketID:       strings.TrimSpace(cfg.TicketID),
		EchoURL:        serverBase,
		PlatformNetEnv: injectedEnv,
		HTTPClient:     httpCli,
	}
	if remoteCfg != nil {
		clientOpts.IPv4EchoURL = remoteCfg.IPv4EchoURL
		clientOpts.IPv6EchoURL = remoteCfg.IPv6EchoURL
		clientOpts.DNSEchoDomain = remoteCfg.DNSEchoDomain
	}

	notify(30, "Running multi-layer network probes (DNS/Ping/TCP/TLS/HTTP/MTR)...")
	runner := diagnose.NewRunner(builtin.NewRegistry())
	runner.Concurrency = 3
	runner.EnablePing = true
	runner.ForceFullAudit = cfg.FullAudit
	runner.ClientOptions = clientOpts

	report, err := runner.RunProfile(ctx, profile)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Lang) != "" && !strings.EqualFold(cfg.Lang, "en") {
		diagnose.LocalizeReport(report, cfg.Lang)
	}

	reportBytes, err := json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("marshal report: %w", err)
	}

	out := &RunResult{
		ReportID:      report.ReportID,
		OverallStatus: report.OverallStatus,
		HealthScore:   report.HealthScore,
		ReportJSON:    string(reportBytes),
	}

	if !cfg.SkipUpload && serverBase != "" {
		notify(85, "Uploading diagnostic report & computing baseline diff...")
		urls := collectUploadEndpoints(serverBase, cfg.FallbackUploadURLs, remoteCfg)
		upResp, usedEndpoint, upErr := uploadWithFallback(ctx, httpCli, urls, cfg.TicketID, reportBytes)
		if upErr != nil {
			out.UploadError = upErr.Error()
		} else if upResp != nil {
			out.Uploaded = true
			out.UploadEndpoint = usedEndpoint
			if upResp.ReportID != "" {
				out.ReportID = upResp.ReportID
			}
			out.SharePath = upResp.SharePath
			out.Scope = upResp.Scope
			if upResp.Diff != nil {
				out.BaselineSource = upResp.Diff.BaselineSource
				out.BaselineSummary = upResp.Diff.Summary
			}
		}
	}

	notify(100, "Diagnosis complete")
	return out, nil
}

func fetchRemoteDiagConfig(ctx context.Context, cli *http.Client, serverBase, profileName, ticketID string) *remoteDiagConfig {
	q := url.Values{}
	if strings.TrimSpace(profileName) != "" {
		q.Set("profile", strings.TrimSpace(profileName))
	}
	if strings.TrimSpace(ticketID) != "" {
		q.Set("ticket", strings.TrimSpace(ticketID))
	}
	endpoint := serverBase + "/api/v1/diag/config"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}
	var cfg remoteDiagConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil
	}
	return &cfg
}

func resolveMobileProfile(ctx context.Context, cli *http.Client, cfg *RunConfig, serverBase string, remoteCfg *remoteDiagConfig) (*model.DiagProfile, error) {
	if strings.TrimSpace(cfg.ProfileJSON) != "" {
		var prof model.DiagProfile
		if err := json.Unmarshal([]byte(cfg.ProfileJSON), &prof); err != nil {
			return nil, fmt.Errorf("parse profile_json: %w", err)
		}
		if len(prof.Targets) == 0 {
			return nil, fmt.Errorf("profile_json defines no targets")
		}
		return &prof, nil
	}

	// Prefer full server profile endpoint if ProfileName is specified.
	if serverBase != "" && strings.TrimSpace(cfg.ProfileName) != "" {
		endpoint := serverBase + "/api/v1/profiles/" + url.PathEscape(strings.TrimSpace(cfg.ProfileName))
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil); err == nil {
			if resp, err := cli.Do(req); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var prof model.DiagProfile
					if json.Unmarshal(body, &prof) == nil && len(prof.Targets) > 0 {
						return &prof, nil
					}
				}
			}
		}
	}

	// Fallback: convert whitelisted targets from /api/v1/diag/config into a DiagProfile.
	if remoteCfg != nil && len(remoteCfg.Targets) > 0 {
		prof := &model.DiagProfile{
			SchemaVersion: model.SchemaVersion,
			Name:          remoteCfg.ProfileName,
			Region:        remoteCfg.Region,
			Timeout:       "5s",
			Targets:       make([]model.DiagTarget, 0, len(remoteCfg.Targets)),
		}
		if prof.Name == "" {
			prof.Name = "mobile-diag"
		}
		for _, t := range remoteCfg.Targets {
			rawURL := strings.TrimSpace(t.URL)
			if strings.HasPrefix(rawURL, "/") && serverBase != "" {
				rawURL = serverBase + rawURL
			}
			u, err := url.Parse(rawURL)
			if err != nil || u.Hostname() == "" {
				continue
			}
			port := 443
			if u.Scheme == "http" {
				port = 80
			}
			if u.Port() != "" {
				fmt.Sscanf(u.Port(), "%d", &port)
			}
			dt := model.DiagTarget{
				Name:           t.Name,
				Host:           u.Hostname(),
				Port:           port,
				URL:            rawURL,
				CheckDualStack: true,
				CheckPing:      true,
				Check16KBStall: t.Check16KBStall,
			}
			if t.ExpectedStatus > 0 {
				dt.ExpectedStatuses = []int{t.ExpectedStatus}
			}
			prof.Targets = append(prof.Targets, dt)
		}
		if len(prof.Targets) > 0 {
			return prof, nil
		}
	}

	return nil, fmt.Errorf("no diagnostic targets available (provide profile_json or reachable server_url)")
}

func collectUploadEndpoints(serverBase, fallbackCSV string, remoteCfg *remoteDiagConfig) []string {
	var raw []string
	if serverBase != "" {
		raw = append(raw, serverBase)
	}
	for _, p := range strings.Split(fallbackCSV, ",") {
		if s := strings.TrimSpace(p); s != "" {
			raw = append(raw, s)
		}
	}
	if remoteCfg != nil {
		raw = append(raw, remoteCfg.FallbackUploadURLs...)
	}

	var out []string
	seen := make(map[string]bool)
	for _, u := range raw {
		clean := strings.TrimRight(strings.TrimSpace(u), "/")
		if clean == "" {
			continue
		}
		if !strings.HasSuffix(clean, "/api/v1/reports") {
			clean += "/api/v1/reports"
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out
}

func uploadWithFallback(ctx context.Context, cli *http.Client, endpoints []string, ticketID string, payload []byte) (*uploadRespPayload, string, error) {
	var lastErr error
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(payload))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(ticketID) != "" {
			req.Header.Set("X-VantaProbe-Ticket", strings.TrimSpace(ticketID))
		}
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			continue
		}
		var out uploadRespPayload
		if err := json.Unmarshal(body, &out); err != nil {
			lastErr = err
			continue
		}
		return &out, ep, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upload endpoints configured")
	}
	return nil, "", lastErr
}
