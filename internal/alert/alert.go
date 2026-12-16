package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
)

// Event represents an aggregated ASN/regional anomaly alert or PoP synthetic probe alert
// dispatched via webhook (supports both FIRING and RESOLVED states).
type Event struct {
	State          string        `json:"state,omitempty"`  // "FIRING" (default) or "RESOLVED"
	Source         string        `json:"source,omitempty"` // "player_reports" or "pop_probe"
	Country        string        `json:"country"`
	ASN            uint          `json:"asn"`
	ISP            string        `json:"isp,omitempty"`
	Target         string        `json:"target,omitempty"`
	Protocol       string        `json:"protocol,omitempty"`
	VerdictCode    string        `json:"verdict_code"`
	ReportCount    int           `json:"report_count"`
	Window         time.Duration `json:"window"`
	LatestReportID string        `json:"latest_report_id,omitempty"`
	Scope          string        `json:"scope,omitempty"`
	Summary        string        `json:"summary"`
	Timestamp      time.Time     `json:"timestamp"`
}

// Dispatcher handles cooldown deduplication, active state tracking, and webhook delivery (Lark/Feishu, Slack, Generic JSON).
type Dispatcher struct {
	cfg      config.AlertConfig
	cooldown time.Duration
	client   *http.Client

	mu        sync.Mutex
	lastFired map[string]time.Time
	active    map[string]bool
}

// NewDispatcher constructs an alert Dispatcher from AlertConfig.
func NewDispatcher(cfg config.AlertConfig) *Dispatcher {
	return &Dispatcher{
		cfg:       cfg,
		cooldown:  config.ParseDurationOr(cfg.Cooldown, 15*time.Minute),
		client:    &http.Client{Timeout: 5 * time.Second},
		lastFired: make(map[string]time.Time),
		active:    make(map[string]bool),
	}
}

// Enabled reports whether alerting is active and has at least one webhook target.
func (d *Dispatcher) Enabled() bool {
	return d != nil && d.cfg.Enabled && len(d.cfg.WebhookTargets) > 0
}

// Window returns the configured aggregation lookback duration.
func (d *Dispatcher) Window() time.Duration {
	if d == nil {
		return 10 * time.Minute
	}
	return config.ParseDurationOr(d.cfg.Window, 10*time.Minute)
}

// Threshold returns the minimum critical report count required to fire an alert.
func (d *Dispatcher) Threshold() int {
	if d == nil || d.cfg.Threshold <= 0 {
		return 3
	}
	return d.cfg.Threshold
}

// ProbeFailureThreshold returns the consecutive PoP failure streak required to fire a synthetic probe alert.
func (d *Dispatcher) ProbeFailureThreshold() int {
	if d == nil || d.cfg.ProbeFailureThreshold <= 0 {
		return 3
	}
	return d.cfg.ProbeFailureThreshold
}

// NotifyRecoveryEnabled reports whether RESOLVED webhook notifications should be dispatched upon recovery.
func (d *Dispatcher) NotifyRecoveryEnabled() bool {
	if d == nil || d.cfg.NotifyRecovery == nil {
		return true
	}
	return *d.cfg.NotifyRecovery
}

// MaybeFire sends webhook notifications if the (country, asn, verdict) key is not in cooldown.
// Returns true if an alert was dispatched.
func (d *Dispatcher) MaybeFire(ctx context.Context, ev Event) (bool, error) {
	key := fmt.Sprintf("%s|%d|%s", strings.ToUpper(ev.Country), ev.ASN, ev.VerdictCode)
	return d.MaybeFireKey(ctx, key, ev)
}

// MaybeFireKey sends a FIRING webhook notification using an explicit deduplication key.
func (d *Dispatcher) MaybeFireKey(ctx context.Context, key string, ev Event) (bool, error) {
	if !d.Enabled() {
		return false, nil
	}
	if ev.State == "" {
		ev.State = "FIRING"
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	d.mu.Lock()
	if prev, ok := d.lastFired[key]; ok && time.Since(prev) < d.cooldown {
		d.active[key] = true
		d.mu.Unlock()
		return false, nil
	}
	d.lastFired[key] = time.Now()
	d.active[key] = true
	d.mu.Unlock()

	var firstErr error
	for _, target := range d.cfg.WebhookTargets {
		if target.URL == "" {
			continue
		}
		if err := d.sendWebhook(ctx, target, ev); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return true, firstErr
}

// MaybeResolve sends a RESOLVED webhook notification if key was previously in an active FIRING state.
func (d *Dispatcher) MaybeResolve(ctx context.Context, key string, ev Event) (bool, error) {
	if !d.Enabled() {
		return false, nil
	}

	d.mu.Lock()
	wasActive := d.active[key]
	delete(d.active, key)
	delete(d.lastFired, key)
	d.mu.Unlock()

	if !wasActive || !d.NotifyRecoveryEnabled() {
		return false, nil
	}
	ev.State = "RESOLVED"
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	var firstErr error
	for _, target := range d.cfg.WebhookTargets {
		if target.URL == "" {
			continue
		}
		if err := d.sendWebhook(ctx, target, ev); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return true, firstErr
}

func (d *Dispatcher) sendWebhook(ctx context.Context, target config.WebhookTarget, ev Event) error {
	body, err := formatPayload(target.Type, ev)
	if err != nil {
		return fmt.Errorf("format webhook %q: %w", target.Name, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request %q: %w", target.Name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VantaProbe-Alert/0.3")

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("post webhook %q: %w", target.Name, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %q returned HTTP %d", target.Name, resp.StatusCode)
	}
	return nil
}

func formatPayload(whType string, ev Event) ([]byte, error) {
	prefix := "[VantaProbe Alert]"
	if strings.EqualFold(ev.State, "RESOLVED") {
		prefix = "[VantaProbe Resolved]"
	}
	var text string
	if ev.Source == "pop_probe" {
		text = fmt.Sprintf(
			"%s %s | PoP Country=%s AS%d (%s) | Target=%s (%s) | Streak=%d\n%s",
			prefix, ev.VerdictCode, ev.Country, ev.ASN, ev.ISP, ev.Target, ev.Protocol, ev.ReportCount, ev.Summary,
		)
	} else {
		text = fmt.Sprintf(
			"%s %s | Country=%s AS%d (%s) | Reports=%d in %s | Scope=%s | Latest=%s\n%s",
			prefix, ev.VerdictCode, ev.Country, ev.ASN, ev.ISP, ev.ReportCount, ev.Window, ev.Scope, ev.LatestReportID, ev.Summary,
		)
	}

	switch strings.ToLower(strings.TrimSpace(whType)) {
	case "lark", "feishu":
		return json.Marshal(map[string]any{
			"msg_type": "text",
			"content": map[string]string{
				"text": text,
			},
		})
	case "slack":
		return json.Marshal(map[string]any{
			"text": text,
		})
	default:
		return json.Marshal(ev)
	}
}
