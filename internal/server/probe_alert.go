package server

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/alert"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// probeAlertMonitor tracks consecutive synthetic PoP probe failures per (country/region, ASN, target_host, protocol)
// and triggers proactive webhook alerts + RESOLVED recovery notifications before player complaints arrive.
type probeAlertMonitor struct {
	alerter *alert.Dispatcher
	metrics *Metrics
	logger  *slog.Logger

	mu      sync.Mutex
	streaks map[string]int
}

func newProbeAlertMonitor(alerter *alert.Dispatcher, metrics *Metrics, logger *slog.Logger) *probeAlertMonitor {
	if logger == nil {
		logger = slog.Default()
	}
	return &probeAlertMonitor{
		alerter: alerter,
		metrics: metrics,
		logger:  logger,
		streaks: make(map[string]int),
	}
}

func (m *probeAlertMonitor) Observe(ctx context.Context, rec storage.ProbeRunRecord) {
	if m == nil || m.alerter == nil || !m.alerter.Enabled() {
		return
	}
	// Never alert on unverifiable PMTU probe results.
	if strings.EqualFold(rec.Protocol, "pmtu") && rec.ErrorCode == string(model.ErrPMTUUnverifiable) {
		return
	}

	host := rec.TargetHost
	if host == "" {
		host, _, _ = storage.ParseCanonicalTarget(rec.Target, rec.Protocol)
	}
	proto := strings.ToLower(strings.TrimSpace(rec.Protocol))
	country := strings.ToUpper(strings.TrimSpace(rec.Country))
	if country == "" {
		country = strings.ToUpper(strings.TrimSpace(rec.Region))
	}

	key := fmt.Sprintf("pop|%s|%d|%s|%s", country, rec.ASN, host, proto)
	threshold := m.alerter.ProbeFailureThreshold()

	m.mu.Lock()
	if rec.Success {
		prevStreak := m.streaks[key]
		delete(m.streaks, key)
		m.mu.Unlock()
		if prevStreak >= threshold {
			ev := alert.Event{
				State:       "RESOLVED",
				Source:      "pop_probe",
				Country:     country,
				ASN:         rec.ASN,
				ISP:         rec.ISP,
				Target:      host,
				Protocol:    proto,
				VerdictCode: "POP_PROBE_RECOVERED",
				ReportCount: prevStreak,
				Scope:       string(ScopeISPRegionalOutage),
				Summary:     fmt.Sprintf("PoP synthetic probe recovered for %s (%s) on %s AS%d after %d consecutive failures (latency=%.1fms).", host, proto, country, rec.ASN, prevStreak, rec.DurationMS),
				Timestamp:   time.Now().UTC(),
			}
			if resolved, err := m.alerter.MaybeResolve(ctx, key, ev); err != nil {
				m.logger.Warn("pop probe recovery webhook error", "component", "alert", "err", err)
			} else if resolved {
				m.logger.Info("pop probe alert resolved", "component", "alert", "key", key)
			}
		}
		return
	}

	m.streaks[key]++
	streak := m.streaks[key]
	m.mu.Unlock()

	if streak < threshold {
		return
	}

	errCode := rec.ErrorCode
	if errCode == "" {
		errCode = "POP_PROBE_FAILED"
	}
	ev := alert.Event{
		State:       "FIRING",
		Source:      "pop_probe",
		Country:     country,
		ASN:         rec.ASN,
		ISP:         rec.ISP,
		Target:      host,
		Protocol:    proto,
		VerdictCode: errCode,
		ReportCount: streak,
		Scope:       string(ScopeISPRegionalOutage),
		Summary:     fmt.Sprintf("Proactive PoP alert: %d consecutive %s probe failures to %s from %s AS%d (%s), last error=%s.", streak, proto, host, country, rec.ASN, rec.ISP, errCode),
		Timestamp:   time.Now().UTC(),
	}
	fired, err := m.alerter.MaybeFireKey(ctx, key, ev)
	if err != nil {
		m.logger.Warn("pop probe alert webhook error", "component", "alert", "err", err)
	}
	if fired && m.metrics != nil {
		m.metrics.IncAlertFired(regionLabel(country), strconv.FormatUint(uint64(rec.ASN), 10), errCode)
	}
}

// ObserveProbeAlert evaluates a completed PoP probe run against proactive failure/recovery alerting rules.
func (s *Server) ObserveProbeAlert(ctx context.Context, rec storage.ProbeRunRecord) {
	if s == nil || s.probeMonitor == nil {
		return
	}
	s.probeMonitor.Observe(ctx, rec)
}
