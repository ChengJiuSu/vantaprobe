package server

import (
	"strconv"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds per-server Prometheus collectors prefixed with vantaprobe_.
// ASN label cardinality is bounded by maxASNLabels (overflow ASNs bucket into "OTHER")
// to prevent memory exhaustion under global player traffic.
type Metrics struct {
	Registry      *prometheus.Registry
	AgentsOnline  *prometheus.GaugeVec
	ProbeRuns     *prometheus.CounterVec
	ProbeDuration *prometheus.HistogramVec
	DiagReports   *prometheus.CounterVec
	DiagVerdicts  *prometheus.CounterVec
	AlertsFired   *prometheus.CounterVec

	asnMu        sync.Mutex
	maxASNLabels int
	trackedASNs  map[string]struct{}
}

// NewMetrics initializes an isolated Prometheus registry and all VantaProbe metrics.
func NewMetrics() *Metrics {
	return NewMetricsWithLimits(200)
}

// NewMetricsWithLimits initializes Prometheus metrics with a configurable ASN label cardinality cap.
func NewMetricsWithLimits(maxASNLabels int) *Metrics {
	if maxASNLabels <= 0 {
		maxASNLabels = 200
	}
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry:     reg,
		maxASNLabels: maxASNLabels,
		trackedASNs:  make(map[string]struct{}),
		AgentsOnline: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "vantaprobe_agents_online",
			Help: "Number of currently connected distributed probe agents by region.",
		}, []string{"region"}),
		ProbeRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vantaprobe_probe_runs_total",
			Help: "Total probe executions reported by distributed agents.",
		}, []string{"protocol", "region", "success", "error_code"}),
		ProbeDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "vantaprobe_probe_duration_seconds",
			Help:    "Probe execution duration distribution in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"protocol", "region"}),
		DiagReports: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vantaprobe_diag_reports_total",
			Help: "Total player/CLI diagnostic reports uploaded to the control plane.",
		}, []string{"region", "overall_status", "scope"}),
		DiagVerdicts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vantaprobe_diag_verdicts_total",
			Help: "Total diagnostic verdicts observed across uploaded reports.",
		}, []string{"country", "asn", "verdict_code"}),
		AlertsFired: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vantaprobe_alerts_fired_total",
			Help: "Total aggregated ASN or PoP probe anomaly webhook alerts dispatched.",
		}, []string{"country", "asn", "verdict_code"}),
	}

	reg.MustRegister(
		m.AgentsOnline,
		m.ProbeRuns,
		m.ProbeDuration,
		m.DiagReports,
		m.DiagVerdicts,
		m.AlertsFired,
	)
	return m
}

func (m *Metrics) boundASNLabel(asn string) string {
	if asn == "" || asn == "0" {
		return "0"
	}
	m.asnMu.Lock()
	defer m.asnMu.Unlock()
	if _, ok := m.trackedASNs[asn]; ok {
		return asn
	}
	if len(m.trackedASNs) >= m.maxASNLabels {
		return "OTHER"
	}
	m.trackedASNs[asn] = struct{}{}
	return asn
}

func (m *Metrics) ObserveProbeRun(protocol, region string, success bool, errCode string, durationMS float64) {
	if m == nil {
		return
	}
	if region == "" {
		region = "UNKNOWN"
	}
	m.ProbeRuns.WithLabelValues(protocol, region, strconv.FormatBool(success), errCode).Inc()
	m.ProbeDuration.WithLabelValues(protocol, region).Observe(durationMS / 1000.0)
}

func (m *Metrics) IncDiagVerdict(country, asn, verdictCode string) {
	if m == nil {
		return
	}
	m.DiagVerdicts.WithLabelValues(country, m.boundASNLabel(asn), verdictCode).Inc()
}

func (m *Metrics) IncAlertFired(country, asn, verdictCode string) {
	if m == nil {
		return
	}
	m.AlertsFired.WithLabelValues(country, m.boundASNLabel(asn), verdictCode).Inc()
}
