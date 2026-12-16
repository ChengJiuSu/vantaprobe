package server

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds per-server Prometheus collectors prefixed with vantaprobe_.
type Metrics struct {
	Registry      *prometheus.Registry
	AgentsOnline  *prometheus.GaugeVec
	ProbeRuns     *prometheus.CounterVec
	ProbeDuration *prometheus.HistogramVec
	DiagReports   *prometheus.CounterVec
	DiagVerdicts  *prometheus.CounterVec
	AlertsFired   *prometheus.CounterVec
}

// NewMetrics initializes an isolated Prometheus registry and all VantaProbe metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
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
			Help: "Total aggregated ASN anomaly webhook alerts dispatched.",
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
