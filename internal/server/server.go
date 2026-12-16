package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/ChengJiuSu/vantaprobe/internal/alert"
	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/web"
)

// Server is the VantaProbe control plane exposing REST APIs, Agent WebSocket Hub,
// baseline diff ingestion, ASN alerting, and Prometheus /metrics.
type Server struct {
	cfg       *config.ServerConfig
	store     storage.Store
	geo       probe.GeoLookup
	hub       *AgentHub
	scheduler *Scheduler
	alerter   *alert.Dispatcher
	metrics   *Metrics
	hmCache   *heatmapCache
	bgWG      sync.WaitGroup
	logger    *slog.Logger
	mux       *http.ServeMux
}

// New constructs a Server wired with store, optional offline GeoLookup, alert dispatcher, and scheduler.
func New(cfg *config.ServerConfig, store storage.Store, geo probe.GeoLookup, logger *slog.Logger) *Server {
	if cfg == nil {
		cfg = config.DefaultServerConfig()
	}
	if geo == nil {
		geo = probe.NoopGeoLookup{}
	}
	if logger == nil {
		logger = slog.Default()
	}

	metrics := NewMetrics()
	hub := NewAgentHub(store, metrics, cfg.AgentToken, logger)
	alerter := alert.NewDispatcher(cfg.Alert)
	sched := NewScheduler(hub, cfg.ScheduledTasks, logger)

	s := &Server{
		cfg:       cfg,
		store:     store,
		geo:       geo,
		hub:       hub,
		scheduler: sched,
		alerter:   alerter,
		metrics:   metrics,
		hmCache:   newHeatmapCache(5 * time.Second),
		logger:    logger,
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// Hub returns the underlying AgentHub.
func (s *Server) Hub() *AgentHub {
	return s.hub
}

// StartScheduler starts periodic background probe tasks and data retention pruning.
func (s *Server) StartScheduler(ctx context.Context) {
	s.scheduler.Start(ctx)
	if s.cfg != nil && s.cfg.RetentionDays > 0 {
		s.bgWG.Add(1)
		go func() {
			defer s.bgWG.Done()
			ticker := time.NewTicker(1 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					pruneCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					stats, err := s.RunRetentionPrune(pruneCtx)
					cancel()
					if err != nil {
						s.logger.Warn("retention prune failed", "component", "retention", "err", err)
					} else if stats.ProbeRunsDeleted > 0 || stats.DiagReportsDeleted > 0 {
						s.logger.Info("retention prune completed", "component", "retention",
							"probe_runs_deleted", stats.ProbeRunsDeleted,
							"diag_reports_deleted", stats.DiagReportsDeleted)
					}
				}
			}
		}()
	}
}

// StopScheduler waits for scheduler and background worker goroutines to exit after ctx cancellation.
func (s *Server) StopScheduler() {
	s.scheduler.Wait()
	s.bgWG.Wait()
}

// Handler returns the HTTP handler for serving API, WebSocket, and metrics endpoints.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /", web.IndexHandler())
	s.mux.HandleFunc("GET /assets/", web.AssetsHandler())
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("GET /metrics", promhttp.HandlerFor(s.metrics.Registry, promhttp.HandlerOpts{}))
	s.mux.HandleFunc("GET /api/v1/summary", s.handleSummary)
	s.mux.HandleFunc("GET /api/v1/analytics/heatmap", s.handleAnalyticsHeatmap)
	s.mux.HandleFunc("GET /api/v1/agent/ws", s.hub.HandleAgentWS)
	s.mux.HandleFunc("GET /api/v1/agents", s.handleListAgents)
	s.mux.HandleFunc("POST /api/v1/tasks/dispatch", s.handleDispatchTask)
	s.mux.HandleFunc("GET /api/v1/probes", s.handleListProbes)
	s.mux.HandleFunc("POST /api/v1/reports", s.handleUploadReport)
	s.mux.HandleFunc("GET /api/v1/reports", s.handleListReports)
	s.mux.HandleFunc("GET /api/v1/reports/{id}", s.handleGetReport)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"online_agents": s.hub.OnlineCount(),
	})
}

type asnIncidentCluster struct {
	Country     string `json:"country"`
	ASN         uint   `json:"asn"`
	ISP         string `json:"isp,omitempty"`
	VerdictCode string `json:"verdict_code"`
	Count       int    `json:"count"`
	LatestScope string `json:"latest_scope,omitempty"`
}

var safeReportIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (s *Server) requireAdminAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.AdminToken == "" {
		return true
	}
	if checkBearerOrQueryToken(r, s.cfg.AdminToken) {
		return true
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized admin token"})
	return false
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	winDur := parseAnalyticsWindow(r.URL.Query().Get("window"), 1*time.Hour)
	since := time.Now().UTC().Add(-winDur)

	agents, _ := s.store.ListAgents(r.Context())
	probeStats, _ := s.store.QueryProbeSummary(r.Context(), since)
	reports, _ := s.store.ListDiagReports(r.Context(), 200)

	regionSet := make(map[string]bool)
	for _, a := range agents {
		if a.Status == "online" && a.Region != "" {
			regionSet[strings.ToUpper(a.Region)] = true
		}
	}
	regions := make([]string, 0, len(regionSet))
	for reg := range regionSet {
		regions = append(regions, reg)
	}
	slices.Sort(regions)

	probeTotal := probeStats.Total
	probeRate := probeStats.SuccessRate

	critReports := 0
	clusterMap := make(map[string]*asnIncidentCluster)
	for _, rep := range reports {
		if rep.OverallStatus == "CRITICAL" {
			critReports++
		}
		for _, vc := range rep.VerdictCodes {
			if vc == "" || vc == string(model.VerdictHealthy) {
				continue
			}
			key := fmt.Sprintf("%s|%d|%s", strings.ToUpper(rep.Country), rep.ASN, vc)
			c, ok := clusterMap[key]
			if !ok {
				c = &asnIncidentCluster{
					Country:     strings.ToUpper(rep.Country),
					ASN:         rep.ASN,
					ISP:         rep.ISP,
					VerdictCode: vc,
					LatestScope: rep.Scope,
				}
				clusterMap[key] = c
			}
			c.Count++
		}
	}

	clusters := make([]asnIncidentCluster, 0, len(clusterMap))
	for _, c := range clusterMap {
		clusters = append(clusters, *c)
	}
	slices.SortFunc(clusters, func(a, b asnIncidentCluster) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Country, b.Country)
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"online_agents":             s.hub.OnlineCount(),
		"regions":                   regions,
		"recent_probe_total":        probeTotal,
		"recent_probe_success_rate": probeRate,
		"recent_probe_avg_ms":       probeStats.AvgMS,
		"total_reports":             len(reports),
		"critical_reports":          critReports,
		"asn_incidents":             clusters,
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	agents, err := s.store.ListAgents(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if agents == nil {
		agents = []storage.AgentRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agents": agents,
		"online": s.hub.OnlineCount(),
	})
}

type dispatchRequest struct {
	Selector   map[string]string  `json:"selector,omitempty"`
	TimeoutSec int                `json:"timeout_sec,omitempty"`
	Request    model.ProbeRequest `json:"request"`
}

func (s *Server) handleDispatchTask(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}

	var req dispatchRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return
	}
	if req.Request.Protocol == "" || req.Request.Target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request.protocol and request.target are required"})
		return
	}

	timeout := 15 * time.Second
	if req.TimeoutSec > 0 && req.TimeoutSec <= 60 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	dctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	taskID, outcomes, err := s.hub.Dispatch(dctx, req.Selector, req.Request)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":  taskID,
		"outcomes": outcomes,
	})
}

func (s *Server) handleListProbes(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	q := r.URL.Query()
	filter := storage.ProbeRunFilter{
		Target:   q.Get("target"),
		Protocol: q.Get("protocol"),
		Region:   q.Get("region"),
		Country:  q.Get("country"),
		Limit:    100,
	}
	if asnStr := q.Get("asn"); asnStr != "" {
		if v, err := strconv.ParseUint(asnStr, 10, 64); err == nil {
			filter.ASN = uint(v)
		}
	}
	if limStr := q.Get("limit"); limStr != "" {
		if v, err := strconv.Atoi(limStr); err == nil && v > 0 {
			filter.Limit = v
		}
	}

	runs, err := s.store.ListProbeRuns(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if runs == nil {
		runs = []storage.ProbeRunRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"probes": runs})
}

// UploadReportResponse is returned by POST /api/v1/reports.
type UploadReportResponse struct {
	ReportID     string        `json:"report_id"`
	Country      string        `json:"country,omitempty"`
	ASN          uint          `json:"asn,omitempty"`
	ISP          string        `json:"isp,omitempty"`
	ClientIPAnon string        `json:"client_ip_anon,omitempty"`
	Scope        IncidentScope `json:"scope"`
	Diff         *BaselineDiff `json:"diff"`
	AlertFired   bool          `json:"alert_fired"`
}

func (s *Server) handleUploadReport(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body failed"})
		return
	}

	var report model.DiagReport
	if err := json.Unmarshal(rawBody, &report); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid diagnostic report JSON: " + err.Error()})
		return
	}
	if report.ReportID == "" {
		report.ReportID = generateServerReportID(time.Now().UTC())
	} else if !safeReportIDPattern.MatchString(report.ReportID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid report_id format: only alphanumeric, '.', '_', '-' up to 64 chars allowed"})
		return
	}
	if report.OverallStatus == "" {
		report.OverallStatus = "UNKNOWN"
	}
	sanitizeDiagReport(&report)

	// Resolve client network context (GeoIP + privacy anonymization).
	clientIP := extractClientIP(r)
	var (
		country = strings.ToUpper(strings.TrimSpace(r.Header.Get("X-VantaProbe-Country")))
		isp     = strings.TrimSpace(r.Header.Get("X-VantaProbe-ISP"))
		asn     uint
	)
	if asnHdr := strings.TrimSpace(r.Header.Get("X-VantaProbe-ASN")); asnHdr != "" {
		if v, pErr := strconv.ParseUint(asnHdr, 10, 64); pErr == nil {
			asn = uint(v)
		}
	}
	if ip := net.ParseIP(clientIP); ip != nil {
		if info, ok := s.geo.LookupIP(ip); ok {
			if country == "" {
				country = info.Country
			}
			if asn == 0 {
				asn = info.ASN
			}
			if isp == "" {
				isp = info.ISP
			}
		}
	}
	if country == "" {
		country = strings.ToUpper(report.Region)
	}

	ipAnon := ""
	if s.cfg.AnonymizeClientIP == nil || *s.cfg.AnonymizeClientIP {
		ipAnon = AnonymizeIP(clientIP)
	} else {
		ipAnon = clientIP
	}

	// Compute baseline diff against recent distributed PoP runs.
	window := config.ParseDurationOr(s.cfg.BaselineWindow, 30*time.Minute)
	diff, err := ComputeBaselineDiff(r.Context(), s.store, &report, country, asn, window)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "baseline diff failed: " + err.Error()})
		return
	}

	verdictCodes := collectUniqueNonHealthyVerdicts(&report)
	criticalAlertCodes := collectUniqueCriticalVerdicts(&report)
	reportJSON, _ := json.Marshal(&report)
	diffJSON, _ := json.Marshal(diff)

	rec := storage.DiagReportRecord{
		ReportID:      report.ReportID,
		ProfileName:   report.ProfileName,
		Region:        report.Region,
		Country:       country,
		ASN:           asn,
		ISP:           isp,
		ClientIPAnon:  ipAnon,
		OverallStatus: report.OverallStatus,
		Scope:         string(diff.Scope),
		VerdictCodes:  verdictCodes,
		ReportJSON:    string(reportJSON),
		DiffJSON:      string(diffJSON),
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.store.SaveDiagReport(r.Context(), rec); err != nil {
		if errors.Is(err, storage.ErrReportAlreadyExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "report_id already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist report failed: " + err.Error()})
		return
	}

	// Update Prometheus metrics.
	s.metrics.DiagReports.WithLabelValues(regionLabel(report.Region), report.OverallStatus, string(diff.Scope)).Inc()
	asnStr := strconv.FormatUint(uint64(asn), 10)
	for _, vc := range verdictCodes {
		s.metrics.DiagVerdicts.WithLabelValues(regionLabel(country), asnStr, vc).Inc()
	}

	// Evaluate ASN aggregation alerting strictly on critical verdicts (never fire critical outage alerts on warning-only reports).
	alertFired := false
	if s.alerter.Enabled() && asn > 0 && len(criticalAlertCodes) > 0 {
		since := time.Now().UTC().Add(-s.alerter.Window())
		for _, vc := range criticalAlertCodes {
			cnt, cErr := s.store.CountRecentReportsByASNVerdict(r.Context(), country, asn, vc, since)
			if cErr != nil || cnt < s.alerter.Threshold() {
				continue
			}
			fired, aErr := s.alerter.MaybeFire(r.Context(), alert.Event{
				Country:        country,
				ASN:            asn,
				ISP:            isp,
				VerdictCode:    vc,
				ReportCount:    cnt,
				Window:         s.alerter.Window(),
				LatestReportID: report.ReportID,
				Scope:          string(diff.Scope),
				Summary:        diff.Summary,
			})
			if aErr != nil {
				s.logger.Warn("alert webhook delivery error", "component", "alert", "err", aErr)
			}
			if fired {
				alertFired = true
				s.metrics.AlertsFired.WithLabelValues(regionLabel(country), asnStr, vc).Inc()
			}
		}
	}

	writeJSON(w, http.StatusCreated, UploadReportResponse{
		ReportID:     report.ReportID,
		Country:      country,
		ASN:          asn,
		ISP:          isp,
		ClientIPAnon: ipAnon,
		Scope:        diff.Scope,
		Diff:         diff,
		AlertFired:   alertFired,
	})
}

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	limit := 50
	if limStr := r.URL.Query().Get("limit"); limStr != "" {
		if v, err := strconv.Atoi(limStr); err == nil && v > 0 {
			limit = v
		}
	}
	reports, err := s.store.ListDiagReports(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if reports == nil {
		reports = []storage.DiagReportRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	id := r.PathValue("id")
	rec, err := s.store.GetDiagReport(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if rec == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func collectUniqueNonHealthyVerdicts(r *model.DiagReport) []string {
	var codes []string
	for _, res := range r.Results {
		for _, v := range res.Verdicts {
			if v.Code == model.VerdictHealthy {
				continue
			}
			c := string(v.Code)
			if !slices.Contains(codes, c) {
				codes = append(codes, c)
			}
		}
	}
	return codes
}

func collectUniqueCriticalVerdicts(r *model.DiagReport) []string {
	var codes []string
	for _, res := range r.Results {
		for _, v := range res.Verdicts {
			if v.Code == model.VerdictHealthy {
				continue
			}
			if v.Severity != "" && v.Severity != model.SeverityCritical {
				continue
			}
			c := string(v.Code)
			if !slices.Contains(codes, c) {
				codes = append(codes, c)
			}
		}
	}
	return codes
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if first := strings.TrimSpace(parts[0]); first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func generateServerReportID(ts time.Time) string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("VP-%s-%s", ts.UTC().Format("20060102"), strings.ToUpper(hex.EncodeToString(buf)))
}

func sanitizeDiagReport(r *model.DiagReport) {
	if r == nil {
		return
	}
	r.Client.LocalResolver = probe.SanitizeURL(r.Client.LocalResolver)
	for i := range r.Results {
		res := &r.Results[i]
		res.Target.URL = probe.SanitizeURL(res.Target.URL)
		for _, pr := range []*model.ProbeResult{res.DNS, res.TCPv4, res.TCPv6, res.TLS, res.HTTP, res.UDP, res.QUIC, res.MTR, res.PMTU} {
			sanitizeProbeResult(pr)
		}
		for j := range res.Verdicts {
			res.Verdicts[j].Summary = probe.SanitizeTextURLs(res.Verdicts[j].Summary)
			for k := range res.Verdicts[j].Evidence {
				res.Verdicts[j].Evidence[k] = probe.SanitizeTextURLs(res.Verdicts[j].Evidence[k])
			}
		}
	}
}

func sanitizeProbeResult(pr *model.ProbeResult) {
	if pr == nil {
		return
	}
	if strings.Contains(pr.Target, "://") {
		pr.Target = probe.SanitizeURL(pr.Target)
	}
	pr.ErrorMessage = probe.SanitizeTextURLs(pr.ErrorMessage)
	if pr.DNS != nil {
		pr.DNS.LocalResolver = probe.SanitizeURL(pr.DNS.LocalResolver)
		pr.DNS.ControlResolver = probe.SanitizeURL(pr.DNS.ControlResolver)
		pr.DNS.DivergenceReason = probe.SanitizeTextURLs(pr.DNS.DivergenceReason)
	}
	if pr.HTTP != nil {
		pr.HTTP.URL = probe.SanitizeURL(pr.HTTP.URL)
		pr.HTTP.SafeHeaders = sanitizeHeaderMap(pr.HTTP.SafeHeaders)
	}
	if pr.QUIC != nil {
		pr.QUIC.URL = probe.SanitizeURL(pr.QUIC.URL)
		pr.QUIC.SafeHeaders = sanitizeHeaderMap(pr.QUIC.SafeHeaders)
	}
}

var allowedSafeReportHeaders = map[string]bool{
	"server":          true,
	"cf-ray":          true,
	"x-cache":         true,
	"via":             true,
	"alt-svc":         true,
	"content-type":    true,
	"location":        true,
	"x-served-by":     true,
	"x-amz-cf-pop":    true,
	"x-amz-cf-id":     true,
	"x-edge-location": true,
}

func sanitizeHeaderMap(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	cleaned := make(map[string]string)
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if !allowedSafeReportHeaders[lk] {
			continue
		}
		if lk == "location" {
			v = probe.SanitizeURL(v)
		}
		cleaned[k] = v
	}
	if len(cleaned) == 0 {
		return nil
	}
	return cleaned
}
