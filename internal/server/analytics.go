package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

// HeatmapResponse is returned by GET /api/v1/analytics/heatmap.
// It strictly separates PoP synthetic probe health ("probes") from survivor-biased player diagnostic reports ("reports").
type HeatmapResponse struct {
	Layer     string                     `json:"layer"`
	Window    string                     `json:"window"`
	BucketSec int64                      `json:"bucket_sec"`
	Since     time.Time                  `json:"since"`
	Until     time.Time                  `json:"until"`
	Filters   map[string]any             `json:"filters,omitempty"`
	Probes    *storage.ProbeHeatmapData  `json:"probes,omitempty"`
	Reports   *storage.ReportHeatmapData `json:"reports,omitempty"`
}

type cachedHeatmap struct {
	resp      *HeatmapResponse
	expiresAt time.Time
}

type inflightHeatmap struct {
	done chan struct{}
	resp *HeatmapResponse
	err  error
}

// heatmapCache coalesces concurrent identical heatmap queries (singleflight) and caches results for a short TTL
// so dashboard polling never stampedes SQLite/PostgreSQL/ClickHouse.
type heatmapCache struct {
	ttl      time.Duration
	mu       sync.Mutex
	entries  map[string]cachedHeatmap
	inflight map[string]*inflightHeatmap
}

func newHeatmapCache(ttl time.Duration) *heatmapCache {
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	return &heatmapCache{
		ttl:      ttl,
		entries:  make(map[string]cachedHeatmap),
		inflight: make(map[string]*inflightHeatmap),
	}
}

func (c *heatmapCache) GetOrCompute(ctx context.Context, key string, bypass bool, fn func(context.Context) (*HeatmapResponse, error)) (*HeatmapResponse, error) {
	if bypass || c == nil {
		return fn(ctx)
	}

	now := time.Now()
	c.mu.Lock()
	if item, ok := c.entries[key]; ok && now.Before(item.expiresAt) {
		c.mu.Unlock()
		return item.resp, nil
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.resp, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &inflightHeatmap{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	resp, err := fn(ctx)

	c.mu.Lock()
	call.resp = resp
	call.err = err
	close(call.done)
	delete(c.inflight, key)
	if err == nil && resp != nil {
		if len(c.entries) > 128 {
			c.pruneExpiredLocked(time.Now())
		}
		c.entries[key] = cachedHeatmap{
			resp:      resp,
			expiresAt: time.Now().Add(c.ttl),
		}
	}
	c.mu.Unlock()

	return resp, err
}

func (c *heatmapCache) pruneExpiredLocked(now time.Time) {
	for k, v := range c.entries {
		if !now.Before(v.expiresAt) {
			delete(c.entries, k)
		}
	}
}

func (s *Server) handleAnalyticsHeatmap(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}

	q := r.URL.Query()
	layer := strings.ToLower(strings.TrimSpace(q.Get("layer")))
	if layer == "" {
		layer = "probes"
	}
	if layer != "probes" && layer != "reports" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid layer: must be 'probes' or 'reports'"})
		return
	}

	winDur := parseAnalyticsWindow(q.Get("window"), 6*time.Hour)
	now := time.Now().UTC()
	hmQuery := storage.HeatmapQuery{
		Since:    now.Add(-winDur),
		Until:    now,
		Region:   q.Get("region"),
		Country:  q.Get("country"),
		Target:   q.Get("target"),
		Protocol: q.Get("protocol"),
	}
	if asnStr := strings.TrimSpace(q.Get("asn")); asnStr != "" {
		if v, err := strconv.ParseUint(asnStr, 10, 64); err == nil {
			hmQuery.ASN = uint(v)
		}
	}
	if bStr := strings.TrimSpace(q.Get("bucket")); bStr != "" {
		if bd, err := parseDurationWithDays(bStr); err == nil && bd >= time.Minute && bd <= 24*time.Hour {
			hmQuery.BucketSec = int64(bd / time.Second)
		}
	}
	hmQuery = hmQuery.Normalize(now)

	cacheKey := fmt.Sprintf("%s|%s|%d|%s|%s|%d|%s|%s",
		layer, winDur.String(), hmQuery.BucketSec, hmQuery.Region, hmQuery.Country, hmQuery.ASN, hmQuery.Target, hmQuery.Protocol)
	bypass := q.Get("nocache") == "1" || strings.EqualFold(q.Get("nocache"), "true")

	resp, err := s.hmCache.GetOrCompute(r.Context(), cacheKey, bypass, func(ctx context.Context) (*HeatmapResponse, error) {
		out := &HeatmapResponse{
			Layer:     layer,
			Window:    winDur.String(),
			BucketSec: hmQuery.BucketSec,
			Since:     hmQuery.Since,
			Until:     hmQuery.Until,
			Filters:   buildHeatmapFilterEcho(hmQuery),
		}
		if layer == "probes" {
			data, err := s.store.QueryProbeHeatmap(ctx, hmQuery)
			if err != nil {
				return nil, err
			}
			out.Probes = data
		} else {
			data, err := s.store.QueryReportHeatmap(ctx, hmQuery)
			if err != nil {
				return nil, err
			}
			out.Reports = data
		}
		return out, nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "heatmap query failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func buildHeatmapFilterEcho(q storage.HeatmapQuery) map[string]any {
	f := make(map[string]any)
	if q.Region != "" {
		f["region"] = q.Region
	}
	if q.Country != "" {
		f["country"] = q.Country
	}
	if q.ASN > 0 {
		f["asn"] = q.ASN
	}
	if q.Target != "" {
		f["target"] = q.Target
	}
	if q.Protocol != "" {
		f["protocol"] = q.Protocol
	}
	if len(f) == 0 {
		return nil
	}
	return f
}

func parseAnalyticsWindow(raw string, fallback time.Duration) time.Duration {
	d, err := parseDurationWithDays(raw)
	if err != nil || d <= 0 {
		return fallback
	}
	if d < 5*time.Minute {
		return 5 * time.Minute
	}
	if d > 30*24*time.Hour {
		return 30 * 24 * time.Hour
	}
	return d
}

func parseDurationWithDays(raw string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid day duration %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// RunRetentionPrune deletes expired probe_runs and diag_reports older than RetentionDays.
func (s *Server) RunRetentionPrune(ctx context.Context) (storage.PruneStats, error) {
	if s.cfg == nil || s.cfg.RetentionDays <= 0 || s.store == nil {
		return storage.PruneStats{}, nil
	}
	cutoff := time.Now().UTC().Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
	return s.store.PruneExpiredData(ctx, cutoff)
}
