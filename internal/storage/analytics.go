package storage

import (
	"math"
	"slices"
	"strings"
	"time"
)

// HeatmapQuery defines normalized filters and bucketing parameters for SQL-pushed heatmap aggregations.
type HeatmapQuery struct {
	Since     time.Time
	Until     time.Time
	BucketSec int64
	Region    string
	Country   string
	ASN       uint
	Target    string
	Protocol  string
	MaxRows   int
}

// Normalize fills safe defaults and canonicalizes case on HeatmapQuery.
func (q HeatmapQuery) Normalize(now time.Time) HeatmapQuery {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if q.Until.IsZero() {
		q.Until = now.UTC()
	} else {
		q.Until = q.Until.UTC()
	}
	if q.Since.IsZero() || !q.Since.Before(q.Until) {
		q.Since = q.Until.Add(-6 * time.Hour)
	} else {
		q.Since = q.Since.UTC()
	}
	if q.BucketSec <= 0 {
		span := q.Until.Sub(q.Since)
		switch {
		case span <= 2*time.Hour:
			q.BucketSec = 300 // 5m
		case span <= 12*time.Hour:
			q.BucketSec = 900 // 15m
		case span <= 48*time.Hour:
			q.BucketSec = 3600 // 1h
		default:
			q.BucketSec = 21600 // 6h
		}
	}
	if q.MaxRows <= 0 || q.MaxRows > 2000 {
		q.MaxRows = 500
	}
	q.Region = strings.ToUpper(strings.TrimSpace(q.Region))
	q.Country = strings.ToUpper(strings.TrimSpace(q.Country))
	q.Target = NormalizeHost(q.Target)
	q.Protocol = normalizeProtocol(q.Protocol)
	return q
}

// LatencyBuckets captures deterministic fixed-boundary latency counts consistently across SQLite, PostgreSQL, and ClickHouse.
type LatencyBuckets struct {
	LT50MS   int `json:"lt_50ms"`
	B50_150  int `json:"ms_50_150"`
	B150_300 int `json:"ms_150_300"`
	B300_800 int `json:"ms_300_800"`
	GT800MS  int `json:"gt_800ms"`
}

// EstimateP95MS estimates the 95th percentile latency (ms) from fixed latency buckets + observed max_ms,
// ensuring identical percentile semantics across SQLite, PostgreSQL, and ClickHouse.
func EstimateP95MS(b LatencyBuckets, avgMS, maxMS float64) float64 {
	total := b.LT50MS + b.B50_150 + b.B150_300 + b.B300_800 + b.GT800MS
	if total <= 0 {
		return round2(avgMS)
	}
	targetRank := int(math.Ceil(float64(total) * 0.95))
	if targetRank < 1 {
		targetRank = 1
	}

	type band struct {
		count int
		low   float64
		high  float64
	}
	upper := maxMS
	if upper < 800 {
		upper = 800
	}
	bands := []band{
		{b.LT50MS, 0, 50},
		{b.B50_150, 50, 150},
		{b.B150_300, 150, 300},
		{b.B300_800, 300, 800},
		{b.GT800MS, 800, upper},
	}

	cum := 0
	for _, bd := range bands {
		if bd.count <= 0 {
			continue
		}
		prev := cum
		cum += bd.count
		if cum >= targetRank {
			frac := float64(targetRank-prev) / float64(bd.count)
			est := bd.low + frac*(bd.high-bd.low)
			if maxMS > 0 && est > maxMS {
				est = maxMS
			}
			return round2(est)
		}
	}
	return round2(maxMS)
}

// ProbeSummaryStats summarizes probe executions over a time window via SQL aggregation (never truncated by row limits).
type ProbeSummaryStats struct {
	Total       int     `json:"total"`
	Success     int     `json:"success"`
	SuccessRate float64 `json:"success_rate"`
	AvgMS       float64 `json:"avg_ms"`
}

// GeoHeatmapCell aggregates probe health per country ISO-2 code.
type GeoHeatmapCell struct {
	Country      string         `json:"country"`
	Region       string         `json:"region,omitempty"`
	Total        int            `json:"total"`
	SuccessCount int            `json:"success_count"`
	FailCount    int            `json:"fail_count"`
	SuccessRate  float64        `json:"success_rate"`
	AvgMS        float64        `json:"avg_ms"`
	MaxMS        float64        `json:"max_ms"`
	EstP95MS     float64        `json:"est_p95_ms"`
	Buckets      LatencyBuckets `json:"latency_buckets"`
	TopError     string         `json:"top_error,omitempty"`
}

// MatrixHeatmapCell aggregates probe health per (Region, Country, ASN, TargetHost, Protocol).
type MatrixHeatmapCell struct {
	Region       string         `json:"region,omitempty"`
	Country      string         `json:"country,omitempty"`
	ASN          uint           `json:"asn,omitempty"`
	ISP          string         `json:"isp,omitempty"`
	TargetHost   string         `json:"target_host"`
	Protocol     string         `json:"protocol"`
	Total        int            `json:"total"`
	SuccessCount int            `json:"success_count"`
	FailCount    int            `json:"fail_count"`
	SuccessRate  float64        `json:"success_rate"`
	AvgMS        float64        `json:"avg_ms"`
	MaxMS        float64        `json:"max_ms"`
	EstP95MS     float64        `json:"est_p95_ms"`
	Buckets      LatencyBuckets `json:"latency_buckets"`
	TopError     string         `json:"top_error,omitempty"`
	LastSeenAt   time.Time      `json:"last_seen_at,omitempty"`
}

// TimeseriesHeatmapCell aggregates probe health per (TimeBucket, Region, Country, ASN).
type TimeseriesHeatmapCell struct {
	BucketStart  time.Time      `json:"bucket_start"`
	Region       string         `json:"region,omitempty"`
	Country      string         `json:"country,omitempty"`
	ASN          uint           `json:"asn,omitempty"`
	ISP          string         `json:"isp,omitempty"`
	Total        int            `json:"total"`
	SuccessCount int            `json:"success_count"`
	FailCount    int            `json:"fail_count"`
	SuccessRate  float64        `json:"success_rate"`
	AvgMS        float64        `json:"avg_ms"`
	MaxMS        float64        `json:"max_ms"`
	EstP95MS     float64        `json:"est_p95_ms"`
	Buckets      LatencyBuckets `json:"latency_buckets"`
}

// ProbeHeatmapData is the aggregated PoP probe telemetry layer for geo, matrix, and timeseries heatmaps.
type ProbeHeatmapData struct {
	Geo        []GeoHeatmapCell        `json:"geo"`
	Matrix     []MatrixHeatmapCell     `json:"matrix"`
	Timeseries []TimeseriesHeatmapCell `json:"timeseries"`
	TotalRuns  int                     `json:"total_runs"`
}

// ReportGeoCell aggregates player diagnostic report volume and severity per country.
type ReportGeoCell struct {
	Country       string `json:"country"`
	Region        string `json:"region,omitempty"`
	TotalReports  int    `json:"total_reports"`
	CriticalCount int    `json:"critical_count"`
	DegradedCount int    `json:"degraded_count"`
	TopVerdict    string `json:"top_verdict,omitempty"`
}

// ReportMatrixCell aggregates player diagnostic incidents per (Region, Country, ASN, VerdictCode).
type ReportMatrixCell struct {
	Region      string `json:"region,omitempty"`
	Country     string `json:"country,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	ISP         string `json:"isp,omitempty"`
	VerdictCode string `json:"verdict_code"`
	Count       int    `json:"count"`
	LatestScope string `json:"latest_scope,omitempty"`
}

// ReportTimeseriesCell aggregates player diagnostic reports per time bucket and region/ASN.
type ReportTimeseriesCell struct {
	BucketStart   time.Time `json:"bucket_start"`
	Region        string    `json:"region,omitempty"`
	Country       string    `json:"country,omitempty"`
	ASN           uint      `json:"asn,omitempty"`
	ISP           string    `json:"isp,omitempty"`
	TotalReports  int       `json:"total_reports"`
	CriticalCount int       `json:"critical_count"`
}

// ReportHeatmapData is the aggregated player diagnostic incident layer (kept strictly separate from PoP probe health).
type ReportHeatmapData struct {
	Geo           []ReportGeoCell        `json:"geo"`
	Matrix        []ReportMatrixCell     `json:"matrix"`
	Timeseries    []ReportTimeseriesCell `json:"timeseries"`
	TotalReports  int                    `json:"total_reports"`
	CriticalCount int                    `json:"critical_count"`
}

// PruneStats reports the number of expired rows deleted by PruneExpiredData.
type PruneStats struct {
	ProbeRunsDeleted   int64 `json:"probe_runs_deleted"`
	DiagReportsDeleted int64 `json:"diag_reports_deleted"`
}

// effectiveCountry normalizes ISO-2 country with fallback to 2-letter region codes (e.g. RU/DE/SG).
func effectiveCountry(country, region string) string {
	c := strings.ToUpper(strings.TrimSpace(country))
	if len(c) == 2 {
		return c
	}
	r := strings.ToUpper(strings.TrimSpace(region))
	if len(r) == 2 && r != "EU" {
		return r
	}
	if c != "" {
		return c
	}
	return r
}

func calcSuccessRate(success, total int) float64 {
	if total <= 0 {
		return 0
	}
	return round2(float64(success) / float64(total) * 100.0)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// reportRowSlim holds scalar fields needed to aggregate diag_reports without loading large report_json blobs.
type reportRowSlim struct {
	Region        string
	Country       string
	ASN           uint
	ISP           string
	OverallStatus string
	Scope         string
	VerdictCodes  []string
	CreatedAt     time.Time
}

// aggregateReportHeatmap computes consistent Geo, Matrix, and Timeseries report heatmap layers from slim report rows.
func aggregateReportHeatmap(rows []reportRowSlim, q HeatmapQuery) *ReportHeatmapData {
	out := &ReportHeatmapData{
		Geo:        []ReportGeoCell{},
		Matrix:     []ReportMatrixCell{},
		Timeseries: []ReportTimeseriesCell{},
	}
	if len(rows) == 0 {
		return out
	}

	type geoAcc struct {
		cell     ReportGeoCell
		verdicts map[string]int
	}
	geoMap := make(map[string]*geoAcc)
	matrixMap := make(map[string]*ReportMatrixCell)
	tsMap := make(map[string]*ReportTimeseriesCell)

	bucketNS := q.BucketSec * int64(time.Second)

	for _, r := range rows {
		out.TotalReports++
		isCrit := strings.EqualFold(r.OverallStatus, "CRITICAL")
		isDeg := strings.EqualFold(r.OverallStatus, "DEGRADED")
		if isCrit {
			out.CriticalCount++
		}

		ctry := effectiveCountry(r.Country, r.Region)
		reg := strings.ToUpper(strings.TrimSpace(r.Region))

		// 1. Geo aggregation
		if ctry != "" {
			ga, ok := geoMap[ctry]
			if !ok {
				ga = &geoAcc{
					cell:     ReportGeoCell{Country: ctry, Region: reg},
					verdicts: make(map[string]int),
				}
				geoMap[ctry] = ga
			}
			ga.cell.TotalReports++
			if isCrit {
				ga.cell.CriticalCount++
			}
			if isDeg {
				ga.cell.DegradedCount++
			}
			for _, vc := range r.VerdictCodes {
				if vc != "" && vc != "HEALTHY" {
					ga.verdicts[vc]++
				}
			}
		}

		// 2. Matrix aggregation (Region/Country/ASN x VerdictCode)
		hasNonHealthy := false
		for _, vc := range r.VerdictCodes {
			if vc == "" || vc == "HEALTHY" {
				continue
			}
			hasNonHealthy = true
			mk := strings.Join([]string{reg, ctry, uintToStr(r.ASN), vc}, "|")
			mc, ok := matrixMap[mk]
			if !ok {
				mc = &ReportMatrixCell{
					Region:      reg,
					Country:     ctry,
					ASN:         r.ASN,
					ISP:         r.ISP,
					VerdictCode: vc,
					LatestScope: r.Scope,
				}
				matrixMap[mk] = mc
			}
			mc.Count++
			if mc.ISP == "" && r.ISP != "" {
				mc.ISP = r.ISP
			}
		}
		if !hasNonHealthy && (isCrit || isDeg) {
			mk := strings.Join([]string{reg, ctry, uintToStr(r.ASN), "UNKNOWN_NETWORK_FAILURE"}, "|")
			mc, ok := matrixMap[mk]
			if !ok {
				mc = &ReportMatrixCell{
					Region:      reg,
					Country:     ctry,
					ASN:         r.ASN,
					ISP:         r.ISP,
					VerdictCode: "UNKNOWN_NETWORK_FAILURE",
					LatestScope: r.Scope,
				}
				matrixMap[mk] = mc
			}
			mc.Count++
		}

		// 3. Timeseries aggregation
		bNS := (r.CreatedAt.UTC().UnixNano() / bucketNS) * bucketNS
		bTime := time.Unix(0, bNS).UTC()
		tk := strings.Join([]string{int64ToStr(bNS), reg, ctry, uintToStr(r.ASN)}, "|")
		tc, ok := tsMap[tk]
		if !ok {
			tc = &ReportTimeseriesCell{
				BucketStart: bTime,
				Region:      reg,
				Country:     ctry,
				ASN:         r.ASN,
				ISP:         r.ISP,
			}
			tsMap[tk] = tc
		}
		tc.TotalReports++
		if isCrit {
			tc.CriticalCount++
		}
		if tc.ISP == "" && r.ISP != "" {
			tc.ISP = r.ISP
		}
	}

	for _, ga := range geoMap {
		bestVC := ""
		bestCnt := 0
		for vc, cnt := range ga.verdicts {
			if cnt > bestCnt || (cnt == bestCnt && vc < bestVC) {
				bestVC = vc
				bestCnt = cnt
			}
		}
		ga.cell.TopVerdict = bestVC
		out.Geo = append(out.Geo, ga.cell)
	}
	slices.SortFunc(out.Geo, func(a, b ReportGeoCell) int {
		if a.CriticalCount != b.CriticalCount {
			return b.CriticalCount - a.CriticalCount
		}
		if a.TotalReports != b.TotalReports {
			return b.TotalReports - a.TotalReports
		}
		return strings.Compare(a.Country, b.Country)
	})

	for _, mc := range matrixMap {
		out.Matrix = append(out.Matrix, *mc)
	}
	slices.SortFunc(out.Matrix, func(a, b ReportMatrixCell) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		if a.Country != b.Country {
			return strings.Compare(a.Country, b.Country)
		}
		return strings.Compare(a.VerdictCode, b.VerdictCode)
	})
	if len(out.Matrix) > q.MaxRows {
		out.Matrix = out.Matrix[:q.MaxRows]
	}

	for _, tc := range tsMap {
		out.Timeseries = append(out.Timeseries, *tc)
	}
	slices.SortFunc(out.Timeseries, func(a, b ReportTimeseriesCell) int {
		if !a.BucketStart.Equal(b.BucketStart) {
			if a.BucketStart.Before(b.BucketStart) {
				return -1
			}
			return 1
		}
		if a.Country != b.Country {
			return strings.Compare(a.Country, b.Country)
		}
		return int(a.ASN) - int(b.ASN)
	})
	return out
}

func uintToStr(v uint) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func int64ToStr(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [24]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
