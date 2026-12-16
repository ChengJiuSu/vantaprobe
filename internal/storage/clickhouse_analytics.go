package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// QueryProbeSummary computes windowed probe success statistics directly in ClickHouse.
func (c *ClickHouseProbeStore) QueryProbeSummary(ctx context.Context, since time.Time) (ProbeSummaryStats, error) {
	q := fmt.Sprintf(`
		SELECT
			count() AS total,
			countIf(success = 1) AS ok_cnt,
			if(count() > 0, avg(duration_ms), 0) AS avg_ms
		FROM probe_runs
		WHERE created_at >= %d
		  AND NOT (protocol = 'pmtu' AND error_code = '%s')
		FORMAT JSON
	`, since.UTC().UnixNano(), pmtuUnverifiableCode)
	raw, err := c.execQuery(ctx, q, nil)
	if err != nil {
		return ProbeSummaryStats{}, err
	}
	var parsed struct {
		Data []struct {
			Total any     `json:"total"`
			OKCnt any     `json:"ok_cnt"`
			AvgMS float64 `json:"avg_ms"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return ProbeSummaryStats{}, fmt.Errorf("parse clickhouse summary JSON: %w", err)
	}
	if len(parsed.Data) == 0 {
		return ProbeSummaryStats{}, nil
	}
	total := chAnyToInt(parsed.Data[0].Total)
	okCnt := chAnyToInt(parsed.Data[0].OKCnt)
	return ProbeSummaryStats{
		Total:       total,
		Success:     okCnt,
		SuccessRate: calcSuccessRate(okCnt, total),
		AvgMS:       round2(parsed.Data[0].AvgMS),
	}, nil
}

// QueryProbeHeatmap executes SQL-pushed geo, matrix, and time-bucket aggregations in ClickHouse.
func (c *ClickHouseProbeStore) QueryProbeHeatmap(ctx context.Context, q HeatmapQuery) (*ProbeHeatmapData, error) {
	q = q.Normalize(time.Now().UTC())
	whereSQL := buildCHProbeHeatmapWhere(q)

	out := &ProbeHeatmapData{
		Geo:        []GeoHeatmapCell{},
		Matrix:     []MatrixHeatmapCell{},
		Timeseries: []TimeseriesHeatmapCell{},
	}

	// 1. Geo aggregation
	geoSQL := fmt.Sprintf(`
		SELECT
			multiIf(length(country) = 2, country, length(region) = 2 AND region != 'EU', region, country != '', country, region) AS eff_country,
			max(region) AS reg,
			count() AS total,
			countIf(success = 1) AS ok_cnt,
			avg(duration_ms) AS avg_ms,
			max(duration_ms) AS max_ms,
			countIf(duration_ms < 50) AS b1,
			countIf(duration_ms >= 50 AND duration_ms < 150) AS b2,
			countIf(duration_ms >= 150 AND duration_ms < 300) AS b3,
			countIf(duration_ms >= 300 AND duration_ms < 800) AS b4,
			countIf(duration_ms >= 800) AS b5,
			maxIf(error_code, success = 0 AND error_code != '') AS top_err
		FROM probe_runs
		WHERE %s
		GROUP BY eff_country
		ORDER BY total DESC
		FORMAT JSON
	`, whereSQL)
	gRaw, err := c.execQuery(ctx, geoSQL, nil)
	if err != nil {
		return nil, fmt.Errorf("clickhouse geo heatmap: %w", err)
	}
	var gParsed struct {
		Data []struct {
			Country string  `json:"eff_country"`
			Region  string  `json:"reg"`
			Total   any     `json:"total"`
			OKCnt   any     `json:"ok_cnt"`
			AvgMS   float64 `json:"avg_ms"`
			MaxMS   float64 `json:"max_ms"`
			B1      any     `json:"b1"`
			B2      any     `json:"b2"`
			B3      any     `json:"b3"`
			B4      any     `json:"b4"`
			B5      any     `json:"b5"`
			TopErr  string  `json:"top_err"`
		} `json:"data"`
	}
	if err := json.Unmarshal(gRaw, &gParsed); err != nil {
		return nil, fmt.Errorf("parse clickhouse geo heatmap: %w", err)
	}
	for _, r := range gParsed.Data {
		tot := chAnyToInt(r.Total)
		okCnt := chAnyToInt(r.OKCnt)
		out.TotalRuns += tot
		if r.Country == "" {
			continue
		}
		b := LatencyBuckets{
			LT50MS:   chAnyToInt(r.B1),
			B50_150:  chAnyToInt(r.B2),
			B150_300: chAnyToInt(r.B3),
			B300_800: chAnyToInt(r.B4),
			GT800MS:  chAnyToInt(r.B5),
		}
		out.Geo = append(out.Geo, GeoHeatmapCell{
			Country:      r.Country,
			Region:       r.Region,
			Total:        tot,
			SuccessCount: okCnt,
			FailCount:    tot - okCnt,
			SuccessRate:  calcSuccessRate(okCnt, tot),
			AvgMS:        round2(r.AvgMS),
			MaxMS:        round2(r.MaxMS),
			EstP95MS:     EstimateP95MS(b, r.AvgMS, r.MaxMS),
			Buckets:      b,
			TopError:     r.TopErr,
		})
	}

	// 2. Matrix aggregation
	matrixSQL := fmt.Sprintf(`
		SELECT
			region,
			multiIf(length(country) = 2, country, length(region) = 2 AND region != 'EU', region, country) AS eff_country,
			asn,
			max(isp) AS isp,
			target_host,
			protocol,
			count() AS total,
			countIf(success = 1) AS ok_cnt,
			avg(duration_ms) AS avg_ms,
			max(duration_ms) AS max_ms,
			countIf(duration_ms < 50) AS b1,
			countIf(duration_ms >= 50 AND duration_ms < 150) AS b2,
			countIf(duration_ms >= 150 AND duration_ms < 300) AS b3,
			countIf(duration_ms >= 300 AND duration_ms < 800) AS b4,
			countIf(duration_ms >= 800) AS b5,
			maxIf(error_code, success = 0 AND error_code != '') AS top_err,
			max(created_at) AS last_seen_ns
		FROM probe_runs
		WHERE %s
		GROUP BY region, eff_country, asn, target_host, protocol
		ORDER BY (count() - countIf(success = 1)) DESC, total DESC
		LIMIT %d
		FORMAT JSON
	`, whereSQL, q.MaxRows)
	mRaw, err := c.execQuery(ctx, matrixSQL, nil)
	if err != nil {
		return nil, fmt.Errorf("clickhouse matrix heatmap: %w", err)
	}
	var mParsed struct {
		Data []struct {
			Region     string  `json:"region"`
			Country    string  `json:"eff_country"`
			ASN        any     `json:"asn"`
			ISP        string  `json:"isp"`
			TargetHost string  `json:"target_host"`
			Protocol   string  `json:"protocol"`
			Total      any     `json:"total"`
			OKCnt      any     `json:"ok_cnt"`
			AvgMS      float64 `json:"avg_ms"`
			MaxMS      float64 `json:"max_ms"`
			B1         any     `json:"b1"`
			B2         any     `json:"b2"`
			B3         any     `json:"b3"`
			B4         any     `json:"b4"`
			B5         any     `json:"b5"`
			TopErr     string  `json:"top_err"`
			LastSeenNS any     `json:"last_seen_ns"`
		} `json:"data"`
	}
	if err := json.Unmarshal(mRaw, &mParsed); err != nil {
		return nil, fmt.Errorf("parse clickhouse matrix heatmap: %w", err)
	}
	for _, r := range mParsed.Data {
		tot := chAnyToInt(r.Total)
		okCnt := chAnyToInt(r.OKCnt)
		b := LatencyBuckets{
			LT50MS:   chAnyToInt(r.B1),
			B50_150:  chAnyToInt(r.B2),
			B150_300: chAnyToInt(r.B3),
			B300_800: chAnyToInt(r.B4),
			GT800MS:  chAnyToInt(r.B5),
		}
		var lastSeen time.Time
		if ns := chAnyToInt64(r.LastSeenNS); ns > 0 {
			lastSeen = time.Unix(0, ns).UTC()
		}
		out.Matrix = append(out.Matrix, MatrixHeatmapCell{
			Region:       r.Region,
			Country:      r.Country,
			ASN:          uint(chAnyToInt(r.ASN)),
			ISP:          r.ISP,
			TargetHost:   r.TargetHost,
			Protocol:     r.Protocol,
			Total:        tot,
			SuccessCount: okCnt,
			FailCount:    tot - okCnt,
			SuccessRate:  calcSuccessRate(okCnt, tot),
			AvgMS:        round2(r.AvgMS),
			MaxMS:        round2(r.MaxMS),
			EstP95MS:     EstimateP95MS(b, r.AvgMS, r.MaxMS),
			Buckets:      b,
			TopError:     r.TopErr,
			LastSeenAt:   lastSeen,
		})
	}

	// 3. Time-bucket aggregation
	bucketNS := q.BucketSec * int64(time.Second)
	tsSQL := fmt.Sprintf(`
		SELECT
			intDiv(created_at, %d) * %d AS bucket_ns,
			region,
			multiIf(length(country) = 2, country, length(region) = 2 AND region != 'EU', region, country) AS eff_country,
			asn,
			max(isp) AS isp,
			count() AS total,
			countIf(success = 1) AS ok_cnt,
			avg(duration_ms) AS avg_ms,
			max(duration_ms) AS max_ms,
			countIf(duration_ms < 50) AS b1,
			countIf(duration_ms >= 50 AND duration_ms < 150) AS b2,
			countIf(duration_ms >= 150 AND duration_ms < 300) AS b3,
			countIf(duration_ms >= 300 AND duration_ms < 800) AS b4,
			countIf(duration_ms >= 800) AS b5
		FROM probe_runs
		WHERE %s
		GROUP BY bucket_ns, region, eff_country, asn
		ORDER BY bucket_ns ASC, region ASC, asn ASC
		LIMIT %d
		FORMAT JSON
	`, bucketNS, bucketNS, whereSQL, q.MaxRows*4)
	tRaw, err := c.execQuery(ctx, tsSQL, nil)
	if err != nil {
		return nil, fmt.Errorf("clickhouse timeseries heatmap: %w", err)
	}
	var tParsed struct {
		Data []struct {
			BucketNS any     `json:"bucket_ns"`
			Region   string  `json:"region"`
			Country  string  `json:"eff_country"`
			ASN      any     `json:"asn"`
			ISP      string  `json:"isp"`
			Total    any     `json:"total"`
			OKCnt    any     `json:"ok_cnt"`
			AvgMS    float64 `json:"avg_ms"`
			MaxMS    float64 `json:"max_ms"`
			B1       any     `json:"b1"`
			B2       any     `json:"b2"`
			B3       any     `json:"b3"`
			B4       any     `json:"b4"`
			B5       any     `json:"b5"`
		} `json:"data"`
	}
	if err := json.Unmarshal(tRaw, &tParsed); err != nil {
		return nil, fmt.Errorf("parse clickhouse timeseries heatmap: %w", err)
	}
	for _, r := range tParsed.Data {
		tot := chAnyToInt(r.Total)
		okCnt := chAnyToInt(r.OKCnt)
		b := LatencyBuckets{
			LT50MS:   chAnyToInt(r.B1),
			B50_150:  chAnyToInt(r.B2),
			B150_300: chAnyToInt(r.B3),
			B300_800: chAnyToInt(r.B4),
			GT800MS:  chAnyToInt(r.B5),
		}
		out.Timeseries = append(out.Timeseries, TimeseriesHeatmapCell{
			BucketStart:  time.Unix(0, chAnyToInt64(r.BucketNS)).UTC(),
			Region:       r.Region,
			Country:      r.Country,
			ASN:          uint(chAnyToInt(r.ASN)),
			ISP:          r.ISP,
			Total:        tot,
			SuccessCount: okCnt,
			FailCount:    tot - okCnt,
			SuccessRate:  calcSuccessRate(okCnt, tot),
			AvgMS:        round2(r.AvgMS),
			MaxMS:        round2(r.MaxMS),
			EstP95MS:     EstimateP95MS(b, r.AvgMS, r.MaxMS),
			Buckets:      b,
		})
	}
	return out, nil
}

// PruneExpiredProbeRuns submits a ClickHouse DELETE mutation for probe_runs older than before.
func (c *ClickHouseProbeStore) PruneExpiredProbeRuns(ctx context.Context, before time.Time) error {
	q := fmt.Sprintf("ALTER TABLE probe_runs DELETE WHERE created_at < %d", before.UTC().UnixNano())
	_, err := c.execQuery(ctx, q, nil)
	return err
}

// QueryProbeSummary routes probe summary aggregation to ClickHouse in HybridStore.
func (h *HybridStore) QueryProbeSummary(ctx context.Context, since time.Time) (ProbeSummaryStats, error) {
	return h.ch.QueryProbeSummary(ctx, since)
}

// QueryProbeHeatmap routes probe heatmap aggregation to ClickHouse in HybridStore.
func (h *HybridStore) QueryProbeHeatmap(ctx context.Context, q HeatmapQuery) (*ProbeHeatmapData, error) {
	return h.ch.QueryProbeHeatmap(ctx, q)
}

// PruneExpiredData prunes expired reports in the relational store and expired probe_runs in ClickHouse.
func (h *HybridStore) PruneExpiredData(ctx context.Context, before time.Time) (PruneStats, error) {
	stats, err := h.Store.PruneExpiredData(ctx, before)
	if err != nil {
		return stats, err
	}
	if chErr := h.ch.PruneExpiredProbeRuns(ctx, before); chErr != nil {
		return stats, chErr
	}
	return stats, nil
}

func buildCHProbeHeatmapWhere(q HeatmapQuery) string {
	clauses := []string{
		fmt.Sprintf("created_at >= %d", q.Since.UnixNano()),
		fmt.Sprintf("created_at <= %d", q.Until.UnixNano()),
		fmt.Sprintf("NOT (protocol = 'pmtu' AND error_code = '%s')", pmtuUnverifiableCode),
	}
	if q.Region != "" {
		clauses = append(clauses, fmt.Sprintf("region = '%s'", escapeCHString(q.Region)))
	}
	if q.Country != "" {
		c := escapeCHString(q.Country)
		clauses = append(clauses, fmt.Sprintf("(country = '%s' OR (country = '' AND region = '%s'))", c, c))
	}
	if q.ASN > 0 {
		clauses = append(clauses, fmt.Sprintf("asn = %d", q.ASN))
	}
	if q.Target != "" {
		clauses = append(clauses, fmt.Sprintf("target_host = '%s'", escapeCHString(q.Target)))
	}
	if q.Protocol != "" {
		clauses = append(clauses, fmt.Sprintf("protocol = '%s'", escapeCHString(q.Protocol)))
	}
	return strings.Join(clauses, " AND ")
}

func chAnyToInt(v any) int {
	return int(chAnyToInt64(v))
}

func chAnyToInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}
