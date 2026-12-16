package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// QueryProbeSummary computes windowed probe success statistics directly in PostgreSQL.
func (s *PostgresStore) QueryProbeSummary(ctx context.Context, since time.Time) (ProbeSummaryStats, error) {
	var (
		total   int
		success int
		avgMS   float64
	)
	row := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*) AS total,
			COALESCE(SUM(CASE WHEN success THEN 1 ELSE 0 END), 0) AS ok_cnt,
			COALESCE(AVG(duration_ms), 0) AS avg_ms
		FROM probe_runs
		WHERE created_at >= $1
		  AND NOT (protocol = 'pmtu' AND error_code = $2)
	`, since.UTC().UnixNano(), pmtuUnverifiableCode)
	if err := row.Scan(&total, &success, &avgMS); err != nil {
		return ProbeSummaryStats{}, err
	}
	return ProbeSummaryStats{
		Total:       total,
		Success:     success,
		SuccessRate: calcSuccessRate(success, total),
		AvgMS:       round2(avgMS),
	}, nil
}

// QueryProbeHeatmap executes SQL-pushed geo, matrix, and time-bucket aggregations over probe_runs in PostgreSQL.
func (s *PostgresStore) QueryProbeHeatmap(ctx context.Context, q HeatmapQuery) (*ProbeHeatmapData, error) {
	q = q.Normalize(time.Now().UTC())
	whereSQL, baseArgs, nextArg := buildPGProbeHeatmapWhere(q)

	out := &ProbeHeatmapData{
		Geo:        []GeoHeatmapCell{},
		Matrix:     []MatrixHeatmapCell{},
		Timeseries: []TimeseriesHeatmapCell{},
	}

	// 1. Geo aggregation
	geoQuery := `
		SELECT
			CASE
				WHEN length(country) = 2 THEN country
				WHEN length(region) = 2 AND region != 'EU' THEN region
				WHEN country != '' THEN country
				ELSE region
			END AS eff_country,
			MAX(region) AS reg,
			COUNT(*) AS total,
			SUM(CASE WHEN success THEN 1 ELSE 0 END) AS ok_cnt,
			COALESCE(AVG(duration_ms), 0) AS avg_ms,
			COALESCE(MAX(duration_ms), 0) AS max_ms,
			SUM(CASE WHEN duration_ms < 50 THEN 1 ELSE 0 END) AS b1,
			SUM(CASE WHEN duration_ms >= 50 AND duration_ms < 150 THEN 1 ELSE 0 END) AS b2,
			SUM(CASE WHEN duration_ms >= 150 AND duration_ms < 300 THEN 1 ELSE 0 END) AS b3,
			SUM(CASE WHEN duration_ms >= 300 AND duration_ms < 800 THEN 1 ELSE 0 END) AS b4,
			SUM(CASE WHEN duration_ms >= 800 THEN 1 ELSE 0 END) AS b5,
			COALESCE(MAX(CASE WHEN NOT success AND error_code != '' THEN error_code ELSE '' END), '') AS top_err
		FROM probe_runs
		WHERE ` + whereSQL + `
		GROUP BY eff_country
		ORDER BY total DESC
	`
	gRows, err := s.db.QueryContext(ctx, geoQuery, baseArgs...)
	if err != nil {
		return nil, fmt.Errorf("postgres geo heatmap: %w", err)
	}
	defer gRows.Close()
	for gRows.Next() {
		var c GeoHeatmapCell
		if err := gRows.Scan(&c.Country, &c.Region, &c.Total, &c.SuccessCount, &c.AvgMS, &c.MaxMS,
			&c.Buckets.LT50MS, &c.Buckets.B50_150, &c.Buckets.B150_300, &c.Buckets.B300_800, &c.Buckets.GT800MS, &c.TopError); err != nil {
			return nil, err
		}
		out.TotalRuns += c.Total
		if c.Country == "" {
			continue
		}
		c.FailCount = c.Total - c.SuccessCount
		c.SuccessRate = calcSuccessRate(c.SuccessCount, c.Total)
		c.AvgMS = round2(c.AvgMS)
		c.MaxMS = round2(c.MaxMS)
		c.EstP95MS = EstimateP95MS(c.Buckets, c.AvgMS, c.MaxMS)
		out.Geo = append(out.Geo, c)
	}
	if err := gRows.Err(); err != nil {
		return nil, err
	}

	// 2. Matrix aggregation
	matrixArgs := append(slices.Clone(baseArgs), q.MaxRows)
	matrixQuery := fmt.Sprintf(`
		SELECT
			region,
			CASE
				WHEN length(country) = 2 THEN country
				WHEN length(region) = 2 AND region != 'EU' THEN region
				ELSE country
			END AS eff_country,
			asn,
			MAX(isp) AS isp,
			target_host,
			protocol,
			COUNT(*) AS total,
			SUM(CASE WHEN success THEN 1 ELSE 0 END) AS ok_cnt,
			COALESCE(AVG(duration_ms), 0) AS avg_ms,
			COALESCE(MAX(duration_ms), 0) AS max_ms,
			SUM(CASE WHEN duration_ms < 50 THEN 1 ELSE 0 END) AS b1,
			SUM(CASE WHEN duration_ms >= 50 AND duration_ms < 150 THEN 1 ELSE 0 END) AS b2,
			SUM(CASE WHEN duration_ms >= 150 AND duration_ms < 300 THEN 1 ELSE 0 END) AS b3,
			SUM(CASE WHEN duration_ms >= 300 AND duration_ms < 800 THEN 1 ELSE 0 END) AS b4,
			SUM(CASE WHEN duration_ms >= 800 THEN 1 ELSE 0 END) AS b5,
			COALESCE(MAX(CASE WHEN NOT success AND error_code != '' THEN error_code ELSE '' END), '') AS top_err,
			COALESCE(MAX(created_at), 0) AS last_seen_ns
		FROM probe_runs
		WHERE %s
		GROUP BY region, eff_country, asn, target_host, protocol
		ORDER BY (COUNT(*) - SUM(CASE WHEN success THEN 1 ELSE 0 END)) DESC, total DESC
		LIMIT $%d
	`, whereSQL, nextArg)
	mRows, err := s.db.QueryContext(ctx, matrixQuery, matrixArgs...)
	if err != nil {
		return nil, fmt.Errorf("postgres matrix heatmap: %w", err)
	}
	defer mRows.Close()
	for mRows.Next() {
		var (
			c          MatrixHeatmapCell
			lastSeenNS int64
		)
		if err := mRows.Scan(&c.Region, &c.Country, &c.ASN, &c.ISP, &c.TargetHost, &c.Protocol,
			&c.Total, &c.SuccessCount, &c.AvgMS, &c.MaxMS,
			&c.Buckets.LT50MS, &c.Buckets.B50_150, &c.Buckets.B150_300, &c.Buckets.B300_800, &c.Buckets.GT800MS, &c.TopError, &lastSeenNS); err != nil {
			return nil, err
		}
		if lastSeenNS > 0 {
			c.LastSeenAt = time.Unix(0, lastSeenNS).UTC()
		}
		c.FailCount = c.Total - c.SuccessCount
		c.SuccessRate = calcSuccessRate(c.SuccessCount, c.Total)
		c.AvgMS = round2(c.AvgMS)
		c.MaxMS = round2(c.MaxMS)
		c.EstP95MS = EstimateP95MS(c.Buckets, c.AvgMS, c.MaxMS)
		out.Matrix = append(out.Matrix, c)
	}
	if err := mRows.Err(); err != nil {
		return nil, err
	}

	// 3. Time-bucket aggregation
	bucketNS := q.BucketSec * int64(time.Second)
	tsArgs := append(slices.Clone(baseArgs), bucketNS, q.MaxRows*4)
	tsQuery := fmt.Sprintf(`
		SELECT
			(created_at / $%d) * $%d AS bucket_ns,
			region,
			CASE
				WHEN length(country) = 2 THEN country
				WHEN length(region) = 2 AND region != 'EU' THEN region
				ELSE country
			END AS eff_country,
			asn,
			MAX(isp) AS isp,
			COUNT(*) AS total,
			SUM(CASE WHEN success THEN 1 ELSE 0 END) AS ok_cnt,
			COALESCE(AVG(duration_ms), 0) AS avg_ms,
			COALESCE(MAX(duration_ms), 0) AS max_ms,
			SUM(CASE WHEN duration_ms < 50 THEN 1 ELSE 0 END) AS b1,
			SUM(CASE WHEN duration_ms >= 50 AND duration_ms < 150 THEN 1 ELSE 0 END) AS b2,
			SUM(CASE WHEN duration_ms >= 150 AND duration_ms < 300 THEN 1 ELSE 0 END) AS b3,
			SUM(CASE WHEN duration_ms >= 300 AND duration_ms < 800 THEN 1 ELSE 0 END) AS b4,
			SUM(CASE WHEN duration_ms >= 800 THEN 1 ELSE 0 END) AS b5
		FROM probe_runs
		WHERE %s
		GROUP BY bucket_ns, region, eff_country, asn
		ORDER BY bucket_ns ASC, region ASC, asn ASC
		LIMIT $%d
	`, nextArg, nextArg, whereSQL, nextArg+1)
	tRows, err := s.db.QueryContext(ctx, tsQuery, tsArgs...)
	if err != nil {
		return nil, fmt.Errorf("postgres timeseries heatmap: %w", err)
	}
	defer tRows.Close()
	for tRows.Next() {
		var (
			c   TimeseriesHeatmapCell
			bNS int64
		)
		if err := tRows.Scan(&bNS, &c.Region, &c.Country, &c.ASN, &c.ISP,
			&c.Total, &c.SuccessCount, &c.AvgMS, &c.MaxMS,
			&c.Buckets.LT50MS, &c.Buckets.B50_150, &c.Buckets.B150_300, &c.Buckets.B300_800, &c.Buckets.GT800MS); err != nil {
			return nil, err
		}
		c.BucketStart = time.Unix(0, bNS).UTC()
		c.FailCount = c.Total - c.SuccessCount
		c.SuccessRate = calcSuccessRate(c.SuccessCount, c.Total)
		c.AvgMS = round2(c.AvgMS)
		c.MaxMS = round2(c.MaxMS)
		c.EstP95MS = EstimateP95MS(c.Buckets, c.AvgMS, c.MaxMS)
		out.Timeseries = append(out.Timeseries, c)
	}
	return out, tRows.Err()
}

// QueryReportHeatmap aggregates player diagnostic reports from PostgreSQL without reading report_json blobs.
func (s *PostgresStore) QueryReportHeatmap(ctx context.Context, q HeatmapQuery) (*ReportHeatmapData, error) {
	q = q.Normalize(time.Now().UTC())
	clauses := []string{"created_at >= $1", "created_at <= $2"}
	args := []any{q.Since.UnixNano(), q.Until.UnixNano()}
	idx := 3
	if q.Region != "" {
		clauses = append(clauses, fmt.Sprintf("region = $%d", idx))
		args = append(args, q.Region)
		idx++
	}
	if q.Country != "" {
		clauses = append(clauses, fmt.Sprintf("(country = $%d OR (country = '' AND region = $%d))", idx, idx))
		args = append(args, q.Country)
		idx++
	}
	if q.ASN > 0 {
		clauses = append(clauses, fmt.Sprintf("asn = $%d", idx))
		args = append(args, q.ASN)
		idx++
	}

	query := `
		SELECT region, country, asn, isp, overall_status, scope, verdict_codes_json, created_at
		FROM diag_reports
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY created_at DESC
		LIMIT 5000
	`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres report heatmap: %w", err)
	}
	defer rows.Close()

	var slim []reportRowSlim
	for rows.Next() {
		var (
			r         reportRowSlim
			vcJSON    string
			createdNS int64
		)
		if err := rows.Scan(&r.Region, &r.Country, &r.ASN, &r.ISP, &r.OverallStatus, &r.Scope, &vcJSON, &createdNS); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(vcJSON), &r.VerdictCodes)
		r.CreatedAt = time.Unix(0, createdNS).UTC()
		slim = append(slim, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return aggregateReportHeatmap(slim, q), nil
}

// PruneExpiredData removes expired probe_runs and diag_reports from PostgreSQL.
func (s *PostgresStore) PruneExpiredData(ctx context.Context, before time.Time) (PruneStats, error) {
	cutoff := before.UTC().UnixNano()
	var stats PruneStats
	res1, err := s.db.ExecContext(ctx, `DELETE FROM probe_runs WHERE created_at < $1`, cutoff)
	if err != nil {
		return stats, fmt.Errorf("postgres prune probe_runs: %w", err)
	}
	stats.ProbeRunsDeleted, _ = res1.RowsAffected()

	res2, err := s.db.ExecContext(ctx, `DELETE FROM diag_reports WHERE created_at < $1`, cutoff)
	if err != nil {
		return stats, fmt.Errorf("postgres prune diag_reports: %w", err)
	}
	stats.DiagReportsDeleted, _ = res2.RowsAffected()
	return stats, nil
}

func buildPGProbeHeatmapWhere(q HeatmapQuery) (string, []any, int) {
	clauses := []string{
		"created_at >= $1",
		"created_at <= $2",
		"NOT (protocol = 'pmtu' AND error_code = $3)",
	}
	args := []any{q.Since.UnixNano(), q.Until.UnixNano(), pmtuUnverifiableCode}
	idx := 4
	if q.Region != "" {
		clauses = append(clauses, fmt.Sprintf("region = $%d", idx))
		args = append(args, q.Region)
		idx++
	}
	if q.Country != "" {
		clauses = append(clauses, fmt.Sprintf("(country = $%d OR (country = '' AND region = $%d))", idx, idx))
		args = append(args, q.Country)
		idx++
	}
	if q.ASN > 0 {
		clauses = append(clauses, fmt.Sprintf("asn = $%d", idx))
		args = append(args, q.ASN)
		idx++
	}
	if q.Target != "" {
		clauses = append(clauses, fmt.Sprintf("target_host = $%d", idx))
		args = append(args, q.Target)
		idx++
	}
	if q.Protocol != "" {
		clauses = append(clauses, fmt.Sprintf("protocol = $%d", idx))
		args = append(args, q.Protocol)
		idx++
	}
	return strings.Join(clauses, " AND "), args, idx
}
