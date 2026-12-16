package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ClickHouseProbeStore stores high-volume time-series probe_runs in ClickHouse via its official
// HTTP interface (pure Go, zero CGO, MergeTree partitioned by day).
type ClickHouseProbeStore struct {
	baseURL string
	client  *http.Client
}

// OpenClickHouse validates connectivity and ensures the probe_runs MergeTree table exists.
func OpenClickHouse(baseURL string) (*ClickHouseProbeStore, error) {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		return nil, fmt.Errorf("clickhouse_url is required")
	}
	cs := &ClickHouseProbeStore{
		baseURL: u,
		client:  &http.Client{Timeout: 10 * time.Second},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cs.migrate(ctx); err != nil {
		return nil, err
	}
	return cs, nil
}

func (c *ClickHouseProbeStore) migrate(ctx context.Context) error {
	ddl := `CREATE TABLE IF NOT EXISTS probe_runs (
		task_id String,
		agent_id String,
		region LowCardinality(String),
		country LowCardinality(String),
		asn UInt32,
		isp String,
		target String,
		target_host String,
		target_port UInt16,
		target_path String,
		protocol LowCardinality(String),
		success UInt8,
		error_code LowCardinality(String),
		duration_ms Float64,
		result_json String,
		created_at Int64
	) ENGINE = MergeTree()
	ORDER BY (protocol, target_host, target_port, target_path, region, asn, created_at)`
	if _, err := c.execQuery(ctx, ddl, nil); err != nil {
		return err
	}

	// Idempotent column upgrades for pre-v0.4.1 ClickHouse tables.
	alterStmts := []string{
		`ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS target_host String DEFAULT ''`,
		`ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS target_port UInt16 DEFAULT 0`,
		`ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS target_path String DEFAULT '/'`,
	}
	for _, stmt := range alterStmts {
		if _, err := c.execQuery(ctx, stmt, nil); err != nil {
			return fmt.Errorf("clickhouse alter: %w", err)
		}
	}

	// Backfill legacy rows where target_host is still empty (skip mutation if no legacy rows exist).
	if hasLegacy, err := c.hasLegacyEmptyTargetHost(ctx); err == nil && hasLegacy {
		backfill := `ALTER TABLE probe_runs UPDATE
			protocol = lower(protocol),
			region = upper(region),
			country = upper(country),
			target_host = trim(BOTH '[]' FROM lower(trim(TRAILING '.' FROM if(
				position(target, '://') > 0,
				domain(target),
				if(countSubstrings(target, ':') > 1 AND NOT startsWith(target, '['), target, domain(concat('http://', target)))
			)))),
			target_port = if(
				position(target, '://') > 0,
				if(port(target) > 0, port(target), if(startsWith(lower(target), 'http://'), 80, 443)),
				if(countSubstrings(target, ':') > 1 AND NOT startsWith(target, '['),
					if(lower(protocol) = 'udp', 9000, if(lower(protocol) = 'pmtu', 33434, 443)),
					if(port(concat('http://', target)) > 0, port(concat('http://', target)), if(lower(protocol) = 'udp', 9000, if(lower(protocol) = 'pmtu', 33434, 443)))
				)
			),
			target_path = if(position(target, '://') > 0 AND path(target) != '', path(target), '/')
		WHERE target_host = '' SETTINGS mutations_sync = 1`
		if _, err := c.execQuery(ctx, backfill, nil); err != nil {
			return fmt.Errorf("clickhouse backfill: %w", err)
		}
	}
	return nil
}

func (c *ClickHouseProbeStore) hasLegacyEmptyTargetHost(ctx context.Context) (bool, error) {
	raw, err := c.execQuery(ctx, "SELECT count() AS cnt FROM probe_runs WHERE target_host = '' FORMAT JSON", nil)
	if err != nil {
		return false, err
	}
	var resp struct {
		Data []struct {
			Cnt any `json:"cnt"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Data) == 0 {
		return false, err
	}
	switch v := resp.Data[0].Cnt.(type) {
	case float64:
		return v > 0, nil
	case string:
		return v != "" && v != "0", nil
	default:
		return false, nil
	}
}

type chProbeRow struct {
	TaskID     string  `json:"task_id"`
	AgentID    string  `json:"agent_id"`
	Region     string  `json:"region"`
	Country    string  `json:"country"`
	ASN        uint    `json:"asn"`
	ISP        string  `json:"isp"`
	Target     string  `json:"target"`
	TargetHost string  `json:"target_host"`
	TargetPort int     `json:"target_port"`
	TargetPath string  `json:"target_path"`
	Protocol   string  `json:"protocol"`
	Success    uint8   `json:"success"`
	ErrorCode  string  `json:"error_code"`
	DurationMS float64 `json:"duration_ms"`
	ResultJSON string  `json:"result_json"`
	CreatedAt  int64   `json:"created_at"`
}

// SaveProbeRun inserts a single probe run row into ClickHouse using FORMAT JSONEachRow.
func (c *ClickHouseProbeStore) SaveProbeRun(ctx context.Context, rec ProbeRunRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	fillCanonicalTarget(&rec)
	var succ uint8
	if rec.Success {
		succ = 1
	}
	row := chProbeRow{
		TaskID:     rec.TaskID,
		AgentID:    rec.AgentID,
		Region:     rec.Region,
		Country:    rec.Country,
		ASN:        rec.ASN,
		ISP:        rec.ISP,
		Target:     rec.Target,
		TargetHost: rec.TargetHost,
		TargetPort: rec.TargetPort,
		TargetPath: rec.TargetPath,
		Protocol:   rec.Protocol,
		Success:    succ,
		ErrorCode:  rec.ErrorCode,
		DurationMS: rec.DurationMS,
		ResultJSON: rec.ResultJSON,
		CreatedAt:  rec.CreatedAt.UTC().UnixNano(),
	}
	body, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = c.execQuery(ctx, "INSERT INTO probe_runs FORMAT JSONEachRow", append(body, '\n'))
	return err
}

// ListProbeRuns queries recent probe runs from ClickHouse using FORMAT JSON.
func (c *ClickHouseProbeStore) ListProbeRuns(ctx context.Context, filter ProbeRunFilter) ([]ProbeRunRecord, error) {
	var clauses []string
	targetHost := NormalizeHost(filter.TargetHost)
	targetPort := filter.TargetPort
	targetPath := filter.TargetPath
	matchPath := filter.MatchPath
	if targetHost == "" && filter.Target != "" {
		h, p, pa := ParseCanonicalTarget(filter.Target, filter.Protocol)
		targetHost = h
		if strings.Contains(filter.Target, "://") {
			if targetPort == 0 {
				targetPort = p
			}
			targetPath = pa
			matchPath = true
		} else if _, _, splitErr := net.SplitHostPort(filter.Target); splitErr == nil && targetPort == 0 {
			targetPort = p
		}
	}
	if targetHost != "" {
		clauses = append(clauses, fmt.Sprintf("target_host = '%s'", escapeCHString(targetHost)))
	}
	if targetPort > 0 {
		clauses = append(clauses, fmt.Sprintf("target_port = %d", targetPort))
	}
	if matchPath {
		clauses = append(clauses, fmt.Sprintf("target_path = '%s'", escapeCHString(NormalizePath(targetPath))))
	}
	if filter.Protocol != "" {
		clauses = append(clauses, fmt.Sprintf("protocol = '%s'", escapeCHString(strings.ToLower(strings.TrimSpace(filter.Protocol)))))
	}
	if filter.Region != "" {
		clauses = append(clauses, fmt.Sprintf("region = '%s'", escapeCHString(strings.ToUpper(strings.TrimSpace(filter.Region)))))
	}
	if filter.Country != "" {
		clauses = append(clauses, fmt.Sprintf("country = '%s'", escapeCHString(strings.ToUpper(strings.TrimSpace(filter.Country)))))
	}
	if filter.ASN > 0 {
		clauses = append(clauses, fmt.Sprintf("asn = %d", filter.ASN))
	}
	if !filter.Since.IsZero() {
		clauses = append(clauses, fmt.Sprintf("created_at >= %d", filter.Since.UTC().UnixNano()))
	}

	q := "SELECT task_id, agent_id, region, country, asn, isp, target, target_host, target_port, target_path, protocol, success, error_code, duration_ms, result_json, created_at FROM probe_runs"
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d FORMAT JSON", limit)

	raw, err := c.execQuery(ctx, q, nil)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Data []chProbeRow `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse clickhouse JSON response: %w", err)
	}

	out := make([]ProbeRunRecord, 0, len(parsed.Data))
	for _, r := range parsed.Data {
		out = append(out, ProbeRunRecord{
			TaskID:     r.TaskID,
			AgentID:    r.AgentID,
			Region:     r.Region,
			Country:    r.Country,
			ASN:        r.ASN,
			ISP:        r.ISP,
			Target:     r.Target,
			TargetHost: r.TargetHost,
			TargetPort: r.TargetPort,
			TargetPath: r.TargetPath,
			Protocol:   r.Protocol,
			Success:    r.Success == 1,
			ErrorCode:  r.ErrorCode,
			DurationMS: r.DurationMS,
			ResultJSON: r.ResultJSON,
			CreatedAt:  time.Unix(0, r.CreatedAt).UTC(),
		})
	}
	return out, nil
}

func (c *ClickHouseProbeStore) execQuery(ctx context.Context, query string, body []byte) ([]byte, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("query", query)
	u.RawQuery = q.Encode()

	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), reader)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("clickhouse HTTP error: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("clickhouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return respBytes, nil
}

func escapeCHString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

// HybridStore combines a relational metadata store (PostgreSQL or SQLite) for agents/reports
// with ClickHouse for high-volume probe_runs time-series storage.
type HybridStore struct {
	Store
	ch *ClickHouseProbeStore
}

// NewHybridStore wraps metaStore and routes probe_runs operations to ClickHouse.
func NewHybridStore(metaStore Store, ch *ClickHouseProbeStore) *HybridStore {
	return &HybridStore{Store: metaStore, ch: ch}
}

// SaveProbeRun writes probe telemetry to ClickHouse.
func (h *HybridStore) SaveProbeRun(ctx context.Context, rec ProbeRunRecord) error {
	return h.ch.SaveProbeRun(ctx, rec)
}

// ListProbeRuns queries probe telemetry from ClickHouse.
func (h *HybridStore) ListProbeRuns(ctx context.Context, filter ProbeRunFilter) ([]ProbeRunRecord, error) {
	return h.ch.ListProbeRuns(ctx, filter)
}
