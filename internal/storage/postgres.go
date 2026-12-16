package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// PostgresStore implements Store backed by PostgreSQL using pure-Go pgx/v5/stdlib.
type PostgresStore struct {
	db *sql.DB
}

// OpenPostgres connects to PostgreSQL using dsn and runs idempotent schema migrations.
func OpenPostgres(dsn string) (*PostgresStore, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("postgres storage_dsn is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if err := migratePostgres(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &PostgresStore{db: db}, nil
}

func migratePostgres(ctx context.Context, db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS agents (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			asn BIGINT NOT NULL DEFAULT 0,
			isp TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '{}',
			version TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'offline',
			connected_at BIGINT NOT NULL,
			last_seen_at BIGINT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS probe_runs (
			id BIGSERIAL PRIMARY KEY,
			task_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			asn BIGINT NOT NULL DEFAULT 0,
			isp TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL,
			protocol TEXT NOT NULL,
			success BOOLEAN NOT NULL,
			error_code TEXT NOT NULL DEFAULT '',
			duration_ms DOUBLE PRECISION NOT NULL,
			result_json TEXT NOT NULL,
			created_at BIGINT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_pg_probe_runs_lookup ON probe_runs(target, created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_pg_probe_runs_region_asn ON probe_runs(region, asn, created_at DESC);`,
		`CREATE TABLE IF NOT EXISTS diag_reports (
			report_id TEXT PRIMARY KEY,
			profile_name TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			asn BIGINT NOT NULL DEFAULT 0,
			isp TEXT NOT NULL DEFAULT '',
			client_ip_anon TEXT NOT NULL DEFAULT '',
			overall_status TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT '',
			verdict_codes_json TEXT NOT NULL DEFAULT '[]',
			report_json TEXT NOT NULL,
			diff_json TEXT NOT NULL DEFAULT '',
			created_at BIGINT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_pg_diag_reports_created ON diag_reports(created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_pg_diag_reports_asn ON diag_reports(country, asn, created_at DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("postgres migrate: %w", err)
		}
	}
	return nil
}

// Close closes the PostgreSQL connection pool.
func (p *PostgresStore) Close() error {
	if p == nil || p.db == nil {
		return nil
	}
	return p.db.Close()
}

// UpsertAgent inserts or updates an agent record.
func (p *PostgresStore) UpsertAgent(ctx context.Context, rec AgentRecord) error {
	tagsJSON := "{}"
	if len(rec.Tags) > 0 {
		b, err := json.Marshal(rec.Tags)
		if err != nil {
			return err
		}
		tagsJSON = string(b)
	}
	if rec.ConnectedAt.IsZero() {
		rec.ConnectedAt = time.Now().UTC()
	}
	if rec.LastSeenAt.IsZero() {
		rec.LastSeenAt = time.Now().UTC()
	}
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO agents (id, name, region, country, asn, isp, tags_json, version, status, connected_at, last_seen_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (id) DO UPDATE SET
			name=EXCLUDED.name,
			region=EXCLUDED.region,
			country=EXCLUDED.country,
			asn=EXCLUDED.asn,
			isp=EXCLUDED.isp,
			tags_json=EXCLUDED.tags_json,
			version=EXCLUDED.version,
			status=EXCLUDED.status,
			last_seen_at=EXCLUDED.last_seen_at
	`, rec.ID, rec.Name, rec.Region, rec.Country, rec.ASN, rec.ISP, tagsJSON, rec.Version, rec.Status,
		rec.ConnectedAt.UTC().UnixNano(), rec.LastSeenAt.UTC().UnixNano())
	return err
}

// MarkAgentOffline marks an agent offline.
func (p *PostgresStore) MarkAgentOffline(ctx context.Context, agentID string, seenAt time.Time) error {
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	_, err := p.db.ExecContext(ctx, `UPDATE agents SET status='offline', last_seen_at=$1 WHERE id=$2`,
		seenAt.UTC().UnixNano(), agentID)
	return err
}

// ListAgents returns all agents ordered online-first.
func (p *PostgresStore) ListAgents(ctx context.Context) ([]AgentRecord, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, name, region, country, asn, isp, tags_json, version, status, connected_at, last_seen_at
		FROM agents ORDER BY CASE WHEN status='online' THEN 0 ELSE 1 END, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AgentRecord
	for rows.Next() {
		var (
			rec        AgentRecord
			tagsJSON   string
			connNS     int64
			lastSeenNS int64
		)
		if err := rows.Scan(&rec.ID, &rec.Name, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
			&tagsJSON, &rec.Version, &rec.Status, &connNS, &lastSeenNS); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsJSON), &rec.Tags)
		rec.ConnectedAt = time.Unix(0, connNS).UTC()
		rec.LastSeenAt = time.Unix(0, lastSeenNS).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SaveProbeRun inserts a probe execution record.
func (p *PostgresStore) SaveProbeRun(ctx context.Context, rec ProbeRunRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO probe_runs (task_id, agent_id, region, country, asn, isp, target, protocol, success, error_code, duration_ms, result_json, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	`, rec.TaskID, rec.AgentID, rec.Region, rec.Country, rec.ASN, rec.ISP,
		rec.Target, rec.Protocol, rec.Success, rec.ErrorCode, rec.DurationMS, rec.ResultJSON, rec.CreatedAt.UTC().UnixNano())
	return err
}

// ListProbeRuns filters recent probe runs.
func (p *PostgresStore) ListProbeRuns(ctx context.Context, filter ProbeRunFilter) ([]ProbeRunRecord, error) {
	var (
		clauses []string
		args    []any
		idx     = 1
	)
	if filter.Target != "" {
		t := strings.ToLower(strings.TrimSpace(filter.Target))
		clauses = append(clauses, fmt.Sprintf(`(
			LOWER(target) = $%d
			OR LOWER(target) LIKE $%d
			OR LOWER(target) LIKE $%d
			OR LOWER(target) LIKE $%d
			OR LOWER(target) LIKE $%d
			OR LOWER(target) LIKE $%d
			OR LOWER(target) = $%d
			OR LOWER(target) = $%d
			OR LOWER(target) LIKE $%d
		)`, idx, idx+1, idx+2, idx+3, idx+4, idx+5, idx+6, idx+7, idx+8))
		args = append(args,
			t,
			t+":%",
			"http://"+t+"/%",
			"https://"+t+"/%",
			"http://"+t+":%",
			"https://"+t+":%",
			"http://"+t,
			"https://"+t,
			"["+t+"]%",
		)
		idx += 9
	}
	if filter.Protocol != "" {
		clauses = append(clauses, fmt.Sprintf("protocol = $%d", idx))
		args = append(args, filter.Protocol)
		idx++
	}
	if filter.Region != "" {
		clauses = append(clauses, fmt.Sprintf("UPPER(region) = UPPER($%d)", idx))
		args = append(args, filter.Region)
		idx++
	}
	if filter.Country != "" {
		clauses = append(clauses, fmt.Sprintf("UPPER(country) = UPPER($%d)", idx))
		args = append(args, filter.Country)
		idx++
	}
	if filter.ASN > 0 {
		clauses = append(clauses, fmt.Sprintf("asn = $%d", idx))
		args = append(args, filter.ASN)
		idx++
	}
	if !filter.Since.IsZero() {
		clauses = append(clauses, fmt.Sprintf("created_at >= $%d", idx))
		args = append(args, filter.Since.UTC().UnixNano())
		idx++
	}

	q := `SELECT id, task_id, agent_id, region, country, asn, isp, target, protocol, success, error_code, duration_ms, result_json, created_at FROM probe_runs`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ProbeRunRecord
	for rows.Next() {
		var (
			rec       ProbeRunRecord
			createdNS int64
		)
		if err := rows.Scan(&rec.ID, &rec.TaskID, &rec.AgentID, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
			&rec.Target, &rec.Protocol, &rec.Success, &rec.ErrorCode, &rec.DurationMS, &rec.ResultJSON, &createdNS); err != nil {
			return nil, err
		}
		rec.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SaveDiagReport persists a new diagnostic report record and rejects duplicate ReportIDs.
func (p *PostgresStore) SaveDiagReport(ctx context.Context, rec DiagReportRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	vcJSON := "[]"
	if len(rec.VerdictCodes) > 0 {
		b, err := json.Marshal(rec.VerdictCodes)
		if err != nil {
			return err
		}
		vcJSON = string(b)
	}
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO diag_reports (report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, report_json, diff_json, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	`, rec.ReportID, rec.ProfileName, rec.Region, rec.Country, rec.ASN, rec.ISP,
		rec.ClientIPAnon, rec.OverallStatus, rec.Scope, vcJSON, rec.ReportJSON, rec.DiffJSON, rec.CreatedAt.UTC().UnixNano())
	if err != nil && isPostgresUniqueErr(err) {
		return ErrReportAlreadyExists
	}
	return err
}

func isPostgresUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "23505") || strings.Contains(msg, "duplicate key")
}

// GetDiagReport fetches a single report by ID.
func (p *PostgresStore) GetDiagReport(ctx context.Context, reportID string) (*DiagReportRecord, error) {
	row := p.db.QueryRowContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, report_json, diff_json, created_at
		FROM diag_reports WHERE report_id = $1
	`, reportID)

	var (
		rec       DiagReportRecord
		vcJSON    string
		createdNS int64
	)
	if err := row.Scan(&rec.ReportID, &rec.ProfileName, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
		&rec.ClientIPAnon, &rec.OverallStatus, &rec.Scope, &vcJSON, &rec.ReportJSON, &rec.DiffJSON, &createdNS); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(vcJSON), &rec.VerdictCodes)
	rec.CreatedAt = time.Unix(0, createdNS).UTC()
	return &rec, nil
}

// ListDiagReports lists recent reports newest-first.
func (p *PostgresStore) ListDiagReports(ctx context.Context, limit int) ([]DiagReportRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := p.db.QueryContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, report_json, diff_json, created_at
		FROM diag_reports ORDER BY created_at DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiagReportRecord
	for rows.Next() {
		var (
			rec       DiagReportRecord
			vcJSON    string
			createdNS int64
		)
		if err := rows.Scan(&rec.ReportID, &rec.ProfileName, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
			&rec.ClientIPAnon, &rec.OverallStatus, &rec.Scope, &vcJSON, &rec.ReportJSON, &rec.DiffJSON, &createdNS); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(vcJSON), &rec.VerdictCodes)
		rec.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// CountRecentReportsByASNVerdict counts critical reports matching country, ASN, and verdictCode.
func (p *PostgresStore) CountRecentReportsByASNVerdict(ctx context.Context, country string, asn uint, verdictCode string, since time.Time) (int, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT verdict_codes_json FROM diag_reports
		WHERE UPPER(country) = UPPER($1) AND asn = $2 AND created_at >= $3
	`, country, asn, since.UTC().UnixNano())
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var vcJSON string
		if err := rows.Scan(&vcJSON); err != nil {
			return 0, err
		}
		var codes []string
		if err := json.Unmarshal([]byte(vcJSON), &codes); err == nil {
			for _, c := range codes {
				if c == verdictCode {
					count++
					break
				}
			}
		}
	}
	return count, rows.Err()
}
