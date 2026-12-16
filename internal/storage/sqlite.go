package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteStore implements Store using pure-Go modernc.org/sqlite (zero CGO).
type SQLiteStore struct {
	db *sql.DB
}

// OpenSQLite opens (or creates) a SQLite database at dsn (use ":memory:" for in-memory tests)
// and applies idempotent schema migrations.
func OpenSQLite(dsn string) (*SQLiteStore, error) {
	if strings.TrimSpace(dsn) == "" {
		dsn = "vantaprobe.db"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dsn, err)
	}
	// Single writer pool avoids SQLITE_BUSY under concurrent goroutines in :memory: or WAL mode.
	db.SetMaxOpenConns(1)

	if err := migrateSQLite(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &SQLiteStore{db: db}, nil
}

func migrateSQLite(db *sql.DB) error {
	stmts := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA busy_timeout=5000;`,
		`CREATE TABLE IF NOT EXISTS agents (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			asn INTEGER NOT NULL DEFAULT 0,
			isp TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '{}',
			version TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'offline',
			connected_at INTEGER NOT NULL,
			last_seen_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS probe_runs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			asn INTEGER NOT NULL DEFAULT 0,
			isp TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL,
			protocol TEXT NOT NULL,
			success INTEGER NOT NULL,
			error_code TEXT NOT NULL DEFAULT '',
			duration_ms REAL NOT NULL,
			result_json TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_probe_runs_lookup ON probe_runs(target, created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_probe_runs_region_asn ON probe_runs(region, asn, created_at DESC);`,
		`CREATE TABLE IF NOT EXISTS diag_reports (
			report_id TEXT PRIMARY KEY,
			profile_name TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			asn INTEGER NOT NULL DEFAULT 0,
			isp TEXT NOT NULL DEFAULT '',
			client_ip_anon TEXT NOT NULL DEFAULT '',
			overall_status TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT '',
			verdict_codes_json TEXT NOT NULL DEFAULT '[]',
			report_json TEXT NOT NULL,
			diff_json TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_diag_reports_created ON diag_reports(created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_diag_reports_asn ON diag_reports(country, asn, created_at DESC);`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("sqlite migrate: %w", err)
		}
	}
	return nil
}

// Close closes the underlying SQLite database handle.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// UpsertAgent inserts or updates a probe agent record.
func (s *SQLiteStore) UpsertAgent(ctx context.Context, rec AgentRecord) error {
	tagsJSON := "{}"
	if len(rec.Tags) > 0 {
		b, err := json.Marshal(rec.Tags)
		if err != nil {
			return fmt.Errorf("marshal agent tags: %w", err)
		}
		tagsJSON = string(b)
	}
	if rec.ConnectedAt.IsZero() {
		rec.ConnectedAt = time.Now().UTC()
	}
	if rec.LastSeenAt.IsZero() {
		rec.LastSeenAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agents (id, name, region, country, asn, isp, tags_json, version, status, connected_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			region=excluded.region,
			country=excluded.country,
			asn=excluded.asn,
			isp=excluded.isp,
			tags_json=excluded.tags_json,
			version=excluded.version,
			status=excluded.status,
			last_seen_at=excluded.last_seen_at
	`, rec.ID, rec.Name, rec.Region, rec.Country, rec.ASN, rec.ISP, tagsJSON, rec.Version, rec.Status,
		rec.ConnectedAt.UTC().UnixNano(), rec.LastSeenAt.UTC().UnixNano())
	return err
}

// MarkAgentOffline marks an agent as offline and updates its last_seen_at timestamp.
func (s *SQLiteStore) MarkAgentOffline(ctx context.Context, agentID string, seenAt time.Time) error {
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET status='offline', last_seen_at=? WHERE id=?`,
		seenAt.UTC().UnixNano(), agentID)
	return err
}

// ListAgents returns all known agents ordered by status (online first) and ID.
func (s *SQLiteStore) ListAgents(ctx context.Context) ([]AgentRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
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

// SaveProbeRun persists a single agent probe result.
func (s *SQLiteStore) SaveProbeRun(ctx context.Context, rec ProbeRunRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	succ := 0
	if rec.Success {
		succ = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO probe_runs (task_id, agent_id, region, country, asn, isp, target, protocol, success, error_code, duration_ms, result_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.TaskID, rec.AgentID, rec.Region, rec.Country, rec.ASN, rec.ISP,
		rec.Target, rec.Protocol, succ, rec.ErrorCode, rec.DurationMS, rec.ResultJSON, rec.CreatedAt.UTC().UnixNano())
	return err
}

// ListProbeRuns queries recent probe runs matching the given filter.
func (s *SQLiteStore) ListProbeRuns(ctx context.Context, filter ProbeRunFilter) ([]ProbeRunRecord, error) {
	var (
		clauses []string
		args    []any
	)
	if filter.Target != "" {
		t := strings.ToLower(strings.TrimSpace(filter.Target))
		clauses = append(clauses, `(
			LOWER(target) = ?
			OR LOWER(target) LIKE ?
			OR LOWER(target) LIKE ?
			OR LOWER(target) LIKE ?
			OR LOWER(target) LIKE ?
			OR LOWER(target) LIKE ?
			OR LOWER(target) = ?
			OR LOWER(target) = ?
			OR LOWER(target) LIKE ?
		)`)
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
	}
	if filter.Protocol != "" {
		clauses = append(clauses, "protocol = ?")
		args = append(args, filter.Protocol)
	}
	if filter.Region != "" {
		clauses = append(clauses, "UPPER(region) = UPPER(?)")
		args = append(args, filter.Region)
	}
	if filter.Country != "" {
		clauses = append(clauses, "UPPER(country) = UPPER(?)")
		args = append(args, filter.Country)
	}
	if filter.ASN > 0 {
		clauses = append(clauses, "asn = ?")
		args = append(args, filter.ASN)
	}
	if !filter.Since.IsZero() {
		clauses = append(clauses, "created_at >= ?")
		args = append(args, filter.Since.UTC().UnixNano())
	}

	q := `SELECT id, task_id, agent_id, region, country, asn, isp, target, protocol, success, error_code, duration_ms, result_json, created_at FROM probe_runs`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ProbeRunRecord
	for rows.Next() {
		var (
			rec       ProbeRunRecord
			succInt   int
			createdNS int64
		)
		if err := rows.Scan(&rec.ID, &rec.TaskID, &rec.AgentID, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
			&rec.Target, &rec.Protocol, &succInt, &rec.ErrorCode, &rec.DurationMS, &rec.ResultJSON, &createdNS); err != nil {
			return nil, err
		}
		rec.Success = succInt == 1
		rec.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SaveDiagReport inserts a new diagnostic report record and rejects duplicate ReportIDs.
func (s *SQLiteStore) SaveDiagReport(ctx context.Context, rec DiagReportRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	vcJSON := "[]"
	if len(rec.VerdictCodes) > 0 {
		b, err := json.Marshal(rec.VerdictCodes)
		if err != nil {
			return fmt.Errorf("marshal verdict codes: %w", err)
		}
		vcJSON = string(b)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO diag_reports (report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, report_json, diff_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ReportID, rec.ProfileName, rec.Region, rec.Country, rec.ASN, rec.ISP,
		rec.ClientIPAnon, rec.OverallStatus, rec.Scope, vcJSON, rec.ReportJSON, rec.DiffJSON, rec.CreatedAt.UTC().UnixNano())
	if err != nil && isSQLiteUniqueErr(err) {
		return ErrReportAlreadyExists
	}
	return err
}

func isSQLiteUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "primary key constraint failed")
}

// GetDiagReport retrieves a single diagnostic report by ReportID.
func (s *SQLiteStore) GetDiagReport(ctx context.Context, reportID string) (*DiagReportRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, report_json, diff_json, created_at
		FROM diag_reports WHERE report_id = ?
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

// ListDiagReports lists recent diagnostic reports ordered newest-first.
func (s *SQLiteStore) ListDiagReports(ctx context.Context, limit int) ([]DiagReportRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, report_json, diff_json, created_at
		FROM diag_reports ORDER BY created_at DESC LIMIT ?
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

// CountRecentReportsByASNVerdict counts critical diagnostic reports matching country, ASN, and verdictCode since the given time.
func (s *SQLiteStore) CountRecentReportsByASNVerdict(ctx context.Context, country string, asn uint, verdictCode string, since time.Time) (int, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT verdict_codes_json FROM diag_reports
		WHERE UPPER(country) = UPPER(?) AND asn = ? AND created_at >= ?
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
