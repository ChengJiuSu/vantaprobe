package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteStore implements Store using pure-Go modernc.org/sqlite (zero CGO).
// File-backed databases use separate WAL writer (1 conn) and reader (4 conns) pools
// so analytics/heatmap queries never block probe ingestion or agent heartbeats.
type SQLiteStore struct {
	db     *sql.DB
	readDB *sql.DB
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

	readDB := db
	lowerDSN := strings.ToLower(strings.TrimSpace(dsn))
	isMemory := lowerDSN == ":memory:" || strings.Contains(lowerDSN, "mode=memory") || strings.HasPrefix(lowerDSN, "file::memory:")
	if !isMemory {
		rdb, rErr := sql.Open("sqlite", dsn)
		if rErr == nil {
			rdb.SetMaxOpenConns(4)
			rdb.SetMaxIdleConns(4)
			_, _ = rdb.Exec(`PRAGMA query_only=ON;`)
			_, _ = rdb.Exec(`PRAGMA busy_timeout=5000;`)
			readDB = rdb
		}
	}

	return &SQLiteStore{db: db, readDB: readDB}, nil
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
			target_host TEXT NOT NULL DEFAULT '',
			target_port INTEGER NOT NULL DEFAULT 0,
			target_path TEXT NOT NULL DEFAULT '/',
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
			share_token TEXT NOT NULL DEFAULT '',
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
	// Idempotent column upgrades for pre-v0.4.1 SQLite databases.
	alterStmts := []string{
		`ALTER TABLE probe_runs ADD COLUMN target_host TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE probe_runs ADD COLUMN target_port INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE probe_runs ADD COLUMN target_path TEXT NOT NULL DEFAULT '/'`,
		`ALTER TABLE diag_reports ADD COLUMN share_token TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alterStmts {
		if _, err := db.Exec(stmt); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("sqlite alter: %w", err)
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_probe_runs_canonical ON probe_runs(protocol, target_host, target_port, target_path, created_at DESC)`); err != nil {
		return fmt.Errorf("sqlite canonical index: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_probe_runs_canonical_asn ON probe_runs(protocol, target_host, target_port, target_path, asn, created_at DESC)`); err != nil {
		return fmt.Errorf("sqlite canonical asn index: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_probe_runs_analytics ON probe_runs(created_at DESC, protocol, target_host, region, country, asn, success, duration_ms, error_code)`); err != nil {
		return fmt.Errorf("sqlite analytics covering index: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_diag_reports_share_token ON diag_reports(share_token)`); err != nil {
		return fmt.Errorf("sqlite share_token index: %w", err)
	}
	if err := backfillSQLiteCanonicalTargets(db); err != nil {
		return err
	}
	// Normalize mixed-case legacy rows that may already have target_host populated so index-seek equality matches all rows.
	if _, err := db.Exec(`UPDATE probe_runs SET protocol = LOWER(protocol), region = UPPER(region), country = UPPER(country) WHERE protocol != LOWER(protocol) OR region != UPPER(region) OR country != UPPER(country)`); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE diag_reports SET region = UPPER(region), country = UPPER(country) WHERE region != UPPER(region) OR country != UPPER(country)`); err != nil {
		return err
	}
	return nil
}

func backfillSQLiteCanonicalTargets(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, target, protocol, region, country FROM probe_runs WHERE target_host = ''`)
	if err != nil {
		return err
	}
	type pendingRow struct {
		id       int64
		target   string
		protocol string
		region   string
		country  string
	}
	var pending []pendingRow
	for rows.Next() {
		var r pendingRow
		if err := rows.Scan(&r.id, &r.target, &r.protocol, &r.region, &r.country); err != nil {
			_ = rows.Close()
			return err
		}
		pending = append(pending, r)
	}
	_ = rows.Close()
	for _, r := range pending {
		proto := strings.ToLower(strings.TrimSpace(r.protocol))
		reg := strings.ToUpper(strings.TrimSpace(r.region))
		ctry := strings.ToUpper(strings.TrimSpace(r.country))
		h, p, pa := ParseCanonicalTarget(r.target, proto)
		if h == "" {
			h = "__unknown__"
		}
		if _, err := db.Exec(`UPDATE probe_runs SET protocol=?, region=?, country=?, target_host=?, target_port=?, target_path=? WHERE id=?`,
			proto, reg, ctry, h, p, pa, r.id); err != nil {
			return err
		}
	}
	// Normalize mixed-case legacy rows that may already have target_host populated so index-seek equality matches all rows.
	if _, err := db.Exec(`UPDATE probe_runs SET protocol = LOWER(protocol), region = UPPER(region), country = UPPER(country) WHERE protocol != LOWER(protocol) OR region != UPPER(region) OR country != UPPER(country)`); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE diag_reports SET region = UPPER(region), country = UPPER(country) WHERE region != UPPER(region) OR country != UPPER(country)`); err != nil {
		return err
	}
	return nil
}

// Close closes the underlying SQLite database handles.
func (s *SQLiteStore) Close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	if s.readDB != nil && s.readDB != s.db {
		if err := s.readDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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
	rows, err := s.readDB.QueryContext(ctx, `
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

// SaveProbeRun persists a single agent probe result with canonicalized endpoint columns.
func (s *SQLiteStore) SaveProbeRun(ctx context.Context, rec ProbeRunRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	fillCanonicalTarget(&rec)
	succ := 0
	if rec.Success {
		succ = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO probe_runs (task_id, agent_id, region, country, asn, isp, target, target_host, target_port, target_path, protocol, success, error_code, duration_ms, result_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.TaskID, rec.AgentID, rec.Region, rec.Country, rec.ASN, rec.ISP,
		rec.Target, rec.TargetHost, rec.TargetPort, rec.TargetPath, rec.Protocol, succ, rec.ErrorCode, rec.DurationMS, rec.ResultJSON, rec.CreatedAt.UTC().UnixNano())
	return err
}

// ListProbeRuns queries recent probe runs matching canonical host/port/path/protocol filters in SQL before LIMIT.
func (s *SQLiteStore) ListProbeRuns(ctx context.Context, filter ProbeRunFilter) ([]ProbeRunRecord, error) {
	var (
		clauses []string
		args    []any
	)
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
		clauses = append(clauses, "target_host = ?")
		args = append(args, targetHost)
	}
	if targetPort > 0 {
		clauses = append(clauses, "target_port = ?")
		args = append(args, targetPort)
	}
	if matchPath {
		clauses = append(clauses, "target_path = ?")
		args = append(args, NormalizePath(targetPath))
	}
	if filter.Protocol != "" {
		clauses = append(clauses, "protocol = ?")
		args = append(args, strings.ToLower(strings.TrimSpace(filter.Protocol)))
	}
	if filter.Region != "" {
		clauses = append(clauses, "region = ?")
		args = append(args, strings.ToUpper(strings.TrimSpace(filter.Region)))
	}
	if filter.Country != "" {
		clauses = append(clauses, "country = ?")
		args = append(args, strings.ToUpper(strings.TrimSpace(filter.Country)))
	}
	if filter.ASN > 0 {
		clauses = append(clauses, "asn = ?")
		args = append(args, filter.ASN)
	}
	if !filter.Since.IsZero() {
		clauses = append(clauses, "created_at >= ?")
		args = append(args, filter.Since.UTC().UnixNano())
	}

	q := `SELECT id, task_id, agent_id, region, country, asn, isp, target, target_host, target_port, target_path, protocol, success, error_code, duration_ms, result_json, created_at FROM probe_runs`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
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
			&rec.Target, &rec.TargetHost, &rec.TargetPort, &rec.TargetPath, &rec.Protocol, &succInt, &rec.ErrorCode, &rec.DurationMS, &rec.ResultJSON, &createdNS); err != nil {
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
	rec.Region = strings.ToUpper(strings.TrimSpace(rec.Region))
	rec.Country = strings.ToUpper(strings.TrimSpace(rec.Country))
	vcJSON := "[]"
	if len(rec.VerdictCodes) > 0 {
		b, err := json.Marshal(rec.VerdictCodes)
		if err != nil {
			return fmt.Errorf("marshal verdict codes: %w", err)
		}
		vcJSON = string(b)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO diag_reports (report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, share_token, report_json, diff_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ReportID, rec.ProfileName, rec.Region, rec.Country, rec.ASN, rec.ISP,
		rec.ClientIPAnon, rec.OverallStatus, rec.Scope, vcJSON, rec.ShareToken, rec.ReportJSON, rec.DiffJSON, rec.CreatedAt.UTC().UnixNano())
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
	row := s.readDB.QueryRowContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, share_token, report_json, diff_json, created_at
		FROM diag_reports WHERE report_id = ?
	`, reportID)

	var (
		rec       DiagReportRecord
		vcJSON    string
		createdNS int64
	)
	if err := row.Scan(&rec.ReportID, &rec.ProfileName, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
		&rec.ClientIPAnon, &rec.OverallStatus, &rec.Scope, &vcJSON, &rec.ShareToken, &rec.ReportJSON, &rec.DiffJSON, &createdNS); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(vcJSON), &rec.VerdictCodes)
	rec.CreatedAt = time.Unix(0, createdNS).UTC()
	return &rec, nil
}

// GetDiagReportByShareToken retrieves a single diagnostic report by its unguessable read-only share token.
func (s *SQLiteStore) GetDiagReportByShareToken(ctx context.Context, shareToken string) (*DiagReportRecord, error) {
	tok := strings.TrimSpace(shareToken)
	if tok == "" {
		return nil, nil
	}
	row := s.readDB.QueryRowContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, share_token, report_json, diff_json, created_at
		FROM diag_reports WHERE share_token = ?
	`, tok)

	var (
		rec       DiagReportRecord
		vcJSON    string
		createdNS int64
	)
	if err := row.Scan(&rec.ReportID, &rec.ProfileName, &rec.Region, &rec.Country, &rec.ASN, &rec.ISP,
		&rec.ClientIPAnon, &rec.OverallStatus, &rec.Scope, &vcJSON, &rec.ShareToken, &rec.ReportJSON, &rec.DiffJSON, &createdNS); err != nil {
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
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT report_id, profile_name, region, country, asn, isp, client_ip_anon, overall_status, scope, verdict_codes_json, share_token, report_json, diff_json, created_at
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
			&rec.ClientIPAnon, &rec.OverallStatus, &rec.Scope, &vcJSON, &rec.ShareToken, &rec.ReportJSON, &rec.DiffJSON, &createdNS); err != nil {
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
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT verdict_codes_json FROM diag_reports
		WHERE country = ? AND asn = ? AND created_at >= ?
	`, strings.ToUpper(strings.TrimSpace(country)), asn, since.UTC().UnixNano())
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
