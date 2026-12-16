package storage

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestBackfillPostgresCanonicalTargets_MigratesLegacyRows(t *testing.T) {
	// modernc.org/sqlite supports PostgreSQL-style $1,$2,... positional parameters natively,
	// allowing deterministic testing of backfillPostgresCanonicalTargets without an external PG instance.
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	_, err = db.Exec(`CREATE TABLE probe_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		task_id TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		region TEXT NOT NULL DEFAULT '',
		country TEXT NOT NULL DEFAULT '',
		asn BIGINT NOT NULL DEFAULT 0,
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
		created_at BIGINT NOT NULL
	);
	CREATE TABLE diag_reports (
		report_id TEXT PRIMARY KEY,
		region TEXT NOT NULL DEFAULT '',
		country TEXT NOT NULL DEFAULT ''
	)`)
	if err != nil {
		t.Fatalf("create table: %v", err)
	}

	now := time.Now().UTC().UnixNano()
	_, err = db.Exec(`INSERT INTO probe_runs (task_id, agent_id, region, country, asn, target, protocol, success, duration_ms, result_json, created_at)
		VALUES ('t1', 'a1', 'eu', 'de', 3320, 'https://[2001:0db8::0001]/health?region=eu', 'HTTP', 1, 12.0, '{}', $1),
		       ('t2', 'a2', 'ru', 'ru', 12389, 'LOGIN.GAME.TEST.:443', 'TLS', 0, 22.0, '{}', $1)`, now)
	if err != nil {
		t.Fatalf("insert legacy rows: %v", err)
	}

	if err := backfillPostgresCanonicalTargets(context.Background(), db); err != nil {
		t.Fatalf("backfillPostgresCanonicalTargets failed: %v", err)
	}

	var host1, path1, proto1, reg1, ctry1 string
	var port1 int
	if err := db.QueryRow(`SELECT target_host, target_port, target_path, protocol, region, country FROM probe_runs WHERE task_id='t1'`).
		Scan(&host1, &port1, &path1, &proto1, &reg1, &ctry1); err != nil {
		t.Fatalf("query t1: %v", err)
	}
	if host1 != "2001:db8::1" || port1 != 443 || path1 != "/health" || proto1 != "http" || reg1 != "EU" || ctry1 != "DE" {
		t.Fatalf("unexpected backfilled t1: host=%q port=%d path=%q proto=%q reg=%q ctry=%q", host1, port1, path1, proto1, reg1, ctry1)
	}

	var host2, proto2 string
	var port2 int
	if err := db.QueryRow(`SELECT target_host, target_port, protocol FROM probe_runs WHERE task_id='t2'`).
		Scan(&host2, &port2, &proto2); err != nil {
		t.Fatalf("query t2: %v", err)
	}
	if host2 != "login.game.test" || port2 != 443 || proto2 != "tls" {
		t.Fatalf("unexpected backfilled t2: host=%q port=%d proto=%q", host2, port2, proto2)
	}
}

func TestSQLiteCanonicalIndexesUsedInQueryPlan(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	// Verify global canonical query uses idx_probe_runs_canonical across all 5 leading columns without temp B-tree sort.
	planGlobal := explainPlan(t, store.db, `
		SELECT id, task_id, result_json FROM probe_runs
		WHERE target_host = ? AND target_port = ? AND target_path = ? AND protocol = ? AND created_at >= ?
		ORDER BY created_at DESC LIMIT 200
	`, "api.game.example", 443, "/v1/login", "http", time.Now().Add(-30*time.Minute).UnixNano())
	if !strings.Contains(planGlobal, "idx_probe_runs_canonical (protocol=? AND target_host=? AND target_port=? AND target_path=? AND created_at>?)") {
		t.Fatalf("expected global query to seek full idx_probe_runs_canonical, got plan: %s", planGlobal)
	}
	if strings.Contains(planGlobal, "TEMP B-TREE") || strings.Contains(planGlobal, "SCAN ") {
		t.Fatalf("expected index seek without SCAN or TEMP B-TREE, got plan: %s", planGlobal)
	}

	// Verify same-ASN canonical query uses idx_probe_runs_canonical_asn across all 6 leading columns without temp B-tree sort.
	planASN := explainPlan(t, store.db, `
		SELECT id, task_id, result_json FROM probe_runs
		WHERE target_host = ? AND target_port = ? AND target_path = ? AND protocol = ? AND asn = ? AND created_at >= ?
		ORDER BY created_at DESC LIMIT 200
	`, "api.game.example", 443, "/v1/login", "http", 12389, time.Now().Add(-30*time.Minute).UnixNano())
	if !strings.Contains(planASN, "idx_probe_runs_canonical_asn (protocol=? AND target_host=? AND target_port=? AND target_path=? AND asn=? AND created_at>?)") {
		t.Fatalf("expected same-ASN query to seek full idx_probe_runs_canonical_asn, got plan: %s", planASN)
	}
	if strings.Contains(planASN, "TEMP B-TREE") || strings.Contains(planASN, "SCAN ") {
		t.Fatalf("expected index seek without SCAN or TEMP B-TREE, got plan: %s", planASN)
	}

	// Verify diag_reports ASN aggregation query uses idx_diag_reports_asn without UPPER() index bypass.
	planReports := explainPlan(t, store.db, `
		SELECT verdict_codes_json FROM diag_reports
		WHERE country = ? AND asn = ? AND created_at >= ?
	`, "RU", 12389, time.Now().Add(-10*time.Minute).UnixNano())
	if !strings.Contains(planReports, "idx_diag_reports_asn (country=? AND asn=? AND created_at>?)") {
		t.Fatalf("expected diag_reports query to seek idx_diag_reports_asn, got plan: %s", planReports)
	}
}

func explainPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN failed: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		lines = append(lines, detail)
	}
	return strings.Join(lines, " | ")
}
