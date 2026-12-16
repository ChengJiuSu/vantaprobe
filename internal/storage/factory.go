package storage

import (
	"fmt"
	"strings"
)

// Open instantiates the configured storage driver:
//   - "sqlite" (default, zero-CGO embedded)
//   - "postgres" (PostgreSQL via pure-Go pgx/v5)
//   - "sqlite+clickhouse" (SQLite metadata + ClickHouse probe_runs)
//   - "postgres+clickhouse" (PostgreSQL metadata + ClickHouse probe_runs)
func Open(driver, dsn, clickhouseURL string) (Store, error) {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "", "sqlite":
		return OpenSQLite(dsn)
	case "postgres", "postgresql":
		return OpenPostgres(dsn)
	case "sqlite+clickhouse":
		meta, err := OpenSQLite(dsn)
		if err != nil {
			return nil, err
		}
		ch, err := OpenClickHouse(clickhouseURL)
		if err != nil {
			_ = meta.Close()
			return nil, err
		}
		return NewHybridStore(meta, ch), nil
	case "postgres+clickhouse", "postgresql+clickhouse":
		meta, err := OpenPostgres(dsn)
		if err != nil {
			return nil, err
		}
		ch, err := OpenClickHouse(clickhouseURL)
		if err != nil {
			_ = meta.Close()
			return nil, err
		}
		return NewHybridStore(meta, ch), nil
	default:
		return nil, fmt.Errorf("unsupported storage_driver %q (supported: sqlite, postgres, sqlite+clickhouse, postgres+clickhouse)", driver)
	}
}
