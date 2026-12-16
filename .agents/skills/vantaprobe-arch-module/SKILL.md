---
name: vantaprobe-arch-module
description: >-
  Guides scaffolding and evolving VantaProbe Go modules, CLI subcommands,
  control-plane APIs, Agent-Server protocols, storage adapters, and observability
  hooks in compliance with repository architecture. Use when adding new packages
  under `cmd/`, `pkg/`, or `internal/`, designing schemas/endpoints, or adding
  storage/alerting backends.
---

# VantaProbe Module & Architecture Scaffolding Guide

Use this skill whenever creating a new Go package, CLI subcommand, Agent-Server message, storage adapter, or HTTP endpoint in VantaProbe.

## Prerequisites

Read [repo-conventions.md](./references/repo-conventions.md) for package boundaries, dependency rules, logging/metrics conventions, and schema compatibility rules.

## Workflow

### 1. Respect Package Boundaries (`pkg/` vs `internal/` vs `cmd/`)
- **`pkg/`** (`pkg/model`, `pkg/probe`, `pkg/diagnose`): Reusable, library-first, minimal dependencies, zero coupling to HTTP frameworks, databases, or CLI flags. Must be importable by external Go projects and embeddable into game launchers/tools.
- **`internal/`** (`internal/server`, `internal/agent`, `internal/storage`, `internal/geoip`, `internal/alert`, `internal/config`): Application runtime components. Never let `pkg/` import `internal/`.
- **`cmd/vantaprobe/`**: Thin CLI wiring (`probe`, `diag`, `agent`, `server`). Keep business logic out of `cmd/`.

### 2. Keep Storage & GeoIP Interfaces Pluggable
- Define narrow repository interfaces in `internal/storage/storage.go` (e.g., `ProbeResultStore`, `DiagReportStore`, `AgentStore`).
- Implement **SQLite (`modernc.org/sqlite`, CGO-free)** first for zero-ops local/MVP execution; keep SQL dialect abstractions clean so PostgreSQL + ClickHouse adapters drop in cleanly in Phase 3/4.
- Keep GeoIP/ASN enrichment behind an interface (`internal/geoip.Lookup`) with a no-op fallback when MMDB files are absent.

### 3. Enforce Security & Privacy Defaults
- **Agent-to-Server**: Always outbound from Agent to Server (works behind NAT); authenticate via token or mTLS; never require agents to open inbound firewall ports.
- **Player Diagnostics**: Strip/redact sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, tokens) before persisting or rendering diagnostic reports. Support optional client IP anonymization (`/24` for IPv4, `/48` for IPv6).
- **Resource Limits**: Enforce strict max concurrency, per-probe timeout caps, and body read limits (`io.LimitReader`) to prevent OOM or amplification abuse.

### 4. Instrument Consistently
- Logging: Go stdlib `log/slog` with structured fields (`component`, `probe_id`, `target`, `protocol`, `region`, `asn`).
- Metrics: Prometheus metrics prefixed with `vantaprobe_` (e.g., `vantaprobe_probe_duration_seconds`, `vantaprobe_probe_failures_total`, `vantaprobe_diag_verdicts_total`).

## Validation Checklist

1. Verify dependency direction: no `pkg/...` package imports `internal/...`.
2. Run `go test -race ./...` and `go vet ./...`.
3. Verify single-binary builds cleanly with `CGO_ENABLED=0 go build ./cmd/vantaprobe`.
