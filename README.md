# VantaProbe

**English** | [简体中文](./README_ZH.md)

**VantaProbe** is an open-source, pure-Go (`CGO_ENABLED=0`) distributed network probing and automated root-cause diagnostic platform tailored for global game operations — built to pinpoint localized player login failures, ISP-edge interference, and cross-border routing anomalies across **Russia (RU)**, **Southeast Asia (SEA)**, and **Europe (EU)**.

- Architecture & Design: [docs/architecture-plan.md](./docs/architecture-plan.md)
- Regional Ops Playbooks (RU / SEA / EU): [docs/ops-playbooks.md](./docs/ops-playbooks.md)
- Game Launcher Integration: [examples/launcher-integration/README.md](./examples/launcher-integration/README.md)
- Contributing Guide: [CONTRIBUTING.md](./CONTRIBUTING.md)

---

## Architecture Overview

```mermaid
flowchart LR
    CLI["Player / Support CLI (vantaprobe diag)"] -->|"JSON Report + Baseline Diff"| Server
    Agents["Global PoP Agents (RU / SEA / EU)"] <-->|"Outbound WebSocket (NAT-friendly)"| Server
    Server["VantaProbe Server (API + Embedded Web Console + /metrics)"] --> Store["SQLite (default) | PostgreSQL + ClickHouse"]
    Server --> Alerts["Lark / Feishu · Slack · Webhook"]
```

## Key Features

- **8-Layer Pure-Go Probing Engine (`pkg/probe`)**:
  - `dns`: System/explicit UDP-TCP DNS vs Control DNS / RFC 8484 DoH poisoning & sinkhole detection (GeoDNS-safe).
  - `tcp`: Strict `tcp4` / `tcp6` dialing (Happy Eyeballs disabled) to isolate IPv6 blackholes.
  - `tls`: Separated TCP + TLS timings, X.509 & SHA-256 SPKI pin verification, and **SNI/DPI Differential Probing** (target SNI vs neutral control SNI on the same IP).
  - `http`: Cold-start `httptrace` stage decomposition (`DNS`/`TCP`/`TLS`/`TTFB`/`Body`), IP pinning, privacy-safe header allowlist (never stores `Set-Cookie`/`Authorization`), and **~16KB DPI stall detection**.
  - `udp`: Burst loss, Min/Avg/Max/P95 RTT, RFC 3550 jitter, out-of-order detection, plus custom hex game-gateway handshake probing.
  - `quic`: QUIC & HTTP/3 (`quic-go/http3`) probing with IP pinning to isolate UDP-443/QUIC filtering from TCP/H2.
  - `mtr`: Paris-style hop-by-hop route tracing with offline MaxMind GeoLite2-ASN/City enrichment and privilege-safe `tcp-fallback`.
  - `pmtu`: Binary-search Path MTU discovery (1280..1500B) with cross-platform DF socket controls to catch EU DS-Lite / PPPoE MTU blackholes.
- **Automated Root-Cause Classification (`pkg/diagnose`) + EN / 中文 / Русский Localization**:
  - Multi-signal bottom-up L3 → L7 verdicts (`DNS_POISONING_OR_HIJACK`, `IPV6_BROKEN_DUALSTACK`, `IP_BLOCKED_OR_BLACKHOLED`, `PATH_MTU_BLACKHOLE`, `TLS_DPI_SNI_RST`, `TLS_DPI_THROTTLE_16KB`, `TLS_CERT_MITM_OR_INVALID`, `UDP_BLOCKED_OR_THROTTLED`, `QUIC_BLOCKED_OR_FAILED`, `PEERING_CONGESTION_OR_DETOUR` with ICMP rate-limiting immunity, `L7_WAF_OR_GEO_BLOCK`, `L7_ORIGIN_ERROR`).
- **Distributed Control Plane, 3-View Heatmap Console & Baseline Diff (`internal/server`, `internal/agent`, `web/`)**:
  - Built-in `go:embed` offline Web Console at `GET /` (zero external CDN): **3-View Linked Heatmap** (World Geo Choropleth with Global/RU/SEA/EU focus + Spatial Attribution Matrix `Region/ASN × Target/Protocol` + Time-Bucket Heatmap separating PoP Probe Health from Player Incident Reports), **MTR Path Side-by-Side Diff**, online PoP inventory, on-demand task dispatch, waterfall inspector, and EN/ZH/RU switcher.
  - Automatic player-vs-PoP **Baseline Diff** (`SINGLE_USER_LOCAL` vs `ISP_REGIONAL_OUTAGE` vs `ORIGIN_OR_CDN_OUTAGE`), read-only customer support share links (`GET /s/{token}`), standalone offline HTML export (`vantaprobe diag --html`), and remote diagnostic profile distribution (`GET /api/v1/profiles/{name}`).
  - Pluggable storage with SQL push-down aggregation & automatic TTL retention (`retention_days`): **SQLite** (WAL read/write split zero-ops default), **PostgreSQL** (`pgx/v5`), and **Hybrid PostgreSQL/SQLite + ClickHouse**.
  - **Proactive PoP Synthetic Alerting + Recovery (`[FIRING]` / `[RESOLVED]`)** alongside ASN incident alerts to **Lark/Feishu, Slack, or generic JSON Webhooks**, `trusted_proxies` CIDR allowlist, and cardinality-bounded Prometheus `/metrics`.

---

## Quick Start

```bash
# Build single zero-CGO binary (Linux / Windows / macOS)
CGO_ENABLED=0 go build -o vantaprobe ./cmd/vantaprobe

# 1. Start the control plane + embedded Web Console (http://127.0.0.1:8080)
./vantaprobe server --listen :8080 --agent-token dev-agent --admin-token dev-admin

# 2. Connect a regional PoP agent (outbound WebSocket, no inbound ports required)
./vantaprobe agent --server http://127.0.0.1:8080 --token dev-agent \
  --id pop-ru-mow-1 --tags region=RU,country=RU,asn=12389,isp=Rostelecom

# 3. Run player-side one-click diagnostics (with EN/ZH/RU copy + server baseline diff)
./vantaprobe diag --profile configs/profiles/ru-dpi-check.yaml \
  --lang zh --out report.json --upload http://127.0.0.1:8080

# 4. Or launch Server + 3 Regional PoP Agents via Docker Compose
docker compose -f deployments/docker-compose.yml up --build
```

## Production Storage Backends

```bash
# Default: zero-ops embedded SQLite
./vantaprobe server --storage-driver sqlite --dsn vantaprobe.db

# Production: PostgreSQL metadata + ClickHouse high-volume probe_runs
./vantaprobe server \
  --storage-driver postgres+clickhouse \
  --dsn "postgres://user:pass@pg-host:5432/vantaprobe?sslmode=disable" \
  --clickhouse-url "http://ch-host:8123"
```

## Testing (Zero External Network Required)

All unit, storage, alerting, Web UI, and distributed WebSocket end-to-end tests run deterministically in-process against local fault simulators (`test/sim`):

```bash
go test -race -v ./...
```

## License

Licensed under the [Apache License 2.0](./LICENSE).
