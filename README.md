# VantaProbe

**English** | [简体中文](./README_ZH.md)

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO__ENABLED-0-success)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)

**VantaProbe** is an open-source, pure-Go (`CGO_ENABLED=0`), single-binary **global network probing and automated root-cause diagnostic platform** built for global game operations and latency-sensitive services.

It combines **distributed PoP synthetic probing**, **one-click player/client diagnostics**, **automated L3→L7 root-cause classification**, **player-vs-PoP baseline diffing**, and an **offline-first 3-view heatmap Web Console** — specifically designed to pinpoint localized ISP/edge failures across **Russia (RU)**, **Southeast Asia (SEA)**, and **Europe (EU)**.

- Architecture & Design: [docs/architecture-plan.md](./docs/architecture-plan.md)
- Regional Ops Playbooks (RU / SEA / EU): [docs/ops-playbooks.md](./docs/ops-playbooks.md)
- Game Launcher Integration: [examples/launcher-integration/README.md](./examples/launcher-integration/README.md)
- Contributing Guide: [CONTRIBUTING.md](./CONTRIBUTING.md)

---

## Why VantaProbe?

Server-side APM often reports 99.9%+ availability while players in specific regions or ISPs cannot log in, stall during patch downloads, or suffer sudden combat packet loss:

- **Russia (RU)**: TSPU/DPI injecting TCP RST on specific TLS SNIs, ~16KB post-handshake stream throttling, shared cloud/CDN CIDR blocks, UDP/QUIC filtering, and ISP DNS poisoning.
- **Southeast Asia (SEA)**: Submarine cable jitter, cross-continent routing detours (e.g. ID/VN → SG routing via US/HK), aggressive CGNAT UDP session drops, and transparent DNS hijacks.
- **Europe (EU)**: Evening peak ISP peering congestion (e.g. DTAG), DS-Lite / PPPoE Path MTU blackholes (small packets pass, TLS/login payloads stall), and broken IPv6 Happy Eyeballs fallback.

VantaProbe solves this with **one binary, four subcommands**:

| Subcommand | Role | Description |
| :--- | :--- | :--- |
| `vantaprobe server` | Control Plane | Web Console (3-view heatmap), REST API, Agent WebSocket Hub, scheduler, baseline diff, alerting, Prometheus `/metrics`. |
| `vantaprobe agent` | Distributed PoP Probe | Long-lived daemon deployed in regional/ISP vantage points. Connects **outbound** to `server` (NAT-friendly, no inbound ports). |
| `vantaprobe diag` | Player / Support CLI | One-click multi-layer diagnostic suite (fetches local or remote profile, runs probes, classifies root causes, exports JSON/HTML, uploads for baseline diff). |
| `vantaprobe probe` | Single-Layer Probe | Instant replacement for `dig + curl + openssl + mtr + ping` with structured JSON output. |

---

## Architecture

```mermaid
flowchart LR
    subgraph Edge["Player / Support Side"]
        Diag["vantaprobe diag<br/>(CLI / Game Launcher)"]
    end

    subgraph PoPs["Global PoP Agents (RU / SEA / EU)"]
        A1["Agent RU (AS12389)"]
        A2["Agent SEA (AS7473)"]
        A3["Agent EU (AS3320)"]
    end

    subgraph CP["VantaProbe Server (Single Binary)"]
        Web["Embedded Web Console (Zero CDN)<br/>3-View Heatmap · MTR Diff · Waterfall"]
        Hub["WebSocket Agent Hub & Scheduler"]
        Engine["Baseline Diff & MTR Path Diff Engine"]
        API["REST API · Remote Profiles · /s/{token}"]
    end

    Diag -->|"1. Fetch Profile / 2. Upload Report"| API
    A1 & A2 & A3 <-->|"Outbound WebSocket (agent_token)"| Hub
    CP --> Store["SQLite (default WAL R/W split)<br/>PostgreSQL · ClickHouse Hybrid"]
    CP --> Alert["Lark / Feishu · Slack · Webhook<br/>Prometheus /metrics"]
```

- **Server vs. Agent**: `server` does **not** probe targets directly. Regional `agent` nodes initiate outbound WebSocket connections to `server` (`/api/v1/agent/ws`), execute probes from their local ISP perspective, and feed results back for heatmaps, proactive alerts, and player baseline diffs.

---

## Key Features

- **8-Layer Pure-Go Probing Engine (`pkg/probe`)**:
  - `dns`: System/explicit DNS vs. control resolver / RFC 8484 DoH poisoning & sinkhole detection (GeoDNS-safe).
  - `tcp`: Strict `tcp4` / `tcp6` dialing (Happy Eyeballs disabled) to isolate IPv6 blackholes.
  - `tls`: Separated TCP + TLS handshake timings, X.509 & SHA-256 SPKI pin checks, and **SNI/DPI differential probing** (target SNI vs. neutral control SNI on the same IP).
  - `http`: Cold-start `httptrace` breakdown (`DNS`/`TCP`/`TLS`/`TTFB`/`Body`), `--resolve-ip` edge pinning, privacy-safe header allowlist, and **~16KB DPI stall detection**.
  - `udp`: Burst loss, Min/Avg/Max/P95 RTT, RFC 3550 jitter, out-of-order counting, and custom hex game-gateway handshake payloads.
  - `quic`: QUIC & HTTP/3 (`quic-go/http3`) reachability with IP pinning.
  - `mtr`: Paris-style hop-by-hop route tracing with offline MaxMind GeoLite2-ASN/City enrichment and privilege-safe `tcp-fallback`.
  - `pmtu`: Binary-search Path MTU discovery (`1280..1500B`) using cross-platform DF socket controls.
- **Automated Root-Cause Classifier (`pkg/diagnose`) + EN / 中文 / Русский Localization**:
  - Bottom-up L3 → L7 verdicts: `DNS_POISONING_OR_HIJACK`, `DNS_RESOLUTION_FAILED`, `IPV6_BROKEN_DUALSTACK`, `IP_BLOCKED_OR_BLACKHOLED`, `PATH_MTU_BLACKHOLE`, `TLS_DPI_SNI_RST`, `TLS_DPI_THROTTLE_16KB`, `TLS_CERT_MITM_OR_INVALID`, `UDP_BLOCKED_OR_THROTTLED`, `QUIC_BLOCKED_OR_FAILED`, `PEERING_CONGESTION_OR_DETOUR` (immune to intermediate ICMP CoPP rate limiting), `L7_WAF_OR_GEO_BLOCK`, `L7_ORIGIN_ERROR`.
- **Zero-CDN Embedded Web Console (`GET /`)**:
  - **3-View Linked Heatmap** (SQL push-down aggregated, never truncated):
    1. **Offline World Geo Choropleth & PoP Markers** (`Global / RU / SEA / EU` focus views, click country to drill down).
    2. **Spatial Attribution Matrix** (`Region/ASN × Target/Protocol` — instantly separates origin outages from ISP/DPI blocks, click cell to inspect latency histogram & re-probe).
    3. **Time-Bucket Heatmap** (`1h / 6h / 24h / 7d` — reveals evening peering congestion and DPI cutoff timestamps).
  - Strictly separates **PoP Probe Health** from survivor-biased **Player Incident Reports**.
  - **MTR Path Side-by-Side Diff** (Player vs. Healthy PoP: highlights first ASN divergence hop, country detours, and loss onset).
- **Operational Loop & Security Defaults**:
  - **Proactive PoP Alerting + Recovery** (`[FIRING]` & `[RESOLVED]` webhooks for Lark/Feishu, Slack, Generic JSON) alongside ASN critical report alerts.
  - **Remote Diagnostic Profiles** (`GET /api/v1/profiles/{name}` with ETag/304) so players/launchers never need stale local YAML files.
  - **Read-Only Support Share Links** (`GET /s/{token}`) & **Standalone Offline HTML Reports** (`vantaprobe diag --html report.html`).
  - Privacy & hardening: `/24` & `/48` IP anonymization, auth/cookie stripping, `trusted_proxies` CIDR allowlist, constant-time token comparison, automatic `retention_days` TTL cleanup, and Prometheus ASN label cardinality caps.

---

## Quick Start (5 Minutes)

### Option A: Docker Compose (Separated Production vs. Local Demo)

- **Production (Server & Agents on separate hosts)**:
  ```bash
  # 1. Prepare server config (scheduled_tasks, webhooks, profiles_dir, trusted_proxies) and env tokens
  cp configs/server.example.yaml configs/server.yaml
  cp deployments/.env.example deployments/.env
  # Edit deployments/.env: set AGENT_TOKEN, ADMIN_TOKEN, and SERVER_CONFIG=/app/configs/server.yaml
  # (CLI flags in docker-compose.server.yml override token/dsn fields while YAML drives scheduled_tasks & alerts)

  # 2. On the central Server host:
  make docker-server-up   # uses deployments/docker-compose.server.yml

  # 3. On each regional PoP host (RU / SEA / EU), set SERVER_URL / AGENT_TOKEN / AGENT_COUNTRY in deployments/.env:
  make docker-agent-up    # uses deployments/docker-compose.agent.yml
  ```
- **Local all-in-one demo (1 host with 3 simulated agents)**:
  ```bash
  git clone https://github.com/ChengJiuSu/vantaprobe.git
  cd vantaprobe
  make docker-up          # uses deployments/docker-compose.yml
  ```

Open **http://127.0.0.1:8080** in your browser and enter `dev-admin-token` (or your configured `ADMIN_TOKEN`) in the top-right **Admin Token** box.

### Option B: Build from Source (Pure Go, Zero CGO)

Requirements: **Go 1.24+** (no C compiler or Node.js required).

```bash
git clone https://github.com/ChengJiuSu/vantaprobe.git
cd vantaprobe

# Build binary -> bin/vantaprobe
make build
# Or: CGO_ENABLED=0 go build -o bin/vantaprobe ./cmd/vantaprobe
```

Run a quick standalone probe immediately (no server required):

```bash
# Detect DNS poisoning vs DoH
./bin/vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query

# Detect RU TSPU TLS SNI DPI RST using a neutral control SNI on the same IP
./bin/vantaprobe probe tls login.example.com --control-sni example.com

# HTTP full-stage timing breakdown + ~16KB DPI stall check
./bin/vantaprobe probe http https://login.example.com/health --check-stall

# Run full diagnostic profile and export offline HTML report
./bin/vantaprobe diag --profile configs/profiles/game-login-global.yaml --lang en --html report.html
```

---

## Configuration & Deployment Guide

### Step 1: Choose an Authentication Mode (Intranet / Login Page / Reverse-Proxy SSO)

VantaProbe supports three clean authentication modes via `auth:` in `server.yaml` (and still supports `Authorization: Bearer <admin_token>` for CI/scripts):

1. **Open Intranet Mode (Zero Login Friction)**: Leave `admin_token` and `auth.password` empty (or set `auth.mode: "none"`). The Web Console opens directly with zero login prompts.
2. **Built-in Login Page (`HttpOnly` Signed Cookie)**: Set `auth.password` (plaintext or `$2a$` bcrypt hash) and optionally `auth.username` (default `admin`). Users get a clean login screen with 7-day `HttpOnly; SameSite=Lax` cookies (rate-limited against brute force).
3. **Reverse-Proxy SSO ForwardAuth (Nginx / Caddy / Authelia / OAuth2-Proxy / Cloudflare Access)**: Set `auth.mode: "proxy"`, `auth.proxy_header: "X-Forwarded-User"` (or your gateway's identity header), and add your proxy CIDR to `trusted_proxies`. Spoofed headers from untrusted IPs are rejected with `401`.
4. **Hybrid Mode**: Configure both `auth.proxy_header` and `auth.password`/`admin_token` (`auth.mode: "auto"`) — trusted SSO traffic logs in automatically while direct access uses the login page or Bearer token.

Generate strong random tokens when enabling `agent_token` / `admin_token`:

```bash
AGENT_TOKEN=$(openssl rand -hex 32)
ADMIN_TOKEN=$(openssl rand -hex 32)
```

### Step 2: Configure & Start `vantaprobe server`

Copy [configs/server.example.yaml](./configs/server.example.yaml) to `server.yaml` and customize:

```yaml
listen_addr: ":8080"

# Storage backend: sqlite (default), postgres, sqlite+clickhouse, postgres+clickhouse
storage_driver: "sqlite"
storage_dsn: "/var/lib/vantaprobe/vantaprobe.db"
clickhouse_url: "" # Required only for *+clickhouse drivers

# Authentication tokens (CLI flags --agent-token / --admin-token override YAML)
agent_token: "replace-with-generated-agent-token"
admin_token: "replace-with-generated-admin-token"

# Optional offline MaxMind GeoLite2 MMDB databases (for GeoIP / ASN / MTR enrichment)
geoip_asn_path: "/etc/vantaprobe/GeoLite2-ASN.mmdb"
geoip_city_path: "/etc/vantaprobe/GeoLite2-City.mmdb"

# Privacy, retention, remote profiles & security
anonymize_client_ip: true       # Masks IPv4 to /24 and IPv6 to /48 before storing
baseline_window: "30m"          # Lookback window for player-vs-PoP baseline diff
retention_days: 30              # Automatically prune probe_runs & diag_reports older than N days
profiles_dir: "configs/profiles" # Serves GET /api/v1/profiles/{name} to CLI/launchers
trusted_proxies:                # CIDRs allowed to pass X-Forwarded-For / X-Real-IP (use ["none"] to disable)
  - "127.0.0.1/8"
  - "::1/128"
metrics_max_asn_labels: 200     # Bounds Prometheus ASN cardinality (overflow -> "OTHER")

# Proactive PoP probe alerting (+ recovery) & ASN player report aggregation alerts
alert:
  enabled: true
  window: "10m"                 # Sliding window for player report aggregation
  threshold: 3                  # Min critical player reports per (Country, ASN, Verdict)
  probe_failure_threshold: 3    # Consecutive PoP probe failures before FIRING
  notify_recovery: true         # Send [VantaProbe Resolved] when failing PoP recovers
  cooldown: "15m"
  webhooks:
    - name: "ops-lark"
      type: "lark"              # Supported: lark (feishu), slack, generic
      url: "https://open.feishu.cn/open-apis/bot/v2/hook/your-hook-id"
    - name: "ops-slack"
      type: "slack"
      url: "https://hooks.slack.com/services/T000/B000/XXX"

# Recurring synthetic probes dispatched to matching online PoP agents
scheduled_tasks:
  - name: "ru-login-tls-dpi"
    interval: "60s"
    selector:
      region: "RU"
    request:
      protocol: "tls"
      target: "login.example.com"
      port: 443
      tls:
        control_sni: "example.com"

  - name: "eu-login-http"
    interval: "60s"
    selector:
      region: "EU"
    request:
      protocol: "http"
      target: "https://login.example.com/health"
```

Start the server:

```bash
./bin/vantaprobe server --config server.yaml
```

> **Reverse Proxy (Nginx / Caddy) Note**: When placing VantaProbe behind TLS termination (HTTPS/WSS), ensure WebSocket upgrade headers (`Upgrade`, `Connection`) are forwarded for `/api/v1/agent/ws`, and add your reverse proxy's IP/CIDR to `trusted_proxies` in `server.yaml`.

### Step 3: Deploy Distributed PoP Agents (`vantaprobe agent`)

Deploy the same single binary on VPS or ISP vantage points in your target regions. Agents only require **outbound HTTPS/WSS** access to your server:

```bash
# Russia PoP (Rostelecom)
./vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token "$AGENT_TOKEN" \
  --id pop-ru-mow-1 \
  --region RU \
  --country RU \
  --asn 12389 \
  --isp "Rostelecom"

# Southeast Asia PoP (Singapore)
./vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token "$AGENT_TOKEN" \
  --id pop-sea-sg-1 \
  --tags region=SEA,country=SG,asn=7473,isp=Singtel

# Europe PoP (Germany DTAG)
./vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token "$AGENT_TOKEN" \
  --id pop-eu-fra-1 \
  --tags region=EU,country=DE,asn=3320,isp=DTAG
```

| Agent Flag | Description |
| :--- | :--- |
| `--server` | Control plane URL (`http://`, `https://`, `ws://`, or `wss://`; auto-appends `/api/v1/agent/ws`). |
| `--token` | Must match `agent_token` on the server. |
| `--id` | Unique agent identifier (defaults to hostname + suffix). |
| `--region` | Logical region for scheduling selectors (e.g., `RU`, `SEA`, `EU`). |
| `--country` | 2-letter ISO country code (e.g., `RU`, `DE`, `SG`, `ID`) — used by the World Geo Heatmap. |
| `--asn` / `--isp` | Carrier ASN & ISP name — used for ASN matrix heatmaps and baseline diff cohorts. |
| `--tags` | Shorthand `k=v,k2=v2` tags (automatically populates `region`, `country`, `asn`, `isp` if unset). |
| `--concurrency` | Max concurrent probes on this agent (default `8`). |
| `--geoip-asn` / `--geoip-city` | Optional local MaxMind MMDB paths for per-hop MTR annotations. |

<details>
<summary>Example systemd unit for Linux PoP Agent</summary>

```ini
# /etc/systemd/system/vantaprobe-agent.service
[Unit]
Description=VantaProbe Distributed PoP Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token YOUR_AGENT_TOKEN \
  --id pop-eu-fra-1 \
  --region EU --country DE --asn 3320 --isp DTAG
Restart=always
RestartSec=5s
AmbientCapabilities=CAP_NET_RAW

[Install]
WantedBy=multi-user.target
```

> `CAP_NET_RAW` is optional; without it, ICMP/MTR gracefully degrades to unprivileged `tcp-fallback`.

</details>

### Step 4: Configure & Run Diagnostic Profiles (`vantaprobe diag`)

Place custom YAML profiles inside `profiles_dir` (see examples in [configs/profiles/](./configs/profiles/)):

```yaml
schema_version: v1
name: ru-game-login
description: Russia game login & patch CDN diagnostic suite
region: RU
timeout: 5s

dns:
  control_doh_url: https://cloudflare-dns.com/dns-query

targets:
  - name: login-api
    host: login.yourgame.com
    port: 443
    url: https://login.yourgame.com/health
    control_sni: example.com
    check_dual_stack: true
    check_16kb_stall: true
    check_mtr: true

  - name: battle-udp
    host: gw-eu.yourgame.com
    check_udp: true
    udp_port: 9000
    check_pmtu: true
```

Run from a player machine, support workstation, or game launcher:

```bash
# Fetch profile remotely from server, run diagnostics in Russian, save offline HTML, and upload for baseline diff + share link
./vantaprobe diag \
  --server https://probe.yourdomain.com \
  --profile ru-game-login \
  --lang ru \
  --html diag-report.html \
  --upload https://probe.yourdomain.com
```

### Step 5: Production Storage & Prometheus

```bash
# Single-node zero-ops SQLite (default, WAL read/write split)
./bin/vantaprobe server --storage-driver sqlite --dsn /var/lib/vantaprobe/vantaprobe.db

# High-scale production: PostgreSQL (agents/reports) + ClickHouse (probe_runs time-series)
./bin/vantaprobe server \
  --storage-driver postgres+clickhouse \
  --dsn "postgres://user:pass@pg-host:5432/vantaprobe?sslmode=require" \
  --clickhouse-url "http://ch-host:8123"
```

Prometheus scrape snippet (`GET /metrics`):

```yaml
scrape_configs:
  - job_name: vantaprobe
    static_configs:
      - targets: ["probe.yourdomain.com:8080"]
```

---

## HTTP API Reference

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /` | Public (UI calls protected APIs) | Embedded offline Web Console (3-view heatmap, dispatch, report viewer). |
| `GET /healthz` | Public | Liveness check + online agent count. |
| `GET /metrics` | Public | Prometheus metrics (`vantaprobe_*`). |
| `GET /api/v1/profiles` | Public | List available remote diagnostic profiles (metadata + ETag). |
| `GET /api/v1/profiles/{name}` | Public | Fetch a diagnostic profile (`JSON` default, `?format=yaml` optional, ETag/304). |
| `POST /api/v1/reports` | Public | Upload a player `DiagReport`; returns `report_id`, `share_path`, `scope`, and `diff`. |
| `GET /s/{token}` | Share Token | Read-only, privacy-safe HTML diagnostic report for customer support / players. |
| `GET /api/v1/agent/ws` | `agent_token` | Outbound WebSocket endpoint for distributed PoP agents. |
| `GET /api/v1/summary` | `admin_token` | Windowed KPI summary & ASN incident clusters. |
| `GET /api/v1/analytics/heatmap` | `admin_token` | SQL-pushed heatmap telemetry (`layer=probes\|reports`, `window=1h\|6h\|24h\|7d`, filters). |
| `GET /api/v1/agents` | `admin_token` | List registered PoP agents and liveness status. |
| `POST /api/v1/tasks/dispatch` | `admin_token` | Dispatch an on-demand probe task to agents matching a `selector`. |
| `GET /api/v1/probes` | `admin_token` | Query historical probe runs with target/protocol/region/ASN filters. |
| `GET /api/v1/reports` | `admin_token` | List uploaded diagnostic reports. |
| `GET /api/v1/reports/{id}` | `admin_token` | Fetch full diagnostic report + baseline diff JSON. |
| `GET /api/v1/reports/{id}/mtr-diff` | `admin_token` | Side-by-side MTR hop comparison against the healthiest recent PoP trace. |

---

## Development & Testing

All unit, storage, alerting, Web UI, security, and distributed WebSocket tests run deterministically in-process against local fault simulators (`test/sim`) with **zero external internet access** and **no root privileges**:

```bash
# Run full local CI checks (package boundary check + go vet + race tests + zero-CGO build)
make ci

# Cross-compile zero-CGO binaries for Linux / Windows / macOS -> dist/
make build-all

# View all available Makefile targets
make help
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for package boundary rules (`pkg/` must never import `internal/`) and PR guidelines.

---

## License

Licensed under the [Apache License 2.0](./LICENSE).
