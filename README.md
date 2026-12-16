# VantaProbe

**VantaProbe** is an open-source, pure-Go distributed network probing and automated root-cause diagnostic platform tailored for global game operations — focusing on player-side and ISP-edge anomalies across **Russia (RU)**, **Southeast Asia (SEA)**, and **Europe (EU)**.

> Architecture & Roadmap: [docs/architecture-plan.md](./docs/architecture-plan.md)

## Implemented Capabilities (Phase 1 + Phase 2 + Phase 3)

- **Multi-Layer Probing Engine (`pkg/probe`)**:
  - `dns`: System / explicit UDP-TCP DNS vs Control DNS / RFC 8484 DoH poisoning & sinkhole detection (GeoDNS-safe).
  - `tcp`: Strict single-family (`tcp4` / `tcp6`) connect probes with Happy Eyeballs disabled to isolate IPv6 blackholes.
  - `tls`: Separated TCP + TLS handshake timings, X.509 & SHA-256 SPKI pin verification, plus **SNI/DPI Differential Probing** (target SNI vs neutral control SNI on the same IP).
  - `http`: Cold-start `httptrace` stage timings (`DNS`/`TCP`/`TLS`/`TTFB`/`Body`), IP pinning, privacy-safe header allowlist (never persists `Set-Cookie`/`Authorization`), and **~16KB DPI stall detection**.
  - `udp`: Burst loss, RTT quantiles (Min/Avg/Max/P95), RFC 3550 jitter, out-of-order detection, plus custom hex-encoded game-gateway handshake probing.
  - `quic`: QUIC & HTTP/3 (`quic-go/http3`) reachability and handshake probing with IP pinning to isolate UDP-443/QUIC blocks from TCP/H2.
  - `mtr`: Paris-style hop-by-hop route tracing with offline MaxMind GeoLite2-ASN/City enrichment and privilege-safe `tcp-fallback` degradation when `CAP_NET_RAW` is unavailable.
  - `pmtu`: Binary-search Path MTU discovery (1280..1500B) with cross-platform Don't Fragment (DF) socket controls to detect EU DS-Lite / PPPoE MTU blackholes.
- **Automated Root-Cause Engine (`pkg/diagnose`)**:
  - Bottom-up L3 → L7 multi-signal classification (`DNS_POISONING_OR_HIJACK`, `IPV6_BROKEN_DUALSTACK`, `IP_BLOCKED_OR_BLACKHOLED`, `PATH_MTU_BLACKHOLE`, `TLS_DPI_SNI_RST`, `TLS_DPI_THROTTLE_16KB`, `TLS_CERT_MITM_OR_INVALID`, `UDP_BLOCKED_OR_THROTTLED`, `QUIC_BLOCKED_OR_FAILED`, `PEERING_CONGESTION_OR_DETOUR` with ICMP rate-limiting immunity, `L7_WAF_OR_GEO_BLOCK`, `L7_ORIGIN_ERROR`).
- **Distributed Control Plane & Global PoP Agents (`internal/server`, `internal/agent`, `internal/storage`)**:
  - **Zero-CGO SQLite Storage** (`modernc.org/sqlite`): zero-ops single-binary startup with WAL mode.
  - **Outbound WebSocket Agent Hub**: NAT/firewall-friendly distributed PoP agents tagged by `region`, `country`, `asn`, `isp`, supporting periodic scheduled probes and admin on-demand fan-out dispatch (`POST /api/v1/tasks/dispatch`).
  - **Player Diagnostic Upload & Baseline Diff** (`POST /api/v1/reports`, `vantaprobe diag --upload`): automatically anonymizes client IPs (`/24` IPv4, `/48` IPv6), compares player failures against recent same-ASN / regional PoP baselines (`SINGLE_USER_LOCAL` vs `ISP_REGIONAL_OUTAGE` vs `ORIGIN_OR_CDN_OUTAGE`), and fires aggregated **Lark/Feishu, Slack, or generic JSON webhook alerts** when same-ASN incidents cross threshold.
  - **Observability**: Prometheus `/metrics` (`vantaprobe_*`) and Docker Compose quickstart (`deployments/docker-compose.yml`).

## Quick Start

```bash
# Build (pure Go, zero CGO)
CGO_ENABLED=0 go build -o vantaprobe ./cmd/vantaprobe

# 1. Start the control plane server (SQLite zero-ops)
./vantaprobe server --listen :8080 --agent-token dev-agent --admin-token dev-admin

# 2. Connect a distributed regional PoP agent (outbound WebSocket, no inbound ports needed)
./vantaprobe agent --server http://127.0.0.1:8080 --token dev-agent \
  --id pop-ru-mow-1 --tags region=RU,country=RU,asn=12389,isp=Rostelecom

# 3. Run player-side one-click diagnostics and upload for automated baseline diff
./vantaprobe diag --profile configs/profiles/ru-dpi-check.yaml \
  --out report.json --upload http://127.0.0.1:8080

# 4. Or launch Server + 3 Regional PoP Agents via Docker Compose
docker compose -f deployments/docker-compose.yml up --build
```

## Testing (Zero External Network Required)

All unit, storage, alerting, and distributed WebSocket end-to-end tests run deterministically in-process with zero external internet dependency:

```bash
go test -race -v ./...
```
