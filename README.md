# VantaProbe

**VantaProbe** is an open-source, pure-Go network probing and automated root-cause diagnostic platform tailored for global game operations — focusing on player-side and ISP-edge anomalies across **Russia (RU)**, **Southeast Asia (SEA)**, and **Europe (EU)**.

> Architecture & Roadmap: [docs/architecture-plan.md](./docs/architecture-plan.md)

## Phase 1 MVP Capabilities

- **Multi-Layer Probing Engine (`pkg/probe`)**:
  - `dns`: System / explicit UDP-TCP DNS vs Control DNS / RFC 8484 DoH poisoning & sinkhole detection (GeoDNS-safe).
  - `tcp`: Strict single-family (`tcp4` / `tcp6`) connect probes with Happy Eyeballs disabled to isolate IPv6 blackholes.
  - `tls`: Separated TCP + TLS handshake timings, X.509 & SHA-256 SPKI pin verification, plus **SNI/DPI Differential Probing** (target SNI vs neutral control SNI on the same IP).
  - `http`: Cold-start `httptrace` stage timings (`DNS`/`TCP`/`TLS`/`TTFB`/`Body`), IP pinning, privacy-safe header allowlist (never persists `Set-Cookie`/`Authorization`), and **~16KB DPI stall detection**.
- **Automated Root-Cause Engine (`pkg/diagnose`)**:
  - Bottom-up L3 → L7 verdict classification with confidence scores, evidence chains, and game-ops remediation guidance (`DNS_POISONING_OR_HIJACK`, `IPV6_BROKEN_DUALSTACK`, `IP_BLOCKED_OR_BLACKHOLED`, `TLS_DPI_SNI_RST`, `TLS_DPI_THROTTLE_16KB`, `TLS_CERT_MITM_OR_INVALID`, `L7_WAF_OR_GEO_BLOCK`).
- **Zero-CGO Single Binary CLI (`cmd/vantaprobe`)**:
  - `vantaprobe probe <dns|tcp|tls|http> <target>`
  - `vantaprobe diag --profile <file.yaml> [--out report.json]`

## Quick Start

```bash
# Build (pure Go, zero CGO)
CGO_ENABLED=0 go build -o vantaprobe ./cmd/vantaprobe

# Single targeted probes
./vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query
./vantaprobe probe tcp login.example.com --port 443 --ipv4
./vantaprobe probe tls login.example.com --control-sni example.com
./vantaprobe probe http https://login.example.com/health --check-stall

# Full multi-layer diagnostic profile with JSON bundle export
./vantaprobe diag --profile configs/profiles/ru-dpi-check.yaml --out report.json
```

## Testing (Zero External Network Required)

All unit and end-to-end tests run deterministically against pure-Go local fault simulators (`test/sim`):

```bash
go test -race -v ./...
```
