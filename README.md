# VantaProbe

**VantaProbe** is an open-source, pure-Go network probing and automated root-cause diagnostic platform tailored for global game operations — focusing on player-side and ISP-edge anomalies across **Russia (RU)**, **Southeast Asia (SEA)**, and **Europe (EU)**.

> Architecture & Roadmap: [docs/architecture-plan.md](./docs/architecture-plan.md)

## Implemented Capabilities (Phase 1 + Phase 2)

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
- **Zero-CGO Single Binary CLI (`cmd/vantaprobe`)**:
  - `vantaprobe probe <dns|tcp|tls|http|udp|quic|mtr|pmtu> <target>`
  - `vantaprobe diag --profile <file.yaml> [--geoip-asn ...] [--out report.json]`

## Quick Start

```bash
# Build (pure Go, zero CGO)
CGO_ENABLED=0 go build -o vantaprobe ./cmd/vantaprobe

# Targeted single-layer probes
./vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query
./vantaprobe probe tls login.example.com --control-sni example.com
./vantaprobe probe http https://login.example.com/health --check-stall
./vantaprobe probe udp battle.example.com --port 9000 --udp-count 10
./vantaprobe probe quic https://api.example.com/health
./vantaprobe probe mtr login.example.com --geoip-asn GeoLite2-ASN.mmdb
./vantaprobe probe pmtu eu-login.example.com --pmtu-min 1280 --pmtu-max 1500

# Full multi-layer diagnostic profiles with JSON bundle export
./vantaprobe diag --profile configs/profiles/ru-dpi-check.yaml --out report.json
./vantaprobe diag --profile configs/profiles/sea-eu-routing.yaml --geoip-asn GeoLite2-ASN.mmdb --out report.json
```

## Testing (Zero External Network Required)

All unit and end-to-end tests run deterministically against pure-Go local fault simulators (`test/sim`):

```bash
go test -race -v ./...
```
