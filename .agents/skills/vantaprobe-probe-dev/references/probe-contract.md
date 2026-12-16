# VantaProbe Prober Contract & Engineering Reference

## 1. Core Interface Convention

Every prober in `pkg/probe/<proto>` should implement a minimal, stateless, concurrency-safe contract:

```go
package probe

import (
    "context"
    "vantaprobe/pkg/model"
)

type Prober interface {
    // Name returns the canonical protocol identifier: "dns", "tcp", "tls", "http", "udp", "mtr", "pmtu".
    Name() string
    // Probe executes a single diagnostic probe and always returns a structured ProbeResult.
    // Network/target failures should be encoded in ProbeResult.Success=false and ProbeResult.ErrorCode;
    // return a non-nil Go error only for invalid inputs or unrecoverable local runtime errors.
    Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error)
}
```

## 2. Canonical Probe Error Codes

Normalize low-level OS/Go errors into stable codes consumed by `pkg/diagnose`:

| ErrorCode | Meaning / Trigger Condition |
| :--- | :--- |
| `DNS_NXDOMAIN` | Resolver returned `NXDOMAIN` |
| `DNS_SERVFAIL` | Resolver returned `SERVFAIL` or `REFUSED` |
| `DNS_TIMEOUT` | DNS query exceeded deadline |
| `TCP_TIMEOUT` | Dial timed out (`os.IsTimeout` / `context.DeadlineExceeded`) |
| `TCP_CONN_REFUSED` | Target port actively refused (`ECONNREFUSED`) |
| `TCP_NET_UNREACHABLE` | Routing unreachable (`ENETUNREACH` / `EHOSTUNREACH`) |
| `TCP_RST` | Connection reset by peer or middlebox (`ECONNRESET`) |
| `TLS_HANDSHAKE_RST` | Reset immediately after `ClientHello` (strong DPI signal) |
| `TLS_HANDSHAKE_EOF` | Immediate unexpected EOF during TLS handshake |
| `TLS_HANDSHAKE_TIMEOUT` | TCP connected, TLS handshake stalled until deadline |
| `TLS_CERT_INVALID` | Expired, hostname mismatch, unknown CA, or SPKI pin mismatch |
| `HTTP_TTFB_TIMEOUT` | Request sent, headers never arrived |
| `HTTP_BODY_STALL` | Headers/initial bytes arrived, stream stalled mid-body (e.g., ~16KB DPI cap) |
| `HTTP_BAD_STATUS` | Unexpected status (capture exact code: 403, 451, 520-526, etc.) |
| `UDP_TIMEOUT` | No UDP reply received within timeout |
| `UDP_HIGH_LOSS` | Loss ratio exceeded configured threshold |
| `PMTU_REDUCED` | Effective path MTU significantly below 1500 (e.g., <= 1452 or 1280) |
| `PRIVILEGE_DEGRADED` | Probe succeeded only in unprivileged fallback mode (warning metadata) |

## 3. Protocol-Specific Implementation Notes

### DNS (`pkg/probe/dns`)
- Query both **system resolver** and at least one **control resolver** (DoH/DoT or explicit `1.1.1.1`/`8.8.8.8`) when running diagnostic profiles.
- Separate `A` and `AAAA` queries explicitly; record TTL, CNAME chain, resolver IP used, and raw RCODE.

### TCP (`pkg/probe/tcp`)
- Accept an already-resolved IP or resolve beforehand, then dial with `tcp4` or `tcp6` explicitly.
- Record `SYN -> SYN-ACK` latency as `ConnectMS`.
- Distinguish between `ECONNREFUSED` (host reached, port closed) vs `ETIMEDOUT` (packet dropped / blackholed) vs `ECONNRESET` (middlebox or firewall RST).

### TLS & DPI/SNI Differential Probe (`pkg/probe/tls`)
- Always perform TCP dial first (`net.Dialer.DialContext`), record `TCPConnectMS`, then wrap with `tls.Client` and call `HandshakeContext` so TCP failures and TLS/DPI failures are never conflated.
- For DPI SNI differential tests:
  1. Probe target IP with **target SNI** (`login.game.example`).
  2. Probe the **same IP** with a neutral **control SNI** (e.g., a harmless domain or IP/missing SNI).
  3. If TCP succeeds for both, control SNI gets a normal TLS response/cert mismatch, while target SNI gets `ECONNRESET`/`EOF`/timeout -> strong `TLS_DPI_SNI_RST` signature.
- For 16KB throttle detection: optionally read up to 64KB of a known endpoint and record `BytesRead`, `FirstByteMS`, `ThroughputKBps`, and `StalledAtBytes`.

### HTTP (`pkg/probe/http`)
- Use `net/http/httptrace.ClientTrace` to capture `DNSMS`, `TCPMS`, `TLSMS`, `TTFBMS`, `TotalMS`.
- Disable connection reuse (`DisableKeepAlives: true`) per probe execution so timings reflect cold-start user experience.
- Support explicit `ResolveIP` override (`DialContext` pinning) to test specific CDN PoPs / Anycast nodes while preserving `Host` header and TLS `ServerName`.
- Capture key edge/WAF headers (`Server`, `CF-Ray`, `X-Cache`, `Via`, `Alt-Svc`) without storing user auth headers.

### UDP & QUIC (`pkg/probe/udp`)
- Send a configurable probe burst (default: 10 packets spaced 50-100ms apart) with sequence numbers & timestamps.
- Compute: `Sent`, `Received`, `LossPercent`, `MinMS`, `AvgMS`, `P95MS`, `JitterMS` (RFC 3550 interarrival jitter), `OutOfOrderCount`.
- Support custom hex payload + expected response prefix so game ops can test real game gateway UDP handshake packets.

### MTR / Traceroute (`pkg/probe/mtr`)
- Prefer Paris/Dublin-style stable flow tuple (constant src/dst port or ICMP ID) to avoid ECMP false hops.
- Enrich each hop IP offline via `internal/geoip` (`ASN`, `ISP`, `Country`, `City`) and mark ASN boundary transitions.

### Path MTU (`pkg/probe/pmtu`)
- Set Don't Fragment (DF) flag (`IP_MTU_DISCOVER=IP_PMTUDISC_DO` on Linux; `IP_DONTFRAGMENT` on Windows/Darwin) and binary-search payload sizes between `1280` and `1500` bytes.
