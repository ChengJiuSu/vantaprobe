---
name: vantaprobe-net-sim
description: >-
  Guides local network fault simulation and end-to-end verification for
  VantaProbe probes and diagnostic rules without relying on live broken ISPs.
  Use when reproducing RU/SEA/EU network failures locally (DPI SNI RST, 16KB
  throttle, DNS poisoning, UDP packet loss/jitter, MTU blackhole, IPv6 blackhole)
  or building integration tests under `test/`.
---

# VantaProbe Local Network Fault Simulation Workflow

Use this skill when building or running repeatable fault-injection tests to verify that VantaProbe's probers (`pkg/probe`) and root-cause engine (`pkg/diagnose`) detect real-world global game-ops failures accurately.

## Reference Scenarios

Read [fault-scenarios.md](./references/fault-scenarios.md) for the exact implementation blueprint of each simulated failure mode.

## Strategy: Two-Tier Simulation

Prefer **Tier 1 (Pure-Go In-Process Fault Proxies)** for unit tests and CI because it requires **zero root privileges**, runs identically on Linux/macOS/Windows, and finishes in milliseconds. Use **Tier 2 (Linux `netns` + `tc netem` + `iptables`)** only when validating kernel-level L3 behaviors (Path MTU DF-bit drops, real ICMP Time-Exceeded hops, kernel-level packet loss).

### Tier 1: Pure-Go Fault-Injection Test Harness (`test/sim/` or `*_test.go`)
1. **DPI SNI RST Simulator**: Local TCP listener that peeks the TLS `ClientHello`, extracts SNI, and immediately sends `TCP RST` (`SetLinger(0)` + `Close()`) when SNI matches a blocked pattern, while forwarding or completing TLS for a neutral control SNI.
2. **16KB DPI Throttle Simulator**: Local TLS/HTTP server that writes headers + 16KB of body immediately, then blocks on a channel until client timeout (`HTTP_BODY_STALL` / `TLS_DPI_THROTTLE_16KB`).
3. **DNS Poisoning Simulator**: Two local `miekg/dns` UDP/TCP servers — one "ISP resolver" returning a sinkhole IP (`127.0.0.2` or `NXDOMAIN`), and one "control DoH/DNS resolver" returning the real test listener IP.
4. **UDP Loss / Jitter / Reorder Simulator**: Local `net.PacketConn` echo proxy that drops deterministic packet sequences (e.g., 30% loss), injects artificial delay jitter, or swaps packet order.
5. **WAF / Geo-Block Simulator**: Local `httptest.NewTLSServer` returning `403`/`451` with synthetic CDN headers (`CF-Ray`, `Server: cloudflare`).

### Tier 2: Linux Kernel-Level Simulation (Privileged Dev/VM Only)
- Only invoke when running inside a Linux environment with `CAP_NET_ADMIN` (never assume root in CI or sandbox!).
- Always isolate rules inside a dedicated network namespace (`ip netns add vp-sim`) so host networking is never polluted, and clean up with `trap "ip netns del vp-sim" EXIT`.

## Validation Steps

1. Run simulated fault tests with race detector enabled:
   `go test -race -v ./test/... ./pkg/probe/... ./pkg/diagnose/...`
2. Verify **both true positives and true negatives**:
   - Fault ON -> expected `ErrorCode` and `VerdictCode` triggered with high confidence (`>= 0.8`).
   - Fault OFF (baseline healthy mock) -> `Success=true` and zero false-positive critical verdicts.
3. Verify cleanup: no stray listeners, goroutine leaks, or leftover network namespaces.
