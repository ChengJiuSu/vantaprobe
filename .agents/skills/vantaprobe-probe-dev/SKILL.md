---
name: vantaprobe-probe-dev
description: >-
  Guides designing, implementing, extending, and testing Go network probers in
  VantaProbe (`pkg/probe/*`), including DNS, TCP, TLS/SNI-DPI, HTTP/H2/H3,
  UDP/QUIC, MTR/Traceroute, and Path-MTU probes. Use whenever adding a new
  prober, modifying probe timing/error collection, handling dual-stack IPv4/IPv6
  or unprivileged socket fallbacks, or writing unit tests for probes.
---

# VantaProbe Go Probe Development Guide

Use this workflow whenever implementing or modifying a network prober under `pkg/probe/<protocol>/`.

## Prerequisites

Read [probe-contract.md](./references/probe-contract.md) before writing code to confirm the standard `Prober` interface, error taxonomy, timing breakdown schema, and OS/privilege fallback rules.

## Workflow

### 1. Design the Probe Spec & Result Fields
1. Define typed request options (`Config`) and protocol-specific metrics (`Details`) embedded in or attached to the shared `model.ProbeResult`.
2. Enforce **strict stage isolation**:
   - Never rely on implicit Go `net.Dial` Happy Eyeballs when probing IPv4 vs IPv6; explicitly dial `"tcp4"`/`"udp4"` or `"tcp6"`/`"udp6"` with a resolved IP literal.
   - Always honor `ctx.Done()` and per-stage deadlines (DNS, Dial, TLS Handshake, Read/TTFB) so a hung middlebox never leaks goroutines or sockets.
3. Capture **raw diagnostic evidence** needed by `pkg/diagnose` (e.g., syscall `errno` like `ECONNRESET`/`ETIMEDOUT`, TLS alert code, bytes read before stall, remote IP, peer cert SPKI hash, hop ASN list).

### 2. Implement Privilege-Safe & Cross-Platform Fallbacks
- VantaProbe must compile cleanly without CGO (`CGO_ENABLED=0`) for Linux, Windows, and macOS.
- Any raw-socket capability (`ICMP`, custom `IP_TTL`, `IP_MTU_DISCOVER` / DF bit) must:
  1. Isolate OS-specific socket options in build-tagged files (`*_linux.go`, `*_windows.go`, `*_darwin.go`, `*_other.go`).
  2. Detect `EPERM`/`EACCES` and degrade gracefully (e.g., unprivileged `udp4` ICMP socket on Linux, TCP/UDP traceroute fallback, or explicit `CapabilityDegraded` flag in result metadata) rather than crashing.

### 3. Implement Deterministic Local Tests (Zero External Network)
- Unit tests under `pkg/probe/<protocol>/*_test.go` MUST NOT depend on public internet hosts (`google.com`, `1.1.1.1`, etc.).
- Spin up local `127.0.0.1:0` / `[::1]:0` listeners (or `miekg/dns` mock server, custom TLS listener, fault-injecting TCP server that resets after `ClientHello` or stalls after 16KB) to test:
  1. Happy path + accurate stage timing capture
  2. Timeout & context cancellation (verify no leaked connections/goroutines)
  3. Specific failure signatures (RST, EOF, cert mismatch, NXDOMAIN, packet loss)

### 4. Register & Wire
- Register the prober in the central registry (`pkg/probe/registry.go`) with its canonical protocol name (`dns`, `tcp`, `tls`, `http`, `udp`, `mtr`, `pmtu`).
- Expose a matching subcommand flag or profile target type in `cmd/vantaprobe` if user-facing.

## Validation Checklist

Run the following before considering the prober done:
1. `go test -race -v ./pkg/probe/...`
2. Cross-compile check without CGO:
   - `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...`
   - `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...`
3. Verify every failure path maps to a structured error code in [probe-contract.md](./references/probe-contract.md) instead of returning only an opaque error string.
