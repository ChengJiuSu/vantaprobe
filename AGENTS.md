# VantaProbe Workspace Guidelines

VantaProbe is an open-source Go global network probing & root-cause diagnostic platform tailored for global game operations (with deep focus on Russia, Southeast Asia, and Europe player-side and ISP-edge anomalies).

## Key Reference
- Architecture & Roadmap: [docs/architecture-plan.md](./docs/architecture-plan.md)

## Core Engineering Rules
1. **Pure Go / Zero-CGO Default**: Keep builds compatible with `CGO_ENABLED=0` across Linux, Windows, and macOS.
2. **Strict Package Boundaries**: `pkg/` (`pkg/model`, `pkg/probe`, `pkg/diagnose`) MUST remain reusable libraries and MUST NOT import `internal/`.
3. **Zero-Flake Tests**: Unit tests in `pkg/probe` and `pkg/diagnose` must run against local mock listeners / fault simulators (`127.0.0.1` / `[::1]`) without depending on public internet reachability.
4. **Privilege-Safe Fallbacks**: Raw-socket features (ICMP, MTR, PMTU) must degrade gracefully when running without `root`/`CAP_NET_RAW`.
5. **Privacy by Default**: Never persist player auth headers (`Authorization`, `Cookie`, game tokens) in diagnostic reports.

## Project Skills (Use When Relevant)
- `vantaprobe-probe-dev`: Adding or modifying Go probers in `pkg/probe/*` (DNS, TCP, TLS/DPI, HTTP/H3, UDP/QUIC, MTR, PMTU).
- `vantaprobe-region-diagnose`: Authoring/tuning diagnostic classification rules in `pkg/diagnose` or triaging real RU/SEA/EU player failure reports.
- `vantaprobe-arch-module`: Scaffolding new packages, CLI commands, APIs, Agent-Server protocols, or storage adapters.
- `vantaprobe-net-sim`: Building or running local network fault-injection simulations (DPI SNI RST, 16KB stall, DNS poisoning, UDP loss/jitter, MTU blackhole).
