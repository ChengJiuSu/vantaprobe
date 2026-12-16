---
name: vantaprobe-region-diagnose
description: >-
  Provides global game-operations network failure taxonomy, regional ISP/DPI/routing
  fingerprints (Russia, Southeast Asia, Europe), and root-cause rule authoring
  guidance for VantaProbe (`pkg/diagnose`). Use when writing or tuning diagnostic
  classification rules, designing regional diagnostic profiles, or analyzing a
  player login/connection failure report from RU, SEA, or EU.
---

# VantaProbe Regional Network Diagnosis & Rule Authoring

Use this skill in two scenarios:
1. **Building/Updating Rules (`pkg/diagnose`)**: Translating regional failure patterns into deterministic Go classification rules and ops recommendations.
2. **Analyzing Real Incidents**: Interpreting a VantaProbe JSON diagnostic bundle or player logs from **Russia (RU)**, **Southeast Asia (SEA)**, or **Europe (EU)** to pinpoint root cause and remediation.

## Reference Knowledge

Read [regional-failure-signatures.md](./references/regional-failure-signatures.md) for the full evidence matrix covering RU (TSPU/DPI/RKN), SEA (submarine cables/CGNAT/DNS hijack/NAT64), and EU (DTAG peering/DS-Lite MTU/Happy Eyeballs).

## Workflow A: Writing or Updating a Diagnostic Rule (`pkg/diagnose`)

1. **Require Multi-Signal Corroboration**: Never classify a high-impact verdict (e.g., `TLS_DPI_SNI_RST`, `DNS_POISONING_OR_HIJACK`) from a single ambiguous timeout. Combine at least two signals (for example: TCP connect succeeded + target SNI RST + control SNI did not RST).
2. **Preserve Rule Precedence (Bottom-Up L3 -> L7)**:
   - Evaluate lower layers first so a DNS failure isn't misreported as an HTTP 500 or TLS error:
     `DNS` -> `IPv4/IPv6 Reachability` -> `TCP / IP Block` -> `PMTU` -> `TLS / DPI` -> `UDP / QUIC` -> `MTR Route/Peering` -> `HTTP / WAF`.
3. **Output Structured Verdicts**:
   Every rule must return:
   - `Code` (stable enum, e.g., `TLS_DPI_SNI_RST`)
   - `Severity` (`critical`, `warning`, `info`)
   - `Confidence` (`0.0` - `1.0`)
   - `Summary` (clear ops-facing diagnosis)
   - `Evidence` (list of exact probe observations that fired the rule)
   - `Recommendations` (actionable mitigations for game ops / player support)
4. **Add Fixture Tests**: Create a JSON fixture in `pkg/diagnose/testdata/` representing the regional failure scenario and assert exact verdict code and minimum confidence.

## Workflow B: Triaging a Player Failure Report

1. **Inspect Client Context**: Check `country`, `asn`, `isp`, `dual_stack` (IPv4/IPv6), and local DNS server IP.
2. **Walk the Layer Funnel**:
   - **DNS**: Compare system DNS answer vs DoH/control DNS. Check for private/sinkhole IPs (`127.0.0.1`, `0.0.0.0`, `10.x`, known block pages) or out-of-region CDN IPs.
   - **L4 TCP & IPv6**: Compare IPv4 vs IPv6 results separately.
   - **L4.5 TLS/DPI**: Check TCP OK -> TLS RST/EOF or body stall around 16KB; check cert issuer/SPKI.
   - **L4 UDP/QUIC**: Compare UDP/QUIC loss vs TCP stability.
   - **L3 MTR & PMTU**: Locate first hop where loss starts and *persists* through to destination (ignore isolated ICMP-rate-limited intermediate hops that do not carry loss to later hops!). Check ASN detouring and PMTU < 1452.
   - **L7 HTTP**: Inspect status code (`403`/`451`/`52x`), `CF-Ray`/CDN PoP code, and response body signature.
3. **Compare Against Regional Baseline**: Diff the player's report against healthy PoP probes in the same Country/ASN to isolate **Single-User Local** vs **ISP/ASN Regional** vs **Server/CDN Origin** fault.
4. **Deliver Concise Triage Output**: Verdict, confidence, key evidence lines, scope estimate, and immediate mitigation options.
