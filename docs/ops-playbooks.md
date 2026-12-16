# Global Game-Ops Troubleshooting Playbooks (RU / SEA / EU)

This runbook maps VantaProbe's automated `VerdictCode` and `IncidentScope` outputs to concrete operational actions.

---

## 1. Incident Scope Decision Matrix (Baseline Diff)

When a player uploads a diagnostic report (`vantaprobe diag --upload ...`), always check `scope` first:

| Scope | Meaning | First Operational Action |
| :--- | :--- | :--- |
| **`SINGLE_USER_LOCAL`** | Same-ASN / regional PoP baselines are healthy (>=80%). | Guide support to check player-local factors: ISP/router DNS, VPN/accelerator leftovers, antivirus TLS scanning, local firewall. Do **not** page backend SRE. |
| **`ISP_REGIONAL_OUTAGE`** | Same-ASN PoP baselines fail (<60%) while other ASNs/regions remain healthy. | Confirm ASN cluster on VantaProbe Console (`/api/v1/summary`); switch Geo-DNS / CDN steering for the impacted ASN or activate backup regional ingress. |
| **`ORIGIN_OR_CDN_OUTAGE`** | Multiple regions/ASNs fail simultaneously (<60%). | Escalate immediately to game backend / CDN incident response; inspect origin health, certificates, and edge WAF rules. |

---

## 2. Regional Verdict Runbooks

### Russia (RU)
- **`TLS_DPI_SNI_RST`**: TCP handshake succeeds, target SNI resets (`ECONNRESET`/`EOF`), neutral control SNI on the same IP responds normally.
  - **Action**: Move RU login/patch hostnames off flagged shared CDN SNIs; allocate dedicated RU-accessible domain/ingress IP via Geo-DNS.
- **`TLS_DPI_THROTTLE_16KB`**: TLS and HTTP headers succeed, response stalls around ~16KB.
  - **Action**: Usually targets blocked cloud/CDN IP pools (Cloudflare/Hetzner/AWS). Route RU patch downloads and login APIs through unthrottled regional PoPs.
- **`QUIC_BLOCKED_OR_FAILED`** / **`UDP_BLOCKED_OR_THROTTLED`**: TCP/H2 works while UDP/QUIC fails.
  - **Action**: Disable HTTP/3 (`Alt-Svc`) for RU; enable TCP fallback or alternate UDP gateway port in client config.

### Southeast Asia (SEA)
- **`DNS_POISONING_OR_HIJACK`**: Local ISP DNS returns private/sinkhole IP or `NXDOMAIN` while DoH control succeeds.
  - **Action**: Enable client-side HTTP-DNS / DoH fallback; verify domain compliance on regional blocklists (e.g., Indonesia Kominfo).
- **`PEERING_CONGESTION_OR_DETOUR`**: MTR shows SEA-to-SEA path detouring through `US` or sustained loss starting at international transit ASN.
  - **Action**: Verify EDNS0-Client-Subnet Geo-DNS accuracy; enable Global Accelerator / alternate submarine transit PoP.
- **`UDP_BLOCKED_OR_THROTTLED`** (mobile 4G/5G CGNAT): High jitter/reordering or periodic disconnects.
  - **Action**: Shorten UDP keepalive to 15–20s; make game session tokens independent of client NAT source port.

### Europe (EU)
- **`PATH_MTU_BLACKHOLE`**: Discovered PMTU < 1450B (often ~1380–1452B on German/EU DS-Lite or PPPoE), TCP OK while large TLS cert / login payload stalls.
  - **Action**: Clamp TCP MSS (`1360-1400`) on edge load balancers; trim TLS certificate chain; allow ICMPv4 Type 3 Code 4 and ICMPv6 Type 2 through edge firewalls.
- **`PEERING_CONGESTION_OR_DETOUR`** (evening peak 19:00–23:00 CET, e.g., DTAG `AS3320`): Sustained loss starting at ISP peering border hop and persisting to destination.
  - **Action**: Steer impacted ASN onto direct-peering CDN or uncontested Frankfurt transit.
- **`IPV6_BROKEN_DUALSTACK`**: IPv6 (`AAAA`) times out while IPv4 (`A`) succeeds cleanly.
  - **Action**: Repair origin/LB IPv6 route or remove broken `AAAA` record; ensure client implements RFC 8305 fast fallback.
