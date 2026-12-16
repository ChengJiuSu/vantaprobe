# Global Game-Ops Regional Failure Signatures (RU / SEA / EU)

Use this matrix when coding rules in `pkg/diagnose` or triaging player reports.

---

## 1. Russia (RU) — High-Frequency Signatures

Key ISPs/ASNs to watch: Rostelecom (`AS12389`), MTS (`AS8359`), MegaFon (`AS31133`), Beeline/VimpelCom (`AS3216`), ER-Telecom (`AS9049`), TTK (`AS20485`).

| Signature | Probe Evidence | Verdict Code | Typical Mitigation |
| :--- | :--- | :--- | :--- |
| **TSPU SNI Block (RST/Drop)** | DNS OK; TCP 3-way handshake OK; TLS `ClientHello` with game/CDN SNI gets immediate `ECONNRESET`, `EOF`, or timeout; same IP with neutral SNI does not RST | `TLS_DPI_SNI_RST` | Switch login/patch domain & CDN vendor (avoid flagged shared CDN SNIs); use dedicated non-blocked edge IP/domain; verify ECH/TLS profile |
| **TSPU 16KB Throttle / Stall** | TCP + TLS handshake succeed; HTTP/HTTPS response delivers ~14-20KB quickly then stalls to timeout (`ThroughputKBps -> 0`) | `TLS_DPI_THROTTLE_16KB` | Happens heavily on blocked cloud/CDN ASNs (e.g., Cloudflare/Hetzner/AWS ranges). Migrate RU login & patch traffic to RU-accessible CDN / direct peering PoP |
| **Cloud/CDN CIDR Block** | DNS resolves to known cloud/CDN IP; TCP SYN times out across all ports (`443`, `80`, game ports); MTR stops at ISP/border hop | `IP_BLOCKED_OR_BLACKHOLED` | Geo-DNS steer RU users away from blocked IP pools to dedicated RU-reachable ingress IPs |
| **UDP / QUIC Blocking** | TCP/HTTPS to gateway works; QUIC/HTTP3 or UDP game handshake suffers 100% timeout or >50% loss | `UDP_BLOCKED_OR_THROTTLED` | Force HTTP/2 (disable HTTP/3) for login/patch; offer TCP fallback or alternate game transport port for RU region |
| **ISP DNS Spoofing** | Local DNS returns sinkhole IP / ISP block-page IP / `NXDOMAIN`, while DoH (`1.1.1.1`/`8.8.8.8` or Yandex/Quad9) returns valid game IP | `DNS_POISONING_OR_HIJACK` | Implement HTTP-DNS / DoH fallback inside game client; use clean domain without blocked root/CNAME |

---

## 2. Southeast Asia (SEA) — High-Frequency Signatures

Key markets & ISPs: Indonesia (Telkom/IndiHome `AS7713`, Telkomsel `AS23693`, XL, Biznet), Vietnam (VNPT `AS45899`, Viettel `AS7552`, FPT `AS18403`), Philippines (PLDT `AS9299`, Globe `AS4775`), Thailand (AIS, True), Malaysia (TM).

| Signature | Probe Evidence | Verdict Code | Typical Mitigation |
| :--- | :--- | :--- | :--- |
| **Submarine Cable Cut / Congestion** | Sudden RTT jump (+80~200ms) and sustained 3-15% loss starting at international gateway hop on specific ISP (e.g., VNPT/PLDT -> SG) | `PEERING_CONGESTION_OR_DETOUR` | Activate multi-cloud / Global Accelerator / backup transit (e.g., steer via HK or alternate cloud backbone) |
| **Asymmetric / Cross-Continent Detour** | Player in ID/VN/PH connecting to SG game server has MTR hops traversing US West (`LAX`/`SJC`) or Japan/HK; RTT > 180ms for a <40ms geo distance | `DNS_SUBOPTIMAL_CDN_ROUTING` / `PEERING_CONGESTION_OR_DETOUR` | Fix Geo-DNS EDNS0-Client-Subnet accuracy; add local ISP peering / Anycast edge in SG/ID/VN |
| **ISP DNS Hijack / Transparent Proxy** | Local DNS returns ISP block IP (e.g., Indonesia Kominfo/Trust+ IP) or HTTP 302 redirect to ISP landing page; TLS cert mismatch on hijack IP | `DNS_POISONING_OR_HIJACK` / `TLS_CERT_MITM` | Verify domain compliance/whitelist; enforce HTTPS + cert pinning + DoH/HTTP-DNS in client |
| **Aggressive CGNAT / UDP Timeout** | Login succeeds over HTTPS, initial UDP connect succeeds, then periodic disconnects or high jitter/loss on mobile 4G/5G | `UDP_BLOCKED_OR_THROTTLED` | Shorten UDP NAT keepalive interval (e.g., 15-20s); support connection migration / session ID independent of source port |
| **Mobile IPv6-Only + NAT64/DNS64 Failure** | Client has only IPv6 interface or broken IPv4 literal reachability; AAAA succeeds or DNS64 synthesizes `64:ff9b::/96` but hardcoded IPv4 fails | `IPV6_BROKEN_DUALSTACK` | Remove hardcoded IPv4 literals in game client; ensure dual-stack A + AAAA parity on login endpoints |

---

## 3. Europe (EU) — High-Frequency Signatures

Key markets & ISPs: Germany (Deutsche Telekom `AS3320`, Vodafone DE `AS3209`), France (Orange `AS3215`, Free `AS12322`), UK (BT, Virgin), Poland (Orange PL, Play), Turkey (Turk Telekom `AS9121`).

| Signature | Probe Evidence | Verdict Code | Typical Mitigation |
| :--- | :--- | :--- | :--- |
| **Peak-Hour Peering Congestion (e.g., DTAG)** | Normal during off-peak; 19:00-23:00 CET shows 3-10% sustained loss & RTT jitter starting at DTAG <-> transit/CDN boundary hop | `PEERING_CONGESTION_OR_DETOUR` | Route DTAG ASN via direct-peering CDN/cloud ingress or Frankfurt PoP with uncontested transit |
| **DS-Lite / PPPoE Path MTU Blackhole** | TCP handshake & small HTTP requests succeed; TLS with large cert chain or login/patch payloads (>1400B) hang indefinitely; PMTU probe <= 1452 or 1280 | `PATH_MTU_BLACKHOLE` | Clamp TCP MSS (`1360-1400`) on game edge load balancers; trim TLS certificate chain size; ensure ICMPv4 Type 3 Code 4 / ICMPv6 Type 2 are not dropped by edge firewall |
| **Broken IPv6 / Happy Eyeballs Delay** | IPv6 (`AAAA`) TCP/TLS times out while IPv4 (`A`) succeeds in <30ms; clients without proper RFC 8305 hang for 10-30s | `IPV6_BROKEN_DUALSTACK` | Fix origin/LB IPv6 route or remove broken `AAAA` record; implement RFC 8305 fast fallback in client |
| **Anycast / Geo-DNS PoP Drift** | User in DE/PL routed to distant PoP (e.g., `SJC` or `LHR`/`ARN`) causing elevated TTFB; HTTP `CF-Ray` / edge header confirms wrong PoP | `DNS_SUBOPTIMAL_CDN_ROUTING` | Check user resolver (remote VPN/DNS like 8.8.8.8 without ECS) or CDN BGP announcement |

---

## 4. MTR Interpretation Golden Rules (Avoid False Positives!)

When writing MTR classification rules in `pkg/diagnose`, NEVER flag a single intermediate hop with high loss if subsequent hops and the destination have 0% loss:
- **ICMP Rate-Limiting (Control-Plane Policing)**: Routers commonly drop ICMP Time-Exceeded replies while forwarding data plane traffic normally.
- **True Transit Loss**: Loss begins at hop `N` AND persists at similar or higher rates through hops `N+1 ... destination`.
- **Asymmetric Return Path**: A spike in RTT at hop `N` that drops back down at hop `N+1` indicates a slow return path from hop `N`, not congestion on the forward path.
