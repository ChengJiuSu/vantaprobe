# VantaProbe Local Fault-Simulation Scenarios Blueprint

## 1. Pure-Go DPI SNI RST Trigger (Zero-Privilege)

How to trigger a genuine OS-level `TCP RST` (`ECONNRESET`) in Go tests on localhost:
1. Accept incoming `*net.TCPConn`.
2. Read the first TLS record (parse record header `0x16 0x03 ...` and extract SNI extension `0x00 0x00` from `ClientHello`).
3. If SNI matches blocked target (e.g., `blocked-login.game.test`):
   ```go
   _ = tcpConn.SetLinger(0) // Forces kernel to send TCP RST instead of FIN
   _ = tcpConn.Close()
   ```
4. If SNI is the control domain (e.g., `control.game.test`): hand the buffered `net.Conn` into `tls.Server(conn, cfg)` so the handshake completes normally (or returns cert mismatch without RST).
5. **Expected VantaProbe Output**:
   - Target SNI probe: `TCPConnectMS > 0`, `ErrorCode = TLS_HANDSHAKE_RST`
   - Control SNI probe: `ErrorCode != TLS_HANDSHAKE_RST`
   - Diagnostic verdict: `TLS_DPI_SNI_RST`

## 2. Pure-Go 16KB DPI Stall / Throttle Simulator

1. Serve an HTTPS endpoint with `Content-Length: 65536`.
2. Write 16,384 bytes (`flusher.Flush()`), then wait on `<-r.Context().Done()`.
3. **Expected VantaProbe Output**:
   - `TLS` OK, `TTFBMS` fast, `BytesRead` in `[14000, 18000]`, `ErrorCode = HTTP_BODY_STALL`.
   - Diagnostic verdict: `TLS_DPI_THROTTLE_16KB`.

## 3. Pure-Go DNS Poisoning / Hijack Simulator

1. Start mock "local ISP DNS" on `127.0.0.1:<p1>` returning `10.10.10.10` (or `NXDOMAIN`) for `login.game.test`.
2. Start mock "control DNS / DoH" on `127.0.0.1:<p2>` returning `127.0.0.1` (bound to healthy TLS test server).
3. **Expected VantaProbe Output**:
   - Local vs Control answer divergence detected.
   - Diagnostic verdict: `DNS_POISONING_OR_HIJACK`.

## 4. Pure-Go UDP Loss / Jitter / Out-of-Order Simulator

1. Bind `net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1), Port: 0})`.
2. Maintain deterministic behavior keyed by packet sequence number:
   - Drop every 3rd packet -> ~33% loss
   - Sleep `seq%2 * 40ms` -> measurable jitter
   - Buffer packet `N` and echo after packet `N+1` -> out-of-order count >= 1
3. **Expected VantaProbe Output**:
   - `LossPercent >= 30`, `JitterMS > 10`, `OutOfOrderCount >= 1`
   - Diagnostic verdict: `UDP_BLOCKED_OR_THROTTLED`.

## 5. Linux `netns` + `tc netem` + MTU Blackhole (Privileged Reference)

For validating real L3 MTU blackhole (`PATH_MTU_BLACKHOLE`) and transit jitter on a Linux dev VM (requires `CAP_NET_ADMIN`):

```bash
# Create isolated client <-> router <-> server namespaces connected via veth pairs
# Lower router->server veth MTU to 1380 and drop ICMP Fragmentation Needed on router:
ip netns exec vp-router ip link set veth-srv mtu 1380
ip netns exec vp-router iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP

# Add SEA-like latency & packet loss on router egress:
ip netns exec vp-router tc qdisc add dev veth-srv root netem delay 140ms 25ms loss 5%
```

Always tear down namespaces after tests:
```bash
ip netns del vp-client 2>/dev/null || true
ip netns del vp-router 2>/dev/null || true
ip netns del vp-server 2>/dev/null || true
```
