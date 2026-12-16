package diagnose

import (
	"fmt"
	"strings"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// Analyze evaluates all layered probe outputs for a single target (L3 DNS -> L4 TCP -> L4.5 TLS/DPI -> L7 HTTP)
// and returns prioritized root-cause verdicts along with an overall healthy flag.
func Analyze(res *model.TargetDiagResult) ([]model.Verdict, bool) {
	if res == nil {
		return nil, false
	}

	var verdicts []model.Verdict

	// 1. Layer 3 / DNS: Poisoning / Hijacking vs General Resolution Failure
	if res.DNS != nil && res.DNS.DNS != nil {
		d := res.DNS.DNS
		if d.Diverged || d.HasSinkholeIP {
			ev := []string{
				fmt.Sprintf("local resolver (%s) returned IPs=%v rcode=%s", d.LocalResolver, d.LocalIPs, d.LocalRCode),
			}
			if d.ControlResolver != "" {
				ev = append(ev, fmt.Sprintf("control resolver (%s) returned IPs=%v rcode=%s", d.ControlResolver, d.ControlIPs, d.ControlRCode))
			}
			if d.DivergenceReason != "" {
				ev = append(ev, d.DivergenceReason)
			}
			conf := 0.85
			if d.Diverged && d.HasSinkholeIP {
				conf = 0.95
			} else if d.Diverged {
				conf = 0.92
			}
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictDNSPoisoningOrHijack,
				Severity:   model.SeverityCritical,
				Confidence: conf,
				Summary:    fmt.Sprintf("DNS poisoning or ISP hijack detected for %s", d.QueryHost),
				Evidence:   ev,
				Recommendations: []string{
					"Enable HTTP-DNS or DoH fallback inside the game client/launcher",
					"Verify whether the domain or its CNAME chain is listed on local ISP blocklists (RU RKN / SEA Kominfo)",
					"Test with an alternate clean login domain not sharing blocked root records",
				},
			})
		} else if !res.DNS.Success {
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictDNSResolutionFailed,
				Severity:   model.SeverityCritical,
				Confidence: 0.85,
				Summary:    fmt.Sprintf("DNS resolution failed for %s (%s)", d.QueryHost, res.DNS.ErrorCode),
				Evidence: []string{
					fmt.Sprintf("resolver=%s error=%s (%s)", d.LocalResolver, res.DNS.ErrorCode, res.DNS.ErrorMessage),
				},
				Recommendations: []string{
					"Verify authoritative DNS records and local DNS server reachability",
					"Advise player to test with public DNS (1.1.1.1 / 8.8.8.8) or client DoH",
				},
			})
		}
	}

	// 2. Layer 4 / Dual-Stack IPv6 Broken while IPv4 Works
	if res.TCPv6 != nil && !res.TCPv6.Success && res.TCPv4 != nil && res.TCPv4.Success {
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictIPv6BrokenDualStack,
			Severity:   model.SeverityWarning,
			Confidence: 0.90,
			Summary:    fmt.Sprintf("IPv6 path to %s failed while IPv4 succeeded (Happy Eyeballs fallback risk)", res.Target.Host),
			Evidence: []string{
				fmt.Sprintf("TCPv6 (%s) failed: %s (%s)", res.TCPv6.ResolvedIP, res.TCPv6.ErrorCode, res.TCPv6.ErrorMessage),
				fmt.Sprintf("TCPv4 (%s) succeeded in %.2fms", res.TCPv4.ResolvedIP, res.TCPv4.DurationMS),
			},
			Recommendations: []string{
				"Verify IPv6 routing and firewall rules on the game edge load balancer",
				"Ensure client implements RFC 8305 fast IPv4 fallback or temporarily remove broken AAAA records",
			},
		})
	}

	// 3. Layer 4 / IP Blocked or Blackholed (TCP fails when DNS was healthy)
	dnsPoisonedOrFailed := hasVerdict(verdicts, model.VerdictDNSPoisoningOrHijack) || hasVerdict(verdicts, model.VerdictDNSResolutionFailed)
	if !dnsPoisonedOrFailed && primaryTCPFailed(res) {
		pTCP := selectPrimaryTCP(res)
		if isBlockLikeTCPError(pTCP.ErrorCode) {
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictIPBlockedOrBlackholed,
				Severity:   model.SeverityCritical,
				Confidence: 0.85,
				Summary:    fmt.Sprintf("TCP connection to %s (%s) appears blocked or blackholed (%s)", res.Target.Host, pTCP.ResolvedIP, pTCP.ErrorCode),
				Evidence: []string{
					fmt.Sprintf("TCP connect to %s failed with %s after %.2fms: %s", pTCP.Target, pTCP.ErrorCode, pTCP.DurationMS, pTCP.ErrorMessage),
				},
				Recommendations: []string{
					"Check if the resolved cloud/CDN IP CIDR is blocked by regional ISPs (common on RU ISPs for shared Cloudflare/AWS/Hetzner ranges)",
					"Configure Geo-DNS to steer affected regions to dedicated reachable ingress IPs",
				},
			})
		}
	}

	// 3.5 Layer 3 / Path MTU Blackhole (EU DS-Lite / PPPoE / tunnel MTU reduction)
	if res.PMTU != nil && res.PMTU.PMTU != nil && !res.PMTU.PMTU.Unverifiable && res.PMTU.ErrorCode != model.ErrPMTUUnverifiable {
		pd := res.PMTU.PMTU
		if res.PMTU.ErrorCode == model.ErrPMTUReduced || (pd.DiscoveredMTU > 0 && pd.DiscoveredMTU < 1450) {
			conf := 0.86
			ev := []string{
				fmt.Sprintf("PMTU binary search discovered effective MTU=%d bytes (range %d..%d, method=%s)", pd.DiscoveredMTU, pd.MinMTU, pd.MaxMTU, pd.Method),
			}
			tcpOK := res.TCPv4 != nil && res.TCPv4.Success
			largeStall := (res.TLS != nil && res.TLS.ErrorCode == model.ErrTLSHandshakeTimeout) ||
				(res.HTTP != nil && (res.HTTP.ErrorCode == model.ErrHTTPTTFBTimeout || res.HTTP.ErrorCode == model.ErrHTTPBodyStall))
			if tcpOK && largeStall {
				conf = 0.94
				ev = append(ev, "TCP handshake succeeded while larger TLS/HTTP exchange stalled (classic Path MTU blackhole corroboration)")
			}
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictPathMTUBlackhole,
				Severity:   model.SeverityCritical,
				Confidence: conf,
				Summary:    fmt.Sprintf("Reduced Path MTU (%d bytes) / MTU blackhole detected toward %s", pd.DiscoveredMTU, res.Target.Host),
				Evidence:   ev,
				Recommendations: []string{
					"Clamp TCP MSS (1360-1400 bytes) on game edge load balancers (especially for EU DS-Lite / PPPoE ISPs)",
					"Trim TLS server certificate chains to avoid oversized multi-packet ServerHello/Certificate flights",
					"Ensure edge firewalls do not drop ICMPv4 Type 3 Code 4 or ICMPv6 Type 2 (Packet Too Big)",
				},
			})
		}
	}

	// 4. Layer 4.5 / TLS DPI SNI RST or Drop & Certificate MITM
	if res.TLS != nil && !res.TLS.Success && res.TLS.TLS != nil {
		td := res.TLS.TLS
		tcpOK := (res.TCPv4 != nil && res.TCPv4.Success) || (res.TCPv6 != nil && res.TCPv6.Success) || (td.TCPConnectMS > 0 && !isTCPDialCode(res.TLS.ErrorCode))

		if tcpOK && (res.TLS.ErrorCode == model.ErrTLSHandshakeRST || res.TLS.ErrorCode == model.ErrTLSHandshakeEOF || res.TLS.ErrorCode == model.ErrTLSHandshakeTimeout) {
			// Guard against false-positive DPI classification:
			// 1) If a control SNI was probed and ALSO failed (!TLSResponded), the fault is not SNI-specific DPI.
			// 2) A plain TLS timeout without a passing control SNI has insufficient evidence for SNI DPI.
			corroboratedDPI := td.ControlSNIResult != nil && td.ControlSNIResult.TLSResponded
			uncorroboratedRST := td.ControlSNIResult == nil && (res.TLS.ErrorCode == model.ErrTLSHandshakeRST || res.TLS.ErrorCode == model.ErrTLSHandshakeEOF)

			if corroboratedDPI || uncorroboratedRST {
				ev := []string{
					fmt.Sprintf("TCP connected to %s in %.2fms", td.RemoteAddr, td.TCPConnectMS),
					fmt.Sprintf("TLS ClientHello for SNI=%q failed with %s: %s", td.ServerName, res.TLS.ErrorCode, res.TLS.ErrorMessage),
				}
				conf := 0.75
				if corroboratedDPI {
					conf = 0.96
					ev = append(ev, fmt.Sprintf("control SNI=%q on the exact same IP received a valid TLS response in %.2fms (strong SNI-DPI signature)", td.ControlSNIResult.ControlSNI, td.ControlSNIResult.HandshakeMS))
				}
				verdicts = append(verdicts, model.Verdict{
					Code:       model.VerdictTLSDPISNIRST,
					Severity:   model.SeverityCritical,
					Confidence: conf,
					Summary:    fmt.Sprintf("TLS DPI/SNI interference detected for %s (%s)", td.ServerName, res.TLS.ErrorCode),
					Evidence:   ev,
					Recommendations: []string{
						"Migrate login/patch endpoints off flagged shared CDN SNIs or blocked cloud IP pools",
						"Deploy a regional dedicated domain/ingress for affected ISP/ASN cohorts (common under RU TSPU)",
					},
				})
			}
		} else if res.TLS.ErrorCode == model.ErrTLSCertInvalid {
			conf := 0.85
			ev := []string{
				fmt.Sprintf("TLS certificate verification failed for %s: %s", td.ServerName, res.TLS.ErrorMessage),
			}
			if td.CertIssuer != "" {
				ev = append(ev, fmt.Sprintf("observed cert subject=%q issuer=%q spki=%s", td.CertSubject, td.CertIssuer, td.CertSPKISHA256))
			}
			if td.SPKIMatch != nil && !*td.SPKIMatch {
				conf = 0.94
				ev = append(ev, "certificate SPKI fingerprint did not match expected server pin (possible TLS MITM)")
			}
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictTLSCertMITMOrInvalid,
				Severity:   model.SeverityCritical,
				Confidence: conf,
				Summary:    fmt.Sprintf("TLS certificate invalid or MITM interception detected for %s", td.ServerName),
				Evidence:   ev,
				Recommendations: []string{
					"Inspect observed CertIssuer for ISP block-page proxies, corporate proxies, or local antivirus TLS inspection",
					"Verify origin/CDN certificate validity and full intermediate chain",
				},
			})
		}
	}

	// 5. Layer 7 / HTTP 16KB DPI Throttle, WAF/Geo-Block, and Origin 5xx
	if res.HTTP != nil && !res.HTTP.Success && res.HTTP.HTTP != nil {
		hd := res.HTTP.HTTP
		if res.HTTP.ErrorCode == model.ErrHTTPBodyStall && hd.StalledAtBytes >= 8192 && hd.StalledAtBytes <= 24576 {
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictTLSDPIThrottle16KB,
				Severity:   model.SeverityCritical,
				Confidence: 0.92,
				Summary:    fmt.Sprintf("Mid-stream connection stall at ~%d bytes detected (classic ~16KB DPI throttling signature)", hd.StalledAtBytes),
				Evidence: []string{
					fmt.Sprintf("TLS/HTTP headers succeeded (status=%d, ttfb=%.2fms)", hd.StatusCode, hd.TTFBMS),
					fmt.Sprintf("response body stalled after %d bytes (error=%s)", hd.StalledAtBytes, res.HTTP.ErrorMessage),
				},
				Recommendations: []string{
					"Check if target IP belongs to cloud/CDN ranges subject to RU TSPU 16KB throttling (e.g., Cloudflare/Hetzner/AWS)",
					"Route affected regional login and patch downloads through an unthrottled regional PoP or direct peering CDN",
				},
			})
		} else if res.HTTP.ErrorCode == model.ErrHTTPBadStatus && (hd.StatusCode == 403 || hd.StatusCode == 451) {
			conf := 0.82
			ev := []string{
				fmt.Sprintf("HTTP %s returned status %d", hd.URL, hd.StatusCode),
			}
			if ray, ok := hd.SafeHeaders["Cf-Ray"]; ok {
				conf = 0.92
				ev = append(ev, fmt.Sprintf("Cloudflare edge header CF-Ray=%s Server=%s", ray, hd.SafeHeaders["Server"]))
			} else if srv, ok := hd.SafeHeaders["Server"]; ok {
				ev = append(ev, fmt.Sprintf("edge Server=%s", srv))
			}
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictL7WAFOrGeoBlock,
				Severity:   model.SeverityCritical,
				Confidence: conf,
				Summary:    fmt.Sprintf("Application-layer WAF or Geo-block (HTTP %d) detected for %s", hd.StatusCode, res.Target.Host),
				Evidence:   ev,
				Recommendations: []string{
					"Review CDN WAF rules, bot-fight mode, and ASN/country geo-blocking policies for the player's ASN",
					"Correlate CF-Ray / edge request ID in CDN security logs to identify the exact triggered rule",
				},
			})
		} else if (hd.StatusCode >= 500 && hd.StatusCode < 600) || res.HTTP.ErrorCode == model.ErrHTTPTTFBTimeout {
			// A low-severity warning (e.g. IPV6_BROKEN_DUALSTACK) must NEVER suppress a critical origin error.
			// An explicit HTTP 5xx response always proves an origin/CDN failure regardless of lower-layer warnings.
			if (hd.StatusCode >= 500 && hd.StatusCode < 600) || !hasCriticalVerdict(verdicts) {
				verdicts = append(verdicts, model.Verdict{
					Code:       model.VerdictL7OriginError,
					Severity:   model.SeverityCritical,
					Confidence: 0.85,
					Summary:    fmt.Sprintf("Server or CDN origin error (status=%d, code=%s) for %s", hd.StatusCode, res.HTTP.ErrorCode, res.Target.Host),
					Evidence: []string{
						fmt.Sprintf("HTTP %s failed: status=%d error=%s (%s)", hd.URL, hd.StatusCode, res.HTTP.ErrorCode, res.HTTP.ErrorMessage),
					},
					Recommendations: []string{
						"Inspect backend game login gateway health, upstream timeouts, and CDN origin connectivity",
					},
				})
			}
		}
	}

	// 5.5 Layer 4 / UDP Blocking, High Loss, or Heavy Jitter
	if res.UDP != nil && !res.UDP.Success && res.UDP.UDP != nil {
		ud := res.UDP.UDP
		if res.UDP.ErrorCode == model.ErrUDPTimeout || res.UDP.ErrorCode == model.ErrUDPHighLoss {
			conf := 0.85
			ev := []string{
				fmt.Sprintf("UDP (%s) mode=%s sent=%d received=%d loss=%.1f%% jitter=%.2fms out_of_order=%d",
					ud.RemoteAddr, ud.Mode, ud.Sent, ud.Received, ud.LossPercent, ud.JitterMS, ud.OutOfOrderCount),
			}
			if res.TCPv4 != nil && res.TCPv4.Success {
				conf = 0.94
				ev = append(ev, fmt.Sprintf("TCPv4 to same target succeeded in %.2fms while UDP failed (UDP-specific blocking or throttling)", res.TCPv4.DurationMS))
			}
			verdicts = append(verdicts, model.Verdict{
				Code:       model.VerdictUDPBlockedOrThrottled,
				Severity:   model.SeverityCritical,
				Confidence: conf,
				Summary:    fmt.Sprintf("UDP traffic to %s is blocked or heavily degraded (%.1f%% loss)", res.Target.Host, ud.LossPercent),
				Evidence:   ev,
				Recommendations: []string{
					"Provide TCP fallback or alternate UDP gateway ports for affected regions (common on RU ISPs and SEA mobile CGNAT)",
					"Reduce UDP NAT keepalive interval (15-20s) and enable session migration independent of client source port",
				},
			})
		}
	}

	// 5.6 Layer 4.5 / QUIC & HTTP/3 Blocked or Failed
	if res.QUIC != nil && !res.QUIC.Success && res.QUIC.QUIC != nil {
		qd := res.QUIC.QUIC
		tcpOrHTTPOK := (res.TCPv4 != nil && res.TCPv4.Success) || (res.HTTP != nil && res.HTTP.Success)
		sev := model.SeverityCritical
		conf := 0.82
		ev := []string{
			fmt.Sprintf("QUIC/HTTP3 to %s failed: %s (%s)", qd.RemoteAddr, res.QUIC.ErrorCode, res.QUIC.ErrorMessage),
		}
		if tcpOrHTTPOK {
			sev = model.SeverityWarning
			conf = 0.92
			ev = append(ev, "TCP/HTTP over TCP succeeded while UDP/QUIC failed (typical UDP-443/QUIC ISP filtering)")
		}
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictQUICBlockedOrFailed,
			Severity:   sev,
			Confidence: conf,
			Summary:    fmt.Sprintf("QUIC/HTTP3 connectivity to %s failed (%s)", res.Target.Host, res.QUIC.ErrorCode),
			Evidence:   ev,
			Recommendations: []string{
				"Disable HTTP/3 (force HTTP/2 over TCP) for login and patch endpoints in affected regions (e.g., RU) to avoid QUIC fallback stalls",
				"Verify UDP/443 ingress firewall rules and Alt-Svc header configuration",
			},
		})
	}

	// 5.7 Layer 3 / MTR Sustained Peering Congestion or Cross-Continent Route Detour
	// Strictly obeys MTR Golden Rules: ignores isolated intermediate ICMP-rate-limited hops when destination has 0% loss.
	if res.MTR != nil && res.MTR.MTR != nil && len(res.MTR.MTR.Hops) > 1 {
		if mtrVerdict := analyzeMTR(res.Target.Host, res.MTR.MTR); mtrVerdict != nil {
			verdicts = append(verdicts, *mtrVerdict)
		}
	}

	// 6. Finalize: Ensure warnings never mask an unclassified critical probe failure.
	if !hasCriticalVerdict(verdicts) && anyCriticalProbeFailed(res) {
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictUnknownFailure,
			Severity:   model.SeverityCritical,
			Confidence: 0.50,
			Summary:    fmt.Sprintf("Unclassified network failure reaching %s", res.Target.Host),
			Evidence:   collectFailureStrings(res),
			Recommendations: []string{
				"Inspect raw probe details in JSON report and compare with healthy PoP baseline in the same region/ASN",
			},
		})
		return verdicts, false
	}

	if len(verdicts) == 0 {
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictHealthy,
			Severity:   model.SeverityInfo,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("All probes to %s succeeded without detected anomalies", res.Target.Host),
		})
		return verdicts, true
	}

	return verdicts, !hasCriticalVerdict(verdicts)
}

func hasCriticalVerdict(verdicts []model.Verdict) bool {
	for _, v := range verdicts {
		if v.Severity == model.SeverityCritical {
			return true
		}
	}
	return false
}

func hasVerdict(verdicts []model.Verdict, code model.VerdictCode) bool {
	for _, v := range verdicts {
		if v.Code == code {
			return true
		}
	}
	return false
}

func primaryTCPFailed(res *model.TargetDiagResult) bool {
	if res.TCPv4 != nil {
		return !res.TCPv4.Success
	}
	if res.TCPv6 != nil {
		return !res.TCPv6.Success
	}
	return false
}

func selectPrimaryTCP(res *model.TargetDiagResult) *model.ProbeResult {
	if res.TCPv4 != nil {
		return res.TCPv4
	}
	return res.TCPv6
}

func isBlockLikeTCPError(code model.ErrorCode) bool {
	return code == model.ErrTCPTimeout || code == model.ErrTCPNetUnreachable || code == model.ErrTCPRST || code == model.ErrTCPConnRefused
}

func isTCPDialCode(code model.ErrorCode) bool {
	return strings.HasPrefix(string(code), "TCP_") || strings.HasPrefix(string(code), "DNS_")
}

func anyCriticalProbeFailed(res *model.TargetDiagResult) bool {
	if res.DNS != nil && !res.DNS.Success {
		return true
	}
	if res.TCPv4 != nil && !res.TCPv4.Success {
		return true
	}
	if res.TCPv4 == nil && res.TCPv6 != nil && !res.TCPv6.Success {
		return true
	}
	if res.TLS != nil && !res.TLS.Success {
		return true
	}
	if res.HTTP != nil && !res.HTTP.Success {
		return true
	}
	if res.UDP != nil && !res.UDP.Success {
		return true
	}
	if res.QUIC != nil && !res.QUIC.Success {
		tcpOrHTTPOK := (res.TCPv4 != nil && res.TCPv4.Success) || (res.HTTP != nil && res.HTTP.Success)
		if !tcpOrHTTPOK {
			return true
		}
	}
	// PMTU_UNVERIFIABLE means the endpoint does not reply to UDP echo (e.g., standard HTTP server);
	// do not treat unverifiable PMTU as a critical network outage.
	if res.PMTU != nil && !res.PMTU.Success && res.PMTU.ErrorCode != model.ErrPMTUUnverifiable {
		return true
	}
	return false
}

func collectFailureStrings(res *model.TargetDiagResult) []string {
	var out []string
	probes := []*model.ProbeResult{res.DNS, res.TCPv4, res.TCPv6, res.TLS, res.HTTP, res.UDP, res.QUIC, res.MTR, res.PMTU}
	for _, pr := range probes {
		if pr != nil && !pr.Success {
			out = append(out, fmt.Sprintf("%s failed: %s (%s)", pr.Protocol, pr.ErrorCode, pr.ErrorMessage))
		}
	}
	return out
}

func analyzeMTR(host string, m *model.MTRDetails) *model.Verdict {
	var responding []model.MTRHop
	for _, h := range m.Hops {
		if h.IP != "" {
			responding = append(responding, h)
		}
	}
	if len(responding) < 2 {
		return nil
	}

	var evidence []string

	// A. Sustained transit loss check: ONLY evaluate when the actual destination was reached!
	// If the target did not respond, the last responding hop is an intermediate router that may
	// rate-limit ICMP (CoPP) and MUST NOT be mistaken for end-to-end transit loss.
	dest := responding[len(responding)-1]
	reachedDest := m.ReachedTarget && dest.IP != "" && (m.RemoteIP == "" || dest.IP == m.RemoteIP)
	if reachedDest && dest.LossPercent >= 3.0 {
		onset := dest
		for i := len(responding) - 1; i >= 0; i-- {
			if responding[i].LossPercent >= 3.0 {
				onset = responding[i]
			} else {
				break
			}
		}
		evidence = append(evidence, fmt.Sprintf(
			"sustained packet loss starting at hop %d (%s, AS%d %s, %.1f%% loss) persisting to destination hop %d (%s, %.1f%% loss)",
			onset.TTL, onset.IP, onset.ASN, onset.ISP, onset.LossPercent, dest.TTL, dest.IP, dest.LossPercent,
		))
	}

	// B. Cross-continent detour check (e.g., SEA -> US -> SEA) or large ASN-boundary RTT spike.
	if detourEv := detectRouteDetour(responding, reachedDest); detourEv != "" {
		evidence = append(evidence, detourEv)
	}

	if len(evidence) == 0 {
		return nil
	}

	sev := model.SeverityWarning
	conf := 0.85
	if reachedDest && dest.LossPercent >= 10.0 {
		sev = model.SeverityCritical
		conf = 0.90
	}
	return &model.Verdict{
		Code:       model.VerdictPeeringCongestionDetour,
		Severity:   sev,
		Confidence: conf,
		Summary:    fmt.Sprintf("Transit peering congestion or suboptimal route detour detected toward %s", host),
		Evidence:   evidence,
		Recommendations: []string{
			"Correlate onset hop ASN/ISP peering quality during regional peak hours (e.g., EU DTAG 19:00-23:00 CET or SEA submarine cable transit)",
			"Steer affected ASN traffic via direct-peering CDN PoP, multi-cloud Global Accelerator, or backup transit path",
		},
	}
}

func detectRouteDetour(hops []model.MTRHop, reachedDest bool) string {
	seaCountries := map[string]bool{"ID": true, "VN": true, "PH": true, "TH": true, "MY": true, "SG": true}
	firstCountry := ""
	lastCountry := ""
	sawUSMid := false
	var usHop model.MTRHop

	for _, h := range hops {
		if h.Country == "" {
			continue
		}
		if firstCountry == "" {
			firstCountry = h.Country
		}
		lastCountry = h.Country
	}
	for i := 1; i < len(hops)-1; i++ {
		if hops[i].Country == "US" {
			sawUSMid = true
			usHop = hops[i]
			break
		}
	}

	if seaCountries[firstCountry] && seaCountries[lastCountry] && sawUSMid {
		return fmt.Sprintf("SEA-to-SEA path (%s -> %s) detoured through US at hop %d (%s, AS%d %s, avg=%.1fms)",
			firstCountry, lastCountry, usHop.TTL, usHop.IP, usHop.ASN, usHop.ISP, usHop.AvgMS)
	}

	// Detect sharp RTT jump (>= 120ms) across an ASN boundary persisting to destination (>= 160ms).
	dest := hops[len(hops)-1]
	if reachedDest && dest.AvgMS >= 160.0 {
		for i := 1; i < len(hops); i++ {
			if hops[i].ASNChanged && hops[i-1].AvgMS > 0 && (hops[i].AvgMS-hops[i-1].AvgMS) >= 120.0 {
				return fmt.Sprintf("sharp RTT jump (+%.1fms) at ASN boundary hop %d (%s AS%d %s -> %s AS%d %s)",
					hops[i].AvgMS-hops[i-1].AvgMS,
					hops[i-1].TTL, hops[i-1].IP, hops[i-1].ASN, hops[i-1].ISP,
					hops[i].IP, hops[i].ASN, hops[i].ISP,
				)
			}
		}
	}
	return ""
}
