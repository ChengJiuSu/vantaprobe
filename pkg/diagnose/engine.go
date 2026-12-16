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

	// 4. Layer 4.5 / TLS DPI SNI RST or Drop & Certificate MITM
	if res.TLS != nil && !res.TLS.Success && res.TLS.TLS != nil {
		td := res.TLS.TLS
		tcpOK := (res.TCPv4 != nil && res.TCPv4.Success) || (td.TCPConnectMS > 0 && !isTCPDialCode(res.TLS.ErrorCode))

		if tcpOK && (res.TLS.ErrorCode == model.ErrTLSHandshakeRST || res.TLS.ErrorCode == model.ErrTLSHandshakeEOF || res.TLS.ErrorCode == model.ErrTLSHandshakeTimeout) {
			ev := []string{
				fmt.Sprintf("TCP connected to %s in %.2fms", td.RemoteAddr, td.TCPConnectMS),
				fmt.Sprintf("TLS ClientHello for SNI=%q failed with %s: %s", td.ServerName, res.TLS.ErrorCode, res.TLS.ErrorMessage),
			}
			conf := 0.78
			if td.ControlSNIResult != nil && td.ControlSNIResult.TLSResponded {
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
			// Only emit origin error if lower layers did not already identify a root cause.
			if len(verdicts) == 0 {
				verdicts = append(verdicts, model.Verdict{
					Code:       model.VerdictL7OriginError,
					Severity:   model.SeverityCritical,
					Confidence: 0.82,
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

	// 6. Finalize: Healthy vs Unknown Failure fallback
	if len(verdicts) == 0 {
		if anyCriticalProbeFailed(res) {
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
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictHealthy,
			Severity:   model.SeverityInfo,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("All probes to %s succeeded without detected anomalies", res.Target.Host),
		})
		return verdicts, true
	}

	healthy := true
	for _, v := range verdicts {
		if v.Severity == model.SeverityCritical {
			healthy = false
			break
		}
	}
	return verdicts, healthy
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
	return false
}

func collectFailureStrings(res *model.TargetDiagResult) []string {
	var out []string
	probes := []*model.ProbeResult{res.DNS, res.TCPv4, res.TCPv6, res.TLS, res.HTTP}
	for _, pr := range probes {
		if pr != nil && !pr.Success {
			out = append(out, fmt.Sprintf("%s failed: %s (%s)", pr.Protocol, pr.ErrorCode, pr.ErrorMessage))
		}
	}
	return out
}
