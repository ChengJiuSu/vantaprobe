package server

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// IncidentScope classifies whether a player's failure is isolated locally, ISP/ASN-scoped, or origin/CDN-wide.
type IncidentScope string

const (
	ScopeHealthy           IncidentScope = "HEALTHY"
	ScopeSingleUserLocal   IncidentScope = "SINGLE_USER_LOCAL"
	ScopeISPRegionalOutage IncidentScope = "ISP_REGIONAL_OUTAGE"
	ScopeOriginOrCDNOutage IncidentScope = "ORIGIN_OR_CDN_OUTAGE"
	ScopeNoBaseline        IncidentScope = "NO_BASELINE"
)

// BaselineDiff summarizes the comparison between an uploaded player diagnostic report
// and recent distributed PoP baseline probe runs.
type BaselineDiff struct {
	Scope   IncidentScope        `json:"scope"`
	Summary string               `json:"summary"`
	Window  string               `json:"window"`
	Targets []TargetBaselineDiff `json:"targets"`
}

// TargetBaselineDiff compares one diagnosed target against same-ASN and global/regional PoP baselines
// strictly within the matching failing protocol.
type TargetBaselineDiff struct {
	Target             string  `json:"target"`
	Host               string  `json:"host"`
	Protocol           string  `json:"protocol,omitempty"`
	PlayerHealthy      bool    `json:"player_healthy"`
	SameASNSamples     int     `json:"same_asn_samples"`
	SameASNSuccessRate float64 `json:"same_asn_success_rate,omitempty"`
	GlobalSamples      int     `json:"global_samples"`
	GlobalSuccessRate  float64 `json:"global_success_rate,omitempty"`
	Assessment         string  `json:"assessment"`
}

// ComputeBaselineDiff compares a player's DiagReport against recent PoP probe runs stored in Store.
// Baseline runs are strictly isolated by protocol so passing lower-layer probes (e.g. TCP) never mask
// failing higher-layer probes (e.g. HTTP/TLS/UDP/QUIC).
func ComputeBaselineDiff(ctx context.Context, store storage.Store, report *model.DiagReport, country string, asn uint, window time.Duration) (*BaselineDiff, error) {
	diff := &BaselineDiff{
		Window:  window.String(),
		Targets: make([]TargetBaselineDiff, 0, len(report.Results)),
	}

	if report.OverallStatus == "HEALTHY" {
		diff.Scope = ScopeHealthy
		diff.Summary = "Player diagnostic report is healthy across all targets."
		for _, r := range report.Results {
			diff.Targets = append(diff.Targets, TargetBaselineDiff{
				Target:        r.Target.Name,
				Host:          r.Target.Host,
				PlayerHealthy: true,
				Assessment:    "HEALTHY",
			})
		}
		return diff, nil
	}

	since := time.Now().UTC().Add(-window)
	var (
		hasOriginOutage  bool
		hasISPOutage     bool
		hasLocalIsolated bool
		hasAnyBaseline   bool
	)

	for _, r := range report.Results {
		if r.Healthy {
			diff.Targets = append(diff.Targets, TargetBaselineDiff{
				Target:        r.Target.Name,
				Host:          r.Target.Host,
				PlayerHealthy: true,
				Assessment:    "HEALTHY",
			})
			continue
		}

		protos := failingProtocolsForTarget(r)
		if len(protos) == 0 {
			protos = []string{""}
		}

		// Evaluate each failing protocol independently and select the highest-severity assessment.
		var chosen *TargetBaselineDiff
		for _, proto := range protos {
			rawRuns, err := store.ListProbeRuns(ctx, storage.ProbeRunFilter{
				Target:   r.Target.Host,
				Protocol: proto,
				Since:    since,
				Limit:    500,
			})
			if err != nil {
				return nil, err
			}

			// Enforce strict canonical host, port, protocol, and HTTP path equality so other domains,
			// ports, or endpoints can never contaminate this target's baseline.
			allRuns := make([]storage.ProbeRunRecord, 0, len(rawRuns))
			for _, run := range rawRuns {
				if matchProbeRunTarget(run, r.Target, proto) {
					allRuns = append(allRuns, run)
				}
			}

			cand := evaluateProtocolBaseline(r.Target.Name, r.Target.Host, proto, allRuns, country, asn)
			if chosen == nil || assessmentRank(cand.Assessment) > assessmentRank(chosen.Assessment) {
				cp := cand
				chosen = &cp
			}
		}

		if chosen != nil {
			switch chosen.Assessment {
			case string(ScopeOriginOrCDNOutage):
				hasAnyBaseline = true
				hasOriginOutage = true
			case string(ScopeISPRegionalOutage):
				hasAnyBaseline = true
				hasISPOutage = true
			case string(ScopeSingleUserLocal):
				hasAnyBaseline = true
				hasLocalIsolated = true
			}
			diff.Targets = append(diff.Targets, *chosen)
		}
	}

	switch {
	case hasOriginOutage:
		diff.Scope = ScopeOriginOrCDNOutage
		diff.Summary = "Global/regional PoP baselines are also failing on the affected protocol -> likely origin or CDN edge outage."
	case hasISPOutage:
		diff.Scope = ScopeISPRegionalOutage
		diff.Summary = fmt.Sprintf("Same-ASN/ISP baseline (Country=%s AS%d) is failing on the affected protocol while other regions remain healthy -> ISP/regional network anomaly.", country, asn)
	case hasLocalIsolated:
		diff.Scope = ScopeSingleUserLocal
		diff.Summary = "Regional/same-ASN PoP baselines are healthy (>=80%) on the affected protocol -> likely isolated player-local issue (router, DNS, VPN, antivirus/firewall)."
	case !hasAnyBaseline:
		diff.Scope = ScopeNoBaseline
		diff.Summary = "No recent PoP baseline probe runs found for the failing target/protocol within the comparison window."
	default:
		diff.Scope = ScopeNoBaseline
		diff.Summary = "Insufficient baseline telemetry to classify incident scope."
	}

	return diff, nil
}

func evaluateProtocolBaseline(targetName, host, proto string, allRuns []storage.ProbeRunRecord, country string, asn uint) TargetBaselineDiff {
	td := TargetBaselineDiff{
		Target:        targetName,
		Host:          host,
		Protocol:      proto,
		PlayerHealthy: false,
	}

	var sameASNRuns, otherRuns []storage.ProbeRunRecord
	for _, run := range allRuns {
		if asn > 0 && run.ASN == asn {
			sameASNRuns = append(sameASNRuns, run)
		} else if country != "" && asn == 0 && strings.EqualFold(run.Country, country) {
			sameASNRuns = append(sameASNRuns, run)
		} else {
			otherRuns = append(otherRuns, run)
		}
	}

	td.SameASNSamples = len(sameASNRuns)
	td.GlobalSamples = len(allRuns)
	if len(sameASNRuns) > 0 {
		td.SameASNSuccessRate = successRate(sameASNRuns)
	}
	if len(allRuns) > 0 {
		td.GlobalSuccessRate = successRate(allRuns)
	}

	switch {
	case len(allRuns) == 0:
		td.Assessment = string(ScopeNoBaseline)
	case len(sameASNRuns) > 0 && td.SameASNSuccessRate >= 80.0:
		td.Assessment = string(ScopeSingleUserLocal)
	case len(sameASNRuns) > 0 && td.SameASNSuccessRate < 60.0 && (len(otherRuns) == 0 || successRate(otherRuns) >= 80.0):
		td.Assessment = string(ScopeISPRegionalOutage)
	case td.GlobalSuccessRate < 60.0:
		td.Assessment = string(ScopeOriginOrCDNOutage)
	case td.GlobalSuccessRate >= 80.0:
		td.Assessment = string(ScopeSingleUserLocal)
	default:
		td.Assessment = string(ScopeISPRegionalOutage)
	}

	return td
}

func failingProtocolsForTarget(r model.TargetDiagResult) []string {
	var protos []string
	add := func(p string) {
		if p != "" && !slices.Contains(protos, p) {
			protos = append(protos, p)
		}
	}

	// Prefer concrete failed ProbeResults attached to the target.
	if r.DNS != nil && (!r.DNS.Success || (r.DNS.DNS != nil && (r.DNS.DNS.Diverged || r.DNS.DNS.HasSinkholeIP))) {
		add("dns")
	}
	if (r.TCPv4 != nil && !r.TCPv4.Success) || (r.TCPv6 != nil && !r.TCPv6.Success) {
		add("tcp")
	}
	if r.TLS != nil && !r.TLS.Success {
		add("tls")
	}
	if r.HTTP != nil && !r.HTTP.Success {
		add("http")
	}
	if r.UDP != nil && !r.UDP.Success {
		add("udp")
	}
	if r.QUIC != nil && !r.QUIC.Success {
		add("quic")
	}
	if r.PMTU != nil && !r.PMTU.Success {
		add("pmtu")
	}
	if r.MTR != nil && !r.MTR.Success {
		add("mtr")
	}

	if len(protos) > 0 {
		return protos
	}

	// Fallback: infer failing protocol from verdict codes (e.g., compact reports without raw probes).
	for _, v := range r.Verdicts {
		switch v.Code {
		case model.VerdictDNSPoisoningOrHijack, model.VerdictDNSResolutionFailed:
			add("dns")
		case model.VerdictIPBlockedOrBlackholed, model.VerdictIPv6BrokenDualStack:
			add("tcp")
		case model.VerdictTLSDPISNIRST, model.VerdictTLSCertMITMOrInvalid:
			add("tls")
		case model.VerdictTLSDPIThrottle16KB, model.VerdictL7WAFOrGeoBlock, model.VerdictL7OriginError:
			add("http")
		case model.VerdictUDPBlockedOrThrottled:
			add("udp")
		case model.VerdictQUICBlockedOrFailed:
			add("quic")
		case model.VerdictPathMTUBlackhole:
			add("pmtu")
		case model.VerdictPeeringCongestionDetour:
			add("mtr")
		}
	}
	return protos
}

func assessmentRank(a string) int {
	switch a {
	case string(ScopeOriginOrCDNOutage):
		return 4
	case string(ScopeISPRegionalOutage):
		return 3
	case string(ScopeSingleUserLocal):
		return 2
	case string(ScopeNoBaseline):
		return 1
	default:
		return 0
	}
}

func successRate(runs []storage.ProbeRunRecord) float64 {
	if len(runs) == 0 {
		return 0
	}
	ok := 0
	for _, r := range runs {
		if r.Success {
			ok++
		}
	}
	return math.Round((float64(ok)/float64(len(runs)))*10000) / 100
}

func matchProbeRunTarget(run storage.ProbeRunRecord, target model.DiagTarget, proto string) bool {
	if proto != "" && !strings.EqualFold(run.Protocol, proto) {
		return false
	}
	wantHost, wantPort, wantPath := canonicalDiagTarget(target, proto)
	runHost, runPort, runPath := canonicalRawTarget(run.Target, proto)
	if wantHost == "" || runHost == "" || wantHost != runHost {
		return false
	}
	// Port-scoped protocols must match exact effective port.
	if isPortScopedProto(proto) && wantPort > 0 && runPort > 0 && wantPort != runPort {
		return false
	}
	// HTTP endpoints must match exact normalized path when target URL specifies one.
	if strings.EqualFold(proto, "http") && target.URL != "" {
		if wantPath != runPath {
			return false
		}
	}
	return true
}

func canonicalDiagTarget(t model.DiagTarget, proto string) (host string, port int, path string) {
	if strings.EqualFold(proto, "http") && strings.TrimSpace(t.URL) != "" {
		h, p, pa := canonicalRawTarget(t.URL, proto)
		if h != "" {
			return h, p, pa
		}
	}
	host = normalizeHost(t.Host)
	if host == "" && t.URL != "" {
		host, port, path = canonicalRawTarget(t.URL, proto)
	}
	switch strings.ToLower(proto) {
	case "udp":
		if t.UDPPort > 0 {
			port = t.UDPPort
		} else if t.Port > 0 {
			port = t.Port
		} else {
			port = 9000
		}
	case "quic":
		if t.QUICPort > 0 {
			port = t.QUICPort
		} else if t.Port > 0 {
			port = t.Port
		} else {
			port = 443
		}
	case "pmtu":
		if t.PMTUPort > 0 {
			port = t.PMTUPort
		} else {
			port = 33434
		}
	case "tcp", "tls", "http":
		if port == 0 {
			if t.Port > 0 {
				port = t.Port
			} else if strings.HasPrefix(strings.ToLower(t.URL), "http://") {
				port = 80
			} else {
				port = 443
			}
		}
	}
	return host, port, normalizePath(path)
}

func canonicalRawTarget(raw, proto string) (host string, port int, path string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "/"
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", 0, "/"
		}
		host = normalizeHost(u.Hostname())
		if pStr := u.Port(); pStr != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				port = p
			}
		} else if strings.EqualFold(u.Scheme, "http") {
			port = 80
		} else if strings.EqualFold(u.Scheme, "https") {
			port = 443
		}
		return host, port, normalizePath(u.Path)
	}

	if ip := net.ParseIP(s); ip != nil {
		return normalizeHost(ip.String()), defaultPortForProto(proto), "/"
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		p, _ := strconv.Atoi(pStr)
		return normalizeHost(h), p, "/"
	}
	return normalizeHost(s), defaultPortForProto(proto), "/"
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func normalizePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return trimmed
}

func isPortScopedProto(proto string) bool {
	switch strings.ToLower(proto) {
	case "tcp", "tls", "http", "udp", "quic", "pmtu":
		return true
	default:
		return false
	}
}

func defaultPortForProto(proto string) int {
	switch strings.ToLower(proto) {
	case "tcp", "tls", "http", "quic":
		return 443
	case "udp":
		return 9000
	case "pmtu":
		return 33434
	default:
		return 0
	}
}

// AnonymizeIP masks client IPs for privacy-by-default persistence (/24 for IPv4, /48 for IPv6).
func AnonymizeIP(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}
