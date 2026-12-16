package server

import (
	"context"
	"fmt"
	"math"
	"net"
	"slices"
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
// strictly within the matching failing protocol and canonical endpoint.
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
// Baseline runs are strictly isolated in SQL before LIMIT by canonical host, port, protocol, and HTTP path.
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

		// Evaluate each failing protocol independently using dedicated same-ASN/same-country AND global queries
		// so high traffic from other regions never truncates the impacted ASN's baseline samples.
		var chosen *TargetBaselineDiff
		for _, proto := range protos {
			wantHost, wantPort, wantPath, matchPath := canonicalDiagTarget(r.Target, proto)
			baseFilter := storage.ProbeRunFilter{
				TargetHost: wantHost,
				Protocol:   proto,
				Since:      since,
				Limit:      200,
			}
			if isPortScopedProto(proto) && wantPort > 0 {
				baseFilter.TargetPort = wantPort
			}
			if matchPath {
				baseFilter.TargetPath = wantPath
				baseFilter.MatchPath = true
			}

			// 1. Dedicated same-ASN (or same-country) query prevents global traffic from evicting local ASN samples.
			var sameASNRuns []storage.ProbeRunRecord
			if asn > 0 || country != "" {
				localFilter := baseFilter
				if asn > 0 {
					localFilter.ASN = asn
				} else {
					localFilter.Country = country
				}
				localRaw, err := store.ListProbeRuns(ctx, localFilter)
				if err != nil {
					return nil, err
				}
				sameASNRuns = filterEligibleBaselineRuns(localRaw, wantHost, wantPort, wantPath, matchPath, proto)
			}

			// 2. Global query for cross-region comparison (otherRuns).
			globalRaw, err := store.ListProbeRuns(ctx, baseFilter)
			if err != nil {
				return nil, err
			}
			globalRuns := filterEligibleBaselineRuns(globalRaw, wantHost, wantPort, wantPath, matchPath, proto)

			// Partition otherRuns cleanly (excluding runs belonging to the player's ASN/country cohort)
			// and deduplicate combined global sample set.
			var otherRuns []storage.ProbeRunRecord
			for _, run := range globalRuns {
				if isSameCohort(run, country, asn) {
					continue
				}
				otherRuns = append(otherRuns, run)
			}
			// If neither ASN nor country was provided, treat globalRuns directly as global baseline.
			allRuns := mergeUniqueRuns(sameASNRuns, otherRuns)
			if asn == 0 && country == "" {
				allRuns = globalRuns
			}

			cand := evaluateProtocolBaselineSplit(r.Target.Name, r.Target.Host, proto, sameASNRuns, otherRuns, allRuns)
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

func filterEligibleBaselineRuns(raw []storage.ProbeRunRecord, wantHost string, wantPort int, wantPath string, matchPath bool, proto string) []storage.ProbeRunRecord {
	out := make([]storage.ProbeRunRecord, 0, len(raw))
	for _, run := range raw {
		// Never allow unverifiable PMTU probe records to pollute baseline failure statistics.
		if strings.EqualFold(run.Protocol, "pmtu") && run.ErrorCode == string(model.ErrPMTUUnverifiable) {
			continue
		}
		if matchProbeRunTarget(run, wantHost, wantPort, wantPath, matchPath, proto) {
			out = append(out, run)
		}
	}
	return out
}

func isSameCohort(run storage.ProbeRunRecord, country string, asn uint) bool {
	if asn > 0 {
		return run.ASN == asn
	}
	if country != "" {
		return strings.EqualFold(run.Country, country)
	}
	return false
}

func mergeUniqueRuns(a, b []storage.ProbeRunRecord) []storage.ProbeRunRecord {
	out := make([]storage.ProbeRunRecord, 0, len(a)+len(b))
	seen := make(map[string]bool, len(a)+len(b))
	add := func(r storage.ProbeRunRecord) {
		key := fmt.Sprintf("%d|%s|%s|%d", r.ID, r.TaskID, r.AgentID, r.CreatedAt.UnixNano())
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	for _, r := range a {
		add(r)
	}
	for _, r := range b {
		add(r)
	}
	return out
}

func evaluateProtocolBaselineSplit(targetName, host, proto string, sameASNRuns, otherRuns, allRuns []storage.ProbeRunRecord) TargetBaselineDiff {
	td := TargetBaselineDiff{
		Target:         targetName,
		Host:           host,
		Protocol:       proto,
		PlayerHealthy:  false,
		SameASNSamples: len(sameASNRuns),
		GlobalSamples:  len(allRuns),
	}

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

	// Prefer concrete critical failed ProbeResults attached to the target.
	// Explicitly exclude non-critical / unverifiable signals (PMTU_UNVERIFIABLE, IPv6-only warning when IPv4 OK).
	if r.DNS != nil && (!r.DNS.Success || (r.DNS.DNS != nil && (r.DNS.DNS.Diverged || r.DNS.DNS.HasSinkholeIP))) {
		add("dns")
	}
	if (r.TCPv4 != nil && !r.TCPv4.Success) || (r.TCPv4 == nil && r.TCPv6 != nil && !r.TCPv6.Success) {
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
		// Only treat QUIC as a critical failing protocol when TCP/HTTP did not succeed.
		tcpOrHTTPOK := (r.TCPv4 != nil && r.TCPv4.Success) || (r.HTTP != nil && r.HTTP.Success)
		if !tcpOrHTTPOK {
			add("quic")
		}
	}
	if r.PMTU != nil && !r.PMTU.Success && r.PMTU.ErrorCode != model.ErrPMTUUnverifiable && (r.PMTU.PMTU == nil || !r.PMTU.PMTU.Unverifiable) {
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

func matchProbeRunTarget(run storage.ProbeRunRecord, wantHost string, wantPort int, wantPath string, matchPath bool, proto string) bool {
	if proto != "" && !strings.EqualFold(run.Protocol, proto) {
		return false
	}
	runHost, runPort, runPath := run.TargetHost, run.TargetPort, run.TargetPath
	if runHost == "" {
		runHost, runPort, runPath = storage.ParseCanonicalTarget(run.Target, run.Protocol)
	}
	if wantHost == "" || runHost == "" || wantHost != runHost {
		return false
	}
	if isPortScopedProto(proto) && wantPort > 0 && runPort > 0 && wantPort != runPort {
		return false
	}
	if matchPath && storage.NormalizePath(runPath) != storage.NormalizePath(wantPath) {
		return false
	}
	return true
}

func canonicalDiagTarget(t model.DiagTarget, proto string) (host string, port int, path string, matchPath bool) {
	if strings.EqualFold(proto, "http") && strings.TrimSpace(t.URL) != "" {
		h, p, pa := storage.ParseCanonicalTarget(t.URL, proto)
		if h != "" {
			return h, p, pa, true
		}
	}
	host = storage.NormalizeHost(t.Host)
	if host == "" && t.URL != "" {
		host, port, path = storage.ParseCanonicalTarget(t.URL, proto)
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
	return host, port, storage.NormalizePath(path), strings.EqualFold(proto, "http") && t.URL != ""
}

func isPortScopedProto(proto string) bool {
	switch strings.ToLower(proto) {
	case "tcp", "tls", "http", "udp", "quic", "pmtu":
		return true
	default:
		return false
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
