package server

import (
	"context"
	"encoding/json"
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
// and recent dual baselines (same-ASN user peer reports + distributed PoP probe runs).
type BaselineDiff struct {
	Scope          IncidentScope        `json:"scope"`
	BaselineSource string               `json:"baseline_source,omitempty"` // "peer+pop", "peer", "pop", "none"
	Summary        string               `json:"summary"`
	Window         string               `json:"window"`
	Targets        []TargetBaselineDiff `json:"targets"`
}

// TargetBaselineDiff compares one diagnosed target against same-ASN and global/regional baselines
// (combining user Peer Baseline + Cloud PoP Baseline) strictly within the matching protocol and endpoint.
type TargetBaselineDiff struct {
	Target                 string  `json:"target"`
	Host                   string  `json:"host"`
	Protocol               string  `json:"protocol,omitempty"`
	PlayerHealthy          bool    `json:"player_healthy"`
	BaselineSource         string  `json:"baseline_source,omitempty"` // "peer+pop", "peer", "pop", "none"
	SameASNSamples         int     `json:"same_asn_samples"`
	SameASNSuccessRate     float64 `json:"same_asn_success_rate,omitempty"`
	GlobalSamples          int     `json:"global_samples"`
	GlobalSuccessRate      float64 `json:"global_success_rate,omitempty"`
	PeerSameASNSamples     int     `json:"peer_same_asn_samples,omitempty"`
	PeerSameASNSuccessRate float64 `json:"peer_same_asn_success_rate,omitempty"`
	PeerOtherSamples       int     `json:"peer_other_samples,omitempty"`
	PeerOtherSuccessRate   float64 `json:"peer_other_success_rate,omitempty"`
	Assessment             string  `json:"assessment"`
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
		diff.BaselineSource = "none"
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
	peerPool := loadRecentPeerReports(ctx, store, report.ReportID, since)

	var (
		failingTargets   int
		hasOriginOutage  bool
		hasISPOutage     bool
		hasLocalIsolated bool
		hasAnyBaseline   bool
		usedPeer         bool
		usedPoP          bool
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
		failingTargets++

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

			// 3. Peer Baseline: evaluate recent end-user diagnostic reports on the same canonical target/protocol.
			peerSame, peerOther, peerDistinctCohorts := collectPeerSamples(peerPool, wantHost, wantPort, wantPath, matchPath, proto, country, asn)
			applyPeerBaseline(&cand, peerSame, peerOther, peerDistinctCohorts, len(allRuns) > 0, len(otherRuns) > 0 && successRate(otherRuns) >= 80.0)

			if chosen == nil || assessmentRank(cand.Assessment) > assessmentRank(chosen.Assessment) {
				cp := cand
				chosen = &cp
			}
		}

		if chosen != nil {
			if strings.Contains(chosen.BaselineSource, "peer") {
				usedPeer = true
			}
			if strings.Contains(chosen.BaselineSource, "pop") {
				usedPoP = true
			}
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
	case usedPeer && usedPoP:
		diff.BaselineSource = "peer+pop"
	case usedPeer:
		diff.BaselineSource = "peer"
	case usedPoP:
		diff.BaselineSource = "pop"
	default:
		diff.BaselineSource = "none"
	}

	switch {
	case failingTargets == 0 && len(report.Results) > 0:
		diff.Scope = ScopeHealthy
		diff.BaselineSource = "none"
		diff.Summary = "All target endpoint probes succeeded (non-critical client-side warning only)."
	case hasOriginOutage:
		diff.Scope = ScopeOriginOrCDNOutage
		diff.Summary = fmt.Sprintf("Multi-region baselines (%s) are also failing on the affected protocol -> likely origin or CDN edge outage.", diff.BaselineSource)
	case hasISPOutage:
		diff.Scope = ScopeISPRegionalOutage
		diff.Summary = fmt.Sprintf("Same-ASN/ISP baseline (Country=%s AS%d, source=%s) is failing on the affected protocol while other regions remain healthy -> ISP/regional network anomaly.", country, asn, diff.BaselineSource)
	case hasLocalIsolated:
		diff.Scope = ScopeSingleUserLocal
		diff.Summary = fmt.Sprintf("Same-ASN/regional baselines (%s) are healthy (>=80%%) on the affected protocol -> likely isolated user-local issue (router, DNS, VPN, proxy, antivirus/firewall).", diff.BaselineSource)
	case !hasAnyBaseline:
		diff.Scope = ScopeNoBaseline
		diff.Summary = "No recent peer user reports or PoP baseline probe runs found for the failing target/protocol within the comparison window."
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

type parsedPeerReport struct {
	Country string
	ASN     uint
	Report  model.DiagReport
}

func loadRecentPeerReports(ctx context.Context, store storage.Store, excludeReportID string, since time.Time) []parsedPeerReport {
	recs, err := store.ListDiagReports(ctx, 200)
	if err != nil || len(recs) == 0 {
		return nil
	}
	out := make([]parsedPeerReport, 0, len(recs))
	for _, rec := range recs {
		if rec.ReportID == excludeReportID || rec.CreatedAt.Before(since) || rec.ReportJSON == "" {
			continue
		}
		var rep model.DiagReport
		if err := json.Unmarshal([]byte(rec.ReportJSON), &rep); err != nil {
			continue
		}
		out = append(out, parsedPeerReport{
			Country: strings.ToUpper(strings.TrimSpace(rec.Country)),
			ASN:     rec.ASN,
			Report:  rep,
		})
	}
	return out
}

func collectPeerSamples(peers []parsedPeerReport, wantHost string, wantPort int, wantPath string, matchPath bool, proto, country string, asn uint) (sameASN []bool, other []bool, distinctCohorts int) {
	cohortSet := make(map[string]bool)
	for _, p := range peers {
		for _, tr := range p.Report.Results {
			pHost, pPort, pPath, pMatchPath := canonicalDiagTarget(tr.Target, proto)
			if wantHost == "" || pHost == "" || pHost != wantHost {
				continue
			}
			if isPortScopedProto(proto) && wantPort > 0 && pPort > 0 && pPort != wantPort {
				continue
			}
			if matchPath && pMatchPath && storage.NormalizePath(pPath) != storage.NormalizePath(wantPath) {
				continue
			}

			ok, hasSample := peerTargetOutcome(tr, proto)
			if !hasSample {
				continue
			}
			cohortKey := fmt.Sprintf("%s|%d", p.Country, p.ASN)
			if cohortKey != "|0" {
				cohortSet[cohortKey] = true
			}
			isSame := false
			if asn > 0 {
				isSame = p.ASN == asn
			} else if country != "" {
				isSame = strings.EqualFold(p.Country, country)
			}
			if isSame {
				sameASN = append(sameASN, ok)
			} else {
				other = append(other, ok)
			}
			break
		}
	}
	return sameASN, other, len(cohortSet)
}

func peerTargetOutcome(tr model.TargetDiagResult, proto string) (success bool, present bool) {
	switch strings.ToLower(proto) {
	case "dns":
		if tr.DNS != nil {
			bad := !tr.DNS.Success || (tr.DNS.DNS != nil && (tr.DNS.DNS.Diverged || tr.DNS.DNS.HasSinkholeIP))
			return !bad, true
		}
	case "tcp":
		if tr.TCPv4 != nil {
			return tr.TCPv4.Success, true
		}
		if tr.TCPv6 != nil {
			return tr.TCPv6.Success, true
		}
	case "tls":
		if tr.TLS != nil {
			return tr.TLS.Success, true
		}
	case "http":
		if tr.HTTP != nil {
			return tr.HTTP.Success, true
		}
	case "udp":
		if tr.UDP != nil {
			return tr.UDP.Success, true
		}
	case "quic":
		if tr.QUIC != nil {
			return tr.QUIC.Success, true
		}
	case "pmtu":
		if tr.PMTU != nil && tr.PMTU.ErrorCode != model.ErrPMTUUnverifiable && (tr.PMTU.PMTU == nil || !tr.PMTU.PMTU.Unverifiable) {
			return tr.PMTU.Success, true
		}
	case "mtr":
		if tr.MTR != nil {
			return tr.MTR.Success, true
		}
	}
	// If the peer report is healthy on this target (even if only a subset of probes ran), count it as healthy.
	if tr.Healthy {
		return true, true
	}
	for _, v := range tr.Verdicts {
		if v.Severity == model.SeverityCritical {
			return false, true
		}
	}
	return false, false
}

func boolSuccessRate(samples []bool) float64 {
	if len(samples) == 0 {
		return 0
	}
	ok := 0
	for _, s := range samples {
		if s {
			ok++
		}
	}
	return math.Round((float64(ok)/float64(len(samples)))*10000) / 100
}

func applyPeerBaseline(td *TargetBaselineDiff, peerSame, peerOther []bool, distinctCohorts int, hasPoP, popOtherHealthy bool) {
	hasPeer := len(peerSame) > 0 || len(peerOther) > 0
	if len(peerSame) > 0 {
		td.PeerSameASNSamples = len(peerSame)
		td.PeerSameASNSuccessRate = boolSuccessRate(peerSame)
	}
	if len(peerOther) > 0 {
		td.PeerOtherSamples = len(peerOther)
		td.PeerOtherSuccessRate = boolSuccessRate(peerOther)
	}

	switch {
	case hasPeer && hasPoP:
		td.BaselineSource = "peer+pop"
	case hasPeer:
		td.BaselineSource = "peer"
	case hasPoP:
		td.BaselineSource = "pop"
	default:
		td.BaselineSource = "none"
		return
	}

	if !hasPeer {
		return
	}

	// Count failing peer reports in the same ASN/country cohort.
	sameFails := 0
	for _, ok := range peerSame {
		if !ok {
			sameFails++
		}
	}
	allPeers := append(append([]bool(nil), peerSame...), peerOther...)
	allPeerRate := boolSuccessRate(allPeers)
	otherHealthy := (len(peerOther) > 0 && td.PeerOtherSuccessRate >= 80.0) || popOtherHealthy

	// 1. Defeat Datacenter Bias: if multiple real users (>=2) in the same ASN/ISP are failing
	//    (<60% peer success rate) while PoP or other ASNs are healthy, classify as ISP_REGIONAL_OUTAGE
	//    even when cloud PoP probes look healthy.
	if len(peerSame) >= 2 && sameFails >= 2 && td.PeerSameASNSuccessRate < 60.0 {
		if otherHealthy || (!hasPoP && len(peerOther) == 0) {
			if td.Assessment != string(ScopeOriginOrCDNOutage) {
				td.Assessment = string(ScopeISPRegionalOutage)
			}
			return
		}
	}

	// 2. Zero-Agent / Peer-only classification when no Cloud PoP baseline exists.
	if !hasPoP {
		switch {
		case len(peerSame) >= 2 && td.PeerSameASNSuccessRate >= 80.0:
			td.Assessment = string(ScopeSingleUserLocal)
		case len(allPeers) >= 3 && distinctCohorts >= 2 && allPeerRate < 60.0:
			td.Assessment = string(ScopeOriginOrCDNOutage)
		case len(peerOther) >= 2 && td.PeerOtherSuccessRate >= 80.0 && len(peerSame) == 0:
			td.Assessment = string(ScopeSingleUserLocal)
		}
	}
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
