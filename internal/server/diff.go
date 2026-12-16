package server

import (
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// IncidentScope classifies whether a player's failure is isolated locally, ISP/ASN-scoped, or origin/CDN-wide.
type IncidentScope string

const (
	ScopeHealthy            IncidentScope = "HEALTHY"
	ScopeSingleUserLocal    IncidentScope = "SINGLE_USER_LOCAL"
	ScopeISPRegionalOutage  IncidentScope = "ISP_REGIONAL_OUTAGE"
	ScopeOriginOrCDNOutage  IncidentScope = "ORIGIN_OR_CDN_OUTAGE"
	ScopeNoBaseline         IncidentScope = "NO_BASELINE"
)

// BaselineDiff summarizes the comparison between an uploaded player diagnostic report
// and recent distributed PoP baseline probe runs.
type BaselineDiff struct {
	Scope   IncidentScope        `json:"scope"`
	Summary string               `json:"summary"`
	Window  string               `json:"window"`
	Targets []TargetBaselineDiff `json:"targets"`
}

// TargetBaselineDiff compares one diagnosed target against same-ASN and global/regional PoP baselines.
type TargetBaselineDiff struct {
	Target             string  `json:"target"`
	Host               string  `json:"host"`
	PlayerHealthy      bool    `json:"player_healthy"`
	SameASNSamples     int     `json:"same_asn_samples"`
	SameASNSuccessRate float64 `json:"same_asn_success_rate,omitempty"`
	GlobalSamples      int     `json:"global_samples"`
	GlobalSuccessRate  float64 `json:"global_success_rate,omitempty"`
	Assessment         string  `json:"assessment"`
}

// ComputeBaselineDiff compares a player's DiagReport against recent PoP probe runs stored in Store.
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
		td := TargetBaselineDiff{
			Target:        r.Target.Name,
			Host:          r.Target.Host,
			PlayerHealthy: r.Healthy,
		}
		if r.Healthy {
			td.Assessment = "HEALTHY"
			diff.Targets = append(diff.Targets, td)
			continue
		}

		allRuns, err := store.ListProbeRuns(ctx, storage.ProbeRunFilter{
			Target: r.Target.Host,
			Since:  since,
			Limit:  200,
		})
		if err != nil {
			return nil, err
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
			td.Assessment = "NO_BASELINE"
		case len(sameASNRuns) > 0 && td.SameASNSuccessRate >= 80.0:
			hasAnyBaseline = true
			hasLocalIsolated = true
			td.Assessment = "SINGLE_USER_LOCAL"
		case len(sameASNRuns) > 0 && td.SameASNSuccessRate < 60.0 && (len(otherRuns) == 0 || successRate(otherRuns) >= 80.0):
			hasAnyBaseline = true
			hasISPOutage = true
			td.Assessment = "ISP_REGIONAL_OUTAGE"
		case td.GlobalSuccessRate < 60.0:
			hasAnyBaseline = true
			hasOriginOutage = true
			td.Assessment = "ORIGIN_OR_CDN_OUTAGE"
		case td.GlobalSuccessRate >= 80.0:
			hasAnyBaseline = true
			hasLocalIsolated = true
			td.Assessment = "SINGLE_USER_LOCAL"
		default:
			hasAnyBaseline = true
			hasISPOutage = true
			td.Assessment = "ISP_REGIONAL_OUTAGE"
		}

		diff.Targets = append(diff.Targets, td)
	}

	switch {
	case hasOriginOutage:
		diff.Scope = ScopeOriginOrCDNOutage
		diff.Summary = "Global/regional PoP baselines are also failing on target endpoints -> likely origin or CDN edge outage."
	case hasISPOutage:
		diff.Scope = ScopeISPRegionalOutage
		diff.Summary = fmt.Sprintf("Same-ASN/ISP baseline (Country=%s AS%d) is failing while other regions remain healthy -> ISP/regional network anomaly.", country, asn)
	case hasLocalIsolated:
		diff.Scope = ScopeSingleUserLocal
		diff.Summary = "Regional/same-ASN PoP baselines are healthy (>=80%) -> likely isolated player-local issue (router, DNS, VPN, antivirus/firewall)."
	case !hasAnyBaseline:
		diff.Scope = ScopeNoBaseline
		diff.Summary = "No recent PoP baseline probe runs found for the failing targets within the comparison window."
	default:
		diff.Scope = ScopeNoBaseline
		diff.Summary = "Insufficient baseline telemetry to classify incident scope."
	}

	return diff, nil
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
