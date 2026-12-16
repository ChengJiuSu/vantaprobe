package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// MTRPathDiffResponse is returned by GET /api/v1/reports/{id}/mtr-diff.
type MTRPathDiffResponse struct {
	ReportID string              `json:"report_id"`
	Targets  []TargetMTRPathDiff `json:"targets"`
}

// TargetMTRPathDiff aligns a player's MTR hops side-by-side against the healthiest recent PoP MTR baseline.
type TargetMTRPathDiff struct {
	TargetName            string          `json:"target_name"`
	Host                  string          `json:"host"`
	BaselineFound         bool            `json:"baseline_found"`
	BaselineAgentID       string          `json:"baseline_agent_id,omitempty"`
	BaselineCountry       string          `json:"baseline_country,omitempty"`
	BaselineASN           uint            `json:"baseline_asn,omitempty"`
	FirstASNDivergenceTTL int             `json:"first_asn_divergence_ttl,omitempty"`
	FirstLossOnsetTTL     int             `json:"first_loss_onset_ttl,omitempty"`
	DetourCountries       []string        `json:"detour_countries,omitempty"`
	Summary               string          `json:"summary"`
	Hops                  []MTRHopCompare `json:"hops"`
}

// MTRHopCompare holds one TTL row aligned between the player trace and baseline PoP trace.
type MTRHopCompare struct {
	TTL         int           `json:"ttl"`
	Player      *model.MTRHop `json:"player,omitempty"`
	Baseline    *model.MTRHop `json:"baseline,omitempty"`
	ASNDiverged bool          `json:"asn_diverged,omitempty"`
	LossDelta   float64       `json:"loss_delta,omitempty"`
	RTTDeltaMS  float64       `json:"rtt_delta_ms,omitempty"`
}

func (s *Server) handleGetReportMTRDiff(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	id := r.PathValue("id")
	rec, err := s.store.GetDiagReport(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if rec == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}

	var report model.DiagReport
	if err := json.Unmarshal([]byte(rec.ReportJSON), &report); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "corrupt report JSON"})
		return
	}

	resp, err := ComputeMTRPathDiff(r.Context(), s.store, &report, rec.Country, rec.Region, 24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "compute mtr diff failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ComputeMTRPathDiff aligns each target's MTR path in report against the best healthy PoP MTR run.
func ComputeMTRPathDiff(ctx context.Context, store storage.Store, report *model.DiagReport, country, region string, window time.Duration) (*MTRPathDiffResponse, error) {
	out := &MTRPathDiffResponse{
		ReportID: report.ReportID,
		Targets:  []TargetMTRPathDiff{},
	}
	since := time.Now().UTC().Add(-window)

	for _, tr := range report.Results {
		if tr.MTR == nil || tr.MTR.MTR == nil || len(tr.MTR.MTR.Hops) == 0 {
			continue
		}
		host := storage.NormalizeHost(tr.Target.Host)
		if host == "" {
			host, _, _ = storage.ParseCanonicalTarget(tr.Target.URL, "mtr")
		}

		runs, err := store.ListProbeRuns(ctx, storage.ProbeRunFilter{
			TargetHost: host,
			Protocol:   "mtr",
			Since:      since,
			Limit:      50,
		})
		if err != nil {
			return nil, err
		}

		bestRun, bestMTR := selectBestBaselineMTR(runs, country, region)
		diff := compareMTRPaths(tr.Target.Name, host, tr.MTR.MTR.Hops, bestRun, bestMTR)
		out.Targets = append(out.Targets, diff)
	}
	return out, nil
}

func selectBestBaselineMTR(runs []storage.ProbeRunRecord, country, region string) (*storage.ProbeRunRecord, *model.MTRDetails) {
	var (
		bestRun   *storage.ProbeRunRecord
		bestMTR   *model.MTRDetails
		bestScore = -1
	)
	for i := range runs {
		run := runs[i]
		if !run.Success || run.ResultJSON == "" {
			continue
		}
		var pr model.ProbeResult
		if err := json.Unmarshal([]byte(run.ResultJSON), &pr); err != nil || pr.MTR == nil || len(pr.MTR.Hops) == 0 {
			continue
		}
		score := 1
		if country != "" && strings.EqualFold(run.Country, country) {
			score += 4
		} else if region != "" && strings.EqualFold(run.Region, region) {
			score += 2
		}
		if pr.MTR.ReachedTarget {
			score += 2
		}
		if score > bestScore {
			bestScore = score
			cp := run
			bestRun = &cp
			bestMTR = pr.MTR
		}
	}
	return bestRun, bestMTR
}

func compareMTRPaths(targetName, host string, playerHops []model.MTRHop, baseRun *storage.ProbeRunRecord, baseMTR *model.MTRDetails) TargetMTRPathDiff {
	res := TargetMTRPathDiff{
		TargetName: targetName,
		Host:       host,
		Hops:       []MTRHopCompare{},
	}

	playerByTTL := make(map[int]model.MTRHop, len(playerHops))
	maxTTL := 0
	for _, h := range playerHops {
		playerByTTL[h.TTL] = h
		if h.TTL > maxTTL {
			maxTTL = h.TTL
		}
	}

	baseByTTL := make(map[int]model.MTRHop)
	baseCountries := make(map[string]bool)
	if baseRun != nil && baseMTR != nil {
		res.BaselineFound = true
		res.BaselineAgentID = baseRun.AgentID
		res.BaselineCountry = baseRun.Country
		res.BaselineASN = baseRun.ASN
		for _, h := range baseMTR.Hops {
			baseByTTL[h.TTL] = h
			if h.TTL > maxTTL {
				maxTTL = h.TTL
			}
			if c := strings.ToUpper(strings.TrimSpace(h.Country)); c != "" {
				baseCountries[c] = true
			}
		}
	}

	detourSet := make(map[string]bool)
	for ttl := 1; ttl <= maxTTL; ttl++ {
		ph, hasP := playerByTTL[ttl]
		bh, hasB := baseByTTL[ttl]
		if !hasP && !hasB {
			continue
		}
		row := MTRHopCompare{TTL: ttl}
		if hasP {
			cp := ph
			row.Player = &cp
			if res.BaselineFound {
				if c := strings.ToUpper(strings.TrimSpace(ph.Country)); c != "" && len(baseCountries) > 0 && !baseCountries[c] {
					detourSet[c] = true
				}
			}
		}
		if hasB {
			cp := bh
			row.Baseline = &cp
		}
		if hasP && hasB {
			if ph.ASN > 0 && bh.ASN > 0 && ph.ASN != bh.ASN {
				row.ASNDiverged = true
				if res.FirstASNDivergenceTTL == 0 {
					res.FirstASNDivergenceTTL = ttl
				}
			}
			row.LossDelta = math.Round((ph.LossPercent-bh.LossPercent)*10) / 10
			row.RTTDeltaMS = math.Round((ph.AvgMS-bh.AvgMS)*10) / 10
			if res.FirstLossOnsetTTL == 0 && ph.LossPercent >= 5.0 && bh.LossPercent < 3.0 {
				res.FirstLossOnsetTTL = ttl
			}
		} else if hasP && !res.BaselineFound {
			if res.FirstLossOnsetTTL == 0 && ph.LossPercent >= 5.0 {
				res.FirstLossOnsetTTL = ttl
			}
		}
		res.Hops = append(res.Hops, row)
	}

	for c := range detourSet {
		res.DetourCountries = append(res.DetourCountries, c)
	}
	slices.Sort(res.DetourCountries)

	if !res.BaselineFound {
		res.Summary = "No recent healthy PoP MTR baseline found for " + host + "; showing player hops only."
		return res
	}
	var notes []string
	if res.FirstASNDivergenceTTL > 0 {
		notes = append(notes, fmt.Sprintf("ASN path diverged at hop %d", res.FirstASNDivergenceTTL))
	}
	if len(res.DetourCountries) > 0 {
		notes = append(notes, fmt.Sprintf("detour countries=%s", strings.Join(res.DetourCountries, ",")))
	}
	if res.FirstLossOnsetTTL > 0 {
		notes = append(notes, fmt.Sprintf("packet loss onset at hop %d", res.FirstLossOnsetTTL))
	}
	if len(notes) == 0 {
		res.Summary = fmt.Sprintf("Player MTR path aligns closely with healthy PoP baseline %s (%s AS%d).", res.BaselineAgentID, res.BaselineCountry, res.BaselineASN)
	} else {
		res.Summary = fmt.Sprintf("Compared against healthy PoP %s (%s AS%d): %s.", res.BaselineAgentID, res.BaselineCountry, res.BaselineASN, strings.Join(notes, "; "))
	}
	return res
}
