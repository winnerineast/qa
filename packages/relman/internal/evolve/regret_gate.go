package evolve

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	GatePromotePendingKetchup   = "PROMOTE_PENDING_KETCHUP"
	GateNeedsIffNarrowing       = "NEEDS_IFF_NARROWING"
	GateDenyKernelTouch         = "DENY_KERNEL_TOUCH"
	GateRejectLeakage           = "REJECT_LEAKAGE"
	GateRejectCostBloat         = "COST_BUDGET_EXCEEDED"
	GateRejectDuplicate         = "REJECT_DUPLICATE_LEDGER"
	GateRejectNoGain            = "REJECT_NO_NET_GAIN"
	GateRejectHeldOutRegression = "REJECT_HELDOUT_REGRESSION"
)

// SoftHurtGateConfig parameterizes Soft-HURT promotion floors and RRSI L2 cost limits.
type SoftHurtGateConfig struct {
	MinGainMu        float64 `json:"minGainMu"`
	MaxHeldOutHurt   float64 `json:"maxHeldOutHurt"`
	BaseCostBeta0    float64 `json:"baseCostBeta0"`
	CostPerGainBeta1 float64 `json:"costPerGainBeta1"`
}

// Normalized applies safe default bounds to unset gate thresholds.
func (c SoftHurtGateConfig) Normalized() SoftHurtGateConfig {
	out := c
	if out.MinGainMu <= 0 {
		out.MinGainMu = 0.005
	}
	if out.MaxHeldOutHurt < 0 {
		out.MaxHeldOutHurt = 0
	}
	if out.BaseCostBeta0 <= 0 {
		out.BaseCostBeta0 = 256
	}
	if out.CostPerGainBeta1 <= 0 {
		out.CostPerGainBeta1 = 4096
	}
	return out
}

// SoftHurtGateRequest supplies candidate edits, benchmark runs, and cost deltas to the gate.
type SoftHurtGateRequest struct {
	ChangedFiles       []string          `json:"changedFiles"`
	ProposalText       string            `json:"proposalText"`
	KnownBenchIDs      []string          `json:"knownBenchIds,omitempty"`
	DeltaAlwaysOnBytes int               `json:"deltaAlwaysOnBytes"`
	EvolveBaseline     []BenchCaseResult `json:"evolveBaseline"`
	EvolveCandidate    []BenchCaseResult `json:"evolveCandidate"`
	HeldOutBaseline    []BenchCaseResult `json:"heldOutBaseline,omitempty"`
	HeldOutCandidate   []BenchCaseResult `json:"heldOutCandidate,omitempty"`
}

// PruneRecommendation advises retiring redundant or dead prose rules (RRSI L1).
type PruneRecommendation struct {
	MistakeClass string `json:"mistakeClass"`
	TargetFile   string `json:"targetFile"`
	Reason       string `json:"reason"`
	Status       string `json:"status"`
}

// ComputePairedRegret separates newly introduced regressions (DeltaHurt) from unresolved
// gaps (DeltaGap) and pins mastered cases (obeyPrev == 1, DeltaHurt == 0) at priority 0.
func ComputePairedRegret(split string, prev, cand []BenchCaseResult) (domain.PairedRegretReport, error) {
	if len(prev) == 0 || len(cand) == 0 {
		return domain.PairedRegretReport{}, fmt.Errorf("paired regret for split %q requires non-empty baseline and candidate results", split)
	}
	candByID := make(map[string]BenchCaseResult, len(cand))
	for _, c := range cand {
		candByID[c.ID] = c
	}

	items := make([]domain.PairedRegretItem, 0, len(prev))
	var sumPrev, sumCand, sumHurt, sumGap float64
	pinnedCount, regressedCount := 0, 0

	for _, p := range prev {
		c, ok := candByID[p.ID]
		if !ok {
			return domain.PairedRegretReport{}, fmt.Errorf("candidate results missing baseline case %q", p.ID)
		}
		hurt := math.Max(0, p.ObeyScore-c.ObeyScore)
		gap := math.Max(0, 1.0-c.ObeyScore)
		prio := hurt + gap
		pinned := p.ObeyScore >= 1.0-1e-9 && hurt == 0
		if pinned {
			prio = 0
			pinnedCount++
		}
		if hurt > 0 {
			regressedCount++
		}
		items = append(items, domain.PairedRegretItem{
			CaseID:      p.ID,
			Kind:        p.Kind,
			Split:       split,
			ObeyPrev:    round4(p.ObeyScore),
			ObeyCand:    round4(c.ObeyScore),
			DeltaHurt:   round4(hurt),
			DeltaGap:    round4(gap),
			Priority:    round4(prio),
			Pinned:      pinned,
			HurtDetails: c.Reason,
		})
		sumPrev += p.ObeyScore
		sumCand += c.ObeyScore
		sumHurt += hurt
		sumGap += gap
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority > items[j].Priority
		}
		return items[i].CaseID < items[j].CaseID
	})

	n := float64(len(items))
	return domain.PairedRegretReport{
		Split:       split,
		TotalCases:  len(items),
		PinnedCount: pinnedCount,
		Regressed:   regressedCount,
		MeanPrev:    round4(sumPrev / n),
		MeanCand:    round4(sumCand / n),
		DeltaScore:  round4((sumCand - sumPrev) / n),
		MeanHurt:    round4(sumHurt / n),
		MeanGap:     round4(sumGap / n),
		Items:       items,
	}, nil
}

// CheckCandidateLeakage screens proposal text for evaluation-domain leak terms or benchmark fixture references.
func CheckCandidateLeakage(proposalText string, knownBenchIDs []string) []string {
	leaks := DetectLeakage(proposalText)
	lower := strings.ToLower(proposalText)
	for _, marker := range []string{"review_bench", "fp_traps/", "real_bugs/"} {
		if strings.Contains(lower, marker) {
			leaks = appendUniqueString(leaks, marker)
		}
	}
	for _, id := range knownBenchIDs {
		trimmed := strings.ToLower(strings.TrimSpace(id))
		if trimmed != "" && strings.Contains(lower, trimmed) {
			leaks = appendUniqueString(leaks, trimmed)
		}
	}
	slices.Sort(leaks)
	return leaks
}

// EvaluateSoftHurtGate runs Kernel Guard, RRSI Leakage Critic, Paired Regret,
// Soft-HURT non-regression, and L2 always-on byte budget verification.
func EvaluateSoftHurtGate(cfg SoftHurtGateConfig, req SoftHurtGateRequest) (domain.SoftHurtVerdict, error) {
	normCfg := cfg.Normalized()
	verdict := domain.SoftHurtVerdict{
		KernelSafe:       true,
		LeakageFree:      true,
		CostWithinBudget: true,
		DeltaAlwaysOnCost: req.DeltaAlwaysOnBytes,
		EvaluatedAt:      time.Now().UTC(),
	}

	if kernelHits := findKernelTouches(req.ChangedFiles); len(kernelHits) > 0 {
		verdict.KernelSafe = false
		verdict.Decision = GateDenyKernelTouch
		verdict.RejectionReason = "proposal touches immutable kernel paths: " + strings.Join(kernelHits, ", ")
		return verdict, nil
	}
	if leaks := CheckCandidateLeakage(req.ProposalText, req.KnownBenchIDs); len(leaks) > 0 {
		verdict.LeakageFree = false
		verdict.Decision = GateRejectLeakage
		verdict.RejectionReason = "candidate proposal leaked benchmark/eval terms: " + strings.Join(leaks, ", ")
		return verdict, nil
	}

	evolveRep, err := ComputePairedRegret(string(domain.BenchSplitEvolve), req.EvolveBaseline, req.EvolveCandidate)
	if err != nil {
		return verdict, err
	}
	verdict.EvolveReport = evolveRep

	if len(req.HeldOutBaseline) > 0 || len(req.HeldOutCandidate) > 0 {
		heldRep, err := ComputePairedRegret(string(domain.BenchSplitHeldOut), req.HeldOutBaseline, req.HeldOutCandidate)
		if err != nil {
			return verdict, err
		}
		verdict.HeldOutReport = heldRep
	}

	verdict.NarrowingHints = collectFPNarrowingHints(evolveRep)
	if len(verdict.NarrowingHints) > 0 && hasRealBugImprovement(evolveRep) {
		verdict.Decision = GateNeedsIffNarrowing
		verdict.RejectionReason = "fp_trap regression occurred alongside real_bug gains; narrow rule with [iff]"
		return verdict, nil
	}
	if verdict.HeldOutReport.TotalCases > 0 && verdict.HeldOutReport.MeanHurt > normCfg.MaxHeldOutHurt {
		verdict.Decision = GateRejectHeldOutRegression
		verdict.RejectionReason = fmt.Sprintf("held_out meanHurt %.4f exceeded max %.4f", verdict.HeldOutReport.MeanHurt, normCfg.MaxHeldOutHurt)
		return verdict, nil
	}
	floor := math.Max(evolveRep.MeanHurt, normCfg.MinGainMu)
	if evolveRep.DeltaScore <= floor {
		verdict.Decision = GateRejectNoGain
		verdict.RejectionReason = fmt.Sprintf("evolve deltaScore %.4f did not exceed max(meanHurt=%.4f, minGain=%.4f)", evolveRep.DeltaScore, evolveRep.MeanHurt, normCfg.MinGainMu)
		return verdict, nil
	}

	allowedBudget := int(math.Round(normCfg.BaseCostBeta0 + normCfg.CostPerGainBeta1*math.Max(0, evolveRep.DeltaScore)))
	verdict.AllowedCostBudget = allowedBudget
	if req.DeltaAlwaysOnBytes > allowedBudget {
		verdict.CostWithinBudget = false
		verdict.Decision = GateRejectCostBloat
		verdict.RejectionReason = fmt.Sprintf("always-on cost delta %dB exceeded L2 budget %dB", req.DeltaAlwaysOnBytes, allowedBudget)
		return verdict, nil
	}

	verdict.Decision = GatePromotePendingKetchup
	return verdict, nil
}

// RecommendL1Pruning identifies deletable prose rules and stale zero-hit rules for RRSI L1 pruning.
func RecommendL1Pruning(rules []domain.RuleEnforcementRow, attempts []domain.SIMAttempt, staleThreshold int) []PruneRecommendation {
	if staleThreshold <= 0 {
		staleThreshold = 3
	}
	positiveHits := make(map[string]int)
	for _, a := range attempts {
		if a.Outcome == domain.SIMOutcomePromoted && a.DeltaTP > 0 {
			positiveHits[strings.ToLower(strings.TrimSpace(a.ClusterID))]++
		}
	}

	var recs []PruneRecommendation
	for _, r := range rules {
		if r.Status == RuleStatusDeletable {
			recs = append(recs, PruneRecommendation{
				MistakeClass: r.MistakeClass,
				TargetFile:   r.TargetFile,
				Reason:       "enforced by higher Poteto Pyramid structural layer; prose rule is safe to delete",
				Status:       r.Status,
			})
			continue
		}
		if r.PyramidLevel != PyramidProseRule || len(attempts) < staleThreshold {
			continue
		}
		cid := ComputeClusterID(r.MistakeClass, "")
		if positiveHits[cid] > 0 {
			continue
		}
		recs = append(recs, PruneRecommendation{
			MistakeClass: r.MistakeClass,
			TargetFile:   r.TargetFile,
			Reason:       fmt.Sprintf("zero positive SIM hits across %d historical attempts", len(attempts)),
			Status:       "stale",
		})
	}
	return recs
}

func findKernelTouches(changedFiles []string) []string {
	var hits []string
	for _, f := range changedFiles {
		if domain.IsImmutableKernelPath(f) {
			hits = appendUniqueString(hits, f)
		}
	}
	return hits
}

func collectFPNarrowingHints(rep domain.PairedRegretReport) []string {
	var hints []string
	for _, item := range rep.Items {
		if item.Kind == "fp_trap" && item.DeltaHurt > 0 {
			hints = append(hints, fmt.Sprintf("narrow rule to avoid false-positive regression on %s (obey %.2f -> %.2f)", item.CaseID, item.ObeyPrev, item.ObeyCand))
		}
	}
	return hints
}

func hasRealBugImprovement(rep domain.PairedRegretReport) bool {
	for _, item := range rep.Items {
		if item.Kind == "real_bug" && item.ObeyCand > item.ObeyPrev {
			return true
		}
	}
	return false
}

func appendUniqueString(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
