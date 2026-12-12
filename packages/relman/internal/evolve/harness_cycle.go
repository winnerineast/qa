package evolve

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// HarnessGateRequest orchestrates RejectionLedger check, Soft-HURT gate, SIM logging, and /ketchup prep.
type HarnessGateRequest struct {
	ClusterID       string                  `json:"clusterId,omitempty"`
	MistakeClass    string                  `json:"mistakeClass"`
	RiskSurface     string                  `json:"riskSurface,omitempty"`
	TargetSurface   domain.SIMTargetSurface `json:"targetSurface"`
	ProposalSummary string                  `json:"proposalSummary"`
	Rationale       string                  `json:"rationale"`
	PredictedEffect string                  `json:"predictedEffect"`
	IffCondition    string                  `json:"iffCondition,omitempty"`
	ModelRequested  string                  `json:"modelRequested,omitempty"`
	ModelServed     string                  `json:"modelServed,omitempty"`
	HostRuntime     string                  `json:"hostRuntime,omitempty"`
	RecordToSIM     bool                    `json:"recordToSim"`
	GateConfig      SoftHurtGateConfig      `json:"gateConfig,omitempty"`
	GateRequest     SoftHurtGateRequest     `json:"gateRequest"`
}

// HarnessGateOutput returns the gate verdict, optional SIM/Rejection records, and /ketchup card.
type HarnessGateOutput struct {
	Verdict            domain.SoftHurtVerdict `json:"verdict"`
	DuplicateRejection *domain.RejectionEntry `json:"duplicateRejection,omitempty"`
	RecordedCluster    *domain.SIMCluster     `json:"recordedCluster,omitempty"`
	RecordedRejection  *domain.RejectionEntry `json:"recordedRejection,omitempty"`
	KetchupMarkdown    string                 `json:"ketchupMarkdown,omitempty"`
}

// RunHarnessEvolutionGate checks RejectionLedger duplicates first, evaluates Soft-HURT + RRSI
// regularization gates, records causal history, and formats a /ketchup approval card when eligible.
func RunHarnessEvolutionGate(
	ctx context.Context,
	simSvc *SIMService,
	req HarnessGateRequest,
) (HarnessGateOutput, error) {
	if ctx == nil {
		return HarnessGateOutput{}, errors.New("context is required")
	}
	cid := strings.TrimSpace(req.ClusterID)
	if cid == "" && strings.TrimSpace(req.MistakeClass) != "" {
		cid = ComputeClusterID(req.MistakeClass, req.RiskSurface)
	}

	var out HarnessGateOutput
	if simSvc != nil && cid != "" && strings.TrimSpace(req.ProposalSummary) != "" {
		dup, fp, err := simSvc.CheckDuplicateRejection(ctx, cid, req.TargetSurface, req.ProposalSummary, req.IffCondition)
		if err != nil {
			return HarnessGateOutput{}, err
		}
		if dup != nil {
			out.DuplicateRejection = dup
			out.Verdict = domain.SoftHurtVerdict{
				Decision:        GateRejectDuplicate,
				RejectionReason: fmt.Sprintf("proposal matches rejection ledger fingerprint %s (%s)", fp, dup.FailureMode),
			}
			return out, nil
		}
	}

	verdict, err := EvaluateSoftHurtGate(req.GateConfig, req.GateRequest)
	if err != nil {
		return HarnessGateOutput{}, err
	}
	out.Verdict = verdict

	if simSvc != nil && req.RecordToSIM && cid != "" {
		if err := persistGateOutcomes(ctx, simSvc, cid, req, verdict, &out); err != nil {
			return HarnessGateOutput{}, err
		}
	}

	if verdict.Decision == GatePromotePendingKetchup {
		out.KetchupMarkdown = renderKetchupPromotionCard(cid, req, verdict)
	}
	return out, nil
}

func persistGateOutcomes(
	ctx context.Context,
	simSvc *SIMService,
	clusterID string,
	req HarnessGateRequest,
	verdict domain.SoftHurtVerdict,
	out *HarnessGateOutput,
) error {
	outcome := domain.SIMOutcomeObserved
	if verdict.Decision != GatePromotePendingKetchup && verdict.Decision != GateNeedsIffNarrowing {
		outcome = domain.SIMOutcomeRejected
	}

	rationale := strings.TrimSpace(req.Rationale)
	if rationale == "" {
		rationale = strings.TrimSpace(req.ProposalSummary)
	}
	predicted := strings.TrimSpace(req.PredictedEffect)
	if predicted == "" {
		predicted = "Improve harness accuracy within Soft-HURT and RRSI budgets"
	}

	if req.TargetSurface.Valid() && rationale != "" {
		cl, err := simSvc.RecordAttempt(ctx, req.MistakeClass, req.RiskSurface, domain.SIMAttempt{
			ClusterID:       clusterID,
			TargetSurface:   req.TargetSurface,
			Rationale:       rationale,
			PredictedEffect: predicted,
			ObservedEffect:  fmt.Sprintf("%s (evolve_delta=%.4f hurt=%.4f)", verdict.Decision, verdict.EvolveReport.DeltaScore, verdict.EvolveReport.MeanHurt),
			DeltaCostBytes:  req.GateRequest.DeltaAlwaysOnBytes,
			ModelRequested:  req.ModelRequested,
			ModelServed:     req.ModelServed,
			HostRuntime:     req.HostRuntime,
			IffCondition:    req.IffCondition,
			Outcome:         outcome,
		})
		if err != nil {
			return err
		}
		out.RecordedCluster = &cl
	}

	if mode, ok := rejectionModeForDecision(verdict.Decision); ok && strings.TrimSpace(req.ProposalSummary) != "" && req.TargetSurface.Valid() {
		rej, err := simSvc.RecordRejection(ctx, domain.RejectionEntry{
			ClusterID:       clusterID,
			TargetSurface:   req.TargetSurface,
			ProposalSummary: req.ProposalSummary,
			FailureMode:     mode,
			EvidenceRef:     verdict.RejectionReason,
			IffCondition:    req.IffCondition,
		})
		if err != nil {
			return err
		}
		out.RecordedRejection = &rej
	}
	return nil
}

func rejectionModeForDecision(decision string) (domain.RejectionFailureMode, bool) {
	switch decision {
	case GateDenyKernelTouch:
		return domain.RejectKernelTouch, true
	case GateRejectLeakage:
		return domain.RejectLeakage, true
	case GateRejectCostBloat:
		return domain.RejectCostBloat, true
	case GateRejectNoGain, GateRejectHeldOutRegression:
		return domain.RejectRegression, true
	default:
		return "", false
	}
}

func renderKetchupPromotionCard(clusterID string, req HarnessGateRequest, v domain.SoftHurtVerdict) string {
	var b strings.Builder
	b.WriteString("## /ketchup Harness Promotion Sign-Off\n\n")
	fmt.Fprintf(&b, "- **Verdict:** `%s` (pending independent verifier & human approval)\n", v.Decision)
	fmt.Fprintf(&b, "- **Cluster / Surface:** `%s` / `%s`\n", clusterID, req.TargetSurface)
	if len(req.GateRequest.ChangedFiles) > 0 {
		fmt.Fprintf(&b, "- **Changed Harness Files:** `%s`\n", strings.Join(req.GateRequest.ChangedFiles, "`, `"))
	}
	if strings.TrimSpace(req.IffCondition) != "" {
		fmt.Fprintf(&b, "- **Precondition `[iff]`:** `%s`\n", strings.TrimSpace(req.IffCondition))
	}
	fmt.Fprintf(&b, "- **Evolve Paired Regret:** mean `%.4f -> %.4f` (`Δ=%.4f`, `meanHurt=%.4f`, `pinned=%d/%d`)\n",
		v.EvolveReport.MeanPrev, v.EvolveReport.MeanCand, v.EvolveReport.DeltaScore, v.EvolveReport.MeanHurt, v.EvolveReport.PinnedCount, v.EvolveReport.TotalCases)
	if v.HeldOutReport.TotalCases > 0 {
		fmt.Fprintf(&b, "- **Held-Out OOD Check:** mean `%.4f -> %.4f` (`meanHurt=%.4f`)\n",
			v.HeldOutReport.MeanPrev, v.HeldOutReport.MeanCand, v.HeldOutReport.MeanHurt)
	}
	fmt.Fprintf(&b, "- **Always-On Byte Budget (RRSI L2):** `%d B` (allowed ceiling `%d B`)\n", v.DeltaAlwaysOnCost, v.AllowedCostBudget)
	b.WriteString("\n### SoD Sign-Off Checklist\n")
	b.WriteString("- [ ] Independent reviewer distinct from author verifies diff and test proof\n")
	b.WriteString("- [ ] Record final `promoted` attempt in SIM upon merge\n")
	return b.String()
}
