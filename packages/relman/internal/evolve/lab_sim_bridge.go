package evolve

import (
	"context"
	"fmt"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

// IngestLabReceiptTelemetry rolls up anomalous zero-content Lab telemetry from a verified
// proof-receipt.v1 artifact into ReleaseManager's canonical SIMService.
func IngestLabReceiptTelemetry(
	ctx context.Context,
	svc *SIMService,
	receipt validate.ProofReceipt,
) (*domain.SIMCluster, error) {
	if svc == nil {
		return nil, nil
	}
	tel := receipt.Telemetry
	hasAnomalies := receipt.OverallVerdict == domain.LayerFail ||
		(tel != nil && (tel.DeadEndCount > 0 || tel.BrokenInvariants > 0 || tel.CrossModelDriftCount > 0))
	if !hasAnomalies {
		return nil, nil
	}

	mistakeClass := "lab_verification_failure"
	var deadEnds, brokenInv, driftCount int
	if tel != nil {
		deadEnds = tel.DeadEndCount
		brokenInv = tel.BrokenInvariants
		driftCount = tel.CrossModelDriftCount
		if strings.TrimSpace(tel.TopFailureTaxonomy) != "" {
			mistakeClass = strings.TrimSpace(tel.TopFailureTaxonomy)
		} else if brokenInv > 0 {
			mistakeClass = "lab_broken_invariant"
		} else if driftCount > 0 {
			mistakeClass = "lab_cross_model_drift"
		}
	}

	outcome := domain.SIMOutcomeObserved
	if receipt.OverallVerdict == domain.LayerFail {
		outcome = domain.SIMOutcomeRejected
	}

	riskSurface := fmt.Sprintf("lab:%s", strings.TrimSpace(receipt.Target.Name))
	attempt := domain.SIMAttempt{
		TargetSurface:   domain.SurfacePolicy,
		PatchHash:       receipt.Target.PatchID,
		Rationale:       fmt.Sprintf("lab receipt %s telemetry rollup", receipt.ReceiptID),
		PredictedEffect: "zero dead-ends, zero broken invariants, and clean lab gate",
		ObservedEffect: fmt.Sprintf(
			"verdict=%s dead_ends=%d broken_invariants=%d model_drift=%d",
			receipt.OverallVerdict, deadEnds, brokenInv, driftCount,
		),
		DeltaFN:      brokenInv,
		ModelServed:  fmt.Sprintf("%s:%s", receipt.Producer.Name, receipt.Producer.Version),
		IffCondition: fmt.Sprintf("rigor=%s", receipt.Triage.Rigor),
		Outcome:      outcome,
	}

	cluster, err := svc.RecordAttempt(ctx, mistakeClass, riskSurface, attempt)
	if err != nil {
		return nil, err
	}
	return &cluster, nil
}
