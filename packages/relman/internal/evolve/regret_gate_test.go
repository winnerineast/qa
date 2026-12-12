package evolve

import (
	"context"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func sampleBaselineResults() ([]BenchCaseResult, []BenchCaseResult) {
	evolveBase := []BenchCaseResult{
		{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 0.0, Reason: "missed"},
		{ID: "bug-02", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
	}
	heldOutBase := []BenchCaseResult{
		{ID: "fp-17", Kind: "fp_trap", Split: "held_out", ObeyScore: 1.0},
		{ID: "bug-14", Kind: "real_bug", Split: "held_out", ObeyScore: 1.0},
	}
	return evolveBase, heldOutBase
}

func TestEvaluateSoftHurtGateAllVerdicts(t *testing.T) {
	evolveBase, heldBase := sampleBaselineResults()
	evolveWin := []BenchCaseResult{
		{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-02", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
	}
	heldWin := append([]BenchCaseResult(nil), heldBase...)

	vKernel, err := EvaluateSoftHurtGate(SoftHurtGateConfig{}, SoftHurtGateRequest{
		ChangedFiles:    []string{"internal/policy/engine.go"},
		EvolveBaseline:  evolveBase,
		EvolveCandidate: evolveWin,
	})
	if err != nil || vKernel.Decision != GateDenyKernelTouch || vKernel.KernelSafe {
		t.Fatalf("expected DENY_KERNEL_TOUCH, got (%+v, %v)", vKernel, err)
	}

	vLeak, err := EvaluateSoftHurtGate(SoftHurtGateConfig{}, SoftHurtGateRequest{
		ChangedFiles:    []string{"plugins/antigravity/skills/relman-review/SKILL.md"},
		ProposalText:    "Hardcode fixture fp-01 from review_bench into lens judge",
		KnownBenchIDs:   []string{"fp-01"},
		EvolveBaseline:  evolveBase,
		EvolveCandidate: evolveWin,
	})
	if err != nil || vLeak.Decision != GateRejectLeakage || vLeak.LeakageFree {
		t.Fatalf("expected REJECT_LEAKAGE, got (%+v, %v)", vLeak, err)
	}

	evolveFPRegress := []BenchCaseResult{
		{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 0.0, Reason: "false trigger on docstring"},
		{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-02", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
	}
	vNarrow, err := EvaluateSoftHurtGate(SoftHurtGateConfig{}, SoftHurtGateRequest{
		ChangedFiles:    []string{".relman/lenses.yaml"},
		ProposalText:    "Detect Python except pass",
		EvolveBaseline:  evolveBase,
		EvolveCandidate: evolveFPRegress,
	})
	if err != nil || vNarrow.Decision != GateNeedsIffNarrowing || len(vNarrow.NarrowingHints) != 1 {
		t.Fatalf("expected NEEDS_IFF_NARROWING with hint, got (%+v, %v)", vNarrow, err)
	}

	vCost, err := EvaluateSoftHurtGate(SoftHurtGateConfig{}, SoftHurtGateRequest{
		ChangedFiles:       []string{"plugins/antigravity/rules/AGENTS.md"},
		ProposalText:       "Add long always-on checklist",
		DeltaAlwaysOnBytes: 4096,
		EvolveBaseline:     evolveBase,
		EvolveCandidate:    evolveWin,
		HeldOutBaseline:    heldBase,
		HeldOutCandidate:   heldWin,
	})
	if err != nil || vCost.Decision != GateRejectCostBloat || vCost.CostWithinBudget {
		t.Fatalf("expected COST_BUDGET_EXCEEDED, got (%+v, %v)", vCost, err)
	}

	heldRegress := []BenchCaseResult{
		{ID: "fp-17", Kind: "fp_trap", Split: "held_out", ObeyScore: 0.0},
		{ID: "bug-14", Kind: "real_bug", Split: "held_out", ObeyScore: 1.0},
	}
	vHeld, err := EvaluateSoftHurtGate(SoftHurtGateConfig{}, SoftHurtGateRequest{
		ChangedFiles:       []string{".relman/lenses.yaml"},
		ProposalText:       "Add Python except pass lens with iff ext=.py",
		DeltaAlwaysOnBytes: 0,
		EvolveBaseline:     evolveBase,
		EvolveCandidate:    evolveWin,
		HeldOutBaseline:    heldBase,
		HeldOutCandidate:   heldRegress,
	})
	if err != nil || vHeld.Decision != GateRejectHeldOutRegression {
		t.Fatalf("expected REJECT_HELDOUT_REGRESSION, got (%+v, %v)", vHeld, err)
	}

	vPass, err := EvaluateSoftHurtGate(SoftHurtGateConfig{}, SoftHurtGateRequest{
		ChangedFiles:       []string{".relman/lenses.yaml"},
		ProposalText:       "Add Python except pass lens with iff ext=.py",
		DeltaAlwaysOnBytes: 120,
		EvolveBaseline:     evolveBase,
		EvolveCandidate:    evolveWin,
		HeldOutBaseline:    heldBase,
		HeldOutCandidate:   heldWin,
	})
	if err != nil || vPass.Decision != GatePromotePendingKetchup {
		t.Fatalf("expected PROMOTE_PENDING_KETCHUP, got (%+v, %v)", vPass, err)
	}
	if vPass.EvolveReport.PinnedCount != 2 || vPass.EvolveReport.MeanHurt != 0 {
		t.Fatalf("expected 2 pinned cases and 0 hurt, got %+v", vPass.EvolveReport)
	}
}

func TestRunHarnessEvolutionGateSIMAndDuplicateRejection(t *testing.T) {
	ctx := context.Background()
	svc, _ := openTestSIMService(t)
	evolveBase, heldBase := sampleBaselineResults()
	evolveWin := []BenchCaseResult{
		{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-02", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
	}

	badOut, err := RunHarnessEvolutionGate(ctx, svc, HarnessGateRequest{
		MistakeClass:    "error-swallowing",
		RiskSurface:     "persistence",
		TargetSurface:   domain.SurfaceProse,
		ProposalSummary: "Inline huge error checklist into always-on AGENTS.md",
		Rationale:       "Stop swallowed errors",
		PredictedEffect: "Catch bare except",
		RecordToSIM:     true,
		GateRequest: SoftHurtGateRequest{
			ChangedFiles:       []string{"plugins/antigravity/rules/AGENTS.md"},
			ProposalText:       "Inline huge error checklist",
			DeltaAlwaysOnBytes: 9999,
			EvolveBaseline:     evolveBase,
			EvolveCandidate:    evolveWin,
		},
	})
	if err != nil {
		t.Fatalf("RunHarnessEvolutionGate(bad): %v", err)
	}
	if badOut.Verdict.Decision != GateRejectCostBloat || badOut.RecordedRejection == nil {
		t.Fatalf("expected COST_BUDGET_EXCEEDED + RecordedRejection, got %+v", badOut)
	}

	dupOut, err := RunHarnessEvolutionGate(ctx, svc, HarnessGateRequest{
		MistakeClass:    "error-swallowing",
		RiskSurface:     "persistence",
		TargetSurface:   domain.SurfaceProse,
		ProposalSummary: "Inline huge error checklist into always-on AGENTS.md",
		RecordToSIM:     true,
	})
	if err != nil {
		t.Fatalf("RunHarnessEvolutionGate(dup): %v", err)
	}
	if dupOut.Verdict.Decision != GateRejectDuplicate || dupOut.DuplicateRejection == nil {
		t.Fatalf("expected REJECT_DUPLICATE_LEDGER, got %+v", dupOut)
	}

	goodOut, err := RunHarnessEvolutionGate(ctx, svc, HarnessGateRequest{
		MistakeClass:    "error-swallowing",
		RiskSurface:     "persistence",
		TargetSurface:   domain.SurfaceLens,
		ProposalSummary: "Add Python bare-except check to .relman/lenses.yaml",
		Rationale:       "0 always-on tokens via [iff] ext=.py",
		PredictedEffect: "Fix bug-01 with zero fp-01 noise",
		IffCondition:    "extensions=[.py]",
		ModelServed:     "claude-sonnet-4",
		RecordToSIM:     true,
		GateRequest: SoftHurtGateRequest{
			ChangedFiles:       []string{".relman/lenses.yaml"},
			ProposalText:       "Check except pass in Python files",
			DeltaAlwaysOnBytes: 0,
			EvolveBaseline:     evolveBase,
			EvolveCandidate:    evolveWin,
			HeldOutBaseline:    heldBase,
			HeldOutCandidate:   heldBase,
		},
	})
	if err != nil {
		t.Fatalf("RunHarnessEvolutionGate(good): %v", err)
	}
	if goodOut.Verdict.Decision != GatePromotePendingKetchup || !strings.Contains(goodOut.KetchupMarkdown, "PROMOTE_PENDING_KETCHUP") {
		t.Fatalf("expected PROMOTE_PENDING_KETCHUP + KetchupMarkdown, got %+v", goodOut)
	}
}

func TestRecommendL1Pruning(t *testing.T) {
	rules := []domain.RuleEnforcementRow{
		{MistakeClass: "hook-command-parsing", PyramidLevel: PyramidProseRule, TargetFile: "AGENT.md", Status: RuleStatusDeletable},
		{MistakeClass: "stale-style-note", PyramidLevel: PyramidProseRule, TargetFile: "AGENT.md", Status: RuleStatusActive},
	}
	attempts := []domain.SIMAttempt{
		{AttemptID: "1", ClusterID: "clu-other", Outcome: domain.SIMOutcomeRejected},
		{AttemptID: "2", ClusterID: "clu-other", Outcome: domain.SIMOutcomeRejected},
		{AttemptID: "3", ClusterID: "clu-other", Outcome: domain.SIMOutcomeRejected},
	}
	recs := RecommendL1Pruning(rules, attempts, 3)
	if len(recs) != 2 {
		t.Fatalf("expected 2 L1 pruning recommendations, got %+v", recs)
	}
}
