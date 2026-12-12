package evolve

import (
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func buildChronologicalReplayWorlds() []domain.ReplayTrace {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return []domain.ReplayTrace{
		{
			TraceID: "tr-01-early-simple",
			LayerObs: []domain.ReplayLayerObs{
				{Layer: domain.LayerDeslop, FixedCount: 2, Dismissed: 0},
				{Layer: domain.LayerInterrogate, FixedCount: 0, Dismissed: 1, PromptBytes: 8192},
			},
			RecordedAt: base,
		},
		{
			TraceID: "tr-02-early-simple",
			LayerObs: []domain.ReplayLayerObs{
				{Layer: domain.LayerDeslop, FixedCount: 2, Dismissed: 0},
				{Layer: domain.LayerCommentSicko, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerInterrogate, FixedCount: 0, Dismissed: 1, PromptBytes: 8192},
			},
			RecordedAt: base.Add(1 * time.Hour),
		},
		{
			TraceID: "tr-03-early-simple",
			LayerObs: []domain.ReplayLayerObs{
				{Layer: domain.LayerDeslop, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerInterrogate, FixedCount: 0, Dismissed: 0, PromptBytes: 8192},
			},
			RecordedAt: base.Add(2 * time.Hour),
		},
		{
			TraceID: "tr-04-val-complex",
			LayerObs: []domain.ReplayLayerObs{
				{Layer: domain.LayerDeslop, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerCommentSicko, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerBlastRadius, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerInterrogate, FixedCount: 3, Dismissed: 0, PromptBytes: 16384},
			},
			RecordedAt: base.Add(3 * time.Hour),
		},
		{
			TraceID: "tr-05-val-complex",
			LayerObs: []domain.ReplayLayerObs{
				{Layer: domain.LayerDeslop, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerStructuredAxis, FixedCount: 1, Dismissed: 0},
				{Layer: domain.LayerInterrogate, FixedCount: 4, Dismissed: 0, PromptBytes: 24576},
			},
			RecordedAt: base.Add(4 * time.Hour),
		},
	}
}

func TestEvaluateReplayCandidatesTimeSplitAndParallelism(t *testing.T) {
	traces := buildChronologicalReplayWorlds()
	baseline := domain.ReplayPolicy{
		Name:              "serial-default",
		PromptBudgetBytes: 32768,
		MaxParallelLayers: 1,
		EnableInterrogate: true,
	}
	overfitDisableInterrogate := domain.ReplayPolicy{
		Name:              "disable-interrogate-overfit",
		PromptBudgetBytes: 32768,
		MaxParallelLayers: 4,
		EnableInterrogate: false,
	}
	calibratedParallel := domain.ReplayPolicy{
		Name:              "calibrated-parallel-4",
		PromptBudgetBytes: 65536,
		MaxParallelLayers: 4,
		EnableInterrogate: true,
	}

	report, err := EvaluateReplayCandidates(traces, baseline, []domain.ReplayPolicy{
		overfitDisableInterrogate,
		calibratedParallel,
	}, DreamReplayConfig{TrainFraction: 0.60, LambdaFP: 0.25, LambdaSeq: 0.15})
	if err != nil {
		t.Fatalf("EvaluateReplayCandidates: %v", err)
	}
	if report.TrainTraces != 3 || report.ValTraces != 2 {
		t.Fatalf("expected 3 train and 2 val traces, got %d / %d", report.TrainTraces, report.ValTraces)
	}

	overfitEval := report.Candidates[0]
	if overfitEval.RecommendAdopt {
		t.Fatalf("train-overfitting candidate must be rejected on complex val traces, got %+v", overfitEval)
	}
	parallelEval := report.Candidates[1]
	if !parallelEval.RecommendAdopt || parallelEval.ValScore <= report.Baseline.ValScore {
		t.Fatalf("calibrated parallel policy should be adopted, got %+v (base=%+v)", parallelEval, report.Baseline)
	}
	if report.BestPolicy == nil || report.BestPolicy.PolicyName != "calibrated-parallel-4" {
		t.Fatalf("expected BestPolicy=calibrated-parallel-4, got %+v", report.BestPolicy)
	}
}
