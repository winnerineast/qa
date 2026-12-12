package evolve

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const defaultReplayBudgetCeiling = 65536.0

// DreamReplayConfig parameterizes Dream-RSI off-policy chronological world splits and Pareto penalties.
type DreamReplayConfig struct {
	TrainFraction float64   `json:"trainFraction"`
	LambdaFP      float64   `json:"lambdaFp"`
	LambdaSeq     float64   `json:"lambdaSeq"`
	MinValGain    float64   `json:"minValGain"`
	BudgetGrid    []float64 `json:"budgetGrid,omitempty"`
}

// Normalized returns a copy of DreamReplayConfig with default thresholds populated.
func (c DreamReplayConfig) Normalized() DreamReplayConfig {
	out := c
	if out.TrainFraction <= 0 || out.TrainFraction >= 1 {
		out.TrainFraction = 0.70
	}
	if out.LambdaFP < 0 {
		out.LambdaFP = 0.25
	} else if c.LambdaFP == 0 && len(c.BudgetGrid) == 0 && c.TrainFraction == 0 {
		out.LambdaFP = 0.25
	}
	if out.LambdaSeq < 0 {
		out.LambdaSeq = 0.10
	} else if c.LambdaSeq == 0 && len(c.BudgetGrid) == 0 && c.TrainFraction == 0 {
		out.LambdaSeq = 0.10
	}
	if out.MinValGain <= 0 {
		out.MinValGain = 0.005
	}
	if len(out.BudgetGrid) == 0 {
		out.BudgetGrid = []float64{0.25, 0.5, 0.75, 1.0}
	}
	return out
}

// DreamReplayReport summarizes off-policy time-split baseline and candidate policy evaluations.
type DreamReplayReport struct {
	TotalTraces int                       `json:"totalTraces"`
	TrainTraces int                       `json:"trainTraces"`
	ValTraces   int                       `json:"valTraces"`
	Baseline    domain.ReplayEvaluation   `json:"baseline"`
	Candidates  []domain.ReplayEvaluation `json:"candidates"`
	BestPolicy  *domain.ReplayEvaluation  `json:"bestPolicy,omitempty"`
	GeneratedAt time.Time                 `json:"generatedAt"`
}

// SplitReplayWorlds chronologically sorts sanitized traces and splits them into train and validation worlds.
func SplitReplayWorlds(traces []domain.ReplayTrace, trainFraction float64) ([]domain.ReplayTrace, []domain.ReplayTrace, error) {
	if len(traces) < 2 {
		return nil, nil, fmt.Errorf("at least 2 replay traces are required for chronological train/val split, got %d", len(traces))
	}
	if trainFraction <= 0 || trainFraction >= 1 {
		trainFraction = 0.70
	}
	sorted := slices.Clone(traces)
	sort.Slice(sorted, func(i, j int) bool {
		if !sorted[i].RecordedAt.Equal(sorted[j].RecordedAt) {
			return sorted[i].RecordedAt.Before(sorted[j].RecordedAt)
		}
		return sorted[i].TraceID < sorted[j].TraceID
	})
	splitIdx := int(math.Round(float64(len(sorted)) * trainFraction))
	if splitIdx < 1 {
		splitIdx = 1
	}
	if splitIdx >= len(sorted) {
		splitIdx = len(sorted) - 1
	}
	return sorted[:splitIdx], sorted[splitIdx:], nil
}

type paretoPoint struct {
	cost   float64
	recall float64
}

// EvaluateReplayPolicy scores policy across the budget grid using 2D Pareto hypervolume minus FP and sequentiality penalties.
func EvaluateReplayPolicy(
	worlds []domain.ReplayTrace,
	policy domain.ReplayPolicy,
	cfg DreamReplayConfig,
) (score, recall, fpr, avgCost, seqPenalty float64) {
	norm := cfg.Normalized()
	if len(worlds) == 0 {
		return 0, 0, 0, 0, 0
	}

	budgetBase := float64(policy.PromptBudgetBytes)
	if budgetBase <= 0 {
		budgetBase = 32768
	}
	parallel := policy.MaxParallelLayers
	if parallel <= 0 {
		parallel = 1
	}

	points := make([]paretoPoint, 0, len(norm.BudgetGrid))
	var sumRecall, sumFPR, sumCost, sumSeq float64
	for _, rho := range norm.BudgetGrid {
		rRecall, rFPR, rCost, rSeq := simulateBudgetLevel(worlds, policy, budgetBase*rho, parallel)
		points = append(points, paretoPoint{cost: rCost, recall: rRecall})
		sumRecall += rRecall
		sumFPR += rFPR
		sumCost += rCost
		sumSeq += rSeq
	}

	nGrid := float64(len(norm.BudgetGrid))
	hv := computeParetoHypervolume(points)
	recall = round4(sumRecall / nGrid)
	fpr = round4(sumFPR / nGrid)
	avgCost = round4(sumCost / nGrid)
	seqPenalty = round4(sumSeq / nGrid)
	score = round4(hv - norm.LambdaFP*fpr - norm.LambdaSeq*seqPenalty)
	return score, recall, fpr, avgCost, seqPenalty
}

func simulateBudgetLevel(
	worlds []domain.ReplayTrace,
	policy domain.ReplayPolicy,
	effBudget float64,
	parallel int,
) (recall, fpr, avgCost, seqPenalty float64) {
	var trueCaptured, trueTotal, fpTotal, findingsTotal, execLayersTotal int
	var sumUsedBudget float64

	for _, w := range worlds {
		usedBudget := 0.0
		for _, obs := range w.LayerObs {
			layerTrue, layerFP := classifyLayerFindings(obs)
			trueTotal += layerTrue

			layerCost, runLayer := evaluateLayerBudget(obs, policy, effBudget)
			if !runLayer {
				continue
			}
			usedBudget += layerCost
			execLayersTotal++
			trueCaptured += layerTrue
			fpTotal += layerFP
			findingsTotal += layerTrue + layerFP
		}
		sumUsedBudget += math.Min(1.0, usedBudget/defaultReplayBudgetCeiling)
	}

	recall = 1.0
	if trueTotal > 0 {
		recall = float64(trueCaptured) / float64(trueTotal)
	}
	if findingsTotal > 0 {
		fpr = float64(fpTotal) / float64(findingsTotal)
	}
	avgCost = sumUsedBudget / float64(len(worlds))
	if execLayersTotal > 0 {
		seqRounds := math.Ceil(float64(execLayersTotal) / float64(parallel))
		seqPenalty = seqRounds / float64(execLayersTotal)
	}
	return recall, fpr, avgCost, seqPenalty
}

func evaluateLayerBudget(obs domain.ReplayLayerObs, policy domain.ReplayPolicy, effBudget float64) (float64, bool) {
	if obs.Layer != domain.LayerInterrogate {
		return float64(obs.PromptBytes), true
	}
	reqBytes := float64(obs.PromptBytes)
	if reqBytes <= 0 {
		reqBytes = 4096
	}
	if !policy.EnableInterrogate || effBudget < reqBytes {
		return 0, false
	}
	return reqBytes, true
}

func classifyLayerFindings(obs domain.ReplayLayerObs) (trueFindings, falsePositives int) {
	if obs.FixedCount > 0 || obs.Dismissed > 0 {
		return obs.FixedCount, obs.Dismissed
	}
	return obs.Findings, 0
}

func computeParetoHypervolume(raw []paretoPoint) float64 {
	if len(raw) == 0 {
		return 0
	}
	sorted := slices.Clone(raw)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].cost != sorted[j].cost {
			return sorted[i].cost < sorted[j].cost
		}
		return sorted[i].recall > sorted[j].recall
	})

	var frontier []paretoPoint
	bestRecall := 0.0
	for _, pt := range sorted {
		c := math.Max(0, math.Min(1, pt.cost))
		r := math.Max(0, math.Min(1, pt.recall))
		if r > bestRecall || len(frontier) == 0 {
			bestRecall = math.Max(bestRecall, r)
			frontier = append(frontier, paretoPoint{cost: c, recall: bestRecall})
		}
	}

	hv := 0.0
	prevRecall := 0.0
	for _, pt := range frontier {
		if pt.recall > prevRecall {
			hv += (pt.recall - prevRecall) * (1.0 - pt.cost)
			prevRecall = pt.recall
		}
	}
	return hv
}

// EvaluateReplayCandidates runs chronological train/val replay evaluation and selects the strongest generalizing policy.
func EvaluateReplayCandidates(
	traces []domain.ReplayTrace,
	baseline domain.ReplayPolicy,
	candidates []domain.ReplayPolicy,
	cfg DreamReplayConfig,
) (DreamReplayReport, error) {
	if strings.TrimSpace(baseline.Name) == "" {
		baseline.Name = "baseline"
	}
	norm := cfg.Normalized()
	train, val, err := SplitReplayWorlds(traces, norm.TrainFraction)
	if err != nil {
		return DreamReplayReport{}, err
	}

	baseTrainScore, _, _, _, _ := EvaluateReplayPolicy(train, baseline, norm)
	baseValScore, valRec, valFPR, valCost, valSeq := EvaluateReplayPolicy(val, baseline, norm)
	now := time.Now().UTC()

	baseEval := domain.ReplayEvaluation{
		PolicyName:       baseline.Name,
		TrainScore:       baseTrainScore,
		ValScore:         baseValScore,
		BaselineTrain:    baseTrainScore,
		BaselineVal:      baseValScore,
		Recall:           valRec,
		FalsePosRate:     valFPR,
		AvgCostNorm:      valCost,
		SeqRoundsPerCall: valSeq,
		RecommendAdopt:   false,
		Reason:           "incumbent baseline",
		EvaluatedAt:      now,
	}

	evals := make([]domain.ReplayEvaluation, 0, len(candidates))
	var best *domain.ReplayEvaluation
	for _, cand := range candidates {
		if strings.TrimSpace(cand.Name) == "" {
			return DreamReplayReport{}, errors.New("candidate replay policy name is required")
		}
		trScore, _, _, _, _ := EvaluateReplayPolicy(train, cand, norm)
		vaScore, vRec, vFPR, vCost, vSeq := EvaluateReplayPolicy(val, cand, norm)

		adopt := trScore >= baseTrainScore && vaScore >= baseValScore+norm.MinValGain
		reason := fmt.Sprintf("train=%.4f (base=%.4f), val=%.4f (base=%.4f)", trScore, baseTrainScore, vaScore, baseValScore)
		if !adopt {
			reason = "rejected by time-split Pareto gate: " + reason
		}

		ev := domain.ReplayEvaluation{
			PolicyName:       cand.Name,
			TrainScore:       trScore,
			ValScore:         vaScore,
			BaselineTrain:    baseTrainScore,
			BaselineVal:      baseValScore,
			Recall:           vRec,
			FalsePosRate:     vFPR,
			AvgCostNorm:      vCost,
			SeqRoundsPerCall: vSeq,
			RecommendAdopt:   adopt,
			Reason:           reason,
			EvaluatedAt:      now,
		}
		evals = append(evals, ev)
		if adopt && (best == nil || ev.ValScore > best.ValScore) {
			cp := ev
			best = &cp
		}
	}

	return DreamReplayReport{
		TotalTraces: len(traces),
		TrainTraces: len(train),
		ValTraces:   len(val),
		Baseline:    baseEval,
		Candidates:  evals,
		BestPolicy:  best,
		GeneratedAt: now,
	}, nil
}
