package validate

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const minAlternatingABRuns = 5

// BenchmarkSubmission captures all evidence required by the 7-Question Scientific Benchmark Vetter.
type BenchmarkSubmission struct {
	Name                 string    `json:"name,omitempty"`
	ProfilerLimiter      string    `json:"profilerLimiter"`
	ProductionParity     bool      `json:"productionParity"`
	PhysicalArithmeticOK bool      `json:"physicalArithmeticOk"`
	BaselineSamples      []float64 `json:"baselineSamples"`
	CandidateSamples     []float64 `json:"candidateSamples"`
	RunOrder             []string  `json:"runOrder,omitempty"`
	NonAlternating       bool      `json:"nonAlternating,omitempty"`
	ErrorsCount          int       `json:"errorsCount"`
	EndToEndImpact       string    `json:"endToEndImpact"`
	TimedRegionVerified  bool      `json:"timedRegionVerified"`
}

// SampleStats summarizes sample distribution without losing spread information.
type SampleStats struct {
	Count  int     `json:"count"`
	Min    float64 `json:"min"`
	Median float64 `json:"median"`
	Max    float64 `json:"max"`
}

// BenchmarkVerdictResult reports the 7-question audit result, statistics, and validation probe.
type BenchmarkVerdictResult struct {
	Name              string                       `json:"name"`
	Status            string                       `json:"status"`
	VerificationLevel domain.VerificationLevel     `json:"verificationLevel"`
	Baseline          SampleStats                  `json:"baseline"`
	Candidate         SampleStats                  `json:"candidate"`
	DeltaPercent      float64                      `json:"deltaPercent"`
	FailedQuestions   []string                     `json:"failedQuestions,omitempty"`
	Probe             domain.ValidationProbeResult `json:"probe"`
}

// VetBenchmark evaluates a BenchmarkSubmission against all 7 empirical benchmark questions.
// It returns domain.VerifyBenchmarkVetted (LayerPass) only when every question holds,
// or "inconclusive" (LayerFail) naming each failed empirical question.
func VetBenchmark(sub BenchmarkSubmission) (BenchmarkVerdictResult, error) {
	name := strings.TrimSpace(sub.Name)
	if name == "" {
		name = "benchmark-vetter"
	}

	var failed []string
	if strings.TrimSpace(sub.ProfilerLimiter) == "" {
		failed = append(failed, "Q1 (profiler-named limiter): missing ProfilerLimiter")
	}
	if !sub.ProductionParity {
		failed = append(failed, "Q2 (production-tuned parity): ProductionParity is false")
	}
	if !sub.PhysicalArithmeticOK {
		failed = append(failed, "Q3 (physical-limit arithmetic): PhysicalArithmeticOK is false")
	}
	if sub.ErrorsCount != 0 {
		failed = append(failed, fmt.Sprintf("Q4 (error and correctness counts): ErrorsCount=%d (must be 0)", sub.ErrorsCount))
	}

	baseStats, baseValid := computeSampleStats(sub.BaselineSamples)
	candStats, candValid := computeSampleStats(sub.CandidateSamples)
	if q5Err := validateAlternatingRuns(sub, baseValid, candValid, baseStats); q5Err != "" {
		failed = append(failed, q5Err)
	}

	if strings.TrimSpace(sub.EndToEndImpact) == "" {
		failed = append(failed, "Q6 (end-to-end user path impact): missing EndToEndImpact")
	}
	if !sub.TimedRegionVerified {
		failed = append(failed, "Q7 (work inside timed region): TimedRegionVerified is false")
	}

	var deltaPct float64
	if baseValid && candValid && baseStats.Median > 0 {
		deltaPct = ((candStats.Median - baseStats.Median) / baseStats.Median) * 100.0
	}

	res := BenchmarkVerdictResult{
		Name:         name,
		Baseline:     baseStats,
		Candidate:    candStats,
		DeltaPercent: deltaPct,
	}

	if len(failed) > 0 {
		res.Status = "inconclusive"
		res.VerificationLevel = domain.VerifyBlocked
		res.FailedQuestions = failed
		res.Probe = buildBenchmarkProbe(res)
		return res, nil
	}

	res.Status = string(domain.VerifyBenchmarkVetted)
	res.VerificationLevel = domain.VerifyBenchmarkVetted
	res.Probe = buildBenchmarkProbe(res)
	return res, nil
}

func validateAlternatingRuns(sub BenchmarkSubmission, baseValid, candValid bool, baseStats SampleStats) string {
	if sub.NonAlternating {
		return "Q5 (>=5 alternating A/B runs): runs were not alternating A/B"
	}
	if !baseValid || !candValid {
		return "Q5 (>=5 alternating A/B runs): samples contain invalid, negative, or empty values"
	}
	if len(sub.BaselineSamples) < minAlternatingABRuns || len(sub.CandidateSamples) < minAlternatingABRuns {
		return fmt.Sprintf("Q5 (>=5 alternating A/B runs): got baseline=%d candidate=%d (minimum %d each)",
			len(sub.BaselineSamples), len(sub.CandidateSamples), minAlternatingABRuns)
	}
	if len(sub.BaselineSamples) != len(sub.CandidateSamples) {
		return fmt.Sprintf("Q5 (>=5 alternating A/B runs): unbalanced sample counts baseline=%d vs candidate=%d",
			len(sub.BaselineSamples), len(sub.CandidateSamples))
	}
	if baseStats.Median <= 0 {
		return fmt.Sprintf("Q5 (>=5 alternating A/B runs): baseline median %.4f must be > 0", baseStats.Median)
	}
	if len(sub.RunOrder) > 0 {
		expectedTotal := len(sub.BaselineSamples) + len(sub.CandidateSamples)
		if len(sub.RunOrder) != expectedTotal {
			return fmt.Sprintf("Q5 (>=5 alternating A/B runs): RunOrder length %d != %d total samples",
				len(sub.RunOrder), expectedTotal)
		}
		if !isAlternatingOrder(sub.RunOrder) {
			return "Q5 (>=5 alternating A/B runs): RunOrder did not strictly alternate baseline/candidate"
		}
	}
	return ""
}

func isAlternatingOrder(order []string) bool {
	if len(order) < 2 {
		return false
	}
	normalize := func(label string) string {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "a", "base", "baseline":
			return "A"
		case "b", "cand", "candidate":
			return "B"
		default:
			return ""
		}
	}
	prev := normalize(order[0])
	if prev == "" {
		return false
	}
	countA, countB := 0, 0
	if prev == "A" {
		countA++
	} else {
		countB++
	}
	for i := 1; i < len(order); i++ {
		cur := normalize(order[i])
		if cur == "" || cur == prev {
			return false
		}
		if cur == "A" {
			countA++
		} else {
			countB++
		}
		prev = cur
	}
	return countA == countB
}

func computeSampleStats(samples []float64) (SampleStats, bool) {
	if len(samples) == 0 {
		return SampleStats{}, false
	}
	sorted := make([]float64, len(samples))
	for i, v := range samples {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return SampleStats{}, false
		}
		sorted[i] = v
	}
	slices.Sort(sorted)

	n := len(sorted)
	var median float64
	if n%2 == 1 {
		median = sorted[n/2]
	} else {
		median = (sorted[n/2-1] + sorted[n/2]) / 2.0
	}
	return SampleStats{
		Count:  n,
		Min:    sorted[0],
		Median: median,
		Max:    sorted[n-1],
	}, true
}

func buildBenchmarkProbe(res BenchmarkVerdictResult) domain.ValidationProbeResult {
	if len(res.FailedQuestions) > 0 {
		detail := strings.Join(res.FailedQuestions, "; ")
		return domain.ValidationProbeResult{
			Name:    res.Name,
			Kind:    "benchmark",
			Verdict: domain.LayerFail,
			Summary: fmt.Sprintf("inconclusive: %s", detail),
			Detail:  detail,
			Metrics: map[string]any{
				"status":            res.Status,
				"verificationLevel": string(res.VerificationLevel),
				"failedQuestions":   res.FailedQuestions,
				"baselineMedian":    res.Baseline.Median,
				"baselineMin":       res.Baseline.Min,
				"baselineMax":       res.Baseline.Max,
				"candidateMedian":   res.Candidate.Median,
				"candidateMin":      res.Candidate.Min,
				"candidateMax":      res.Candidate.Max,
				"deltaPercent":      res.DeltaPercent,
				"runs":              res.Baseline.Count,
			},
		}
	}

	summary := fmt.Sprintf("benchmark-vetted: baseline median=%.4g [%.4g..%.4g] vs candidate median=%.4g [%.4g..%.4g] (delta=%+.2f%%, n=%d)",
		res.Baseline.Median, res.Baseline.Min, res.Baseline.Max,
		res.Candidate.Median, res.Candidate.Min, res.Candidate.Max,
		res.DeltaPercent, res.Baseline.Count)
	return domain.ValidationProbeResult{
		Name:    res.Name,
		Kind:    "benchmark",
		Verdict: domain.LayerPass,
		Summary: summary,
		Metrics: map[string]any{
			"status":            res.Status,
			"verificationLevel": string(res.VerificationLevel),
			"baselineMedian":    res.Baseline.Median,
			"baselineMin":       res.Baseline.Min,
			"baselineMax":       res.Baseline.Max,
			"candidateMedian":   res.Candidate.Median,
			"candidateMin":      res.Candidate.Min,
			"candidateMax":      res.Candidate.Max,
			"deltaPercent":      res.DeltaPercent,
			"runs":              res.Baseline.Count,
		},
	}
}
