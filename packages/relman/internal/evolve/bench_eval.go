package evolve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
)

// ReviewBenchCaseManifest describes a single benchmark fixture inside review_bench.
type ReviewBenchCaseManifest struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`
	Mode           string   `json:"mode"`
	Split          string   `json:"split,omitempty"`
	Language       string   `json:"language"`
	InputType      string   `json:"inputType"`
	DiffFile       string   `json:"diffFile,omitempty"`
	RepoSubdir     string   `json:"repoSubdir,omitempty"`
	ExpectedLayers []string `json:"expectedLayers"`
	ExpectedMax    int      `json:"expectedMax,omitempty"`
	MustFlag       []string `json:"mustFlag,omitempty"`
	MustNotFlag    []string `json:"mustNotFlag,omitempty"`
	Description    string   `json:"description,omitempty"`
}

// BenchCaseResult records the pass/fail/skipped evaluation outcome for one benchmark fixture.
type BenchCaseResult struct {
	ID                string  `json:"id"`
	Kind              string  `json:"kind"`
	Mode              string  `json:"mode"`
	Split             string  `json:"split"`
	Status            string  `json:"status"`
	ObeyScore         float64 `json:"obeyScore"`
	TP                int     `json:"tp"`
	FP                int     `json:"fp"`
	FN                int     `json:"fn"`
	ProvenCount       int     `json:"provenCount,omitempty"`
	CorroboratedCount int     `json:"corroboratedCount,omitempty"`
	Reason            string  `json:"reason,omitempty"`
}

// BenchEvalOptions configures offline or LLM-backed execution of the dual review_bench suite.
type BenchEvalOptions struct {
	BenchDir          string
	ModeFilter        string
	SplitFilter       string
	OpenAIConfigs     []review.OpenAICompatConfig
	Runners           []review.AdversaryRunner
	SkepticalVerifier review.SkepticalVerifier
}

// BenchEvalReport aggregates Precision, Recall, CorroboratedRate, and case outcomes for review_bench.
type BenchEvalReport struct {
	BenchDir         string              `json:"benchDir"`
	ModeFilter       string              `json:"modeFilter"`
	SplitFilter      string              `json:"splitFilter,omitempty"`
	TotalCases       int                 `json:"totalCases"`
	RanCases         int                 `json:"ranCases"`
	SkippedCases     int                 `json:"skippedCases"`
	TP               int                 `json:"tp"`
	FP               int                 `json:"fp"`
	FN               int                 `json:"fn"`
	Precision        float64             `json:"precision"`
	Recall           float64             `json:"recall"`
	CorroboratedRate float64             `json:"corroboratedRate"`
	Verdict          domain.LayerVerdict `json:"verdict"`
	Cases            []BenchCaseResult   `json:"cases"`
	GeneratedAt      time.Time           `json:"generatedAt"`
}

type diskBenchCase struct {
	dir      string
	manifest ReviewBenchCaseManifest
}

// RunReviewBenchmark loads review_bench fixtures from opts.BenchDir, runs deterministic and
// configured semantic cases through review.RunReview, and computes precision/recall metrics.
func RunReviewBenchmark(ctx context.Context, opts BenchEvalOptions) (BenchEvalReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	benchDir := strings.TrimSpace(opts.BenchDir)
	if benchDir == "" {
		return BenchEvalReport{}, errors.New("benchDir is required")
	}
	modeFilter, err := normalizeBenchModeFilter(opts.ModeFilter)
	if err != nil {
		return BenchEvalReport{}, err
	}
	splitFilter, err := normalizeBenchSplitFilter(opts.SplitFilter)
	if err != nil {
		return BenchEvalReport{}, err
	}

	cases, err := loadDiskBenchCases(benchDir)
	if err != nil {
		return BenchEvalReport{}, err
	}

	oaiConfigs := opts.OpenAIConfigs
	if oaiConfigs == nil && len(opts.Runners) == 0 {
		oaiConfigs = review.OpenAIConfigsFromEnv()
	}
	hasSemanticModel := len(opts.Runners) > 0 || len(oaiConfigs) > 0

	report := BenchEvalReport{
		BenchDir:    benchDir,
		ModeFilter:  modeFilter,
		SplitFilter: splitFilter,
		GeneratedAt: time.Now().UTC(),
	}

	totalInterrogateFindings := 0
	totalCorroborated := 0

	filtered, splitErr := filterDiskBenchCases(cases, modeFilter, splitFilter)
	if splitErr != nil {
		return BenchEvalReport{}, splitErr
	}
	report.TotalCases = len(filtered)

	for _, sc := range filtered {
		m := sc.tc.manifest
		if m.Mode == "semantic" && !hasSemanticModel {
			report.SkippedCases++
			report.Cases = append(report.Cases, BenchCaseResult{
				ID:     m.ID,
				Kind:   m.Kind,
				Mode:   m.Mode,
				Split:  sc.split,
				Status: "SKIPPED",
				Reason: "no semantic LLM endpoint configured",
			})
			continue
		}

		res, interrTotal, interrCorroborated, runErr := executeSingleBenchCase(ctx, sc.tc, sc.split, opts, oaiConfigs)
		if runErr != nil {
			return BenchEvalReport{}, fmt.Errorf("benchmark case %s: %w", m.ID, runErr)
		}
		report.RanCases++
		report.TP += res.TP
		report.FP += res.FP
		report.FN += res.FN
		totalInterrogateFindings += interrTotal
		totalCorroborated += interrCorroborated
		report.Cases = append(report.Cases, res)
	}

	finalizeBenchMetrics(&report, totalInterrogateFindings, totalCorroborated)
	return report, nil
}

type splitDiskBenchCase struct {
	tc    diskBenchCase
	split string
}

func filterDiskBenchCases(cases []diskBenchCase, modeFilter, splitFilter string) ([]splitDiskBenchCase, error) {
	out := make([]splitDiskBenchCase, 0, len(cases))
	for _, tc := range cases {
		if modeFilter != "all" && tc.manifest.Mode != modeFilter {
			continue
		}
		caseSplit, err := normalizeBenchSplit(tc.manifest.Split)
		if err != nil {
			return nil, fmt.Errorf("benchmark case %s: %w", tc.manifest.ID, err)
		}
		if splitFilter != "all" && caseSplit != splitFilter {
			continue
		}
		out = append(out, splitDiskBenchCase{tc: tc, split: caseSplit})
	}
	return out, nil
}

func finalizeBenchMetrics(report *BenchEvalReport, interrTotal, interrCorroborated int) {
	report.Precision = 1.0
	if report.TP+report.FP > 0 {
		report.Precision = float64(report.TP) / float64(report.TP+report.FP)
	}
	report.Recall = 1.0
	if report.TP+report.FN > 0 {
		report.Recall = float64(report.TP) / float64(report.TP+report.FN)
	}
	if interrTotal > 0 {
		report.CorroboratedRate = float64(interrCorroborated) / float64(interrTotal)
	}
	report.Verdict = computeBenchVerdict(*report)
}

func normalizeBenchModeFilter(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == "all" {
		return "all", nil
	}
	if trimmed == "deterministic" || trimmed == "semantic" {
		return trimmed, nil
	}
	return "", fmt.Errorf("invalid --mode %q: expected all, deterministic, or semantic", raw)
}

func normalizeBenchSplit(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == string(domain.BenchSplitEvolve) {
		return string(domain.BenchSplitEvolve), nil
	}
	if trimmed == string(domain.BenchSplitHeldOut) {
		return string(domain.BenchSplitHeldOut), nil
	}
	return "", fmt.Errorf("invalid split %q: expected evolve or held_out", raw)
}

func normalizeBenchSplitFilter(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == "all" {
		return "all", nil
	}
	if trimmed == string(domain.BenchSplitEvolve) || trimmed == string(domain.BenchSplitHeldOut) {
		return trimmed, nil
	}
	return "", fmt.Errorf("invalid --split %q: expected all, evolve, or held_out", raw)
}

func loadDiskBenchCases(benchDir string) ([]diskBenchCase, error) {
	var all []diskBenchCase
	subdirsFound := 0
	for _, group := range []string{"fp_traps", "real_bugs"} {
		groupDir := filepath.Join(benchDir, group)
		entries, err := os.ReadDir(groupDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read %s: %w", groupDir, err)
		}
		subdirsFound++
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			caseDir := filepath.Join(groupDir, entry.Name())
			raw, readErr := os.ReadFile(filepath.Join(caseDir, "manifest.json"))
			if readErr != nil {
				return nil, fmt.Errorf("read manifest in %s: %w", caseDir, readErr)
			}
			var m ReviewBenchCaseManifest
			if decErr := json.Unmarshal(raw, &m); decErr != nil {
				return nil, fmt.Errorf("decode manifest in %s: %w", caseDir, decErr)
			}
			all = append(all, diskBenchCase{dir: caseDir, manifest: m})
		}
	}
	if subdirsFound == 0 {
		return nil, fmt.Errorf("benchmark directory %q missing fp_traps or real_bugs", benchDir)
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].manifest.ID < all[j].manifest.ID
	})
	return all, nil
}

func executeSingleBenchCase(
	ctx context.Context,
	tc diskBenchCase,
	caseSplit string,
	opts BenchEvalOptions,
	oaiConfigs []review.OpenAICompatConfig,
) (BenchCaseResult, int, int, error) {
	m := tc.manifest
	layers := make([]domain.ReviewLayer, 0, len(m.ExpectedLayers))
	for _, raw := range m.ExpectedLayers {
		layers = append(layers, domain.ReviewLayer(raw))
	}
	req := review.ReviewRequest{
		Target: m.ID,
		Layers: layers,
	}
	if m.RepoSubdir != "" {
		req.RepoRoot = filepath.Join(tc.dir, m.RepoSubdir)
	}
	if m.InputType == "diff" {
		rawDiff, err := os.ReadFile(filepath.Join(tc.dir, m.DiffFile))
		if err != nil {
			return BenchCaseResult{}, 0, 0, err
		}
		req.RawDiff = string(rawDiff)
	}
	if m.Mode == "semantic" {
		req.Interrogate = review.InterrogateConfig{
			WorkDir:           req.RepoRoot,
			Runners:           opts.Runners,
			OpenAIConfigs:     oaiConfigs,
			SkepticalVerifier: opts.SkepticalVerifier,
		}
	}

	matrix, err := review.RunReview(ctx, req)
	if err != nil {
		return BenchCaseResult{}, 0, 0, err
	}

	scoped := collectBenchLayerFindings(matrix, m.ExpectedLayers)
	proven, corroborated, interrTotal := countInterrogateTiers(matrix)

	res := BenchCaseResult{
		ID:                m.ID,
		Kind:              m.Kind,
		Mode:              m.Mode,
		Split:             caseSplit,
		Status:            "PASS",
		ObeyScore:         1.0,
		ProvenCount:       proven,
		CorroboratedCount: corroborated,
	}
	if m.Kind == "fp_trap" {
		res.FP, res.Reason = scoreFPTrapCase(m, scoped)
		if res.FP > 0 {
			res.Status = "FAIL"
			res.ObeyScore = 0.0
		}
		return res, interrTotal, corroborated, nil
	}
	res.TP, res.FN, res.Reason = scoreRealBugCase(m, scoped)
	if res.TP+res.FN > 0 {
		res.ObeyScore = float64(res.TP) / float64(res.TP+res.FN)
	}
	if res.FN > 0 {
		res.Status = "FAIL"
	}
	return res, interrTotal, corroborated, nil
}

func collectBenchLayerFindings(matrix domain.ReviewMatrix, expectedLayers []string) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	for _, lr := range matrix.Layers {
		if slices.Contains(expectedLayers, string(lr.Layer)) {
			out = append(out, lr.Findings...)
		}
	}
	return out
}

func countInterrogateTiers(matrix domain.ReviewMatrix) (proven, corroborated, total int) {
	for _, lr := range matrix.Layers {
		if lr.Layer != domain.LayerInterrogate {
			continue
		}
		for _, f := range lr.Findings {
			total++
			if f.Proven {
				proven++
			} else if f.EvidenceTier == domain.EvidenceTierCorroborated {
				corroborated++
			}
		}
	}
	return proven, corroborated, total
}

func scoreFPTrapCase(m ReviewBenchCaseManifest, findings []domain.ReviewFinding) (int, string) {
	fp := 0
	var reasons []string
	if len(findings) > m.ExpectedMax {
		fp = len(findings) - m.ExpectedMax
		reasons = append(reasons, fmt.Sprintf("expected <=%d findings, got %d", m.ExpectedMax, len(findings)))
	}
	for _, forbidden := range m.MustNotFlag {
		if benchFindingsMatch(findings, forbidden) {
			if fp == 0 {
				fp = 1
			}
			reasons = append(reasons, fmt.Sprintf("matched forbidden %q", forbidden))
		}
	}
	return fp, strings.Join(reasons, "; ")
}

func scoreRealBugCase(m ReviewBenchCaseManifest, findings []domain.ReviewFinding) (int, int, string) {
	tp, fn := 0, 0
	var reasons []string
	for _, want := range m.MustFlag {
		if benchFindingsMatch(findings, want) {
			tp++
		} else {
			fn++
			reasons = append(reasons, fmt.Sprintf("missed %q", want))
		}
	}
	return tp, fn, strings.Join(reasons, "; ")
}

func benchFindingsMatch(findings []domain.ReviewFinding, needle string) bool {
	lower := strings.ToLower(strings.TrimSpace(needle))
	if lower == "" {
		return false
	}
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Summary), lower) ||
			strings.Contains(strings.ToLower(f.Evidence), lower) ||
			strings.Contains(strings.ToLower(f.Axis), lower) ||
			strings.Contains(strings.ToLower(f.FailurePath), lower) {
			return true
		}
	}
	return false
}

func computeBenchVerdict(rep BenchEvalReport) domain.LayerVerdict {
	if rep.FP > 0 || rep.FN > 0 {
		return domain.LayerFail
	}
	if rep.RanCases == 0 {
		return domain.LayerSkipped
	}
	if rep.SkippedCases > 0 {
		return domain.LayerPassNotes
	}
	return domain.LayerPass
}
