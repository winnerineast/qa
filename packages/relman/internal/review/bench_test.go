package review

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type benchmarkManifest struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"` // "fp_trap" or "real_bug"
	Mode           string   `json:"mode"` // "deterministic" or "semantic"
	Split          string   `json:"split,omitempty"`
	Language       string   `json:"language"`
	InputType      string   `json:"inputType"` // "repo" or "diff"
	DiffFile       string   `json:"diffFile,omitempty"`
	RepoSubdir     string   `json:"repoSubdir,omitempty"`
	ExpectedLayers []string `json:"expectedLayers"`
	ExpectedMax    int      `json:"expectedMax,omitempty"`
	MustFlag       []string `json:"mustFlag,omitempty"`
	MustNotFlag    []string `json:"mustNotFlag,omitempty"`
	Description    string   `json:"description,omitempty"`
}

type loadedBenchCase struct {
	dir      string
	manifest benchmarkManifest
}

func loadReviewBenchCases(t *testing.T) ([]loadedBenchCase, []loadedBenchCase) {
	t.Helper()
	root := filepath.Join("testdata", "review_bench")
	readGroup := func(subdir string) []loadedBenchCase {
		groupDir := filepath.Join(root, subdir)
		entries, err := os.ReadDir(groupDir)
		if err != nil {
			t.Fatalf("read benchmark dir %s: %v", groupDir, err)
		}
		var out []loadedBenchCase
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			caseDir := filepath.Join(groupDir, entry.Name())
			manifestPath := filepath.Join(caseDir, "manifest.json")
			raw, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatalf("read %s: %v", manifestPath, err)
			}
			var m benchmarkManifest
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatalf("decode %s: %v", manifestPath, err)
			}
			out = append(out, loadedBenchCase{dir: caseDir, manifest: m})
		}
		return out
	}
	return readGroup("fp_traps"), readGroup("real_bugs")
}

func TestReviewBenchmarkManifestSchema(t *testing.T) {
	fpCases, bugCases := loadReviewBenchCases(t)
	if len(fpCases) < 10 || len(bugCases) < 10 {
		t.Fatalf("expected >=10 fp_traps and >=10 real_bugs, got fp=%d real=%d", len(fpCases), len(bugCases))
	}

	seenID := make(map[string]bool)
	heldOutFP, heldOutBug := 0, 0
	all := append(append([]loadedBenchCase(nil), fpCases...), bugCases...)
	for _, tc := range all {
		m := tc.manifest
		if strings.TrimSpace(m.ID) == "" || seenID[m.ID] {
			t.Fatalf("missing or duplicate benchmark id %q in %s", m.ID, tc.dir)
		}
		seenID[m.ID] = true
		if m.Kind != "fp_trap" && m.Kind != "real_bug" {
			t.Fatalf("%s: invalid kind %q", m.ID, m.Kind)
		}
		if m.Mode != "deterministic" && m.Mode != "semantic" {
			t.Fatalf("%s: invalid mode %q", m.ID, m.Mode)
		}
		if m.Split != "" && m.Split != string(domain.BenchSplitEvolve) && m.Split != string(domain.BenchSplitHeldOut) {
			t.Fatalf("%s: invalid split %q", m.ID, m.Split)
		}
		if m.Split == string(domain.BenchSplitHeldOut) {
			if m.Kind == "fp_trap" {
				heldOutFP++
			} else {
				heldOutBug++
			}
		}
		if m.InputType != "repo" && m.InputType != "diff" {
			t.Fatalf("%s: invalid inputType %q", m.ID, m.InputType)
		}
		if len(m.ExpectedLayers) == 0 {
			t.Fatalf("%s: expectedLayers must not be empty", m.ID)
		}
		if m.InputType == "diff" {
			diffPath := filepath.Join(tc.dir, m.DiffFile)
			if _, err := os.Stat(diffPath); err != nil {
				t.Fatalf("%s: missing diffFile %s: %v", m.ID, diffPath, err)
			}
		}
		if m.InputType == "repo" || m.RepoSubdir != "" {
			repoPath := filepath.Join(tc.dir, m.RepoSubdir)
			if info, err := os.Stat(repoPath); err != nil || !info.IsDir() {
				t.Fatalf("%s: invalid repoSubdir %s: %v", m.ID, repoPath, err)
			}
		}
	}
	if heldOutFP < 3 || heldOutBug < 3 {
		t.Fatalf("expected >=3 held_out fp_traps and >=3 held_out real_bugs, got fp=%d bug=%d", heldOutFP, heldOutBug)
	}
}

func TestReviewBenchmarkDeterministicPrecisionRecall(t *testing.T) {
	fpCases, bugCases := loadReviewBenchCases(t)
	all := append(append([]loadedBenchCase(nil), fpCases...), bugCases...)

	tp, fp, fn, ranCases := 0, 0, 0, 0
	evolveCases, heldOutCases := 0, 0
	for _, tc := range all {
		m := tc.manifest
		if m.Mode != "deterministic" {
			continue
		}
		ranCases++
		if m.Split == string(domain.BenchSplitHeldOut) {
			heldOutCases++
		} else {
			evolveCases++
		}
		req := buildBenchReviewRequest(t, tc)
		matrix, err := RunReview(context.Background(), req)
		if err != nil {
			t.Fatalf("%s RunReview failed: %v", m.ID, err)
		}

		scoped := collectFindingsInLayers(matrix, m.ExpectedLayers)
		if m.Kind == "fp_trap" {
			caseFP := evaluateFPTrapCase(t, m, scoped)
			fp += caseFP
			continue
		}
		caseTP, caseFN := evaluateRealBugCase(t, m, scoped)
		tp += caseTP
		fn += caseFN
	}

	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	recall := 1.0
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	t.Logf("review_bench deterministic summary: cases=%d (evolve=%d held_out=%d) TP=%d FP=%d FN=%d Precision=%.4f Recall=%.4f",
		ranCases, evolveCases, heldOutCases, tp, fp, fn, precision, recall)
	if fp > 0 || fn > 0 {
		t.Fatalf("deterministic benchmark failed quality gate: FP=%d FN=%d Precision=%.4f Recall=%.4f", fp, fn, precision, recall)
	}
}

func buildBenchReviewRequest(t *testing.T, tc loadedBenchCase) ReviewRequest {
	t.Helper()
	m := tc.manifest
	layers := make([]domain.ReviewLayer, 0, len(m.ExpectedLayers))
	for _, raw := range m.ExpectedLayers {
		layers = append(layers, domain.ReviewLayer(raw))
	}
	req := ReviewRequest{
		Target: m.ID,
		Layers: layers,
	}
	if m.RepoSubdir != "" {
		req.RepoRoot = filepath.Join(tc.dir, m.RepoSubdir)
	}
	if m.InputType == "diff" {
		raw, err := os.ReadFile(filepath.Join(tc.dir, m.DiffFile))
		if err != nil {
			t.Fatalf("%s read diff: %v", m.ID, err)
		}
		req.RawDiff = string(raw)
	}
	return req
}

func collectFindingsInLayers(matrix domain.ReviewMatrix, expectedLayers []string) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	for _, lr := range matrix.Layers {
		if slices.Contains(expectedLayers, string(lr.Layer)) {
			out = append(out, lr.Findings...)
		}
	}
	return out
}

func evaluateFPTrapCase(t *testing.T, m benchmarkManifest, findings []domain.ReviewFinding) int {
	t.Helper()
	fp := 0
	if len(findings) > m.ExpectedMax {
		fp = len(findings) - m.ExpectedMax
		t.Errorf("%s expected <=%d findings on fp_trap, got %d: %+v", m.ID, m.ExpectedMax, len(findings), findings)
	}
	for _, forbidden := range m.MustNotFlag {
		if hasFindingContaining(findings, forbidden) {
			if fp == 0 {
				fp = 1
			}
			t.Errorf("%s triggered forbidden pattern %q: %+v", m.ID, forbidden, findings)
		}
	}
	return fp
}

func evaluateRealBugCase(t *testing.T, m benchmarkManifest, findings []domain.ReviewFinding) (tp int, fn int) {
	t.Helper()
	for _, forbidden := range m.MustNotFlag {
		if hasFindingContaining(findings, forbidden) {
			t.Errorf("%s triggered forbidden false-positive pattern %q: %+v", m.ID, forbidden, findings)
		}
	}
	for _, want := range m.MustFlag {
		if hasFindingContaining(findings, want) {
			tp++
		} else {
			fn++
			t.Errorf("%s missed required bug pattern %q; got: %+v", m.ID, want, findings)
		}
	}
	return tp, fn
}
