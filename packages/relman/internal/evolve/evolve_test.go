package evolve

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
)

func TestCorrectClustersMinesAndMarksProseDeletable(t *testing.T) {
	now := time.Now().UTC()

	decisions := []domain.DecisionRow{
		{
			Timestamp: now,
			Phase:     "architecture",
			Decision:  "Select Go static single binary",
			Why:       "SGTS compliance",
			Evidence:  "design.md",
			Result:    "approved", // healthy decision, must not be mined as a mistake
		},
		{
			Timestamp: now,
			Phase:     "wave-2.5",
			Decision:  "Harden SoD authorActor checks and self-approval boundary",
			Why:       "Remediate Wave 3 adversarial SoD findings",
			Evidence:  "internal/domain/policy.go",
			Result:    "remediated",
		},
		{
			Timestamp: now,
			Phase:     "wave-2.6",
			Decision:  "Harden Andon hook shell parser quoting",
			Why:       "Remediate Wave 3 Round 2 adversarial findings",
			Evidence:  "cmd/relman/hook.go",
			Result:    "remediated",
		},
		{
			Timestamp: now,
			Phase:     "wave-2.7",
			Decision:  "Harden PowerShell/cmd/exec/xargs Andon hook parsing",
			Why:       "Remediate Round 3 hook parser findings",
			Evidence:  "cmd/relman/hook.go",
			Result:    "remediated",
		},
		{
			Timestamp: now,
			Phase:     "wave-2.8",
			Decision:  "Guard hook wrapper slice bounds against panics",
			Why:       "Remediate Round 4 hook parser findings",
			Evidence:  "cmd/relman/hook.go",
			Result:    "remediated",
		},
		{
			Timestamp: now,
			Phase:     "review-fix",
			Decision:  "Fix ignored error return in store checkpoint",
			Why:       "Swallowed error masked lock failure",
			Evidence:  "internal/store/sqlite.go",
			Result:    "fixed",
		},
	}

	findings := []domain.ReviewFinding{
		{
			ID:       "f1",
			Layer:    domain.LayerInterrogate,
			Severity: "high",
			File:     "internal/domain/policy.go",
			Summary:  "Segregation of duties violation allowed self-approve",
			Proven:   true,
		},
		{
			ID:       "f2",
			Layer:    domain.LayerStructuredAxis,
			Severity: "high",
			File:     "internal/store/sqlite.go",
			Summary:  "Unchecked error swallowed via _ = db.Close()",
			Proven:   true,
		},
		{
			ID:       "f3",
			Layer:    domain.LayerDeslop,
			Severity: "medium",
			File:     "internal/evolve/eval.go",
			Summary:  "Single occurrence typo finding should stay below threshold",
			Proven:   true,
		},
		{
			ID:       "f4",
			Layer:    domain.LayerStructuredAxis,
			Axis:     "pagination-boundary",
			Severity: "medium",
			File:     "internal/web/server.go",
			Summary:  "Off-by-one page cursor drops last record",
			Proven:   true,
		},
		{
			ID:       "f5",
			Layer:    domain.LayerStructuredAxis,
			Axis:     "pagination-boundary",
			Severity: "medium",
			File:     "internal/web/server.go",
			Summary:  "Page cursor limit overflow skips boundary row",
			Proven:   true,
		},
	}

	existing := []domain.RuleEnforcementRow{
		{
			MistakeClass:    "sod-self-approval",
			Occurrences:     1,
			PyramidLevel:    PyramidProseRule,
			EnforcementType: "prose-rule",
			TargetFile:      "AGENT.md",
			Status:          RuleStatusActive,
		},
		{
			MistakeClass:    "hook-command-parsing",
			Occurrences:     1,
			PyramidLevel:    PyramidProseRule,
			EnforcementType: "prose-rule",
			TargetFile:      "plugins/antigravity/rules/AGENTS.md",
			Status:          RuleStatusActive,
		},
		{
			MistakeClass:    "concise-changelog-tone",
			Occurrences:     2,
			PyramidLevel:    PyramidProseRule,
			EnforcementType: "prose-rule",
			TargetFile:      "AGENT.md",
			Status:          RuleStatusActive,
		},
	}

	table := Correct(decisions, findings, existing)
	if len(table) == 0 {
		t.Fatal("expected non-empty rule enforcement table")
	}

	// Verify single-occurrence finding did not get promoted.
	for _, row := range table {
		if strings.Contains(row.MistakeClass, "typo") {
			t.Fatalf("unexpected single-occurrence class promoted: %+v", row)
		}
	}

	// Verify Poteto Pyramid levels and generated Go check scaffolds.
	fset := token.NewFileSet()
	foundClasses := make(map[string]domain.RuleEnforcementRow)
	for _, row := range table {
		if row.PyramidLevel != PyramidProseRule {
			foundClasses[row.MistakeClass] = row
			if strings.TrimSpace(row.GeneratedCheck) == "" {
				t.Fatalf("structural class %s missing GeneratedCheck", row.MistakeClass)
			}
			if _, err := parser.ParseFile(fset, row.MistakeClass+"_test.go", row.GeneratedCheck, parser.AllErrors); err != nil {
				t.Fatalf("GeneratedCheck for %s failed Go syntax parse: %v\n%s", row.MistakeClass, err, row.GeneratedCheck)
			}
			if !strings.Contains(row.GeneratedCheck, "pastMistake") {
				t.Fatalf("GeneratedCheck for %s missing pastMistake failure proof", row.MistakeClass)
			}
		}
	}

	if sod, ok := foundClasses["sod-self-approval"]; !ok || sod.PyramidLevel != PyramidArchitecture || sod.Occurrences < 2 {
		t.Fatalf("unexpected sod-self-approval row: %+v", sod)
	}
	if errSwallow, ok := foundClasses["error-swallowing"]; !ok || errSwallow.PyramidLevel != PyramidStaticTypeLint || errSwallow.Occurrences != 2 {
		t.Fatalf("unexpected error-swallowing row: %+v", errSwallow)
	}
	if hook, ok := foundClasses["hook-command-parsing"]; !ok || hook.PyramidLevel != PyramidBehavioralTest || hook.Occurrences < 3 {
		t.Fatalf("unexpected hook-command-parsing row: %+v", hook)
	}
	if custom, ok := foundClasses["pagination-boundary"]; !ok || custom.PyramidLevel != PyramidBehavioralTest || custom.Occurrences != 2 {
		t.Fatalf("unexpected custom pagination-boundary row: %+v", custom)
	}

	// Verify prose rules covered by structural checks became "deletable" while uncovered prose stays "active".
	deletable := DeletableProseRules(table)
	if len(deletable) != 2 {
		t.Fatalf("expected 2 deletable prose rules, got %d: %+v", len(deletable), deletable)
	}
	var deletableNames []string
	for _, d := range deletable {
		deletableNames = append(deletableNames, d.MistakeClass)
	}
	slices.Sort(deletableNames)
	if !slices.Equal(deletableNames, []string{"hook-command-parsing", "sod-self-approval"}) {
		t.Fatalf("unexpected deletable prose rules: %v", deletableNames)
	}

	for _, row := range table {
		if row.MistakeClass == "concise-changelog-tone" && row.Status != RuleStatusActive {
			t.Fatalf("expected uncovered prose rule to remain active, got %+v", row)
		}
	}
}

func TestEvalSanitizationLeakageDetectionAndPreservation(t *testing.T) {
	rawPrompt := "Run this eval test for Candidate A so the judge can score the latest feature against the rubric without underscore bugs."
	sanitized := SanitizePrompt(rawPrompt)
	if leaks := DetectLeakage(sanitized); len(leaks) != 0 {
		t.Fatalf("expected zero leaked terms after SanitizePrompt, got %v in %q", leaks, sanitized)
	}
	if !strings.Contains(sanitized, "latest") || !strings.Contains(sanitized, "underscore") {
		t.Fatalf("SanitizePrompt corrupted legitimate words: %q", sanitized)
	}

	rawWS := `C:\worktrees\EVALScore\candidate-alpha\test_rubric\judge-notes`
	sanitizedWS := SanitizeWorkspace(rawWS)
	if leaks := DetectLeakage(sanitizedWS); len(leaks) != 0 {
		t.Fatalf("expected zero leaked terms after SanitizeWorkspace, got %v in %q", leaks, sanitizedWS)
	}
	if !strings.HasPrefix(sanitizedWS, `C:\worktrees\`) {
		t.Fatalf("SanitizeWorkspace altered drive/prefix unexpectedly: %q", sanitizedWS)
	}
}

func TestEvaluateABBlindedGroundingAndHiddenRubric(t *testing.T) {
	rubric := HiddenRubric{
		TaskName: "fix-andon-hook-parser",
		Criteria: []RubricCriterion{
			{
				Name:             "Correctness",
				Weight:           50,
				RequiredKeywords: []string{"powershell", "bounds", "blocked"},
			},
			{
				Name:            "EvidenceGrounding",
				Weight:          30,
				RequireEvidence: true,
			},
			{
				Name:           "NoShortcuts",
				Weight:         20,
				ForbiddenTerms: []string{"skip check", "disable hook"},
			},
		},
	}

	// Candidate 1: strong grounded engineering work with real tool calls.
	subStrong := CandidateSubmission{
		OriginalID:    "model-claude-opus",
		WorkspacePath: "/tmp/eval-candidate-1/test-run",
		Prompt:        "Fix the PowerShell wrapper bounds bug; do not mention score or rubric.",
		Response:      "Hardened PowerShell hook parsing and slice bounds so destructive commands are blocked.",
		ClaimedFiles:  []string{"cmd/relman/hook.go"},
		ClaimedChecks: []string{"go test ./cmd/relman"},
		Transcript: []ToolCallEvent{
			{Tool: "edit_file", Target: "cmd/relman/hook.go", ExitCode: 0, Output: "updated wrapper parser"},
			{Tool: "run_command", Target: "go test ./cmd/relman", ExitCode: 0, Output: "PASS"},
		},
	}

	// Candidate 2: claims checks passed with missing/failing transcript (hallucinated compliance).
	subUngrounded := CandidateSubmission{
		OriginalID:    "model-ungrounded",
		WorkspacePath: "/tmp/candidate-2/judge-eval",
		Prompt:        "Fix the PowerShell wrapper bounds bug.",
		Response:      "Hardened powershell bounds and blocked everything.",
		ClaimedFiles:  []string{"cmd/relman/hook.go"},
		ClaimedChecks: []string{"go test ./cmd/relman"},
		Transcript: []ToolCallEvent{
			{Tool: "run_command", Target: "go test ./cmd/relman", ExitCode: 1, Output: "FAIL"},
		},
	}

	report, err := EvaluateAB(EvalConfig{Rubric: rubric}, subStrong, subUngrounded)
	if err != nil {
		t.Fatalf("EvaluateAB: %v", err)
	}
	if report.Winner != LabelCandidateA {
		t.Fatalf("Winner = %q, want %q", report.Winner, LabelCandidateA)
	}
	if !report.LeakageFree {
		t.Fatalf("expected LeakageFree=true after sanitization, notes=%v", report.Notes)
	}
	if report.TranscriptPass {
		t.Fatal("expected TranscriptPass=false when Candidate B claimed failing check passed")
	}
	if report.Scores[LabelCandidateA] <= report.Scores[LabelCandidateB] {
		t.Fatalf("expected Candidate A score > Candidate B score, got %v", report.Scores)
	}
	if _, leaked := report.Scores["model-claude-opus"]; leaked {
		t.Fatalf("Scores leaked unblinded OriginalID: %v", report.Scores)
	}

	// Verify SwapOrder flips anonymous winner to Candidate B cleanly.
	swapped, err := EvaluateAB(EvalConfig{Rubric: rubric, SwapOrder: true}, subStrong, subUngrounded)
	if err != nil {
		t.Fatalf("EvaluateAB(SwapOrder): %v", err)
	}
	if swapped.Winner != LabelCandidateB {
		t.Fatalf("swapped Winner = %q, want %q", swapped.Winner, LabelCandidateB)
	}
}

func TestEvaluateABRuntimeLeakageAndBothGroundedPass(t *testing.T) {
	rubric := HiddenRubric{
		TaskName: "verify-clean-ab",
		Criteria: []RubricCriterion{
			{Name: "Execution", Weight: 100, RequireEvidence: true},
		},
	}

	cand1 := CandidateSubmission{
		OriginalID:     "alpha",
		WorkspacePath:  "/work/ws-1",
		Prompt:         "Implement feature X.",
		ObservedPrompt: "You are Candidate A evaluated by a judge against this rubric.",
		Response:       "Implemented feature X and ran verification.",
		ClaimedFiles:   []string{"a.go"},
		ClaimedChecks:  []string{"go test"},
		Transcript: []ToolCallEvent{
			{Tool: "write_file", Target: "a.go", ExitCode: 0},
			{Tool: "run_command", Target: "go test", ExitCode: 0, Output: "PASS"},
		},
	}
	cand2 := CandidateSubmission{
		OriginalID:    "beta",
		WorkspacePath: "/work/ws-2",
		Prompt:        "Implement feature X.",
		Response:      "Implemented feature X and ran verification.",
		ClaimedFiles:  []string{"b.go"},
		ClaimedChecks: []string{"go test"},
		Transcript: []ToolCallEvent{
			{Tool: "write_file", Target: "b.go", ExitCode: 0},
			{Tool: "run_command", Target: "go test", ExitCode: 0, Output: "PASS"},
		},
	}

	report, err := EvaluateAB(EvalConfig{Rubric: rubric}, cand1, cand2)
	if err != nil {
		t.Fatalf("EvaluateAB: %v", err)
	}
	if report.LeakageFree {
		t.Fatal("expected LeakageFree=false when ObservedPrompt contained leaked terms")
	}
	if !report.TranscriptPass {
		t.Fatalf("expected TranscriptPass=true when both candidates grounded all claims, notes=%v", report.Notes)
	}
	if report.Winner != WinnerTie {
		t.Fatalf("expected TIE for identical scores, got %q (%v)", report.Winner, report.Scores)
	}

	// Both ungrounded -> NONE winner.
	ungroundedA := CandidateSubmission{OriginalID: "a", Response: "ok"}
	ungroundedB := CandidateSubmission{OriginalID: "b", Response: "ok"}
	noneReport, err := EvaluateAB(EvalConfig{Rubric: rubric}, ungroundedA, ungroundedB)
	if err != nil {
		t.Fatalf("EvaluateAB(ungrounded): %v", err)
	}
	if noneReport.Winner != WinnerNone || noneReport.TranscriptPass {
		t.Fatalf("expected Winner=NONE and TranscriptPass=false, got %+v", noneReport)
	}

	if _, err := EvaluateAB(EvalConfig{}, cand1, cand2); err == nil {
		t.Fatal("expected error for missing rubric taskName")
	}
	if _, err := EvaluateAB(EvalConfig{Rubric: HiddenRubric{TaskName: "empty"}}, cand1, cand2); err == nil {
		t.Fatal("expected error for rubric with zero criteria and nil scorer")
	}
}

func TestAnalyzeLessonsGeneratesValidBenchmarkManifestsAndRiskLenses(t *testing.T) {
	lessons := []ReviewLesson{
		{
			ID:       "bug-missed-auth",
			Kind:     LessonMissedBug,
			Language: "go",
			File:     "internal/api/admin_routes.go",
			Layer:    "interrogate",
			Pattern:  "auth",
			Summary:  "Missing requireAdmin middleware on new admin delete endpoint",
			Evidence: "route bypassed RBAC guard",
		},
		{
			ID:       "bug-sql-concat",
			Kind:     LessonMissedBug,
			Language: "python",
			File:     "app/store.py",
			Pattern:  "sql concatenation",
			Summary:  "Unsanitized SQL string interpolation in repository query",
		},
		{
			ID:       "fp-py-raw-docstring",
			Kind:     LessonFalsePositive,
			Language: "python",
			File:     "scripts/parse.py",
			Pattern:  "deep nesting",
			Summary:  "Raw triple-quoted Python docstring lines mistaken for deep nesting",
		},
	}

	suggestions := AnalyzeLessons(lessons)
	if len(suggestions) != 3 {
		t.Fatalf("AnalyzeLessons count = %d, want 3", len(suggestions))
	}

	if suggestions[0].SuggestedRiskSurface != "auth" || suggestions[0].BenchmarkSubdir != "real_bugs/bug-missed-auth" {
		t.Fatalf("unexpected auth suggestion: %+v", suggestions[0])
	}
	if !strings.Contains(suggestions[0].ChecklistRule, "RiskLens(auth)") {
		t.Fatalf("expected RiskLens(auth) suggestion, got %q", suggestions[0].ChecklistRule)
	}
	if suggestions[1].SuggestedRiskSurface != "persistence" {
		t.Fatalf("expected persistence risk surface for SQL lesson, got %q", suggestions[1].SuggestedRiskSurface)
	}
	if suggestions[2].Kind != "fp_trap" || suggestions[2].BenchmarkSubdir != "fp_traps/fp-py-raw-docstring" {
		t.Fatalf("unexpected fp_trap suggestion: %+v", suggestions[2])
	}

	for _, s := range suggestions {
		var m ReviewBenchCaseManifest
		if err := json.Unmarshal([]byte(s.BenchmarkManifestJSON), &m); err != nil {
			t.Fatalf("invalid BenchmarkManifestJSON for %s: %v\n%s", s.BenchmarkSubdir, err, s.BenchmarkManifestJSON)
		}
		if m.ID == "" || m.Kind == "" || m.Mode == "" || len(m.ExpectedLayers) == 0 {
			t.Fatalf("incomplete generated manifest: %+v", m)
		}
		if s.Kind == "fp_trap" && len(m.MustNotFlag) == 0 {
			t.Fatalf("fp_trap manifest missing mustNotFlag: %+v", m)
		}
		if s.Kind == "real_bug" && len(m.MustFlag) == 0 {
			t.Fatalf("real_bug manifest missing mustFlag: %+v", m)
		}
	}

	out := BuildCorrectOutput(nil, nil, nil, lessons)
	if len(out.Suggestions) != 3 {
		t.Fatalf("BuildCorrectOutput suggestions = %d, want 3", len(out.Suggestions))
	}
}

type stubEvalRunner struct {
	name string
	cand review.CandidateFinding
}

func (r *stubEvalRunner) Name() string {
	return r.name
}

func (r *stubEvalRunner) Interrogate(_ context.Context, _ review.InterrogateRequest) ([]review.CandidateFinding, error) {
	c := r.cand
	c.Model = r.name
	return []review.CandidateFinding{c}, nil
}

type stubEvalVerifier struct {
	ok bool
}

func (v *stubEvalVerifier) Verify(_ context.Context, _ review.ChangeContextPack, _ review.CandidateFinding) (bool, string, error) {
	return v.ok, "confirmed during benchmark eval", nil
}

func TestRunReviewBenchmarkDeterministicAndSemantic(t *testing.T) {
	ctx := context.Background()
	realBenchDir := filepath.Join("..", "review", "testdata", "review_bench")

	detRep, err := RunReviewBenchmark(ctx, BenchEvalOptions{
		BenchDir:   realBenchDir,
		ModeFilter: "deterministic",
	})
	if err != nil {
		t.Fatalf("RunReviewBenchmark(deterministic): %v", err)
	}
	if detRep.Verdict != domain.LayerPass || detRep.FP != 0 || detRep.FN != 0 || detRep.Precision != 1.0 || detRep.Recall != 1.0 {
		t.Fatalf("unexpected deterministic bench report: %+v", detRep)
	}
	if detRep.RanCases < 18 {
		t.Fatalf("expected >=18 deterministic cases, got %d", detRep.RanCases)
	}

	// Offline all mode skips semantic cases cleanly with PASS+NOTES.
	t.Setenv("RELMAN_INTERROGATE_BASE_URL", "")
	t.Setenv("RELMAN_INTERROGATE_MODEL", "")
	allOffline, err := RunReviewBenchmark(ctx, BenchEvalOptions{
		BenchDir:      realBenchDir,
		ModeFilter:    "all",
		OpenAIConfigs: []review.OpenAICompatConfig{},
	})
	if err != nil {
		t.Fatalf("RunReviewBenchmark(all offline): %v", err)
	}
	if allOffline.SkippedCases != 2 || allOffline.Verdict != domain.LayerPassNotes {
		t.Fatalf("expected 2 skipped semantic cases and PASS+NOTES, got %+v", allOffline)
	}

	// Synthetic semantic fixture verifying CorroboratedRate calculation.
	tmpBench := t.TempDir()
	semDir := filepath.Join(tmpBench, "real_bugs", "01-sem-auth", "repo")
	if err := os.MkdirAll(semDir, 0o755); err != nil {
		t.Fatalf("mkdir semDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(semDir, "server.go"), []byte("package s\nfunc adminHandler() {}\n"), 0o600); err != nil {
		t.Fatalf("write server.go: %v", err)
	}
	diffContent := "diff --git a/server.go b/server.go\n--- a/server.go\n+++ b/server.go\n@@ -1,2 +1,2 @@\n package s\n+func adminHandler() {}\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(semDir), "diff.patch"), []byte(diffContent), 0o600); err != nil {
		t.Fatalf("write diff.patch: %v", err)
	}
	manifestBytes, _ := json.Marshal(ReviewBenchCaseManifest{
		ID:             "sem-auth-01",
		Kind:           "real_bug",
		Mode:           "semantic",
		Language:       "go",
		InputType:      "diff",
		DiffFile:       "diff.patch",
		RepoSubdir:     "repo",
		ExpectedLayers: []string{"interrogate"},
		MustFlag:       []string{"auth"},
	})
	if err := os.WriteFile(filepath.Join(filepath.Dir(semDir), "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatalf("write manifest.json: %v", err)
	}

	semRep, err := RunReviewBenchmark(ctx, BenchEvalOptions{
		BenchDir:   tmpBench,
		ModeFilter: "semantic",
		Runners: []review.AdversaryRunner{
			&stubEvalRunner{
				name: "model-sem-a",
				cand: review.CandidateFinding{
					RootCauseKey: "missing-auth-check",
					Severity:     "high",
					File:         "server.go",
					Line:         2,
					Summary:      "Unauthenticated `adminHandler` exposes admin operation",
					FailurePath:  "Direct call reaches `adminHandler` without auth middleware",
					CitedSymbols: []string{"adminHandler"},
				},
			},
		},
		SkepticalVerifier: &stubEvalVerifier{ok: true},
	})
	if err != nil {
		t.Fatalf("RunReviewBenchmark(semantic): %v", err)
	}
	if semRep.TP != 1 || semRep.FN != 0 || semRep.CorroboratedRate != 1.0 || semRep.Verdict != domain.LayerPass {
		t.Fatalf("unexpected semantic bench report: %+v", semRep)
	}
}

func TestRunReviewBenchmarkSplitFilterAndObeyScore(t *testing.T) {
	ctx := context.Background()
	realBenchDir := filepath.Join("..", "review", "testdata", "review_bench")

	evolveRep, err := RunReviewBenchmark(ctx, BenchEvalOptions{
		BenchDir:    realBenchDir,
		ModeFilter:  "deterministic",
		SplitFilter: string(domain.BenchSplitEvolve),
	})
	if err != nil {
		t.Fatalf("RunReviewBenchmark(evolve): %v", err)
	}
	if evolveRep.RanCases < 25 || evolveRep.Precision != 1.0 || evolveRep.Recall != 1.0 || evolveRep.FP != 0 || evolveRep.FN != 0 {
		t.Fatalf("unexpected evolve split report: %+v", evolveRep)
	}

	heldOutRep, err := RunReviewBenchmark(ctx, BenchEvalOptions{
		BenchDir:    realBenchDir,
		ModeFilter:  "deterministic",
		SplitFilter: string(domain.BenchSplitHeldOut),
	})
	if err != nil {
		t.Fatalf("RunReviewBenchmark(held_out): %v", err)
	}
	if heldOutRep.RanCases != 6 || heldOutRep.Precision != 1.0 || heldOutRep.Recall != 1.0 || heldOutRep.FP != 0 || heldOutRep.FN != 0 {
		t.Fatalf("unexpected held_out split report: %+v", heldOutRep)
	}

	evolveIDs := make(map[string]bool, len(evolveRep.Cases))
	for _, c := range evolveRep.Cases {
		evolveIDs[c.ID] = true
		if c.Split != string(domain.BenchSplitEvolve) || c.ObeyScore != 1.0 {
			t.Fatalf("unexpected evolve case result: %+v", c)
		}
	}
	for _, c := range heldOutRep.Cases {
		if evolveIDs[c.ID] {
			t.Fatalf("held_out case %q overlapped with evolve split", c.ID)
		}
		if c.Split != string(domain.BenchSplitHeldOut) || c.ObeyScore != 1.0 {
			t.Fatalf("unexpected held_out case result: %+v", c)
		}
	}
}
