package main

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forensics"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func TestV2VersionAndUsage(t *testing.T) {
	if Version != "2.1.0-dev" {
		t.Fatalf("Version = %q, want 2.1.0-dev", Version)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version exit = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "relman 2.1.0-dev") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	wantHeader := "(v" + strings.TrimPrefix(Version, "v") + ")"
	out.Reset()
	if code := run([]string{"help"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("help exit = %d", code)
	}
	if !strings.Contains(out.String(), wantHeader) {
		t.Errorf("compact help missing version header %q, got:\n%s", wantHeader, out.String())
	}
	for _, cmd := range []string{"check", "pr", "pass", "ui", "install", "andon", "help --all"} {
		if !strings.Contains(out.String(), cmd) {
			t.Errorf("compact help missing command/hint %q", cmd)
		}
	}

	out.Reset()
	if code := run([]string{"help", "--all"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("help --all exit = %d", code)
	}
	if !strings.Contains(out.String(), wantHeader) {
		t.Errorf("help --all missing version header %q, got:\n%s", wantHeader, out.String())
	}
	for _, cmd := range []string{"check", "pr", "pass", "uninstall", "review", "validate", "ship", "ketchup", "bundle", "formal", "forensics", "correct", "eval"} {
		if !strings.Contains(out.String(), cmd) {
			t.Errorf("help --all usage missing subcommand %q", cmd)
		}
	}
}

func TestV2FormalReviewCorrectForensicsEvalCLI(t *testing.T) {
	tmpDir := t.TempDir()

	t.Run("formal check json and mermaid", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := run([]string{"formal", "--machine", "release-stack", "--replay", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("formal exit = %d, stderr=%s", code, errBuf.String())
		}
		var formalRep domain.FormalCheckReport
		if err := json.Unmarshal(out.Bytes(), &formalRep); err != nil {
			t.Fatalf("decode FormalCheckReport: %v (%s)", err, out.String())
		}
		if formalRep.MachineName != formal.MachineReleaseStack || formalRep.Verdict != domain.LayerPass || !formalRep.FalsifiabilityOK {
			t.Fatalf("unexpected formal report: %+v", formalRep)
		}
		if !strings.Contains(formalRep.MermaidDiagram, "stateDiagram-v2") || !strings.Contains(formalRep.TLASpec, "MODULE ReleaseStack") {
			t.Errorf("formal report missing Mermaid or TLA+: %+v", formalRep)
		}

		out.Reset()
		errBuf.Reset()
		if code := run([]string{"formal", "--machine", "andon-retry", "--mermaid"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("formal --mermaid exit = %d, stderr=%s", code, errBuf.String())
		}
		if !strings.HasPrefix(out.String(), "stateDiagram-v2") {
			t.Errorf("expected stateDiagram-v2 output, got %q", out.String())
		}
	})

	t.Run("review diff and repo dir", func(t *testing.T) {
		diffFile := filepath.Join(tmpDir, "change.diff")
		diffText := strings.Join([]string{
			"diff --git a/pkg/handler.go b/pkg/handler.go",
			"--- a/pkg/handler.go",
			"+++ b/pkg/handler.go",
			"@@ -1,2 +1,5 @@",
			"+// IMPORTANT: workaround for upstream cache bug",
			"+func handle(x interface{}) {",
			"+\t_ = doWork()",
			"+}",
		}, "\n")
		if err := os.WriteFile(diffFile, []byte(diffText), 0o600); err != nil {
			t.Fatalf("write diffFile: %v", err)
		}

		var out, errBuf bytes.Buffer
		if code := run([]string{"review", "--diff", diffFile, "--layers", "deslop,comment-sicko,structured-review", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("review --diff exit = %d, stderr=%s", code, errBuf.String())
		}
		var revMatrix domain.ReviewMatrix
		if err := json.Unmarshal(out.Bytes(), &revMatrix); err != nil {
			t.Fatalf("decode ReviewMatrix: %v", err)
		}
		if revMatrix.OverallVerdict != domain.LayerFail || revMatrix.SurvivingTotal == 0 || len(revMatrix.Layers) != 3 {
			t.Fatalf("unexpected ReviewMatrix from --diff: %+v", revMatrix)
		}

		repoScanDir := filepath.Join(tmpDir, "cleanrepo")
		if err := os.MkdirAll(repoScanDir, 0o755); err != nil {
			t.Fatalf("mkdir cleanrepo: %v", err)
		}
		cleanGo := "package cleanrepo\n\n// Add sums two integers.\nfunc Add(a, b int) int { return a + b }\n"
		if err := os.WriteFile(filepath.Join(repoScanDir, "add.go"), []byte(cleanGo), 0o600); err != nil {
			t.Fatalf("write add.go: %v", err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"review", "--repo-dir", repoScanDir, "--layers", "deslop,comment-sicko", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("review --repo-dir exit = %d, stderr=%s", code, errBuf.String())
		}
		var cleanMatrix domain.ReviewMatrix
		if err := json.Unmarshal(out.Bytes(), &cleanMatrix); err != nil {
			t.Fatalf("decode clean ReviewMatrix: %v", err)
		}
		if cleanMatrix.OverallVerdict != domain.LayerPass {
			t.Fatalf("expected clean repo PASS, got %+v", cleanMatrix)
		}
	})

	t.Run("correct mine over decisions tsv", func(t *testing.T) {
		tsvPath := filepath.Join(tmpDir, "decisions.tsv")
		tsvContent := strings.Join([]string{
			domain.TSVHeader,
			"2026-11-21T08:00:00Z\twave-2.6\tHarden Andon hook shell parser\tRemediate Round 2 hook parser finding\tcmd/relman/hook.go\tremediated",
			"2026-11-21T09:00:00Z\twave-2.7\tHarden PowerShell hook wrapper quoting\tRemediate Round 3 hook parser finding\tcmd/relman/hook.go\tremediated",
		}, "\n") + "\n"
		if err := os.WriteFile(tsvPath, []byte(tsvContent), 0o600); err != nil {
			t.Fatalf("write decisions.tsv: %v", err)
		}
		var out, errBuf bytes.Buffer
		if code := run([]string{"correct", "--decisions", tsvPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("correct exit = %d, stderr=%s", code, errBuf.String())
		}
		var correctOut struct {
			DecisionCount       int                         `json:"decisionCount"`
			MistakeClasses      []string                    `json:"mistakeClasses"`
			EnforcementRows     []domain.RuleEnforcementRow `json:"enforcementRows"`
			DeletableProseRules []domain.RuleEnforcementRow `json:"deletableProseRules"`
		}
		if err := json.Unmarshal(out.Bytes(), &correctOut); err != nil {
			t.Fatalf("decode correct JSON: %v", err)
		}
		if correctOut.DecisionCount != 2 || !slices.Contains(correctOut.MistakeClasses, "hook-command-parsing") {
			t.Fatalf("unexpected correct output: %+v", correctOut)
		}
		if len(correctOut.DeletableProseRules) == 0 {
			t.Fatalf("expected deletable prose rules for hook-command-parsing, got none")
		}
	})

	t.Run("forensics trace json", func(t *testing.T) {
		tracePath := filepath.Join(tmpDir, "trace.json")
		samples := []forensics.TraceSample{
			{TimestampMs: 1, Symbol: "policy.EvaluateStack", DurationUs: 1200, AllocBytes: 4096, ThreadID: "w1"},
			{TimestampMs: 2, Symbol: "policy.EvaluateStack", DurationUs: 2400, AllocBytes: 8192, ThreadID: "w1"},
			{TimestampMs: 3, Symbol: "store.AppendDecision", DurationUs: 800, AllocBytes: 2048, ThreadID: "w2"},
		}
		traceBytes, err := json.Marshal(samples)
		if err != nil {
			t.Fatalf("marshal trace samples: %v", err)
		}
		if err := os.WriteFile(tracePath, traceBytes, 0o600); err != nil {
			t.Fatalf("write trace.json: %v", err)
		}
		var out, errBuf bytes.Buffer
		if code := run([]string{"forensics", "--trace-json", tracePath, "--top", "2", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("forensics exit = %d, stderr=%s", code, errBuf.String())
		}
		var forenRep domain.ForensicsReport
		if err := json.Unmarshal(out.Bytes(), &forenRep); err != nil {
			t.Fatalf("decode ForensicsReport: %v", err)
		}
		if forenRep.TotalSamples != 3 || len(forenRep.HotFrames) != 2 || forenRep.HotFrames[0].Symbol != "policy.EvaluateStack" {
			t.Fatalf("unexpected ForensicsReport: %+v", forenRep)
		}
	})

	t.Run("blinded ab eval", func(t *testing.T) {
		candAPath := filepath.Join(tmpDir, "candA.json")
		candBPath := filepath.Join(tmpDir, "candB.json")
		rubricPath := filepath.Join(tmpDir, "rubric.json")

		candA := evolve.CandidateSubmission{
			OriginalID:    "alpha",
			WorkspacePath: "/tmp/ws-alpha",
			Prompt:        "Check release stack state",
			Response:      "Verified stack invariants and check-english pass.",
			ClaimedFiles:  []string{"internal/policy/engine.go"},
			ClaimedChecks: []string{"go test"},
			Transcript: []evolve.ToolCallEvent{
				{Tool: "go test", Target: "internal/policy/engine.go", ExitCode: 0, Output: "ok"},
			},
		}
		candB := evolve.CandidateSubmission{
			OriginalID:    "beta",
			WorkspacePath: "/tmp/ws-beta",
			Prompt:        "Check release stack state",
			Response:      "Looks good.",
			ClaimedChecks: []string{"go test"},
		}
		rubric := evolve.HiddenRubric{
			TaskName: "release-gate-check",
			Criteria: []evolve.RubricCriterion{
				{Name: "grounded-evidence", Weight: 1, RequiredKeywords: []string{"invariants"}, RequireEvidence: true},
			},
		}
		writeJSONFile(t, candAPath, candA)
		writeJSONFile(t, candBPath, candB)
		writeJSONFile(t, rubricPath, rubric)

		var out, errBuf bytes.Buffer
		if code := run([]string{"eval", "--a", candAPath, "--b", candBPath, "--rubric", rubricPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("eval exit = %d, stderr=%s", code, errBuf.String())
		}
		var evalRep domain.EvalReport
		if err := json.Unmarshal(out.Bytes(), &evalRep); err != nil {
			t.Fatalf("decode EvalReport: %v", err)
		}
		if evalRep.Winner != evolve.LabelCandidateA || !evalRep.LeakageFree {
			t.Fatalf("unexpected EvalReport: %+v", evalRep)
		}

		benchRoot := filepath.Join("..", "..", "internal", "review", "testdata", "review_bench")
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"eval", "--bench", benchRoot, "--mode", "deterministic", "--strict", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("eval --bench deterministic exit = %d, stderr=%s", code, errBuf.String())
		}
		var benchRep evolve.BenchEvalReport
		if err := json.Unmarshal(out.Bytes(), &benchRep); err != nil {
			t.Fatalf("decode BenchEvalReport: %v", err)
		}
		if benchRep.Verdict != domain.LayerPass || benchRep.Precision != 1.0 || benchRep.Recall != 1.0 || benchRep.FP != 0 || benchRep.FN != 0 {
			t.Fatalf("unexpected deterministic BenchEvalReport: %+v", benchRep)
		}

		t.Setenv("RELMAN_INTERROGATE_BASE_URL", "")
		t.Setenv("RELMAN_INTERROGATE_MODEL", "")
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"eval", "--bench", benchRoot, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("eval --bench all offline exit = %d, stderr=%s", code, errBuf.String())
		}
		var allRep evolve.BenchEvalReport
		if err := json.Unmarshal(out.Bytes(), &allRep); err != nil {
			t.Fatalf("decode all BenchEvalReport: %v", err)
		}
		if allRep.SkippedCases != 2 || allRep.Verdict != domain.LayerPassNotes {
			t.Fatalf("expected offline semantic skips with PASS+NOTES, got %+v", allRep)
		}
	})
}

func TestV2ValidateBundleAndVerifyCLI(t *testing.T) {
	tmpDir := t.TempDir()

	t.Run("validate http oobee benchmark and visual parity", func(t *testing.T) {
		appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{"ok":true}`)); err != nil {
				t.Errorf("write response: %v", err)
			}
		}))
		defer appSrv.Close()

		oobeePath := filepath.Join(tmpDir, "oobee.json")
		writeJSONFile(t, oobeePath, map[string]any{"summary": map[string]int{"mustFix": 0, "critical": 0, "serious": 0, "moderate": 0}})

		benchPath := filepath.Join(tmpDir, "bench.json")
		writeJSONFile(t, benchPath, map[string]any{
			"name":                 "render-latency",
			"profilerLimiter":      "layout recalc",
			"productionParity":     true,
			"physicalArithmeticOk": true,
			"baselineSamples":      []float64{50, 51, 52, 49, 50},
			"candidateSamples":     []float64{30, 31, 29, 30, 31},
			"errorsCount":          0,
			"endToEndImpact":       "40% faster frame time",
			"timedRegionVerified":  true,
		})

		basePNG := filepath.Join(tmpDir, "base.png")
		candPNG := filepath.Join(tmpDir, "cand.png")
		writeSolidPNGCLI(t, basePNG, color.RGBA{R: 10, G: 20, B: 30, A: 255})
		writeSolidPNGCLI(t, candPNG, color.RGBA{R: 10, G: 20, B: 30, A: 255})

		var out, errBuf bytes.Buffer
		valArgs := []string{
			"validate",
			"--url", appSrv.URL,
			"--oobee-json", oobeePath,
			"--benchmark-json", benchPath,
			"--baseline", basePNG,
			"--candidate", candPNG,
			"--json",
		}
		if code := run(valArgs, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("validate exit = %d, stderr=%s", code, errBuf.String())
		}
		var valRep domain.ValidationReport
		if err := json.Unmarshal(out.Bytes(), &valRep); err != nil {
			t.Fatalf("decode ValidationReport: %v", err)
		}
		if valRep.OverallVerdict != domain.LayerPass || len(valRep.Probes) != 4 {
			t.Fatalf("unexpected ValidationReport: %+v", valRep)
		}
	})

	t.Run("validate feature-map drift gitops and stackops flags", func(t *testing.T) {
		fmPath := filepath.Join(tmpDir, "features.md")
		fmDoc := "# Login Flow\n## How to get to it (user POV)\nOpen `/login`\n## Driving it\nClick `#submit-btn`\n"
		if err := os.WriteFile(fmPath, []byte(fmDoc), 0o600); err != nil {
			t.Fatalf("write feature map: %v", err)
		}
		repoSrcDir := filepath.Join(tmpDir, "app-src")
		if err := os.MkdirAll(repoSrcDir, 0o755); err != nil {
			t.Fatalf("mkdir app-src: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoSrcDir, "app.html"), []byte(`<form action="/login"><button id="submit-btn">Login</button></form>`), 0o600); err != nil {
			t.Fatalf("write app.html: %v", err)
		}

		gitopsPath := filepath.Join(tmpDir, "gitops.json")
		writeJSONFile(t, gitopsPath, map[string]any{
			"appCrNumber":       101,
			"appMerged":         true,
			"manifestRepo":      "org/cstack-manifests",
			"manifestCommitSha": "abc1234",
			"argoSyncStatus":    "Synced",
			"argoHealthStatus":  "Healthy",
			"targetNamespace":   "prod-app",
		})
		stackopsPath := filepath.Join(tmpDir, "stackops.json")
		writeJSONFile(t, stackopsPath, map[string]any{
			"p95Ms":          120,
			"p99Ms":          250,
			"requestsPerSec": 45,
			"errorRatePct":   0.1,
			"cpuPct":         35,
			"memoryPct":      40,
		})

		var out, errBuf bytes.Buffer
		if code := run([]string{
			"validate",
			"--feature-map", fmPath,
			"--drift-repo", repoSrcDir,
			"--gitops-json", gitopsPath,
			"--stackops-json", stackopsPath,
			"--json",
		}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("validate sgts/drift exit = %d, stderr=%s", code, errBuf.String())
		}
		var rep domain.ValidationReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode ValidationReport: %v (%s)", err, out.String())
		}
		if rep.OverallVerdict != domain.LayerPass || len(rep.Probes) != 3 {
			t.Fatalf("expected 3 passing drift/gitops/stackops probes, got %+v", rep)
		}
	})

	t.Run("bundle export verify and tamper detection", func(t *testing.T) {
		dataDir := filepath.Join(tmpDir, "data")
		st, err := store.Open(filepath.Join(dataDir, "relman.db"), filepath.Join(dataDir, "decisions.tsv"))
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		if err := st.AppendDecision(context.Background(), domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "ship",
			Decision:  "merge_cr:10",
			Why:       "verified",
			Evidence:  "sha-10",
			Result:    "merged",
		}); err != nil {
			t.Fatalf("AppendDecision: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		bundleDir := filepath.Join(tmpDir, "cab-bundle")
		var out, errBuf bytes.Buffer
		if code := run([]string{"--data-dir", dataDir, "bundle", "--out", bundleDir, "--repo", "ling-li2/ReleaseManager", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("bundle export exit = %d, stderr=%s", code, errBuf.String())
		}
		var manifest domain.BundleManifest
		if err := json.Unmarshal(out.Bytes(), &manifest); err != nil {
			t.Fatalf("decode BundleManifest: %v", err)
		}
		if len(manifest.FileDigests) != 5 {
			t.Fatalf("expected 5 bundle file digests, got %d", len(manifest.FileDigests))
		}

		out.Reset()
		errBuf.Reset()
		if code := run([]string{"bundle", "--verify", "--out", bundleDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("bundle verify exit = %d, stderr=%s", code, errBuf.String())
		}

		if err := os.WriteFile(filepath.Join(bundleDir, "decisions.tsv"), []byte("tampered\n"), 0o600); err != nil {
			t.Fatalf("tamper decisions.tsv: %v", err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"bundle", "--verify", bundleDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on tampered bundle, got %d", code)
		}
	})
}

func TestV2KetchupAndShipWithProdPolicyLockAndCeilingCLI(t *testing.T) {
	t.Setenv("RELMAN_GITHUB_TOKEN", "gh-v2-test-token")

	var mu sync.Mutex
	mergedCRs := map[int]bool{}
	baseBranches := map[int]string{
		10: "feat/integration",
		11: "feat/step-10",
		12: "feat/step-11",
	}
	mainCR := false

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		isMain := mainCR
		m10 := mergedCRs[10]
		m11 := mergedCRs[11]
		m12 := mergedCRs[12]
		b10 := baseBranches[10]
		b11 := baseBranches[11]
		b12 := baseBranches[12]
		mu.Unlock()

		if isMain {
			b10 = "main"
		}

		makePR := func(num int, base, head string, merged bool) map[string]any {
			state := "open"
			if merged {
				state = "closed"
			}
			return map[string]any{
				"number":          num,
				"title":           "feat: step",
				"html_url":        "https://github.ibm.com/org/app/pull",
				"state":           state,
				"merged":          merged,
				"draft":           false,
				"mergeable":       true,
				"mergeable_state": "clean",
				"user":            map[string]any{"login": "alice"},
				"base":            map[string]any{"ref": base},
				"head":            map[string]any{"ref": head, "sha": shaForCR(num)},
				"updated_at":      time.Now().UTC(),
			}
		}

		encodeJSON := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Errorf("encode mock GHES response: %v", err)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/org/app/pulls":
			var list []map[string]any
			if !m10 {
				list = append(list, makePR(10, b10, "feat/step-10", false))
			}
			if !m11 {
				list = append(list, makePR(11, b11, "feat/step-11", false))
			}
			if !m12 {
				list = append(list, makePR(12, b12, "feat/step-12", false))
			}
			encodeJSON(list)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/org/app/pulls/10":
			encodeJSON(makePR(10, b10, "feat/step-10", m10))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/org/app/pulls/11":
			encodeJSON(makePR(11, b11, "feat/step-11", m11))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/org/app/pulls/12":
			encodeJSON(makePR(12, b12, "feat/step-12", m12))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v3/repos/org/app/pulls/10/merge":
			mu.Lock()
			mergedCRs[10] = true
			mu.Unlock()
			encodeJSON(map[string]any{"merged": true, "sha": "merge-10"})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v3/repos/org/app/pulls/11/merge":
			mu.Lock()
			mergedCRs[11] = true
			mu.Unlock()
			encodeJSON(map[string]any{"merged": true, "sha": "merge-11"})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v3/repos/org/app/pulls/"):
			var body struct {
				Base string `json:"base"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			num := 11
			if strings.HasSuffix(r.URL.Path, "/12") {
				num = 12
			}
			mu.Lock()
			baseBranches[num] = body.Base
			mu.Unlock()
			encodeJSON(makePR(num, body.Base, "feat/step", false))
		case strings.HasSuffix(r.URL.Path, "/check-runs"):
			encodeJSON(map[string]any{
				"total_count": 1,
				"check_runs":  []map[string]any{{"name": "ci/unit", "status": "completed", "conclusion": "success"}},
			})
		case strings.HasSuffix(r.URL.Path, "/status"):
			encodeJSON(map[string]any{"state": "success", "statuses": []any{}})
		case strings.HasSuffix(r.URL.Path, "/reviews"):
			encodeJSON([]map[string]any{{"user": map[string]any{"login": "bob"}, "state": "APPROVED"}})
		case r.URL.Path == "/api/graphql":
			encodeJSON(map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"pullRequest": map[string]any{
							"reviewThreads": map[string]any{
								"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
								"nodes":    []any{},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "relman.db"), filepath.Join(dataDir, "decisions.tsv"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}
	if err := st.SetTrustMode(context.Background(), domain.TrustAuto, "lead", "enable auto on dev"); err != nil {
		t.Fatalf("SetTrustMode: %v", err)
	}
	for _, num := range []int{10, 11, 12} {
		if err := st.SaveVerdict(context.Background(), domain.VerificationVerdict{
			ID:            "v-" + shaForCR(num),
			Repo:          repo,
			CRNumber:      num,
			HeadSHA:       shaForCR(num),
			PatchID:       "patch-" + shaForCR(num),
			Level:         domain.VerifyUnitTest,
			VerifierActor: "verifier-carol",
			AuthorActor:   "alice",
			Summary:       "unit tests pass",
			CreatedAt:     time.Now().UTC(),
		}); err != nil {
			t.Fatalf("SaveVerdict(%d): %v", num, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	t.Run("ketchup briefing json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		kArgs := []string{
			"--data-dir", dataDir,
			"ketchup", "--host", "github.ibm.com", "--repo", "org/app",
			"--base-url", ghSrv.URL + "/api/v3",
			"--graphql-url", ghSrv.URL + "/api/graphql",
			"--allow-gh-cli=false", "--json",
		}
		if code := run(kArgs, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("ketchup exit = %d, stderr=%s", code, errBuf.String())
		}
		var briefing domain.KetchupBriefing
		if err := json.Unmarshal(out.Bytes(), &briefing); err != nil {
			t.Fatalf("decode KetchupBriefing: %v", err)
		}
		if briefing.Repo.FullName() != "org/app" || !strings.Contains(briefing.MermaidFlow, "flowchart TD") {
			t.Fatalf("unexpected ketchup briefing: %+v", briefing)
		}
		if !slices.Equal(briefing.VerifiedRunIDs, []int{10, 11, 12}) {
			t.Fatalf("ketchup VerifiedRunIDs = %v, want [10 11 12]", briefing.VerifiedRunIDs)
		}
	})

	t.Run("ship rejects prod-lock false and enforces dry run on main", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := run([]string{"--data-dir", dataDir, "ship", "--host", "github.ibm.com", "--repo", "org/app", "--prod-lock=false"}, strings.NewReader(""), &out, &errBuf); code != 1 {
			t.Fatalf("expected --prod-lock=false rejected with exit 1, got %d", code)
		}

		mu.Lock()
		mainCR = true
		mu.Unlock()
		out.Reset()
		errBuf.Reset()
		shipMainArgs := []string{
			"--data-dir", dataDir,
			"ship", "--host", "github.ibm.com", "--repo", "org/app", "--live",
			"--base-url", ghSrv.URL + "/api/v3",
			"--graphql-url", ghSrv.URL + "/api/graphql",
			"--allow-gh-cli=false", "--json",
		}
		if code := run(shipMainArgs, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("ship main dry-run exit = %d, stderr=%s", code, errBuf.String())
		}
		var mainRep domain.ShipReport
		if err := json.Unmarshal(out.Bytes(), &mainRep); err != nil {
			t.Fatalf("decode main ShipReport: %v", err)
		}
		if !mainRep.DryRun || mainRep.EffectiveTrust != domain.TrustSupervised || len(mainRep.MergedCRs) != 0 {
			t.Fatalf("ProdPolicyLock failed on main: %+v", mainRep)
		}
	})

	t.Run("ship live respects ceiling on dev feature branch", func(t *testing.T) {
		mu.Lock()
		mainCR = false
		mu.Unlock()
		var out, errBuf bytes.Buffer
		shipLiveArgs := []string{
			"--data-dir", dataDir,
			"ship", "--host", "github.ibm.com", "--repo", "org/app", "--live", "--ceiling", "11",
			"--base-url", ghSrv.URL + "/api/v3",
			"--graphql-url", ghSrv.URL + "/api/graphql",
			"--allow-gh-cli=false", "--json",
		}
		if code := run(shipLiveArgs, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("ship live exit = %d, stderr=%s", code, errBuf.String())
		}
		var liveRep domain.ShipReport
		if err := json.Unmarshal(out.Bytes(), &liveRep); err != nil {
			t.Fatalf("decode live ShipReport: %v", err)
		}
		if liveRep.DryRun || !slices.Equal(liveRep.MergedCRs, []int{10, 11}) {
			t.Fatalf("expected live merge [10 11] up to ceiling 11, got %+v", liveRep)
		}
		mu.Lock()
		merged12 := mergedCRs[12]
		mu.Unlock()
		if merged12 {
			t.Fatalf("expected CR #12 above ceiling 11 to remain unmerged")
		}
	})
}

func shaForCR(num int) string {
	switch num {
	case 10:
		return "sha-10"
	case 11:
		return "sha-11"
	default:
		return "sha-12"
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writeSolidPNGCLI(t *testing.T, path string, c color.RGBA) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create png %s: %v", path, err)
	}
	if err := png.Encode(f, img); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			t.Errorf("close png after encode error: %v", closeErr)
		}
		t.Fatalf("encode png %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close png %s: %v", path, err)
	}
}

func TestV2InstallIncludesNewSkills(t *testing.T) {
	srcPlugins, err := filepath.Abs(filepath.Join("..", "..", "plugins"))
	if err != nil {
		t.Fatalf("resolve plugins path: %v", err)
	}
	target := filepath.Join(t.TempDir(), "dest")
	var out, errBuf bytes.Buffer
	if code := run([]string{"install", "--host", "all", "--source", srcPlugins, "--target", target}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("install failed (%d): %s", code, errBuf.String())
	}
	for _, host := range []string{"antigravity", "claude-code"} {
		for _, skill := range []string{"relman-review", "relman-validate", "relman-ketchup", "relman-formal"} {
			p := filepath.Join(target, host, "skills", skill, "SKILL.md")
			if _, err := os.Stat(p); err != nil {
				t.Errorf("missing installed v2.0 skill %s: %v", p, err)
			}
		}
	}
}

func TestV2ReviewCLIExcludeFlagAndSkipDirs(t *testing.T) {
	repoDir := t.TempDir()
	writeRepoFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	writeRepoFile("pkg/clean.go", "package pkg\n\n// Ready returns ok.\nfunc Ready() string { return \"ok\" }\n")
	slopContent := "package bad\nimport \"fmt\"\n// TODO: remove later\nfunc Bad() { fmt.Println(\"noise\") }\n"
	writeRepoFile(".venv-tools/bad.go", slopContent)
	writeRepoFile("third_party/bad.go", slopContent)
	writeRepoFile("workspaces/bad.go", slopContent)
	writeRepoFile("custom_skip/bad.go", slopContent)

	var out, errBuf bytes.Buffer
	code := run([]string{
		"review",
		"--repo-dir", repoDir,
		"--exclude", "custom_skip",
		"--layers", "deslop,comment-sicko",
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("review exit = %d, stderr=%s", code, errBuf.String())
	}

	var matrix domain.ReviewMatrix
	if err := json.Unmarshal(out.Bytes(), &matrix); err != nil {
		t.Fatalf("decode ReviewMatrix: %v\nraw=%s", err, out.String())
	}
	if matrix.SurvivingTotal != 0 || matrix.OverallVerdict != domain.LayerPass {
		t.Fatalf("expected skipped dirs + --exclude custom_skip to yield 0 findings and PASS, got %+v", matrix)
	}
}
