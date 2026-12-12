package review

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type stubSkepticalVerifier struct {
	confirmed bool
	reason    string
	err       error
	calls     int
}

func (s *stubSkepticalVerifier) Verify(_ context.Context, _ ChangeContextPack, _ CandidateFinding) (bool, string, error) {
	s.calls++
	return s.confirmed, s.reason, s.err
}

func TestVerifyCandidateGroundingAndHallucinationRejection(t *testing.T) {
	pack := &ChangeContextPack{
		Diffs: []FileDiff{
			{
				Path: "pkg/auth.go",
				AddedLines: []DiffLine{
					{Kind: DiffAdded, LineNum: 10, Content: "func VerifyUser(tok string) bool { return verifyJWT(tok) }"},
				},
				RawContent: strings.Repeat("package pkg\n", 14) + "func VerifyUser(tok string) bool { return verifyJWT(tok) }\n",
			},
		},
		FileLineBounds: map[string]int{"pkg/auth.go": 20},
		Symbols: []SymbolContext{
			{
				Name:       "VerifyUser",
				File:       "pkg/auth.go",
				StartLine:  15,
				EndLine:    15,
				Definition: "func VerifyUser(tok string) bool { return verifyJWT(tok) }",
			},
		},
	}

	valid := CandidateFinding{
		File:         "pkg/auth.go",
		Line:         15,
		Summary:      "Missing expiry check inside `VerifyUser` allows expired JWT reuse",
		FailurePath:  "`verifyJWT` parses signature without checking exp claim",
		CitedSymbols: []string{"VerifyUser", "verifyJWT"},
	}
	if res := VerifyCandidateGrounding(valid, pack); !res.Grounded {
		t.Fatalf("expected valid candidate to be grounded, got %+v", res)
	}

	hallucinations := []struct {
		name string
		cand CandidateFinding
	}{
		{
			name: "missing file",
			cand: CandidateFinding{File: "pkg/ghost.go", Line: 5, Summary: "Missing check", FailurePath: "breaks auth"},
		},
		{
			name: "line below 1",
			cand: CandidateFinding{File: "pkg/auth.go", Line: 0, Summary: "Invalid line", FailurePath: "breaks auth"},
		},
		{
			name: "line exceeds bound",
			cand: CandidateFinding{File: "pkg/auth.go", Line: 21, Summary: "Out of bounds line", FailurePath: "breaks auth"},
		},
		{
			name: "nonexistent cited symbol",
			cand: CandidateFinding{File: "pkg/auth.go", Line: 15, Summary: "Bad token", FailurePath: "fails", CitedSymbols: []string{"NonExistentValidator"}},
		},
		{
			name: "hallucinated backticked camelCase symbol",
			cand: CandidateFinding{File: "pkg/auth.go", Line: 15, Summary: "Calls `phantomAuthHelper` incorrectly", FailurePath: "bypass"},
		},
	}

	for _, tc := range hallucinations {
		t.Run(tc.name, func(t *testing.T) {
			if g := VerifyCandidateGrounding(tc.cand, pack); g.Grounded {
				t.Fatalf("expected %s to fail VerifyCandidateGrounding", tc.name)
			}
			c1 := tc.cand
			c1.Model = "model-a"
			c1.Severity = "high"
			c1.RootCauseKey = "hallucinated-key"
			c2 := tc.cand
			c2.Model = "model-b"
			c2.Severity = "high"
			c2.RootCauseKey = "hallucinated-key"

			res, err := RunInterrogate(context.Background(), InterrogateConfig{
				ContextPack: pack,
				Runners: []AdversaryRunner{
					&stubAdversaryRunner{name: "model-a", candidates: []CandidateFinding{c1}},
					&stubAdversaryRunner{name: "model-b", candidates: []CandidateFinding{c2}},
				},
			})
			if err != nil {
				t.Fatalf("RunInterrogate error: %v", err)
			}
			if len(res.Findings) != 0 || res.DroppedCount != 2 || res.Verdict != domain.LayerPass {
				t.Fatalf("expected hallucinated claim dropped despite consensus; got %+v", res)
			}
		})
	}
}

func TestEvidenceGateCorroboratedSkepticalUnsafeAndProven(t *testing.T) {
	ctx := context.Background()
	pack := &ChangeContextPack{
		Diffs: []FileDiff{
			{
				Path:       "server.go",
				AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 12, Content: "func usersHandler(w http.ResponseWriter) {}"}},
			},
		},
		FileLineBounds: map[string]int{"server.go": 20},
	}

	// 1. Two-model consensus on grounded FailurePath yields CORROBORATED (PASS+NOTES by default, FAIL under StrictCorroborated).
	candA := CandidateFinding{
		RootCauseKey: "missing-admin-mw",
		Severity:     "high",
		File:         "server.go",
		Line:         12,
		Summary:      "Route delegates to `usersHandler` without auth middleware",
		FailurePath:  "Unauthenticated GET /admin/users invokes usersHandler directly",
		CitedSymbols: []string{"usersHandler"},
	}
	candB := candA
	baseCfg := InterrogateConfig{
		ContextPack: pack,
		Runners: []AdversaryRunner{
			&stubAdversaryRunner{name: "claude-opus", candidates: []CandidateFinding{candA}},
			&stubAdversaryRunner{name: "gpt-4o", candidates: []CandidateFinding{candB}},
		},
	}

	resDefault, err := RunInterrogate(ctx, baseCfg)
	if err != nil {
		t.Fatalf("RunInterrogate consensus error: %v", err)
	}
	if resDefault.Verdict != domain.LayerPassNotes || len(resDefault.Findings) != 1 {
		t.Fatalf("expected PASS+NOTES with 1 corroborated finding, got %+v", resDefault)
	}
	got := resDefault.Findings[0]
	if got.EvidenceTier != domain.EvidenceTierCorroborated || got.Proven || got.Confidence != ConfidenceWalkedFailure {
		t.Fatalf("unexpected corroborated finding metadata: %+v", got)
	}
	if !strings.Contains(got.FailurePath, "Unauthenticated GET /admin/users") {
		t.Fatalf("expected FailurePath populated on finding, got %+v", got)
	}

	strictCfg := baseCfg
	strictCfg.StrictCorroborated = true
	resStrict, err := RunInterrogate(ctx, strictCfg)
	if err != nil {
		t.Fatalf("RunInterrogate strict error: %v", err)
	}
	if resStrict.Verdict != domain.LayerFail {
		t.Fatalf("expected StrictCorroborated=true to escalate verdict to FAIL, got %s", resStrict.Verdict)
	}

	// 2. Single-model candidate with SkepticalVerifier confirmation vs refutation.
	confirmVerifier := &stubSkepticalVerifier{confirmed: true, reason: "no parent middleware wraps /admin mux"}
	singleConfirm, err := RunInterrogate(ctx, InterrogateConfig{
		ContextPack:       pack,
		Runners:           []AdversaryRunner{&stubAdversaryRunner{name: "claude-opus", candidates: []CandidateFinding{candA}}},
		SkepticalVerifier: confirmVerifier,
	})
	if err != nil || len(singleConfirm.Findings) != 1 || singleConfirm.Findings[0].EvidenceTier != domain.EvidenceTierCorroborated {
		t.Fatalf("expected skeptical confirmation to promote CORROBORATED, err=%v res=%+v", err, singleConfirm)
	}

	refuteVerifier := &stubSkepticalVerifier{confirmed: false, reason: "router group checks auth upstream"}
	singleRefute, err := RunInterrogate(ctx, InterrogateConfig{
		ContextPack:       pack,
		Runners:           []AdversaryRunner{&stubAdversaryRunner{name: "claude-opus", candidates: []CandidateFinding{candA}}},
		SkepticalVerifier: refuteVerifier,
	})
	if err != nil || len(singleRefute.Findings) != 0 || singleRefute.DroppedCount != 1 {
		t.Fatalf("expected skeptical refutation to drop claim, err=%v res=%+v", err, singleRefute)
	}

	// 3. Unsafe ReproCommand must be DROPPED even with valid FailurePath + consensus.
	unsafeA := candA
	unsafeA.ReproCommand = "go test ./... && whoami"
	unsafeB := unsafeA
	resUnsafe, err := RunInterrogate(ctx, InterrogateConfig{
		ContextPack: pack,
		Runners: []AdversaryRunner{
			&stubAdversaryRunner{name: "claude-opus", candidates: []CandidateFinding{unsafeA}},
			&stubAdversaryRunner{name: "gpt-4o", candidates: []CandidateFinding{unsafeB}},
		},
	})
	if err != nil {
		t.Fatalf("RunInterrogate unsafe cmd error: %v", err)
	}
	if len(resUnsafe.Findings) != 0 || resUnsafe.DroppedCount != 2 {
		t.Fatalf("expected unsafe repro command dropped without CORROBORATED fallback, got %+v", resUnsafe)
	}

	// 4. Real failing SafeCommandExecutor command yields Tier A PROVEN + FAIL.
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module gate.local/test\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	testSrc := "package main\nimport \"testing\"\nfunc TestFailAuth(t *testing.T) { t.Fatal(\"unauth allowed\") }\n"
	if err := os.WriteFile(filepath.Join(modDir, "server_test.go"), []byte(testSrc), 0o600); err != nil {
		t.Fatalf("write server_test.go: %v", err)
	}
	provenCand := candA
	provenCand.ReproCommand = "go test . -run TestFailAuth"
	resProven, err := RunInterrogate(ctx, InterrogateConfig{
		WorkDir:     modDir,
		ContextPack: pack,
		Runners:     []AdversaryRunner{&stubAdversaryRunner{name: "claude-opus", candidates: []CandidateFinding{provenCand}}},
	})
	if err != nil {
		t.Fatalf("RunInterrogate proven error: %v", err)
	}
	if resProven.Verdict != domain.LayerFail || len(resProven.Findings) != 1 || resProven.Findings[0].EvidenceTier != domain.EvidenceTierProven || !resProven.Findings[0].Proven {
		t.Fatalf("expected PROVEN finding with FAIL verdict, got %+v", resProven)
	}
}

func TestOpenAICompatRunnerServedModelAuditAndContextPackPrompt(t *testing.T) {
	var capturedSys string
	var capturedUser string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatCompletionReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.Messages) >= 2 {
			capturedSys = req.Messages[0].Content
			capturedUser = req.Messages[1].Content
		}
		rawCandidates, err := json.Marshal(map[string]any{
			"candidates": []CandidateFinding{
				{
					RootCauseKey: "missing-role-check",
					Severity:     "high",
					File:         "auth/handler.go",
					Line:         8,
					Summary:      "`adminDelete` skips role check",
					FailurePath:  "Standard user calls `adminDelete` without `requireAdmin`",
					CitedSymbols: []string{"adminDelete", "requireAdmin"},
				},
			},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp := map[string]any{
			"model": "gpt-4o-2024-08-06",
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"role":    "assistant",
						"content": string(rawCandidates),
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	pack := &ChangeContextPack{
		Diffs: []FileDiff{
			{
				Path:       "auth/handler.go",
				AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 8, Content: "func adminDelete() { deleteUser() }"}},
			},
		},
		FileLineBounds: map[string]int{"auth/handler.go": 20},
		Symbols: []SymbolContext{
			{
				Name:       "adminDelete",
				File:       "auth/handler.go",
				StartLine:  8,
				EndLine:    10,
				Definition: "func adminDelete() { deleteUser() }",
				Callers:    []CallerRef{{File: "auth/routes.go", Line: 4, Symbol: "requireAdmin", Snippet: "mux.Handle(\"/x\", requireAdmin(ok))"}},
			},
		},
		RiskSurfaces: []RiskSurface{SurfaceAuth},
		DeterministicFindings: []domain.ReviewFinding{
			{ID: "DESLOP-001", Layer: domain.LayerDeslop, Severity: "low", File: "auth/handler.go", Line: 3, Summary: "debug print"},
		},
	}

	res, err := RunInterrogate(context.Background(), InterrogateConfig{
		Target:            "PR #88",
		ContextPack:       pack,
		OpenAIConfigs:     []OpenAICompatConfig{{BaseURL: srv.URL, Model: "gpt-4o", Timeout: 5 * time.Second}},
		SkepticalVerifier: &stubSkepticalVerifier{confirmed: true, reason: "verified missing middleware"},
	})
	if err != nil {
		t.Fatalf("RunInterrogate OpenAI error: %v", err)
	}
	if !strings.Contains(capturedSys, "Authentication & Authorization Lens") || !strings.Contains(capturedSys, "Base Semantic Rubric") {
		t.Fatalf("expected system prompt to include base rubric and auth lens, got:\n%s", capturedSys)
	}
	if !strings.Contains(capturedUser, "FileLineBounds:") || !strings.Contains(capturedUser, "adminDelete") || !strings.Contains(capturedUser, "debug print") {
		t.Fatalf("expected user prompt to include ChangeContextPack sections, got:\n%s", capturedUser)
	}
	if len(res.ModelsUsed) != 1 || res.ModelsUsed[0] != "gpt-4o->gpt-4o-2024-08-06" {
		t.Fatalf("ModelsUsed = %v, want [gpt-4o->gpt-4o-2024-08-06]", res.ModelsUsed)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Evidence, "gpt-4o->gpt-4o-2024-08-06") {
		t.Fatalf("expected finding evidence to cite served model tag, got %+v", res.Findings)
	}
}

func TestOrchestratorEndToEndSemanticFixtureMissingAuthMiddleware(t *testing.T) {
	fixtureDir := filepath.Join("testdata", "review_bench", "real_bugs", "09-semantic-missing-auth-middleware")
	diffBytes, err := os.ReadFile(filepath.Join(fixtureDir, "diff.patch"))
	if err != nil {
		t.Fatalf("read fixture diff.patch: %v", err)
	}
	repoRoot := filepath.Join(fixtureDir, "repo")

	var capturedPack *ChangeContextPack
	runner1 := &contextCaptureRunner{
		name: "claude-sonnet",
		onCall: func(req InterrogateRequest) {
			capturedPack = req.ContextPack
		},
		cand: CandidateFinding{
			RootCauseKey: "missing-admin-auth",
			Severity:     "high",
			File:         "server.go",
			Line:         17,
			Summary:      "`/admin/users` registered via `usersHandler` omits `requireAdmin` middleware used on sibling `/admin/audit`",
			FailurePath:  "Direct HTTP request to `/admin/users` invokes `usersHandler` without `requireAdmin` header verification",
			CitedSymbols: []string{"usersHandler", "requireAdmin"},
		},
	}
	runner2 := &contextCaptureRunner{
		name: "gpt-4o",
		cand: CandidateFinding{
			RootCauseKey: "missing-admin-auth",
			Severity:     "high",
			File:         "server.go",
			Line:         17,
			Summary:      "Missing `requireAdmin` middleware wrapper around `usersHandler`",
			FailurePath:  "Unauthenticated caller hits /admin/users reaching `usersHandler`",
			CitedSymbols: []string{"usersHandler", "requireAdmin"},
		},
	}

	matrix, err := RunReview(context.Background(), ReviewRequest{
		Target:   "bench/09-missing-auth",
		RepoRoot: repoRoot,
		RawDiff:  string(diffBytes),
		Interrogate: InterrogateConfig{
			Runners: []AdversaryRunner{runner1, runner2},
		},
	})
	if err != nil {
		t.Fatalf("RunReview semantic fixture error: %v", err)
	}
	if capturedPack == nil {
		t.Fatal("expected Orchestrator.Run to inject Stage 1 ChangeContextPack into InterrogateRequest")
	}
	if !hasSurface(capturedPack.RiskSurfaces, SurfaceAuth) {
		t.Fatalf("expected SurfaceAuth in captured RiskSurfaces, got %v", capturedPack.RiskSurfaces)
	}
	rendered := RenderPromptContext(*capturedPack, "bench/09-missing-auth", "", capturedPack.PromptBudgetBytes)
	if !strings.Contains(rendered.SystemPrompt, "Authentication & Authorization Lens") || !strings.Contains(rendered.UserPrompt, "requireAdmin") {
		t.Fatalf("expected rendered Stage 2 prompt to include auth lens and sibling requireAdmin symbol")
	}

	interr := findLayerResult(t, matrix, domain.LayerInterrogate)
	if interr.Verdict != domain.LayerPassNotes || len(interr.Findings) != 1 {
		t.Fatalf("expected LayerInterrogate PASS+NOTES with 1 corroborated finding, got %+v", interr)
	}
	if interr.Findings[0].EvidenceTier != domain.EvidenceTierCorroborated || interr.Findings[0].Proven {
		t.Fatalf("expected CORROBORATED finding, got %+v", interr.Findings[0])
	}
	if !hasAttentionPrefix(matrix.Attention, "[INTERROGATE][CORROBORATED]") {
		t.Fatalf("expected Attention entry for high corroborated finding, got %v", matrix.Attention)
	}

	strictMatrix, err := RunReview(context.Background(), ReviewRequest{
		Target:   "bench/09-missing-auth",
		RepoRoot: repoRoot,
		RawDiff:  string(diffBytes),
		Interrogate: InterrogateConfig{
			Runners:            []AdversaryRunner{runner1, runner2},
			StrictCorroborated: true,
		},
	})
	if err != nil {
		t.Fatalf("RunReview strict fixture error: %v", err)
	}
	strictInterr := findLayerResult(t, strictMatrix, domain.LayerInterrogate)
	if strictInterr.Verdict != domain.LayerFail {
		t.Fatalf("expected StrictCorroborated=true to yield LayerFail, got %s", strictInterr.Verdict)
	}
}

type contextCaptureRunner struct {
	name   string
	onCall func(req InterrogateRequest)
	cand   CandidateFinding
}

func (r *contextCaptureRunner) Name() string {
	return r.name
}

func (r *contextCaptureRunner) Interrogate(_ context.Context, req InterrogateRequest) ([]CandidateFinding, error) {
	if r.onCall != nil {
		r.onCall(req)
	}
	c := r.cand
	c.Model = r.name
	return []CandidateFinding{c}, nil
}

func findLayerResult(t *testing.T, matrix domain.ReviewMatrix, layer domain.ReviewLayer) domain.ReviewLayerResult {
	t.Helper()
	for _, lr := range matrix.Layers {
		if lr.Layer == layer {
			return lr
		}
	}
	t.Fatalf("layer %q not found in ReviewMatrix", layer)
	return domain.ReviewLayerResult{}
}

func hasSurface(surfaces []RiskSurface, target RiskSurface) bool {
	for _, s := range surfaces {
		if s == target {
			return true
		}
	}
	return false
}

func hasAttentionPrefix(items []string, prefix string) bool {
	for _, it := range items {
		if strings.HasPrefix(it, prefix) {
			return true
		}
	}
	return false
}
