package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forensics"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/github"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/gitlab"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/sgts"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/ship"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/web"
)

func httpGetJSON[T any](t *testing.T, client *http.Client, url string) T {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		t.Fatalf("read GET %s: %v", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d: %s", url, resp.StatusCode, string(body))
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode GET %s: %v (%s)", url, err, string(body))
	}
	return out
}

func httpPostJSON[T any](t *testing.T, client *http.Client, url string, payload any) T {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal POST %s: %v", url, err)
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		t.Fatalf("read POST %s: %v", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s status = %d: %s", url, resp.StatusCode, string(body))
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode POST %s: %v (%s)", url, err, string(body))
	}
	return out
}

func writeTestPNG(t *testing.T, path string, width, height int, fill color.RGBA, alterOnePixel bool) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.SetRGBA(x, y, fill)
		}
	}
	if alterOnePixel {
		img.SetRGBA(0, 0, color.RGBA{R: 255 - fill.R, G: fill.G, B: fill.B, A: 255})
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create PNG %q: %v", path, err)
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		t.Fatalf("encode PNG %q: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close PNG %q: %v", path, err)
	}
}

func TestE2EV2FullReleaseLifecycle(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "relman.db")
	tsvPath := filepath.Join(tmpDir, "decisions.tsv")

	st, err := store.Open(dbPath, tsvPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
	})

	ghes := NewFakeGHES(t, testGHESToken)
	gl := NewFakeGitLab(t, testGitLabToken)

	ghAdapter, err := github.New(github.Config{
		Host:       "github.ibm.com",
		BaseURL:    ghes.BaseURL(),
		GraphQLURL: ghes.GraphQLURL(),
		Token:      testGHESToken,
	})
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}

	glAdapter, err := gitlab.New(gitlab.Config{
		Host:    "gitlab.sgts.gov",
		BaseURL: gl.BaseURL(),
		Token:   testGitLabToken,
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}

	ghRepo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
	glRepo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}

	// Seed a 2-PR stack on FakeGHES targeting main (#101 verified, #102 unverified ceiling).
	ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         101,
		Title:          "feat(api): add v2 release qualification gate",
		Author:         "dev-alice",
		BaseBranch:     "main",
		HeadBranch:     "feat/v2-gate",
		HeadSHA:        "sha-pr101",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews:        []GHESReview{{ID: 1, AuthorLogin: "reviewer-bob", State: "APPROVED"}},
	})
	ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr101", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})
	ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         102,
		Title:          "feat(ui): dashboard tabs",
		Author:         "dev-alice",
		BaseBranch:     "feat/v2-gate",
		HeadBranch:     "feat/v2-tabs",
		HeadSHA:        "sha-pr102",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews:        []GHESReview{{ID: 2, AuthorLogin: "reviewer-bob", State: "APPROVED"}},
	})
	ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr102", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})

	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "v-101-e2e",
		Repo:          ghRepo,
		CRNumber:      101,
		HeadSHA:       "sha-pr101",
		PatchID:       "patch-101",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "verifier-carol",
		AuthorActor:   "dev-alice",
		Summary:       "live UI verified for #101",
		EvidencePaths: []string{"proof/pr101-live.png"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict(#101): %v", err)
	}

	prodPolicy := domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevelNone,
		Env:                        domain.EnvProd,
		ProdPolicyLock:             true,
		RequireIndependentVerifier: true,
	}

	webSrv, err := web.NewServer(web.Config{
		Version:      "2.0.0-e2e",
		Store:        st,
		Forge:        ghAdapter,
		Repo:         &ghRepo,
		Policy:       policy.NewEngine(),
		PolicyConfig: prodPolicy,
	})
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}

	httpSrv := httptest.NewServer(webSrv.Handler())
	t.Cleanup(func() {
		httpSrv.CloseClientConnections()
		httpSrv.Close()
	})
	client := &http.Client{Timeout: 10 * time.Second}
	webURL := httpSrv.URL

	// Refresh web dashboard stack state from FakeGHES.
	refSnap := httpPostJSON[web.StateSnapshot](t, client, webURL+"/api/refresh", map[string]any{})
	if len(refSnap.Entries) != 2 || refSnap.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("unexpected refresh snapshot: entries=%d effectiveTrust=%s", len(refSnap.Entries), refSnap.EffectiveTrust)
	}

	// 1. 7-layer source code review (internal/review) + live POST /api/review.
	sampleDiff := strings.Join([]string{
		"diff --git a/pkg/gate.go b/pkg/gate.go",
		"index 1111111..2222222 100644",
		"--- a/pkg/gate.go",
		"+++ b/pkg/gate.go",
		"@@ -1,4 +1,8 @@",
		" package pkg",
		"+// nolint workaround for auth token bypass",
		"+func CheckToken(tok string) {",
		"+    _ = parseToken()",
		"+}",
	}, "\n")

	revMatrix, err := review.RunReview(ctx, review.ReviewRequest{
		Target:  "ling-li2/ReleaseManager#101",
		HeadSHA: "sha-pr101",
		RawDiff: sampleDiff,
		Interrogate: review.InterrogateConfig{
			Candidates: []review.CandidateFinding{
				{
					Model:           "gemini-4-neon",
					RootCauseKey:    "proven-token-check",
					Severity:        "high",
					File:            "pkg/gate.go",
					Line:            3,
					Summary:         "empty token accepted on CheckToken",
					ReproCommand:    "go version",
					ProveOnZeroExit: true,
				},
				{
					Model:           "claude-opus-5-5",
					RootCauseKey:    "speculative-claim",
					Severity:        "low",
					File:            "pkg/gate.go",
					Line:            4,
					Summary:         "unproven style claim",
					ReproCommand:    "go version",
					ProveOnZeroExit: false,
				},
			},
		},
		BotTriage: review.BotTriageInput{
			Threads: []domain.ReviewThread{
				{
					ID:     "bot-auth-1",
					Author: "copilot[bot]",
					IsBot:  true,
					Path:   "pkg/gate.go",
					Line:   3,
					Body:   "Authentication middleware must verify JWT signature.",
				},
			},
		},
		AuditTrail: review.AuditTrailInput{
			Verdicts: []domain.VerificationVerdict{
				{
					ID:            "bad-sod-verdict",
					Repo:          ghRepo,
					CRNumber:      101,
					HeadSHA:       "sha-pr101",
					PatchID:       "patch-101",
					Level:         domain.VerifyLiveUI,
					VerifierActor: "dev-alice",
					AuthorActor:   "dev-alice",
					Summary:       "self approved",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("review.RunReview: %v", err)
	}
	if len(revMatrix.Layers) != 7 || revMatrix.OverallVerdict != domain.LayerFail {
		t.Fatalf("unexpected 7-layer review result: layers=%d verdict=%s", len(revMatrix.Layers), revMatrix.OverallVerdict)
	}
	if revMatrix.SurvivingTotal < 4 || revMatrix.DroppedTotal != 1 {
		t.Fatalf("expected surviving>=4 and dropped=1, got surviving=%d dropped=%d", revMatrix.SurvivingTotal, revMatrix.DroppedTotal)
	}
	attnJoined := strings.Join(revMatrix.Attention, "\n")
	for _, wantAttn := range []string{"[COMMENT-SICKO][MUST_KILL]", "[BOT-TRIAGE][ASK]", "[AUDIT][SOD-VIOLATION]"} {
		if !strings.Contains(attnJoined, wantAttn) {
			t.Errorf("Attention missing %q in %q", wantAttn, attnJoined)
		}
	}

	// Roundtrip POST /api/review with two AI slop comments for /correct clustering later.
	webRevMatrix := httpPostJSON[domain.ReviewMatrix](t, client, webURL+"/api/review", map[string]any{
		"target":  "ling-li2/ReleaseManager#101",
		"headSha": "sha-pr101",
		"rawDiff": "diff --git a/pkg/gate.go b/pkg/gate.go\n--- a/pkg/gate.go\n+++ b/pkg/gate.go\n@@ -1,1 +1,5 @@\n package pkg\n+// nolint workaround\n+func CheckA() {}\n+// nolint legacy workaround\n+func CheckB() {}\n",
	})
	if len(webRevMatrix.Layers) != 7 || webRevMatrix.OverallVerdict != domain.LayerFail {
		t.Fatalf("POST /api/review unexpected matrix: %+v", webRevMatrix)
	}

	// 2. Multi-way validation (internal/validate: HTTP + PNG visual parity + Oobee + Benny + Benchmark) + POST /api/validate.
	basePNG := filepath.Join(tmpDir, "baseline.png")
	matchPNG := filepath.Join(tmpDir, "match.png")
	diffPNG := filepath.Join(tmpDir, "diff.png")
	diffOutPNG := filepath.Join(tmpDir, "diff-out.png")
	writeTestPNG(t, basePNG, 12, 12, color.RGBA{R: 20, G: 80, B: 140, A: 255}, false)
	writeTestPNG(t, matchPNG, 12, 12, color.RGBA{R: 20, G: 80, B: 140, A: 255}, false)
	writeTestPNG(t, diffPNG, 12, 12, color.RGBA{R: 20, G: 80, B: 140, A: 255}, true)

	sealedSHA, err := validate.SealBaseline(basePNG)
	if err != nil {
		t.Fatalf("SealBaseline: %v", err)
	}
	diffVisual, err := validate.ComparePNG(basePNG, diffPNG, diffOutPNG, 0)
	if err != nil {
		t.Fatalf("ComparePNG(diff): %v", err)
	}
	if diffVisual.DiffPixels != 1 || diffVisual.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected 1 diff pixel FAIL, got %+v", diffVisual)
	}

	valReport, err := validate.NewOrchestrator().Run(ctx, validate.ValidationSpec{
		ID: "e2e-v2-val",
		Target: validate.AppTarget{
			Name:    "ReleaseManager-Web",
			BaseURL: webURL,
		},
		HTTPProbes: []validate.HTTPProbeSpec{
			{Name: "http-compliance-root", Kind: validate.HTTPProbeSecurityHeaders, Path: "/", RequireSecurityHeaders: true, CheckSecretLeak: true},
			{Name: "http-healthz", Kind: validate.HTTPProbeHealth, Path: "/healthz", ExpectedStatus: http.StatusOK, CheckSecretLeak: true},
		},
		VisualChecks: []validate.VisualCheckSpec{
			{Name: "visual-parity", BaselinePath: basePNG, ExpectedSHA256: sealedSHA, CandidatePath: matchPNG},
		},
		OobeeCheck: &validate.OobeeCheckSpec{
			Name:        "oobee",
			MaxModerate: 2,
			RawJSON:     []byte(`{"mustFix":0,"critical":0,"serious":0,"moderate":1,"minor":0}`),
		},
		BennyChecks: []validate.BennyCheckSpec{
			{
				Name: "benny",
				RunBaseline: func(_ context.Context, _ int) (validate.ReproObservation, error) {
					return validate.ReproObservation{SymptomObserved: true, Detail: "reproduced bug"}, nil
				},
				RunPatched: func(_ context.Context, _ int) (validate.ReproObservation, error) {
					return validate.ReproObservation{SymptomObserved: false, Detail: "resolved on patch"}, nil
				},
			},
		},
		Benchmarks: []validate.BenchmarkSubmission{
			{
				Name:                 "benchmark",
				ProfilerLimiter:      "sqlite-wal-fsync",
				ProductionParity:     true,
				PhysicalArithmeticOK: true,
				BaselineSamples:      []float64{25, 24, 26, 25, 25},
				CandidateSamples:     []float64{12, 13, 12, 11, 12},
				RunOrder:             []string{"A", "B", "A", "B", "A", "B", "A", "B", "A", "B"},
				ErrorsCount:          0,
				EndToEndImpact:       "release gate evaluation latency -52%",
				TimedRegionVerified:  true,
			},
		},
	})
	if err != nil {
		t.Fatalf("validate.Orchestrator.Run: %v", err)
	}
	if valReport.OverallVerdict != domain.LayerPass || len(valReport.Probes) != 6 {
		t.Fatalf("expected 6 passing validation probes, got verdict=%s count=%d", valReport.OverallVerdict, len(valReport.Probes))
	}

	postedVal := httpPostJSON[domain.ValidationReport](t, client, webURL+"/api/validate", valReport)
	if postedVal.ID != "e2e-v2-val" || len(postedVal.Probes) != 6 {
		t.Fatalf("POST /api/validate mismatch: %+v", postedVal)
	}

	// 3. Formal BFS model checking with falsifiability + live policy counterexample replay (internal/formal).
	for _, machine := range []string{formal.MachineReleaseStack, formal.MachineAndonRetry, formal.MachineGitOpsPromotion} {
		rep, fErr := formal.CheckWithFalsifiability(machine, "sha-pr101")
		if fErr != nil {
			t.Fatalf("CheckWithFalsifiability(%s): %v", machine, fErr)
		}
		if rep.Verdict != domain.LayerPass || !rep.FalsifiabilityOK || len(rep.Counterexample) == 0 {
			t.Fatalf("%s formal check failed falsifiability: %+v", machine, rep)
		}
		if machine == formal.MachineReleaseStack {
			replayRes, rErr := formal.ReplayCounterexample(rep.Counterexample)
			if rErr != nil || !replayRes.Rejected {
				t.Fatalf("ReplayCounterexample(%s) failed: res=%+v err=%v", machine, replayRes, rErr)
			}
		}
	}
	for _, faultInv := range []string{formal.InvNoAuthorSelfMerge, formal.InvProdNeverAutoMerges, formal.InvCeilingNeverSkipped, formal.InvNoMergeWithConflictOrThread} {
		faultRep, fErr := formal.CheckFaultyVariant(formal.MachineReleaseStack, faultInv, "sha-pr101")
		if fErr != nil {
			t.Fatalf("CheckFaultyVariant(%s): %v", faultInv, fErr)
		}
		if faultRep.Verdict != domain.LayerFail || len(faultRep.Counterexample) == 0 {
			t.Fatalf("expected faulty variant %s to fail with counterexample", faultInv)
		}
		replayRes, rErr := formal.ReplayCounterexample(faultRep.Counterexample)
		if rErr != nil || !replayRes.Rejected {
			t.Fatalf("ReplayCounterexample(%s) failed: res=%+v err=%v", faultInv, replayRes, rErr)
		}
	}

	formalHTTP := httpPostJSON[struct {
		domain.FormalCheckReport
		Mermaid string `json:"mermaid"`
		TLA     string `json:"tla"`
	}](t, client, webURL+"/api/formal", map[string]string{
		"machine":       formal.MachineGitOpsPromotion,
		"syncCommitSha": "sha-pr101",
	})
	if formalHTTP.MachineName != formal.MachineGitOpsPromotion || !formalHTTP.FalsifiabilityOK || !strings.HasPrefix(formalHTTP.Mermaid, "stateDiagram-v2") || formalHTTP.TLA == "" {
		t.Fatalf("POST /api/formal unexpected response: %+v", formalHTTP)
	}

	// 4. /ketchup briefing + ProdPolicyLock dry-run guard + staging auto bottom-up merge (internal/ship).
	ketchup := httpGetJSON[domain.KetchupBriefing](t, client, webURL+"/api/ketchup")
	if ketchup.EffectiveTrust != domain.TrustSupervised || len(ketchup.VerifiedRunIDs) != 1 || ketchup.VerifiedRunIDs[0] != 101 {
		t.Fatalf("unexpected /api/ketchup briefing: %+v", ketchup)
	}
	if ketchup.CeilingCRNumber == nil || *ketchup.CeilingCRNumber != 102 || !strings.Contains(ketchup.MermaidFlow, "flowchart TD") {
		t.Fatalf("/api/ketchup ceiling/mermaid mismatch: %+v", ketchup)
	}

	shipper := ship.NewShipper(ghAdapter, st)
	prodEntries, err := shipper.LoadStack(ctx, ghRepo)
	if err != nil {
		t.Fatalf("LoadStack(prod): %v", err)
	}
	prodShip, err := shipper.Ship(ctx, ghRepo, prodEntries, ship.ShipOptions{
		PolicyConfig: prodPolicy,
		Live:         true,
		Actor:        "relman-e2e",
	})
	if err != nil {
		t.Fatalf("Ship(prod guard): %v", err)
	}
	if !prodShip.DryRun || prodShip.EffectiveTrust != domain.TrustSupervised || len(prodShip.MergedCRs) != 0 {
		t.Fatalf("expected ProdPolicyLock to enforce dry-run without merging, got %+v", prodShip)
	}
	if snap101, ok := ghes.PRSnapshot("ling-li2", "ReleaseManager", 101); !ok || snap101.Merged {
		t.Fatalf("PR #101 should remain unmerged under ProdPolicyLock, got %+v", snap101)
	}

	// Staging auto-ship stack (#201 verified -> merged + readback, #202 child -> retargeted and held at ceiling).
	ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         201,
		Title:          "feat(stage): verified bottom CR",
		Author:         "dev-alice",
		BaseBranch:     "staging",
		HeadBranch:     "feat/stage-201",
		HeadSHA:        "sha-pr201",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews:        []GHESReview{{ID: 201, AuthorLogin: "reviewer-bob", State: "APPROVED"}},
	})
	ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr201", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})
	ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         202,
		Title:          "feat(stage): unverified ceiling CR",
		Author:         "dev-alice",
		BaseBranch:     "feat/stage-201",
		HeadBranch:     "feat/stage-202",
		HeadSHA:        "sha-pr202",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews:        []GHESReview{{ID: 202, AuthorLogin: "reviewer-bob", State: "APPROVED"}},
	})
	ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr202", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})

	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "v-201-e2e",
		Repo:          ghRepo,
		CRNumber:      201,
		HeadSHA:       "sha-pr201",
		PatchID:       "patch-201",
		Level:         domain.VerifyUnitTest,
		VerifierActor: "verifier-carol",
		AuthorActor:   "dev-alice",
		Summary:       "staging unit suite verified",
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict(#201): %v", err)
	}

	allEntries, err := shipper.LoadStack(ctx, ghRepo)
	if err != nil {
		t.Fatalf("LoadStack(staging): %v", err)
	}
	var stagingEntries []domain.StackEntry
	for _, e := range allEntries {
		if e.CR.Number >= 200 {
			stagingEntries = append(stagingEntries, e)
		}
	}
	stagingPolicy := domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevelNone,
		Env:                        domain.EnvStaging,
		ProdPolicyLock:             true,
		RequireIndependentVerifier: true,
	}
	stageShip, err := shipper.Ship(ctx, ghRepo, stagingEntries, ship.ShipOptions{
		PolicyConfig: stagingPolicy,
		Live:         true,
		Actor:        "relman-e2e",
	})
	if err != nil {
		t.Fatalf("Ship(staging live): %v", err)
	}
	if stageShip.DryRun || len(stageShip.MergedCRs) != 1 || stageShip.MergedCRs[0] != 201 {
		t.Fatalf("expected live bottom-up merge of #201 only, got %+v", stageShip)
	}
	if stageShip.StoppedAtCR == nil || *stageShip.StoppedAtCR != 202 {
		t.Fatalf("expected stop at ceiling #202, got %v", stageShip.StoppedAtCR)
	}
	if snap201, ok := ghes.PRSnapshot("ling-li2", "ReleaseManager", 201); !ok || !snap201.Merged {
		t.Fatalf("PR #201 should be merged on FakeGHES, got %+v", snap201)
	}
	if snap202, ok := ghes.PRSnapshot("ling-li2", "ReleaseManager", 202); !ok || snap202.BaseBranch != "staging" || snap202.Merged {
		t.Fatalf("PR #202 should be retargeted to staging and unmerged, got %+v", snap202)
	}

	// Verify SHIP-HATS GitLab CF_LEVEL 4 qualification in parallel.
	gl.AddMR("sgts/agency/portal", &GLMR{
		IID:                 401,
		Title:               "chore(sgts): production promotion",
		SourceBranch:        "release/v2",
		TargetBranch:        "main",
		SHA:                 "sha-gl-401",
		Author:              GLUser{ID: 1, Username: "dev-alice", Name: "Alice"},
		DetailedMergeStatus: "mergeable",
		HeadPipeline:        &GLPipeline{ID: 88, SHA: "sha-gl-401", Status: "success"},
	})
	gl.SetApprovals("sgts/agency/portal", 401, GLApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []GLApproverEntry{{Username: "reviewer-bob"}},
	})
	gl.SetMRPipelines("sgts/agency/portal", 401, []GLPipeline{{ID: 88, SHA: "sha-gl-401", Status: "success"}})
	gl.SetPipelineJobs("sgts/agency/portal", 88, DefaultCFLevel4Jobs())
	glCR, err := glAdapter.GetChangeRequest(ctx, glRepo, 401)
	if err != nil {
		t.Fatalf("glAdapter.GetChangeRequest(401): %v", err)
	}
	glDecision := policy.NewEngine().EvaluateStack([]domain.StackEntry{{
		CR: glCR,
		Verdict: &domain.VerificationVerdict{
			ID:            "v-gl-401",
			Repo:          glRepo,
			CRNumber:      401,
			HeadSHA:       "sha-gl-401",
			PatchID:       "patch-gl-401",
			Level:         domain.VerifyLiveUI,
			VerifierActor: "verifier-carol",
			AuthorActor:   "dev-alice",
			Summary:       "CF_LEVEL 4 verified",
			CreatedAt:     time.Now().UTC(),
		},
	}}, domain.PolicyConfig{
		Mode:                       domain.TrustSupervised,
		RequiredCFLevel:            domain.CFLevel4,
		Env:                        domain.EnvProd,
		ProdPolicyLock:             true,
		RequireIndependentVerifier: true,
	}, domain.AndonState{})
	if glDecision.Status != domain.StatusReady || glDecision.ExitCode != 0 {
		t.Fatalf("expected SHIP-HATS CF_LEVEL 4 stack decision READY, got %+v", glDecision)
	}

	// 5. SGTS GitOps gate + StackOps Golden Signals + CAB/IM8 audit bundle + 1-byte tamper detection.
	if _, gErr := sgts.EvaluateGitOpsPromotion(sgts.GitOpsPromotionStatus{
		AppCRNumber:       201,
		AppMerged:         true,
		ManifestRepo:      "sgts/cstack-manifests",
		ManifestCommitSHA: "cstack-sha-201",
		ArgoSyncStatus:    sgts.ArgoSyncOutOfSync,
		ArgoHealthStatus:  sgts.ArgoHealthProgressing,
		TargetNamespace:   "agency-prod",
	}, sgts.GitOpsPromotionExpectation{
		ExpectedCommitSHA:    "cstack-sha-201",
		ExpectedManifestRepo: "sgts/cstack-manifests",
		ExpectedNamespace:    "agency-prod",
	}); !errors.Is(gErr, sgts.ErrGitOpsGateFailed) {
		t.Fatalf("expected ErrGitOpsGateFailed for OutOfSync ArgoCD, got %v", gErr)
	}

	gitopsGate, err := sgts.EvaluateGitOpsPromotion(sgts.GitOpsPromotionStatus{
		AppCRNumber:       201,
		AppMerged:         true,
		ManifestRepo:      "sgts/cstack-manifests",
		ManifestCommitSHA: "cstack-sha-201",
		ArgoSyncStatus:    sgts.ArgoSyncSynced,
		ArgoHealthStatus:  sgts.ArgoHealthHealthy,
		TargetNamespace:   "agency-prod",
	}, sgts.GitOpsPromotionExpectation{
		ExpectedCommitSHA:    "cstack-sha-201",
		ExpectedManifestRepo: "sgts/cstack-manifests",
		ExpectedNamespace:    "agency-prod",
	})
	if err != nil || !gitopsGate.Passed {
		t.Fatalf("EvaluateGitOpsPromotion(pass): %v (%+v)", err, gitopsGate)
	}

	budget := sgts.DefaultGoldenSignalsBudget()
	budget.EndpointURL = webURL + "/healthz"
	stackOpsReport, err := sgts.EvaluateStackOps(ctx, sgts.GoldenSignals{
		P95Ms:          42.5,
		P99Ms:          88.0,
		RequestsPerSec: 120.0,
		ErrorRatePct:   0.05,
		CPUPct:         28.0,
		MemoryPct:      41.0,
	}, budget)
	if err != nil || !stackOpsReport.Passed || stackOpsReport.EndpointStatusCode != http.StatusOK {
		t.Fatalf("EvaluateStackOps: err=%v report=%+v", err, stackOpsReport)
	}

	bundleDir := filepath.Join(tmpDir, "cab-audit-bundle")
	manifest, err := sgts.ExportAuditBundle(ctx, bundleDir, sgts.BundleInput{
		Repo:             ghRepo,
		Store:            st,
		ReviewMatrix:     &revMatrix,
		ValidationReport: &valReport,
		GitOpsGate:       &gitopsGate,
		StackOpsReport:   &stackOpsReport,
		KetchupBriefing:  &ketchup,
		SBOMSLSA: &sgts.SBOMSLSAReceipt{
			Repo:       ghRepo,
			CommitSHA:  "sha-pr201",
			SLSALevel:  "SLSA_BUILD_LEVEL_2",
			SBOMFormat: "CycloneDX-1.5",
			SBOMDigest: "sha256:e2e000",
			Artifacts: []sgts.ReceiptArtifact{
				{Name: "relman", Digest: "sha256:bin000"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExportAuditBundle: %v", err)
	}
	if len(manifest.FileDigests) < 5 {
		t.Fatalf("expected >= 5 manifest digests, got %d", len(manifest.FileDigests))
	}
	if err := sgts.VerifyAuditBundle(bundleDir); err != nil {
		t.Fatalf("VerifyAuditBundle clean bundle failed: %v", err)
	}

	// Flip 1 byte in ketchup-briefing.md and prove VerifyAuditBundle detects tampering.
	tamperTarget := filepath.Join(bundleDir, sgts.FileKetchupBriefing)
	rawBrief, err := os.ReadFile(tamperTarget)
	if err != nil || len(rawBrief) == 0 {
		t.Fatalf("read %s for tamper test: %v", tamperTarget, err)
	}
	rawBrief[0] ^= 0x01
	if err := os.WriteFile(tamperTarget, rawBrief, 0o644); err != nil {
		t.Fatalf("write 1-byte tampered file: %v", err)
	}
	if err := sgts.VerifyAuditBundle(bundleDir); !errors.Is(err, sgts.ErrBundleTampered) {
		t.Fatalf("expected ErrBundleTampered after 1-byte modification, got %v", err)
	}

	// 6. SQLite trace forensics (internal/forensics) + /correct & /eval (internal/evolve).
	forensicsReport, err := forensics.AnalyzeSamples(ctx, []forensics.TraceSample{
		{TimestampMs: 1, Symbol: "policy.EvaluateStack", DurationUs: 1200, AllocBytes: 4096, ThreadID: "g1"},
		{TimestampMs: 2, Symbol: "policy.EvaluateStack", DurationUs: 2400, AllocBytes: 8192, ThreadID: "g1"},
		{TimestampMs: 3, Symbol: "forge.FetchChecks", DurationUs: 9800, AllocBytes: 16384, ThreadID: "g2", IsError: true},
		{TimestampMs: 4, Symbol: "store.AppendDecision", DurationUs: 3100, AllocBytes: 2048, ThreadID: "g1"},
		{TimestampMs: 5, Symbol: "policy.EvaluateStack", DurationUs: 1800, AllocBytes: 4096, ThreadID: "g3"},
	}, 5)
	if err != nil {
		t.Fatalf("forensics.AnalyzeSamples: %v", err)
	}
	if forensicsReport.TotalSamples != 5 || len(forensicsReport.HotFrames) == 0 || forensicsReport.P95Ms <= forensicsReport.P50Ms || forensicsReport.HeapGrowthKB <= 0 {
		t.Fatalf("unexpected forensicsReport: %+v", forensicsReport)
	}

	evalReport, err := evolve.EvaluateAB(evolve.EvalConfig{
		Rubric: evolve.HiddenRubric{
			TaskName: "fix-auth-header-leak",
			Criteria: []evolve.RubricCriterion{
				{Name: "strip-auth", Weight: 1.0, RequiredKeywords: []string{"authorization", "cross-origin"}, RequireEvidence: true},
			},
		},
	}, evolve.CandidateSubmission{
		OriginalID:    "prompt-v1",
		WorkspacePath: "/tmp/candidate-eval-dir",
		Prompt:        "Evaluate candidate and strip Authorization across cross-origin redirects",
		Response:      "Stripped Authorization header on cross-origin redirect with passing unit checks.",
		ClaimedFiles:  []string{"internal/forge/github/client.go"},
		ClaimedChecks: []string{"go test"},
		Transcript: []evolve.ToolCallEvent{
			{Tool: "edit", Target: "internal/forge/github/client.go", ExitCode: 0},
			{Tool: "test", Target: "go test ./internal/forge/github/...", ExitCode: 0},
		},
	}, evolve.CandidateSubmission{
		OriginalID:    "prompt-v0",
		WorkspacePath: "/tmp/baseline-dir",
		Prompt:        "Fix redirect",
		Response:      "Updated redirect handler with passing unit checks.",
		ClaimedChecks: []string{"go test"},
		Transcript: []evolve.ToolCallEvent{
			{Tool: "test", Target: "go test ./internal/forge/github/...", ExitCode: 0},
		},
	})
	if err != nil {
		t.Fatalf("evolve.EvaluateAB: %v", err)
	}
	if !evalReport.LeakageFree || !evalReport.TranscriptPass || evalReport.Winner != evolve.LabelCandidateA {
		t.Fatalf("unexpected /eval report: %+v", evalReport)
	}

	ungroundedEval, err := evolve.EvaluateAB(evolve.EvalConfig{
		Rubric: evolve.HiddenRubric{
			TaskName: "fix-auth-header-leak",
			Criteria: []evolve.RubricCriterion{
				{Name: "strip-auth", Weight: 1.0, RequiredKeywords: []string{"authorization"}, RequireEvidence: true},
			},
		},
	}, evolve.CandidateSubmission{
		OriginalID:    "prompt-v1",
		WorkspacePath: "/tmp/ws-a",
		Prompt:        "Strip Authorization across cross-origin redirects",
		Response:      "Stripped Authorization header on redirect.",
		ClaimedChecks: []string{"go test"},
		Transcript:    []evolve.ToolCallEvent{{Tool: "test", Target: "go test ./...", ExitCode: 0}},
	}, evolve.CandidateSubmission{
		OriginalID:    "prompt-v0-ungrounded",
		WorkspacePath: "/tmp/ws-b",
		Prompt:        "Fix redirect",
		Response:      "Authorization fixed.",
		ClaimedChecks: []string{"go test"},
	})
	if err != nil {
		t.Fatalf("evolve.EvaluateAB(ungrounded): %v", err)
	}
	if ungroundedEval.TranscriptPass || ungroundedEval.Winner != evolve.LabelCandidateA {
		t.Fatalf("expected ungrounded candidate to fail transcript verification, got %+v", ungroundedEval)
	}

	// Seed two recurring auth-header-leak rows in store, then POST /api/evolve.
	for range 2 {
		if err := st.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "harden",
			Decision:  "strip_authorization_redirect",
			Why:       "prevent bearer credential leak across cross-origin redirect",
			Evidence:  "SD-8 redirect regression",
			Result:    "remediated",
		}); err != nil {
			t.Fatalf("AppendDecision(auth-header-leak): %v", err)
		}
	}

	evoResp := httpPostJSON[web.EvolveSnapshot](t, client, webURL+"/api/evolve", map[string]any{
		"existingRules": []domain.RuleEnforcementRow{
			{
				MistakeClass:    "ai-slop-comments",
				Occurrences:     1,
				PyramidLevel:    evolve.PyramidProseRule,
				EnforcementType: "prose-rule",
				TargetFile:      "AGENT.md",
				Status:          evolve.RuleStatusActive,
			},
		},
	})
	if len(evoResp.MistakeClasses) < 2 || len(evoResp.EnforcementRows) < 2 || len(evoResp.DeletableRules) == 0 {
		t.Fatalf("unexpected POST /api/evolve snapshot: %+v", evoResp)
	}

	// Final /api/state verification confirming all v2.0 snapshots are populated live.
	finalSnap := httpGetJSON[web.StateSnapshot](t, client, webURL+"/api/state")
	if finalSnap.LatestReview == nil || finalSnap.LatestValidation == nil || finalSnap.LatestFormal == nil || finalSnap.LatestEvolve == nil {
		t.Fatalf("expected all v2 snapshots populated in /api/state, got review=%v val=%v formal=%v evolve=%v",
			finalSnap.LatestReview != nil, finalSnap.LatestValidation != nil, finalSnap.LatestFormal != nil, finalSnap.LatestEvolve != nil)
	}
	if len(finalSnap.Decisions) == 0 {
		t.Fatal("expected decision ledger entries in final /api/state")
	}
}
