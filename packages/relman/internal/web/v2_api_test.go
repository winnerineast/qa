package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
)

func writeSolidTestPNG(t *testing.T, path string, w, h int, c color.RGBA) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.SetRGBA(x, y, c)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create png %q: %v", path, err)
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		t.Fatalf("encode png %q: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close png %q: %v", path, err)
	}
}

func assertStrictSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder, route string) {
	t.Helper()
	if got := rec.Header().Get("Content-Security-Policy"); got != cspPolicy {
		t.Errorf("%s CSP = %q, want %q", route, got, cspPolicy)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s X-Content-Type-Options = %q, want nosniff", route, got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("%s X-Frame-Options = %q, want DENY", route, got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("%s Referrer-Policy = %q, want no-referrer", route, got)
	}
}

func TestV2DefaultVersionAndConfigCompatibility(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{Store: st})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	recHealth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d", recHealth.Code)
	}
	var health map[string]string
	if err := json.Unmarshal(recHealth.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode healthz: %v", err)
	}
	if health["version"] != "2.0.0-dev" {
		t.Fatalf("default version = %q, want 2.0.0-dev", health["version"])
	}

	recState := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if recState.Code != http.StatusOK {
		t.Fatalf("GET /api/state status = %d", recState.Code)
	}
	var snap StateSnapshot
	if err := json.Unmarshal(recState.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if snap.Version != "2.0.0-dev" {
		t.Fatalf("snapshot version = %q, want 2.0.0-dev", snap.Version)
	}
}

func TestV2ReviewEndpointAndSnapshot(t *testing.T) {
	st := newTestStore(t)
	repo := testRepoRef()
	srv, err := NewServer(Config{
		Version: "2.0.0-test",
		Store:   st,
		Repo:    &repo,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// GET /api/review generates an initial 7-layer matrix when none is cached.
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/review", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/review status = %d: %s", getRec.Code, getRec.Body.String())
	}
	assertStrictSecurityHeaders(t, getRec, "GET /api/review")
	var initialMatrix domain.ReviewMatrix
	if err := json.Unmarshal(getRec.Body.Bytes(), &initialMatrix); err != nil {
		t.Fatalf("decode initial review matrix: %v", err)
	}
	if len(initialMatrix.Layers) != 7 {
		t.Fatalf("expected 7 review layers, got %d", len(initialMatrix.Layers))
	}

	// POST /api/review with slop, MUST_KILL suppression, and auth bot thread.
	payload := map[string]any{
		"target": "ling-li2/ReleaseManager#42",
		"rawDiff": strings.Join([]string{
			"diff --git a/pkg/auth.go b/pkg/auth.go",
			"index 1111111..2222222 100644",
			"--- a/pkg/auth.go",
			"+++ b/pkg/auth.go",
			"@@ -1,3 +1,6 @@",
			" package pkg",
			"+// nolint:errcheck workaround for token check",
			"+func Verify() {",
			"+    _ = validateToken()",
			"+}",
		}, "\n"),
		"threads": []domain.ReviewThread{
			{
				ID:       "bot-th-1",
				Author:   "copilot[bot]",
				IsBot:    true,
				Resolved: false,
				Path:     "pkg/auth.go",
				Line:     4,
				Body:     "Authentication token validation must reject empty bearer headers.",
			},
		},
	}
	rawReq, _ := json.Marshal(payload)
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/api/review", bytes.NewReader(rawReq)))
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /api/review status = %d: %s", postRec.Code, postRec.Body.String())
	}
	assertStrictSecurityHeaders(t, postRec, "POST /api/review")

	var matrix domain.ReviewMatrix
	if err := json.Unmarshal(postRec.Body.Bytes(), &matrix); err != nil {
		t.Fatalf("decode POST /api/review: %v", err)
	}
	if len(matrix.Layers) != 7 {
		t.Fatalf("expected 7 unblended layers, got %d", len(matrix.Layers))
	}
	if matrix.OverallVerdict != domain.LayerFail {
		t.Fatalf("expected FAIL overall verdict on slop/MUST_KILL/auth findings, got %s", matrix.OverallVerdict)
	}
	if matrix.SurvivingTotal == 0 {
		t.Fatal("expected SurvivingTotal > 0")
	}
	if len(matrix.Attention) == 0 {
		t.Fatal("expected non-empty Attention callouts for MUST_KILL and bot auth escalation")
	}

	// Verify LatestReview persisted into /api/state.
	stateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stateRec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var snap StateSnapshot
	if err := json.Unmarshal(stateRec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if snap.LatestReview == nil || snap.LatestReview.ID != matrix.ID {
		t.Fatalf("expected LatestReview id=%q in /api/state, got %+v", matrix.ID, snap.LatestReview)
	}

	// Invalid layer returns 400.
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/review", strings.NewReader(`{"layers":["unknown-layer"]}`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid review layer status = %d, want 400", badRec.Code)
	}

	// PUT /api/review returns 405.
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, httptest.NewRequest(http.MethodPut, "/api/review", nil))
	if putRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /api/review status = %d, want 405", putRec.Code)
	}
}

func TestV2ValidateEndpointAndReportPersistence(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{
		Version: "2.0.0-test",
		Store:   st,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// GET /api/validate runs self-compliance HTTP probes against embedded dashboard.
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/validate", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/validate status = %d: %s", getRec.Code, getRec.Body.String())
	}
	assertStrictSecurityHeaders(t, getRec, "GET /api/validate")
	var selfRep domain.ValidationReport
	if err := json.Unmarshal(getRec.Body.Bytes(), &selfRep); err != nil {
		t.Fatalf("decode self validation report: %v", err)
	}
	if selfRep.OverallVerdict != domain.LayerPass || len(selfRep.Probes) < 3 {
		t.Fatalf("expected passing self HTTP compliance probes, got %+v", selfRep)
	}

	// POST /api/validate running visual-parity + oobee + benchmark probes.
	tmp := t.TempDir()
	basePNG := filepath.Join(tmp, "baseline.png")
	candPNG := filepath.Join(tmp, "candidate.png")
	writeSolidTestPNG(t, basePNG, 8, 8, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	writeSolidTestPNG(t, candPNG, 8, 8, color.RGBA{R: 12, G: 34, B: 56, A: 255})

	valReq := map[string]any{
		"id": "val-probes-1",
		"visualChecks": []map[string]any{
			{
				"name":          "visual-parity",
				"baselinePath":  basePNG,
				"candidatePath": candPNG,
			},
		},
		"oobeeCheck": map[string]any{
			"name":        "oobee",
			"maxModerate": 1,
			"rawJson": map[string]any{
				"mustFix":  0,
				"critical": 0,
				"serious":  0,
				"moderate": 0,
				"minor":    1,
			},
		},
		"benchmarks": []map[string]any{
			{
				"name":                 "benchmark",
				"profilerLimiter":      "sql-scan",
				"productionParity":     true,
				"physicalArithmeticOk": true,
				"baselineSamples":      []float64{20, 21, 19, 20, 22},
				"candidateSamples":     []float64{10, 11, 10, 9, 10},
				"runOrder":             []string{"A", "B", "A", "B", "A", "B", "A", "B", "A", "B"},
				"errorsCount":          0,
				"endToEndImpact":       "p95 reduced by 50%",
				"timedRegionVerified":  true,
			},
		},
	}
	rawValReq, _ := json.Marshal(valReq)
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/api/validate", bytes.NewReader(rawValReq)))
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /api/validate status = %d: %s", postRec.Code, postRec.Body.String())
	}
	var valRep domain.ValidationReport
	if err := json.Unmarshal(postRec.Body.Bytes(), &valRep); err != nil {
		t.Fatalf("decode POST /api/validate: %v", err)
	}
	if valRep.OverallVerdict != domain.LayerPass || len(valRep.Probes) != 3 {
		t.Fatalf("expected 3 passing probes (visual, oobee, benchmark), got %+v", valRep)
	}

	// POST /api/validate with invalid oobee JSON returns 400.
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/validate", strings.NewReader(`{"oobeeCheck":{"rawJson":"not-json"}}`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid oobee JSON status = %d, want 400", badRec.Code)
	}

	// POST /api/validate storing a direct ValidationReport snapshot.
	directRep := domain.ValidationReport{
		ID:             "val-direct-5",
		TargetURL:      "http://127.0.0.1:8787",
		OverallLevel:   domain.VerifyLiveUI,
		OverallVerdict: domain.LayerPass,
		Probes: []domain.ValidationProbeResult{
			{Name: "visual-parity", Kind: "visual-parity", Verdict: domain.LayerPass, Summary: "0 diff pixels"},
			{Name: "benny", Kind: "benny", Verdict: domain.LayerPass, Summary: "2/2 baseline, 2/2 fixed"},
			{Name: "oobee", Kind: "oobee", Verdict: domain.LayerPass, Summary: "0 critical"},
			{Name: "benchmark", Kind: "benchmark", Verdict: domain.LayerPass, Summary: "7/7 vetted"},
			{Name: "http-compliance", Kind: "http-security-headers", Verdict: domain.LayerPass, Summary: "CSP + headers OK"},
		},
	}
	rawDirect, _ := json.Marshal(directRep)
	directRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(directRec, httptest.NewRequest(http.MethodPost, "/api/validate", bytes.NewReader(rawDirect)))
	if directRec.Code != http.StatusOK {
		t.Fatalf("POST direct validation report status = %d: %s", directRec.Code, directRec.Body.String())
	}

	stateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stateRec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var snap StateSnapshot
	if err := json.Unmarshal(stateRec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if snap.LatestValidation == nil || snap.LatestValidation.ID != "val-direct-5" || len(snap.LatestValidation.Probes) != 5 {
		t.Fatalf("expected LatestValidation with 5 probes in /api/state, got %+v", snap.LatestValidation)
	}
}

func TestV2FormalEndpointAllMachinesAndErrors(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{Version: "2.0.0-test", Store: st})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	for _, machine := range []string{formal.MachineReleaseStack, formal.MachineAndonRetry, formal.MachineGitOpsPromotion} {
		reqBody, _ := json.Marshal(map[string]string{
			"machine":       machine,
			"syncCommitSha": "abc1234",
		})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/formal", bytes.NewReader(reqBody)))
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/formal (%s) status = %d: %s", machine, rec.Code, rec.Body.String())
		}
		assertStrictSecurityHeaders(t, rec, "POST /api/formal")

		var resp struct {
			domain.FormalCheckReport
			Mermaid string `json:"mermaid"`
			TLA     string `json:"tla"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode /api/formal (%s): %v", machine, err)
		}
		if resp.MachineName != machine {
			t.Errorf("MachineName = %q, want %q", resp.MachineName, machine)
		}
		if resp.Verdict != domain.LayerPass || !resp.FalsifiabilityOK {
			t.Errorf("%s expected PASS + FalsifiabilityOK=true, got verdict=%s fals=%t", machine, resp.Verdict, resp.FalsifiabilityOK)
		}
		if resp.StatesExplored <= 0 || resp.TransitionsChecked <= 0 || len(resp.Counterexample) == 0 {
			t.Errorf("%s expected states/transitions/counterexample populated, got %+v", machine, resp.FormalCheckReport)
		}
		if !strings.HasPrefix(resp.Mermaid, "stateDiagram-v2") {
			t.Errorf("%s mermaid missing stateDiagram-v2 header: %q", machine, resp.Mermaid)
		}
		if !strings.Contains(resp.TLA, "---- MODULE ") {
			t.Errorf("%s tla missing MODULE header: %q", machine, resp.TLA)
		}
	}

	// GET /api/formal?machine=andon-retry works cleanly.
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/formal?machine=andon-retry", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/formal status = %d: %s", getRec.Code, getRec.Body.String())
	}

	// LatestFormal persisted in /api/state.
	stateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stateRec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var snap StateSnapshot
	if err := json.Unmarshal(stateRec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if snap.LatestFormal == nil || snap.LatestFormal.MachineName != formal.MachineAndonRetry {
		t.Fatalf("expected LatestFormal=andon-retry in /api/state, got %+v", snap.LatestFormal)
	}

	// Unknown machine returns 400.
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/formal", strings.NewReader(`{"machine":"unknown-fsm"}`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("unknown machine status = %d, want 400", badRec.Code)
	}
}

func TestV2KetchupEndpoint(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	repo := testRepoRef()
	parentNum := 10
	forge := &stubForge{
		kind: domain.ForgeGitHub,
		host: "github.ibm.com",
		crs: []domain.ChangeRequest{
			{
				Number:         10,
				Title:          "feat: bottom PR",
				Author:         "dev-alice",
				BaseBranch:     "main",
				HeadBranch:     "feat/bottom",
				HeadSHA:        "sha-10",
				PatchID:        "patch-10",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewApproved,
			},
			{
				Number:         11,
				Title:          "feat: top PR",
				Author:         "dev-alice",
				BaseBranch:     "feat/bottom",
				HeadBranch:     "feat/top",
				HeadSHA:        "sha-11",
				PatchID:        "patch-11",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewApproved,
				ParentNumber:   &parentNum,
			},
		},
	}

	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "v-ketchup-10",
		Repo:          repo,
		CRNumber:      10,
		HeadSHA:       "sha-10",
		PatchID:       "patch-10",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "verifier-bob",
		AuthorActor:   "dev-alice",
		Summary:       "live UI verified",
		EvidencePaths: []string{"artifacts/pr10-proof.png"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict: %v", err)
	}

	srv, err := NewServer(Config{
		Version: "2.0.0-test",
		Store:   st,
		Forge:   forge,
		Repo:    &repo,
		Policy:  policy.NewEngine(),
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			Env:                        domain.EnvProd,
			ProdPolicyLock:             true,
			RequireIndependentVerifier: true,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	if _, err := srv.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/ketchup", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/ketchup status = %d: %s", getRec.Code, getRec.Body.String())
	}
	assertStrictSecurityHeaders(t, getRec, "GET /api/ketchup")

	var briefing domain.KetchupBriefing
	if err := json.Unmarshal(getRec.Body.Bytes(), &briefing); err != nil {
		t.Fatalf("decode ketchup briefing: %v", err)
	}
	if briefing.EffectiveTrust != domain.TrustSupervised {
		t.Errorf("EffectiveTrust = %q, want supervised due to ProdPolicyLock", briefing.EffectiveTrust)
	}
	if briefing.StackStatus != domain.StatusReady {
		t.Errorf("StackStatus = %q, want READY", briefing.StackStatus)
	}
	if len(briefing.VerifiedRunIDs) != 1 || briefing.VerifiedRunIDs[0] != 10 {
		t.Errorf("VerifiedRunIDs = %v, want [10]", briefing.VerifiedRunIDs)
	}
	if briefing.CeilingCRNumber == nil || *briefing.CeilingCRNumber != 11 {
		t.Errorf("CeilingCRNumber = %v, want 11", briefing.CeilingCRNumber)
	}
	if !strings.Contains(briefing.MermaidFlow, "flowchart TD") {
		t.Errorf("MermaidFlow missing flowchart TD: %q", briefing.MermaidFlow)
	}
	if !strings.Contains(briefing.Markdown, "/ketchup Human Sign-Off Briefing") {
		t.Errorf("Markdown missing briefing header")
	}
	if len(briefing.PendingDecisions) != 2 {
		t.Errorf("PendingDecisions len = %d, want 2", len(briefing.PendingDecisions))
	}

	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/api/ketchup", strings.NewReader("{}")))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/ketchup status = %d, want 405", postRec.Code)
	}
}

func TestV2EvolveEndpointAndSSEBroadcast(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()

	// Seed recurring SoD violations in decisions store.
	for i := range 2 {
		if err := st.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: now.Add(time.Duration(i) * time.Second),
			Phase:     "review",
			Decision:  "sod_self_approval_blocked",
			Why:       "author attempted self-approve on protected branch",
			Evidence:  "verifier == author",
			Result:    "blocked",
		}); err != nil {
			t.Fatalf("AppendDecision: %v", err)
		}
	}

	srv, err := NewServer(Config{
		Version:           "2.0.0-test",
		Store:             st,
		KeepaliveInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer func() {
		ts.CloseClientConnections()
		ts.Close()
	}()

	sseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events", nil)
	sseResp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("connect /api/events: %v", err)
	}
	defer sseResp.Body.Close()

	frames := make(chan string, 16)
	go func() {
		br := bufio.NewReader(sseResp.Body)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(line, "data:") {
				frames <- strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
	}()

	// Drain initial SSE state event.
	select {
	case <-frames:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial SSE frame")
	}

	// Run POST /api/review with two AI slop comments so /correct mines ai-slop-comments too.
	revBody := `{
		"rawDiff": "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,1 +1,5 @@\n package a\n+// nolint workaround\n+func F() {}\n+// nolint legacy workaround\n+func G() {}\n"
	}`
	revResp, err := ts.Client().Post(ts.URL+"/api/review", "application/json", strings.NewReader(revBody))
	if err != nil {
		t.Fatalf("POST /api/review: %v", err)
	}
	_, _ = io.Copy(io.Discard, revResp.Body)
	_ = revResp.Body.Close()

	// Run POST /api/evolve with an existing prose rule that becomes deletable.
	evoReqBody := `{
		"existingRules": [
			{
				"mistakeClass": "ai-slop-comments",
				"occurrences": 1,
				"pyramidLevel": "4. Prose Rule",
				"enforcementType": "prose-rule",
				"targetFile": "AGENT.md",
				"status": "active"
			}
		]
	}`
	evoResp, err := ts.Client().Post(ts.URL+"/api/evolve", "application/json", strings.NewReader(evoReqBody))
	if err != nil {
		t.Fatalf("POST /api/evolve: %v", err)
	}
	defer evoResp.Body.Close()
	if evoResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/evolve status = %d", evoResp.StatusCode)
	}

	var evo EvolveSnapshot
	if err := json.NewDecoder(evoResp.Body).Decode(&evo); err != nil {
		t.Fatalf("decode evolve response: %v", err)
	}
	if len(evo.MistakeClasses) < 2 {
		t.Fatalf("expected >= 2 mined mistake classes (sod-self-approval + ai-slop-comments), got %+v", evo.MistakeClasses)
	}
	if len(evo.EnforcementRows) < 2 {
		t.Fatalf("expected >= 2 enforcement rows, got %+v", evo.EnforcementRows)
	}
	if len(evo.DeletableRules) == 0 || evo.DeletableRules[0].MistakeClass != "ai-slop-comments" {
		t.Fatalf("expected ai-slop-comments marked deletable, got %+v", evo.DeletableRules)
	}

	// Confirm SSE broadcasted LatestEvolve in state update.
	deadline := time.After(2 * time.Second)
	sawEvolveSSE := false
	for !sawEvolveSSE {
		select {
		case data := <-frames:
			var ev struct {
				Payload StateSnapshot `json:"payload"`
			}
			if err := json.Unmarshal([]byte(data), &ev); err == nil && ev.Payload.LatestEvolve != nil {
				if len(ev.Payload.LatestEvolve.MistakeClasses) >= 2 {
					sawEvolveSSE = true
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE broadcast with LatestEvolve")
		}
	}

	// Confirm GET /api/evolve returns cached snapshot.
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/evolve", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/evolve status = %d", getRec.Code)
	}
}

func TestV2CSRFAndBodyLimitGuards(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{Version: "2.0.0-test", Store: st})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	for _, endpoint := range []string{"/api/review", "/api/validate", "/api/formal", "/api/evolve"} {
		evilReq := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{}`))
		evilReq.Host = "127.0.0.1:8787"
		evilReq.Header.Set("Origin", "https://attacker.example")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, evilReq)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s cross-origin status = %d, want 403", endpoint, rec.Code)
		}
		assertStrictSecurityHeaders(t, rec, "POST "+endpoint)

		tooBig := bytes.Repeat([]byte("a"), (1<<20)+128)
		bigReq := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(tooBig))
		bigRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(bigRec, bigReq)
		if bigRec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("POST %s oversized status = %d, want 413", endpoint, bigRec.Code)
		}
	}
}

func TestStaticAssetsDOMHygieneAndV2Controls(t *testing.T) {
	htmlBytes, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("read static/index.html: %v", err)
	}
	cssBytes, err := staticFS.ReadFile("static/styles.css")
	if err != nil {
		t.Fatalf("read static/styles.css: %v", err)
	}
	jsBytes, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read static/app.js: %v", err)
	}

	html := string(htmlBytes)
	css := string(cssBytes)
	js := string(jsBytes)

	// Zero CJK runes in any static asset.
	for name, content := range map[string]string{
		"index.html": html,
		"styles.css": css,
		"app.js":     js,
	} {
		for _, r := range content {
			if unicode.Is(unicode.Han, r) {
				t.Fatalf("%s contains prohibited CJK character %q", name, r)
			}
		}
	}

	// Zero dangerous JS sinks or inline handlers or external CDNs.
	for _, badSink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if strings.Contains(js, badSink) {
			t.Errorf("app.js contains prohibited DOM/eval sink %q", badSink)
		}
	}
	inlineEventRe := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	if m := inlineEventRe.FindString(html); m != "" {
		t.Errorf("index.html contains prohibited inline event handler %q", m)
	}
	for _, asset := range []struct {
		name string
		body string
	}{
		{"index.html", html},
		{"styles.css", css},
		{"app.js", strings.ReplaceAll(js, "http://www.w3.org/2000/svg", "")},
	} {
		for _, cdnPattern := range []string{"https://", "http://", "//cdn"} {
			if strings.Contains(asset.body, cdnPattern) {
				t.Errorf("%s must be air-gapped with zero external URLs (%q found)", asset.name, cdnPattern)
			}
		}
	}

	// Required [hidden] rule intact in styles.css.
	if !strings.Contains(css, "[hidden]") || !strings.Contains(css, "display: none !important") {
		t.Error("styles.css missing required [hidden] { display: none !important; } rule")
	}

	// Required v0.1 IDs + v2 tabbed controls intact in index.html.
	requiredIDs := []string{
		"version-badge", "sse-indicator", "operator-actor", "refresh-btn",
		"open-verdict-btn", "andon-trigger", "andon-dialog", "verdict-dialog",
		"queue-tbody", "decisions-tbody", "sr-announcer",
		"dashboard-tablist", "tab-queue", "tab-review", "tab-validate", "tab-formal",
		"panel-queue", "panel-review", "panel-validate", "panel-formal",
		"quick-local-scan-btn", "review-repo-root-input", "review-exclude-input", "scan-local-btn", "run-review-btn", "review-tbody",
		"run-validate-btn", "validate-tbody", "load-ketchup-btn", "ketchup-mermaid",
		"formal-machine-select", "run-formal-btn", "formal-falsifiability-badge", "formal-mermaid", "formal-tla",
		"run-evolve-btn", "evolve-tbody",
	}
	for _, id := range requiredIDs {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("index.html missing required element id=%q", id)
		}
	}
}

func TestReviewEndpointExcludeDirsAndSkipWalkDirs(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{Version: "2.0.0-test", Store: st})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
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
	writeRepoFile("pkg/clean_test.go", "package pkg\n\nimport \"testing\"\n\n// TestReady verifies Ready returns ok.\nfunc TestReady(t *testing.T) {\n\tif Ready() != \"ok\" {\n\t\tt.Fatal(\"unexpected\")\n\t}\n}\n")
	slopGo := "package bad\nimport \"fmt\"\n// TODO: remove\nfunc Bad() { fmt.Println(\"slop\") }\n"
	writeRepoFile(".venv-tools/bad.go", slopGo)
	writeRepoFile("third_party/bad.go", slopGo)
	writeRepoFile("pkg.egg-info/bad.go", slopGo)
	writeRepoFile("custom_gen/bad.go", slopGo)

	payload, err := json.Marshal(map[string]any{
		"repoRoot":    repoDir,
		"excludeDirs": []string{"custom_gen"},
		"layers":      []string{string(domain.LayerDeslop), string(domain.LayerCommentSicko)},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/review", bytes.NewReader(payload))
	req.Host = "127.0.0.1:8787"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/review status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var matrix domain.ReviewMatrix
	if err := json.Unmarshal(rec.Body.Bytes(), &matrix); err != nil {
		t.Fatalf("decode ReviewMatrix: %v", err)
	}
	if matrix.SurvivingTotal != 0 || matrix.OverallVerdict != domain.LayerPass {
		t.Fatalf("expected 0 findings and PASS when default skip + excludeDirs skip dirs, got %+v", matrix)
	}
}

func TestReviewEndpointScanLocalChanges(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary required")
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	repoDir := t.TempDir()
	runGit(repoDir, "init", "-b", "main")
	runGit(repoDir, "config", "user.name", "Test User")
	runGit(repoDir, "config", "user.email", "test@example.com")

	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	writeFile("pkg/clean.go", "package pkg\n\n// Ready returns ok.\nfunc Ready() string { return \"ok\" }\n")
	runGit(repoDir, "add", ".")
	runGit(repoDir, "commit", "-m", "initial clean commit")
	headSHA := runGit(repoDir, "rev-parse", "HEAD")

	st := newTestStore(t)
	srv, err := NewServer(Config{
		Version:            "2.0.0-test",
		Store:              st,
		DefaultRepoRoot:    repoDir,
		DefaultExcludeDirs: []string{"custom_gen"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Clean repository scan must return clean PASS without falling back to defaultReviewSampleDiff.
	cleanPayload, _ := json.Marshal(map[string]any{
		"scanLocalChanges": true,
	})
	reqClean := httptest.NewRequest(http.MethodPost, "/api/review", bytes.NewReader(cleanPayload))
	reqClean.Host = "127.0.0.1:8787"
	recClean := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recClean, reqClean)
	if recClean.Code != http.StatusOK {
		t.Fatalf("clean scan status = %d: %s", recClean.Code, recClean.Body.String())
	}
	var cleanMatrix domain.ReviewMatrix
	if err := json.Unmarshal(recClean.Body.Bytes(), &cleanMatrix); err != nil {
		t.Fatalf("decode clean matrix: %v", err)
	}
	if cleanMatrix.OverallVerdict != domain.LayerPass || cleanMatrix.SurvivingTotal != 0 {
		t.Fatalf("expected clean PASS with 0 findings, got %+v", cleanMatrix)
	}
	if len(cleanMatrix.Layers) != 7 || !strings.Contains(cleanMatrix.Layers[0].Summary, "clean:") {
		t.Fatalf("expected 7 clean layer rows, got %+v", cleanMatrix.Layers)
	}
	if cleanMatrix.HeadSHA != headSHA {
		t.Fatalf("clean HeadSHA = %q, want %q", cleanMatrix.HeadSHA, headSHA)
	}

	// Add local uncommitted findings in tracked code + ignored dirs.
	slopGo := "package bad\nimport \"fmt\"\n// TODO: remove\nfunc Bad() { fmt.Println(\"slop\") }\n"
	writeFile("pkg/work.go", slopGo)
	writeFile(".venv-tools/ignored.go", slopGo)
	writeFile("custom_gen/ignored.go", slopGo)

	dirtyPayload, _ := json.Marshal(map[string]any{
		"scanLocalChanges": true,
		"layers":           []string{string(domain.LayerDeslop), string(domain.LayerCommentSicko)},
	})
	reqDirty := httptest.NewRequest(http.MethodPost, "/api/review", bytes.NewReader(dirtyPayload))
	reqDirty.Host = "127.0.0.1:8787"
	recDirty := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDirty, reqDirty)
	if recDirty.Code != http.StatusOK {
		t.Fatalf("dirty scan status = %d: %s", recDirty.Code, recDirty.Body.String())
	}
	var dirtyMatrix domain.ReviewMatrix
	if err := json.Unmarshal(recDirty.Body.Bytes(), &dirtyMatrix); err != nil {
		t.Fatalf("decode dirty matrix: %v", err)
	}
	if dirtyMatrix.SurvivingTotal == 0 {
		t.Fatalf("expected findings in pkg/work.go, got %+v", dirtyMatrix)
	}
	for _, layer := range dirtyMatrix.Layers {
		for _, f := range layer.Findings {
			if strings.Contains(f.File, ".venv-tools") || strings.Contains(f.File, "custom_gen") {
				t.Fatalf("excluded directory leaked into scan findings: %+v", f)
			}
			if !strings.Contains(f.File, "work.go") {
				t.Fatalf("unexpected finding file %q; expected pkg/work.go only", f.File)
			}
		}
	}
}
