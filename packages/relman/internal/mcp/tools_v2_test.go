package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/sgts"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

func TestDefaultServerVersionIsV2(t *testing.T) {
	srv := NewServer(Dependencies{})
	var out bytes.Buffer
	req := `{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n"
	if err := srv.ServeStdio(context.Background(), strings.NewReader(req), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	rawRes, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var initRes InitializeResult
	if err := json.Unmarshal(rawRes, &initRes); err != nil {
		t.Fatalf("decode InitializeResult: %v", err)
	}
	if initRes.ServerInfo.Version != "2.0.0" {
		t.Fatalf("default ServerVersion = %q, want 2.0.0", initRes.ServerInfo.Version)
	}
}

func TestV2ReviewAndValidateTools(t *testing.T) {
	srv, _, _, _, _ := testFixture()

	t.Run("run review over diff with slop and must-kill comment", func(t *testing.T) {
		diff := strings.Join([]string{
			"diff --git a/pkg/service.go b/pkg/service.go",
			"--- a/pkg/service.go",
			"+++ b/pkg/service.go",
			"@@ -1,2 +1,6 @@",
			"+// IMPORTANT: do not remove this workaround",
			"+// increment counter",
			"+func run(v interface{}) {",
			"+\t_ = riskyCall()",
			"+}",
		}, "\n")
		revRes := callToolStdio(t, srv, 1, "relman_run_review", map[string]any{
			"target":  "org/app#42",
			"headSha": "deadbeef",
			"rawDiff": diff,
			"layers":  []string{"deslop", "comment-sicko", "structured-review"},
		})
		if revRes.IsError {
			t.Fatalf("relman_run_review failed: %s", revRes.Content[0].Text)
		}
		var matrix domain.ReviewMatrix
		if err := json.Unmarshal([]byte(revRes.Content[0].Text), &matrix); err != nil {
			t.Fatalf("decode ReviewMatrix: %v", err)
		}
		if matrix.OverallVerdict != domain.LayerFail || matrix.SurvivingTotal == 0 || len(matrix.Layers) != 3 {
			t.Fatalf("unexpected ReviewMatrix: %+v", matrix)
		}
		if len(matrix.Attention) == 0 {
			t.Fatalf("expected MUST_KILL attention item in ReviewMatrix")
		}

		emptyRev := callToolStdio(t, srv, 2, "relman_run_review", map[string]any{})
		if !emptyRev.IsError {
			t.Fatalf("expected error on empty relman_run_review args")
		}
	})

	t.Run("validate app probes and sealed png parity", func(t *testing.T) {
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{"status":"healthy"}`)); err != nil {
				t.Errorf("write HTTP probe body: %v", err)
			}
		}))
		defer httpSrv.Close()

		tmpDir := t.TempDir()
		basePNG := filepath.Join(tmpDir, "base.png")
		candPNG := filepath.Join(tmpDir, "cand.png")
		writeSolidPNG(t, basePNG, color.RGBA{R: 16, G: 64, B: 128, A: 255})
		writeSolidPNG(t, candPNG, color.RGBA{R: 16, G: 64, B: 128, A: 255})

		sha, err := validate.SealBaseline(basePNG)
		if err != nil {
			t.Fatalf("SealBaseline: %v", err)
		}

		valRes := callToolStdio(t, srv, 3, "relman_validate_app", map[string]any{
			"targetUrl":      httpSrv.URL,
			"oobeeJson":      map[string]any{"summary": map[string]int{"mustFix": 0, "critical": 0, "serious": 0, "moderate": 0, "minor": 0}},
			"baselinePath":   basePNG,
			"candidatePath":  candPNG,
			"baselineSha256": sha,
			"benchmark": map[string]any{
				"name":                 "api-latency",
				"profilerLimiter":      "cpu: json marshal",
				"productionParity":     true,
				"physicalArithmeticOk": true,
				"baselineSamples":      []float64{100, 102, 101, 103, 99},
				"candidateSamples":     []float64{60, 61, 59, 62, 60},
				"runOrder":             []string{"A", "B", "A", "B", "A", "B", "A", "B", "A", "B"},
				"errorsCount":          0,
				"endToEndImpact":       "p95 checkout latency reduced 40%",
				"timedRegionVerified":  true,
			},
		})
		if valRes.IsError {
			t.Fatalf("relman_validate_app failed: %s", valRes.Content[0].Text)
		}
		var valRep domain.ValidationReport
		if err := json.Unmarshal([]byte(valRes.Content[0].Text), &valRep); err != nil {
			t.Fatalf("decode ValidationReport: %v", err)
		}
		if valRep.OverallVerdict != domain.LayerPass || valRep.OverallLevel != domain.VerifyLiveUI || len(valRep.Probes) != 4 {
			t.Fatalf("unexpected ValidationReport: %+v", valRep)
		}

		sealOnly := callToolStdio(t, srv, 4, "relman_validate_app", map[string]any{
			"baselinePath":   basePNG,
			"baselineSha256": sha,
		})
		if sealOnly.IsError {
			t.Fatalf("seal-only validate_app failed: %s", sealOnly.Content[0].Text)
		}
	})
}

type statefulShipForge struct {
	mu      sync.Mutex
	kind    domain.ForgeKind
	host    string
	crs     map[int]domain.ChangeRequest
	order   []int
	merges  []int
	reloads int
}

func (f *statefulShipForge) Kind() domain.ForgeKind { return f.kind }
func (f *statefulShipForge) Host() string           { return f.host }

func (f *statefulShipForge) GetChangeRequest(_ context.Context, _ domain.RepoRef, number int) (domain.ChangeRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	cr, ok := f.crs[number]
	if !ok {
		return domain.ChangeRequest{}, fmt.Errorf("CR #%d not found", number)
	}
	return cr, nil
}

func (f *statefulShipForge) ListOpenChangeRequests(_ context.Context, _ domain.RepoRef) ([]domain.ChangeRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.ChangeRequest
	for _, n := range f.order {
		if cr, ok := f.crs[n]; ok && cr.State == domain.CROpen {
			out = append(out, cr)
		}
	}
	return out, nil
}

func (f *statefulShipForge) PostComment(context.Context, domain.RepoRef, int, string) error {
	return nil
}
func (f *statefulShipForge) ReplyToThread(context.Context, domain.RepoRef, int, string, string) error {
	return nil
}
func (f *statefulShipForge) ResolveThread(context.Context, domain.RepoRef, int, string) error {
	return nil
}

func (f *statefulShipForge) MergeChangeRequest(_ context.Context, _ domain.RepoRef, number int, opts domain.MergeOptions) (domain.MergeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cr, ok := f.crs[number]
	if !ok {
		return domain.MergeResult{}, fmt.Errorf("CR #%d not found", number)
	}
	if opts.ExpectedSHA != "" && opts.ExpectedSHA != cr.HeadSHA {
		return domain.MergeResult{}, fmt.Errorf("sha mismatch")
	}
	now := time.Now().UTC()
	cr.State = domain.CRMerged
	cr.MergedAt = &now
	f.crs[number] = cr
	f.merges = append(f.merges, number)
	return domain.MergeResult{
		Merged:   true,
		MergeSHA: fmt.Sprintf("merged-%d", number),
		MergedAt: &now,
	}, nil
}

func (f *statefulShipForge) RetargetBase(_ context.Context, _ domain.RepoRef, number int, newBase string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cr, ok := f.crs[number]
	if !ok {
		return fmt.Errorf("CR #%d not found", number)
	}
	cr.BaseBranch = newBase
	f.crs[number] = cr
	return nil
}

func (f *statefulShipForge) mergedList() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.merges)
}

func TestShipStackProdPolicyLockNonBypassableAndLiveExecution(t *testing.T) {
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}

	makeCR := func(num int, base, head string, parent *int) domain.ChangeRequest {
		return domain.ChangeRequest{
			Number:         num,
			Title:          fmt.Sprintf("feat: step %d", num),
			URL:            fmt.Sprintf("https://github.ibm.com/ling-li2/ReleaseManager/pull/%d", num),
			Author:         "alice",
			BaseBranch:     base,
			HeadBranch:     head,
			HeadSHA:        fmt.Sprintf("sha-%d", num),
			PatchID:        fmt.Sprintf("patch-%d", num),
			State:          domain.CROpen,
			Mergeability:   domain.Mergeable,
			ReviewDecision: domain.ReviewApproved,
			Approvals: domain.ApprovalState{
				RequiredCount: 1,
				ApprovedBy:    []string{"reviewer-bob"},
			},
			Checks: []domain.PipelineCheck{
				{Name: "unit", Category: domain.CategoryCI, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "sast", Category: domain.CategorySAST, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "iac", Category: domain.CategoryIaCSAST, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "sca", Category: domain.CategorySCA, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "secret", Category: domain.CategorySecretDetection, Conclusion: domain.CheckSuccess, Required: true},
			},
			ParentNumber: parent,
			UpdatedAt:    time.Now().UTC(),
		}
	}

	setupShipServer := func(baseBranch string, env domain.EnvTier, prodLock bool) (*Server, *mockStore, *statefulShipForge) {
		st := &mockStore{trustMode: domain.TrustAuto}
		p10 := 10
		p11 := 11
		cr10 := makeCR(10, baseBranch, "feat/step-10", nil)
		cr11 := makeCR(11, "feat/step-10", "feat/step-11", &p10)
		cr12 := makeCR(12, "feat/step-11", "feat/step-12", &p11)

		for _, num := range []int{10, 11} {
			if err := st.SaveVerdict(context.Background(), domain.VerificationVerdict{
				ID:            fmt.Sprintf("v-%d", num),
				Repo:          repo,
				CRNumber:      num,
				HeadSHA:       fmt.Sprintf("sha-%d", num),
				PatchID:       fmt.Sprintf("patch-%d", num),
				Level:         domain.VerifyUnitTest,
				VerifierActor: "verifier-carol",
				AuthorActor:   "alice",
				Summary:       "verified",
				EvidencePaths: []string{fmt.Sprintf("artifacts/cr-%d.log", num)},
				CreatedAt:     time.Now().UTC(),
			}); err != nil {
				t.Fatalf("SaveVerdict(%d): %v", num, err)
			}
		}

		forge := &statefulShipForge{
			kind:  domain.ForgeGitHub,
			host:  repo.Host,
			order: []int{10, 11, 12},
			crs:   map[int]domain.ChangeRequest{10: cr10, 11: cr11, 12: cr12},
		}

		srv := NewServer(Dependencies{
			Store: st,
			ResolveForge: func(domain.RepoRef) (domain.ForgeAdapter, error) {
				return forge, nil
			},
			Policy: policy.NewEngine(),
			DefaultPolicy: domain.PolicyConfig{
				Mode:                       domain.TrustAuto,
				RequiredCFLevel:            domain.CFLevel1,
				Env:                        env,
				ProdPolicyLock:             prodLock,
				RequireIndependentVerifier: true,
			},
			DashboardBaseURL: "http://127.0.0.1:8787",
		})
		return srv, st, forge
	}

	t.Run("reject explicit prodPolicyLock disable", func(t *testing.T) {
		srvProd, _, forgeProd := setupShipServer("main", domain.EnvStaging, true)
		denyBypass := callToolStdio(t, srvProd, 1, "relman_ship_stack", map[string]any{
			"repo":           repo,
			"live":           true,
			"prodPolicyLock": false,
		})
		if !denyBypass.IsError || !strings.Contains(denyBypass.Content[0].Text, "ProdPolicyLock") {
			t.Fatalf("expected ProdPolicyLock bypass rejection, got %+v", denyBypass)
		}
		if len(forgeProd.mergedList()) != 0 {
			t.Fatalf("expected zero merges on rejected bypass, got %v", forgeProd.mergedList())
		}
	})

	t.Run("main branch forces dry run even with live true", func(t *testing.T) {
		srvProd, _, forgeProd := setupShipServer("main", domain.EnvStaging, true)
		mainDry := callToolStdio(t, srvProd, 2, "relman_ship_stack", map[string]any{
			"repo": repo,
			"live": true,
		})
		if mainDry.IsError {
			t.Fatalf("relman_ship_stack on main unexpected error: %s", mainDry.Content[0].Text)
		}
		var mainRep domain.ShipReport
		if err := json.Unmarshal([]byte(mainDry.Content[0].Text), &mainRep); err != nil {
			t.Fatalf("decode main ShipReport: %v", err)
		}
		if !mainRep.DryRun || mainRep.EffectiveTrust != domain.TrustSupervised || len(mainRep.MergedCRs) != 0 {
			t.Fatalf("ProdPolicyLock failed on main: %+v", mainRep)
		}
		if len(forgeProd.mergedList()) != 0 {
			t.Fatalf("expected zero forge merges on main, got %v", forgeProd.mergedList())
		}
	})

	t.Run("prod env forces dry run even when default ProdPolicyLock false", func(t *testing.T) {
		srvEnvProd, _, forgeEnvProd := setupShipServer("feat/integration", domain.EnvProd, false)
		envProdDry := callToolStdio(t, srvEnvProd, 3, "relman_ship_stack", map[string]any{
			"repo": repo,
			"live": true,
		})
		if envProdDry.IsError {
			t.Fatalf("relman_ship_stack env=prod unexpected error: %s", envProdDry.Content[0].Text)
		}
		var envProdRep domain.ShipReport
		if err := json.Unmarshal([]byte(envProdDry.Content[0].Text), &envProdRep); err != nil {
			t.Fatalf("decode envProd ShipReport: %v", err)
		}
		if !envProdRep.DryRun || envProdRep.EffectiveTrust != domain.TrustSupervised || len(forgeEnvProd.mergedList()) != 0 {
			t.Fatalf("ProdPolicyLock failed on env=prod: %+v", envProdRep)
		}
	})

	t.Run("default dry run, ketchup briefing, and live dev execution up to ceiling", func(t *testing.T) {
		srvDev, _, forgeDev := setupShipServer("feat/integration", domain.EnvDev, true)
		devDefaultDry := callToolStdio(t, srvDev, 4, "relman_ship_stack", map[string]any{
			"repo": repo,
		})
		if devDefaultDry.IsError {
			t.Fatalf("relman_ship_stack default dry-run failed: %s", devDefaultDry.Content[0].Text)
		}
		var devDryRep domain.ShipReport
		if err := json.Unmarshal([]byte(devDefaultDry.Content[0].Text), &devDryRep); err != nil {
			t.Fatalf("decode dry ShipReport: %v", err)
		}
		if !devDryRep.DryRun || len(forgeDev.mergedList()) != 0 {
			t.Fatalf("expected dry-run by default when live omitted: %+v", devDryRep)
		}

		kRes := callToolStdio(t, srvDev, 5, "relman_ketchup_briefing", map[string]any{
			"repo": repo,
		})
		if kRes.IsError {
			t.Fatalf("relman_ketchup_briefing failed: %s", kRes.Content[0].Text)
		}
		var briefing domain.KetchupBriefing
		if err := json.Unmarshal([]byte(kRes.Content[0].Text), &briefing); err != nil {
			t.Fatalf("decode KetchupBriefing: %v", err)
		}
		if briefing.CeilingCRNumber == nil || *briefing.CeilingCRNumber != 12 || !strings.Contains(briefing.MermaidFlow, "flowchart TD") {
			t.Fatalf("unexpected KetchupBriefing: %+v", briefing)
		}

		liveRes := callToolStdio(t, srvDev, 6, "relman_ship_stack", map[string]any{
			"repo": repo,
			"live": true,
		})
		if liveRes.IsError {
			t.Fatalf("live relman_ship_stack failed: %s", liveRes.Content[0].Text)
		}
		var liveRep domain.ShipReport
		if err := json.Unmarshal([]byte(liveRes.Content[0].Text), &liveRep); err != nil {
			t.Fatalf("decode live ShipReport: %v", err)
		}
		if liveRep.DryRun || !slices.Equal(liveRep.MergedCRs, []int{10, 11}) {
			t.Fatalf("expected live merge of [10 11], got %+v", liveRep)
		}
		if liveRep.StoppedAtCR == nil || *liveRep.StoppedAtCR != 12 {
			t.Fatalf("expected stop at ceiling CR #12, got %+v", liveRep.StoppedAtCR)
		}
		if !slices.Equal(forgeDev.mergedList(), []int{10, 11}) {
			t.Fatalf("forge merges = %v, want [10 11]", forgeDev.mergedList())
		}
	})
}

func TestV2ExportBundleFormalAndCorrectTools(t *testing.T) {
	srv, st, _, _, repo := testFixture()
	now := time.Now().UTC()

	for _, d := range []domain.DecisionRow{
		{
			Timestamp: now,
			Phase:     "wave-fix",
			Decision:  "Harden hook shell parser quoting",
			Why:       "Remediate PowerShell hook parser finding",
			Evidence:  "cmd/relman/hook.go",
			Result:    "remediated",
		},
		{
			Timestamp: now.Add(time.Second),
			Phase:     "wave-fix",
			Decision:  "Guard hook wrapper slice bounds in pwsh",
			Why:       "Remediate shell wrapper panic finding",
			Evidence:  "cmd/relman/hook.go",
			Result:    "remediated",
		},
	} {
		if err := st.AppendDecision(context.Background(), d); err != nil {
			t.Fatalf("AppendDecision: %v", err)
		}
	}

	t.Run("export tamper-evident audit bundle", func(t *testing.T) {
		bundleDir := filepath.Join(t.TempDir(), "audit-bundle")
		expRes := callToolStdio(t, srv, 1, "relman_export_bundle", map[string]any{
			"repo":   repo,
			"outDir": bundleDir,
		})
		if expRes.IsError {
			t.Fatalf("relman_export_bundle failed: %s", expRes.Content[0].Text)
		}
		var expOut exportBundleOutput
		if err := json.Unmarshal([]byte(expRes.Content[0].Text), &expOut); err != nil {
			t.Fatalf("decode exportBundleOutput: %v", err)
		}
		if !expOut.Verified || len(expOut.FileDigests) != 5 {
			t.Fatalf("unexpected exportBundleOutput: %+v", expOut)
		}
		if err := sgts.VerifyAuditBundle(bundleDir); err != nil {
			t.Fatalf("VerifyAuditBundle failed: %v", err)
		}
	})

	t.Run("formal check across all statechart machines", func(t *testing.T) {
		for _, machine := range []string{formal.MachineReleaseStack, formal.MachineAndonRetry, formal.MachineGitOpsPromotion} {
			fRes := callToolStdio(t, srv, 2, "relman_formal_check", map[string]any{
				"machine":              machine,
				"syncCommitSha":        "abc1234",
				"replayCounterexample": machine == formal.MachineReleaseStack,
			})
			if fRes.IsError {
				t.Fatalf("relman_formal_check(%s) failed: %s", machine, fRes.Content[0].Text)
			}
			var out formalCheckOutput
			if err := json.Unmarshal([]byte(fRes.Content[0].Text), &out); err != nil {
				t.Fatalf("decode formalCheckOutput(%s): %v", machine, err)
			}
			if out.Verdict != domain.LayerPass || !out.FalsifiabilityOK {
				t.Fatalf("formal check %s failed: %+v", machine, out)
			}
			if !strings.Contains(out.MermaidDiagram, "stateDiagram-v2") || !strings.Contains(out.TLASpec, "MODULE") {
				t.Errorf("formal check %s missing Mermaid or TLA+: %+v", machine, out)
			}
			if machine == formal.MachineReleaseStack && (out.Replay == nil || !out.Replay.Rejected) {
				t.Errorf("expected release-stack counterexample replay rejected=true, got %+v", out.Replay)
			}
		}

		minRes := callToolStdio(t, srv, 3, "relman_formal_check", map[string]any{
			"machine":        formal.MachineAndonRetry,
			"includeMermaid": false,
			"includeTla":     false,
		})
		if minRes.IsError {
			t.Fatalf("relman_formal_check minimal failed: %s", minRes.Content[0].Text)
		}
		var minOut domain.FormalCheckReport
		if err := json.Unmarshal([]byte(minRes.Content[0].Text), &minOut); err != nil {
			t.Fatalf("decode minimal FormalCheckReport: %v", err)
		}
		if minOut.MermaidDiagram != "" || minOut.TLASpec != "" {
			t.Errorf("expected Mermaid and TLA+ omitted when false, got mermaid=%q tla=%q", minOut.MermaidDiagram, minOut.TLASpec)
		}
	})

	t.Run("correct mine extracts recurring classes and deletable prose rules", func(t *testing.T) {
		corrRes := callToolStdio(t, srv, 4, "relman_correct_mine", map[string]any{
			"findings": []domain.ReviewFinding{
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
					Layer:    domain.LayerAuditTrail,
					Severity: "high",
					File:     "internal/domain/policy.go",
					Summary:  "SoD check missing on verifierActor",
					Proven:   true,
				},
			},
		})
		if corrRes.IsError {
			t.Fatalf("relman_correct_mine failed: %s", corrRes.Content[0].Text)
		}
		var corrOut correctMineOutput
		if err := json.Unmarshal([]byte(corrRes.Content[0].Text), &corrOut); err != nil {
			t.Fatalf("decode correctMineOutput: %v", err)
		}
		if !slices.Contains(corrOut.MistakeClasses, "hook-command-parsing") || !slices.Contains(corrOut.MistakeClasses, "sod-self-approval") {
			t.Fatalf("expected mined classes hook-command-parsing & sod-self-approval, got %v", corrOut.MistakeClasses)
		}
		if len(corrOut.DeletableProseRules) == 0 {
			t.Fatalf("expected deletable prose rules, got empty")
		}
		for _, r := range corrOut.DeletableProseRules {
			if r.Status != evolve.RuleStatusDeletable {
				t.Errorf("expected status=deletable, got %+v", r)
			}
		}
	})
}

func writeSolidPNG(t *testing.T, path string, c color.RGBA) {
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

func TestMCPToolV2RunReviewExcludeDirsAndDefaultSkipDirs(t *testing.T) {
	srv := NewServer(Dependencies{})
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
	writeRepoFile(".venv/bad.go", slopContent)
	writeRepoFile(".venv-tools/bad.go", slopContent)
	writeRepoFile("third_party/bad.go", slopContent)
	writeRepoFile("workspaces/bad.go", slopContent)
	writeRepoFile("custom_skip/bad.go", slopContent)

	res := callToolStdio(t, srv, 42, "relman_run_review", map[string]any{
		"repoDir":     repoDir,
		"excludeDirs": []string{"custom_skip"},
		"layers":      []string{string(domain.LayerDeslop), string(domain.LayerCommentSicko)},
	})
	if res.IsError {
		t.Fatalf("relman_run_review failed: %s", res.Content[0].Text)
	}
	var revOut struct {
		domain.ReviewMatrix
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &revOut); err != nil {
		t.Fatalf("decode ReviewMatrix: %v", err)
	}
	if revOut.SurvivingTotal != 0 || revOut.OverallVerdict != domain.LayerPass {
		t.Fatalf("expected 0 findings and PASS when default skip + excludeDirs skip dirs, got %+v", revOut.ReviewMatrix)
	}
}

func TestMCPToolV2FormalExternalAndValidateSGTS(t *testing.T) {
	srv := NewServer(Dependencies{})

	leanDir := filepath.Join("..", "..", "formal", "lean")
	formalRes := callToolStdio(t, srv, 51, "relman_formal_check", map[string]any{
		"machine": formal.MachineReleaseStack,
		"repoDir": leanDir,
	})
	if formalRes.IsError {
		t.Fatalf("relman_formal_check with repoDir failed: %s", formalRes.Content[0].Text)
	}
	var formalOut struct {
		domain.FormalCheckReport
		LeanCheck struct {
			Verdict       domain.LayerVerdict `json:"verdict"`
			TheoremsCount int                 `json:"theoremsCount"`
		} `json:"leanCheck"`
	}
	if err := json.Unmarshal([]byte(formalRes.Content[0].Text), &formalOut); err != nil {
		t.Fatalf("decode formal check output: %v", err)
	}
	if formalOut.LeanCheck.TheoremsCount != 4 || formalOut.Verdict != domain.LayerPass {
		t.Fatalf("expected 4 Lean theorems and passing BFS, got %+v", formalOut)
	}

	valRes := callToolStdio(t, srv, 52, "relman_validate_app", map[string]any{
		"gitopsJson": map[string]any{
			"appCrNumber":       77,
			"appMerged":         true,
			"manifestRepo":      "org/cstack-manifests",
			"manifestCommitSha": "sha77",
			"argoSyncStatus":    "Synced",
			"argoHealthStatus":  "Healthy",
			"targetNamespace":   "staging-ns",
		},
		"stackopsJson": map[string]any{
			"p95Ms":          90,
			"p99Ms":          180,
			"requestsPerSec": 25,
			"errorRatePct":   0.0,
			"cpuPct":         25,
			"memoryPct":      35,
		},
	})
	if valRes.IsError {
		t.Fatalf("relman_validate_app with gitopsJson/stackopsJson failed: %s", valRes.Content[0].Text)
	}
	var valOut domain.ValidationReport
	if err := json.Unmarshal([]byte(valRes.Content[0].Text), &valOut); err != nil {
		t.Fatalf("decode ValidationReport: %v", err)
	}
	if valOut.OverallVerdict != domain.LayerPass || len(valOut.Probes) != 2 {
		t.Fatalf("expected 2 passing SGTS probes, got %+v", valOut)
	}
}
