package validate

import (
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func writeTestPNG(t *testing.T, path string, width, height int, fill color.RGBA, overrides map[image.Point]color.RGBA) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			c := fill
			if ov, ok := overrides[image.Pt(x, y)]; ok {
				c = ov
			}
			img.SetRGBA(x, y, c)
		}
	}
	if err := writePNGFile(path, img); err != nil {
		t.Fatalf("write test png %q: %v", path, err)
	}
}

func TestVisualParityExactRegressionDiffAndSeal(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.png")
	samePath := filepath.Join(dir, "candidate-same.png")
	regressedPath := filepath.Join(dir, "candidate-regressed.png")
	diffPath := filepath.Join(dir, "nested", "diff.png")

	bg := color.RGBA{R: 30, G: 60, B: 90, A: 255}
	writeTestPNG(t, basePath, 20, 20, bg, nil)
	writeTestPNG(t, samePath, 20, 20, bg, nil)
	writeTestPNG(t, regressedPath, 20, 20, bg, map[image.Point]color.RGBA{
		image.Pt(7, 13): {R: 200, G: 60, B: 90, A: 255},
	})

	sha, err := SealBaseline(basePath)
	if err != nil {
		t.Fatalf("SealBaseline failed: %v", err)
	}
	if err := VerifyBaseline(basePath, sha); err != nil {
		t.Fatalf("VerifyBaseline failed on sealed baseline: %v", err)
	}

	exactRes, err := ComparePNGWithSealedBaseline(basePath, sha, samePath, "", 0)
	if err != nil {
		t.Fatalf("ComparePNGWithSealedBaseline exact match failed: %v", err)
	}
	if exactRes.DiffPixels != 0 || exactRes.TotalPixels != 400 || exactRes.DiffRatio != 0 || !exactRes.DimensionMatch {
		t.Fatalf("unexpected exact match metrics: %+v", exactRes)
	}
	if exactRes.DiffBox.Valid {
		t.Fatalf("expected invalid/empty DiffBox for exact match, got %+v", exactRes.DiffBox)
	}
	if exactRes.Probe.Kind != "visual-parity" || exactRes.Probe.Verdict != domain.LayerPass {
		t.Fatalf("unexpected exact match probe: %+v", exactRes.Probe)
	}

	regRes, err := ComparePNG(basePath, regressedPath, diffPath, 0)
	if err != nil {
		t.Fatalf("ComparePNG regression failed: %v", err)
	}
	if regRes.DiffPixels != 1 || regRes.TotalPixels != 400 {
		t.Fatalf("expected 1/400 diff pixels, got %d/%d", regRes.DiffPixels, regRes.TotalPixels)
	}
	if !regRes.DiffBox.Valid || regRes.DiffBox.MinX != 7 || regRes.DiffBox.MaxX != 7 || regRes.DiffBox.MinY != 13 || regRes.DiffBox.MaxY != 13 {
		t.Fatalf("unexpected DiffBox: %+v", regRes.DiffBox)
	}
	if regRes.Probe.Kind != "visual-parity" || regRes.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected FAIL visual-parity probe, got %+v", regRes.Probe)
	}

	diffFile, err := os.Open(diffPath)
	if err != nil {
		t.Fatalf("expected diff PNG at %q: %v", diffPath, err)
	}
	defer diffFile.Close()
	diffImg, err := png.Decode(diffFile)
	if err != nil {
		t.Fatalf("decode diff PNG: %v", err)
	}
	r, g, b, a := pixelRGBA8(diffImg, 7, 13)
	if r != 255 || g != 0 || b != 255 || a != 255 {
		t.Fatalf("expected magenta (255,0,255,255) at (7,13), got (%d,%d,%d,%d)", r, g, b, a)
	}
	mr, mg, mb, _ := pixelRGBA8(diffImg, 0, 0)
	if mr >= 30 || mg >= 60 || mb >= 90 {
		t.Fatalf("expected dimmed background pixel at (0,0), got (%d,%d,%d)", mr, mg, mb)
	}

	// Tolerance should pass small delta when within toleranceChannelDelta.
	smallDeltaPath := filepath.Join(dir, "candidate-small-delta.png")
	writeTestPNG(t, smallDeltaPath, 20, 20, bg, map[image.Point]color.RGBA{
		image.Pt(1, 1): {R: 32, G: 60, B: 90, A: 255},
	})
	tolRes, err := ComparePNG(basePath, smallDeltaPath, "", 2)
	if err != nil {
		t.Fatalf("ComparePNG tolerance failed: %v", err)
	}
	if tolRes.DiffPixels != 0 || tolRes.Probe.Verdict != domain.LayerPass {
		t.Fatalf("expected tolerance=2 to pass delta=2, got %+v", tolRes)
	}

	// Tampered baseline must be rejected.
	writeTestPNG(t, basePath, 20, 20, bg, map[image.Point]color.RGBA{
		image.Pt(0, 0): {R: 31, G: 60, B: 90, A: 255},
	})
	if err := VerifyBaseline(basePath, sha); err == nil {
		t.Fatalf("expected tampered baseline verification error")
	}
	if _, err := ComparePNGWithSealedBaseline(basePath, sha, samePath, "", 0); err == nil {
		t.Fatalf("expected ComparePNGWithSealedBaseline to reject tampered baseline")
	}
}

func TestVisualParityDimensionMismatch(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.png")
	candPath := filepath.Join(dir, "cand.png")
	diffPath := filepath.Join(dir, "diff.png")

	bg := color.RGBA{R: 15, G: 25, B: 35, A: 255}
	writeTestPNG(t, basePath, 10, 10, bg, nil)
	writeTestPNG(t, candPath, 10, 12, bg, nil)

	res, err := ComparePNG(basePath, candPath, diffPath, 0)
	if err != nil {
		t.Fatalf("ComparePNG dimension mismatch error: %v", err)
	}
	if res.DimensionMatch || res.DiffPixels != 20 || res.TotalPixels != 120 {
		t.Fatalf("unexpected dimension mismatch metrics: %+v", res)
	}
	if res.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected FAIL on dimension mismatch, got %s", res.Probe.Verdict)
	}
}

func TestFeatureMapParseLifecycleAndDriftAudit(t *testing.T) {
	md := `# Queue Dashboard
ID: queue-dashboard

## Sub-features
- Filter open change requests
- Inspect [release docs](/docs/release)

## How to get to it (user POV)
- Navigate to ` + "`/queue`" + `
- Click ` + "`[data-testid=\"nav-queue\"]`" + `

## Driving it
1. Click ` + "`#filter-open`" + `
2. Check ` + "`button[type=\"submit\"]`" + ` on ` + "`/api/queue`" + `
3. Expect ` + "`.queue-row`" + `

## Gotchas
- Wait for initial hydration before asserting row counts
`
	recipes, err := ParseFeatureMap(md)
	if err != nil {
		t.Fatalf("ParseFeatureMap failed: %v", err)
	}
	if len(recipes) != 1 {
		t.Fatalf("expected 1 recipe, got %d", len(recipes))
	}
	r := recipes[0]
	if r.ID != "queue-dashboard" || r.Title != "Queue Dashboard" {
		t.Fatalf("unexpected ID/Title: %+v", r)
	}
	for _, wantRoute := range []string{"/queue", "/api/queue"} {
		if !slices.Contains(r.Routes, wantRoute) {
			t.Fatalf("expected route %q in %v", wantRoute, r.Routes)
		}
	}
	for _, wantSel := range []string{`[data-testid="nav-queue"]`, `#filter-open`, `button[type="submit"]`, `.queue-row`} {
		if !slices.Contains(r.Selectors, wantSel) {
			t.Fatalf("expected selector %q in %v", wantSel, r.Selectors)
		}
	}
	if slices.Contains(r.Selectors, "[release docs]") {
		t.Fatalf("markdown link falsely parsed as selector: %v", r.Selectors)
	}
	if len(r.SubFeatures) != 2 || len(r.Steps) != 3 || len(r.Gotchas) != 1 {
		t.Fatalf("unexpected section counts: sub=%d steps=%d gotchas=%d", len(r.SubFeatures), len(r.Steps), len(r.Gotchas))
	}

	// Drift Audit: clean repo directory (note .md files must be ignored so docs don't self-confirm).
	repoDir := t.TempDir()
	goCode := `package main
func register(mux *http.ServeMux) {
	mux.HandleFunc("/queue", handler)
	mux.HandleFunc("/api/queue", apiHandler)
	mux.HandleFunc("/docs/release", docsHandler)
}
`
	htmlCode := `<nav><a data-testid="nav-queue">Queue</a></nav>
<button id="filter-open">Open</button>
<form><button type="submit">Go</button></form>
<div class="table-row queue-row">Row</div>`
	if err := os.WriteFile(filepath.Join(repoDir, "routes.go"), []byte(goCode), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "index.html"), []byte(htmlCode), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "feature.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	cleanAudit, err := AuditFeatureDrift(recipes, repoDir)
	if err != nil {
		t.Fatalf("AuditFeatureDrift clean error: %v", err)
	}
	if cleanAudit.Status != DriftStatusClean || cleanAudit.Probe.Verdict != domain.LayerPass {
		t.Fatalf("expected clean drift audit, got %+v", cleanAudit)
	}

	// Drift Audit: changed when route and selector disappear from product code.
	driftedHTML := `<nav><a data-testid="nav-queue-v2">Queue</a></nav>
<button id="filter-open">Open</button>
<form><button type="submit">Go</button></form>
<div class="queue-row">Row</div>`
	if err := os.WriteFile(filepath.Join(repoDir, "index.html"), []byte(driftedHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	driftedGo := `package main
func register() { _ = "/queue-v2"; _ = "/api/queue"; _ = "/docs/release" }`
	if err := os.WriteFile(filepath.Join(repoDir, "routes.go"), []byte(driftedGo), 0o644); err != nil {
		t.Fatal(err)
	}

	changedAudit, err := AuditFeatureDrift(recipes, repoDir)
	if err != nil {
		t.Fatalf("AuditFeatureDrift changed error: %v", err)
	}
	if changedAudit.Status != DriftStatusChanged || changedAudit.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected changed drift audit, got %+v", changedAudit)
	}
	if !slices.Contains(changedAudit.MissingRoutes, "/queue") {
		t.Fatalf("expected /queue in MissingRoutes, got %v", changedAudit.MissingRoutes)
	}
	if !slices.Contains(changedAudit.MissingSelectors, `[data-testid="nav-queue"]`) {
		t.Fatalf("expected nav-queue selector in MissingSelectors, got %v", changedAudit.MissingSelectors)
	}

	// Blocked when repo source path does not exist or recipes are empty.
	blockedAudit, err := AuditFeatureDrift(recipes, filepath.Join(repoDir, "missing-dir"))
	if err != nil {
		t.Fatalf("AuditFeatureDrift blocked error: %v", err)
	}
	if blockedAudit.Status != DriftStatusBlocked || blockedAudit.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected blocked drift audit, got %+v", blockedAudit)
	}
}

type spyAppDriver struct {
	stages        []string
	doctorHealthy bool
	drivePass     bool
}

func (s *spyAppDriver) Launch(_ context.Context, target AppTarget) (LaunchResult, error) {
	s.stages = append(s.stages, "Launch")
	return LaunchResult{BaseURL: target.BaseURL, Owned: true}, nil
}

func (s *spyAppDriver) Doctor(_ context.Context, _ AppTarget) (DoctorReport, error) {
	s.stages = append(s.stages, "Doctor")
	return DoctorReport{Healthy: s.doctorHealthy, Summary: "spy doctor"}, nil
}

func (s *spyAppDriver) Drive(_ context.Context, _ AppTarget, recipe FeatureRecipe) (DriveResult, error) {
	s.stages = append(s.stages, "Drive")
	return DriveResult{RecipeID: recipe.ID, Passed: s.drivePass, StepsExecuted: len(recipe.Steps), Summary: "spy drive"}, nil
}

func (s *spyAppDriver) Evidence(_ context.Context, target AppTarget, recipe FeatureRecipe, _ DriveResult) (EvidenceBundle, error) {
	s.stages = append(s.stages, "Evidence")
	path := filepath.Join(target.EvidenceDir, recipe.ID+".txt")
	if err := os.WriteFile(path, []byte("proof"), 0o644); err != nil {
		return EvidenceBundle{}, err
	}
	return EvidenceBundle{RecipeID: recipe.ID, Paths: []string{path}}, nil
}

func (s *spyAppDriver) Cleanup(_ context.Context, _ AppTarget) error {
	s.stages = append(s.stages, "Cleanup")
	return nil
}

func TestFeatureLifecycleAndDrivers(t *testing.T) {
	evidenceDir := t.TempDir()
	recipes := []FeatureRecipe{
		{ID: "home", Title: "Home", Routes: []string{"/"}, Steps: []string{"open home"}},
	}

	spy := &spyAppDriver{doctorHealthy: true, drivePass: true}
	res, err := RunFeatureLifecycle(context.Background(), spy, AppTarget{
		Name:        "test-app",
		BaseURL:     "http://127.0.0.1:9999",
		EvidenceDir: evidenceDir,
	}, recipes)
	if err != nil {
		t.Fatalf("RunFeatureLifecycle failed: %v", err)
	}
	wantStages := []string{"Launch", "Doctor", "Drive", "Evidence", "Cleanup"}
	if !slices.Equal(spy.stages, wantStages) {
		t.Fatalf("lifecycle stages = %v, want %v", spy.stages, wantStages)
	}
	if !res.CleanedUp || len(res.Probes) != 1 || res.Probes[0].Verdict != domain.LayerPass {
		t.Fatalf("unexpected lifecycle result: %+v", res)
	}

	// Unhealthy doctor still executes Cleanup and reports failure.
	unhealthySpy := &spyAppDriver{doctorHealthy: false}
	blockedRes, err := RunFeatureLifecycle(context.Background(), unhealthySpy, AppTarget{
		Name:    "test-app",
		BaseURL: "http://127.0.0.1:9999",
	}, recipes)
	if err != nil {
		t.Fatalf("RunFeatureLifecycle unhealthy doctor error: %v", err)
	}
	if !slices.Equal(unhealthySpy.stages, []string{"Launch", "Doctor", "Cleanup"}) {
		t.Fatalf("expected Launch->Doctor->Cleanup on unhealthy doctor, got %v", unhealthySpy.stages)
	}
	if len(blockedRes.Probes) != 1 || blockedRes.Probes[0].Kind != "doctor" || blockedRes.Probes[0].Verdict != domain.LayerFail {
		t.Fatalf("expected failed doctor probe, got %+v", blockedRes.Probes)
	}

	// Live HTTPAppDriver + BrowserCommandDriver against httptest.Server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body><div id='app'>ok</div></body></html>"))
	}))
	defer srv.Close()

	httpDriver := NewHTTPAppDriver(srv.Client())
	httpLife, err := RunFeatureLifecycle(context.Background(), httpDriver, AppTarget{
		Name:        "live-http",
		BaseURL:     srv.URL,
		HealthPath:  "/",
		EvidenceDir: evidenceDir,
	}, recipes)
	if err != nil {
		t.Fatalf("HTTPAppDriver lifecycle failed: %v", err)
	}
	if len(httpLife.Probes) != 1 || httpLife.Probes[0].Verdict != domain.LayerPass {
		t.Fatalf("expected HTTPAppDriver pass, got %+v", httpLife.Probes)
	}
	if len(httpLife.Probes[0].EvidencePaths) != 1 {
		t.Fatalf("expected persisted HTTP evidence file, got %v", httpLife.Probes[0].EvidencePaths)
	}
}

type fakeCmdRunner struct {
	calls []string
	out   []byte
	err   error
}

func (f *fakeCmdRunner) Run(_ context.Context, _ string, env map[string]string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " ")+"|RECIPE="+env["RELMAN_RECIPE_ID"])
	for _, a := range args {
		if path, ok := strings.CutPrefix(a, "--screenshot="); ok {
			_ = writePNGFile(path, image.NewRGBA(image.Rect(0, 0, 4, 4)))
		}
	}
	return f.out, f.err
}

func TestBrowserCommandDriver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	evidenceDir := t.TempDir()
	runner := &fakeCmdRunner{out: []byte("<html></html>")}
	drv := NewBrowserCommandDriver("chromium", "chromium")
	drv.Runner = runner
	drv.HTTPFallback = NewHTTPAppDriver(srv.Client())

	life, err := RunFeatureLifecycle(context.Background(), drv, AppTarget{
		Name:        "browser-app",
		BaseURL:     srv.URL,
		EvidenceDir: evidenceDir,
	}, []FeatureRecipe{
		{ID: "login", Routes: []string{"/login"}, Steps: []string{"open login"}},
	})
	if err != nil {
		t.Fatalf("BrowserCommandDriver lifecycle error: %v", err)
	}
	if len(life.Probes) != 1 || life.Probes[0].Verdict != domain.LayerPass {
		t.Fatalf("expected BrowserCommandDriver pass, got %+v", life.Probes)
	}
	if len(runner.calls) != 1 || !strings.Contains(runner.calls[0], "--headless") || !strings.Contains(runner.calls[0], "RECIPE=login") {
		t.Fatalf("unexpected browser invocation: %v", runner.calls)
	}
	if len(life.Probes[0].EvidencePaths) < 2 {
		t.Fatalf("expected screenshot + json evidence paths, got %v", life.Probes[0].EvidencePaths)
	}
}

func TestBennyProtocol(t *testing.T) {
	ctx := context.Background()

	// 1. PROVEN_FIXED: baseline 2/2 symptom, patched 2/2 resolved.
	proven, err := VerifyBugFix(ctx, "fix-race",
		func(_ context.Context, _ int) (ReproObservation, error) {
			return ReproObservation{SymptomObserved: true, Detail: "500 returned"}, nil
		},
		func(_ context.Context, _ int) (ReproObservation, error) {
			return ReproObservation{SymptomObserved: false, Detail: "200 ok"}, nil
		},
	)
	if err != nil {
		t.Fatalf("VerifyBugFix proven error: %v", err)
	}
	if proven.Verdict != BennyProvenFixed || proven.Probe.Verdict != domain.LayerPass || proven.Probe.Kind != "benny" {
		t.Fatalf("expected PROVEN_FIXED pass, got %+v", proven)
	}

	// 2. NOT_FIXED: baseline 2/2 symptom, patched still fails.
	notFixed, err := VerifyBugFix(ctx, "still-broken",
		func(_ context.Context, _ int) (ReproObservation, error) {
			return ReproObservation{SymptomObserved: true}, nil
		},
		func(_ context.Context, attempt int) (ReproObservation, error) {
			return ReproObservation{SymptomObserved: attempt == 2}, nil
		},
	)
	if err != nil {
		t.Fatalf("VerifyBugFix notFixed error: %v", err)
	}
	if notFixed.Verdict != BennyNotFixed || notFixed.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected NOT_FIXED fail, got %+v", notFixed)
	}

	// 3. INCONCLUSIVE: baseline fails to reproduce 2/2.
	patchedCalls := 0
	inconclusive, err := VerifyBugFix(ctx, "flaky-repro",
		func(_ context.Context, attempt int) (ReproObservation, error) {
			return ReproObservation{SymptomObserved: attempt == 1}, nil
		},
		func(_ context.Context, _ int) (ReproObservation, error) {
			patchedCalls++
			return ReproObservation{SymptomObserved: false}, nil
		},
	)
	if err != nil {
		t.Fatalf("VerifyBugFix inconclusive error: %v", err)
	}
	if inconclusive.Verdict != BennyInconclusive || inconclusive.Probe.Verdict != domain.LayerFail || patchedCalls != 0 {
		t.Fatalf("expected INCONCLUSIVE short-circuit, got %+v patchedCalls=%d", inconclusive, patchedCalls)
	}

	// 4. INCONCLUSIVE on measurement error.
	errored, err := VerifyBugFix(ctx, "infra-err",
		func(_ context.Context, _ int) (ReproObservation, error) {
			return ReproObservation{SymptomObserved: true}, nil
		},
		func(_ context.Context, _ int) (ReproObservation, error) {
			return ReproObservation{}, errors.New("connection refused")
		},
	)
	if err != nil {
		t.Fatalf("VerifyBugFix errored unexpected err: %v", err)
	}
	if errored.Verdict != BennyInconclusive || errored.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected INCONCLUSIVE on measurement error, got %+v", errored)
	}
}

func TestHTTPComplianceAndOobeeProbes(t *testing.T) {
	const fakeToken = "ghp_1234567890abcdefghijklmnop"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/insecure":
			w.Header().Set("X-Content-Type-Options", "wrong")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/admin":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/leak":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"token":"` + fakeToken + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	probes, err := ProbeHTTPCompliance(context.Background(), srv.Client(), srv.URL, []HTTPProbeSpec{
		{Name: "health-and-headers", Kind: HTTPProbeSecurityHeaders, Path: "/healthz", ExpectedStatus: 200},
		{Name: "missing-headers", Kind: HTTPProbeSecurityHeaders, Path: "/insecure"},
		{Name: "rbac-admin", Kind: HTTPProbeRBAC, Path: "/admin", Headers: map[string]string{"Authorization": "Bearer secret"}},
		{Name: "secret-leak", Kind: HTTPProbeSecretHygiene, Path: "/leak"},
	})
	if err != nil {
		t.Fatalf("ProbeHTTPCompliance error: %v", err)
	}
	if len(probes) != 4 {
		t.Fatalf("expected 4 probe results, got %d", len(probes))
	}
	if probes[0].Verdict != domain.LayerPass {
		t.Fatalf("expected health+headers pass, got %+v", probes[0])
	}
	if probes[1].Verdict != domain.LayerFail {
		t.Fatalf("expected missing headers fail, got %+v", probes[1])
	}
	if probes[2].Verdict != domain.LayerPass {
		t.Fatalf("expected RBAC unauthenticated 401 pass, got %+v", probes[2])
	}
	if probes[3].Verdict != domain.LayerFail || strings.Contains(probes[3].Summary, fakeToken) || strings.Contains(probes[3].Detail, fakeToken) {
		t.Fatalf("expected secret leak failure with redacted value, got %+v", probes[3])
	}

	// Oobee passing case.
	oobeePassJSON := []byte(`{"summary":{"mustFix":0,"critical":0,"serious":0,"moderate":1,"minor":3}}`)
	oobeePass, err := EvaluateOobeeReport(oobeePassJSON, 2)
	if err != nil {
		t.Fatalf("EvaluateOobeeReport pass error: %v", err)
	}
	if oobeePass.Verdict != domain.LayerPass || oobeePass.Metrics["verificationLevel"] != string(domain.VerifyOobee) {
		t.Fatalf("expected VerifyOobee pass, got %+v", oobeePass)
	}

	// Oobee failing on critical violation.
	oobeeCritJSON := []byte(`{"mustFix":1,"critical":1,"serious":0,"moderate":0}`)
	oobeeCrit, err := EvaluateOobeeReport(oobeeCritJSON, 5)
	if err != nil {
		t.Fatalf("EvaluateOobeeReport critical error: %v", err)
	}
	if oobeeCrit.Verdict != domain.LayerFail || oobeeCrit.Metrics["verificationLevel"] == string(domain.VerifyOobee) {
		t.Fatalf("expected FAIL on critical violation, got %+v", oobeeCrit)
	}

	// Oobee failing on exceeding maxModerate.
	oobeeModFail, err := EvaluateOobeeReport([]byte(`{"mustFix":0,"critical":0,"moderate":3}`), 1)
	if err != nil {
		t.Fatalf("EvaluateOobeeReport moderate error: %v", err)
	}
	if oobeeModFail.Verdict != domain.LayerFail {
		t.Fatalf("expected FAIL when moderate > maxModerate, got %+v", oobeeModFail)
	}
}

func TestScientificBenchmarkVetter(t *testing.T) {
	baseSamples := []float64{108, 100, 104, 106, 102}
	candSamples := []float64{86, 78, 82, 84, 80}

	valid := BenchmarkSubmission{
		Name:                 "json-parse-bench",
		ProfilerLimiter:      "allocation stall in reflect.Value at 38% CPU",
		ProductionParity:     true,
		PhysicalArithmeticOK: true,
		BaselineSamples:      baseSamples,
		CandidateSamples:     candSamples,
		RunOrder:             []string{"A", "B", "A", "B", "A", "B", "A", "B", "A", "B"},
		ErrorsCount:          0,
		EndToEndImpact:       "reduces p95 API latency from 104ms to 82ms",
		TimedRegionVerified:  true,
	}

	passRes, err := VetBenchmark(valid)
	if err != nil {
		t.Fatalf("VetBenchmark pass error: %v", err)
	}
	if passRes.Status != string(domain.VerifyBenchmarkVetted) || passRes.VerificationLevel != domain.VerifyBenchmarkVetted {
		t.Fatalf("expected benchmark-vetted status, got %+v", passRes)
	}
	if passRes.Probe.Verdict != domain.LayerPass {
		t.Fatalf("expected LayerPass, got %+v", passRes.Probe)
	}
	if passRes.Baseline.Min != 100 || passRes.Baseline.Median != 104 || passRes.Baseline.Max != 108 {
		t.Fatalf("unexpected baseline stats: %+v", passRes.Baseline)
	}
	if passRes.Candidate.Min != 78 || passRes.Candidate.Median != 82 || passRes.Candidate.Max != 86 {
		t.Fatalf("unexpected candidate stats: %+v", passRes.Candidate)
	}
	// Verify caller slices were not sorted in place.
	if baseSamples[0] != 108 || candSamples[0] != 86 {
		t.Fatalf("VetBenchmark mutated caller sample slices")
	}

	// Failing multiple empirical questions produces "inconclusive" naming all failed questions.
	invalid := BenchmarkSubmission{
		ProfilerLimiter:      "",
		ProductionParity:     false,
		PhysicalArithmeticOK: false,
		BaselineSamples:      []float64{10, 11, 12},
		CandidateSamples:     []float64{8, 9, 10},
		ErrorsCount:          2,
		EndToEndImpact:       "",
		TimedRegionVerified:  false,
	}
	failRes, err := VetBenchmark(invalid)
	if err != nil {
		t.Fatalf("VetBenchmark fail error: %v", err)
	}
	if failRes.Status != "inconclusive" || failRes.Probe.Verdict != domain.LayerFail {
		t.Fatalf("expected inconclusive LayerFail, got %+v", failRes)
	}
	if len(failRes.FailedQuestions) != 7 {
		t.Fatalf("expected all 7 questions named as failed, got %d: %v", len(failRes.FailedQuestions), failRes.FailedQuestions)
	}
	for _, q := range []string{"Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7"} {
		if !strings.Contains(failRes.Probe.Summary, q) {
			t.Fatalf("expected summary %q to name %s", failRes.Probe.Summary, q)
		}
	}
}

func TestOrchestratorRunMultiWayReport(t *testing.T) {
	dir := t.TempDir()
	basePNG := filepath.Join(dir, "base.png")
	candPNG := filepath.Join(dir, "cand.png")
	bg := color.RGBA{R: 12, G: 34, B: 56, A: 255}
	writeTestPNG(t, basePNG, 8, 8, bg, nil)
	writeTestPNG(t, candPNG, 8, 8, bg, nil)

	sha, err := SealBaseline(basePNG)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<button id="save-btn">Save</button>`))
	}))
	defer srv.Close()

	recipes := []FeatureRecipe{
		{ID: "save", Title: "Save", Routes: []string{"/"}, Selectors: []string{"#save-btn"}, Steps: []string{"click save"}},
	}
	orch := NewOrchestrator()
	report, err := orch.Run(context.Background(), ValidationSpec{
		ID: "run-001",
		Target: AppTarget{
			Name:        "demo-app",
			BaseURL:     srv.URL,
			EvidenceDir: filepath.Join(dir, "evidence"),
		},
		HTTPClient: srv.Client(),
		Recipes:    recipes,
		DriftAudit: &DriftAuditSpec{
			RepoSource: `mux.HandleFunc("/", h); <button id="save-btn">Save</button>`,
		},
		HTTPProbes: []HTTPProbeSpec{
			{Name: "headers", Kind: HTTPProbeSecurityHeaders, Path: "/"},
			{Name: "rbac", Kind: HTTPProbeRBAC, Path: "/admin"},
		},
		VisualChecks: []VisualCheckSpec{
			{Name: "home-parity", BaselinePath: basePNG, ExpectedSHA256: sha, CandidatePath: candPNG},
		},
		OobeeCheck: &OobeeCheckSpec{
			RawJSON:     []byte(`{"mustFix":0,"critical":0,"serious":0,"moderate":0}`),
			MaxModerate: 0,
		},
		BennyChecks: []BennyCheckSpec{
			{
				Name: "bug-42",
				RunBaseline: func(_ context.Context, _ int) (ReproObservation, error) {
					return ReproObservation{SymptomObserved: true}, nil
				},
				RunPatched: func(_ context.Context, _ int) (ReproObservation, error) {
					return ReproObservation{SymptomObserved: false}, nil
				},
			},
		},
		Benchmarks: []BenchmarkSubmission{
			{
				ProfilerLimiter:      "DB roundtrip",
				ProductionParity:     true,
				PhysicalArithmeticOK: true,
				BaselineSamples:      []float64{50, 52, 51, 53, 49},
				CandidateSamples:     []float64{30, 31, 32, 29, 30},
				ErrorsCount:          0,
				EndToEndImpact:       "21ms faster p50",
				TimedRegionVerified:  true,
			},
		},
	})
	if err != nil {
		t.Fatalf("Orchestrator.Run failed: %v", err)
	}
	if report.OverallVerdict != domain.LayerPass || report.OverallLevel != domain.VerifyLiveUI {
		t.Fatalf("expected LayerPass + VerifyLiveUI, got verdict=%s level=%s probes=%+v",
			report.OverallVerdict, report.OverallLevel, report.Probes)
	}
	if len(report.Probes) != 8 {
		t.Fatalf("expected 8 aggregated probes, got %d", len(report.Probes))
	}
}

func TestMain(m *testing.M) {
	if addr := os.Getenv("RELMAN_VALIDATE_HELPER_ADDR"); addr != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready"))
		})
		_ = http.ListenAndServe(addr, mux)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestFeatureMapDirAndMultiFeatureParse(t *testing.T) {
	dir := t.TempDir()
	doc1 := `# Alpha Feature
## Sub-features
- View status badge
## How to get to it
- Visit ` + "`/alpha`" + `
## Driving it
- Click ` + "`[data-testid=\"alpha-go\"]`" + `
## Gotchas
- None
`
	doc2 := `## Sub-features
- Manage beta queue
## How to get to it
- Visit ` + "`/beta`" + `
## Driving it
- Click ` + "`#beta-btn`" + `
## Gotchas
- Requires auth
`
	if err := os.WriteFile(filepath.Join(dir, "01-alpha.md"), []byte(doc1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "02-beta.md"), []byte(doc2), 0o644); err != nil {
		t.Fatal(err)
	}

	recipes, err := ParseFeatureMapDir(dir)
	if err != nil {
		t.Fatalf("ParseFeatureMapDir error: %v", err)
	}
	if len(recipes) != 2 {
		t.Fatalf("expected 2 recipes, got %d", len(recipes))
	}
	if recipes[0].ID != "alpha-feature" || recipes[1].ID != "02-beta" {
		t.Fatalf("unexpected recipe IDs: %s, %s", recipes[0].ID, recipes[1].ID)
	}

	multi := `# Product Features

## Login
### Sub-features
- Authenticate user
### How to get to it
- Open ` + "`/login`" + `
### Driving it
- Click ` + "`#login-submit`" + `
### Gotchas
- Rate limited

## Logout
### Sub-features
- Clear session
### How to get to it
- Open ` + "`/logout`" + `
### Driving it
- Click ` + "`#logout-btn`" + `
### Gotchas
- Redirects home
`
	multiRecipes, err := ParseFeatureMap(multi)
	if err != nil {
		t.Fatalf("ParseFeatureMap multi error: %v", err)
	}
	if len(multiRecipes) != 2 || multiRecipes[0].Title != "Login" || multiRecipes[1].Title != "Logout" {
		t.Fatalf("unexpected multi-feature parse: %+v", multiRecipes)
	}
}

func TestOobeeReportVariantsAndErrors(t *testing.T) {
	catJSON := []byte(`{"categories":{"mustFix":{"totalItems":0},"serious":{"totalItems":1},"moderate":{"totalItems":0}}}`)
	res, err := EvaluateOobeeReport(catJSON, 0)
	if err != nil {
		t.Fatalf("EvaluateOobeeReport categories error: %v", err)
	}
	if res.Verdict != domain.LayerPassNotes || res.Metrics["verificationLevel"] != string(domain.VerifyOobee) {
		t.Fatalf("expected LayerPassNotes + VerifyOobee when serious=1 and critical/mustFix=0, got %+v", res)
	}

	violJSON := []byte(`{"violations":[{"impact":"critical"},{"impact":"moderate"}]}`)
	violRes, err := EvaluateOobeeReport(violJSON, 5)
	if err != nil {
		t.Fatalf("EvaluateOobeeReport violations error: %v", err)
	}
	if violRes.Verdict != domain.LayerFail || violRes.Metrics["verificationLevel"] != string(domain.VerifyFailed) {
		t.Fatalf("expected LayerFail on critical violation, got %+v", violRes)
	}

	if _, err := EvaluateOobeeReport([]byte(""), 0); err == nil {
		t.Fatalf("expected error on empty JSON")
	}
	if _, err := EvaluateOobeeReport([]byte(`{"foo":"bar"}`), 0); err == nil {
		t.Fatalf("expected error on unrecognized JSON schema")
	}
}

func TestBenchmarkEvenMedianAndRunOrderValidation(t *testing.T) {
	// Even sample count (6): median is average of sorted middle two.
	// Baseline sorted: [10, 20, 30, 50, 60, 70] -> (30+50)/2 = 40.
	// Candidate sorted: [10, 15, 20, 40, 50, 60] -> (20+40)/2 = 30.
	// Delta = (30 - 40)/40 * 100 = -25%.
	sub := BenchmarkSubmission{
		ProfilerLimiter:      "lock contention on cache shard",
		ProductionParity:     true,
		PhysicalArithmeticOK: true,
		BaselineSamples:      []float64{70, 10, 50, 20, 60, 30},
		CandidateSamples:     []float64{60, 10, 40, 15, 50, 20},
		RunOrder:             []string{"A", "B", "A", "B", "A", "B", "A", "B", "A", "B", "A", "B"},
		ErrorsCount:          0,
		EndToEndImpact:       "25% median reduction",
		TimedRegionVerified:  true,
	}
	res, err := VetBenchmark(sub)
	if err != nil {
		t.Fatalf("VetBenchmark even median error: %v", err)
	}
	if res.Probe.Verdict != domain.LayerPass || res.Baseline.Median != 40 || res.Candidate.Median != 30 || res.DeltaPercent != -25 {
		t.Fatalf("unexpected even-median benchmark result: %+v", res)
	}

	// Non-alternating RunOrder must fail Q5 cleanly.
	badOrder := sub
	badOrder.RunOrder = []string{"A", "A", "B", "B", "A", "B", "A", "B", "A", "B", "A", "B"}
	badRes, err := VetBenchmark(badOrder)
	if err != nil {
		t.Fatalf("VetBenchmark bad order error: %v", err)
	}
	if badRes.Status != "inconclusive" || badRes.Probe.Verdict != domain.LayerFail || !strings.Contains(badRes.Probe.Summary, "Q5") {
		t.Fatalf("expected Q5 inconclusive failure, got %+v", badRes)
	}
}

func TestOrchestratorVerdictLevelsAndBlockedPropagation(t *testing.T) {
	orch := NewOrchestrator()

	// Empty spec -> LayerSkipped + VerifyBlocked.
	emptyReport, err := orch.Run(context.Background(), ValidationSpec{ID: "empty"})
	if err != nil {
		t.Fatalf("empty Orchestrator.Run error: %v", err)
	}
	if emptyReport.OverallVerdict != domain.LayerSkipped || emptyReport.OverallLevel != domain.VerifyBlocked {
		t.Fatalf("expected LayerSkipped + VerifyBlocked, got %+v", emptyReport)
	}

	// Oobee-only pass -> VerifyOobee.
	oobeeReport, err := orch.Run(context.Background(), ValidationSpec{
		OobeeCheck: &OobeeCheckSpec{
			RawJSON:     []byte(`{"mustFix":0,"critical":0,"moderate":0}`),
			MaxModerate: 0,
		},
	})
	if err != nil || oobeeReport.OverallVerdict != domain.LayerPass || oobeeReport.OverallLevel != domain.VerifyOobee {
		t.Fatalf("expected VerifyOobee pass, got %+v err=%v", oobeeReport, err)
	}

	// Inconclusive benchmark -> LayerFail + VerifyBlocked.
	blockedReport, err := orch.Run(context.Background(), ValidationSpec{
		Benchmarks: []BenchmarkSubmission{{ProfilerLimiter: "cpu"}},
	})
	if err != nil || blockedReport.OverallVerdict != domain.LayerFail || blockedReport.OverallLevel != domain.VerifyBlocked {
		t.Fatalf("expected LayerFail + VerifyBlocked, got %+v err=%v", blockedReport, err)
	}
}

func TestHTTPAppDriverSubprocessLaunchAndCleanup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	drv := NewHTTPAppDriver(nil)
	target := AppTarget{
		Name:        "subprocess-server",
		BaseURL:     "http://" + addr,
		StartCmd:    []string{os.Args[0]},
		Env:         map[string]string{"RELMAN_VALIDATE_HELPER_ADDR": addr},
		HealthPath:  "/healthz",
		DataDir:     filepath.Join(t.TempDir(), "data"),
		EvidenceDir: t.TempDir(),
	}

	life, err := RunFeatureLifecycle(context.Background(), drv, target, []FeatureRecipe{
		{ID: "health", Title: "Health", Routes: []string{"/healthz"}, Steps: []string{"GET /healthz"}},
	})
	if err != nil {
		t.Fatalf("subprocess RunFeatureLifecycle failed: %v", err)
	}
	if !life.Launch.Owned || life.Launch.PID <= 0 || !life.CleanedUp {
		t.Fatalf("expected owned subprocess launch and clean teardown, got %+v", life)
	}
	if len(life.Probes) != 1 || life.Probes[0].Verdict != domain.LayerPass {
		t.Fatalf("expected passing probe against launched subprocess, got %+v", life.Probes)
	}
}

func TestAuditFeatureDriftSkipsVenvThirdPartyAndWorkspaces(t *testing.T) {
	repoDir := t.TempDir()
	realApp := filepath.Join(repoDir, "app.go")
	if err := os.WriteFile(realApp, []byte("package main\nfunc health() string { return \"ok\" }\n"), 0o644); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	ignoredFiles := []string{
		filepath.Join(repoDir, ".venv", "lib", "site.py"),
		filepath.Join(repoDir, ".venv-tools", "lib", "tool.py"),
		filepath.Join(repoDir, ".venv-312", "lib", "py312.py"),
		filepath.Join(repoDir, "pkg.egg-info", "PKG-INFO.py"),
		filepath.Join(repoDir, "third_party", "sdk.js"),
		filepath.Join(repoDir, "workspaces", "scratch.go"),
	}
	for _, p := range ignoredFiles {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte("route = \"/api/secret-dashboard\"; sel = \"#secret-panel\";\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	recipes := []FeatureRecipe{
		{
			ID:        "secret-ui",
			Title:     "Secret UI",
			Routes:    []string{"/api/secret-dashboard"},
			Selectors: []string{"#secret-panel"},
		},
	}
	res, err := AuditFeatureDrift(recipes, repoDir)
	if err != nil {
		t.Fatalf("AuditFeatureDrift error: %v", err)
	}
	if res.Status != "changed" {
		t.Fatalf("expected drifted status \"changed\" when route/selector only exist in skipped dirs, got %+v", res)
	}
	if len(res.MissingRoutes) != 1 || len(res.MissingSelectors) != 1 {
		t.Fatalf("expected 1 missing route and 1 missing selector, got %+v", res)
	}
}
