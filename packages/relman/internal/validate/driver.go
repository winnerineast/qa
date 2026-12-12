package validate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// AppTarget identifies the web application instance and optional launch/evidence settings.
type AppTarget struct {
	Name        string            `json:"name"`
	BaseURL     string            `json:"baseUrl"`
	StartCmd    []string          `json:"startCmd,omitempty"`
	WorkDir     string            `json:"workDir,omitempty"`
	DataDir     string            `json:"dataDir,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	HealthPath  string            `json:"healthPath,omitempty"`
	EvidenceDir string            `json:"evidenceDir,omitempty"`
}

// LaunchResult reports the outcome of launching or connecting to an application target.
type LaunchResult struct {
	BaseURL string `json:"baseUrl"`
	PID     int    `json:"pid,omitempty"`
	Owned   bool   `json:"owned"`
	Detail  string `json:"detail,omitempty"`
}

// DoctorReport captures read-only health, readiness, and connectivity diagnostics.
type DoctorReport struct {
	Healthy bool              `json:"healthy"`
	Checks  map[string]string `json:"checks,omitempty"`
	Summary string            `json:"summary"`
}

// DriveResult summarizes the execution of one FeatureRecipe against a live application.
type DriveResult struct {
	RecipeID      string            `json:"recipeId"`
	Passed        bool              `json:"passed"`
	StepsExecuted int               `json:"stepsExecuted"`
	Summary       string            `json:"summary"`
	SideEffects   map[string]string `json:"sideEffects,omitempty"`
	Artifacts     []string          `json:"artifacts,omitempty"`
}

// EvidenceBundle holds paths to saved proof artifacts for a single driven recipe.
type EvidenceBundle struct {
	RecipeID string   `json:"recipeId"`
	Paths    []string `json:"paths,omitempty"`
	Notes    string   `json:"notes,omitempty"`
}

// AppDriver defines the 5-stage application verification lifecycle:
// Launch -> Doctor -> Drive -> Evidence -> Cleanup.
type AppDriver interface {
	Launch(ctx context.Context, target AppTarget) (LaunchResult, error)
	Doctor(ctx context.Context, target AppTarget) (DoctorReport, error)
	Drive(ctx context.Context, target AppTarget, recipe FeatureRecipe) (DriveResult, error)
	Evidence(ctx context.Context, target AppTarget, recipe FeatureRecipe, drive DriveResult) (EvidenceBundle, error)
	Cleanup(ctx context.Context, target AppTarget) error
}

// HTTPAppDriver is the default stdlib net/http implementation of AppDriver.
type HTTPAppDriver struct {
	Client       *http.Client
	StartTimeout time.Duration

	mu       sync.Mutex
	ownedCmd *exec.Cmd
	ownedLog *bytes.Buffer
}

// NewHTTPAppDriver returns an HTTPAppDriver configured with sensible timeouts.
func NewHTTPAppDriver(client *http.Client) *HTTPAppDriver {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &HTTPAppDriver{
		Client:       client,
		StartTimeout: 15 * time.Second,
	}
}

func (d *HTTPAppDriver) httpClient() *http.Client {
	if d.Client != nil {
		return d.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// Launch validates target.BaseURL and starts target.StartCmd if provided, waiting for readiness.
func (d *HTTPAppDriver) Launch(ctx context.Context, target AppTarget) (LaunchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	baseParsed, err := validateHTTPBaseURL(target.BaseURL)
	if err != nil {
		return LaunchResult{}, err
	}

	if len(target.StartCmd) == 0 {
		return LaunchResult{
			BaseURL: baseParsed.String(),
			Owned:   false,
			Detail:  "attached to external running target",
		}, nil
	}

	if target.DataDir != "" {
		if err := os.MkdirAll(target.DataDir, 0o755); err != nil {
			return LaunchResult{}, fmt.Errorf("create dataDir %q: %w", target.DataDir, err)
		}
	}

	cmd := exec.Command(target.StartCmd[0], target.StartCmd[1:]...)
	if target.WorkDir != "" {
		cmd.Dir = target.WorkDir
	}
	if len(target.Env) > 0 {
		cmd.Env = mergeProcessEnv(os.Environ(), target.Env)
	}
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf

	if err := cmd.Start(); err != nil {
		return LaunchResult{}, fmt.Errorf("start target command %q: %w", target.StartCmd[0], err)
	}

	d.mu.Lock()
	d.ownedCmd = cmd
	d.ownedLog = &logBuf
	d.mu.Unlock()

	timeout := d.StartTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if err := d.waitForReady(ctx, baseParsed, target.HealthPath, timeout); err != nil {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		cleanErr := d.Cleanup(cleanCtx, target)
		cleanCancel()
		if cleanErr != nil {
			return LaunchResult{}, fmt.Errorf("%w (cleanup: %v)", err, cleanErr)
		}
		return LaunchResult{}, err
	}

	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	return LaunchResult{
		BaseURL: baseParsed.String(),
		PID:     pid,
		Owned:   true,
		Detail:  fmt.Sprintf("launched %s (pid=%d)", target.StartCmd[0], pid),
	}, nil
}

func (d *HTTPAppDriver) waitForReady(ctx context.Context, base *url.URL, healthPath string, timeout time.Duration) error {
	path := strings.TrimSpace(healthPath)
	if path == "" {
		path = "/"
	}
	endpoint, err := resolveEndpointURL(base, path)
	if err != nil {
		return err
	}

	deadline := time.Now().Add(timeout)
	client := d.httpClient()
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := client.Do(req)
		if doErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
			lastErr = fmt.Errorf("health probe returned HTTP %d", resp.StatusCode)
		} else {
			lastErr = doErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("target %s not ready within %s: %v", endpoint, timeout, lastErr)
}

// Doctor verifies the target endpoint responds cleanly to a read-only probe.
func (d *HTTPAppDriver) Doctor(ctx context.Context, target AppTarget) (DoctorReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	baseParsed, err := validateHTTPBaseURL(target.BaseURL)
	if err != nil {
		return DoctorReport{Healthy: false, Summary: err.Error()}, err
	}

	path := strings.TrimSpace(target.HealthPath)
	if path == "" {
		path = "/"
	}
	endpoint, err := resolveEndpointURL(baseParsed, path)
	if err != nil {
		return DoctorReport{Healthy: false, Summary: err.Error()}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return DoctorReport{Healthy: false, Summary: err.Error()}, err
	}
	resp, err := d.httpClient().Do(req)
	if err != nil {
		return DoctorReport{
			Healthy: false,
			Checks:  map[string]string{"reachable": "false", "endpoint": endpoint},
			Summary: fmt.Sprintf("doctor probe failed: %v", err),
		}, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	healthy := resp.StatusCode < 500
	if strings.TrimSpace(target.HealthPath) != "" {
		healthy = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	checks := map[string]string{
		"reachable":  "true",
		"endpoint":   endpoint,
		"statusCode": fmt.Sprintf("%d", resp.StatusCode),
	}
	summary := fmt.Sprintf("doctor healthy: GET %s -> HTTP %d", path, resp.StatusCode)
	if !healthy {
		summary = fmt.Sprintf("doctor unhealthy: GET %s -> HTTP %d", path, resp.StatusCode)
	}
	return DoctorReport{Healthy: healthy, Checks: checks, Summary: summary}, nil
}

// Drive exercises all routes declared by recipe via live HTTP GET probes.
func (d *HTTPAppDriver) Drive(ctx context.Context, target AppTarget, recipe FeatureRecipe) (DriveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	baseParsed, err := validateHTTPBaseURL(target.BaseURL)
	if err != nil {
		return DriveResult{}, err
	}

	routes := recipe.Routes
	if len(routes) == 0 {
		routes = []string{"/"}
	}

	client := d.httpClient()
	sideEffects := make(map[string]string, len(routes))
	passed := true
	var failures []string

	for _, route := range routes {
		endpoint, err := resolveEndpointURL(baseParsed, route)
		if err != nil {
			passed = false
			failures = append(failures, err.Error())
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return DriveResult{}, err
		}
		resp, err := client.Do(req)
		if err != nil {
			passed = false
			failures = append(failures, fmt.Sprintf("%s: %v", route, err))
			sideEffects[route] = "error"
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			passed = false
			failures = append(failures, fmt.Sprintf("%s read error: %v", route, readErr))
			continue
		}
		sideEffects[route] = fmt.Sprintf("HTTP %d (%d bytes)", resp.StatusCode, len(body))
		if resp.StatusCode >= 400 {
			passed = false
			failures = append(failures, fmt.Sprintf("%s returned HTTP %d", route, resp.StatusCode))
		}
	}

	steps := len(recipe.Steps)
	if steps == 0 {
		steps = len(routes)
	}
	summary := fmt.Sprintf("drove %d route(s) for recipe %q", len(routes), recipe.ID)
	if !passed {
		summary = fmt.Sprintf("recipe %q failed: %s", recipe.ID, strings.Join(failures, "; "))
	}
	return DriveResult{
		RecipeID:      recipe.ID,
		Passed:        passed,
		StepsExecuted: steps,
		Summary:       summary,
		SideEffects:   sideEffects,
	}, nil
}

// Evidence persists a structured JSON drive receipt under target.EvidenceDir when configured.
func (d *HTTPAppDriver) Evidence(_ context.Context, target AppTarget, recipe FeatureRecipe, drive DriveResult) (EvidenceBundle, error) {
	bundle := EvidenceBundle{
		RecipeID: recipe.ID,
		Paths:    append([]string(nil), drive.Artifacts...),
		Notes:    drive.Summary,
	}
	if strings.TrimSpace(target.EvidenceDir) == "" {
		return bundle, nil
	}
	if err := os.MkdirAll(target.EvidenceDir, 0o755); err != nil {
		return EvidenceBundle{}, fmt.Errorf("create evidence dir %q: %w", target.EvidenceDir, err)
	}

	safeID := slugifyRecipeID(recipe.ID)
	if safeID == "" {
		safeID = "recipe"
	}
	outPath := filepath.Join(target.EvidenceDir, safeID+"-evidence.json")
	payload, err := json.MarshalIndent(struct {
		RecipeID    string            `json:"recipeId"`
		Title       string            `json:"title"`
		TargetURL   string            `json:"targetUrl"`
		Passed      bool              `json:"passed"`
		Summary     string            `json:"summary"`
		SideEffects map[string]string `json:"sideEffects,omitempty"`
		RecordedAt  time.Time         `json:"recordedAt"`
	}{
		RecipeID:    recipe.ID,
		Title:       recipe.Title,
		TargetURL:   target.BaseURL,
		Passed:      drive.Passed,
		Summary:     drive.Summary,
		SideEffects: drive.SideEffects,
		RecordedAt:  time.Now().UTC(),
	}, "", "  ")
	if err != nil {
		return EvidenceBundle{}, err
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		return EvidenceBundle{}, fmt.Errorf("write evidence %q: %w", outPath, err)
	}
	bundle.Paths = append(bundle.Paths, outPath)
	return bundle, nil
}

// Cleanup terminates only the subprocess owned by this driver instance.
func (d *HTTPAppDriver) Cleanup(_ context.Context, _ AppTarget) error {
	d.mu.Lock()
	cmd := d.ownedCmd
	d.ownedCmd = nil
	d.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	return nil
}

// CommandRunner executes external subprocesses for BrowserCommandDriver.
type CommandRunner interface {
	Run(ctx context.Context, workDir string, env map[string]string, name string, args ...string) ([]byte, error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, workDir string, env map[string]string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(env) > 0 {
		cmd.Env = mergeProcessEnv(os.Environ(), env)
	}
	return cmd.CombinedOutput()
}

// BrowserCommandDriver drives live browser verification via headless Chromium, Edge, or Playwright CLI.
type BrowserCommandDriver struct {
	Binary       string
	Mode         string // "chromium" | "playwright" | "custom"
	Args         []string
	Headless     bool
	Timeout      time.Duration
	Runner       CommandRunner
	HTTPFallback *HTTPAppDriver
}

// NewBrowserCommandDriver creates a BrowserCommandDriver with an HTTP helper for app launch/doctor/cleanup.
func NewBrowserCommandDriver(binary, mode string, args ...string) *BrowserCommandDriver {
	if strings.TrimSpace(mode) == "" {
		mode = "chromium"
	}
	return &BrowserCommandDriver{
		Binary:       binary,
		Mode:         mode,
		Args:         args,
		Headless:     true,
		Timeout:      30 * time.Second,
		Runner:       execCommandRunner{},
		HTTPFallback: NewHTTPAppDriver(nil),
	}
}

// DetectBrowserBinary searches PATH for an approved headless Chromium, Chrome, Edge, or Playwright binary.
func DetectBrowserBinary() (string, string, bool) {
	candidates := []struct {
		bin  string
		mode string
	}{
		{"chromium", "chromium"},
		{"chromium-browser", "chromium"},
		{"google-chrome", "chromium"},
		{"chrome", "chromium"},
		{"msedge", "chromium"},
		{"playwright", "playwright"},
	}
	for _, c := range candidates {
		if path, err := exec.LookPath(c.bin); err == nil {
			return path, c.mode, true
		}
	}
	return "", "", false
}

func (b *BrowserCommandDriver) runner() CommandRunner {
	if b.Runner != nil {
		return b.Runner
	}
	return execCommandRunner{}
}

func (b *BrowserCommandDriver) fallback() *HTTPAppDriver {
	if b.HTTPFallback != nil {
		return b.HTTPFallback
	}
	b.HTTPFallback = NewHTTPAppDriver(nil)
	return b.HTTPFallback
}

func (b *BrowserCommandDriver) resolveBinary() (string, string, error) {
	if strings.TrimSpace(b.Binary) != "" {
		mode := strings.TrimSpace(b.Mode)
		if mode == "" {
			mode = "chromium"
		}
		return b.Binary, mode, nil
	}
	bin, mode, ok := DetectBrowserBinary()
	if !ok {
		return "", "", errors.New("no headless chromium/edge/playwright binary found on PATH")
	}
	return bin, mode, nil
}

// Launch ensures a browser command is configured and optionally launches target.StartCmd via HTTPFallback.
func (b *BrowserCommandDriver) Launch(ctx context.Context, target AppTarget) (LaunchResult, error) {
	if _, _, err := b.resolveBinary(); err != nil {
		return LaunchResult{}, err
	}
	return b.fallback().Launch(ctx, target)
}

// Doctor checks browser binary availability and target HTTP reachability.
func (b *BrowserCommandDriver) Doctor(ctx context.Context, target AppTarget) (DoctorReport, error) {
	bin, mode, err := b.resolveBinary()
	if err != nil {
		return DoctorReport{
			Healthy: false,
			Checks:  map[string]string{"browser": "missing"},
			Summary: err.Error(),
		}, nil
	}
	if _, isDefaultExec := b.runner().(execCommandRunner); isDefaultExec {
		if _, lookErr := exec.LookPath(bin); lookErr != nil {
			return DoctorReport{
				Healthy: false,
				Checks:  map[string]string{"browser": bin, "mode": mode, "found": "false"},
				Summary: fmt.Sprintf("browser binary %q not found: %v", bin, lookErr),
			}, nil
		}
	}

	report, err := b.fallback().Doctor(ctx, target)
	if report.Checks == nil {
		report.Checks = make(map[string]string)
	}
	report.Checks["browser"] = bin
	report.Checks["mode"] = mode
	return report, err
}

// Drive executes the configured browser/Playwright subprocess against target for the given recipe.
func (b *BrowserCommandDriver) Drive(ctx context.Context, target AppTarget, recipe FeatureRecipe) (DriveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	bin, mode, err := b.resolveBinary()
	if err != nil {
		return DriveResult{}, err
	}
	baseParsed, err := validateHTTPBaseURL(target.BaseURL)
	if err != nil {
		return DriveResult{}, err
	}

	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	route := "/"
	if len(recipe.Routes) > 0 {
		route = recipe.Routes[0]
	}
	targetURL, err := resolveEndpointURL(baseParsed, route)
	if err != nil {
		return DriveResult{}, err
	}

	env := map[string]string{
		"RELMAN_BASE_URL":  target.BaseURL,
		"RELMAN_TARGET":    targetURL,
		"RELMAN_RECIPE_ID": recipe.ID,
		"RELMAN_ROUTES":    strings.Join(recipe.Routes, ","),
		"RELMAN_SELECTORS": strings.Join(recipe.Selectors, ","),
	}
	for k, v := range target.Env {
		env[k] = v
	}

	args := append([]string(nil), b.Args...)
	var artifacts []string
	switch strings.ToLower(mode) {
	case "playwright":
		if len(args) == 0 {
			args = []string{"test"}
		}
	case "chromium":
		if b.Headless {
			args = append(args, "--headless", "--disable-gpu")
		}
		if strings.TrimSpace(target.EvidenceDir) != "" {
			if mkErr := os.MkdirAll(target.EvidenceDir, 0o755); mkErr == nil {
				shotPath := filepath.Join(target.EvidenceDir, slugifyRecipeID(recipe.ID)+"-screenshot.png")
				args = append(args, "--screenshot="+shotPath)
				artifacts = append(artifacts, shotPath)
			}
		} else {
			args = append(args, "--dump-dom")
		}
		args = append(args, targetURL)
	default:
		// "custom": pass configured args directly with RELMAN_* env variables.
	}

	out, runErr := b.runner().Run(runCtx, target.WorkDir, env, bin, args...)
	if runErr != nil {
		return DriveResult{
			RecipeID:      recipe.ID,
			Passed:        false,
			StepsExecuted: max(1, len(recipe.Steps)),
			Summary:       fmt.Sprintf("%s drive failed: %v (%s)", mode, runErr, strings.TrimSpace(string(out))),
			SideEffects:   map[string]string{"mode": mode, "targetUrl": targetURL},
			Artifacts:     existingPaths(artifacts),
		}, nil
	}

	return DriveResult{
		RecipeID:      recipe.ID,
		Passed:        true,
		StepsExecuted: max(1, len(recipe.Steps)),
		Summary:       fmt.Sprintf("%s drove %s successfully", mode, targetURL),
		SideEffects:   map[string]string{"mode": mode, "targetUrl": targetURL, "outputBytes": fmt.Sprintf("%d", len(out))},
		Artifacts:     existingPaths(artifacts),
	}, nil
}

// Evidence collects browser artifacts and writes a structured evidence receipt under target.EvidenceDir.
func (b *BrowserCommandDriver) Evidence(ctx context.Context, target AppTarget, recipe FeatureRecipe, drive DriveResult) (EvidenceBundle, error) {
	return b.fallback().Evidence(ctx, target, recipe, drive)
}

// Cleanup delegates owned process teardown to the fallback HTTP driver.
func (b *BrowserCommandDriver) Cleanup(ctx context.Context, target AppTarget) error {
	return b.fallback().Cleanup(ctx, target)
}

func existingPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func mergeProcessEnv(base []string, overrides map[string]string) []string {
	env := append([]string(nil), base...)
	for k, v := range overrides {
		env = append(env, k+"="+v)
	}
	return env
}

// VisualCheckSpec configures a PNG visual parity comparison inside ValidationSpec.
type VisualCheckSpec struct {
	Name           string `json:"name,omitempty"`
	BaselinePath   string `json:"baselinePath"`
	ExpectedSHA256 string `json:"expectedSha256,omitempty"`
	CandidatePath  string `json:"candidatePath"`
	DiffOutPath    string `json:"diffOutPath,omitempty"`
	Tolerance      uint8  `json:"tolerance,omitempty"`
}

// OobeeCheckSpec configures an Oobee accessibility gate evaluation inside ValidationSpec.
type OobeeCheckSpec struct {
	Name        string `json:"name,omitempty"`
	RawJSON     []byte `json:"rawJson"`
	MaxModerate int    `json:"maxModerate"`
}

// BennyCheckSpec configures a twice-reproduced bug-fix verification inside ValidationSpec.
type BennyCheckSpec struct {
	Name        string       `json:"name,omitempty"`
	RunBaseline ReproducerFn `json:"-"`
	RunPatched  ReproducerFn `json:"-"`
}

// DriftAuditSpec configures an anti-rot feature drift audit inside ValidationSpec.
type DriftAuditSpec struct {
	Recipes    []FeatureRecipe `json:"recipes,omitempty"`
	RepoSource string          `json:"repoSource,omitempty"`
}

// ValidationSpec describes all multi-way validation legs to execute in Orchestrator.Run.
type ValidationSpec struct {
	ID           string                `json:"id"`
	Target       AppTarget             `json:"target"`
	Driver       AppDriver             `json:"-"`
	HTTPClient   *http.Client          `json:"-"`
	Recipes      []FeatureRecipe       `json:"recipes,omitempty"`
	DriftAudit   *DriftAuditSpec       `json:"driftAudit,omitempty"`
	HTTPProbes   []HTTPProbeSpec       `json:"httpProbes,omitempty"`
	VisualChecks []VisualCheckSpec     `json:"visualChecks,omitempty"`
	OobeeCheck   *OobeeCheckSpec       `json:"oobeeCheck,omitempty"`
	BennyChecks  []BennyCheckSpec      `json:"bennyChecks,omitempty"`
	Benchmarks   []BenchmarkSubmission `json:"benchmarks,omitempty"`
}

// Orchestrator coordinates multi-way application validation probes into a single ValidationReport.
type Orchestrator struct{}

// NewOrchestrator creates a multi-way ValidationReport orchestrator.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{}
}

// Run executes all configured validation layers and aggregates an unblended domain.ValidationReport.
func (o *Orchestrator) Run(ctx context.Context, spec ValidationSpec) (domain.ValidationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		id = fmt.Sprintf("val-%d", time.Now().UTC().UnixNano())
	}

	report := domain.ValidationReport{
		ID:          id,
		TargetURL:   spec.Target.BaseURL,
		GeneratedAt: time.Now().UTC(),
	}

	var ranLiveUI, ranOobee, ranBench, sawBlocked, sawHardFail bool

	if len(spec.Recipes) > 0 {
		driver := spec.Driver
		if driver == nil {
			driver = NewHTTPAppDriver(spec.HTTPClient)
		}
		lifecycle, err := RunFeatureLifecycle(ctx, driver, spec.Target, spec.Recipes)
		if err != nil {
			return domain.ValidationReport{}, err
		}
		ranLiveUI = true
		for _, p := range lifecycle.Probes {
			report.Probes = append(report.Probes, p)
			if p.Verdict == domain.LayerFail {
				if p.Kind == "doctor" {
					sawBlocked = true
				} else {
					sawHardFail = true
				}
			}
		}
	}

	if spec.DriftAudit != nil {
		recipes := spec.DriftAudit.Recipes
		if len(recipes) == 0 {
			recipes = spec.Recipes
		}
		driftRes, err := AuditFeatureDrift(recipes, spec.DriftAudit.RepoSource)
		if err != nil {
			return domain.ValidationReport{}, err
		}
		report.Probes = append(report.Probes, driftRes.Probe)
		if driftRes.Status == DriftStatusBlocked {
			sawBlocked = true
		} else if driftRes.Status == DriftStatusChanged {
			sawHardFail = true
		}
	}

	if len(spec.HTTPProbes) > 0 {
		httpResults, err := ProbeHTTPCompliance(ctx, spec.HTTPClient, spec.Target.BaseURL, spec.HTTPProbes)
		if err != nil {
			return domain.ValidationReport{}, err
		}
		ranLiveUI = true
		for _, p := range httpResults {
			report.Probes = append(report.Probes, p)
			if p.Verdict == domain.LayerFail {
				sawHardFail = true
			}
		}
	}

	for _, vc := range spec.VisualChecks {
		var diffRes VisualDiffResult
		var err error
		if strings.TrimSpace(vc.ExpectedSHA256) != "" {
			diffRes, err = ComparePNGWithSealedBaseline(vc.BaselinePath, vc.ExpectedSHA256, vc.CandidatePath, vc.DiffOutPath, vc.Tolerance)
		} else {
			diffRes, err = ComparePNG(vc.BaselinePath, vc.CandidatePath, vc.DiffOutPath, vc.Tolerance)
		}
		if err != nil {
			return domain.ValidationReport{}, err
		}
		probe := diffRes.Probe
		if strings.TrimSpace(vc.Name) != "" {
			probe.Name = vc.Name
		}
		ranLiveUI = true
		report.Probes = append(report.Probes, probe)
		if probe.Verdict == domain.LayerFail {
			sawHardFail = true
		}
	}

	if spec.OobeeCheck != nil {
		oobeeProbe, err := EvaluateOobeeReport(spec.OobeeCheck.RawJSON, spec.OobeeCheck.MaxModerate)
		if err != nil {
			return domain.ValidationReport{}, err
		}
		if strings.TrimSpace(spec.OobeeCheck.Name) != "" {
			oobeeProbe.Name = spec.OobeeCheck.Name
		}
		ranOobee = true
		report.Probes = append(report.Probes, oobeeProbe)
		if oobeeProbe.Verdict == domain.LayerFail {
			sawHardFail = true
		}
	}

	for _, bc := range spec.BennyChecks {
		bennyRes, err := VerifyBugFix(ctx, bc.Name, bc.RunBaseline, bc.RunPatched)
		if err != nil {
			return domain.ValidationReport{}, err
		}
		ranLiveUI = true
		report.Probes = append(report.Probes, bennyRes.Probe)
		switch bennyRes.Verdict {
		case BennyInconclusive:
			sawBlocked = true
		case BennyNotFixed:
			sawHardFail = true
		}
	}

	for _, bm := range spec.Benchmarks {
		benchRes, err := VetBenchmark(bm)
		if err != nil {
			return domain.ValidationReport{}, err
		}
		ranBench = true
		report.Probes = append(report.Probes, benchRes.Probe)
		if benchRes.Probe.Verdict == domain.LayerFail {
			sawBlocked = true
		}
	}

	report.OverallVerdict, report.OverallLevel = summarizeValidationReport(
		report.Probes, ranLiveUI, ranOobee, ranBench, sawBlocked, sawHardFail,
	)
	return report, nil
}

func summarizeValidationReport(
	probes []domain.ValidationProbeResult,
	ranLiveUI, ranOobee, ranBench, sawBlocked, sawHardFail bool,
) (domain.LayerVerdict, domain.VerificationLevel) {
	if len(probes) == 0 {
		return domain.LayerSkipped, domain.VerifyBlocked
	}
	if sawHardFail {
		return domain.LayerFail, domain.VerifyFailed
	}
	if sawBlocked {
		return domain.LayerFail, domain.VerifyBlocked
	}

	verdict := domain.LayerPass
	for _, p := range probes {
		if p.Verdict == domain.LayerPassNotes {
			verdict = domain.LayerPassNotes
			break
		}
	}

	switch {
	case ranLiveUI:
		return verdict, domain.VerifyLiveUI
	case ranOobee:
		return verdict, domain.VerifyOobee
	case ranBench:
		return verdict, domain.VerifyBenchmarkVetted
	default:
		return verdict, domain.VerifyUnitTest
	}
}
