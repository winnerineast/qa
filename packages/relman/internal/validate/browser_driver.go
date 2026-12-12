// Package validate note (browser_driver.go): frozen for standalone Gate-Only compatibility.
// Full-Suite deployments delegate Playwright browser execution to the Sovereign Lab and import proof-receipt.v1.
package validate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultBrowserStageTimeout = 60 * time.Second

// SubprocessAppDriver implements AppDriver by delegating Launch, Doctor, Drive, Evidence,
// and Cleanup stages to an external Playwright/CDP browser verification CLI command.
type SubprocessAppDriver struct {
	Command      []string
	WorkDir      string
	StageTimeout time.Duration

	mu           sync.Mutex
	knownFiles   map[string]bool
	lastArtifacts map[string][]string
}

// NewSubprocessAppDriver constructs a SubprocessAppDriver from a command vector and optional workDir.
func NewSubprocessAppDriver(command []string, workDir string) (*SubprocessAppDriver, error) {
	cleaned := make([]string, 0, len(command))
	for _, tok := range command {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, errors.New("browser driver command must not be empty")
	}
	return &SubprocessAppDriver{
		Command:       cleaned,
		WorkDir:       strings.TrimSpace(workDir),
		StageTimeout:  defaultBrowserStageTimeout,
		knownFiles:    make(map[string]bool),
		lastArtifacts: make(map[string][]string),
	}, nil
}

// ParseBrowserCommand splits a shell-like browser automation command string into argv tokens.
func ParseBrowserCommand(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("browser command is empty")
	}
	var args []string
	var cur strings.Builder
	var quote byte
	inTok := false

	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			if ch == '\\' && i+1 < len(trimmed) && quote == '"' && (trimmed[i+1] == '"' || trimmed[i+1] == '\\') {
				i++
				cur.WriteByte(trimmed[i])
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			inTok = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(ch)
		inTok = true
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in browser command")
	}
	if inTok {
		args = append(args, cur.String())
	}
	return args, nil
}

// Launch invokes the configured browser driver with RELMAN_STAGE=launch and verifies target URL readiness.
func (d *SubprocessAppDriver) Launch(ctx context.Context, target AppTarget) (LaunchResult, error) {
	if _, err := validateHTTPBaseURL(target.BaseURL); err != nil {
		return LaunchResult{}, err
	}
	d.snapshotEvidenceDir(target.EvidenceDir)
	out, err := d.runStage(ctx, "launch", target, FeatureRecipe{})
	if err != nil {
		return LaunchResult{}, fmt.Errorf("browser launch failed: %w", err)
	}
	return LaunchResult{
		BaseURL: target.BaseURL,
		Owned:   true,
		Detail:  firstNonEmptyDetail(out, fmt.Sprintf("launched browser driver %s", d.Command[0])),
	}, nil
}

// Doctor executes RELMAN_STAGE=doctor read-only browser diagnostics.
func (d *SubprocessAppDriver) Doctor(ctx context.Context, target AppTarget) (DoctorReport, error) {
	out, err := d.runStage(ctx, "doctor", target, FeatureRecipe{})
	if err != nil {
		return DoctorReport{
			Healthy: false,
			Checks:  map[string]string{"driver": d.Command[0], "error": err.Error()},
			Summary: fmt.Sprintf("browser doctor failed: %v", err),
		}, nil
	}
	return DoctorReport{
		Healthy: true,
		Checks:  map[string]string{"driver": d.Command[0], "baseUrl": target.BaseURL},
		Summary: firstNonEmptyDetail(out, "browser doctor passed"),
	}, nil
}

// Drive executes RELMAN_STAGE=drive for recipe and captures any newly emitted proof artifacts.
func (d *SubprocessAppDriver) Drive(ctx context.Context, target AppTarget, recipe FeatureRecipe) (DriveResult, error) {
	before := snapshotDirFiles(target.EvidenceDir)
	out, err := d.runStage(ctx, "drive", target, recipe)
	created := diffSnapshotFiles(before, snapshotDirFiles(target.EvidenceDir))

	d.mu.Lock()
	if len(created) > 0 {
		d.lastArtifacts[recipe.ID] = created
	}
	d.mu.Unlock()

	if err != nil {
		return DriveResult{
			RecipeID:      recipe.ID,
			Passed:        false,
			StepsExecuted: max(1, len(recipe.Routes)),
			Summary:       fmt.Sprintf("browser drive %s failed: %v", recipe.ID, err),
			Artifacts:     created,
		}, nil
	}
	return DriveResult{
		RecipeID:      recipe.ID,
		Passed:        true,
		StepsExecuted: max(1, len(recipe.Routes)),
		Summary:       firstNonEmptyDetail(out, fmt.Sprintf("browser drive %s passed", recipe.ID)),
		Artifacts:     created,
	}, nil
}

// Evidence collects created artifacts for recipe from EvidenceDir and verifies the evidence stage.
func (d *SubprocessAppDriver) Evidence(ctx context.Context, target AppTarget, recipe FeatureRecipe, drive DriveResult) (EvidenceBundle, error) {
	out, err := d.runStage(ctx, "evidence", target, recipe)
	if err != nil {
		return EvidenceBundle{RecipeID: recipe.ID, Notes: err.Error()}, fmt.Errorf("browser evidence stage failed: %w", err)
	}
	paths := append([]string(nil), drive.Artifacts...)
	if len(paths) == 0 {
		d.mu.Lock()
		paths = append(paths, d.lastArtifacts[recipe.ID]...)
		d.mu.Unlock()
	}
	return EvidenceBundle{
		RecipeID: recipe.ID,
		Paths:    paths,
		Notes:    firstNonEmptyDetail(out, fmt.Sprintf("collected %d browser artifact(s)", len(paths))),
	}, nil
}

// Cleanup runs RELMAN_STAGE=cleanup to tear down owned browser driver resources.
func (d *SubprocessAppDriver) Cleanup(ctx context.Context, target AppTarget) error {
	_, err := d.runStage(ctx, "cleanup", target, FeatureRecipe{})
	return err
}

func (d *SubprocessAppDriver) runStage(ctx context.Context, stage string, target AppTarget, recipe FeatureRecipe) (string, error) {
	if len(d.Command) == 0 {
		return "", errors.New("browser driver command is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := d.StageTimeout
	if timeout <= 0 {
		timeout = defaultBrowserStageTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, d.Command[0], d.Command[1:]...)
	if d.WorkDir != "" {
		cmd.Dir = d.WorkDir
	} else if target.WorkDir != "" {
		cmd.Dir = target.WorkDir
	}

	extraEnv := make(map[string]string, len(target.Env)+8)
	for k, v := range target.Env {
		extraEnv[k] = v
	}
	extraEnv["RELMAN_STAGE"] = stage
	extraEnv["RELMAN_TARGET_URL"] = target.BaseURL
	if target.HealthPath != "" {
		extraEnv["RELMAN_HEALTH_PATH"] = target.HealthPath
	}
	if target.EvidenceDir != "" {
		if mkErr := os.MkdirAll(target.EvidenceDir, 0o755); mkErr != nil {
			return "", fmt.Errorf("create evidence dir %q: %w", target.EvidenceDir, mkErr)
		}
		extraEnv["RELMAN_EVIDENCE_DIR"] = target.EvidenceDir
	}
	if recipe.ID != "" {
		extraEnv["RELMAN_RECIPE_ID"] = recipe.ID
	}
	if len(recipe.Routes) > 0 {
		extraEnv["RELMAN_RECIPE_ROUTES"] = strings.Join(recipe.Routes, ",")
	}
	if len(recipe.Selectors) > 0 {
		extraEnv["RELMAN_RECIPE_SELECTORS"] = strings.Join(recipe.Selectors, ",")
	}
	cmd.Env = mergeProcessEnv(os.Environ(), extraEnv)

	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(combined.String())
		if msg == "" {
			return "", err
		}
		return msg, fmt.Errorf("%w: %s", err, msg)
	}
	return strings.TrimSpace(combined.String()), nil
}

func (d *SubprocessAppDriver) snapshotEvidenceDir(dir string) {
	snap := snapshotDirFiles(dir)
	d.mu.Lock()
	d.knownFiles = snap
	d.mu.Unlock()
}

func snapshotDirFiles(dir string) map[string]bool {
	out := make(map[string]bool)
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return out
	}
	entries, err := os.ReadDir(trimmed)
	if err != nil {
		return out
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			out[filepath.Join(trimmed, entry.Name())] = true
		}
	}
	return out
}

func diffSnapshotFiles(before, after map[string]bool) []string {
	var created []string
	for p := range after {
		if !before[p] {
			created = append(created, p)
		}
	}
	return created
}

func firstNonEmptyDetail(out, fallback string) string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return fallback
	}
	if len(trimmed) > 280 {
		return trimmed[:280] + "..."
	}
	return trimmed
}
