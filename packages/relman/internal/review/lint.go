package review

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/toolchain"
)

const defaultLintTimeout = 45 * time.Second

// LintConfig configures external multi-language static linters executed during Layer 1 review.
type LintConfig struct {
	RepoRoot     string
	ChangedFiles []string
	ExcludeDirs  []string
	Enabled      []string
	Timeout      time.Duration
	LookPath     func(string) (string, error)
	Executor     CommandExecutor
}

// LintToolResult records execution status and metadata for one external static analyzer.
type LintToolResult struct {
	Tool          string `json:"tool"`
	Language      string `json:"language"`
	Status        string `json:"status"` // "pass", "fail", "unavailable"
	Command       string `json:"command,omitempty"`
	DurationMs    int64  `json:"durationMs"`
	FindingsCount int    `json:"findingsCount"`
	Detail        string `json:"detail,omitempty"`
}

// LintReport aggregates all detected language linters and any parsed proven findings.
type LintReport struct {
	Tools    []LintToolResult       `json:"tools"`
	Findings []domain.ReviewFinding `json:"findings,omitempty"`
	Summary  string                 `json:"summary"`
}

type lintPlan struct {
	tool     string
	language string
	bin      string
	args     []string
}

// RunStaticLinters auto-detects project languages (Go, Python, JS/TS, plus Semgrep) and executes
// available external linters inside cfg.RepoRoot, converting findings into proven ReviewFindings.
func RunStaticLinters(ctx context.Context, cfg LintConfig) (LintReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root := strings.TrimSpace(cfg.RepoRoot)
	if root == "" {
		return LintReport{Summary: "linters skipped: no repository root"}, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return LintReport{}, fmt.Errorf("resolve lint repo root: %w", err)
	}
	if info, statErr := os.Stat(absRoot); statErr != nil || !info.IsDir() {
		return LintReport{}, fmt.Errorf("invalid lint repo root %q", root)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultLintTimeout
	}
	executor := cfg.Executor
	useManagedCache := cfg.LookPath == nil
	lookPath := cfg.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	langs := detectRepoLanguages(absRoot, cfg.ChangedFiles)
	enabled := normalizeEnabledLinters(cfg.Enabled)

	var plans []lintPlan
	var results []LintToolResult
	var findings []domain.ReviewFinding

	addUnavailable := func(tool, lang, reason string) {
		results = append(results, LintToolResult{
			Tool:     tool,
			Language: lang,
			Status:   "unavailable",
			Detail:   reason,
		})
	}

	// Go linters: require go.mod in root so synthetic Go test fixtures without go.mod do not false-fail.
	if (langs.hasGo && wantsLinter(enabled, "go-vet")) || explicitLinter(enabled, "go-vet") {
		if fileExists(filepath.Join(absRoot, "go.mod")) {
			if goBin, lErr := lookTool(absRoot, lookPath, "go"); lErr == nil {
				plans = append(plans, lintPlan{tool: "go-vet", language: "go", bin: goBin, args: []string{"vet", "./..."}})
			} else {
				addUnavailable("go-vet", "go", "go binary not installed")
			}
		} else if explicitLinter(enabled, "go-vet") {
			addUnavailable("go-vet", "go", "go.mod missing in repository root")
		}
	}

	if (langs.hasGo && wantsLinter(enabled, "golangci-lint")) || explicitLinter(enabled, "golangci-lint") {
		if fileExists(filepath.Join(absRoot, "go.mod")) {
			if glBin, lErr := lookToolWithCache(absRoot, lookPath, useManagedCache, "golangci-lint"); lErr == nil {
				plans = append(plans, lintPlan{
					tool:     "golangci-lint",
					language: "go",
					bin:      glBin,
					args:     []string{"run", "--out-format=line-number", "./..."},
				})
			} else {
				addUnavailable("golangci-lint", "go", "golangci-lint not installed")
			}
		}
	}

	// Python linters.
	pyTargets := collectLangTargets(absRoot, cfg.ChangedFiles, ".py", cfg.ExcludeDirs)
	if (langs.hasPython && wantsLinter(enabled, "ruff")) || explicitLinter(enabled, "ruff") {
		if ruffBin, lErr := lookToolWithCache(absRoot, lookPath, useManagedCache, "ruff"); lErr == nil {
			args := buildRuffArgs(absRoot, pyTargets)
			plans = append(plans, lintPlan{tool: "ruff", language: "python", bin: ruffBin, args: args})
		} else {
			addUnavailable("ruff", "python", "ruff not installed")
		}
	}

	if (langs.hasPython && wantsLinter(enabled, "mypy")) || explicitLinter(enabled, "mypy") {
		if mypyBin, lErr := lookTool(absRoot, lookPath, "mypy"); lErr == nil {
			args := []string{"--no-error-summary", "--show-column-numbers"}
			if len(pyTargets) > 0 {
				args = append(args, pyTargets...)
			} else {
				args = append(args, ".")
			}
			plans = append(plans, lintPlan{tool: "mypy", language: "python", bin: mypyBin, args: args})
		} else {
			addUnavailable("mypy", "python", "mypy not installed")
		}
	}

	if (langs.hasPython && wantsLinter(enabled, "bandit")) || explicitLinter(enabled, "bandit") {
		if banditBin, lErr := lookTool(absRoot, lookPath, "bandit"); lErr == nil {
			args := []string{"-q", "-f", "txt", "-r"}
			if len(pyTargets) > 0 {
				args = append(args, pyTargets...)
			} else {
				args = append(args, ".")
			}
			plans = append(plans, lintPlan{tool: "bandit", language: "python", bin: banditBin, args: args})
		} else {
			addUnavailable("bandit", "python", "bandit not installed")
		}
	}

	// Fallback real Python syntax compilation check when changed .py files exist or py-compile is requested.
	if len(pyTargets) > 0 && wantsLinter(enabled, "py-compile") {
		if pyBin, ok := findPythonBinary(absRoot, lookPath); ok {
			args := append([]string{"-m", "py_compile"}, pyTargets...)
			plans = append(plans, lintPlan{tool: "py-compile", language: "python", bin: pyBin, args: args})
		} else if explicitLinter(enabled, "py-compile") {
			addUnavailable("py-compile", "python", "python interpreter not installed")
		}
	}

	// JavaScript / TypeScript linters.
	jsTargets := collectLangTargets(absRoot, cfg.ChangedFiles, ".js", cfg.ExcludeDirs, ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
	if ((langs.hasTS && fileExists(filepath.Join(absRoot, "tsconfig.json")) && wantsLinter(enabled, "tsc")) ||
		explicitLinter(enabled, "tsc")) && fileExists(filepath.Join(absRoot, "tsconfig.json")) {
		if tscBin, lErr := lookTool(absRoot, lookPath, "tsc"); lErr == nil {
			plans = append(plans, lintPlan{tool: "tsc", language: "typescript", bin: tscBin, args: []string{"--noEmit"}})
		} else {
			addUnavailable("tsc", "typescript", "tsc not installed")
		}
	}

	if (langs.hasJS && wantsLinter(enabled, "eslint")) || explicitLinter(enabled, "eslint") {
		if eslintBin, lErr := lookTool(absRoot, lookPath, "eslint"); lErr == nil {
			args := []string{"--format", "compact"}
			if len(jsTargets) > 0 {
				args = append(args, jsTargets...)
			} else {
				args = append(args, ".")
			}
			plans = append(plans, lintPlan{tool: "eslint", language: "javascript", bin: eslintBin, args: args})
		} else {
			addUnavailable("eslint", "javascript", "eslint not installed")
		}
	}

	// Cross-language Semgrep SAST scanner.
	if wantsLinter(enabled, "semgrep") {
		if sgBin, lErr := lookTool(absRoot, lookPath, "semgrep"); lErr == nil {
			args := []string{"--config", "auto", "--quiet", "--error"}
			targets := filterTargetsByExclude(absRoot, cfg.ChangedFiles, cfg.ExcludeDirs)
			if len(targets) > 0 {
				args = append(args, targets...)
			} else {
				args = append(args, ".")
			}
			plans = append(plans, lintPlan{tool: "semgrep", language: "multi", bin: sgBin, args: args})
		} else if explicitLinter(enabled, "semgrep") {
			addUnavailable("semgrep", "multi", "semgrep not installed")
		}
	}

	// Optional Ousterhout architectural slop linter (deslop-please).
	if wantsLinter(enabled, "deslop-please") && (langs.hasGo || langs.hasPython || langs.hasJS || langs.hasTS || langs.hasRust || explicitLinter(enabled, "deslop-please")) {
		if dpBin, lErr := lookToolWithCache(absRoot, lookPath, useManagedCache, "deslop-please"); lErr == nil {
			plans = append(plans, lintPlan{tool: "deslop-please", language: "multi", bin: dpBin, args: []string{"--format", "json", "."}})
		} else if explicitLinter(enabled, "deslop-please") {
			addUnavailable("deslop-please", "multi", "deslop-please not installed (run `relman tools install deslop-please` or `cargo install deslop-please`)")
		}
	}

	seenFinding := make(map[string]bool)
	nextID := 1
	for _, plan := range plans {
		cmdStr := formatArgvCommand(plan.bin, plan.args)
		tStart := time.Now()
		res := ExecuteArgv(ctx, executor, timeout, absRoot, plan.bin, plan.args...)
		durMs := time.Since(tStart).Milliseconds()

		if res.ExitCode == 0 && res.Err == nil {
			results = append(results, LintToolResult{
				Tool:       plan.tool,
				Language:   plan.language,
				Status:     "pass",
				Command:    cmdStr,
				DurationMs: durMs,
				Detail:     "0 issues",
			})
			continue
		}
		if res.ExitCode < 0 || isMissingBinaryOutput(res.ExitCode, res.Output) {
			results = append(results, LintToolResult{
				Tool:       plan.tool,
				Language:   plan.language,
				Status:     "unavailable",
				Command:    cmdStr,
				DurationMs: durMs,
				Detail:     truncateOutput(res.Output, 200),
			})
			continue
		}

		parsed := parseLintFindings(plan.tool, cmdStr, absRoot, cfg.ExcludeDirs, res.Output)
		if len(parsed) == 0 {
			parsed = []domain.ReviewFinding{{
				Layer:        domain.LayerDeslop,
				Axis:         "static-lint:" + plan.tool,
				Severity:     "high",
				Summary:      fmt.Sprintf("%s failed (exit=%d)", plan.tool, res.ExitCode),
				Evidence:     truncateOutput(strings.TrimSpace(res.Output), 400),
				ReproCommand: cmdStr,
				ReproOutput:  truncateOutput(res.Output, 1024),
				Proven:       true,
				Confidence:   ConfidenceCodeScriptFailed,
			}}
		}

		addedForTool := 0
		for _, f := range parsed {
			key := fmt.Sprintf("%s|%s|%d|%s", plan.tool, f.File, f.Line, f.Summary)
			if seenFinding[key] {
				continue
			}
			seenFinding[key] = true
			f.ID = fmt.Sprintf("LINT-%03d", nextID)
			nextID++
			findings = append(findings, f)
			addedForTool++
		}

		results = append(results, LintToolResult{
			Tool:          plan.tool,
			Language:      plan.language,
			Status:        "fail",
			Command:       cmdStr,
			DurationMs:    durMs,
			FindingsCount: addedForTool,
			Detail:        fmt.Sprintf("%d issue(s) found", addedForTool),
		})
	}

	return LintReport{
		Tools:    results,
		Findings: findings,
		Summary:  formatLintSummary(results),
	}, nil
}

type repoLanguages struct {
	hasGo     bool
	hasPython bool
	hasJS     bool
	hasTS     bool
	hasRust   bool
}

func detectRepoLanguages(absRoot string, changedFiles []string) repoLanguages {
	var l repoLanguages
	if fileExists(filepath.Join(absRoot, "go.mod")) {
		l.hasGo = true
	}
	for _, pyMarker := range []string{"pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile"} {
		if fileExists(filepath.Join(absRoot, pyMarker)) {
			l.hasPython = true
			break
		}
	}
	if fileExists(filepath.Join(absRoot, "package.json")) {
		l.hasJS = true
	}
	if fileExists(filepath.Join(absRoot, "tsconfig.json")) {
		l.hasJS = true
		l.hasTS = true
	}
	if fileExists(filepath.Join(absRoot, "Cargo.toml")) {
		l.hasRust = true
	}

	for _, rel := range changedFiles {
		lower := strings.ToLower(strings.TrimSpace(rel))
		switch filepath.Ext(lower) {
		case ".go":
			l.hasGo = true
		case ".py", ".pyi":
			l.hasPython = true
		case ".ts", ".tsx":
			l.hasJS = true
			l.hasTS = true
		case ".js", ".jsx", ".mjs", ".cjs":
			l.hasJS = true
		case ".rs":
			l.hasRust = true
		}
	}
	return l
}

func normalizeEnabledLinters(enabled []string) map[string]bool {
	if len(enabled) == 0 {
		return nil
	}
	out := make(map[string]bool, len(enabled))
	for _, raw := range enabled {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if tok == "auto" || tok == "all" {
			return nil
		}
		out[tok] = true
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func wantsLinter(enabled map[string]bool, name string) bool {
	if enabled == nil {
		return true
	}
	return enabled[strings.ToLower(name)]
}

func explicitLinter(enabled map[string]bool, name string) bool {
	return enabled != nil && enabled[strings.ToLower(name)]
}

func buildRuffArgs(absRoot string, pyTargets []string) []string {
	args := []string{"check"}
	if !hasRepoRuffConfig(absRoot) {
		args = append(args, "--select", "E,F,W,S")
	}
	args = append(args, "--output-format=concise")
	if len(pyTargets) > 0 {
		return append(args, pyTargets...)
	}
	return append(args, ".")
}

func hasRepoRuffConfig(absRoot string) bool {
	if fileExists(filepath.Join(absRoot, "ruff.toml")) || fileExists(filepath.Join(absRoot, ".ruff.toml")) {
		return true
	}
	if raw, err := os.ReadFile(filepath.Join(absRoot, "pyproject.toml")); err == nil {
		return strings.Contains(string(raw), "[tool.ruff")
	}
	return false
}

func lookToolWithCache(absRoot string, lookPath func(string) (string, error), useManagedCache bool, name string) (string, error) {
	if p, err := lookTool(absRoot, lookPath, name); err == nil {
		return p, nil
	}
	if useManagedCache {
		if cached, ok := toolchain.ResolveManagedTool(name); ok {
			return cached, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func lookTool(absRoot string, lookPath func(string) (string, error), name string) (string, error) {
	if p, err := lookPath(name); err == nil && strings.TrimSpace(p) != "" {
		return p, nil
	}
	localBin := filepath.Join(absRoot, "node_modules", ".bin", name)
	candidates := []string{localBin}
	if runtime.GOOS == "windows" {
		candidates = append([]string{localBin + ".cmd", localBin + ".exe"}, candidates...)
	}
	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func findPythonBinary(absRoot string, lookPath func(string) (string, error)) (string, bool) {
	if venvBin := findLocalVenvPython(absRoot); venvBin != "" {
		return venvBin, true
	}
	candidates := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		candidates = []string{"python", "python3"}
	}
	for _, name := range candidates {
		if p, err := lookPath(name); err == nil {
			trimmed := strings.TrimSpace(p)
			if trimmed != "" && !isWindowsAppsStub(trimmed) {
				return trimmed, true
			}
		}
	}
	return "", false
}

func findLocalVenvPython(absRoot string) string {
	root := strings.TrimSpace(absRoot)
	if root == "" {
		return ""
	}
	relCandidates := []string{
		filepath.Join(".venv", "bin", "python3"),
		filepath.Join(".venv", "bin", "python"),
		filepath.Join("venv", "bin", "python3"),
		filepath.Join("venv", "bin", "python"),
	}
	if runtime.GOOS == "windows" {
		relCandidates = []string{
			filepath.Join(".venv", "Scripts", "python.exe"),
			filepath.Join("venv", "Scripts", "python.exe"),
		}
	}
	for _, rel := range relCandidates {
		cand := filepath.Join(root, rel)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func isWindowsAppsStub(path string) bool {
	return strings.Contains(strings.ToLower(filepath.ToSlash(path)), "/microsoft/windowsapps/")
}

func collectLangTargets(absRoot string, changedFiles []string, firstExt string, excludeDirs []string, extraExts ...string) []string {
	allowed := map[string]bool{strings.ToLower(firstExt): true}
	for _, e := range extraExts {
		allowed[strings.ToLower(e)] = true
	}
	var matching []string
	for _, rel := range changedFiles {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./")
		if clean == "" {
			continue
		}
		if !allowed[strings.ToLower(filepath.Ext(clean))] {
			continue
		}
		full := filepath.Join(absRoot, filepath.FromSlash(clean))
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			matching = append(matching, clean)
		}
	}
	return filterTargetsByExclude(absRoot, matching, excludeDirs)
}

func filterTargetsByExclude(absRoot string, relPaths, excludeDirs []string) []string {
	if len(relPaths) == 0 {
		return nil
	}
	kept, _, err := FilterPaths(absRoot, relPaths, excludeDirs)
	if err != nil {
		return relPaths
	}
	return kept
}

func formatLintSummary(tools []LintToolResult) string {
	if len(tools) == 0 {
		return ""
	}
	parts := make([]string, 0, len(tools))
	for _, t := range tools {
		parts = append(parts, fmt.Sprintf("%s=%s", t.Tool, t.Status))
	}
	return "linters: " + strings.Join(parts, ", ")
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
