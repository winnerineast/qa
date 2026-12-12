package formal

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/toolchain"
)

const defaultFormalExecTimeout = 60 * time.Second

// TLAModuleSpec describes a discovered TLA+ specification and its optional TLC model config.
type TLAModuleSpec struct {
	Path          string   `json:"path"`
	ConfigPath    string   `json:"configPath,omitempty"`
	ModuleName    string   `json:"moduleName"`
	SyncCommitSHA string   `json:"syncCommitSha,omitempty"`
	Invariants    []string `json:"invariants,omitempty"`
	HasInit       bool     `json:"hasInit"`
	HasNext       bool     `json:"hasNext"`
	HasSpec       bool     `json:"hasSpec"`
}

// TLAModuleResult captures static and TLC model-checking results for a single TLA+ module.
type TLAModuleResult struct {
	Path              string              `json:"path"`
	ConfigPath        string              `json:"configPath,omitempty"`
	ModuleName        string              `json:"moduleName"`
	SyncCommitSHA     string              `json:"syncCommitSha,omitempty"`
	SyncDrift         bool                `json:"syncDrift,omitempty"`
	StaticErrors      []string            `json:"staticErrors,omitempty"`
	StatesGenerated   int                 `json:"statesGenerated,omitempty"`
	DistinctStates    int                 `json:"distinctStates,omitempty"`
	ViolatedInvariant string              `json:"violatedInvariant,omitempty"`
	Counterexample    []string            `json:"counterexample,omitempty"`
	Verdict           domain.LayerVerdict `json:"verdict"`
	ToolUsed          string              `json:"toolUsed,omitempty"`
	Summary           string              `json:"summary"`
	DurationMs        int64               `json:"durationMs"`
}

// TLACheckRequest configures external TLA+ discovery and optional TLC model checking.
type TLACheckRequest struct {
	RepoRoot        string
	TLAFile         string
	ConfigFile      string
	TLCJarPath      string
	ExpectedSyncSHA string
	ExcludeDirs     []string
	Timeout         time.Duration
	LookPath        func(string) (string, error)
	Executor        review.CommandExecutor
}

// TLACheckResult summarizes all TLA+ modules audited or model-checked in a repository.
type TLACheckResult struct {
	Verdict       domain.LayerVerdict `json:"verdict"`
	ToolUsed      string              `json:"toolUsed,omitempty"`
	ToolAvailable bool                `json:"toolAvailable"`
	Modules       []TLAModuleResult   `json:"modules,omitempty"`
	Summary       string              `json:"summary"`
	GeneratedAt   time.Time           `json:"generatedAt"`
}

var (
	tlaModuleHeaderRe = regexp.MustCompile(`(?m)^-{4,}\s*MODULE\s+([A-Za-z0-9_]+)\s*-{4,}\s*$`)
	tlaModuleFooterRe = regexp.MustCompile(`(?m)^={4,}\s*$`)
	tlaSyncSHARe      = regexp.MustCompile(`(?im)^\s*\\\*\s*@relman-sync-sha\s+([0-9a-f]{6,64})\b`)
	tlaInitDefRe      = regexp.MustCompile(`(?m)^Init\s*==`)
	tlaNextDefRe      = regexp.MustCompile(`(?m)^Next\s*==`)
	tlaSpecDefRe      = regexp.MustCompile(`(?m)^Spec\s*==`)
	tlcStatesRe       = regexp.MustCompile(`(\d+)\s+states generated,\s+(\d+)\s+distinct states found`)
	tlcViolationRe    = regexp.MustCompile(`Error:\s+(?:Invariant\s+([A-Za-z0-9_]+)\s+is violated|Deadlock reached)`)
	tlcStateHeaderRe  = regexp.MustCompile(`^State\s+\d+:`)
)

// DiscoverTLAModules scans repoRoot for TLA+ (.tla) modules while respecting walkFilter exclusions.
func DiscoverTLAModules(repoRoot string, excludeDirs []string) ([]TLAModuleSpec, error) {
	root := strings.TrimSpace(repoRoot)
	if root == "" {
		return nil, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve TLA+ repo root: %w", err)
	}
	if info, statErr := os.Stat(absRoot); statErr != nil || !info.IsDir() {
		return nil, fmt.Errorf("invalid TLA+ repo root %q", repoRoot)
	}

	var relTLAFiles []string
	err = filepath.WalkDir(absRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == ".lake" || name == ".venv" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(d.Name()), ".tla") {
			rel, relErr := filepath.Rel(absRoot, path)
			if relErr == nil {
				relTLAFiles = append(relTLAFiles, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	effectiveExcludes := append(append([]string(nil), excludeDirs...), ".lake")
	kept, _, err := review.FilterPaths(absRoot, relTLAFiles, effectiveExcludes)
	if err != nil {
		return nil, err
	}

	specs := make([]TLAModuleSpec, 0, len(kept))
	for _, rel := range kept {
		absFile := filepath.Join(absRoot, filepath.FromSlash(rel))
		spec, parseErr := inspectTLAModule(absFile, "")
		if parseErr != nil {
			return nil, parseErr
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// RunTLACheck audits TLA+ modules statically (structure + @relman-sync-sha drift) and runs
// external TLC model checking whenever `tlc` or Java + `tla2tools.jar` is available.
func RunTLACheck(ctx context.Context, req TLACheckRequest) (TLACheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()

	var specs []TLAModuleSpec
	if trimmedFile := strings.TrimSpace(req.TLAFile); trimmedFile != "" {
		absFile := trimmedFile
		if !filepath.IsAbs(absFile) && strings.TrimSpace(req.RepoRoot) != "" {
			absFile = filepath.Join(req.RepoRoot, trimmedFile)
		}
		if abs, err := filepath.Abs(absFile); err == nil {
			absFile = abs
		}
		spec, err := inspectTLAModule(absFile, strings.TrimSpace(req.ConfigFile))
		if err != nil {
			return TLACheckResult{}, err
		}
		specs = append(specs, spec)
	} else {
		discovered, err := DiscoverTLAModules(req.RepoRoot, req.ExcludeDirs)
		if err != nil {
			return TLACheckResult{}, err
		}
		specs = discovered
	}

	if len(specs) == 0 {
		return TLACheckResult{
			Verdict:     domain.LayerSkipped,
			Summary:     "skipped: no TLA+ (.tla) modules found",
			GeneratedAt: now,
		}, nil
	}

	lookPath := req.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultFormalExecTimeout
	}
	executor := req.Executor

	toolName, toolBin, prefixArgs, toolAvailable := resolveTLCRunner(req.RepoRoot, req.TLCJarPath, lookPath, req.LookPath == nil)

	results := make([]TLAModuleResult, 0, len(specs))
	for _, spec := range specs {
		modRes := evaluateSingleTLAModule(ctx, spec, req.ExpectedSyncSHA, toolName, toolBin, prefixArgs, toolAvailable, timeout, executor)
		results = append(results, modRes)
	}

	verdict, summary := summarizeTLAResults(results, toolName, toolAvailable)
	return TLACheckResult{
		Verdict:       verdict,
		ToolUsed:      toolName,
		ToolAvailable: toolAvailable,
		Modules:       results,
		Summary:       summary,
		GeneratedAt:   now,
	}, nil
}

func inspectTLAModule(absPath, explicitCfg string) (TLAModuleSpec, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return TLAModuleSpec{}, fmt.Errorf("read TLA+ module %q: %w", absPath, err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	spec := TLAModuleSpec{
		Path:    absPath,
		HasInit: tlaInitDefRe.MatchString(text),
		HasNext: tlaNextDefRe.MatchString(text),
		HasSpec: tlaSpecDefRe.MatchString(text),
	}
	if m := tlaModuleHeaderRe.FindStringSubmatch(text); m != nil {
		spec.ModuleName = m[1]
	}
	if m := tlaSyncSHARe.FindStringSubmatch(text); m != nil {
		spec.SyncCommitSHA = strings.TrimSpace(m[1])
	}

	cfgPath := explicitCfg
	if cfgPath == "" {
		stem := strings.TrimSuffix(absPath, filepath.Ext(absPath))
		cand := stem + ".cfg"
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			cfgPath = cand
		}
	} else if !filepath.IsAbs(cfgPath) {
		cfgPath = filepath.Join(filepath.Dir(absPath), cfgPath)
	}
	if cfgPath != "" {
		spec.ConfigPath = cfgPath
		if cfgBytes, readErr := os.ReadFile(cfgPath); readErr == nil {
			spec.Invariants = parseTLCConfigInvariants(string(cfgBytes))
		}
	}
	return spec, nil
}

func parseTLCConfigInvariants(cfg string) []string {
	var invs []string
	lines := strings.Split(strings.ReplaceAll(cfg, "\r\n", "\n"), "\n")
	inInvSection := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, `\*`) {
			inInvSection = false
			continue
		}
		if strings.HasPrefix(trimmed, "INVARIANT") || strings.HasPrefix(trimmed, "INVARIANTS") {
			fields := strings.Fields(trimmed)
			if len(fields) > 1 {
				invs = append(invs, fields[1:]...)
			}
			inInvSection = true
			continue
		}
		upper := strings.ToUpper(trimmed)
		if strings.HasPrefix(upper, "INIT") || strings.HasPrefix(upper, "NEXT") ||
			strings.HasPrefix(upper, "SPECIFICATION") || strings.HasPrefix(upper, "CONSTANT") ||
			strings.HasPrefix(upper, "PROPERTY") || strings.HasPrefix(upper, "CONSTRAINT") {
			inInvSection = false
			continue
		}
		if inInvSection {
			invs = append(invs, strings.Fields(trimmed)...)
		}
	}
	return invs
}

func resolveTLCRunner(repoRoot, explicitJar string, lookPath func(string) (string, error), useManagedCache bool) (string, string, []string, bool) {
	if tlcBin, err := lookPath("tlc"); err == nil && strings.TrimSpace(tlcBin) != "" {
		return "tlc", tlcBin, nil, true
	}

	jarCandidates := []string{
		strings.TrimSpace(explicitJar),
		strings.TrimSpace(os.Getenv("TLA2TOOLS_JAR")),
	}
	if strings.TrimSpace(repoRoot) != "" {
		jarCandidates = append(jarCandidates, filepath.Join(repoRoot, "tools", "tla2tools.jar"))
	}
	if useManagedCache {
		if managedJar, ok := toolchain.ResolveManagedTool("tla2tools"); ok {
			jarCandidates = append(jarCandidates, managedJar)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		jarCandidates = append(jarCandidates, filepath.Join(home, ".tla", "tla2tools.jar"))
	}

	var foundJar string
	for _, c := range jarCandidates {
		if c == "" {
			continue
		}
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			foundJar = c
			break
		}
	}
	if foundJar == "" {
		return "", "", nil, false
	}

	javaBin, err := lookPath("java")
	if err != nil || strings.TrimSpace(javaBin) == "" {
		return "", "", nil, false
	}
	return "java+tla2tools", javaBin, []string{"-cp", foundJar, "tlc2.TLC"}, true
}

func evaluateSingleTLAModule(
	ctx context.Context,
	spec TLAModuleSpec,
	expectedSyncSHA string,
	toolName string,
	toolBin string,
	prefixArgs []string,
	toolAvailable bool,
	timeout time.Duration,
	executor review.CommandExecutor,
) TLAModuleResult {
	start := time.Now()
	res := TLAModuleResult{
		Path:          spec.Path,
		ConfigPath:    spec.ConfigPath,
		ModuleName:    spec.ModuleName,
		SyncCommitSHA: spec.SyncCommitSHA,
		ToolUsed:      toolName,
	}

	rawBytes, _ := os.ReadFile(spec.Path)
	rawText := strings.ReplaceAll(string(rawBytes), "\r\n", "\n")
	if spec.ModuleName == "" {
		res.StaticErrors = append(res.StaticErrors, "missing ---- MODULE <Name> ---- header")
	}
	if !tlaModuleFooterRe.MatchString(rawText) {
		res.StaticErrors = append(res.StaticErrors, "missing ==== module terminator")
	}
	if !spec.HasSpec && (!spec.HasInit || !spec.HasNext) {
		res.StaticErrors = append(res.StaticErrors, "module defines neither Spec nor Init/Next relation")
	}

	expected := strings.TrimSpace(expectedSyncSHA)
	if expected != "" && spec.SyncCommitSHA != "" && !syncSHAMatches(expected, spec.SyncCommitSHA) {
		res.SyncDrift = true
	}

	if len(res.StaticErrors) > 0 {
		res.Verdict = domain.LayerFail
		res.Summary = fmt.Sprintf("TLA+ static check failed on %s: %s", filepath.Base(spec.Path), strings.Join(res.StaticErrors, "; "))
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	if !toolAvailable {
		res.Verdict = domain.LayerSkipped
		note := ""
		if res.SyncDrift {
			note = fmt.Sprintf(" [SYNC-DRIFT: module @relman-sync-sha=%s != %s]", spec.SyncCommitSHA, expected)
		}
		res.Summary = fmt.Sprintf("TLA+ structure valid for module %s, skipped TLC (install `tlc` or set TLA2TOOLS_JAR)%s", spec.ModuleName, note)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	cfgPath := spec.ConfigPath
	var tempDir string
	if cfgPath == "" {
		td, err := os.MkdirTemp("", "relman-tlc-*")
		if err != nil {
			res.Verdict = domain.LayerFail
			res.Summary = fmt.Sprintf("create temp TLC config: %v", err)
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		tempDir = td
		defer os.RemoveAll(tempDir)
		cfgPath = filepath.Join(tempDir, spec.ModuleName+".cfg")
		var cfgBody strings.Builder
		if spec.HasSpec {
			cfgBody.WriteString("SPECIFICATION Spec\n")
		} else {
			cfgBody.WriteString("INIT Init\nNEXT Next\n")
		}
		if writeErr := os.WriteFile(cfgPath, []byte(cfgBody.String()), 0o600); writeErr != nil {
			res.Verdict = domain.LayerFail
			res.Summary = fmt.Sprintf("write temp TLC config: %v", writeErr)
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
	}

	args := append([]string(nil), prefixArgs...)
	args = append(args, "-deadlock", "-workers", "auto", "-config", cfgPath, spec.Path)

	execRes := review.ExecuteArgv(ctx, executor, timeout, filepath.Dir(spec.Path), toolBin, args...)
	res.StatesGenerated, res.DistinctStates = parseTLCStateCounts(execRes.Output)

	if execRes.ExitCode == 0 && execRes.Err == nil && !tlcViolationRe.MatchString(execRes.Output) {
		if res.SyncDrift {
			res.Verdict = domain.LayerPassNotes
			res.Summary = fmt.Sprintf("TLC passed (%d states, %d distinct) with SYNC-DRIFT (%s != %s)",
				res.StatesGenerated, res.DistinctStates, spec.SyncCommitSHA, expected)
		} else {
			res.Verdict = domain.LayerPass
			res.Summary = fmt.Sprintf("TLC passed for %s (%d states generated, %d distinct)",
				spec.ModuleName, res.StatesGenerated, res.DistinctStates)
		}
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	if m := tlcViolationRe.FindStringSubmatch(execRes.Output); m != nil {
		if m[1] != "" {
			res.ViolatedInvariant = m[1]
		} else {
			res.ViolatedInvariant = "Deadlock"
		}
	}
	res.Counterexample = parseTLCCounterexample(execRes.Output)
	res.Verdict = domain.LayerFail
	if res.ViolatedInvariant != "" {
		res.Summary = fmt.Sprintf("TLC violated %s on %s (%d counterexample steps)",
			res.ViolatedInvariant, spec.ModuleName, len(res.Counterexample))
	} else {
		res.Summary = fmt.Sprintf("TLC failed on %s (exit=%d)", spec.ModuleName, execRes.ExitCode)
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func parseTLCStateCounts(out string) (int, int) {
	m := tlcStatesRe.FindStringSubmatch(out)
	if m == nil {
		return 0, 0
	}
	gen, _ := strconv.Atoi(m[1])
	dist, _ := strconv.Atoi(m[2])
	return gen, dist
}

func parseTLCCounterexample(out string) []string {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	var steps []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			steps = append(steps, strings.Join(cur, " | "))
			cur = nil
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if tlcStateHeaderRe.MatchString(trimmed) {
			flush()
			cur = append(cur, trimmed)
			continue
		}
		if len(cur) > 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "Finished in ") {
				flush()
				continue
			}
			cur = append(cur, trimmed)
		}
	}
	flush()
	return steps
}

func summarizeTLAResults(results []TLAModuleResult, toolName string, toolAvailable bool) (domain.LayerVerdict, string) {
	failCount, notesCount, passCount, skipCount := 0, 0, 0, 0
	for _, r := range results {
		switch r.Verdict {
		case domain.LayerFail:
			failCount++
		case domain.LayerPassNotes:
			notesCount++
		case domain.LayerPass:
			passCount++
		case domain.LayerSkipped:
			skipCount++
		}
	}
	switch {
	case failCount > 0:
		return domain.LayerFail, fmt.Sprintf("TLA+/TLC failed on %d/%d module(s)", failCount, len(results))
	case passCount == 0 && notesCount == 0 && skipCount == len(results):
		return domain.LayerSkipped, fmt.Sprintf("TLA+ static audit passed for %d module(s), TLC skipped (tlc/TLA2TOOLS_JAR not available)", len(results))
	case notesCount > 0:
		return domain.LayerPassNotes, fmt.Sprintf("TLC passed via %s across %d module(s) with %d sync-drift note(s)", toolName, len(results), notesCount)
	default:
		_ = toolAvailable
		return domain.LayerPass, fmt.Sprintf("TLC passed via %s across %d module(s)", toolName, len(results))
	}
}

func syncSHAMatches(expected, actual string) bool {
	e := strings.ToLower(strings.TrimSpace(expected))
	a := strings.ToLower(strings.TrimSpace(actual))
	if e == "" || a == "" {
		return true
	}
	return strings.HasPrefix(e, a) || strings.HasPrefix(a, e)
}
