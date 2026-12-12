package formal

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
)

// LeanSoundnessHit flags constructs that weaken or bypass Lean 4 kernel proofs.
type LeanSoundnessHit struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Kind    string `json:"kind"` // "sorry", "admit", "axiom", "unsafe", "extern"
	Excerpt string `json:"excerpt"`
}

// LeanFileAudit captures soundness and theorem metadata parsed from one Lean 4 source file.
type LeanFileAudit struct {
	Path          string             `json:"path"`
	Theorems      []string           `json:"theorems,omitempty"`
	SyncCommitSHA string             `json:"syncCommitSha,omitempty"`
	SyncDrift     bool               `json:"syncDrift,omitempty"`
	UsesMathlib   bool               `json:"usesMathlib,omitempty"`
	ForbiddenHits []LeanSoundnessHit `json:"forbiddenHits,omitempty"`
}

// LeanProjectResult summarizes one Lake project or standalone Lean file check.
type LeanProjectResult struct {
	RootDir       string             `json:"rootDir"`
	Lakefile      string             `json:"lakefile,omitempty"`
	Toolchain     string             `json:"toolchain,omitempty"`
	UsesMathlib   bool               `json:"usesMathlib,omitempty"`
	Files         []LeanFileAudit    `json:"files,omitempty"`
	TheoremsCount int                `json:"theoremsCount"`
	ForbiddenHits []LeanSoundnessHit `json:"forbiddenHits,omitempty"`
	ToolUsed      string             `json:"toolUsed,omitempty"`
	ToolAvailable bool               `json:"toolAvailable"`
	Verdict       domain.LayerVerdict `json:"verdict"`
	Summary       string             `json:"summary"`
	DurationMs    int64              `json:"durationMs"`
}

// LeanCheckRequest configures Lean 4 / Mathlib Proof-Carrying Review verification.
type LeanCheckRequest struct {
	RepoRoot        string
	LeanDir         string
	ExpectedSyncSHA string
	AllowedAxioms   []string
	ExcludeDirs     []string
	Timeout         time.Duration
	LookPath        func(string) (string, error)
	Executor        review.CommandExecutor
}

// LeanCheckResult aggregates soundness audits and kernel build results across discovered Lean proofs.
type LeanCheckResult struct {
	Verdict           domain.LayerVerdict      `json:"verdict"`
	VerificationLevel domain.VerificationLevel `json:"verificationLevel"`
	ToolUsed          string                   `json:"toolUsed,omitempty"`
	ToolAvailable     bool                     `json:"toolAvailable"`
	UsesMathlib       bool                     `json:"usesMathlib,omitempty"`
	Projects          []LeanProjectResult      `json:"projects,omitempty"`
	TheoremsCount     int                      `json:"theoremsCount"`
	ForbiddenHits     []LeanSoundnessHit       `json:"forbiddenHits,omitempty"`
	Summary           string                   `json:"summary"`
	GeneratedAt       time.Time                `json:"generatedAt"`
}

var (
	leanSyncSHARe  = regexp.MustCompile(`(?im)^\s*--\s*@relman-sync-sha\s+([0-9a-f]{6,64})\b`)
	leanTheoremRe  = regexp.MustCompile(`^(?:private\s+|protected\s+)?(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_'.]*)`)
	leanAxiomRe    = regexp.MustCompile(`^(?:private\s+|protected\s+)?axiom\s+([A-Za-z_][A-Za-z0-9_'.]*)`)
	leanMathlibRe  = regexp.MustCompile(`\bimport\s+Mathlib(?:\.[A-Za-z0-9_]+)*\b`)
	leanSorryRe    = regexp.MustCompile(`\bsorry\b`)
	leanAdmitRe    = regexp.MustCompile(`\badmit\b`)
	leanUnsafeRe   = regexp.MustCompile(`\bunsafe\b`)
	leanExternAttr = regexp.MustCompile(`@\[[^\]]*\b(?:implemented_by|extern)\b`)
	leanOutSorryRe = regexp.MustCompile(`(?i)declaration uses 'sorry'|sorryAx`)
)

// AuditLeanSource strips Lean 4 comments/strings cleanly before auditing for soundness holes
// (sorry, admit, unauthorized axioms, unsafe, extern) and extracting declared theorems.
func AuditLeanSource(path, content, expectedSyncSHA string, allowedAxioms []string) LeanFileAudit {
	audit := LeanFileAudit{Path: path}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")

	if m := leanSyncSHARe.FindStringSubmatch(normalized); m != nil {
		audit.SyncCommitSHA = strings.TrimSpace(m[1])
		if strings.TrimSpace(expectedSyncSHA) != "" && !syncSHAMatches(expectedSyncSHA, audit.SyncCommitSHA) {
			audit.SyncDrift = true
		}
	}

	allowedSet := make(map[string]bool, len(allowedAxioms))
	for _, a := range allowedAxioms {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			allowedSet[trimmed] = true
		}
	}

	scrubbed := stripLeanCommentsAndStrings(normalized)
	codeLines := strings.Split(scrubbed, "\n")
	rawLines := strings.Split(normalized, "\n")

	for idx, line := range codeLines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		rawTrim := ""
		if idx < len(rawLines) {
			rawTrim = strings.TrimSpace(rawLines[idx])
		}

		if leanMathlibRe.MatchString(trimmed) {
			audit.UsesMathlib = true
		}
		if m := leanTheoremRe.FindStringSubmatch(trimmed); m != nil {
			audit.Theorems = append(audit.Theorems, m[1])
		}

		if leanSorryRe.MatchString(trimmed) {
			audit.ForbiddenHits = append(audit.ForbiddenHits, LeanSoundnessHit{
				File: path, Line: lineNo, Kind: "sorry", Excerpt: rawTrim,
			})
		}
		if leanAdmitRe.MatchString(trimmed) {
			audit.ForbiddenHits = append(audit.ForbiddenHits, LeanSoundnessHit{
				File: path, Line: lineNo, Kind: "admit", Excerpt: rawTrim,
			})
		}
		if leanUnsafeRe.MatchString(trimmed) {
			audit.ForbiddenHits = append(audit.ForbiddenHits, LeanSoundnessHit{
				File: path, Line: lineNo, Kind: "unsafe", Excerpt: rawTrim,
			})
		}
		if leanExternAttr.MatchString(trimmed) {
			audit.ForbiddenHits = append(audit.ForbiddenHits, LeanSoundnessHit{
				File: path, Line: lineNo, Kind: "extern", Excerpt: rawTrim,
			})
		}
		if m := leanAxiomRe.FindStringSubmatch(trimmed); m != nil {
			if !allowedSet[m[1]] {
				audit.ForbiddenHits = append(audit.ForbiddenHits, LeanSoundnessHit{
					File: path, Line: lineNo, Kind: "axiom", Excerpt: rawTrim,
				})
			}
		}
	}
	return audit
}

// RunLeanCheck audits Lean 4 / Mathlib proofs for soundness gaps and invokes `lake build`
// (or `lean`) when the Lean 4 toolchain is installed locally.
func RunLeanCheck(ctx context.Context, req LeanCheckRequest) (LeanCheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()

	scanDir := strings.TrimSpace(req.LeanDir)
	if scanDir == "" {
		scanDir = strings.TrimSpace(req.RepoRoot)
	}
	if scanDir == "" {
		return LeanCheckResult{
			Verdict:           domain.LayerSkipped,
			VerificationLevel: domain.VerifyBlocked,
			Summary:           "skipped: no Lean directory or repository root provided",
			GeneratedAt:       now,
		}, nil
	}

	absScan, err := filepath.Abs(scanDir)
	if err != nil {
		return LeanCheckResult{}, fmt.Errorf("resolve Lean dir: %w", err)
	}
	if info, statErr := os.Stat(absScan); statErr != nil || !info.IsDir() {
		return LeanCheckResult{}, fmt.Errorf("invalid Lean dir %q", scanDir)
	}

	groups, err := discoverLeanProjects(absScan, req.ExcludeDirs)
	if err != nil {
		return LeanCheckResult{}, err
	}
	if len(groups) == 0 {
		return LeanCheckResult{
			Verdict:           domain.LayerSkipped,
			VerificationLevel: domain.VerifyBlocked,
			Summary:           "skipped: no Lean 4 files or Lake projects found",
			GeneratedAt:       now,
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

	var projects []LeanProjectResult
	var allHits []LeanSoundnessHit
	totalTheorems := 0
	anyMathlib := false
	anyToolAvailable := false
	usedTool := ""
	anyDrift := false
	anyFailed := false
	anyKernelPassed := false

	for _, grp := range groups {
		projStart := time.Now()
		proj := LeanProjectResult{
			RootDir:     grp.rootDir,
			Lakefile:    grp.lakefile,
			Toolchain:   grp.toolchain,
			UsesMathlib: grp.lakeUsesMathlib,
		}
		if proj.UsesMathlib {
			anyMathlib = true
		}

		for _, absFile := range grp.leanFiles {
			raw, readErr := os.ReadFile(absFile)
			if readErr != nil {
				return LeanCheckResult{}, fmt.Errorf("read %q: %w", absFile, readErr)
			}
			relPath := absFile
			if rel, relErr := filepath.Rel(absScan, absFile); relErr == nil {
				relPath = filepath.ToSlash(rel)
			}
			fa := AuditLeanSource(relPath, string(raw), req.ExpectedSyncSHA, req.AllowedAxioms)
			if fa.UsesMathlib {
				proj.UsesMathlib = true
				anyMathlib = true
			}
			if fa.SyncDrift {
				anyDrift = true
			}
			proj.TheoremsCount += len(fa.Theorems)
			totalTheorems += len(fa.Theorems)
			proj.ForbiddenHits = append(proj.ForbiddenHits, fa.ForbiddenHits...)
			allHits = append(allHits, fa.ForbiddenHits...)
			proj.Files = append(proj.Files, fa)
		}

		// Soundness gate: reject any sorry/admit/custom axiom BEFORE or WITHOUT invoking external compiler.
		if len(proj.ForbiddenHits) > 0 {
			proj.Verdict = domain.LayerFail
			proj.Summary = fmt.Sprintf("soundness audit failed on %s: %d forbidden construct(s) (%s)",
				grp.rootDir, len(proj.ForbiddenHits), proj.ForbiddenHits[0].Kind)
			proj.DurationMs = time.Since(projStart).Milliseconds()
			projects = append(projects, proj)
			anyFailed = true
			continue
		}

		var toolBin string
		var toolMode string
		if grp.lakefile != "" {
			if b, lErr := lookPath("lake"); lErr == nil && strings.TrimSpace(b) != "" {
				toolBin = b
				toolMode = "lake"
			}
		}
		if toolBin == "" {
			if b, lErr := lookPath("lean"); lErr == nil && strings.TrimSpace(b) != "" {
				toolBin = b
				toolMode = "lean"
			}
		}

		if toolBin == "" {
			proj.Verdict = domain.LayerSkipped
			proj.ToolAvailable = false
			proj.Summary = fmt.Sprintf("static soundness audit clean (%d theorem(s), mathlib=%t, 0 sorry/custom axioms), skipped kernel build (lean/lake not installed)",
				proj.TheoremsCount, proj.UsesMathlib)
			proj.DurationMs = time.Since(projStart).Milliseconds()
			projects = append(projects, proj)
			continue
		}

		anyToolAvailable = true
		proj.ToolAvailable = true
		proj.ToolUsed = toolMode
		usedTool = toolMode

		ok, buildErr := executeLeanBuild(ctx, toolBin, toolMode, grp, timeout, executor)
		if !ok {
			proj.Verdict = domain.LayerFail
			proj.Summary = fmt.Sprintf("%s kernel verification failed: %s", toolMode, buildErr)
			anyFailed = true
		} else if anyDrift {
			proj.Verdict = domain.LayerPassNotes
			proj.Summary = fmt.Sprintf("%s verified %d theorem(s) with SYNC-DRIFT notice", toolMode, proj.TheoremsCount)
			anyKernelPassed = true
		} else {
			proj.Verdict = domain.LayerPass
			proj.Summary = fmt.Sprintf("%s verified %d theorem(s) with 0 sorry and 0 custom axioms (mathlib=%t)",
				toolMode, proj.TheoremsCount, proj.UsesMathlib)
			anyKernelPassed = true
		}
		proj.DurationMs = time.Since(projStart).Milliseconds()
		projects = append(projects, proj)
	}

	overallVerdict := domain.LayerSkipped
	level := domain.VerifyBlocked
	var summary string

	switch {
	case anyFailed:
		overallVerdict = domain.LayerFail
		level = domain.VerifyFailed
		if len(allHits) > 0 {
			summary = fmt.Sprintf("Lean proof soundness check failed: %d forbidden construct(s) detected (e.g. %s:%d %s)",
				len(allHits), allHits[0].File, allHits[0].Line, allHits[0].Kind)
		} else {
			summary = fmt.Sprintf("Lean kernel verification failed across %d project(s)", len(projects))
		}
	case !anyKernelPassed:
		overallVerdict = domain.LayerSkipped
		level = domain.VerifyBlocked
		summary = fmt.Sprintf("static soundness audit clean (%d theorem(s), 0 sorry / 0 custom axioms), but lean/lake binary not installed to run kernel verification", totalTheorems)
	case anyDrift:
		overallVerdict = domain.LayerPassNotes
		level = domain.VerifyFormalChecked
		summary = fmt.Sprintf("Lean kernel (%s) verified %d theorem(s) across %d project(s) with @relman-sync-sha drift note", usedTool, totalTheorems, len(projects))
	default:
		overallVerdict = domain.LayerPass
		level = domain.VerifyFormalChecked
		summary = fmt.Sprintf("Lean kernel (%s) verified %d theorem(s) across %d project(s) (0 sorry, 0 custom axioms, mathlib=%t)",
			usedTool, totalTheorems, len(projects), anyMathlib)
	}

	return LeanCheckResult{
		Verdict:           overallVerdict,
		VerificationLevel: level,
		ToolUsed:          usedTool,
		ToolAvailable:     anyToolAvailable,
		UsesMathlib:       anyMathlib,
		Projects:          projects,
		TheoremsCount:     totalTheorems,
		ForbiddenHits:     allHits,
		Summary:           summary,
		GeneratedAt:       now,
	}, nil
}

type discoveredLeanGroup struct {
	rootDir         string
	lakefile        string
	toolchain       string
	lakeUsesMathlib bool
	leanFiles       []string
}

func discoverLeanProjects(absScan string, excludeDirs []string) ([]discoveredLeanGroup, error) {
	var allLeanRel []string
	var lakeFilesAbs []string

	err := filepath.WalkDir(absScan, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == ".lake" || name == ".venv" || name == "node_modules" || name == "vendor" || name == "build" {
				return filepath.SkipDir
			}
			return nil
		}
		lowerName := strings.ToLower(d.Name())
		if lowerName == "lakefile.toml" || lowerName == "lakefile.lean" {
			lakeFilesAbs = append(lakeFilesAbs, path)
			return nil
		}
		if strings.EqualFold(filepath.Ext(d.Name()), ".lean") {
			rel, relErr := filepath.Rel(absScan, path)
			if relErr == nil {
				allLeanRel = append(allLeanRel, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	effectiveExcludes := append(append([]string(nil), excludeDirs...), ".lake")
	keptRel, _, err := review.FilterPaths(absScan, allLeanRel, effectiveExcludes)
	if err != nil {
		return nil, err
	}

	byProject := make(map[string]*discoveredLeanGroup)
	var orderedRoots []string

	for _, lfAbs := range lakeFilesAbs {
		projRoot := filepath.Dir(lfAbs)
		relDir, _ := filepath.Rel(absScan, projRoot)
		if relDir != "." && relDir != "" {
			if k, _, _ := review.FilterPaths(absScan, []string{filepath.ToSlash(relDir) + "/lakefile"}, effectiveExcludes); len(k) == 0 {
				continue
			}
		}
		grp := &discoveredLeanGroup{
			rootDir:  projRoot,
			lakefile: filepath.Base(lfAbs),
		}
		if rawLF, readErr := os.ReadFile(lfAbs); readErr == nil && strings.Contains(strings.ToLower(string(rawLF)), "mathlib") {
			grp.lakeUsesMathlib = true
		}
		if tcBytes, tcErr := os.ReadFile(filepath.Join(projRoot, "lean-toolchain")); tcErr == nil {
			grp.toolchain = strings.TrimSpace(string(tcBytes))
		}
		byProject[projRoot] = grp
		orderedRoots = append(orderedRoots, projRoot)
	}

	for _, rel := range keptRel {
		absFile := filepath.Join(absScan, filepath.FromSlash(rel))
		matchedRoot := ""
		for _, root := range orderedRoots {
			if absFile == root || strings.HasPrefix(absFile, root+string(filepath.Separator)) {
				if len(root) > len(matchedRoot) {
					matchedRoot = root
				}
			}
		}
		if matchedRoot == "" {
			matchedRoot = absScan
			if _, ok := byProject[matchedRoot]; !ok {
				grp := &discoveredLeanGroup{rootDir: matchedRoot}
				if tcBytes, tcErr := os.ReadFile(filepath.Join(matchedRoot, "lean-toolchain")); tcErr == nil {
					grp.toolchain = strings.TrimSpace(string(tcBytes))
				}
				byProject[matchedRoot] = grp
				orderedRoots = append(orderedRoots, matchedRoot)
			}
		}
		byProject[matchedRoot].leanFiles = append(byProject[matchedRoot].leanFiles, absFile)
	}

	var out []discoveredLeanGroup
	for _, root := range orderedRoots {
		grp := byProject[root]
		if len(grp.leanFiles) == 0 && grp.lakefile == "" {
			continue
		}
		out = append(out, *grp)
	}
	return out, nil
}

func executeLeanBuild(ctx context.Context, toolBin, toolMode string, grp discoveredLeanGroup, timeout time.Duration, executor review.CommandExecutor) (bool, string) {
	if toolMode == "lake" {
		res := review.ExecuteArgv(ctx, executor, timeout, grp.rootDir, toolBin, "build")
		if res.ExitCode != 0 || res.Err != nil {
			return false, truncateLeanOutput(res.Output, res.Err)
		}
		if leanOutSorryRe.MatchString(res.Output) {
			return false, "lake build reported sorryAx usage"
		}
		return true, ""
	}

	for _, absFile := range grp.leanFiles {
		res := review.ExecuteArgv(ctx, executor, timeout, grp.rootDir, toolBin, absFile)
		if res.ExitCode != 0 || res.Err != nil {
			return false, fmt.Sprintf("%s: %s", filepath.Base(absFile), truncateLeanOutput(res.Output, res.Err))
		}
		if leanOutSorryRe.MatchString(res.Output) {
			return false, fmt.Sprintf("%s: declaration uses sorry", filepath.Base(absFile))
		}
	}
	return true, ""
}

func truncateLeanOutput(out string, err error) string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" && err != nil {
		trimmed = err.Error()
	}
	if len(trimmed) > 320 {
		return trimmed[:320] + "...(truncated)"
	}
	return trimmed
}

func stripLeanCommentsAndStrings(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	blockDepth := 0
	inLineComment := false
	inString := false

	for i := 0; i < n; i++ {
		ch := src[i]
		if ch == '\n' {
			inLineComment = false
			inString = false
			b.WriteByte('\n')
			continue
		}
		if inLineComment {
			b.WriteByte(' ')
			continue
		}
		if blockDepth > 0 {
			if i+1 < n && ch == '/' && src[i+1] == '-' {
				blockDepth++
				b.WriteString("  ")
				i++
				continue
			}
			if i+1 < n && ch == '-' && src[i+1] == '/' {
				blockDepth--
				b.WriteString("  ")
				i++
				continue
			}
			b.WriteByte(' ')
			continue
		}
		if inString {
			if ch == '\\' && i+1 < n {
				b.WriteString("  ")
				i++
				continue
			}
			if ch == '"' {
				inString = false
			}
			b.WriteByte(' ')
			continue
		}
		if i+1 < n && ch == '/' && src[i+1] == '-' {
			blockDepth = 1
			b.WriteString("  ")
			i++
			continue
		}
		if i+1 < n && ch == '-' && src[i+1] == '-' {
			inLineComment = true
			b.WriteString("  ")
			i++
			continue
		}
		if ch == '"' {
			inString = true
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}
