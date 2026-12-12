package review

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// ReviewScale classifies change size for Layer 5 structured review auto-scaling.
type ReviewScale string

const (
	ScaleSmallChange ReviewScale = "SMALL_CHANGE"
	ScaleBigChange   ReviewScale = "BIG_CHANGE"
)

const (
	AxisStandards = "standards"
	AxisSpec      = "spec"
)

// SpecRequirement defines a ticket or specification requirement checked orthogonally on the spec axis.
type SpecRequirement struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	RequiredKeywords []string `json:"requiredKeywords,omitempty"`
	RequiredPaths    []string `json:"requiredPaths,omitempty"`
	ForbiddenPaths   []string `json:"forbiddenPaths,omitempty"`
	RequiredSymbols  []string `json:"requiredSymbols,omitempty"`
	Severity         string   `json:"severity,omitempty"`
}

// StructuredReviewConfig configures Layer 5 principle-grounded and dual-axis structured review.
type StructuredReviewConfig struct {
	RawDiff      string
	Diffs        []FileDiff
	RepoRoot     string
	RepoPaths    []string
	ExcludeDirs  []string
	AllowedPaths []string
	Requirements []SpecRequirement
	RequireTests bool
}

// StructuredReviewReport contains Layer 5 unblended per-axis verdicts alongside the layer result.
type StructuredReviewReport struct {
	Scale            ReviewScale              `json:"scale"`
	ChangedLines     int                      `json:"changedLines"`
	FileCount        int                      `json:"fileCount"`
	StandardsVerdict domain.LayerVerdict      `json:"standardsVerdict"`
	SpecVerdict      domain.LayerVerdict      `json:"specVerdict"`
	Result           domain.ReviewLayerResult `json:"result"`
}

var (
	hardcodedSecretRe = regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api_?key|token)\s*(?::=|=|:)\s*["'][^"']{8,}["']`)
	httpNoTimeoutRe   = regexp.MustCompile(`\bhttp\.(?:Get|Post|PostForm|Head)\s*\(`)
	goExportDeclRe    = regexp.MustCompile(`^(?:func\s+(?:\([^)]+\)\s+)?([A-Z][A-Za-z0-9_]*)|type\s+([A-Z][A-Za-z0-9_]*))`)
	goFuncStartRe     = regexp.MustCompile(`^func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
)

// ClassifyChangeScale computes SMALL_CHANGE (<50 added/changed lines and <=3 files) vs BIG_CHANGE.
func ClassifyChangeScale(diffs []FileDiff) (ReviewScale, int, int) {
	fileCount := len(diffs)
	changedLines := 0
	for _, fd := range diffs {
		if len(fd.AddedLines) > 0 {
			changedLines += len(fd.AddedLines)
		} else {
			changedLines += len(fd.RemovedLines)
		}
	}
	if changedLines < 50 && fileCount <= 3 {
		return ScaleSmallChange, changedLines, fileCount
	}
	return ScaleBigChange, changedLines, fileCount
}

// RunStructuredReview executes Layer 5 structured review and returns the full dual-axis report.
func RunStructuredReview(cfg StructuredReviewConfig) (StructuredReviewReport, error) {
	start := time.Now()
	diffs, err := resolveFileDiffs(cfg.Diffs, cfg.RawDiff, cfg.RepoRoot, cfg.RepoPaths, cfg.ExcludeDirs)
	if err != nil {
		return StructuredReviewReport{}, err
	}

	scale, changedLines, fileCount := ClassifyChangeScale(diffs)

	var standardsFindings []domain.ReviewFinding
	var specFindings []domain.ReviewFinding

	if scale == ScaleBigChange {
		var wg sync.WaitGroup
		var scopeFindings, codeFindings, testFindings, archFindings, specOut []domain.ReviewFinding
		wg.Add(5)
		go func() {
			defer wg.Done()
			scopeFindings = evaluateStandardsScope(diffs, cfg.AllowedPaths, scale)
		}()
		go func() {
			defer wg.Done()
			codeFindings = evaluateStandardsCodeAndPerf(diffs)
		}()
		go func() {
			defer wg.Done()
			testFindings = evaluateStandardsTests(diffs, cfg.RequireTests || scale == ScaleBigChange)
		}()
		go func() {
			defer wg.Done()
			archFindings = evaluateArchSlop(diffs, cfg.RepoRoot, cfg.ExcludeDirs)
		}()
		go func() {
			defer wg.Done()
			specOut = evaluateSpecAxis(diffs, cfg.Requirements)
		}()
		wg.Wait()

		standardsFindings = append(standardsFindings, scopeFindings...)
		standardsFindings = append(standardsFindings, codeFindings...)
		standardsFindings = append(standardsFindings, testFindings...)
		standardsFindings = append(standardsFindings, archFindings...)
		specFindings = specOut
	} else {
		standardsFindings = append(standardsFindings, evaluateStandardsScope(diffs, cfg.AllowedPaths, scale)...)
		standardsFindings = append(standardsFindings, evaluateStandardsCodeAndPerf(diffs)...)
		standardsFindings = append(standardsFindings, evaluateStandardsTests(diffs, cfg.RequireTests)...)
		standardsFindings = append(standardsFindings, evaluateArchSlop(diffs, cfg.RepoRoot, cfg.ExcludeDirs)...)
		specFindings = evaluateSpecAxis(diffs, cfg.Requirements)
	}

	all := make([]domain.ReviewFinding, 0, len(standardsFindings)+len(specFindings))
	all = append(all, standardsFindings...)
	all = append(all, specFindings...)

	for i := range all {
		num := i + 1
		all[i].ID = fmt.Sprintf("SR-%03d", num)
		all[i].Layer = domain.LayerStructuredAxis
		all[i].Summary = fmt.Sprintf("#%d [%s] %s", num, all[i].Axis, all[i].Summary)
		all[i].Proven = true
	}

	stdVerdict := verdictFromFindings(standardsFindings, true)
	specVerdict := verdictFromFindings(specFindings, true)
	overall := combineAxisVerdicts(stdVerdict, specVerdict)

	summary := fmt.Sprintf("structured-review mode=%s (%d lines, %d files) standards=%s spec=%s total=%d",
		scale, changedLines, fileCount, stdVerdict, specVerdict, len(all))

	return StructuredReviewReport{
		Scale:            scale,
		ChangedLines:     changedLines,
		FileCount:        fileCount,
		StandardsVerdict: stdVerdict,
		SpecVerdict:      specVerdict,
		Result: domain.ReviewLayerResult{
			Layer:      domain.LayerStructuredAxis,
			Verdict:    overall,
			Findings:   all,
			Summary:    summary,
			DurationMs: time.Since(start).Milliseconds(),
		},
	}, nil
}

func combineAxisVerdicts(a, b domain.LayerVerdict) domain.LayerVerdict {
	if a == domain.LayerFail || b == domain.LayerFail {
		return domain.LayerFail
	}
	if a == domain.LayerPassNotes || b == domain.LayerPassNotes {
		return domain.LayerPassNotes
	}
	return domain.LayerPass
}

func evaluateStandardsScope(diffs []FileDiff, allowedPaths []string, scale ReviewScale) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	pkgDirs := make(map[string]bool)

	for _, fd := range diffs {
		slash := filepath.ToSlash(fd.Path)
		dir := filepath.ToSlash(filepath.Dir(slash))
		pkgDirs[dir] = true

		if len(allowedPaths) > 0 && !matchesAnyPathPrefix(slash, allowedPaths) {
			out = append(out, outOfScopeFinding(fd.Path, allowedPaths))
		}
	}

	if scale == ScaleBigChange && len(pkgDirs) > 6 {
		out = append(out, broadArchitectureFinding(len(pkgDirs)))
	}
	return out
}

func outOfScopeFinding(path string, allowedPaths []string) domain.ReviewFinding {
	return domain.ReviewFinding{
		Axis:     AxisStandards,
		Severity: "medium",
		File:     path,
		Line:     1,
		Summary:  fmt.Sprintf("scope check: modified file %q lies outside allowed scope prefixes", path),
		Evidence: strings.Join(allowedPaths, ", "),
		Options: []string{
			"A) Revert out-of-scope file changes into a separate follow-up PR (Recommended)",
			"B) Expand the task scope specification to justify editing this path",
			"C) Extract shared interface changes into an independent foundational PR first",
		},
	}
}

func broadArchitectureFinding(dirCount int) domain.ReviewFinding {
	return domain.ReviewFinding{
		Axis:     AxisStandards,
		Severity: "low",
		Summary:  fmt.Sprintf("architecture scope: change spans %d directories; consider splitting into stacked CRs", dirCount),
		Evidence: fmt.Sprintf("directories touched: %d", dirCount),
		Options: []string{
			"A) Split into smaller bottom-up stacked CRs per package (Recommended)",
			"B) Keep unified PR and add package-boundary integration tests",
			"C) Document cross-package invariants in an ADR before landing",
		},
	}
}

func evaluateStandardsCodeAndPerf(diffs []FileDiff) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	for _, fd := range diffs {
		out = append(out, auditFileStandards(fd)...)
	}
	return out
}

func auditFileStandards(fd FileDiff) []domain.ReviewFinding {
	if !shouldAuditSourcePath(fd.Path) {
		return nil
	}
	lang := detectSourceLang(fd.Path)
	lexLines, _ := buildDiffLexLines(lang, fd)
	isTestFile := isTestPath(fd.Path)
	isGoFile := lang == langGo
	lines := fd.AllLines
	if len(lines) == 0 {
		lines = fd.AddedLines
	}

	var out []domain.ReviewFinding
	curFuncName := ""
	curFuncStart := 0
	curFuncAdded := 0
	prevWasComment := false

	for i, dl := range lines {
		if dl.Kind == DiffRemoved {
			continue
		}
		lr := lexLines[i]
		if lr.inMultiline && strings.TrimSpace(lr.codeContent) == "" {
			if lr.isBlockComment {
				prevWasComment = true
			}
			continue
		}
		trimmed := strings.TrimSpace(lr.codeContent)

		if isGoFile && !isTestFile {
			curFuncName, curFuncStart, curFuncAdded, out = trackGoDeclsStandards(
				fd.Path, dl.LineNum, lr.codeContent, trimmed, dl.Kind == DiffAdded, prevWasComment, curFuncName, curFuncStart, curFuncAdded, out,
			)
		}

		if _, isComment := extractSingleLineCommentForLang(lang, trimmed); isComment {
			prevWasComment = true
			continue
		}
		if trimmed == "" {
			prevWasComment = false
			continue
		}
		prevWasComment = false

		if dl.Kind == DiffAdded {
			cleanedDL := dl
			cleanedDL.Content = lr.codeContent
			out = append(out, auditAddedCodeLineStandards(fd.Path, cleanedDL, trimmed, isTestFile, isGoFile, curFuncName != "")...)
		}
	}

	if curFuncName != "" && curFuncAdded > 80 {
		out = append(out, longFunctionFinding(fd.Path, curFuncStart, curFuncName, curFuncAdded))
	}
	return out
}

func trackGoDeclsStandards(
	path string,
	lineNum int,
	codeLine string,
	trimmed string,
	isAdded bool,
	prevWasComment bool,
	curFuncName string,
	curFuncStart int,
	curFuncAdded int,
	out []domain.ReviewFinding,
) (string, int, int, []domain.ReviewFinding) {
	if m := goFuncStartRe.FindStringSubmatch(trimmed); m != nil {
		if curFuncName != "" && curFuncAdded > 80 {
			out = append(out, longFunctionFinding(path, curFuncStart, curFuncName, curFuncAdded))
		}
		curFuncName = m[1]
		curFuncStart = lineNum
		curFuncAdded = 0
		if isAdded {
			curFuncAdded = 1
		}
	} else if curFuncName != "" {
		if isAdded {
			curFuncAdded++
		}
		if strings.HasPrefix(codeLine, "}") {
			if curFuncAdded > 80 {
				out = append(out, longFunctionFinding(path, curFuncStart, curFuncName, curFuncAdded))
			}
			curFuncName = ""
			curFuncStart = 0
			curFuncAdded = 0
		}
	}
	if isAdded && !prevWasComment {
		if f, ok := missingExportDocFinding(path, lineNum, trimmed); ok {
			out = append(out, f)
		}
	}
	return curFuncName, curFuncStart, curFuncAdded, out
}

func missingExportDocFinding(path string, lineNum int, trimmed string) (domain.ReviewFinding, bool) {
	m := goExportDeclRe.FindStringSubmatch(trimmed)
	if m == nil {
		return domain.ReviewFinding{}, false
	}
	sym := m[1]
	if sym == "" {
		sym = m[2]
	}
	return domain.ReviewFinding{
		Axis:     AxisStandards,
		Severity: "low",
		File:     path,
		Line:     lineNum,
		Summary:  fmt.Sprintf("standards/doc: exported Go symbol %q lacks a public API doc comment", sym),
		Evidence: trimmed,
		Options: []string{
			"A) Add a concise Go doc comment starting with the symbol name (Recommended)",
			"B) Unexport the symbol if it is only used inside this package",
			"C) Move internal helpers to an unexported file or internal package",
		},
	}, true
}

func auditAddedCodeLineStandards(path string, dl DiffLine, trimmed string, isTestFile, isGoFile, inFunc bool) []domain.ReviewFinding {
	if isTestFile {
		return nil
	}
	var out []domain.ReviewFinding
	codeOnly := stripStringsAndComments(dl.Content)

	if hardcodedSecretRe.MatchString(dl.Content) {
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "high",
			File:     path,
			Line:     dl.LineNum,
			Summary:  "principle/security: potential hardcoded secret or credential literal in source code",
			Evidence: trimmed,
			Options: []string{
				"A) Load the credential from environment/secret manager at runtime (Recommended)",
				"B) Inject an interface or test fixture in *_test.go only",
				"C) Rotate and purge the credential value before committing",
			},
		})
	}
	if !isGoFile {
		return out
	}
	if strings.Contains(codeOnly, "panic(") {
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "high",
			File:     path,
			Line:     dl.LineNum,
			Summary:  "architecture/reliability: panic() in non-test code crashes callers instead of returning an error",
			Evidence: trimmed,
			Options: []string{
				"A) Return a structured error to the caller (Recommended)",
				"B) Validate invariants at startup and return initialization error",
				"C) Convert unreachable invariant check to an explicit error return with context",
			},
		})
	}
	if httpNoTimeoutRe.MatchString(codeOnly) {
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "medium",
			File:     path,
			Line:     dl.LineNum,
			Summary:  "reliability/performance: net/http helper uses DefaultClient without explicit timeout or context",
			Evidence: trimmed,
			Options: []string{
				"A) Use http.NewRequestWithContext with a bounded http.Client{Timeout: ...} (Recommended)",
				"B) Inject a configured *http.Client dependency on the struct",
				"C) Wrap outbound calls with circuit-breaker/context deadline policy",
			},
		})
	}
	if isInlineRegexpCompile(codeOnly, inFunc) {
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "medium",
			File:     path,
			Line:     dl.LineNum,
			Summary:  "performance: compiling regular expression inside function body instead of package initialization",
			Evidence: trimmed,
			Options: []string{
				"A) Hoist regexp.MustCompile to a package-level var or sync.Once (Recommended)",
				"B) Replace simple prefix/substring regex with strings.Contains/HasPrefix",
				"C) Benchmark allocation rate if dynamic pattern compilation is unavoidable",
			},
		})
	}
	if strings.Contains(codeOnly, "context.Background()") && !strings.EqualFold(filepath.Base(path), "main.go") {
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "low",
			File:     path,
			Line:     dl.LineNum,
			Summary:  "principle/context: context.Background() breaks caller cancellation propagation",
			Evidence: trimmed,
			Options: []string{
				"A) Accept ctx context.Context as the first parameter and propagate it (Recommended)",
				"B) Derive a bounded child context from the incoming request context",
				"C) Document explicit detached lifecycle with context.WithoutCancel if intentional",
			},
		})
	}
	return out
}

func isInlineRegexpCompile(codeOnly string, inFunc bool) bool {
	if !inFunc {
		return false
	}
	return strings.Contains(codeOnly, "regexp.MustCompile(") || strings.Contains(codeOnly, "regexp.Compile(")
}

func longFunctionFinding(file string, line int, name string, lines int) domain.ReviewFinding {
	return domain.ReviewFinding{
		Axis:     AxisStandards,
		Severity: "medium",
		File:     file,
		Line:     line,
		Summary:  fmt.Sprintf("code-quality: function %s adds %d lines (>80); split into single-purpose helpers", name, lines),
		Evidence: fmt.Sprintf("func %s span=%d lines", name, lines),
		Options: []string{
			"A) Extract cohesive helper functions with shallow nesting and early returns (Recommended)",
			"B) Replace repetitive branches with a table-driven mapping",
			"C) Keep orchestrator linear and move sub-steps into package-private methods",
		},
	}
}

func evaluateStandardsTests(diffs []FileDiff, requireTests bool) []domain.ReviewFinding {
	out := evaluateTimeInTest(diffs)
	if !requireTests || len(diffs) == 0 {
		return out
	}
	hasProdCode := false
	hasTestCode := false
	firstProdFile := ""
	for _, fd := range diffs {
		if len(fd.AddedLines) == 0 {
			continue
		}
		if isTestPath(fd.Path) {
			hasTestCode = true
			continue
		}
		ext := strings.ToLower(filepath.Ext(fd.Path))
		if ext == ".go" || ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".py" {
			hasProdCode = true
			if firstProdFile == "" {
				firstProdFile = fd.Path
			}
		}
	}
	if !hasProdCode || hasTestCode {
		return out
	}
	return append(out, missingTestsFinding(firstProdFile))
}

func missingTestsFinding(firstProdFile string) domain.ReviewFinding {
	return domain.ReviewFinding{
		Axis:     AxisStandards,
		Severity: "medium",
		File:     firstProdFile,
		Line:     1,
		Summary:  "tests: production source code changed without accompanying behavior tests",
		Evidence: fmt.Sprintf("modified production file %s with 0 test file changes", firstProdFile),
		Options: []string{
			"A) Add behavior-focused unit tests covering normal and edge cases (Recommended)",
			"B) Add end-to-end integration test coverage in the suite",
			"C) Link existing verified regression coverage in the PR summary if behavior is unchanged",
		},
	}
}
