package review

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// DiffLineKind classifies a line inside a unified diff hunk.
type DiffLineKind string

const (
	DiffAdded   DiffLineKind = "added"
	DiffRemoved DiffLineKind = "removed"
	DiffContext DiffLineKind = "context"
)

// DiffLine represents a single parsed line in a file diff.
type DiffLine struct {
	Kind    DiffLineKind `json:"kind"`
	LineNum int          `json:"lineNum"`
	Content string       `json:"content"`
}

// FileDiff holds parsed changes or full file lines for a single source file.
type FileDiff struct {
	Path         string     `json:"path"`
	OldPath      string     `json:"oldPath,omitempty"`
	Status       string     `json:"status,omitempty"`
	AddedLines   []DiffLine `json:"addedLines,omitempty"`
	RemovedLines []DiffLine `json:"removedLines,omitempty"`
	AllLines     []DiffLine `json:"allLines,omitempty"`
	RawContent   string     `json:"rawContent,omitempty"`
}

// RepoFile represents a source file snapshot used for cross-file review checks.
type RepoFile struct {
	Path       string `json:"path"`
	OldContent string `json:"oldContent,omitempty"`
	Content    string `json:"content"`
}

// DeslopConfig configures Layer 1 slop detection over diffs or repository files.
type DeslopConfig struct {
	RawDiff      string
	Diffs        []FileDiff
	RepoRoot     string
	RepoPaths    []string
	ExcludeDirs  []string
	RunLinters   bool
	Linters      []string
	LintRepoRoot string
}

var (
	hunkHeaderRe = regexp.MustCompile(`^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@`)

	ignoredErrCallRe = regexp.MustCompile(`(?:^|[;\s])_(?:\s*,\s*_)*\s*=\s*[A-Za-z_][A-Za-z0-9_\.]*\s*\(`)
	emptyCatchLineRe = regexp.MustCompile(`\bcatch\b(?:\s*\([^)]*\))?\s*\{\s*\}`)
	emptyGoErrLineRe = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{\s*\}`)
	catchHeaderRe    = regexp.MustCompile(`\bcatch\b(?:\s*\([^)]*\))?\s*\{\s*$`)
	goErrHeaderRe    = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\s*\{\s*$`)
	pyExceptPassRe   = regexp.MustCompile(`^\s*except\b[^:]*:\s*pass\b`)

	goEmptyIfaceRe = regexp.MustCompile(`\binterface\s*\{\s*\}`)
	tsAnyEscapeRe  = regexp.MustCompile(`(?::\s*any\b|\bas\s+any\b|<any>|Array<\s*any\s*>|\bany\s*\[\s*\])`)
	goAnyTypeRe    = regexp.MustCompile(`(?:\[\]any\b|map\[[^\]]+\]any\b|\bvar\s+[A-Za-z_][A-Za-z0-9_]*\s+any\b|\btype\s+[A-Za-z_][A-Za-z0-9_]*\s+any\b|[A-Za-z_][A-Za-z0-9_]*\s+any\s*(?:[,)=]|$))`)
	goDebugLogRe   = regexp.MustCompile(`\bfmt\.(?:Println|Printf|Print)\s*\(`)
	jsDebugLogRe   = regexp.MustCompile(`\bconsole\.(?:log|debug|warn|trace)\s*\(|\bdebugger\s*;`)
	shimMarkerRe    = regexp.MustCompile(`(?i)\b(?:deprecated|legacy|compat(?:ibility)?|backwards?\s+compat(?:ibility)?|dead)\s+shim\b`)
	narrateLeadRe   = regexp.MustCompile(`^(?i)(?:return|set|create|initialize|init|check|validate|increment|decrement|loop|iterate|assign|convert|parse|fetch|get|load|save|update|delete|remove|call|append|build|handle|log|print)\b`)
	deprecatedDocRe = regexp.MustCompile(`^\s*(?://|/\*|\*)\s*Deprecated:`)
)

var narrateStopWords = map[string]bool{
	"a": true, "an": true, "the": true, "to": true, "of": true, "for": true,
	"in": true, "on": true, "by": true, "with": true, "this": true, "that": true,
	"from": true, "into": true, "and": true, "or": true, "is": true, "are": true,
	"be": true, "if": true, "when": true, "then": true, "here": true, "we": true,
	"it": true, "as": true, "at": true, "our": true, "new": true,
}

var hardSkipWalkDirs = map[string]bool{
	".git":    true,
	".hg":     true,
	".svn":    true,
	".relman": true,
}

var skipWalkDirs = map[string]bool{
	".cursor":       true,
	".worktrees":    true,
	"bin":           true,
	"vendor":        true,
	"node_modules":  true,
	"third_party":   true,
	"workspaces":    true,
	".venv":         true,
	".venv-tools":   true,
	"venv":          true,
	"__pycache__":   true,
	".tox":          true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".ruff_cache":   true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".next":         true,
	".nuxt":         true,
}

func isDefaultSkipWalkDir(lowerName string) bool {
	return skipWalkDirs[lowerName] || strings.HasPrefix(lowerName, ".venv") || strings.HasSuffix(lowerName, ".egg-info")
}

type walkRule struct {
	pattern   string
	matchPath bool
	negated   bool
}

func (r walkRule) matches(lowerRel, lowerName string) bool {
	if r.matchPath {
		return lowerRel != "" && lowerRel == r.pattern
	}
	return lowerName == r.pattern
}

type walkFilter struct {
	rules []walkRule
}

func newWalkFilter(absRoot string, excludeDirs []string) walkFilter {
	var rules []walkRule
	if strings.TrimSpace(absRoot) != "" {
		rules = append(rules, loadIgnoreRules(filepath.Join(absRoot, ".gitignore"))...)
		rules = append(rules, loadIgnoreRules(filepath.Join(absRoot, ".relmanignore"))...)
	}
	rules = append(rules, parseExplicitExcludeRules(excludeDirs)...)
	return walkFilter{rules: rules}
}

func loadIgnoreRules(ignorePath string) []walkRule {
	data, err := os.ReadFile(ignorePath)
	if err != nil {
		return nil
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	var rules []walkRule
	for _, rawLine := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "!"))
			if strings.ContainsAny(rest, "*?[") {
				continue
			}
			slashed := filepath.ToSlash(rest)
			anchored := strings.HasPrefix(slashed, "/")
			entry := strings.ToLower(strings.Trim(slashed, "/"))
			if entry == "" {
				continue
			}
			rules = append(rules, walkRule{
				pattern:   entry,
				matchPath: anchored || strings.Contains(entry, "/"),
				negated:   true,
			})
			continue
		}
		if strings.ContainsAny(line, "*?[") {
			continue
		}
		slashed := filepath.ToSlash(line)
		anchored := strings.HasPrefix(slashed, "/")
		hadTrailingSlash := strings.HasSuffix(slashed, "/")
		entry := strings.ToLower(strings.Trim(slashed, "/"))
		if entry == "" {
			continue
		}
		if anchored || strings.Contains(entry, "/") {
			rules = append(rules, walkRule{
				pattern:   entry,
				matchPath: true,
			})
			continue
		}
		if hadTrailingSlash || strings.HasPrefix(entry, ".") || !strings.Contains(entry, ".") {
			rules = append(rules, walkRule{
				pattern: entry,
			})
		}
	}
	return rules
}

func parseExplicitExcludeRules(excludeDirs []string) []walkRule {
	var rules []walkRule
	for _, raw := range excludeDirs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		slashed := filepath.ToSlash(trimmed)
		anchored := strings.HasPrefix(slashed, "/")
		norm := strings.ToLower(strings.Trim(slashed, "/"))
		if norm == "" {
			continue
		}
		rules = append(rules, walkRule{
			pattern:   norm,
			matchPath: anchored || strings.Contains(norm, "/"),
		})
	}
	return rules
}

func (f walkFilter) shouldSkipDir(relSlashPath, name string) bool {
	lowerName := strings.ToLower(strings.TrimSpace(name))
	if hardSkipWalkDirs[lowerName] {
		return true
	}
	lowerRel := strings.ToLower(strings.Trim(filepath.ToSlash(relSlashPath), "/"))
	skip := isDefaultSkipWalkDir(lowerName)
	for _, rule := range f.rules {
		if rule.matches(lowerRel, lowerName) {
			skip = !rule.negated
		}
	}
	return skip
}

func (f walkFilter) shouldSkipFilePath(relSlashPath string) bool {
	dir := filepath.ToSlash(filepath.Dir(strings.TrimSpace(relSlashPath)))
	dir = strings.Trim(dir, "/")
	if dir == "" || dir == "." {
		return false
	}
	parts := strings.Split(dir, "/")
	prefix := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if prefix == "" {
			prefix = part
		} else {
			prefix += "/" + part
		}
		if f.shouldSkipDir(prefix, part) {
			return true
		}
	}
	return false
}

func buildWalkFilter(repoRoot string, excludeDirs []string) (walkFilter, error) {
	var absRoot string
	if strings.TrimSpace(repoRoot) != "" {
		resolved, err := filepath.Abs(repoRoot)
		if err != nil {
			return walkFilter{}, fmt.Errorf("resolve repo root: %w", err)
		}
		absRoot = resolved
	}
	return newWalkFilter(absRoot, excludeDirs), nil
}

// FilterPaths partitions relative slash-separated file paths into kept and skipped slices
// according to ordered walkFilter rules before any file bytes are read from disk.
func FilterPaths(repoRoot string, paths, excludeDirs []string) (kept, skipped []string, err error) {
	wf, err := buildWalkFilter(repoRoot, excludeDirs)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range paths {
		norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if norm == "" {
			continue
		}
		if wf.shouldSkipFilePath(norm) {
			skipped = append(skipped, norm)
			continue
		}
		kept = append(kept, norm)
	}
	return kept, skipped, nil
}

// FilterUnifiedDiff removes file sections from raw unified diff text whose paths fall inside
// excluded directories according to ordered walkFilter rules.
func FilterUnifiedDiff(repoRoot, rawDiff string, excludeDirs []string) (string, []string, error) {
	if strings.TrimSpace(rawDiff) == "" {
		return "", nil, nil
	}

	wf, err := buildWalkFilter(repoRoot, excludeDirs)
	if err != nil {
		return "", nil, err
	}

	normalized := strings.ReplaceAll(rawDiff, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	type diffSection struct {
		path  string
		lines []string
	}

	var sections []diffSection
	var cur *diffSection
	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			if cur != nil {
				sections = append(sections, *cur)
			}
			oldPath, newPath := parseGitDiffHeaderPaths(line)
			p := newPath
			if p == "" {
				p = oldPath
			}
			cur = &diffSection{
				path:  p,
				lines: []string{line},
			}
			continue
		}
		if cur == nil {
			continue
		}
		if cur.path == "" && strings.HasPrefix(line, "+++ ") {
			rawNew := strings.TrimPrefix(line, "+++ ")
			if strings.TrimSpace(rawNew) != "/dev/null" {
				cur.path = cleanDiffHeaderPath(rawNew)
			}
		}
		cur.lines = append(cur.lines, line)
	}
	if cur != nil {
		sections = append(sections, *cur)
	}

	if len(sections) == 0 {
		return rawDiff, nil, nil
	}

	var kept []string
	var skipped []string
	for _, sec := range sections {
		if sec.path != "" && wf.shouldSkipFilePath(sec.path) {
			skipped = append(skipped, sec.path)
			continue
		}
		kept = append(kept, strings.Join(sec.lines, "\n"))
	}

	out := strings.Join(kept, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out, skipped, nil
}

// ParseUnifiedDiff parses git unified diff text into per-file FileDiff records.
func ParseUnifiedDiff(raw string) ([]FileDiff, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var diffs []FileDiff
	var cur *FileDiff
	inHunk := false
	oldLine := 0
	newLine := 0

	flushCurrent := func() {
		if cur != nil && (cur.Path != "" || len(cur.AllLines) > 0) {
			if cur.Path == "" {
				cur.Path = cur.OldPath
			}
			diffs = append(diffs, *cur)
		}
		cur = nil
		inHunk = false
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flushCurrent()
			cur = &FileDiff{Status: "modified"}
			oldPath, newPath := parseGitDiffHeaderPaths(line)
			cur.OldPath = oldPath
			cur.Path = newPath
			continue
		}

		if strings.HasPrefix(line, "--- ") {
			cur = applyOldHeader(cur, strings.TrimPrefix(line, "--- "))
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "+++ ") {
			cur = applyNewHeader(cur, strings.TrimPrefix(line, "+++ "))
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "@@ ") {
			m := hunkHeaderRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if cur == nil {
				cur = &FileDiff{Status: "modified"}
			}
			var err error
			oldLine, err = strconv.Atoi(m[1])
			if err != nil {
				return nil, fmt.Errorf("invalid hunk old start %q: %w", m[1], err)
			}
			newLine, err = strconv.Atoi(m[3])
			if err != nil {
				return nil, fmt.Errorf("invalid hunk new start %q: %w", m[3], err)
			}
			inHunk = true
			continue
		}

		if !inHunk || cur == nil {
			continue
		}
		if line == `\ No newline at end of file` {
			continue
		}
		if line == "" {
			continue
		}

		switch line[0] {
		case '+':
			dl := DiffLine{Kind: DiffAdded, LineNum: newLine, Content: line[1:]}
			cur.AddedLines = append(cur.AddedLines, dl)
			cur.AllLines = append(cur.AllLines, dl)
			newLine++
		case '-':
			dl := DiffLine{Kind: DiffRemoved, LineNum: oldLine, Content: line[1:]}
			cur.RemovedLines = append(cur.RemovedLines, dl)
			cur.AllLines = append(cur.AllLines, dl)
			oldLine++
		case ' ':
			dl := DiffLine{Kind: DiffContext, LineNum: newLine, Content: line[1:]}
			cur.AllLines = append(cur.AllLines, dl)
			oldLine++
			newLine++
		}
	}

	flushCurrent()
	return diffs, nil
}

func parseGitDiffHeaderPaths(line string) (string, string) {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "diff --git "))
	parts := strings.Fields(rest)
	if len(parts) < 2 {
		return "", ""
	}
	return cleanDiffHeaderPath(parts[0]), cleanDiffHeaderPath(parts[len(parts)-1])
}

func applyOldHeader(cur *FileDiff, raw string) *FileDiff {
	path := cleanDiffHeaderPath(raw)
	if cur == nil {
		cur = &FileDiff{Status: "modified"}
	}
	if path == "/dev/null" {
		cur.Status = "added"
		return cur
	}
	cur.OldPath = path
	if cur.Path == "" {
		cur.Path = path
	}
	return cur
}

func applyNewHeader(cur *FileDiff, raw string) *FileDiff {
	path := cleanDiffHeaderPath(raw)
	if cur == nil {
		cur = &FileDiff{Status: "modified"}
	}
	if path == "/dev/null" {
		cur.Status = "deleted"
		return cur
	}
	cur.Path = path
	return cur
}

func cleanDiffHeaderPath(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '\t'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.Trim(s, `"`)
	if s == "/dev/null" {
		return s
	}
	s = strings.TrimPrefix(s, "a/")
	s = strings.TrimPrefix(s, "b/")
	return filepath.ToSlash(s)
}

// ScanRepoFiles loads repository files into FileDiff entries with all lines treated as added lines.
func ScanRepoFiles(root string, relPaths []string) ([]FileDiff, error) {
	return ScanRepoFilesWithExcludes(root, relPaths, nil)
}

// ScanRepoFilesWithExcludes loads repository files while skipping built-in ignored
// directories, .relmanignore/.gitignore rules, and explicit excludeDirs.
func ScanRepoFilesWithExcludes(root string, relPaths []string, excludeDirs []string) ([]FileDiff, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("repo root is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve repo root: %w", err)
	}

	paths, err := collectRepoPaths(absRoot, relPaths, excludeDirs)
	if err != nil {
		return nil, err
	}

	diffs := make([]FileDiff, 0, len(paths))
	for _, rel := range paths {
		if isKnownBinaryExt(rel) {
			continue
		}
		full := filepath.Join(absRoot, filepath.FromSlash(rel))
		data, readErr := os.ReadFile(full)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", rel, readErr)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		diffs = append(diffs, fileDiffFromContent(rel, string(data)))
	}
	return diffs, nil
}

func collectRepoPaths(absRoot string, relPaths []string, excludeDirs []string) ([]string, error) {
	if len(relPaths) > 0 {
		paths := make([]string, 0, len(relPaths))
		for _, rel := range relPaths {
			cleaned := filepath.Clean(rel)
			if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
				return nil, fmt.Errorf("invalid relative repo path %q", rel)
			}
			paths = append(paths, filepath.ToSlash(cleaned))
		}
		return paths, nil
	}

	wf := newWalkFilter(absRoot, excludeDirs)
	var paths []string
	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if path != absRoot && wf.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		paths = append(paths, relSlash)
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk repo files: %w", walkErr)
	}
	return paths, nil
}

func fileDiffFromContent(relPath string, content string) FileDiff {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	rawLines := strings.Split(normalized, "\n")
	added := make([]DiffLine, 0, len(rawLines))
	for idx, line := range rawLines {
		added = append(added, DiffLine{
			Kind:    DiffAdded,
			LineNum: idx + 1,
			Content: line,
		})
	}
	return FileDiff{
		Path:       filepath.ToSlash(relPath),
		Status:     "modified",
		AddedLines: added,
		AllLines:   append([]DiffLine(nil), added...),
		RawContent: normalized,
	}
}

// RunDeslop executes Layer 1 slop detection across parsed diffs, raw diff text, or repo files.
func RunDeslop(cfg DeslopConfig) (domain.ReviewLayerResult, error) {
	start := time.Now()
	diffs, err := resolveFileDiffs(cfg.Diffs, cfg.RawDiff, cfg.RepoRoot, cfg.RepoPaths, cfg.ExcludeDirs)
	if err != nil {
		return domain.ReviewLayerResult{}, err
	}
	hydrateDiffRawContents(diffs, firstNonEmptyPath(cfg.RepoRoot, cfg.LintRepoRoot))

	var findings []domain.ReviewFinding
	nextID := 1
	addFinding := func(severity, file string, line int, summary, evidence string) {
		findings = append(findings, domain.ReviewFinding{
			ID:       fmt.Sprintf("DESLOP-%03d", nextID),
			Layer:    domain.LayerDeslop,
			Severity: severity,
			File:     file,
			Line:     line,
			Summary:  summary,
			Evidence: strings.TrimSpace(evidence),
			Proven:   true,
		})
		nextID++
	}

	for _, fd := range diffs {
		if shouldAuditSourcePath(fd.Path) {
			scanFileDeslop(fd, addFinding)
		}
		if shouldAuditUISlopPath(fd.Path) {
			scanFileUIDeslop(fd, addFinding)
		}
	}

	lintSummary := ""
	lintRoot := strings.TrimSpace(cfg.LintRepoRoot)
	if lintRoot == "" {
		lintRoot = strings.TrimSpace(cfg.RepoRoot)
	}
	if cfg.RunLinters && lintRoot != "" {
		changedPaths := collectChangedDiffPaths(cfg, diffs)
		lintRep, lintErr := RunStaticLinters(nil, LintConfig{
			RepoRoot:     lintRoot,
			ChangedFiles: changedPaths,
			ExcludeDirs:  cfg.ExcludeDirs,
			Enabled:      cfg.Linters,
		})
		if lintErr != nil {
			return domain.ReviewLayerResult{}, fmt.Errorf("static linters: %w", lintErr)
		}
		findings = append(findings, lintRep.Findings...)
		lintSummary = lintRep.Summary
	}

	verdict := verdictFromFindings(findings, true)
	summary := fmt.Sprintf("deslop scanned %d file(s): %d slop finding(s)", len(diffs), len(findings))
	if lintSummary != "" {
		summary += " (" + lintSummary + ")"
	}
	return domain.ReviewLayerResult{
		Layer:      domain.LayerDeslop,
		Verdict:    verdict,
		Findings:   findings,
		Summary:    summary,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func resolveFileDiffs(diffs []FileDiff, rawDiff, repoRoot string, repoPaths, excludeDirs []string) ([]FileDiff, error) {
	if len(diffs) > 0 {
		return diffs, nil
	}
	if strings.TrimSpace(rawDiff) != "" {
		return ParseUnifiedDiff(rawDiff)
	}
	if strings.TrimSpace(repoRoot) != "" {
		return ScanRepoFilesWithExcludes(repoRoot, repoPaths, excludeDirs)
	}
	return nil, nil
}

func scanFileDeslop(fd FileDiff, emit func(severity, file string, line int, summary, evidence string)) {
	lang := detectSourceLang(fd.Path)
	lexLines, lexMap := buildDiffLexLines(lang, fd)
	indentUnit := detectIndentUnitForDiff(lang, fd, lexLines, lexMap)
	inDeepBlock := false

	lineSource := fd.AllLines
	if len(lineSource) == 0 {
		lineSource = fd.AddedLines
	}

	for i, dl := range lineSource {
		if dl.Kind != DiffAdded {
			if dl.Kind == DiffContext {
				inDeepBlock = false
			}
			continue
		}

		lr := lexLines[i]
		content := lr.codeContent
		if lr.inMultiline && strings.TrimSpace(content) == "" {
			continue
		}

		trimmed := strings.TrimSpace(content)
		if trimmed == "" {
			continue
		}

		if commentBody, ok := extractSingleLineCommentForLang(lang, trimmed); ok {
			scanCommentLineDeslop(fd.Path, dl.LineNum, trimmed, commentBody, lineSource, i, emit)
			continue
		}

		codeOnly := stripStringsAndCommentsForLang(lang, content)

		if isEmptyCatchOrIgnoredErrorForLang(lang, codeOnly, lineSource, i) {
			emit("high", fd.Path, dl.LineNum,
				"empty catch or ignored error suppression on added line",
				trimmed)
		}

		if isTypeEscape(fd.Path, codeOnly) {
			emit("medium", fd.Path, dl.LineNum,
				"untyped escape (any / interface{}) bypasses static type checking",
				trimmed)
		}

		depth := measureIndentDepth(content, indentUnit)
		if depth > 4 && !inDeepBlock {
			emit("medium", fd.Path, dl.LineNum,
				fmt.Sprintf("deep nesting depth %d (>4 levels) should be simplified with early returns", depth),
				trimmed)
			inDeepBlock = true
		} else if depth <= 4 {
			inDeepBlock = false
		}

		if isDebugLogForLang(fd.Path, codeOnly) {
			emit("medium", fd.Path, dl.LineNum,
				"stray debug logging statement detected",
				trimmed)
		}

		if shimMarkerRe.MatchString(codeOnly) {
			emit("medium", fd.Path, dl.LineNum,
				"dead compatibility shim detected",
				trimmed)
		}
	}
}

func scanCommentLineDeslop(
	path string,
	lineNum int,
	trimmed string,
	commentBody string,
	lineSource []DiffLine,
	idx int,
	emit func(severity, file string, line int, summary, evidence string),
) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(trimmed)), "//go:") {
		return
	}
	if nextCode, hasNext := nextNonBlankCodeLine(lineSource, idx+1); hasNext {
		if !isPublicDeclLine(nextCode) && isNarratingComment(commentBody, nextCode) {
			emit("low", path, lineNum,
				"narrating comment merely restates the following code line",
				fmt.Sprintf("%s -> %s", trimmed, strings.TrimSpace(nextCode)))
		}
	}
	if shimMarkerRe.MatchString(commentBody) {
		emit("medium", path, lineNum, "dead compatibility shim marker detected", trimmed)
	}
	if deprecatedDocRe.MatchString(trimmed) {
		nextCode, hasNext := nextNonBlankCodeLine(lineSource, idx+1)
		if hasNext && looksLikeWrapperBody(lineSource, idx+1) {
			emit("medium", path, lineNum,
				"deprecated compatibility shim wrapper detected",
				fmt.Sprintf("%s -> %s", trimmed, strings.TrimSpace(nextCode)))
		}
	}
}

func isPublicDeclLine(codeLine string) bool {
	t := strings.TrimSpace(codeLine)
	return goExportedDeclRe.MatchString(t) || tsExportedDeclRe.MatchString(t) || pyPublicDeclRe.MatchString(t)
}

func extractSingleLineComment(trimmed string) (string, bool) {
	if strings.HasPrefix(trimmed, "//") {
		if strings.HasPrefix(trimmed, "//go:") || strings.HasPrefix(trimmed, "//nolint") {
			return "", false
		}
		return strings.TrimSpace(strings.TrimPrefix(trimmed, "//")), true
	}
	if strings.HasPrefix(trimmed, "#") {
		if strings.HasPrefix(trimmed, "#!") {
			return "", false
		}
		return strings.TrimSpace(strings.TrimPrefix(trimmed, "#")), true
	}
	if strings.HasPrefix(trimmed, "/*") && strings.HasSuffix(trimmed, "*/") {
		body := strings.TrimPrefix(trimmed, "/*")
		body = strings.TrimSuffix(body, "*/")
		return strings.TrimSpace(body), true
	}
	return "", false
}

func nextNonBlankCodeLine(lines []DiffLine, start int) (string, bool) {
	for i := start; i < len(lines); i++ {
		if lines[i].Kind == DiffRemoved {
			continue
		}
		t := strings.TrimSpace(lines[i].Content)
		if t == "" {
			continue
		}
		if _, isComment := extractSingleLineComment(t); isComment {
			continue
		}
		return lines[i].Content, true
	}
	return "", false
}

func looksLikeWrapperBody(lines []DiffLine, start int) bool {
	seen := 0
	for i := start; i < len(lines) && seen < 4; i++ {
		if lines[i].Kind == DiffRemoved {
			continue
		}
		t := strings.TrimSpace(lines[i].Content)
		if t == "" {
			continue
		}
		seen++
		if seen > 1 && strings.HasPrefix(t, "return ") && strings.Contains(t, "(") {
			return true
		}
		if strings.Contains(t, "shim") {
			return true
		}
	}
	return false
}

func isNarratingComment(commentBody, nextCode string) bool {
	if commentBody == "" {
		return false
	}
	lower := strings.ToLower(commentBody)
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") ||
		strings.Contains(lower, "prettier-ignore") || strings.Contains(lower, "eslint-disable") ||
		strings.Contains(lower, "copyright") || strings.Contains(lower, "license") ||
		strings.Contains(lower, "because") || strings.Contains(lower, "due to") ||
		strings.Contains(lower, "workaround") {
		return false
	}

	commentTokens := meaningfulTokens(commentBody)
	if len(commentTokens) < 2 || len(commentTokens) > 12 {
		return false
	}
	codeTokens := tokenSet(nextCode)
	if len(codeTokens) == 0 {
		return false
	}

	matches := 0
	for _, tok := range commentTokens {
		if codeTokens[tok] {
			matches++
		}
	}
	if matches == 0 {
		return false
	}

	ratio := float64(matches) / float64(len(commentTokens))
	if ratio >= 0.6 && matches >= 2 {
		return true
	}
	if narrateLeadRe.MatchString(commentBody) && ratio >= 0.5 {
		return true
	}
	return false
}

func meaningfulTokens(text string) []string {
	raw := splitCodeWords(text)
	out := make([]string, 0, len(raw))
	for _, w := range raw {
		if len(w) <= 1 || narrateStopWords[w] {
			continue
		}
		out = append(out, w)
	}
	return out
}

func tokenSet(text string) map[string]bool {
	words := splitCodeWords(text)
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}

func splitCodeWords(s string) []string {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}

	var prev rune
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			prev = 0
			continue
		}
		if cur.Len() > 0 && unicode.IsUpper(r) && unicode.IsLower(prev) {
			flush()
		}
		cur.WriteRune(unicode.ToLower(r))
		prev = r
	}
	flush()
	return words
}

func isEmptyCatchOrIgnoredError(codeOnly string, lines []DiffLine, idx int) bool {
	return isEmptyCatchOrIgnoredErrorForLang(langUnknown, codeOnly, lines, idx)
}

func isEmptyCatchOrIgnoredErrorForLang(lang sourceLang, codeOnly string, lines []DiffLine, idx int) bool {
	if lang == langGo || lang == langUnknown {
		if ignoredErrCallRe.MatchString(codeOnly) || emptyGoErrLineRe.MatchString(codeOnly) {
			return true
		}
		if goErrHeaderRe.MatchString(codeOnly) && isNextBlockEmptyForLang(lang, lines, idx+1) {
			return true
		}
	}
	if lang == langPython || lang == langUnknown {
		if pyExceptPassRe.MatchString(codeOnly) {
			return true
		}
	}
	if isBraceCatchLang(lang) {
		if emptyCatchLineRe.MatchString(codeOnly) {
			return true
		}
		if catchHeaderRe.MatchString(codeOnly) && isNextBlockEmptyForLang(lang, lines, idx+1) {
			return true
		}
	}
	return false
}

func isBraceCatchLang(lang sourceLang) bool {
	switch lang {
	case langUnknown, langJSTS, langJava, langCFamily, langPHP:
		return true
	default:
		return false
	}
}

func isNextBlockEmpty(lines []DiffLine, start int) bool {
	return isNextBlockEmptyForLang(langUnknown, lines, start)
}

func isNextBlockEmptyForLang(lang sourceLang, lines []DiffLine, start int) bool {
	for i := start; i < len(lines); i++ {
		if lines[i].Kind == DiffRemoved {
			continue
		}
		t := strings.TrimSpace(lines[i].Content)
		if t == "" {
			continue
		}
		if _, isComment := extractSingleLineCommentForLang(lang, t); isComment {
			continue
		}
		return t == "}" || strings.HasPrefix(t, "}")
	}
	return false
}

func isDebugLogForLang(path string, codeOnly string) bool {
	lang := detectSourceLang(path)
	if (lang == langGo || lang == langUnknown) && goDebugLogRe.MatchString(codeOnly) {
		return true
	}
	return (lang == langJSTS || lang == langUnknown) && jsDebugLogRe.MatchString(codeOnly)
}

func isTypeEscape(path string, codeOnly string) bool {
	lang := detectSourceLang(path)
	if (lang == langGo || lang == langUnknown) && (goEmptyIfaceRe.MatchString(codeOnly) || goAnyTypeRe.MatchString(codeOnly)) {
		return true
	}
	return (lang == langJSTS || lang == langUnknown) && tsAnyEscapeRe.MatchString(codeOnly)
}

func detectIndentUnit(fd FileDiff) int {
	lines := fd.AllLines
	if len(lines) == 0 {
		lines = fd.AddedLines
	}
	hasTwoSpace := false
	hasFourSpace := false
	for _, dl := range lines {
		if len(dl.Content) == 0 || dl.Content[0] == '\t' {
			continue
		}
		spaces := countLeadingSpaces(dl.Content)
		if spaces == 2 || spaces == 6 || spaces == 10 {
			hasTwoSpace = true
		} else if spaces >= 4 && spaces%4 == 0 {
			hasFourSpace = true
		}
	}
	if hasTwoSpace && !hasFourSpace {
		return 2
	}
	return 4
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
			continue
		}
		break
	}
	return n
}

func measureIndentDepth(line string, indentUnit int) int {
	tabs := 0
	spaces := 0
	for _, r := range line {
		if r == '\t' {
			tabs++
		} else if r == ' ' {
			spaces++
		} else {
			break
		}
	}
	if indentUnit <= 0 {
		indentUnit = 4
	}
	return tabs + (spaces / indentUnit)
}

func stripStringsAndComments(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	inDouble := false
	inSingle := false
	inBacktick := false
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if (inDouble || inSingle) && ch == '\\' {
			escaped = true
			continue
		}
		if !inSingle && !inBacktick && ch == '"' {
			inDouble = !inDouble
			b.WriteByte(' ')
			continue
		}
		if !inDouble && !inBacktick && ch == '\'' {
			inSingle = !inSingle
			b.WriteByte(' ')
			continue
		}
		if !inDouble && !inSingle && ch == '`' {
			inBacktick = !inBacktick
			b.WriteByte(' ')
			continue
		}
		if inDouble || inSingle || inBacktick {
			continue
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if ch == '#' {
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func verdictFromFindings(findings []domain.ReviewFinding, mediumFails bool) domain.LayerVerdict {
	if len(findings) == 0 {
		return domain.LayerPass
	}
	hasFail := false
	for _, f := range findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "high" || sev == "critical" {
			hasFail = true
			break
		}
		if mediumFails && sev == "medium" {
			hasFail = true
			break
		}
	}
	if hasFail {
		return domain.LayerFail
	}
	return domain.LayerPassNotes
}
