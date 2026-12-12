package review

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// RiskSurface names an additive semantic review risk domain detected from changed code.
type RiskSurface string

const (
	SurfaceAuth        RiskSurface = "auth"
	SurfacePersistence RiskSurface = "persistence"
	SurfaceConcurrency RiskSurface = "concurrency"
	SurfaceAPIContract RiskSurface = "api-contract"
	SurfaceIaCSecurity RiskSurface = "iac-security"
)

const (
	defaultPromptBudgetBytes = 32768
	defaultMaxContextSymbols = 64
	maxSymbolDefLines        = 60
	maxCallersPerSymbol      = 5
	maxTestsPerSymbol        = 3
)

// CallerRef records a 1-hop non-test reference to a modified symbol.
type CallerRef struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet"`
}

// SymbolContext captures the definition, callers, sibling tests, and contract deltas of a modified symbol.
type SymbolContext struct {
	Name          string      `json:"name"`
	File          string      `json:"file"`
	StartLine     int         `json:"startLine"`
	EndLine       int         `json:"endLine"`
	Definition    string      `json:"definition"`
	Callers       []CallerRef `json:"callers,omitempty"`
	RelatedTests  []string    `json:"relatedTests,omitempty"`
	BreakingDelta string      `json:"breakingDelta,omitempty"`
}

// ChangeContextPack holds the deterministic context shared across review stages.
type ChangeContextPack struct {
	RepoRoot              string                 `json:"repoRoot,omitempty"`
	Diffs                 []FileDiff             `json:"diffs"`
	FileLineBounds        map[string]int         `json:"fileLineBounds,omitempty"`
	Symbols               []SymbolContext        `json:"symbols,omitempty"`
	RiskSurfaces          []RiskSurface          `json:"riskSurfaces,omitempty"`
	DeterministicFindings []domain.ReviewFinding `json:"deterministicFindings,omitempty"`
	PromptBudgetBytes     int                    `json:"promptBudgetBytes,omitempty"`
}

// ContextPackConfig configures construction of a Stage 1 ChangeContextPack.
type ContextPackConfig struct {
	RepoRoot          string
	Diffs             []FileDiff
	RawDiff           string
	RepoPaths         []string
	ExcludeDirs       []string
	RepoFiles         []RepoFile
	PromptBudgetBytes int
	MaxSymbols        int
}

var (
	pyBlockDeclRe    = regexp.MustCompile(`^([ \t]*)(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	jsBlockDeclRe    = regexp.MustCompile(`^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:(?:function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>)`)
	goDeclLineRe     = regexp.MustCompile(`^[ \t]*func(?:\s*\([^)]*\))?\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	authPathRe       = regexp.MustCompile(`(?i)(?:auth|login|logout|jwt|oauth|oidc|session|rbac|acl|permission|middleware|csrf|cors)`)
	authCodeRe       = regexp.MustCompile(`(?i)\b(?:auth|authorize|jwt|oauth|oidc|session|rbac|acl|permission|csrf|cors|bearer|token|role|admin)\b`)
	persistPathRe    = regexp.MustCompile(`(?i)(?:sql|migration|migrate|repo|store|dao|db|database|schema|model)`)
	persistCodeRe    = regexp.MustCompile(`(?i)\b(?:select\b.+\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|database/sql|sqlx|gorm|prisma|sqlalchemy|sqlite|postgres|mysql|transaction|rollback|begin\()\b`)
	concurCodeRe     = regexp.MustCompile(`(?:\bgo\s+[A-Za-z_]|sync\.(?:Mutex|RWMutex|WaitGroup|Once|Map)\b|\bchan\b|\bselect\s*\{|\basync\s+def\b|\basyncio\.|threading\.|\batomic\.)`)
	apiPathRe        = regexp.MustCompile(`(?i)(?:^|/)(?:api|routes?|router|handlers?|controllers?|openapi|swagger|graphql)(?:/|\.|$)|\.proto$`)
	apiCodeRe        = regexp.MustCompile(`(?:\bhttp\.Handle|\bHandleFunc\b|@app\.route|\brouter\.(?:get|post|put|delete|patch)\b)`)
	iacPathRe        = regexp.MustCompile(`(?i)(?:^|/)(?:dockerfile[^/]*|chart\.yaml|kustomization\.ya?ml|\.github/workflows/[^/]+|helm|k8s|kubernetes|terraform|manifests?)(?:/|\.|$)|\.(?:tf|tfvars)$`)
	iacCodeRe        = regexp.MustCompile(`(?i)(?:InsecureSkipVerify|securityContext|privileged\s*:|CF_LEVEL|iam:|Effect["':\s]+Allow|Resource["':\s]+\*|0\.0\.0\.0/0)`)
)

// BuildChangeContextPack constructs the shared Stage 1 ChangeContextPack from diffs and repository sources.
func BuildChangeContextPack(ctx context.Context, cfg ContextPackConfig) (ChangeContextPack, error) {
	if err := ctx.Err(); err != nil {
		return ChangeContextPack{}, err
	}
	diffs, err := resolveFileDiffs(cfg.Diffs, cfg.RawDiff, cfg.RepoRoot, cfg.RepoPaths, cfg.ExcludeDirs)
	if err != nil {
		return ChangeContextPack{}, err
	}
	repoRoot := strings.TrimSpace(cfg.RepoRoot)
	hydrateDiffRawContents(diffs, repoRoot)

	repoFiles := append([]RepoFile(nil), cfg.RepoFiles...)
	if len(repoFiles) == 0 && repoRoot != "" {
		loaded, loadErr := loadRepoSnapshotFiles(repoRoot, cfg.ExcludeDirs)
		if loadErr != nil {
			return ChangeContextPack{}, loadErr
		}
		repoFiles = loaded
	}

	budget := cfg.PromptBudgetBytes
	if budget <= 0 {
		budget = defaultPromptBudgetBytes
	}
	maxSymbols := cfg.MaxSymbols
	if maxSymbols <= 0 {
		maxSymbols = defaultMaxContextSymbols
	}

	bounds := collectFileLineBounds(diffs, repoFiles)
	breaking := indexBreakingChanges(extractSymbolChanges(diffs, repoFiles))
	symbols := buildSymbolContexts(diffs, repoFiles, breaking, maxSymbols)
	surfaces := DetectRiskSurfaces(diffs, symbols)

	return ChangeContextPack{
		RepoRoot:          repoRoot,
		Diffs:             diffs,
		FileLineBounds:    bounds,
		Symbols:           symbols,
		RiskSurfaces:      surfaces,
		PromptBudgetBytes: budget,
	}, nil
}

// DetectRiskSurfaces classifies diffs and symbol deltas into sorted additive risk domains.
func DetectRiskSurfaces(diffs []FileDiff, symbols []SymbolContext) []RiskSurface {
	found := make(map[RiskSurface]bool)
	for _, sym := range symbols {
		if sym.BreakingDelta != "" {
			found[SurfaceAPIContract] = true
			break
		}
	}
	for _, fd := range diffs {
		classifyDiffRiskSurfaces(fd, found)
	}
	out := make([]RiskSurface, 0, len(found))
	for _, candidate := range []RiskSurface{
		SurfaceAuth,
		SurfacePersistence,
		SurfaceConcurrency,
		SurfaceAPIContract,
		SurfaceIaCSecurity,
	} {
		if found[candidate] {
			out = append(out, candidate)
		}
	}
	return out
}

func classifyDiffRiskSurfaces(fd FileDiff, found map[RiskSurface]bool) {
	slashPath := filepath.ToSlash(strings.TrimSpace(fd.Path))
	if authPathRe.MatchString(slashPath) {
		found[SurfaceAuth] = true
	}
	if persistPathRe.MatchString(slashPath) {
		found[SurfacePersistence] = true
	}
	if apiPathRe.MatchString(slashPath) {
		found[SurfaceAPIContract] = true
	}
	if iacPathRe.MatchString(slashPath) {
		found[SurfaceIaCSecurity] = true
	}

	lines := fd.AllLines
	if len(lines) == 0 {
		lines = fd.AddedLines
	}
	for _, dl := range lines {
		if dl.Kind == DiffContext {
			continue
		}
		txt := dl.Content
		if authCodeRe.MatchString(txt) {
			found[SurfaceAuth] = true
		}
		if persistCodeRe.MatchString(txt) {
			found[SurfacePersistence] = true
		}
		if concurCodeRe.MatchString(txt) {
			found[SurfaceConcurrency] = true
		}
		if apiCodeRe.MatchString(txt) {
			found[SurfaceAPIContract] = true
		}
		if iacCodeRe.MatchString(txt) {
			found[SurfaceIaCSecurity] = true
		}
	}
}

func collectFileLineBounds(diffs []FileDiff, repoFiles []RepoFile) map[string]int {
	bounds := make(map[string]int)
	for _, rf := range repoFiles {
		norm := filepath.ToSlash(strings.TrimSpace(rf.Path))
		if norm == "" || rf.Content == "" {
			continue
		}
		bounds[norm] = countNormalizedLines(rf.Content)
	}
	for _, fd := range diffs {
		norm := filepath.ToSlash(strings.TrimSpace(fd.Path))
		if norm == "" {
			continue
		}
		if fd.RawContent != "" {
			bounds[norm] = countNormalizedLines(fd.RawContent)
			continue
		}
		maxLine := maxDiffLineNumber(fd)
		if maxLine > bounds[norm] {
			bounds[norm] = maxLine
		}
	}
	return bounds
}

func countNormalizedLines(raw string) int {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	if normalized == "" {
		return 0
	}
	return strings.Count(normalized, "\n") + 1
}

func maxDiffLineNumber(fd FileDiff) int {
	lines := fd.AllLines
	if len(lines) == 0 {
		lines = fd.AddedLines
	}
	maxLine := 0
	for _, dl := range lines {
		if dl.Kind != DiffRemoved && dl.LineNum > maxLine {
			maxLine = dl.LineNum
		}
	}
	return maxLine
}

func indexBreakingChanges(changes []symbolChange) map[string]string {
	out := make(map[string]string)
	for _, ch := range changes {
		if !ch.BreakingContractChange || ch.Name == "" {
			continue
		}
		key := filepath.ToSlash(ch.File) + "|" + ch.Name
		if _, exists := out[key]; !exists {
			out[key] = ch.LoadBearingAssumption
		}
	}
	return out
}

func buildSymbolContexts(diffs []FileDiff, repoFiles []RepoFile, breaking map[string]string, maxSymbols int) []SymbolContext {
	repoByPath := make(map[string]string, len(repoFiles))
	for _, rf := range repoFiles {
		repoByPath[filepath.ToSlash(rf.Path)] = rf.Content
	}

	var out []SymbolContext
	seen := make(map[string]bool)
	for _, fd := range diffs {
		if !shouldAuditSourcePath(fd.Path) || isTestPath(fd.Path) {
			continue
		}
		fullSrc := resolveFileFullSource(fd, repoByPath)
		touched := collectTouchedLineSet(fd)
		extracted := extractFileSymbolContexts(fd.Path, fullSrc, fd, touched)
		for _, sym := range extracted {
			if maxSymbols > 0 && len(out) >= maxSymbols {
				return out
			}
			key := fmt.Sprintf("%s|%s|%d", sym.File, sym.Name, sym.StartLine)
			if seen[key] {
				continue
			}
			seen[key] = true
			sym.BreakingDelta = breaking[filepath.ToSlash(sym.File)+"|"+sym.Name]
			sym.Callers = findSymbolCallers(sym, repoFiles)
			sym.RelatedTests = findRelatedTestFiles(sym, repoFiles)
			out = append(out, sym)
		}
	}
	return out
}

func resolveFileFullSource(fd FileDiff, repoByPath map[string]string) string {
	if fd.RawContent != "" {
		return fd.RawContent
	}
	if src, ok := repoByPath[filepath.ToSlash(fd.Path)]; ok && src != "" {
		return src
	}
	return fd.RawContent
}

func collectTouchedLineSet(fd FileDiff) map[int]bool {
	touched := make(map[int]bool)
	for _, dl := range fd.AddedLines {
		if dl.LineNum > 0 {
			touched[dl.LineNum] = true
		}
	}
	if len(touched) > 0 {
		return touched
	}
	for _, dl := range fd.AllLines {
		if dl.Kind != DiffRemoved && dl.LineNum > 0 {
			touched[dl.LineNum] = true
		}
	}
	return touched
}

func extractFileSymbolContexts(path, fullSrc string, fd FileDiff, touched map[int]bool) []SymbolContext {
	lang := detectSourceLang(path)
	if fullSrc != "" {
		switch lang {
		case langGo:
			return extractGoASTSymbols(path, fullSrc, touched)
		case langPython:
			return extractPythonBlockSymbols(path, fullSrc, touched)
		case langJSTS:
			return extractJSBlockSymbols(path, fullSrc, touched)
		}
	}
	return extractHunkFallbackSymbols(path, fd)
}

func extractGoASTSymbols(path, src string, touched map[int]bool) []SymbolContext {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil || file == nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []SymbolContext
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		start := fset.Position(fn.Pos()).Line
		end := fset.Position(fn.End()).Line
		if !overlapsTouched(start, end, touched) {
			continue
		}
		out = append(out, SymbolContext{
			Name:       fn.Name.Name,
			File:       filepath.ToSlash(path),
			StartLine:  start,
			EndLine:    end,
			Definition: sliceClippedLines(lines, start, end, maxSymbolDefLines),
		})
	}
	return out
}

func extractPythonBlockSymbols(path, src string, touched map[int]bool) []SymbolContext {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []SymbolContext
	for i := 0; i < len(lines); i++ {
		m := pyBlockDeclRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		baseIndent := countLeadingSpaces(strings.ReplaceAll(m[1], "\t", "    "))
		start := i + 1
		end := findPythonBlockEnd(lines, i, baseIndent)
		if !overlapsTouched(start, end, touched) {
			continue
		}
		out = append(out, SymbolContext{
			Name:       m[2],
			File:       filepath.ToSlash(path),
			StartLine:  start,
			EndLine:    end,
			Definition: sliceClippedLines(lines, start, end, maxSymbolDefLines),
		})
	}
	return out
}

func findPythonBlockEnd(lines []string, headerIdx, baseIndent int) int {
	lastNonBlank := headerIdx + 1
	for j := headerIdx + 1; j < len(lines); j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" {
			continue
		}
		curIndent := countLeadingSpaces(strings.ReplaceAll(lines[j], "\t", "    "))
		if curIndent <= baseIndent && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ")") && !strings.HasPrefix(trimmed, "]") {
			break
		}
		lastNonBlank = j + 1
	}
	return lastNonBlank
}

func extractJSBlockSymbols(path, src string, touched map[int]bool) []SymbolContext {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []SymbolContext
	for i := 0; i < len(lines); i++ {
		m := jsBlockDeclRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		name := m[1]
		if name == "" {
			name = m[2]
		}
		start := i + 1
		end := findBraceBlockEnd(lines, i)
		if !overlapsTouched(start, end, touched) {
			continue
		}
		out = append(out, SymbolContext{
			Name:       name,
			File:       filepath.ToSlash(path),
			StartLine:  start,
			EndLine:    end,
			Definition: sliceClippedLines(lines, start, end, maxSymbolDefLines),
		})
	}
	return out
}

func findBraceBlockEnd(lines []string, headerIdx int) int {
	depth := 0
	opened := false
	for j := headerIdx; j < len(lines); j++ {
		for k := 0; k < len(lines[j]); k++ {
			switch lines[j][k] {
			case '{':
				depth++
				opened = true
			case '}':
				depth--
			}
		}
		if opened && depth <= 0 {
			return j + 1
		}
	}
	return headerIdx + 1
}

func extractHunkFallbackSymbols(path string, fd FileDiff) []SymbolContext {
	var out []SymbolContext
	lang := detectSourceLang(path)
	for _, dl := range fd.AddedLines {
		name := matchSingleLineDecl(lang, dl.Content)
		if name == "" {
			continue
		}
		out = append(out, SymbolContext{
			Name:       name,
			File:       filepath.ToSlash(path),
			StartLine:  dl.LineNum,
			EndLine:    dl.LineNum,
			Definition: dl.Content,
		})
	}
	return out
}

func matchSingleLineDecl(lang sourceLang, line string) string {
	switch lang {
	case langGo:
		if m := goDeclLineRe.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	case langPython:
		if m := pyBlockDeclRe.FindStringSubmatch(line); m != nil {
			return m[2]
		}
	case langJSTS:
		if m := jsBlockDeclRe.FindStringSubmatch(line); m != nil {
			if m[1] != "" {
				return m[1]
			}
			return m[2]
		}
	}
	return ""
}

func overlapsTouched(start, end int, touched map[int]bool) bool {
	if len(touched) == 0 {
		return true
	}
	for ln := range touched {
		if ln >= start && ln <= end {
			return true
		}
	}
	return false
}

func sliceClippedLines(lines []string, startLine, endLine, maxLines int) string {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	if endLine < startLine {
		return ""
	}
	truncated := false
	if endLine-startLine+1 > maxLines {
		endLine = startLine + maxLines - 1
		truncated = true
	}
	body := strings.Join(lines[startLine-1:endLine], "\n")
	if truncated {
		body += "\n..."
	}
	return body
}

func findSymbolCallers(sym SymbolContext, repoFiles []RepoFile) []CallerRef {
	if sym.Name == "" || len(repoFiles) == 0 {
		return nil
	}
	var callers []CallerRef
	for _, rf := range repoFiles {
		if isTestPath(rf.Path) || !shouldAuditSourcePath(rf.Path) || !strings.Contains(rf.Content, sym.Name) {
			continue
		}
		callers = appendFileCallers(sym, rf, callers)
		if len(callers) >= maxCallersPerSymbol {
			return callers[:maxCallersPerSymbol]
		}
	}
	return callers
}

func appendFileCallers(sym SymbolContext, rf RepoFile, callers []CallerRef) []CallerRef {
	lang := detectSourceLang(rf.Path)
	normFile := filepath.ToSlash(rf.Path)
	lines := strings.Split(strings.ReplaceAll(rf.Content, "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		lineNum := idx + 1
		if normFile == sym.File && lineNum >= sym.StartLine && lineNum <= sym.EndLine {
			continue
		}
		codeOnly := stripStringsAndCommentsForLang(lang, rawLine)
		if !hasIdentifierToken(codeOnly, sym.Name) || matchSingleLineDecl(lang, rawLine) == sym.Name || isImportOnlyLine(lang, rawLine) {
			continue
		}
		callers = append(callers, CallerRef{
			File:    normFile,
			Line:    lineNum,
			Symbol:  sym.Name,
			Snippet: truncateCallerSnippet(rawLine),
		})
		if len(callers) >= maxCallersPerSymbol {
			return callers
		}
	}
	return callers
}

func truncateCallerSnippet(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) <= 160 {
		return trimmed
	}
	return trimmed[:157] + "..."
}

func findRelatedTestFiles(sym SymbolContext, repoFiles []RepoFile) []string {
	if sym.Name == "" || len(repoFiles) == 0 {
		return nil
	}
	base := strings.TrimSuffix(filepath.Base(sym.File), filepath.Ext(sym.File))
	matched := make(map[string]bool)
	for _, rf := range repoFiles {
		if !isTestPath(rf.Path) {
			continue
		}
		norm := filepath.ToSlash(rf.Path)
		if isSiblingTestFile(base, norm) || (strings.Contains(rf.Content, sym.Name) && hasIdentifierToken(rf.Content, sym.Name)) {
			matched[norm] = true
		}
	}
	out := make([]string, 0, len(matched))
	for p := range matched {
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > maxTestsPerSymbol {
		return out[:maxTestsPerSymbol]
	}
	return out
}

func isSiblingTestFile(baseNoExt, testPath string) bool {
	if baseNoExt == "" {
		return false
	}
	testBase := strings.ToLower(filepath.Base(testPath))
	lowerBase := strings.ToLower(baseNoExt)
	return testBase == lowerBase+"_test.go" ||
		testBase == "test_"+lowerBase+".py" ||
		testBase == lowerBase+"_test.py" ||
		strings.HasPrefix(testBase, lowerBase+".test.") ||
		strings.HasPrefix(testBase, lowerBase+".spec.")
}

func hasIdentifierToken(text, ident string) bool {
	if ident == "" || len(text) < len(ident) {
		return false
	}
	offset := 0
	for offset <= len(text)-len(ident) {
		rel := strings.Index(text[offset:], ident)
		if rel < 0 {
			return false
		}
		pos := offset + rel
		end := pos + len(ident)
		beforeOK := pos == 0 || !isIdentByte(text[pos-1])
		afterOK := end == len(text) || !isIdentByte(text[end])
		if beforeOK && afterOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func isImportOnlyLine(lang sourceLang, line string) bool {
	trimmed := strings.TrimSpace(line)
	switch lang {
	case langPython:
		return strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "from ")
	case langJSTS:
		return strings.HasPrefix(trimmed, "import ")
	default:
		return false
	}
}
