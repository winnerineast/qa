package review

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

type sourceLang string

const (
	langUnknown    sourceLang = ""
	langGo         sourceLang = "go"
	langPython     sourceLang = "python"
	langJSTS       sourceLang = "js_ts"
	langShell      sourceLang = "shell"
	langPowerShell sourceLang = "powershell"
	langJava       sourceLang = "java"
	langRust       sourceLang = "rust"
	langCFamily    sourceLang = "c_family"
	langRuby       sourceLang = "ruby"
	langPHP        sourceLang = "php"
)

type pyQuoteState int

const (
	pyQuoteNone   pyQuoteState = 0
	pyQuoteSingle pyQuoteState = 1
	pyQuoteDouble pyQuoteState = 2
)

var sourceExtToLang = map[string]sourceLang{
	".go":   langGo,
	".py":   langPython,
	".ts":   langJSTS,
	".tsx":  langJSTS,
	".js":   langJSTS,
	".jsx":  langJSTS,
	".mjs":  langJSTS,
	".cjs":  langJSTS,
	".sh":   langShell,
	".bash": langShell,
	".ps1":  langPowerShell,
	".psm1": langPowerShell,
	".java": langJava,
	".rs":   langRust,
	".c":    langCFamily,
	".cc":   langCFamily,
	".cpp":  langCFamily,
	".h":    langCFamily,
	".hpp":  langCFamily,
	".cs":   langCFamily,
	".rb":   langRuby,
	".php":  langPHP,
}

var knownBinaryExts = map[string]bool{
	".pdf": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".ico": true, ".bmp": true, ".tiff": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true, ".bin": true,
	".o": true, ".a": true, ".obj": true, ".lib": true, ".class": true,
	".pyc": true, ".pyo": true, ".pyd": true, ".whl": true,
	".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".bz2": true,
	".xz": true, ".7z": true, ".rar": true, ".jar": true, ".war": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".wav": true, ".avi": true, ".mov": true,
	".mkv": true, ".sqlite": true, ".sqlite3": true, ".db": true, ".wasm": true,
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true,
	".pptx": true,
}

// IsSourceCodePath reports whether path has an audited source-code extension.
func IsSourceCodePath(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	_, ok := sourceExtToLang[ext]
	return ok
}

func shouldAuditSourcePath(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return true
	}
	return IsSourceCodePath(trimmed)
}

func detectSourceLang(path string) sourceLang {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	return sourceExtToLang[ext]
}

func isKnownBinaryExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	return knownBinaryExts[ext]
}

func supportsSlashComments(lang sourceLang) bool {
	switch lang {
	case langUnknown, langGo, langJSTS, langJava, langRust, langCFamily, langPHP:
		return true
	default:
		return false
	}
}

func supportsHashComments(lang sourceLang) bool {
	switch lang {
	case langUnknown, langPython, langShell, langPowerShell, langRuby, langPHP:
		return true
	default:
		return false
	}
}

func supportsBacktickQuotes(lang sourceLang) bool {
	return lang == langUnknown || lang == langGo || lang == langJSTS || lang == langPowerShell
}

const maxHydrateFileBytes = 2 * 1024 * 1024

type lexState struct {
	pyQuote        pyQuoteState
	inBlockComment bool
	inBacktick     bool
}

type lineLexResult struct {
	codeContent    string
	commentContent string
	inMultiline    bool
	isBlockComment bool
}

type fileLexMap struct {
	rawLines []string
	lines    []lineLexResult
}

func supportsMultilineBacktick(lang sourceLang) bool {
	return lang == langGo || lang == langJSTS
}

func firstNonEmptyPath(paths ...string) string {
	for _, p := range paths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func hydrateDiffRawContents(diffs []FileDiff, repoRoot string) {
	root := strings.TrimSpace(repoRoot)
	if root == "" {
		return
	}
	for i := range diffs {
		if diffs[i].RawContent != "" {
			continue
		}
		rel := filepath.ToSlash(strings.TrimSpace(diffs[i].Path))
		if rel == "" || !shouldAuditSourcePath(rel) || isKnownBinaryExt(rel) {
			continue
		}
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
			continue
		}
		full := filepath.Join(root, cleanRel)
		info, statErr := os.Stat(full)
		if statErr != nil || info.IsDir() || info.Size() > maxHydrateFileBytes {
			continue
		}
		data, readErr := os.ReadFile(full)
		if readErr != nil || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		diffs[i].RawContent = strings.ReplaceAll(string(data), "\r\n", "\n")
	}
}

func buildFileLexMap(lang sourceLang, rawContent string) *fileLexMap {
	if rawContent == "" {
		return nil
	}
	normalized := strings.ReplaceAll(rawContent, "\r\n", "\n")
	rawLines := strings.Split(normalized, "\n")
	results := make([]lineLexResult, len(rawLines))
	var state lexState
	for i, line := range rawLines {
		results[i], state = scanLineLex(lang, line, state)
	}
	return &fileLexMap{rawLines: rawLines, lines: results}
}

func hunkMatchesRawLines(lineSource []DiffLine, rawLines []string) bool {
	checked := 0
	for _, dl := range lineSource {
		if dl.Kind == DiffRemoved {
			continue
		}
		if dl.LineNum < 1 || dl.LineNum > len(rawLines) {
			return false
		}
		if strings.TrimRight(rawLines[dl.LineNum-1], "\r") != strings.TrimRight(dl.Content, "\r") {
			return false
		}
		checked++
	}
	return checked > 0
}

func buildDiffLexLines(lang sourceLang, fd FileDiff) ([]lineLexResult, *fileLexMap) {
	lineSource := fd.AllLines
	if len(lineSource) == 0 {
		lineSource = fd.AddedLines
	}
	results := make([]lineLexResult, len(lineSource))
	lexMap := buildFileLexMap(lang, fd.RawContent)
	if lexMap != nil && hunkMatchesRawLines(lineSource, lexMap.rawLines) {
		for i, dl := range lineSource {
			if dl.Kind == DiffRemoved {
				continue
			}
			results[i] = lexMap.lines[dl.LineNum-1]
		}
		return results, lexMap
	}

	hunkStart := 0
	prevLine := 0
	for i := 0; i <= len(lineSource); i++ {
		split := i == len(lineSource)
		if !split && lineSource[i].Kind != DiffRemoved {
			if prevLine > 0 && lineSource[i].LineNum > prevLine+1 {
				split = true
			}
			if !split {
				prevLine = lineSource[i].LineNum
			}
		}
		if split {
			scanHunkLexLines(lang, lineSource[hunkStart:i], results[hunkStart:i])
			hunkStart = i
			prevLine = 0
			if i < len(lineSource) && lineSource[i].Kind != DiffRemoved {
				prevLine = lineSource[i].LineNum
			}
		}
	}
	return results, nil
}

func scanHunkLexLines(lang sourceLang, hunk []DiffLine, out []lineLexResult) {
	if len(hunk) == 0 {
		return
	}
	state := inferHunkStartState(lang, hunk)
	for i, dl := range hunk {
		if dl.Kind == DiffRemoved {
			continue
		}
		out[i], state = scanLineLex(lang, dl.Content, state)
	}
}

func scanLineLex(lang sourceLang, line string, state lexState) (lineLexResult, lexState) {
	if lang == langPython {
		return scanPythonLineLex(line, state)
	}
	return scanGeneralLineLex(lang, line, state)
}

func scanPythonLineLex(line string, state lexState) (lineLexResult, lexState) {
	enteredTriple := state.pyQuote != pyQuoteNone
	cleaned, nextPy := stripPythonTripleQuoted(line, state.pyQuote)
	state.pyQuote = nextPy
	inMultiline := enteredTriple || nextPy != pyQuoteNone ||
		(strings.TrimSpace(cleaned) == "" && strings.TrimSpace(line) != "")
	return lineLexResult{
		codeContent:    cleaned,
		commentContent: cleaned,
		inMultiline:    inMultiline,
	}, state
}

func scanGeneralLineLex(lang sourceLang, line string, state lexState) (lineLexResult, lexState) {
	var codeOut, commentOut strings.Builder
	allowSlash := supportsSlashComments(lang)
	allowHash := supportsHashComments(lang)
	allowBacktick := supportsMultilineBacktick(lang)
	sawBlock := state.inBlockComment
	sawMultiline := state.inBlockComment || state.inBacktick

	for i := 0; i < len(line); {
		if state.inBlockComment {
			sawBlock = true
			end, closed := consumeBlockCommentUntilEnd(line, i)
			commentOut.WriteString(line[i:end])
			i = end
			state.inBlockComment = !closed
			continue
		}
		if state.inBacktick {
			end, closed := findBacktickClose(lang, line, i)
			i = end
			state.inBacktick = !closed
			continue
		}
		ch := line[i]
		if ch == '"' || ch == '\'' {
			end := scanQuotedSpan(line, i, ch)
			codeOut.WriteString(line[i:end])
			commentOut.WriteString(line[i:end])
			i = end
			continue
		}
		if ch == '`' {
			i, state = handleBacktickOpen(lang, allowBacktick, line, i, &codeOut, &commentOut, state)
			if state.inBacktick {
				sawMultiline = true
			}
			continue
		}
		if allowSlash && strings.HasPrefix(line[i:], "//") {
			codeOut.WriteString(line[i:])
			commentOut.WriteString(line[i:])
			break
		}
		if allowSlash && strings.HasPrefix(line[i:], "/*") {
			var closed bool
			i, closed = handleSlashBlockOpen(line, i, &codeOut, &commentOut)
			if !closed {
				state.inBlockComment = true
				sawBlock = true
				sawMultiline = true
				break
			}
			continue
		}
		if allowHash && ch == '#' {
			codeOut.WriteString(line[i:])
			commentOut.WriteString(line[i:])
			break
		}
		codeOut.WriteByte(ch)
		commentOut.WriteByte(ch)
		i++
	}

	codeStr := codeOut.String()
	commentStr := commentOut.String()
	inMultiline := sawMultiline && strings.TrimSpace(codeStr) == ""
	if state.inBlockComment && strings.TrimSpace(line) != "" && sawBlock {
		inMultiline = true
	}
	return lineLexResult{
		codeContent:    codeStr,
		commentContent: commentStr,
		inMultiline:    inMultiline,
		isBlockComment: sawBlock,
	}, state
}

func handleBacktickOpen(
	lang sourceLang,
	allowMultiline bool,
	line string,
	idx int,
	codeOut *strings.Builder,
	commentOut *strings.Builder,
	state lexState,
) (int, lexState) {
	if !allowMultiline {
		if lang == langPowerShell {
			codeOut.WriteByte(line[idx])
			commentOut.WriteByte(line[idx])
			return idx + 1, state
		}
		end := scanQuotedSpan(line, idx, '`')
		codeOut.WriteString(line[idx:end])
		commentOut.WriteString(line[idx:end])
		return end, state
	}
	end, closed := findBacktickClose(lang, line, idx+1)
	if closed {
		codeOut.WriteString(line[idx:end])
		commentOut.WriteString(line[idx:end])
		return end, state
	}
	if strings.TrimSpace(codeOut.String()) != "" {
		codeOut.WriteString(`""`)
	}
	state.inBacktick = true
	return len(line), state
}

func handleSlashBlockOpen(line string, idx int, codeOut, commentOut *strings.Builder) (int, bool) {
	end, closed := consumeBlockCommentUntilEnd(line, idx+2)
	if closed {
		codeOut.WriteString(line[idx:end])
		commentOut.WriteString(line[idx:end])
		return end, true
	}
	commentOut.WriteString(line[idx:])
	if strings.TrimSpace(codeOut.String()) == "" {
		codeOut.WriteString(line[idx:])
	}
	return len(line), false
}

func consumeBlockCommentUntilEnd(line string, start int) (int, bool) {
	if endRel := strings.Index(line[start:], "*/"); endRel >= 0 {
		return start + endRel + 2, true
	}
	return len(line), false
}

func findBacktickClose(lang sourceLang, line string, start int) (int, bool) {
	for i := start; i < len(line); i++ {
		if lang == langJSTS && line[i] == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if line[i] == '`' {
			return i + 1, true
		}
	}
	return len(line), false
}

func stripPythonTripleQuoted(line string, state pyQuoteState) (string, pyQuoteState) {
	var out strings.Builder
	i := 0
	for i < len(line) {
		if state != pyQuoteNone {
			nextIdx, closed := findPyTripleClose(line, i, state)
			i = nextIdx
			if !closed {
				return out.String(), state
			}
			state = pyQuoteNone
			continue
		}
		if opened, nextIdx := matchPyTripleOpen(line, i); opened != pyQuoteNone {
			state = opened
			i = nextIdx
			continue
		}
		ch := line[i]
		if ch == '#' {
			out.WriteString(line[i:])
			return out.String(), pyQuoteNone
		}
		if ch == '"' || ch == '\'' {
			end := scanQuotedSpan(line, i, ch)
			out.WriteString(line[i:end])
			i = end
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String(), state
}

func pyTripleDelim(state pyQuoteState) string {
	if state == pyQuoteDouble {
		return `"""`
	}
	return `'''`
}

func matchPyTripleOpen(line string, idx int) (pyQuoteState, int) {
	if q, n := matchPyTripleDelimAt(line, idx); q != pyQuoteNone {
		return q, n
	}
	if idx > 0 && isPyIdentByte(line[idx-1]) {
		return pyQuoteNone, idx
	}
	if pLen := pyStringPrefixLen(line[idx:]); pLen > 0 {
		if q, n := matchPyTripleDelimAt(line, idx+pLen); q != pyQuoteNone {
			return q, n
		}
	}
	return pyQuoteNone, idx
}

func matchPyTripleDelimAt(line string, idx int) (pyQuoteState, int) {
	if idx >= len(line) {
		return pyQuoteNone, idx
	}
	rest := line[idx:]
	if strings.HasPrefix(rest, `"""`) {
		return pyQuoteDouble, idx + 3
	}
	if strings.HasPrefix(rest, `'''`) {
		return pyQuoteSingle, idx + 3
	}
	return pyQuoteNone, idx
}

func isPyIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func pyStringPrefixLen(rest string) int {
	if len(rest) >= 5 {
		p2 := strings.ToLower(rest[:2])
		if (p2 == "rb" || p2 == "br" || p2 == "rf" || p2 == "fr") &&
			(strings.HasPrefix(rest[2:], `"""`) || strings.HasPrefix(rest[2:], `'''`)) {
			return 2
		}
	}
	if len(rest) >= 4 {
		p1 := strings.ToLower(rest[:1])
		if (p1 == "r" || p1 == "u" || p1 == "b" || p1 == "f") &&
			(strings.HasPrefix(rest[1:], `"""`) || strings.HasPrefix(rest[1:], `'''`)) {
			return 1
		}
	}
	return 0
}

func findPyTripleClose(line string, idx int, state pyQuoteState) (int, bool) {
	delim := pyTripleDelim(state)
	for idx < len(line) {
		if line[idx] == '\\' && idx+1 < len(line) {
			idx += 2
			continue
		}
		if strings.HasPrefix(line[idx:], delim) {
			return idx + 3, true
		}
		idx++
	}
	return len(line), false
}

func scanQuotedSpan(line string, idx int, quote byte) int {
	i := idx + 1
	for i < len(line) {
		if quote != '`' && line[i] == '\\' && i+1 < len(line) {
			i += 2
			continue
		}
		if line[i] == quote {
			return i + 1
		}
		i++
	}
	return len(line)
}

func extractSingleLineCommentForLang(lang sourceLang, trimmed string) (string, bool) {
	if supportsSlashComments(lang) {
		if strings.HasPrefix(trimmed, "//") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "//")), true
		}
		if strings.HasPrefix(trimmed, "/*") {
			body := strings.TrimPrefix(trimmed, "/*")
			body = strings.TrimSuffix(body, "*/")
			body = strings.TrimPrefix(body, "*")
			return strings.TrimSpace(body), true
		}
		if strings.HasPrefix(trimmed, "* ") || trimmed == "*" {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "*")), true
		}
	}
	if supportsHashComments(lang) && strings.HasPrefix(trimmed, "#") {
		return strings.TrimSpace(strings.TrimPrefix(trimmed, "#")), true
	}
	return "", false
}

func findCommentOnLineForLang(lang sourceLang, line string) (text string, kind string, closed bool, trailingInline bool) {
	allowSlash := supportsSlashComments(lang)
	allowHash := supportsHashComments(lang)
	allowBacktick := supportsBacktickQuotes(lang)
	for i := 0; i < len(line); {
		ch := line[i]
		if ch == '"' || ch == '\'' || (allowBacktick && ch == '`') {
			i = scanQuotedSpan(line, i, ch)
			continue
		}
		isTrailing := strings.TrimSpace(line[:i]) != ""
		if allowSlash && strings.HasPrefix(line[i:], "//") {
			return strings.TrimSpace(line[i:]), "line", true, isTrailing
		}
		if allowSlash && strings.HasPrefix(line[i:], "/*") {
			commentText, isClosed := parseBlockCommentSpan(line, i)
			return commentText, "block", isClosed, isTrailing
		}
		if allowHash && ch == '#' {
			if i == 0 && strings.HasPrefix(line, "#!") {
				return "", "", false, false
			}
			return strings.TrimSpace(line[i:]), "line", true, isTrailing
		}
		i++
	}
	return "", "", false, false
}

func parseBlockCommentSpan(line string, start int) (string, bool) {
	if endRel := strings.Index(line[start+2:], "*/"); endRel >= 0 {
		end := start + 2 + endRel + 2
		return strings.TrimSpace(line[start:end]), true
	}
	return strings.TrimSpace(line[start:]), false
}

func stripStringsAndCommentsForLang(lang sourceLang, line string) string {
	var out strings.Builder
	allowSlash := supportsSlashComments(lang)
	allowHash := supportsHashComments(lang)
	allowBacktick := supportsBacktickQuotes(lang)
	for i := 0; i < len(line); {
		ch := line[i]
		if ch == '"' || ch == '\'' || (allowBacktick && ch == '`') {
			out.WriteString(`""`)
			i = scanQuotedSpan(line, i, ch)
			continue
		}
		if allowSlash && strings.HasPrefix(line[i:], "//") {
			break
		}
		if allowSlash && strings.HasPrefix(line[i:], "/*") {
			i = skipBlockCommentSpan(line, i+2)
			out.WriteByte(' ')
			continue
		}
		if allowHash && ch == '#' {
			break
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func skipBlockCommentSpan(line string, start int) int {
	if end := strings.Index(line[start:], "*/"); end >= 0 {
		return start + end + 2
	}
	return len(line)
}

func collectChangedDiffPaths(cfg DeslopConfig, diffs []FileDiff) []string {
	if len(cfg.Diffs) == 0 && strings.TrimSpace(cfg.RawDiff) == "" {
		return nil
	}
	changed := make([]string, 0, len(diffs))
	for _, fd := range diffs {
		if fd.Path != "" {
			changed = append(changed, fd.Path)
		}
	}
	return changed
}

type pyTripleToken struct {
	lineIdx    int
	kind       pyQuoteState
	prefixLen  int
	before     string
	afterEmpty bool
}

func inferHunkStartState(lang sourceLang, hunk []DiffLine) lexState {
	if lang == langPython {
		return lexState{pyQuote: inferPyHunkStartState(hunk)}
	}
	if supportsSlashComments(lang) && hasClosingBlockBeforeOpening(lang, hunk) {
		return lexState{inBlockComment: true}
	}
	return lexState{}
}

func hasClosingBlockBeforeOpening(lang sourceLang, hunk []DiffLine) bool {
	allowBacktick := supportsBacktickQuotes(lang)
	for _, dl := range hunk {
		if dl.Kind == DiffRemoved {
			continue
		}
		tok := findFirstBlockCommentToken(dl.Content, allowBacktick)
		if tok != 0 {
			return tok > 0
		}
	}
	return false
}

func findFirstBlockCommentToken(line string, allowBacktick bool) int {
	for i := 0; i < len(line); {
		ch := line[i]
		if ch == '"' || ch == '\'' || (allowBacktick && ch == '`') {
			if end, ok := findMatchedQuoteEnd(line, i, ch); ok {
				i = end
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(line[i:], "//") {
			return 0
		}
		if strings.HasPrefix(line[i:], "/*") {
			return -1
		}
		if strings.HasPrefix(line[i:], "*/") {
			return 1
		}
		i++
	}
	return 0
}

func inferPyHunkStartState(hunk []DiffLine) pyQuoteState {
	tokens := collectPyTripleTokens(hunk)
	if len(tokens) == 0 {
		return pyQuoteNone
	}
	first := tokens[0]
	count := 0
	for _, tok := range tokens {
		if tok.kind == first.kind {
			count++
		}
	}
	if count%2 == 0 || first.prefixLen > 0 || !first.afterEmpty {
		return pyQuoteNone
	}
	if prevNonBlankLineEndsWithColon(hunk, first.lineIdx) || endsWithPyExprOpener(first.before) {
		return pyQuoteNone
	}
	return first.kind
}

func collectPyTripleTokens(hunk []DiffLine) []pyTripleToken {
	var tokens []pyTripleToken
	for idx, dl := range hunk {
		if dl.Kind == DiffRemoved {
			continue
		}
		tokens = appendLinePyTripleTokens(idx, dl.Content, tokens)
	}
	return tokens
}

func appendLinePyTripleTokens(lineIdx int, line string, out []pyTripleToken) []pyTripleToken {
	for i := 0; i < len(line); {
		if kind, next := matchPyTripleOpen(line, i); kind != pyQuoteNone {
			pLen := (next - i) - 3
			out = append(out, pyTripleToken{
				lineIdx:    lineIdx,
				kind:       kind,
				prefixLen:  pLen,
				before:     line[:i],
				afterEmpty: isPyTrailingEmptyOrComment(line[next:]),
			})
			i = next
			continue
		}
		ch := line[i]
		if ch == '#' {
			break
		}
		if ch == '"' || ch == '\'' {
			if end, ok := findMatchedQuoteEnd(line, i, ch); ok {
				i = end
				continue
			}
		}
		i++
	}
	return out
}

func findMatchedQuoteEnd(line string, idx int, quote byte) (int, bool) {
	for i := idx + 1; i < len(line); i++ {
		if quote != '`' && line[i] == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if line[i] == quote {
			return i + 1, true
		}
	}
	return len(line), false
}

func isPyTrailingEmptyOrComment(rest string) bool {
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if ch == ' ' || ch == '\t' || ch == '\r' {
			continue
		}
		return ch == '#'
	}
	return true
}

func prevNonBlankLineEndsWithColon(hunk []DiffLine, lineIdx int) bool {
	for i := lineIdx - 1; i >= 0; i-- {
		if hunk[i].Kind == DiffRemoved {
			continue
		}
		codeOnly := strings.TrimSpace(stripStringsAndCommentsForLang(langPython, hunk[i].Content))
		if codeOnly == "" {
			continue
		}
		return strings.HasSuffix(codeOnly, ":")
	}
	return false
}

func endsWithPyExprOpener(before string) bool {
	trimmed := strings.TrimSpace(before)
	if trimmed == "" {
		return false
	}
	switch trimmed[len(trimmed)-1] {
	case '=', '(', '[', '{', ',', ':', '+':
		return true
	}
	for _, kw := range []string{"return", "yield", "raise", "assert"} {
		if strings.HasSuffix(trimmed, kw) {
			start := len(trimmed) - len(kw)
			if start == 0 || !isPyIdentByte(trimmed[start-1]) {
				return true
			}
		}
	}
	return false
}

func detectIndentUnitForDiff(lang sourceLang, fd FileDiff, lexLines []lineLexResult, lexMap *fileLexMap) int {
	hasTwoSpace := false
	hasFourSpace := false
	if lexMap != nil && len(lexMap.lines) > 0 {
		for _, lr := range lexMap.lines {
			classifyCodeIndent(lang, lr, &hasTwoSpace, &hasFourSpace)
		}
	} else {
		for _, lr := range lexLines {
			classifyCodeIndent(lang, lr, &hasTwoSpace, &hasFourSpace)
		}
	}
	if !hasTwoSpace && !hasFourSpace {
		return detectIndentUnit(fd)
	}
	if hasTwoSpace && !hasFourSpace {
		return 2
	}
	return 4
}

func classifyCodeIndent(lang sourceLang, lr lineLexResult, hasTwoSpace, hasFourSpace *bool) {
	if lr.inMultiline {
		return
	}
	trimmed := strings.TrimSpace(lr.codeContent)
	if trimmed == "" || strings.HasPrefix(lr.codeContent, "\t") {
		return
	}
	if _, isComment := extractSingleLineCommentForLang(lang, trimmed); isComment {
		return
	}
	spaces := countLeadingSpaces(lr.codeContent)
	if spaces == 2 || spaces == 6 || spaces == 10 {
		*hasTwoSpace = true
	} else if spaces >= 4 && spaces%4 == 0 {
		*hasFourSpace = true
	}
}
