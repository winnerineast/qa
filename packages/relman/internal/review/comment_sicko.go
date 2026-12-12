package review

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// CommentSickoConfig configures Layer 2 hostile comment and workaround auditing.
type CommentSickoConfig struct {
	RawDiff     string
	Diffs       []FileDiff
	RepoRoot    string
	RepoPaths   []string
	ExcludeDirs []string
}

type commentBlock struct {
	File         string
	StartLine    int
	EndLine      int
	RawText      string
	CleanText    string
	HasAddedLine bool
	IsDirective  bool
	NextCodeLine string
}

var (
	mustKillRules = []struct {
		lang  sourceLang
		label string
		re    *regexp.Regexp
	}{
		{langGo, "//nolint suppression", regexp.MustCompile(`(?i)//\s*nolint\b`)},
		{langJSTS, "eslint-disable suppression", regexp.MustCompile(`(?i)\beslint-disable(?:-next-line|-line|-file)?\b`)},
		{langJSTS, "TypeScript suppression (@ts-ignore)", regexp.MustCompile(`(?i)@ts-(?:ignore|expect-error|nocheck)\b`)},
		{langPython, "Python noqa suppression", regexp.MustCompile(`(?i)#\s*noqa\b`)},
		{langUnknown, "security suppression (nosec)", regexp.MustCompile(`(?i)\bnosec\b`)},
		{langUnknown, "IMPORTANT marker", regexp.MustCompile(`\bIMPORTANT\b|(?i)\bimportant\s*[:!]`)},
		{langUnknown, "do-not-remove warning", regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:remove|delete|touch|change)\b`)},
		{langUnknown, "deferred workaround marker (HACK/TODO/FIXME/XXX)", regexp.MustCompile(`\b(?:HACK|TODO|FIXME|XXX)\b|(?i)\b(?:hack|todo|fixme|xxx)\s*[:(\-]`)},
	}

	keepLicenseRe   = regexp.MustCompile(`(?i)\b(?:copyright|spdx-license-identifier|all rights reserved|licensed under|mit license|apache license|bsd license|mozilla public license)\b`)
	keepPlatformRe  = regexp.MustCompile(`(?i)\b(?:api|sdk|browser|chrome|chromium|firefox|safari|webkit|windows|linux|darwin|macos|posix|sqlite|postgres|mysql|redis|github|gitlab|ghes|ship-hats|aws|gcp|azure|http|tls|grpc|oauth|upstream|vendor|dependency|protocol|runtime|platform|driver|v8)\b`)
	keepReasonRe    = regexp.MustCompile(`(?i)\b(?:because|due to|since|requires|required by|limitation|quirk|bug in|fails when|drops|truncates|ignores|rate limit|orders|rejects|escapes|overflow|timeout|only supports|cannot|enforces|returns)\b`)
	keepDirectiveRe = regexp.MustCompile(`(?i)(?:prettier-ignore|//go:embed\b)`)
	keepURLRe       = regexp.MustCompile(`https?://[^\s\)\]>]+`)
	keepIssueHintRe = regexp.MustCompile(`(?i)(?:/issues/|/pull/|/merge_requests/|rfc-editor\.org|datatracker\.ietf\.org|ietf\.org|\brfc\s*\d+\b|jira|bugzilla|issue|ticket|bug)`)

	goExportedDeclRe = regexp.MustCompile(`^(?:func\s+(?:\([^)]+\)\s+)?[A-Z][A-Za-z0-9_]*|type\s+[A-Z][A-Za-z0-9_]*|const\s+[A-Z][A-Za-z0-9_]*|var\s+[A-Z][A-Za-z0-9_]*|package\s+[A-Za-z_][A-Za-z0-9_]*)`)
	tsExportedDeclRe = regexp.MustCompile(`^(?:export\s+(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|const|enum)\b|public\s+(?:static\s+)?(?:async\s+)?[A-Za-z_][A-Za-z0-9_]*)`)
	pyPublicDeclRe   = regexp.MustCompile(`^(?:class\s+[A-Za-z][A-Za-z0-9_]*|def\s+[A-Za-z][A-Za-z0-9_]*)\b`)
)

// RunCommentSicko executes Layer 2 comment auditing against the strict 5-item keep list
// and flags workaround markers and lint/security suppressions as MUST_KILL findings.
func RunCommentSicko(cfg CommentSickoConfig) (domain.ReviewLayerResult, error) {
	start := time.Now()
	diffs, err := resolveFileDiffs(cfg.Diffs, cfg.RawDiff, cfg.RepoRoot, cfg.RepoPaths, cfg.ExcludeDirs)
	if err != nil {
		return domain.ReviewLayerResult{}, err
	}
	hydrateDiffRawContents(diffs, cfg.RepoRoot)

	var findings []domain.ReviewFinding
	nextID := 1

	for _, fd := range diffs {
		if !shouldAuditSourcePath(fd.Path) {
			continue
		}
		lang := detectSourceLang(fd.Path)
		blocks := extractCommentBlocks(fd)
		for _, blk := range blocks {
			if !blk.HasAddedLine {
				continue
			}
			if matched, label := matchMustKillForLang(lang, blk.RawText); matched {
				findings = append(findings, newMustKillFinding(nextID, blk, label))
				nextID++
				continue
			}
			if keep, _ := matchesKeepList(blk); keep {
				continue
			}
			findings = append(findings, newKeepListFinding(nextID, blk))
			nextID++
		}
	}

	verdict := verdictFromFindings(findings, true)
	summary := fmt.Sprintf("comment-sicko audited %d file(s): %d comment violation(s)", len(diffs), len(findings))
	return domain.ReviewLayerResult{
		Layer:      domain.LayerCommentSicko,
		Verdict:    verdict,
		Findings:   findings,
		Summary:    summary,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func newMustKillFinding(id int, blk commentBlock, label string) domain.ReviewFinding {
	return domain.ReviewFinding{
		ID:       fmt.Sprintf("SICKO-%03d", id),
		Layer:    domain.LayerCommentSicko,
		Axis:     "MUST_KILL",
		Severity: "high",
		File:     blk.File,
		Line:     blk.StartLine,
		Summary:  fmt.Sprintf("MUST_KILL: %s", label),
		Evidence: blk.RawText,
		Proven:   true,
		Options: []string{
			"A) Remove the suppression/workaround and fix the underlying type, security, or lint violation (Recommended)",
			"B) Encode the claimed constraint structurally via explicit types, unit tests, or custom static checks",
			"C) If an external dependency forces the behavior, document the upstream issue URL and concrete causal reason",
		},
	}
}

func newKeepListFinding(id int, blk commentBlock) domain.ReviewFinding {
	sev := "low"
	summary := "unnecessary comment fails strict 5-item keep list"
	if strings.Count(blk.RawText, "\n") >= 2 {
		sev = "medium"
		summary = "long justification comment not on 5-item keep list; likely hides a refactorable workaround"
	}
	return domain.ReviewFinding{
		ID:       fmt.Sprintf("SICKO-%03d", id),
		Layer:    domain.LayerCommentSicko,
		Severity: sev,
		File:     blk.File,
		Line:     blk.StartLine,
		Summary:  summary,
		Evidence: blk.RawText,
		Proven:   true,
		Options: []string{
			"A) Delete the comment and make the code self-explanatory via clear symbol naming (Recommended)",
			"B) Convert into a public API doc comment directly above an exported declaration",
			"C) Add a concrete external platform/API causal explanation or RFC/issue URL if genuinely unexpressible in code",
		},
	}
}

type commentAccumulator struct {
	filePath       string
	lang           sourceLang
	blocks         []commentBlock
	active         *commentBlock
	inBlockComment bool
}

func (a *commentAccumulator) flush(nextCode string) {
	if a.active == nil {
		return
	}
	a.active.NextCodeLine = strings.TrimSpace(nextCode)
	a.blocks = append(a.blocks, *a.active)
	a.active = nil
}

func (a *commentAccumulator) feedBlockContinuation(dl DiffLine) {
	endIdx := strings.Index(dl.Content, "*/")
	rawPart := strings.TrimSpace(dl.Content)
	if endIdx >= 0 {
		rawPart = strings.TrimSpace(dl.Content[:endIdx+2])
		a.inBlockComment = false
	}
	if a.active == nil {
		return
	}
	a.active.EndLine = dl.LineNum
	a.active.RawText += "\n" + rawPart
	a.active.CleanText += " " + cleanCommentFragment(rawPart)
	if dl.Kind == DiffAdded {
		a.active.HasAddedLine = true
	}
	if !a.inBlockComment {
		if trailing := strings.TrimSpace(dl.Content[endIdx+2:]); trailing != "" {
			a.flush(trailing)
		}
	}
}

func (a *commentAccumulator) feedNewComment(dl DiffLine, cText, cKind string, closed, trailingInline bool) {
	isDirective := isCommentDirectiveForLang(a.lang, cText)
	hasMustKill, _ := matchMustKillForLang(a.lang, cText)
	if trailingInline {
		a.flush("")
		blk := newSingleCommentBlock(a.filePath, dl, cText, isDirective)
		if cKind == "block" && !closed {
			a.inBlockComment = true
			a.active = &blk
			return
		}
		a.blocks = append(a.blocks, blk)
		return
	}
	if cKind == "block" {
		a.flush("")
		blk := newSingleCommentBlock(a.filePath, dl, cText, isDirective)
		a.active = &blk
		a.inBlockComment = !closed
		return
	}
	if isDirective {
		a.flush("")
		a.blocks = append(a.blocks, newSingleCommentBlock(a.filePath, dl, cText, true))
		return
	}
	if !hasMustKill && a.active != nil && !a.active.IsDirective && a.active.EndLine == dl.LineNum-1 {
		a.active.EndLine = dl.LineNum
		a.active.RawText += "\n" + cText
		a.active.CleanText += " " + cleanCommentFragment(cText)
		if dl.Kind == DiffAdded {
			a.active.HasAddedLine = true
		}
		return
	}
	a.flush("")
	blk := newSingleCommentBlock(a.filePath, dl, cText, false)
	a.active = &blk
}

func newSingleCommentBlock(file string, dl DiffLine, cText string, isDirective bool) commentBlock {
	return commentBlock{
		File:         file,
		StartLine:    dl.LineNum,
		EndLine:      dl.LineNum,
		RawText:      cText,
		CleanText:    cleanCommentFragment(cText),
		HasAddedLine: dl.Kind == DiffAdded,
		IsDirective:  isDirective,
	}
}

func extractCommentBlocks(fd FileDiff) []commentBlock {
	lang := detectSourceLang(fd.Path)
	allowSlash := supportsSlashComments(lang)
	lexLines, _ := buildDiffLexLines(lang, fd)
	lines := fd.AllLines
	if len(lines) == 0 {
		lines = fd.AddedLines
	}

	acc := &commentAccumulator{filePath: fd.Path, lang: lang}
	for i, dl := range lines {
		if dl.Kind == DiffRemoved {
			continue
		}
		lr := lexLines[i]
		content := lr.commentContent
		if acc.inBlockComment && allowSlash {
			acc.feedBlockContinuation(dl)
			continue
		}
		if lr.inMultiline && strings.TrimSpace(content) == "" {
			acc.flush("")
			continue
		}
		trimmed := strings.TrimSpace(content)
		if trimmed == "" {
			acc.flush("")
			continue
		}
		if cText, cKind, closed, trailingInline := findCommentOnLineForLang(lang, content); cKind != "" {
			cleanedDL := dl
			cleanedDL.Content = content
			acc.feedNewComment(cleanedDL, cText, cKind, closed, trailingInline)
			continue
		}
		acc.flush(trimmed)
	}

	acc.flush("")
	return acc.blocks
}

func findCommentOnLine(line string) (text string, kind string, closed bool, trailingInline bool) {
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
			continue
		}
		if !inDouble && !inBacktick && ch == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inDouble && !inSingle && ch == '`' {
			inBacktick = !inBacktick
			continue
		}
		if inDouble || inSingle || inBacktick {
			continue
		}

		isTrailing := strings.TrimSpace(line[:i]) != ""
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			return strings.TrimSpace(line[i:]), "line", true, isTrailing
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			endRel := strings.Index(line[i+2:], "*/")
			if endRel >= 0 {
				end := i + 2 + endRel + 2
				return strings.TrimSpace(line[i:end]), "block", true, isTrailing
			}
			return strings.TrimSpace(line[i:]), "block", false, isTrailing
		}
		if ch == '#' {
			if i == 0 && strings.HasPrefix(line, "#!") {
				return "", "", false, false
			}
			return strings.TrimSpace(line[i:]), "line", true, isTrailing
		}
	}
	return "", "", false, false
}

func cleanCommentFragment(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "/*")
	s = strings.TrimSuffix(s, "*/")
	s = strings.TrimPrefix(s, "//")
	s = strings.TrimPrefix(s, "#")
	s = strings.TrimPrefix(s, "*")
	return strings.TrimSpace(s)
}

func isCommentDirectiveForLang(lang sourceLang, raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(lower, "nosec") && mustKillRules[4].re.MatchString(raw) {
		return true
	}
	switch lang {
	case langGo:
		return strings.HasPrefix(lower, "//go:") || mustKillRules[0].re.MatchString(raw)
	case langJSTS:
		return strings.Contains(lower, "prettier-ignore") ||
			mustKillRules[1].re.MatchString(raw) ||
			mustKillRules[2].re.MatchString(raw)
	case langPython:
		return mustKillRules[3].re.MatchString(raw)
	default:
		return strings.HasPrefix(lower, "//go:") ||
			strings.Contains(lower, "prettier-ignore") ||
			mustKillRules[0].re.MatchString(raw) ||
			mustKillRules[1].re.MatchString(raw) ||
			mustKillRules[2].re.MatchString(raw) ||
			mustKillRules[3].re.MatchString(raw)
	}
}

func matchMustKillForLang(lang sourceLang, rawText string) (bool, string) {
	for _, rule := range mustKillRules {
		if rule.lang != langUnknown && lang != langUnknown && rule.lang != lang {
			continue
		}
		if rule.re.MatchString(rawText) {
			return true, rule.label
		}
	}
	return false, ""
}

func matchesKeepList(blk commentBlock) (bool, string) {
	text := blk.CleanText
	raw := blk.RawText

	if keepDirectiveRe.MatchString(raw) {
		return true, "directive (prettier-ignore / //go:embed)"
	}
	if keepLicenseRe.MatchString(text) {
		return true, "license/copyright"
	}
	if hasIssueOrRFCURL(raw) {
		return true, "issue/RFC URL"
	}
	if keepPlatformRe.MatchString(text) && keepReasonRe.MatchString(text) {
		return true, "external platform/API constraint with concrete reason"
	}
	if isPublicAPIDocComment(blk) {
		return true, "public API doc comment"
	}
	return false, ""
}

func hasIssueOrRFCURL(raw string) bool {
	urls := keepURLRe.FindAllString(raw, -1)
	if len(urls) == 0 {
		return false
	}
	if keepIssueHintRe.MatchString(raw) {
		return true
	}
	return false
}

func isPublicAPIDocComment(blk commentBlock) bool {
	next := strings.TrimSpace(blk.NextCodeLine)
	if next == "" {
		return false
	}
	return goExportedDeclRe.MatchString(next) ||
		tsExportedDeclRe.MatchString(next) ||
		pyPublicDeclRe.MatchString(next)
}
