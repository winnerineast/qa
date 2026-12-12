package review

import (
	"path/filepath"
	"regexp"
	"strings"
)

var uiSlopExtensions = map[string]bool{
	".tsx":    true,
	".jsx":    true,
	".vue":    true,
	".svelte": true,
	".html":   true,
	".htm":    true,
	".css":    true,
	".scss":   true,
}

var (
	uiEyebrowNumRe   = regexp.MustCompile(`\b0[0-9]\s*//\s*[A-Z][A-Z0-9 _-]{2,}`)
	uiEyebrowTagRe   = regexp.MustCompile("(?:>|[\"'`])\\s*//\\s*[A-Z][A-Z0-9 _-]{2,}(?:\\s*-\\s*[A-Z0-9 _-]+)?\\s*(?:<|[\"'`])")
	uiContextLeakRe  = regexp.MustCompile(`(?i)\b(?:(?:built|made|powered|crafted)\s+with\s+(?:react(?:\s+hooks)?|next\.?js|vue|svelte|tailwind(?:\s+css)?|typescript|claude|gpt|llm|ai)|100%\s+(?:client-side|browser[- ]local|local\s+in[- ]browser)|powered\s+by\s+(?:react\s+hooks|tailwind\s+css|webassembly|local\s+llm))\b`)
	uiPulseClassRe   = regexp.MustCompile(`(?i)\b(?:animate-pulse|animate-ping|pulse-dot|status-dot)\b`)
	uiLiveBadgeTxtRe = regexp.MustCompile(`(?i)\b(?:LIVE|VERIFIED|ONLINE|SYSTEM\s+OPERATIONAL|REAL-TIME)\b`)
	uiInteractiveRe  = regexp.MustCompile(`(?i)<(?:button|h[1-4]|a(?:\s|>)|label|nav)\b`)
	uiPurpleGradTwRe = regexp.MustCompile(`from-(?:purple|violet|indigo|fuchsia)-\d+\b.*\bto-`)
	uiPurpleGradCsRe = regexp.MustCompile(`(?i)linear-gradient\([^)]*(?:purple|violet|indigo|fuchsia|#[789a-f][0-9a-f]{2}[0-9a-f]{3}|rgb\(\s*1[0-5]\d)`)
	uiGlowEffectRe   = regexp.MustCompile(`(?i)(?:backdrop-blur|backdrop-filter\s*:\s*blur|shadow-(?:purple|violet|indigo|fuchsia)|box-shadow\s*:[^;]*(?:rgba?\(\s*(?:1[0-6]\d|9\d)\s*,|#(?:8b5cf6|a855f7|6366f1|d946ef)))`)
	uiCardTopTwRe    = regexp.MustCompile(`\bborder-t-[24]\b.*\bborder-t-(?:purple|violet|indigo|blue|cyan|pink|emerald|amber|rose)-\d+`)
	uiCardTopTwAltRe = regexp.MustCompile(`\bborder-t-(?:purple|violet|indigo|blue|cyan|pink|emerald|amber|rose)-\d+.*\bborder-t-[24]\b`)
	uiCardTopCssRe   = regexp.MustCompile(`(?i)border-top\s*:\s*(?:[2-9]|\d{2,})px\s+solid\b`)
	uiCardHintRe     = regexp.MustCompile(`(?i)(?:\brounded-|\.[a-z0-9_-]*card[a-z0-9_-]*\b|class(Name)?\s*=\s*["'][^"']*card)`)
	uiHypeCopyRe     = regexp.MustCompile(`(?i)\b(?:unleash\s+the\s+power\s+of|supercharge\s+your\s+workflow|elevate\s+your\s+experience|reimagine\s+the\s+future\s+of|next-generation\s+ai-powered|seamlessly\s+empower|unlock\s+your\s+full\s+potential)\b`)
)

type uiAddedWindow struct {
	lines []DiffLine
}

func (w *uiAddedWindow) push(dl DiffLine, maxLines int) {
	w.lines = append(w.lines, dl)
	if len(w.lines) > maxLines {
		w.lines = w.lines[len(w.lines)-maxLines:]
	}
}

func (w *uiAddedWindow) anyMatch(re *regexp.Regexp, maxLineSpan int, currentLine int) bool {
	for _, prev := range w.lines {
		if currentLine-prev.LineNum > maxLineSpan {
			continue
		}
		if re.MatchString(prev.Content) {
			return true
		}
	}
	return false
}

func shouldAuditUISlopPath(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false
	}
	norm := filepath.ToSlash(strings.ToLower(trimmed))
	if strings.Contains(norm, "_test.") ||
		strings.Contains(norm, ".test.") ||
		strings.Contains(norm, ".spec.") ||
		strings.Contains(norm, "/testdata/") ||
		strings.Contains(norm, "/fixtures/") ||
		strings.HasPrefix(norm, "testdata/") ||
		strings.HasPrefix(norm, "fixtures/") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(norm))
	return uiSlopExtensions[ext]
}

func isPureUIComment(trimmed string) bool {
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "*/") ||
		strings.HasPrefix(trimmed, "<!--")
}

func containsUISlopEmoji(s string) bool {
	for _, r := range s {
		if (r >= 0x1F300 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF) {
			return true
		}
	}
	return false
}

func matchesPurpleGradient(line string) bool {
	return uiPurpleGradTwRe.MatchString(line) || uiPurpleGradCsRe.MatchString(line)
}

func scanFileUIDeslop(fd FileDiff, emit func(severity, file string, line int, summary, evidence string)) {
	lineSource := fd.AllLines
	if len(lineSource) == 0 {
		lineSource = fd.AddedLines
	}

	var recent uiAddedWindow
	lastLiveBadgeLine := -10
	lastGlowLine := -10

	for _, dl := range lineSource {
		if dl.Kind != DiffAdded {
			continue
		}
		trimmed := strings.TrimSpace(dl.Content)
		if trimmed == "" || isPureUIComment(trimmed) {
			continue
		}
		recent.push(dl, 5)

		if uiEyebrowNumRe.MatchString(trimmed) || uiEyebrowTagRe.MatchString(trimmed) {
			emit("low", fd.Path, dl.LineNum,
				"UI slop (eyebrow-label): remove monospace numbered/slashed eyebrow prefix and use plain section heading",
				trimmed)
		}

		if uiContextLeakRe.MatchString(trimmed) {
			emit("medium", fd.Path, dl.LineNum,
				"UI slop (context-leakage): remove internal stack or prompt-constraint phrasing from user-facing copy",
				trimmed)
		}

		if dl.LineNum-lastLiveBadgeLine > 3 &&
			((uiPulseClassRe.MatchString(trimmed) && recent.anyMatch(uiLiveBadgeTxtRe, 2, dl.LineNum)) ||
				(uiLiveBadgeTxtRe.MatchString(trimmed) && recent.anyMatch(uiPulseClassRe, 2, dl.LineNum))) {
			emit("low", fd.Path, dl.LineNum,
				"UI slop (decorative-live-badge): remove pulsing animation on static status badges",
				trimmed)
			lastLiveBadgeLine = dl.LineNum
		}

		if uiInteractiveRe.MatchString(trimmed) && containsUISlopEmoji(trimmed) {
			emit("low", fd.Path, dl.LineNum,
				"UI slop (emoji-as-icon): replace decorative emoji inside UI controls/headings with monochrome outline icons",
				trimmed)
		}

		if dl.LineNum-lastGlowLine > 5 {
			hasGrad := matchesPurpleGradient(trimmed)
			hasGlow := uiGlowEffectRe.MatchString(trimmed)
			if (hasGrad && recent.anyMatch(uiGlowEffectRe, 4, dl.LineNum)) ||
				(hasGlow && (recent.anyMatch(uiPurpleGradTwRe, 4, dl.LineNum) || recent.anyMatch(uiPurpleGradCsRe, 4, dl.LineNum))) {
				emit("low", fd.Path, dl.LineNum,
					"UI slop (purple-glow-slop): avoid default purple/indigo gradient paired with blur/neon glow",
					trimmed)
				lastGlowLine = dl.LineNum
			}
		}

		if ((uiCardTopTwRe.MatchString(trimmed) || uiCardTopTwAltRe.MatchString(trimmed)) && recent.anyMatch(uiCardHintRe, 2, dl.LineNum)) ||
			(uiCardTopCssRe.MatchString(trimmed) && recent.anyMatch(uiCardHintRe, 4, dl.LineNum)) {
			emit("low", fd.Path, dl.LineNum,
				"UI slop (card-top-accent-bar): avoid colored top-border fingernail bars on rounded cards",
				trimmed)
		}

		if uiHypeCopyRe.MatchString(trimmed) {
			emit("low", fd.Path, dl.LineNum,
				"UI slop (hype-copy): replace generic AI/startup buzzword slogans with concrete user-facing copy",
				trimmed)
		}
	}
}
