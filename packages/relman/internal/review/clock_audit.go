package review

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type clockPattern struct {
	name      string
	re        *regexp.Regexp
	secondArg bool
}

var (
	goClockPatterns = []clockPattern{
		{name: "time.Sleep", re: regexp.MustCompile(`\btime\.Sleep\s*\(`)},
		{name: "time.Tick", re: regexp.MustCompile(`\btime\.Tick\s*\(`)},
		{name: "time.NewTicker", re: regexp.MustCompile(`\btime\.NewTicker\s*\(`)},
		{name: "time.AfterFunc", re: regexp.MustCompile(`\btime\.AfterFunc\s*\(`)},
		{name: "time.Now", re: regexp.MustCompile(`\btime\.Now\s*\(`)},
		{name: "time.Since", re: regexp.MustCompile(`\btime\.Since\s*\(`)},
		{name: "time.Until", re: regexp.MustCompile(`\btime\.Until\s*\(`)},
	}

	pyClockPatterns = []clockPattern{
		{name: "time.sleep", re: regexp.MustCompile(`\btime\.sleep\s*\(`)},
		{name: "asyncio.sleep", re: regexp.MustCompile(`\basyncio\.sleep\s*\(`)},
		{name: "time.time", re: regexp.MustCompile(`\btime\.time\s*\(`)},
		{name: "time.time_ns", re: regexp.MustCompile(`\btime\.time_ns\s*\(`)},
		{name: "time.monotonic", re: regexp.MustCompile(`\btime\.monotonic\s*\(`)},
		{name: "time.monotonic_ns", re: regexp.MustCompile(`\btime\.monotonic_ns\s*\(`)},
		{name: "time.perf_counter", re: regexp.MustCompile(`\btime\.perf_counter\s*\(`)},
		{name: "time.perf_counter_ns", re: regexp.MustCompile(`\btime\.perf_counter_ns\s*\(`)},
		{name: "datetime.now", re: regexp.MustCompile(`\bdatetime\.now\s*\(`)},
		{name: "datetime.utcnow", re: regexp.MustCompile(`\bdatetime\.utcnow\s*\(`)},
		{name: "datetime.today", re: regexp.MustCompile(`\bdatetime\.today\s*\(`)},
		{name: "date.today", re: regexp.MustCompile(`\bdate\.today\s*\(`)},
	}

	tsClockPatterns = []clockPattern{
		{name: "setTimeout", re: regexp.MustCompile(`\bsetTimeout\s*\(`), secondArg: true},
		{name: "setInterval", re: regexp.MustCompile(`\bsetInterval\s*\(`), secondArg: true},
		{name: "Date.now", re: regexp.MustCompile(`\bDate\.now\s*\(`)},
		{name: "performance.now", re: regexp.MustCompile(`\bperformance\.now\s*\(`)},
	}

	rustClockPatterns = []clockPattern{
		{name: "thread::sleep", re: regexp.MustCompile(`\bthread::sleep\s*\(`)},
		{name: "sleep_ms", re: regexp.MustCompile(`\bsleep_ms\s*\(`)},
		{name: "park_timeout", re: regexp.MustCompile(`\bpark_timeout\s*\(`)},
		{name: "Instant::now", re: regexp.MustCompile(`\bInstant::now\s*\(`)},
		{name: "SystemTime::now", re: regexp.MustCompile(`\bSystemTime::now\s*\(`)},
		{name: "tokio::time::sleep", re: regexp.MustCompile(`\btokio::time::sleep\s*\(`)},
		{name: "tokio::time::sleep_until", re: regexp.MustCompile(`\btokio::time::sleep_until\s*\(`)},
		{name: "tokio::time::interval", re: regexp.MustCompile(`\btokio::time::interval\s*\(`)},
		{name: "Utc::now", re: regexp.MustCompile(`\bUtc::now\s*\(`)},
		{name: "Local::now", re: regexp.MustCompile(`\bLocal::now\s*\(`)},
	}

	rustFnStartRe = regexp.MustCompile(`^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*`)
)

func evaluateTimeInTest(diffs []FileDiff) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	for _, fd := range diffs {
		lang := detectSourceLang(fd.Path)
		patterns := clockPatternsForLang(lang)
		if len(patterns) == 0 || isBenchmarkPath(fd.Path) {
			continue
		}
		if !isTimeTestFile(fd, lang) {
			continue
		}
		out = append(out, scanFileClockUses(fd, lang, patterns)...)
	}
	return out
}

func scanFileClockUses(fd FileDiff, lang sourceLang, patterns []clockPattern) []domain.ReviewFinding {
	lexLines, _ := buildDiffLexLines(lang, fd)
	lineSource := fd.AllLines
	if len(lineSource) == 0 {
		lineSource = fd.AddedLines
	}
	if len(lineSource) == 0 {
		return nil
	}

	fileFaked := hasFileLevelFakeClock(lang, lineSource, lexLines)
	inBenchmark := false
	inRustTest := isPathInTestsDir(fd.Path)
	pendingRustPaused := false
	rustFnPaused := false
	var out []domain.ReviewFinding
	callCounts := make(map[string]int)

	for i, dl := range lineSource {
		if dl.Kind == DiffRemoved {
			continue
		}
		code := lexLines[i].codeContent
		if lang == langPython {
			code = stripPythonCommentAndStrings(code)
		}
		trimmed := strings.TrimSpace(code)
		rawTrimmed := strings.TrimSpace(dl.Content)

		if lang == langGo {
			if m := goFuncStartRe.FindStringSubmatch(trimmed); len(m) >= 2 {
				inBenchmark = strings.HasPrefix(m[1], "Benchmark")
			}
		}
		if lang == langRust {
			updateRustClockState(trimmed, rawTrimmed, &inRustTest, &pendingRustPaused, &rustFnPaused, &inBenchmark)
		}

		if dl.Kind != DiffAdded || inBenchmark || fileFaked || rustFnPaused || trimmed == "" {
			continue
		}
		if lang == langRust && !inRustTest {
			continue
		}
		if finding, patName, ok := matchLineClockFinding(fd.Path, dl, code, patterns); ok {
			callCounts[patName]++
			out = append(out, finding)
		}
	}
	if len(out) > 0 {
		pic := RenderClockCallsPicture(filepath.ToSlash(fd.Path), sortCountedLabels(callCounts))
		for i := range out {
			out[i].Picture = pic
		}
	}
	return out
}

func updateRustClockState(trimmed, rawTrimmed string, inRustTest, pendingPaused, fnPaused, inBenchmark *bool) {
	if strings.Contains(rawTrimmed, "#[cfg(test)]") || strings.Contains(rawTrimmed, "#[test]") || strings.Contains(rawTrimmed, "#[tokio::test") {
		*inRustTest = true
	}
	if strings.Contains(rawTrimmed, "start_paused") && strings.Contains(rawTrimmed, "true") {
		*pendingPaused = true
	}
	if rustFnStartRe.MatchString(trimmed) {
		*fnPaused = *pendingPaused
		*pendingPaused = false
		*inBenchmark = false
	}
	if strings.Contains(rawTrimmed, "#[bench]") {
		*inBenchmark = true
	}
}

func matchLineClockFinding(path string, dl DiffLine, code string, patterns []clockPattern) (domain.ReviewFinding, string, bool) {
	for _, pat := range patterns {
		loc := pat.re.FindStringIndex(code)
		if loc == nil || isZeroSleepInvocation(code[loc[0]:], pat.secondArg) {
			continue
		}
		return domain.ReviewFinding{
			Axis:     AxisStandards,
			Key:      fmt.Sprintf("time-in-test:%s:%s", filepath.ToSlash(path), pat.name),
			Severity: "medium",
			File:     path,
			Line:     dl.LineNum,
			Summary:  fmt.Sprintf("standards/test: time-in-test uses real clock/sleep %q in test code", pat.name),
			Evidence: strings.TrimSpace(dl.Content),
			Options: []string{
				"A) Synchronize on an explicit channel, condition, WaitGroup, or injected fake clock interface (Recommended)",
				"B) Use Go testing/synctest, Python freezegun, TS vi.useFakeTimers, or Rust tokio::time::pause",
				"C) Replace wall-clock deadline assertions with deterministic state/event waits",
			},
		}, pat.name, true
	}
	return domain.ReviewFinding{}, "", false
}

func clockPatternsForLang(lang sourceLang) []clockPattern {
	switch lang {
	case langGo:
		return goClockPatterns
	case langPython:
		return pyClockPatterns
	case langJSTS:
		return tsClockPatterns
	case langRust:
		return rustClockPatterns
	default:
		return nil
	}
}

func isBenchmarkPath(path string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(lower, "_bench") || strings.Contains(lower, "/benches/") || strings.HasPrefix(lower, "benches/")
}

func isPathInTestsDir(path string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))
	return strings.HasPrefix(lower, "tests/") || strings.Contains(lower, "/tests/") ||
		strings.HasPrefix(lower, "__tests__/") || strings.Contains(lower, "/__tests__/")
}

func isTimeTestFile(fd FileDiff, lang sourceLang) bool {
	if isTestPath(fd.Path) || isPathInTestsDir(fd.Path) {
		return true
	}
	if lang != langRust {
		return false
	}
	for _, dl := range fd.AllLines {
		if strings.Contains(dl.Content, "#[cfg(test)]") || strings.Contains(dl.Content, "#[test]") || strings.Contains(dl.Content, "#[tokio::test") {
			return true
		}
	}
	for _, dl := range fd.AddedLines {
		if strings.Contains(dl.Content, "#[cfg(test)]") || strings.Contains(dl.Content, "#[test]") || strings.Contains(dl.Content, "#[tokio::test") {
			return true
		}
	}
	return false
}

func hasFileLevelFakeClock(lang sourceLang, lines []DiffLine, lex []lineLexResult) bool {
	for i, dl := range lines {
		if dl.Kind == DiffRemoved {
			continue
		}
		code := lex[i].codeContent
		raw := dl.Content
		switch lang {
		case langGo:
			if strings.Contains(code, "synctest.Test") || strings.Contains(code, "synctest.Run") || strings.Contains(raw, "\"testing/synctest\"") {
				return true
			}
		case langPython:
			if strings.Contains(code, "freeze_time") || strings.Contains(code, "freezegun") || strings.Contains(code, "time_machine.travel") {
				return true
			}
		case langJSTS:
			if strings.Contains(code, "useFakeTimers") || strings.Contains(raw, "fake-timers") {
				return true
			}
		case langRust:
			if strings.Contains(code, "tokio::time::pause") || strings.Contains(code, "tokio::time::advance") {
				return true
			}
		}
	}
	return false
}

func isZeroSleepInvocation(callTail string, checkSecondArg bool) bool {
	openIdx := strings.IndexByte(callTail, '(')
	if openIdx < 0 {
		return false
	}
	depth := 0
	endIdx := -1
	var commaParts []string
	partStart := openIdx + 1
	for i := openIdx; i < len(callTail); i++ {
		switch callTail[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				commaParts = append(commaParts, callTail[partStart:i])
				endIdx = i
			}
		case ',':
			if depth == 1 {
				commaParts = append(commaParts, callTail[partStart:i])
				partStart = i + 1
			}
		}
		if endIdx >= 0 {
			break
		}
	}
	if endIdx < 0 || len(commaParts) == 0 {
		return false
	}
	argIdx := 0
	if checkSecondArg {
		if len(commaParts) < 2 {
			return false
		}
		argIdx = 1
	}
	arg := strings.TrimSpace(commaParts[argIdx])
	switch arg {
	case "0", "0.0", "Duration::ZERO", "Duration::from_secs(0)", "Duration::from_millis(0)", "Duration::from_nanos(0)":
		return true
	}
	if strings.HasPrefix(arg, "0*") || strings.HasPrefix(arg, "0 *") {
		return true
	}
	return false
}

func stripPythonCommentAndStrings(line string) string {
	var b strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if ch == '#' {
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
}
