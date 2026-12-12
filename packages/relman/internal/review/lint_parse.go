package review

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

var (
	fileLineColMsgRe = regexp.MustCompile(`^([^:\r\n]+):(\d+):(?:\d+:)?\s*(.+)$`)
	pyCompileErrRe   = regexp.MustCompile(`(?i)File\s+"([^"]+)",\s+line\s+(\d+)`)
	eslintFileHdrRe  = regexp.MustCompile(`^([^\s].*\.(?:[jt]sx?|mjs|cjs))$`)
	eslintCompactRe  = regexp.MustCompile(`^(.*?):\s+line\s+(\d+),\s+col\s+\d+,\s+(Error|Warning)\s+-\s+(.+)$`)
)

func parseLintFindings(tool, cmdStr, absRoot string, excludeDirs []string, output string) []domain.ReviewFinding {
	wf := newWalkFilter(absRoot, excludeDirs)
	if tool == "deslop-please" {
		return parseDeslopPleaseJSON(cmdStr, absRoot, &wf, output)
	}
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var out []domain.ReviewFinding
	var pendingPyFile string
	var pendingPyLine int

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "# ") {
			continue
		}

		if tool == "py-compile" {
			if m := pyCompileErrRe.FindStringSubmatch(trimmed); m != nil {
				pendingPyFile = normalizeLintFilePath(absRoot, m[1])
				if parsedLine, convErr := strconv.Atoi(m[2]); convErr == nil {
					pendingPyLine = parsedLine
				}
				continue
			}
			if pendingPyFile != "" && (strings.Contains(trimmed, "Error:") || strings.Contains(trimmed, "SyntaxError")) {
				if !wf.shouldSkipFilePath(pendingPyFile) {
					out = append(out, newLintFinding(tool, "high", pendingPyFile, pendingPyLine, trimmed, cmdStr, output))
				}
				pendingPyFile = ""
				pendingPyLine = 0
				continue
			}
		}

		if m := eslintCompactRe.FindStringSubmatch(trimmed); m != nil {
			fPath := normalizeLintFilePath(absRoot, m[1])
			var ln int
			if parsedLine, convErr := strconv.Atoi(m[2]); convErr == nil {
				ln = parsedLine
			}
			sev := "medium"
			if strings.EqualFold(m[3], "Error") {
				sev = "high"
			}
			if !wf.shouldSkipFilePath(fPath) {
				out = append(out, newLintFinding(tool, sev, fPath, ln, strings.TrimSpace(m[4]), cmdStr, output))
			}
			continue
		}

		if m := fileLineColMsgRe.FindStringSubmatch(trimmed); m != nil {
			rawFile := strings.TrimSpace(m[1])
			if strings.EqualFold(rawFile, "http") || strings.EqualFold(rawFile, "https") {
				continue
			}
			fPath := normalizeLintFilePath(absRoot, rawFile)
			ln, _ := strconv.Atoi(m[2])
			msg := strings.TrimSpace(m[3])
			if msg == "" || wf.shouldSkipFilePath(fPath) {
				continue
			}
			sev := classifyLintSeverity(tool, msg)
			out = append(out, newLintFinding(tool, sev, fPath, ln, msg, cmdStr, output))
		}
	}

	return out
}

func newLintFinding(tool, severity, file string, line int, summary, cmdStr, fullOutput string) domain.ReviewFinding {
	return domain.ReviewFinding{
		Layer:        domain.LayerDeslop,
		Axis:         "static-lint:" + tool,
		Severity:     severity,
		File:         file,
		Line:         line,
		Summary:      fmt.Sprintf("[%s] %s", tool, summary),
		Evidence:     fmt.Sprintf("%s:%d via %s", file, line, tool),
		ReproCommand: cmdStr,
		ReproOutput:  truncateOutput(strings.TrimSpace(fullOutput), 1024),
		Proven:       true,
		Confidence:   ConfidenceCodeScriptFailed,
	}
}

func classifyLintSeverity(tool, msg string) string {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "warning") || strings.Contains(lower, "note:") {
		return "medium"
	}
	if tool == "mypy" && strings.HasPrefix(lower, "note:") {
		return "medium"
	}
	return "high"
}

func normalizeLintFilePath(absRoot, rawPath string) string {
	cleaned := strings.TrimSpace(rawPath)
	if cleaned == "" {
		return ""
	}
	if absRoot != "" && filepath.IsAbs(cleaned) {
		if rel, err := filepath.Rel(absRoot, cleaned); err == nil && !strings.HasPrefix(rel, "..") {
			cleaned = rel
		}
	}
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(cleaned)), "./")
}

type deslopPleaseJSONReport struct {
	OK          bool                     `json:"ok"`
	Count       int                      `json:"count"`
	Diagnostics []deslopPleaseDiagnostic `json:"diagnostics"`
}

type deslopPleaseDiagnostic struct {
	Lint    string   `json:"lint"`
	Key     string   `json:"key"`
	Message string   `json:"message"`
	Notes   []string `json:"notes"`
	File    string   `json:"file"`
	Line    int      `json:"line"`
}

func parseDeslopPleaseJSON(cmdStr, absRoot string, wf *walkFilter, output string) []domain.ReviewFinding {
	start := strings.IndexByte(output, '{')
	end := strings.LastIndexByte(output, '}')
	if start < 0 || end <= start {
		return nil
	}
	var report deslopPleaseJSONReport
	if err := json.Unmarshal([]byte(output[start:end+1]), &report); err != nil {
		return nil
	}
	var out []domain.ReviewFinding
	for _, diag := range report.Diagnostics {
		file := normalizeLintFilePath(absRoot, diag.File)
		if file != "" && wf != nil && wf.shouldSkipFilePath(file) {
			continue
		}
		f := newLintFinding("deslop-please", deslopPleaseSeverity(diag.Lint), file, diag.Line, diag.Message, cmdStr, output)
		f.Key = deslopPleaseAllowKey(diag.Lint, diag.Key)
		if len(diag.Notes) > 0 {
			f.Evidence = strings.Join(diag.Notes, " | ")
		}
		out = append(out, f)
	}
	return out
}

func deslopPleaseAllowKey(lintName, rawKey string) string {
	key := strings.TrimSpace(rawKey)
	if key == "" {
		return ""
	}
	if lintName == "module-cycle" {
		return "cycle:" + key
	}
	return lintName + ":" + key
}

func deslopPleaseSeverity(lintName string) string {
	switch lintName {
	case "tangle", "module-cycle", "field-leak", "time-in-test":
		return "high"
	default:
		return "medium"
	}
}
