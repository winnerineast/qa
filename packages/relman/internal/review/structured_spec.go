package review

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func evaluateSpecAxis(diffs []FileDiff, reqs []SpecRequirement) []domain.ReviewFinding {
	if len(reqs) == 0 {
		return nil
	}
	addedText, touchedPaths := collectSpecCorpus(diffs)
	addedLower := strings.ToLower(addedText)

	var out []domain.ReviewFinding
	for _, req := range reqs {
		out = append(out, evaluateSingleSpecReq(req, diffs, touchedPaths, addedText, addedLower)...)
	}
	return out
}

func collectSpecCorpus(diffs []FileDiff) (string, []string) {
	var corpus strings.Builder
	touchedPaths := make([]string, 0, len(diffs))
	for _, fd := range diffs {
		touchedPaths = append(touchedPaths, filepath.ToSlash(fd.Path))
		for _, dl := range fd.AddedLines {
			corpus.WriteString(dl.Content)
			corpus.WriteByte('\n')
		}
		if len(fd.AddedLines) == 0 && fd.RawContent != "" {
			corpus.WriteString(fd.RawContent)
			corpus.WriteByte('\n')
		}
	}
	return corpus.String(), touchedPaths
}

func evaluateSingleSpecReq(req SpecRequirement, diffs []FileDiff, touchedPaths []string, addedText, addedLower string) []domain.ReviewFinding {
	sev := normalizeSeverity(req.Severity)
	if req.Severity == "" {
		sev = "high"
	}
	var out []domain.ReviewFinding

	for _, forbidden := range req.ForbiddenPaths {
		if path, matched := findForbiddenMatch(touchedPaths, forbidden); matched {
			out = append(out, forbiddenPathSpecFinding(req, sev, forbidden, path))
		}
	}

	var gaps []string
	for _, rp := range req.RequiredPaths {
		if !matchesAnyPathPrefixInList(touchedPaths, rp) {
			gaps = append(gaps, fmt.Sprintf("missing required path %q", rp))
		}
	}
	for _, sym := range req.RequiredSymbols {
		if !strings.Contains(addedText, sym) {
			gaps = append(gaps, fmt.Sprintf("missing required symbol %q", sym))
		}
	}
	for _, kw := range req.RequiredKeywords {
		if !strings.Contains(addedLower, strings.ToLower(kw)) {
			gaps = append(gaps, fmt.Sprintf("missing required behavior/keyword %q", kw))
		}
	}
	if len(gaps) > 0 {
		out = append(out, specGapFinding(req, sev, gaps, len(diffs)))
	}
	return out
}

func findForbiddenMatch(touchedPaths []string, forbidden string) (string, bool) {
	prefix := strings.ToLower(filepath.ToSlash(forbidden))
	for _, p := range touchedPaths {
		if strings.HasPrefix(strings.ToLower(p), prefix) {
			return p, true
		}
	}
	return "", false
}

func forbiddenPathSpecFinding(req SpecRequirement, sev, forbidden, path string) domain.ReviewFinding {
	return domain.ReviewFinding{
		Axis:     AxisSpec,
		Severity: sev,
		File:     path,
		Line:     1,
		Summary:  fmt.Sprintf("spec violation (%s: %s): touched forbidden path %q", req.ID, req.Title, path),
		Evidence: fmt.Sprintf("forbidden path prefix %q matched %q", forbidden, path),
		Options: []string{
			"A) Revert changes to the forbidden path and move logic to the specified module (Recommended)",
			"B) Request explicit spec amendment and owner countersign",
			"C) Split forbidden path edits into a separate authorized change request",
		},
	}
}

func specGapFinding(req SpecRequirement, sev string, gaps []string, fileCount int) domain.ReviewFinding {
	return domain.ReviewFinding{
		Axis:     AxisSpec,
		Severity: sev,
		Summary:  fmt.Sprintf("spec gap (%s: %s): %s", req.ID, req.Title, strings.Join(gaps, "; ")),
		Evidence: fmt.Sprintf("requirement %s unsatisfied in diff (%d file(s) inspected)", req.ID, fileCount),
		Options: []string{
			fmt.Sprintf("A) Implement requirement %s (%s) in this branch with tests (Recommended)", req.ID, req.Title),
			fmt.Sprintf("B) Narrow ticket scope and split requirement %s into a tracked follow-up issue", req.ID),
			fmt.Sprintf("C) Update spec %s acceptance criteria with stakeholder approval before merge", req.ID),
		},
	}
}

func matchesAnyPathPrefix(path string, prefixes []string) bool {
	lowerPath := strings.ToLower(path)
	for _, p := range prefixes {
		clean := strings.ToLower(filepath.ToSlash(strings.TrimSpace(p)))
		if clean != "" && strings.HasPrefix(lowerPath, clean) {
			return true
		}
	}
	return false
}

func matchesAnyPathPrefixInList(paths []string, prefix string) bool {
	clean := strings.ToLower(filepath.ToSlash(strings.TrimSpace(prefix)))
	if clean == "" {
		return true
	}
	for _, p := range paths {
		if strings.HasPrefix(strings.ToLower(p), clean) {
			return true
		}
	}
	return false
}

func isTestPath(path string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))
	return strings.HasSuffix(lower, "_test.go") ||
		strings.Contains(lower, ".test.") ||
		strings.Contains(lower, ".spec.") ||
		strings.HasPrefix(filepath.Base(lower), "test_") ||
		strings.HasSuffix(lower, "_test.py")
}
