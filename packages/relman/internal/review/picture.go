package review

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

const pictureMaxBarCells = 40

// PictureStep represents one directed edge around a dependency tangle diagram.
type PictureStep struct {
	Member string
	File   string
	Line   int
	Uses   string
}

// CountedLabel pairs an occurrence count with a module or call name for tree diagrams.
type CountedLabel struct {
	Count int
	Label string
}

// BarRow represents one horizontal metric bar relative to the threshold line.
type BarRow struct {
	Label  string
	Length int
}

// RenderCirclePicture draws an ASCII dependency cycle highlighting step 0 as the cheapest cut.
func RenderCirclePicture(steps []PictureStep, rest string) string {
	if len(steps) == 0 {
		return ""
	}
	sites := shortenPictureSites(steps)
	width := 0
	for _, s := range sites {
		if len(s) > width {
			width = len(s)
		}
	}

	var lines []string
	for i, step := range steps {
		into := "│   "
		bar := "│"
		if i == 0 {
			into = "┌─▶ "
			bar = "┃"
		}
		lines = append(lines, into+step.Member)
		lines = append(lines, fmt.Sprintf("│     %s %-*s  %s", bar, width, sites[i], step.Uses))
		if i+1 < len(steps) {
			lines = append(lines, "│     ▼")
		}
	}
	lines = append(lines, "└─────┘")
	if strings.TrimSpace(rest) != "" {
		lines = append(lines, rest)
	}
	return strings.Join(lines, "\n")
}

func shortenPictureSites(steps []PictureStep) []string {
	common := splitSiteDir(steps[0].File)
	for _, s := range steps[1:] {
		dirs := splitSiteDir(s.File)
		k := 0
		for k < len(common) && k < len(dirs) && common[k] == dirs[k] {
			k++
		}
		common = common[:k]
	}
	skip := 0
	for _, seg := range common {
		skip += len(seg) + 1
	}
	out := make([]string, len(steps))
	for i, s := range steps {
		rel := s.File
		if skip > 0 && skip < len(rel) {
			rel = rel[skip:]
		}
		if s.Line > 0 {
			out[i] = fmt.Sprintf("%s:%d", rel, s.Line)
		} else {
			out[i] = rel
		}
	}
	return out
}

func splitSiteDir(file string) []string {
	dir := path.Dir(strings.TrimPrefix(file, "./"))
	if dir == "" || dir == "." {
		return nil
	}
	return strings.Split(dir, "/")
}

// RenderSpreadPicture draws a fan-in tree showing external modules mutating a struct field.
func RenderSpreadPicture(owner, field string, modules []CountedLabel, others []string) string {
	lines := []string{owner}
	digits := maxCountDigits(modules)
	under := strings.Repeat(" ", utf8.RuneCountInString(field)+3)

	for i, m := range modules {
		lead := under
		arm := "  ┣━"
		if i == 0 {
			lead = fmt.Sprintf("  %s ", field)
			arm = "◀━┳━"
			if len(modules) == 1 {
				arm = "◀━━━"
			}
		} else if i+1 == len(modules) {
			arm = "  ┗━"
		}
		lines = append(lines, fmt.Sprintf("%s%s %*d  %s", lead, arm, digits, m.Count, m.Label))
	}
	for _, other := range others {
		lines = append(lines, "  "+other)
	}
	return strings.Join(lines, "\n")
}

// RenderClockCallsPicture draws a call tree of real wall-clock or sleep calls in one test file.
func RenderClockCallsPicture(testName string, calls []CountedLabel) string {
	if len(calls) == 0 {
		return ""
	}
	lines := []string{testName}
	digits := maxCountDigits(calls)
	for i, c := range calls {
		arm := "┣━▶"
		if i+1 == len(calls) {
			arm = "┗━▶"
		}
		lines = append(lines, fmt.Sprintf("  %s %*d  %s", arm, digits, c.Count, c.Label))
	}
	return strings.Join(lines, "\n")
}

// RenderBarPicture draws threshold-marked horizontal bars scaled within an 80-column terminal line.
func RenderBarPicture(rows []BarRow, most int) string {
	if len(rows) == 0 || most <= 0 {
		return ""
	}
	half := pictureMaxBarCells / 2
	unit := (most + half - 1) / half
	if unit < 1 {
		unit = 1
	}
	line := (most + unit - 1) / unit
	width := 0
	for _, r := range rows {
		if w := utf8.RuneCountInString(r.Label); w > width {
			width = w
		}
	}

	header := fmt.Sprintf("%*s  %*d", width, "", line+1, most)
	lines := []string{header}
	for _, r := range rows {
		lines = append(lines, formatSingleBarRow(r, width, line, unit))
	}
	return strings.Join(lines, "\n")
}

func formatSingleBarRow(r BarRow, width, line, unit int) string {
	cells := 0
	if r.Length > 0 {
		cells = (r.Length + unit - 1) / unit
	}
	inside := cells
	if inside > line {
		inside = line
	}
	past := cells - inside
	maxPast := pictureMaxBarCells - line
	beyondCount := past
	if beyondCount > maxPast {
		beyondCount = maxPast
	}
	beyond := strings.Repeat("█", beyondCount)
	if past > maxPast {
		beyond += "⋯"
	}
	pad := strings.Repeat(" ", width-utf8.RuneCountInString(r.Label))
	return fmt.Sprintf("%s%s  %s%s│%s %d", r.Label, pad, strings.Repeat("█", inside), strings.Repeat(" ", line-inside), beyond, r.Length)
}

func sortCountedLabels(counts map[string]int) []CountedLabel {
	out := make([]CountedLabel, 0, len(counts))
	for label, count := range counts {
		out = append(out, CountedLabel{Count: count, Label: label})
	}
	return sortCountedSlice(out)
}

func sortCountedSlice(out []CountedLabel) []CountedLabel {
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && countedLess(out[j], out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func countedLess(a, b CountedLabel) bool {
	if a.Count != b.Count {
		return a.Count > b.Count
	}
	return a.Label < b.Label
}

func maxCountDigits(items []CountedLabel) int {
	digits := 1
	for _, item := range items {
		if n := len(fmt.Sprintf("%d", item.Count)); n > digits {
			digits = n
		}
	}
	return digits
}
