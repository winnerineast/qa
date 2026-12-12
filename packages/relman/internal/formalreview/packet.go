package formalreview

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// MaxPacketLines is the hard limit on the number of lines in one packet.
const MaxPacketLines = 40

const (
	maxCandidateRows = 30
	maxNameWidth     = 40
	maxReasonWidth   = 60
)

// Packet is the text a reviewer sees for one step. Digest is the SHA-256 hex
// of the packet body, that is every line before the digest line. The digest
// line and the next-call line are not part of the body, so the digest can
// be written into the next call.
type Packet struct {
	Text   string
	Digest string
}

// RenderPacket renders the current packet for step of run. The output is
// ASCII only and has at most MaxPacketLines lines.
func RenderPacket(run Run, step string) (Packet, error) {
	idx := stepIndex(step)
	if idx < 0 {
		return Packet{}, fmt.Errorf("unknown step %q: want one of %s", step, joinNames(StepNames))
	}
	if len(run.Steps) != len(StepNames) {
		return Packet{}, fmt.Errorf("run %q has %d step records, want %d", run.ID, len(run.Steps), len(StepNames))
	}

	body := []string{
		fmt.Sprintf("Formal review run %s | step %d of %d: %s", asciiText(run.ID), idx+1, len(StepNames), step),
		"Target: " + asciiText(run.Target),
		"Status: " + statusText(run.Steps[idx]),
	}
	if step == StepChoose {
		body = append(body, candidateLines(run.Candidates)...)
	} else {
		body = append(body, "Content for this step is added in a later phase.")
	}

	digest := digestOf(body)
	lines := append(body, "packet_sha256: "+digest, nextLine(run, idx, digest))
	if len(lines) > MaxPacketLines {
		return Packet{}, fmt.Errorf("packet has %d lines, limit is %d", len(lines), MaxPacketLines)
	}
	return Packet{Text: strings.Join(lines, "\n"), Digest: digest}, nil
}

// candidateLines lists the candidates, highest score first, and states when
// the list is cut short.
func candidateLines(candidates []Candidate) []string {
	sorted := make([]Candidate, len(candidates))
	copy(sorted, candidates)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Score != sorted[j].Score {
			return sorted[i].Score > sorted[j].Score
		}
		return sorted[i].Number < sorted[j].Number
	})

	out := []string{
		"Candidates (highest score first):",
		fmt.Sprintf("%4s %5s  %-40s %s", "#", "score", "function", "reason"),
	}
	shown := min(len(sorted), maxCandidateRows)
	for _, c := range sorted[:shown] {
		out = append(out, fmt.Sprintf("%4d %5d  %-40s %s",
			c.Number,
			c.Score,
			clip(asciiText(c.Name), maxNameWidth),
			clip(asciiText(c.Reason), maxReasonWidth),
		))
	}
	if len(sorted) > shown {
		out = append(out, fmt.Sprintf("Showing %d of %d candidates. Ask for the full list before deciding.", shown, len(sorted)))
	}
	return out
}

// statusText describes whether a step is open or already decided.
func statusText(s StepRecord) string {
	if !s.Done {
		return "open"
	}
	text := fmt.Sprintf("decided: %s by %s", s.Decision, asciiText(s.Reviewer))
	if len(s.Selected) > 0 {
		text += " selected=" + joinInts(s.Selected)
	}
	return text
}

// nextLine returns the exact next call for an open step. A decided step gets
// a plain sentence instead, because its digest does not apply to the next step.
func nextLine(run Run, idx int, digest string) string {
	if run.Steps[idx].Done {
		next := run.firstOpenIndex()
		if next >= len(StepNames) {
			return "All five steps are decided. No further decision call is needed."
		}
		return fmt.Sprintf("Step %q is already decided. The open step is %q.", StepNames[idx], StepNames[next])
	}
	name := StepNames[idx]
	selected := ""
	if name == StepChoose {
		selected = `selected=[<numbers>], `
	}
	return fmt.Sprintf(`relman_formal_decide(run="%s", step="%s", decision="%s", %sreviewer="<your name>", packet_hash="%s")`,
		run.ID, name, nextDecision[name], selected, digest)
}

// digestOf returns the SHA-256 hex digest of the body lines.
func digestOf(lines []string) string {
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// asciiText maps text to printable ASCII: tabs and control characters become
// spaces, and any other non-ASCII rune becomes '?'.
func asciiText(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r == '\t' || r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		case r > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// clip shortens s to at most n bytes, ending with "..." when it is cut.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func joinNames(names []string) string {
	return strings.Join(names, ", ")
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ",")
}
