package formalreview

import (
	"fmt"
	"strings"
	"testing"
)

// manyCandidates returns n candidates with unique numbers. Candidate 1 uses a
// non-ASCII name to check that packets stay ASCII.
func manyCandidates(n int) []Candidate {
	out := make([]Candidate, 0, n)
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("pkg.Func%02d", i)
		if i == 1 {
			name = string([]rune{'c', 'a', 'f', 0xe9, '.', 'P', 'a', 'r', 's', 'e'})
		}
		out = append(out, Candidate{
			Number: i,
			Name:   name,
			Score:  100 - i,
			Reason: "decision shape with several branches and a long explanation that must be clipped to the column width",
		})
	}
	return out
}

func TestPacketLimitsAndLayout(t *testing.T) {
	tests := []struct {
		name       string
		candidates int
		wantShown  bool
	}{
		{"twelve candidates", 12, false},
		{"thirty-five candidates", 35, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestStore(t, &fakeTrail{})
			if _, err := s.CreateRun(CreateInput{
				ID: "P1", Target: "target-x", Candidates: manyCandidates(tt.candidates),
				Translator: "Agent-T", PropertyAuthor: "Agent-P",
			}); err != nil {
				t.Fatalf("CreateRun: %v", err)
			}

			for _, step := range StepNames {
				pkt, err := s.Packet("P1", step)
				if err != nil {
					t.Fatalf("Packet(%s): %v", step, err)
				}
				lines := strings.Split(pkt.Text, "\n")
				if len(lines) > MaxPacketLines {
					t.Fatalf("step %s: %d lines, limit %d", step, len(lines), MaxPacketLines)
				}
				for i, r := range pkt.Text {
					if r > 0x7e || (r < 0x20 && r != '\n') {
						t.Fatalf("step %s: non-ASCII rune %U at byte %d", step, r, i)
					}
				}
				wantHeader := fmt.Sprintf("Formal review run P1 | step %d of 5: %s", stepNumber(step), step)
				if lines[0] != wantHeader {
					t.Fatalf("step %s: header = %q, want %q", step, lines[0], wantHeader)
				}
			}

			choose, err := s.Packet("P1", StepChoose)
			if err != nil {
				t.Fatalf("Packet(choose): %v", err)
			}
			if !strings.Contains(choose.Text, "caf?.Parse") {
				t.Fatal("non-ASCII candidate name was not converted to ?")
			}
			if got := strings.Contains(choose.Text, "Showing 30 of 35 candidates"); got != tt.wantShown {
				t.Fatalf("truncation notice present = %v, want %v", got, tt.wantShown)
			}
			lines := strings.Split(choose.Text, "\n")
			wantCall := `relman_formal_decide(run="P1", step="choose", decision="approve", selected=[<numbers>], reviewer="<your name>", packet_hash="` + choose.Digest + `")`
			if lines[len(lines)-1] != wantCall {
				t.Fatalf("final line = %q\nwant        %q", lines[len(lines)-1], wantCall)
			}
			if lines[len(lines)-2] != "packet_sha256: "+choose.Digest {
				t.Fatalf("digest line = %q", lines[len(lines)-2])
			}
		})
	}
}

func TestChooseCandidatesSortedByScore(t *testing.T) {
	s := newTestStore(t, &fakeTrail{})
	pkt, err := s.Packet(testRunID, StepChoose)
	if err != nil {
		t.Fatalf("Packet: %v", err)
	}
	// threeCandidates scores are 80, 60, 40 for numbers 1, 2, 3.
	iOne := strings.Index(pkt.Text, "policy.Allow")
	iTwo := strings.Index(pkt.Text, "policy.Deny")
	iThree := strings.Index(pkt.Text, "gate.Check")
	if !(iOne >= 0 && iOne < iTwo && iTwo < iThree) {
		t.Fatalf("candidates not in score order: %d %d %d", iOne, iTwo, iThree)
	}
}

func stepNumber(step string) int {
	return stepIndex(step) + 1
}
