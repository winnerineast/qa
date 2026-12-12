package formalreview

import (
	"context"
	"reflect"
	"testing"
)

// TestDecideRejections checks each rejection rule with its exact message. Each
// case first decides `pre` steps, then submits the bad call. A rejected call
// must leave the run and the trail unchanged.
func TestDecideRejections(t *testing.T) {
	tests := []struct {
		name string
		pre  int
		in   DecisionInput
		want string
	}{
		{
			name: "empty run",
			in:   DecisionInput{Run: "  ", Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice"},
			want: "run is required",
		},
		{
			name: "empty step",
			in:   DecisionInput{Run: testRunID, Step: " ", Decision: DecisionApprove, Reviewer: "Alice"},
			want: "step is required",
		},
		{
			name: "empty decision",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: "", Reviewer: "Alice"},
			want: "decision is required",
		},
		{
			name: "empty reviewer",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "\t"},
			want: "reviewer is required",
		},
		{
			name: "unknown step",
			in:   DecisionInput{Run: testRunID, Step: "Choose", Decision: DecisionApprove, Reviewer: "Alice"},
			want: `unknown step "Choose": want one of choose, model, fidelity, properties, verdict`,
		},
		{
			name: "decision not allowed for step",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionAccept, Reviewer: "Alice", Selected: []int{1}},
			want: `decision "accept" is not allowed for step "choose": want approve`,
		},
		{
			name: "model accept not allowed",
			pre:  1,
			in:   DecisionInput{Run: testRunID, Step: StepModel, Decision: DecisionAccept, Reviewer: "Alice"},
			want: `decision "accept" is not allowed for step "model": want approve or changes`,
		},
		{
			name: "dismiss without reason",
			pre:  4,
			in:   DecisionInput{Run: testRunID, Step: StepVerdict, Decision: DecisionDismiss, Reviewer: "Carol"},
			want: `reason is required for decision "dismiss"`,
		},
		{
			name: "fidelity override without reason",
			pre:  2,
			in:   DecisionInput{Run: testRunID, Step: StepFidelity, Decision: DecisionAccept, Reviewer: "Alice", OverrideMismatch: true},
			want: "reason is required when overriding a fidelity mismatch",
		},
		{
			name: "override on non-fidelity step",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1}, OverrideMismatch: true},
			want: `override is only allowed for step "fidelity"`,
		},
		{
			name: "choose without selection",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice"},
			want: `selected is required for step "choose"`,
		},
		{
			name: "selected number is not a candidate",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{9}},
			want: `selected candidate 9 is not in run "R1"`,
		},
		{
			name: "selected number repeated",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1, 1}},
			want: "selected candidate 1 is listed more than once",
		},
		{
			name: "selected given for model",
			pre:  1,
			in:   DecisionInput{Run: testRunID, Step: StepModel, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1}},
			want: `selected is only allowed for step "choose"`,
		},
		{
			name: "reviewer is translator with different case and spacing",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "  agent-t ", Selected: []int{1}},
			want: `reviewer "agent-t" must differ from both the translator and the property author`,
		},
		{
			name: "reviewer is property author",
			pre:  3,
			in:   DecisionInput{Run: testRunID, Step: StepProperties, Decision: DecisionApprove, Reviewer: "AGENT-P"},
			want: `reviewer "AGENT-P" must differ from both the translator and the property author`,
		},
		{
			name: "step out of order",
			in:   DecisionInput{Run: testRunID, Step: StepFidelity, Decision: DecisionAccept, Reviewer: "Alice"},
			want: `step "fidelity" is out of order: decide step "choose" first`,
		},
		{
			name: "step already decided",
			pre:  1,
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1}},
			want: `step "choose" is already decided`,
		},
		{
			name: "packet hash missing",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1}},
			want: "packet_hash is required",
		},
		{
			name: "packet hash stale",
			in:   DecisionInput{Run: testRunID, Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1}, PacketHash: "0000"},
			want: `packet hash mismatch for step "choose": request the current packet and decide on that one`,
		},
		{
			name: "unknown run",
			in:   DecisionInput{Run: "R9", Step: StepChoose, Decision: DecisionApprove, Reviewer: "Alice", Selected: []int{1}},
			want: `run "R9" not found`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			trail := &fakeTrail{}
			s := newTestStore(t, trail)
			for i := range tt.pre {
				decideCurrent(t, s, testRunID, happyDecisions()[i])
			}
			rowsBefore := len(trail.rows)
			runBefore, err := s.GetRun(testRunID)
			if err != nil {
				t.Fatalf("GetRun: %v", err)
			}

			_, err = s.Decide(context.Background(), tt.in)
			if err == nil {
				t.Fatalf("Decide accepted an invalid call, want error %q", tt.want)
			}
			if err.Error() != tt.want {
				t.Fatalf("error = %q\nwant    %q", err.Error(), tt.want)
			}

			if len(trail.rows) != rowsBefore {
				t.Fatalf("trail grew from %d to %d on a rejected call", rowsBefore, len(trail.rows))
			}
			runAfter, err := s.GetRun(testRunID)
			if err != nil {
				t.Fatalf("GetRun after rejection: %v", err)
			}
			if !reflect.DeepEqual(runBefore, runAfter) {
				t.Fatal("run state changed on a rejected call")
			}
		})
	}
}
