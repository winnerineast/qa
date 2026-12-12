package formalreview

import (
	"errors"
	"fmt"
	"strings"
)

// DecisionInput is one decide call (design 9.13.3). PacketHash is the digest
// of the packet the reviewer saw. Session is the calling session identifier
// as reported by the host. OverrideMismatch marks a fidelity accept that
// overrides mismatches; it requires a reason.
type DecisionInput struct {
	Run              string
	Step             string
	Decision         string
	Reviewer         string
	Reason           string
	Selected         []int
	OverrideMismatch bool
	PacketHash       string
	Session          string
}

// DecisionResult reports the outcome of an accepted decision.
type DecisionResult struct {
	Record    DecisionRecord
	Completed bool
	NextStep  string
}

// normalizeInput trims free-text fields. It never fills in a missing value.
func normalizeInput(in DecisionInput) DecisionInput {
	in.Run = strings.TrimSpace(in.Run)
	in.Step = strings.TrimSpace(in.Step)
	in.Decision = strings.TrimSpace(in.Decision)
	in.Reviewer = strings.TrimSpace(in.Reviewer)
	in.Reason = strings.TrimSpace(in.Reason)
	in.PacketHash = strings.ToLower(strings.TrimSpace(in.PacketHash))
	in.Session = strings.TrimSpace(in.Session)
	return in
}

// checkRequired rejects empty required fields.
func checkRequired(in DecisionInput) error {
	switch {
	case in.Run == "":
		return errors.New("run is required")
	case in.Step == "":
		return errors.New("step is required")
	case in.Decision == "":
		return errors.New("decision is required")
	case in.Reviewer == "":
		return errors.New("reviewer is required")
	}
	return nil
}

// validateDecision checks a normalized decision against the run state. It
// does not change the run.
func validateDecision(run Run, in DecisionInput) error {
	idx := stepIndex(in.Step)
	if idx < 0 {
		return fmt.Errorf("unknown step %q: want one of %s", in.Step, joinNames(StepNames))
	}

	open := run.firstOpenIndex()
	if idx < open {
		return fmt.Errorf("step %q is already decided", in.Step)
	}
	if idx > open {
		return fmt.Errorf("step %q is out of order: decide step %q first", in.Step, StepNames[open])
	}

	if !isAllowedDecision(in.Step, in.Decision) {
		return fmt.Errorf("decision %q is not allowed for step %q: want %s",
			in.Decision, in.Step, strings.Join(allowedDecisions[in.Step], " or "))
	}

	if in.Decision == DecisionDismiss && in.Reason == "" {
		return fmt.Errorf("reason is required for decision %q", DecisionDismiss)
	}

	if in.OverrideMismatch && in.Step != StepFidelity {
		return fmt.Errorf("override is only allowed for step %q", StepFidelity)
	}
	if in.OverrideMismatch && in.Reason == "" {
		return errors.New("reason is required when overriding a fidelity mismatch")
	}

	if err := validateSelected(run, in); err != nil {
		return err
	}

	for _, identity := range []string{run.Translator, run.PropertyAuthor} {
		if identity != "" && strings.EqualFold(strings.TrimSpace(identity), in.Reviewer) {
			return fmt.Errorf("reviewer %q must differ from both the translator and the property author", in.Reviewer)
		}
	}
	return nil
}

// validateSelected checks the selected candidate numbers. Only step choose
// takes selections, and it requires at least one.
func validateSelected(run Run, in DecisionInput) error {
	if in.Step != StepChoose {
		if len(in.Selected) > 0 {
			return fmt.Errorf("selected is only allowed for step %q", StepChoose)
		}
		return nil
	}
	if len(in.Selected) == 0 {
		return fmt.Errorf("selected is required for step %q", StepChoose)
	}

	known := make(map[int]bool, len(run.Candidates))
	for _, c := range run.Candidates {
		known[c.Number] = true
	}
	seen := make(map[int]bool, len(in.Selected))
	for _, n := range in.Selected {
		if !known[n] {
			return fmt.Errorf("selected candidate %d is not in run %q", n, run.ID)
		}
		if seen[n] {
			return fmt.Errorf("selected candidate %d is listed more than once", n)
		}
		seen[n] = true
	}
	return nil
}

func isAllowedDecision(step, decision string) bool {
	for _, d := range allowedDecisions[step] {
		if d == decision {
			return true
		}
	}
	return false
}
