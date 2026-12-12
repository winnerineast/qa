// Package formalreview implements the text-protocol core of a formal code
// review run (design section 9.13). It holds decision rules, packet rendering,
// and JSON persistence. It does not call an LLM, run Lean, run fidelity tests,
// or talk to MCP. Reviewer identities are self-declared and are recorded as
// given; this package is accountability, not authentication.
package formalreview

import (
	"regexp"
	"time"
)

// Step names, in the only order in which they may be decided.
const (
	StepChoose     = "choose"
	StepModel      = "model"
	StepFidelity   = "fidelity"
	StepProperties = "properties"
	StepVerdict    = "verdict"
)

// StepNames lists the five steps in decision order.
var StepNames = []string{StepChoose, StepModel, StepFidelity, StepProperties, StepVerdict}

// Decision values accepted by the decide call.
const (
	DecisionApprove = "approve"
	DecisionChanges = "changes"
	DecisionAccept  = "accept"
	DecisionDismiss = "dismiss"
)

// allowedDecisions lists the decision values that each step accepts.
var allowedDecisions = map[string][]string{
	StepChoose:     {DecisionApprove},
	StepModel:      {DecisionApprove, DecisionChanges},
	StepFidelity:   {DecisionAccept},
	StepProperties: {DecisionApprove},
	StepVerdict:    {DecisionAccept, DecisionDismiss},
}

// nextDecision is the decision value shown in the packet's next-call line.
var nextDecision = map[string]string{
	StepChoose:     DecisionApprove,
	StepModel:      DecisionApprove,
	StepFidelity:   DecisionAccept,
	StepProperties: DecisionApprove,
	StepVerdict:    DecisionAccept,
}

// runIDPattern keeps run identifiers safe to use as file names.
var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Candidate is one source function proposed for translation.
type Candidate struct {
	Number int    `json:"number"`
	Name   string `json:"name"`
	Score  int    `json:"score"`
	Reason string `json:"reason"`
}

// StepRecord holds the completing decision for one step.
type StepRecord struct {
	Name         string    `json:"name"`
	Done         bool      `json:"done"`
	Decision     string    `json:"decision,omitempty"`
	Reviewer     string    `json:"reviewer,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Selected     []int     `json:"selected,omitempty"`
	PacketSHA256 string    `json:"packetSha256,omitempty"`
	DecidedAt    time.Time `json:"decidedAt,omitempty"`
}

// DecisionRecord is one accepted decision, including non-completing ones
// such as a model "changes" decision.
type DecisionRecord struct {
	RunID            string    `json:"runId"`
	Step             string    `json:"step"`
	Decision         string    `json:"decision"`
	Reviewer         string    `json:"reviewer"`
	Reason           string    `json:"reason,omitempty"`
	Selected         []int     `json:"selected,omitempty"`
	OverrideMismatch bool      `json:"overrideMismatch,omitempty"`
	PacketSHA256     string    `json:"packetSha256"`
	Session          string    `json:"session"`
	At               time.Time `json:"at"`
	Completed        bool      `json:"completed"`
}

// Run is the persisted state of one formal review run.
type Run struct {
	ID             string           `json:"id"`
	Target         string           `json:"target"`
	Candidates     []Candidate      `json:"candidates"`
	Translator     string           `json:"translator,omitempty"`
	PropertyAuthor string           `json:"propertyAuthor,omitempty"`
	CreatedAt      time.Time        `json:"createdAt"`
	Steps          []StepRecord     `json:"steps"`
	Decisions      []DecisionRecord `json:"decisions,omitempty"`
}

// stepIndex returns the zero-based position of name in StepNames, or -1.
func stepIndex(name string) int {
	for i, s := range StepNames {
		if s == name {
			return i
		}
	}
	return -1
}

// firstOpenIndex returns the index of the first undecided step, or the step
// count when every step is decided.
func (r Run) firstOpenIndex() int {
	for i, s := range r.Steps {
		if !s.Done {
			return i
		}
	}
	return len(r.Steps)
}

// newRun builds a run with five undecided steps.
func newRun(id, target string, candidates []Candidate, translator, propertyAuthor string, now time.Time) Run {
	steps := make([]StepRecord, len(StepNames))
	for i, name := range StepNames {
		steps[i] = StepRecord{Name: name}
	}
	return Run{
		ID:             id,
		Target:         target,
		Candidates:     candidates,
		Translator:     translator,
		PropertyAuthor: propertyAuthor,
		CreatedAt:      now.UTC(),
		Steps:          steps,
	}
}
