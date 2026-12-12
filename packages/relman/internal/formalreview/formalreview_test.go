package formalreview

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

// fakeTrail records appended rows in memory.
type fakeTrail struct {
	rows []domain.DecisionRow
	err  error
}

func (f *fakeTrail) AppendDecision(_ context.Context, row domain.DecisionRow) error {
	if f.err != nil {
		return f.err
	}
	f.rows = append(f.rows, row)
	return nil
}

// stubClock returns a clock that advances one second per call.
func stubClock() func() time.Time {
	t := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	return func() time.Time {
		t = t.Add(time.Second)
		return t
	}
}

func threeCandidates() []Candidate {
	return []Candidate{
		{Number: 1, Name: "policy.Allow", Score: 80, Reason: "guards deletion"},
		{Number: 2, Name: "policy.Deny", Score: 60, Reason: "branches on role"},
		{Number: 3, Name: "gate.Check", Score: 40, Reason: "order dependent"},
	}
}

const testRunID = "R1"

// newTestStore opens a store in a fresh temporary data directory and creates
// run R1 with translator "Agent-T" and property author "Agent-P".
func newTestStore(t *testing.T, trail Trail) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), trail, stubClock())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.CreateRun(CreateInput{
		ID:             testRunID,
		Target:         "example-target",
		Candidates:     threeCandidates(),
		Translator:     "Agent-T",
		PropertyAuthor: "Agent-P",
	}); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	return s
}

// happyDecisions are valid decisions for the five steps, in order. Reviewers
// differ from the translator and property author.
func happyDecisions() []DecisionInput {
	return []DecisionInput{
		{Step: StepChoose, Decision: DecisionApprove, Selected: []int{1, 2}, Reviewer: "Alice", Reason: "scored high"},
		{Step: StepModel, Decision: DecisionApprove, Reviewer: "Alice"},
		{Step: StepFidelity, Decision: DecisionAccept, Reviewer: "Alice"},
		{Step: StepProperties, Decision: DecisionApprove, Reviewer: "Bob"},
		{Step: StepVerdict, Decision: DecisionAccept, Reviewer: "Carol"},
	}
}

// decideCurrent renders the current packet for in.Step and decides on it.
func decideCurrent(t *testing.T, s *Store, runID string, in DecisionInput) DecisionResult {
	t.Helper()
	pkt, err := s.Packet(runID, in.Step)
	if err != nil {
		t.Fatalf("Packet(%s): %v", in.Step, err)
	}
	in.Run = runID
	in.PacketHash = pkt.Digest
	in.Session = "sess-1"
	res, err := s.Decide(context.Background(), in)
	if err != nil {
		t.Fatalf("Decide(%s): %v", in.Step, err)
	}
	return res
}

func TestHappyPathThroughAllFiveSteps(t *testing.T) {
	trail := &fakeTrail{}
	s := newTestStore(t, trail)

	for i, in := range happyDecisions() {
		res := decideCurrent(t, s, testRunID, in)
		if !res.Completed {
			t.Fatalf("step %s: Completed = false", in.Step)
		}
		wantNext := ""
		if i+1 < len(StepNames) {
			wantNext = StepNames[i+1]
		}
		if res.NextStep != wantNext {
			t.Fatalf("step %s: NextStep = %q, want %q", in.Step, res.NextStep, wantNext)
		}
	}

	run, err := s.GetRun(testRunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	for _, step := range run.Steps {
		if !step.Done {
			t.Fatalf("step %s not done", step.Name)
		}
	}
	if len(run.Decisions) != 5 {
		t.Fatalf("Decisions = %d, want 5", len(run.Decisions))
	}
	if len(trail.rows) != 5 {
		t.Fatalf("trail rows = %d, want 5", len(trail.rows))
	}

	last, err := s.Packet(testRunID, StepVerdict)
	if err != nil {
		t.Fatalf("Packet(verdict): %v", err)
	}
	if !strings.HasSuffix(last.Text, "No further decision call is needed.") {
		t.Fatalf("final packet last line = %q", lastLine(last.Text))
	}
}

func TestModelChangesDoesNotCompleteStep(t *testing.T) {
	trail := &fakeTrail{}
	s := newTestStore(t, trail)
	decideCurrent(t, s, testRunID, happyDecisions()[0])

	res := decideCurrent(t, s, testRunID, DecisionInput{Step: StepModel, Decision: DecisionChanges, Reviewer: "Alice"})
	if res.Completed {
		t.Fatal("model changes must not complete the step")
	}
	if res.NextStep != StepModel {
		t.Fatalf("NextStep = %q, want model", res.NextStep)
	}
	if len(trail.rows) != 2 {
		t.Fatalf("trail rows = %d, want 2", len(trail.rows))
	}
	run, err := s.GetRun(testRunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if run.Steps[1].Done {
		t.Fatal("model step marked done after changes")
	}
}

func TestPersistenceAcrossReopenedStore(t *testing.T) {
	dir := t.TempDir()
	clock := stubClock()

	first, err := Open(dir, &fakeTrail{}, clock)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := first.CreateRun(CreateInput{
		ID: testRunID, Target: "example-target", Candidates: threeCandidates(),
		Translator: "Agent-T", PropertyAuthor: "Agent-P",
	}); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	decideCurrent(t, first, testRunID, happyDecisions()[0])

	if _, err := os.Stat(filepath.Join(dir, dirName, testRunID+".json")); err != nil {
		t.Fatalf("run file not written: %v", err)
	}

	second, err := Open(dir, &fakeTrail{}, clock)
	if err != nil {
		t.Fatalf("reopen Open: %v", err)
	}
	run, err := second.GetRun(testRunID)
	if err != nil {
		t.Fatalf("GetRun after reopen: %v", err)
	}
	if !run.Steps[0].Done || run.Steps[0].Reviewer != "Alice" {
		t.Fatalf("choose step not restored: %+v", run.Steps[0])
	}
	if run.Translator != "Agent-T" || run.PropertyAuthor != "Agent-P" {
		t.Fatalf("identities not restored: %q %q", run.Translator, run.PropertyAuthor)
	}

	decideCurrent(t, second, testRunID, happyDecisions()[1])
	run, err = second.GetRun(testRunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if !run.Steps[1].Done {
		t.Fatal("model step not decided after reopen")
	}
}

func TestTrailEntryContentsInTSV(t *testing.T) {
	tsvPath := filepath.Join(t.TempDir(), "decisions.tsv")
	trail := TSVTrail{Writer: store.NewTSVWriter(tsvPath)}
	s := newTestStore(t, trail)

	pkt, err := s.Packet(testRunID, StepChoose)
	if err != nil {
		t.Fatalf("Packet: %v", err)
	}
	if _, err := s.Decide(context.Background(), DecisionInput{
		Run:        testRunID,
		Step:       StepChoose,
		Decision:   DecisionApprove,
		Reviewer:   " Alice ",
		Reason:     "scored high",
		Selected:   []int{2},
		PacketHash: pkt.Digest,
		Session:    "sess-42",
	}); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	raw, err := os.ReadFile(tsvPath)
	if err != nil {
		t.Fatalf("read tsv: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("tsv lines = %d, want 2 (header and one row)", len(lines))
	}
	if lines[0] != domain.TSVHeader {
		t.Fatalf("tsv header = %q", lines[0])
	}
	cols := strings.Split(lines[1], "\t")
	if len(cols) != 6 {
		t.Fatalf("tsv columns = %d, want 6", len(cols))
	}
	if _, err := time.Parse(time.RFC3339, cols[0]); err != nil {
		t.Fatalf("timestamp %q: %v", cols[0], err)
	}
	checks := map[string]string{
		"phase":    "formal-review:choose",
		"decision": "approve",
		"why":      "scored high",
	}
	got := map[string]string{"phase": cols[1], "decision": cols[2], "why": cols[3]}
	if !reflect.DeepEqual(got, checks) {
		t.Fatalf("columns = %v, want %v", got, checks)
	}
	for _, want := range []string{
		"run=" + testRunID,
		"packet_sha256=" + pkt.Digest,
		"session=sess-42",
		"selected=2",
	} {
		if !strings.Contains(cols[4], want) {
			t.Fatalf("evidence %q missing %q", cols[4], want)
		}
	}
	for _, want := range []string{"reviewer=Alice", "self_declared=yes"} {
		if !strings.Contains(cols[5], want) {
			t.Fatalf("result %q missing %q", cols[5], want)
		}
	}
}

func TestTrailFailureLeavesRunUnchanged(t *testing.T) {
	trail := &fakeTrail{err: errors.New("disk full")}
	s := newTestStore(t, trail)
	before, err := s.GetRun(testRunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}

	pkt, err := s.Packet(testRunID, StepChoose)
	if err != nil {
		t.Fatalf("Packet: %v", err)
	}
	_, err = s.Decide(context.Background(), DecisionInput{
		Run: testRunID, Step: StepChoose, Decision: DecisionApprove,
		Reviewer: "Alice", Selected: []int{1}, PacketHash: pkt.Digest,
	})
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Decide error = %v, want trail failure", err)
	}
	after, err := s.GetRun(testRunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("run changed although the trail write failed")
	}
}

func TestCreateRunValidation(t *testing.T) {
	tests := []struct {
		name string
		in   CreateInput
		want string
	}{
		{"empty id", CreateInput{ID: "", Target: "t", Candidates: threeCandidates()}, `run id "" must be 1 to 64`},
		{"path traversal id", CreateInput{ID: "../x", Target: "t", Candidates: threeCandidates()}, `run id "../x" must be 1 to 64`},
		{"empty target", CreateInput{ID: "R2", Target: " ", Candidates: threeCandidates()}, "target is required"},
		{"no candidates", CreateInput{ID: "R2", Target: "t"}, "at least one candidate is required"},
		{"zero number", CreateInput{ID: "R2", Target: "t", Candidates: []Candidate{{Number: 0, Name: "f"}}}, "candidate number 0 must be positive"},
		{"duplicate number", CreateInput{ID: "R2", Target: "t", Candidates: []Candidate{{Number: 1, Name: "f"}, {Number: 1, Name: "g"}}}, "candidate number 1 is listed more than once"},
		{"empty name", CreateInput{ID: "R2", Target: "t", Candidates: []Candidate{{Number: 1, Name: " "}}}, "candidate 1 has no name"},
		{"existing run", CreateInput{ID: testRunID, Target: "t", Candidates: threeCandidates()}, `run "R1" already exists`},
	}
	s := newTestStore(t, &fakeTrail{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.CreateRun(tt.in)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("CreateRun error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestIdentityLockedAfterStepDecided(t *testing.T) {
	s := newTestStore(t, &fakeTrail{})
	decideCurrent(t, s, testRunID, happyDecisions()[0])
	decideCurrent(t, s, testRunID, happyDecisions()[1])

	err := s.SetTranslator(testRunID, "Agent-X")
	if err == nil || err.Error() != "translator cannot change after the model step is decided" {
		t.Fatalf("SetTranslator error = %v", err)
	}
	if err := s.SetPropertyAuthor(testRunID, "Agent-Y"); err != nil {
		t.Fatalf("SetPropertyAuthor before properties decided: %v", err)
	}
	if err := s.SetPropertyAuthor(testRunID, "  "); err == nil || err.Error() != "property author is required" {
		t.Fatalf("SetPropertyAuthor blank error = %v", err)
	}
}

func TestOpenRequiresDataDirAndTrail(t *testing.T) {
	if _, err := Open(" ", &fakeTrail{}, nil); err == nil || err.Error() != "data directory is required" {
		t.Fatalf("Open blank dir error = %v", err)
	}
	if _, err := Open(t.TempDir(), nil, nil); err == nil || err.Error() != "decision trail is required" {
		t.Fatalf("Open nil trail error = %v", err)
	}
}

func lastLine(text string) string {
	lines := strings.Split(text, "\n")
	return lines[len(lines)-1]
}
