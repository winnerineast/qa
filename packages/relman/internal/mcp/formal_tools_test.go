package mcp

import (
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/formalreview"
)

// formalTestServer builds a server whose formal review files and decision
// trail live in a test-owned directory and an in-memory mock store.
func formalTestServer(t *testing.T) (*Server, *mockStore) {
	t.Helper()
	store := &mockStore{}
	srv := NewServer(Dependencies{
		Store:         store,
		FormalDataDir: t.TempDir(),
	})
	return srv, store
}

// formalPacketDigest returns the packet_sha256 value in a packet text.
func formalPacketDigest(t *testing.T, text string) string {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, "packet_sha256: "); ok {
			return rest
		}
	}
	t.Fatalf("packet text has no packet_sha256 line:\n%s", text)
	return ""
}

// assertFormalASCII fails when text contains any byte outside printable ASCII
// or newline.
func assertFormalASCII(t *testing.T, label, text string) {
	t.Helper()
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\n' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			t.Fatalf("%s contains non-ASCII byte 0x%02x at offset %d", label, c, i)
		}
	}
}

// formalStartRun starts a run with two candidates and returns its step 1 text.
func formalStartRun(t *testing.T, srv *Server, id int, runID string) ToolCallResult {
	t.Helper()
	return callToolStdio(t, srv, id, "relman_formal_run_start", map[string]any{
		"target": "pkg/policy",
		"candidates": []map[string]any{
			{"name": "EvaluateStack", "score": 90, "reason": "gate logic"},
			{"name": "helper", "score": 10, "reason": "pure helper"},
		},
		"id": runID,
	})
}

func TestFormalReviewToolsHappyPathThroughNextStep(t *testing.T) {
	srv, store := formalTestServer(t)

	start := formalStartRun(t, srv, 1, "run-happy")
	if start.IsError {
		t.Fatalf("start returned error: %s", start.Content[0].Text)
	}
	startText := start.Content[0].Text
	for _, want := range []string{
		"Formal review run run-happy | step 1 of 5: choose",
		"Candidates (highest score first):",
		"EvaluateStack",
		"packet_sha256: ",
	} {
		if !strings.Contains(startText, want) {
			t.Errorf("start packet missing %q:\n%s", want, startText)
		}
	}
	assertFormalASCII(t, "start packet", startText)
	chooseDigest := formalPacketDigest(t, startText)

	status := callToolStdio(t, srv, 2, "relman_formal_status", map[string]any{"run": "run-happy"})
	if status.IsError {
		t.Fatalf("status returned error: %s", status.Content[0].Text)
	}
	if got := formalPacketDigest(t, status.Content[0].Text); got != chooseDigest {
		t.Fatalf("status digest = %s, want %s", got, chooseDigest)
	}
	if !strings.Contains(status.Content[0].Text, "step 1 of 5: choose") {
		t.Fatalf("status without step should default to the open step:\n%s", status.Content[0].Text)
	}

	choose := callToolStdio(t, srv, 3, "relman_formal_decide", map[string]any{
		"run":         "run-happy",
		"step":        "choose",
		"decision":    "approve",
		"reviewer":    "Zoe Müller",
		"selected":    []int{1},
		"packet_hash": chooseDigest,
	})
	if choose.IsError {
		t.Fatalf("choose decision returned error: %s", choose.Content[0].Text)
	}
	chooseText := choose.Content[0].Text
	for _, want := range []string{
		"Decision recorded. Reviewer is self-declared and not authenticated.",
		"run=run-happy step=choose decision=approve",
		"Step choose is complete.",
		"step 2 of 5: model",
	} {
		if !strings.Contains(chooseText, want) {
			t.Errorf("choose result missing %q:\n%s", want, chooseText)
		}
	}
	assertFormalASCII(t, "choose decision result", chooseText)
	modelDigest := formalPacketDigest(t, chooseText)

	model := callToolStdio(t, srv, 4, "relman_formal_decide", map[string]any{
		"run":         "run-happy",
		"step":        "model",
		"decision":    "approve",
		"reviewer":    "Zoe Müller",
		"packet_hash": modelDigest,
	})
	if model.IsError {
		t.Fatalf("model decision returned error: %s", model.Content[0].Text)
	}
	if !strings.Contains(model.Content[0].Text, "step 3 of 5: fidelity") {
		t.Fatalf("model decision should return the fidelity packet:\n%s", model.Content[0].Text)
	}
	assertFormalASCII(t, "model decision result", model.Content[0].Text)

	store.mu.Lock()
	gotRows := len(store.decisions)
	store.mu.Unlock()
	if gotRows != 2 {
		t.Fatalf("decision trail rows = %d, want 2", gotRows)
	}
}

func TestFormalReviewDecideRejectsMissingOrBlankReviewer(t *testing.T) {
	srv, store := formalTestServer(t)
	start := formalStartRun(t, srv, 1, "run-reviewer")
	digest := formalPacketDigest(t, start.Content[0].Text)

	cases := map[string]map[string]any{
		"missing reviewer": {
			"run": "run-reviewer", "step": "choose", "decision": "approve",
			"selected": []int{1}, "packet_hash": digest,
		},
		"blank reviewer after trim": {
			"run": "run-reviewer", "step": "choose", "decision": "approve",
			"reviewer": "   \t ", "selected": []int{1}, "packet_hash": digest,
		},
	}
	id := 10
	for name, args := range cases {
		id++
		res := callToolStdio(t, srv, id, "relman_formal_decide", args)
		if !res.IsError {
			t.Fatalf("%s: expected error, got %s", name, res.Content[0].Text)
		}
		if !strings.Contains(res.Content[0].Text, "reviewer is required") {
			t.Errorf("%s: error = %q, want reviewer instruction", name, res.Content[0].Text)
		}
	}

	store.mu.Lock()
	gotRows := len(store.decisions)
	store.mu.Unlock()
	if gotRows != 0 {
		t.Fatalf("rejected decisions wrote %d trail rows, want 0", gotRows)
	}
}

func TestFormalReviewDecideRequiresPacketHashWithInstruction(t *testing.T) {
	srv, store := formalTestServer(t)
	formalStartRun(t, srv, 1, "run-hash")

	cases := map[string]string{
		"missing packet_hash": "",
		"blank packet_hash":   "   ",
	}
	id := 20
	for name, hash := range cases {
		id++
		res := callToolStdio(t, srv, id, "relman_formal_decide", map[string]any{
			"run": "run-hash", "step": "choose", "decision": "approve",
			"reviewer": "Alice", "selected": []int{1}, "packet_hash": hash,
		})
		if !res.IsError {
			t.Fatalf("%s: expected error, got %s", name, res.Content[0].Text)
		}
		text := res.Content[0].Text
		if !strings.Contains(text, "packet_hash is required") || !strings.Contains(text, "relman_formal_status") {
			t.Errorf("%s: error = %q, want instruction to call relman_formal_status", name, text)
		}
	}

	store.mu.Lock()
	gotRows := len(store.decisions)
	store.mu.Unlock()
	if gotRows != 0 {
		t.Fatalf("rejected decisions wrote %d trail rows, want 0", gotRows)
	}
}

func TestFormalReviewDecideRejectsStalePacketHash(t *testing.T) {
	srv, store := formalTestServer(t)
	start := formalStartRun(t, srv, 1, "run-stale")
	staleDigest := formalPacketDigest(t, start.Content[0].Text)

	choose := callToolStdio(t, srv, 2, "relman_formal_decide", map[string]any{
		"run": "run-stale", "step": "choose", "decision": "approve",
		"reviewer": "Alice", "selected": []int{1}, "packet_hash": staleDigest,
	})
	if choose.IsError {
		t.Fatalf("choose decision returned error: %s", choose.Content[0].Text)
	}

	// The step 1 digest is now stale for step 2 (model), so a decision that
	// reuses it must be refused.
	res := callToolStdio(t, srv, 3, "relman_formal_decide", map[string]any{
		"run": "run-stale", "step": "model", "decision": "approve",
		"reviewer": "Alice", "packet_hash": staleDigest,
	})
	if !res.IsError {
		t.Fatalf("stale packet hash accepted: %s", res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, "packet hash mismatch") {
		t.Errorf("error = %q, want packet hash mismatch", res.Content[0].Text)
	}

	store.mu.Lock()
	gotRows := len(store.decisions)
	store.mu.Unlock()
	if gotRows != 1 {
		t.Fatalf("trail rows = %d, want 1 (only the accepted choose decision)", gotRows)
	}
}

func TestFormalReviewStatusErrorsAreVerbatim(t *testing.T) {
	srv, _ := formalTestServer(t)

	res := callToolStdio(t, srv, 1, "relman_formal_status", map[string]any{"run": "no-such-run"})
	if !res.IsError {
		t.Fatalf("unknown run accepted: %s", res.Content[0].Text)
	}
	if res.Content[0].Text != `run "no-such-run" not found` {
		t.Errorf("error = %q, want verbatim formalreview error", res.Content[0].Text)
	}

	res = callToolStdio(t, srv, 2, "relman_formal_status", map[string]any{})
	if !res.IsError || res.Content[0].Text != "run is required" {
		t.Errorf("missing run: error = %+v", res)
	}
}

func TestFormalReviewDecideKeepsDecisionErrorsVerbatim(t *testing.T) {
	srv, _ := formalTestServer(t)
	formalStartRun(t, srv, 1, "run-order")

	// Deciding the verdict step before the choose step must fail with the
	// formalreview ordering message, unchanged.
	res := callToolStdio(t, srv, 2, "relman_formal_decide", map[string]any{
		"run": "run-order", "step": "verdict", "decision": "accept",
		"reviewer": "Alice", "packet_hash": strings.Repeat("0", 64),
	})
	if !res.IsError {
		t.Fatalf("out-of-order decision accepted: %s", res.Content[0].Text)
	}
	want := `step "verdict" is out of order: decide step "choose" first`
	if res.Content[0].Text != want {
		t.Errorf("error = %q, want %q", res.Content[0].Text, want)
	}
}

func TestFormalReviewToolsAreRegistered(t *testing.T) {
	srv, _ := formalTestServer(t)
	seen := map[string]bool{}
	for _, def := range srv.toolDefinitions() {
		seen[def.Name] = true
	}
	for _, name := range []string{"relman_formal_run_start", "relman_formal_status", "relman_formal_decide"} {
		if !seen[name] {
			t.Errorf("tool %s is not registered", name)
		}
	}
	// The stored step names must match the packet protocol.
	if len(formalreview.StepNames) != 5 {
		t.Fatalf("StepNames has %d entries, want 5", len(formalreview.StepNames))
	}
}
