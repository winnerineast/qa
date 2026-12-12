package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/formalreview"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
)

// plainText is a tool result sent to the host as the text itself, without JSON
// encoding. Formal review packets use it so the reviewer sees the packet text
// unchanged.
type plainText string

// formalReviewIdentityNote is the wording shared by the formal review tools.
const formalReviewIdentityNote = "Reviewer identity is self-declared and not authenticated. The calling agent must not fill in the reviewer field on its own; ask the person in chat for their name."

// formalReviewTools returns the three text-protocol tools for formal review runs.
func (s *Server) formalReviewTools() []toolEntry {
	boolPtr := func(b bool) *bool { return &b }

	decisionValues := []string{
		formalreview.DecisionApprove,
		formalreview.DecisionChanges,
		formalreview.DecisionAccept,
		formalreview.DecisionDismiss,
	}

	return []toolEntry{
		{
			def: ToolDefinition{
				Name:        "relman_formal_run_start",
				Description: "Start a formal code review run for a target and a list of candidate functions. Returns the step 1 (choose) packet as plain text. " + formalReviewIdentityNote,
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"target", "candidates"},
					"properties": map[string]any{
						"target": map[string]any{
							"type":        "string",
							"description": "Label of the code under review, such as a package path.",
						},
						"candidates": map[string]any{
							"type":        "array",
							"minItems":    1,
							"description": "Functions proposed for translation. Candidates are numbered 1..n in the order given.",
							"items": map[string]any{
								"type":     "object",
								"required": []string{"name"},
								"properties": map[string]any{
									"name":   map[string]any{"type": "string"},
									"score":  map[string]any{"type": "integer"},
									"reason": map[string]any{"type": "string"},
								},
							},
						},
						"id": map[string]any{
							"type":        "string",
							"description": "Optional run identifier: 1 to 64 letters, digits, '_' or '-', starting with a letter or digit. Generated when omitted.",
						},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Start Formal Review Run",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleFormalRunStart,
		},
		{
			def: ToolDefinition{
				Name:        "relman_formal_status",
				Description: "Return the packet text for a formal review run step, including its packet_sha256 digest. Omit step to get the first open step. " + formalReviewIdentityNote,
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"run"},
					"properties": map[string]any{
						"run": map[string]any{
							"type":        "string",
							"description": "Run identifier returned by relman_formal_run_start.",
						},
						"step": map[string]any{
							"type":        "string",
							"enum":        formalreview.StepNames,
							"description": "Optional step name. Defaults to the first open step.",
						},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Formal Review Run Status",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleFormalStatus,
		},
		{
			def: ToolDefinition{
				Name:        "relman_formal_decide",
				Description: "Record one reviewer decision on a formal review run step. The packet_hash must be the packet_sha256 digest copied from relman_formal_status for the same step. Returns the decision summary and the next packet. " + formalReviewIdentityNote,
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"run", "step", "decision", "reviewer", "packet_hash"},
					"properties": map[string]any{
						"run": map[string]any{"type": "string"},
						"step": map[string]any{
							"type": "string",
							"enum": formalreview.StepNames,
						},
						"decision": map[string]any{
							"type": "string",
							"enum": decisionValues,
						},
						"reviewer": map[string]any{
							"type":        "string",
							"description": "Name the person typed in chat, passed as given. Self-declared, not authenticated. Never fill this in yourself.",
						},
						"reason": map[string]any{
							"type":        "string",
							"description": "Required for dismiss and for override_mismatch.",
						},
						"selected": map[string]any{
							"type":        "array",
							"items":       map[string]any{"type": "integer", "minimum": 1},
							"description": "Candidate numbers. Required for step choose only.",
						},
						"override_mismatch": map[string]any{
							"type":        "boolean",
							"description": "Set only for a fidelity accept that overrides a mismatch. Requires reason.",
						},
						"packet_hash": map[string]any{
							"type":        "string",
							"description": "The packet_sha256 value copied from the packet text shown for this step. Call relman_formal_status first.",
						},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Record Formal Review Decision",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleFormalDecide,
		},
	}
}

// formalStore opens the formal review store once per server. The decision trail
// is the server's domain store. The data directory is FormalDataDir when set,
// otherwise the per-repository default for the working directory.
func (s *Server) formalStore() (*formalreview.Store, error) {
	s.formalOnce.Do(func() {
		if s.deps.Store == nil {
			s.formalErr = errors.New("store dependency is not configured")
			return
		}
		dir := strings.TrimSpace(s.deps.FormalDataDir)
		if dir == "" {
			wd, err := os.Getwd()
			if err != nil {
				s.formalErr = fmt.Errorf("resolve working directory: %w", err)
				return
			}
			dir = gitctx.DefaultDataDir(wd)
		}
		s.formal, s.formalErr = formalreview.Open(dir, s.deps.Store, nil)
	})
	return s.formal, s.formalErr
}

type formalStartInput struct {
	Target     string               `json:"target"`
	Candidates []formalCandidateArg `json:"candidates"`
	ID         string               `json:"id"`
}

type formalCandidateArg struct {
	Name   string `json:"name"`
	Score  int    `json:"score"`
	Reason string `json:"reason"`
}

func (s *Server) handleFormalRunStart(_ context.Context, args json.RawMessage) (any, error) {
	store, err := s.formalStore()
	if err != nil {
		return nil, formalError(err)
	}
	var in formalStartInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}

	candidates := make([]formalreview.Candidate, 0, len(in.Candidates))
	for i, c := range in.Candidates {
		candidates = append(candidates, formalreview.Candidate{
			Number: i + 1,
			Name:   c.Name,
			Score:  c.Score,
			Reason: c.Reason,
		})
	}

	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = "fr-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	run, err := store.CreateRun(formalreview.CreateInput{
		ID:         id,
		Target:     in.Target,
		Candidates: candidates,
	})
	if err != nil {
		return nil, formalError(err)
	}
	packet, err := store.Packet(run.ID, formalreview.StepChoose)
	if err != nil {
		return nil, formalError(err)
	}
	return plainText(asciiFold(packet.Text)), nil
}

type formalStatusInput struct {
	Run  string `json:"run"`
	Step string `json:"step"`
}

func (s *Server) handleFormalStatus(_ context.Context, args json.RawMessage) (any, error) {
	store, err := s.formalStore()
	if err != nil {
		return nil, formalError(err)
	}
	var in formalStatusInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	runID := strings.TrimSpace(in.Run)
	if runID == "" {
		return nil, errors.New("run is required")
	}
	step := strings.TrimSpace(in.Step)
	if step == "" {
		run, err := store.GetRun(runID)
		if err != nil {
			return nil, formalError(err)
		}
		step = firstOpenFormalStep(run)
	}
	packet, err := store.Packet(runID, step)
	if err != nil {
		return nil, formalError(err)
	}
	return plainText(asciiFold(packet.Text)), nil
}

// firstOpenFormalStep returns the name of the first undecided step, or the last
// step when every step is decided, so a finished run still shows a packet.
func firstOpenFormalStep(run formalreview.Run) string {
	for _, st := range run.Steps {
		if !st.Done {
			return st.Name
		}
	}
	return formalreview.StepVerdict
}

type formalDecideInput struct {
	Run              string `json:"run"`
	Step             string `json:"step"`
	Decision         string `json:"decision"`
	Reviewer         string `json:"reviewer"`
	Reason           string `json:"reason"`
	Selected         []int  `json:"selected"`
	OverrideMismatch bool   `json:"override_mismatch"`
	PacketHash       string `json:"packet_hash"`
}

func (s *Server) handleFormalDecide(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.formalStore()
	if err != nil {
		return nil, formalError(err)
	}
	var in formalDecideInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Reviewer) == "" {
		return nil, errors.New("reviewer is required: ask the person for their name in chat and pass the name they typed. Do not fill it in yourself")
	}
	if strings.TrimSpace(in.PacketHash) == "" {
		return nil, errors.New("packet_hash is required: call relman_formal_status for this run and step, then copy the packet_sha256 value from the packet text into packet_hash")
	}

	result, err := store.Decide(ctx, formalreview.DecisionInput{
		Run:              in.Run,
		Step:             in.Step,
		Decision:         in.Decision,
		Reviewer:         in.Reviewer,
		Reason:           in.Reason,
		Selected:         in.Selected,
		OverrideMismatch: in.OverrideMismatch,
		PacketHash:       in.PacketHash,
		// The MCP transport in this server does not report a session identifier.
		Session: "",
	})
	if err != nil {
		return nil, formalError(err)
	}

	rec := result.Record
	var b strings.Builder
	b.WriteString("Decision recorded. Reviewer is self-declared and not authenticated.\n")
	fmt.Fprintf(&b, "run=%s step=%s decision=%s reviewer=%s packet_sha256=%s\n",
		rec.RunID, rec.Step, rec.Decision, rec.Reviewer, rec.PacketSHA256)
	if rec.Reason != "" {
		fmt.Fprintf(&b, "reason=%s\n", rec.Reason)
	}
	if len(rec.Selected) > 0 {
		parts := make([]string, len(rec.Selected))
		for i, n := range rec.Selected {
			parts[i] = strconv.Itoa(n)
		}
		fmt.Fprintf(&b, "selected=%s\n", strings.Join(parts, ","))
	}
	if rec.OverrideMismatch {
		b.WriteString("override_mismatch=true\n")
	}
	if result.Completed {
		fmt.Fprintf(&b, "Step %s is complete.\n", rec.Step)
	} else {
		fmt.Fprintf(&b, "Step %s is not complete. It is still open.\n", rec.Step)
	}

	if result.NextStep == "" {
		b.WriteString("All five steps are decided. No further decision call is needed.")
	} else {
		next, err := store.Packet(rec.RunID, result.NextStep)
		if err != nil {
			return nil, formalError(err)
		}
		b.WriteString("\n")
		b.WriteString(next.Text)
	}
	return plainText(asciiFold(b.String())), nil
}

// formalError returns err as a tool error. Its text is kept as given, except
// that non-ASCII characters are replaced so every tool result stays ASCII.
func formalError(err error) error {
	return errors.New(asciiFold(err.Error()))
}

// asciiFold maps text to printable ASCII. Newlines are kept, tabs become
// spaces, and any other character outside 0x20..0x7e becomes '?'.
func asciiFold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteByte('\n')
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
