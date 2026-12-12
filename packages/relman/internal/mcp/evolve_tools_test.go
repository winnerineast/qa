package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func TestMCPToolSIMRecordAndQueryRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "relman.db")
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".relman.yaml"), []byte("simMirrorDir: .relman/sim\n"), 0o644); err != nil {
		t.Fatalf("write .relman.yaml: %v", err)
	}

	st, err := store.Open(dbPath, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	srv := NewServer(Dependencies{Store: st})

	// 1. Record an attempt via relman_sim_record.
	recArgs, _ := json.Marshal(map[string]any{
		"kind":            "attempt",
		"mistakeClass":    "error-swallowing",
		"riskSurface":     "persistence",
		"targetSurface":   "lens",
		"rationale":       "Add SQL error check",
		"predictedEffect": "Catch discarded db err",
		"observedEffect":  "Clean pass",
		"deltaTp":         1,
		"modelServed":     "claude-sonnet-4",
		"outcome":         "promoted",
		"repoDir":         repoDir,
	})
	recRes := srv.callTool(ctx, "relman_sim_record", recArgs)
	if recRes.IsError || len(recRes.Content) == 0 {
		t.Fatalf("relman_sim_record(attempt) failed: %+v", recRes)
	}

	// 2. Record a rejection entry via relman_sim_record.
	rejArgs, _ := json.Marshal(map[string]any{
		"kind":            "rejection",
		"mistakeClass":    "error-swallowing",
		"riskSurface":     "persistence",
		"targetSurface":   "prose",
		"proposalSummary": "Forbid underscore everywhere",
		"failureMode":     "over_trigger",
		"evidenceRef":     "fp-09",
		"repoDir":         repoDir,
	})
	rejRes := srv.callTool(ctx, "relman_sim_record", rejArgs)
	if rejRes.IsError {
		t.Fatalf("relman_sim_record(rejection) failed: %+v", rejRes)
	}

	// 3. Query on a fresh SQLite DB populated solely from Git mirror via relman_sim_query.
	st2, err := store.Open(filepath.Join(tmp, "fresh.db"), "")
	if err != nil {
		t.Fatalf("open fresh.db: %v", err)
	}
	defer st2.Close()

	srv2 := NewServer(Dependencies{Store: st2})
	queryArgs, _ := json.Marshal(map[string]any{
		"mistakeClass": "error-swallowing",
		"repoDir":      repoDir,
	})
	qRes := srv2.callTool(ctx, "relman_sim_query", queryArgs)
	if qRes.IsError || len(qRes.Content) == 0 {
		t.Fatalf("relman_sim_query failed: %+v", qRes)
	}

	var parsed evolve.SIMQueryResult
	if err := json.Unmarshal([]byte(qRes.Content[0].Text), &parsed); err != nil {
		t.Fatalf("decode SIMQueryResult: %v", err)
	}
	if len(parsed.Clusters) != 1 || len(parsed.Attempts) != 1 || len(parsed.Rejections) != 1 {
		t.Fatalf("unexpected synced SIMQueryResult: %+v", parsed)
	}
}

func TestMCPToolEvolveGate(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "gate.db"), "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	srv := NewServer(Dependencies{Store: st})

	base := []evolve.BenchCaseResult{
		{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 0.0},
	}
	win := []evolve.BenchCaseResult{
		{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
		{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
	}

	gateArgs, _ := json.Marshal(map[string]any{
		"mistakeClass":    "error-swallowing",
		"riskSurface":     "persistence",
		"targetSurface":   "lens",
		"proposalSummary": "Add scoped SQL error check with [iff] ext=.go",
		"rationale":       "Zero always-on bloat",
		"predictedEffect": "Fix bug-01 cleanly",
		"recordToSim":     true,
		"gateRequest": map[string]any{
			"changedFiles":       []string{".relman/lenses.yaml"},
			"proposalText":       "Verify database Close errors inside transactions",
			"deltaAlwaysOnBytes": 0,
			"evolveBaseline":     base,
			"evolveCandidate":    win,
		},
	})
	res := srv.callTool(ctx, "relman_evolve_gate", gateArgs)
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("relman_evolve_gate failed: %+v", res)
	}
	var out evolve.HarnessGateOutput
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("decode HarnessGateOutput: %v", err)
	}
	if out.Verdict.Decision != evolve.GatePromotePendingKetchup || out.KetchupMarkdown == "" {
		t.Fatalf("unexpected HarnessGateOutput: %+v", out)
	}
}

func TestMCPToolDreamReplay(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "dream.db"), "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	baseTime := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if err := st.RecordReplayTrace(ctx, domain.ReplayTrace{
			TraceID:      "tr-" + string(rune('a'+i)),
			DiffBytes:    1000,
			ChangedFiles: 2,
			LayerObs: []domain.ReplayLayerObs{
				{Layer: domain.LayerDeslop, FixedCount: 1},
				{Layer: domain.LayerCommentSicko, FixedCount: 1},
				{Layer: domain.LayerInterrogate, FixedCount: 2, PromptBytes: 16384},
			},
			RecordedAt: baseTime.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatalf("RecordReplayTrace %d: %v", i, err)
		}
	}

	srv := NewServer(Dependencies{Store: st})
	dreamArgs, _ := json.Marshal(map[string]any{
		"baseline": map[string]any{
			"name":              "serial-1",
			"promptBudgetBytes": 32768,
			"maxParallelLayers": 1,
			"enableInterrogate": true,
		},
		"candidates": []any{
			map[string]any{
				"name":              "parallel-4",
				"promptBudgetBytes": 32768,
				"maxParallelLayers": 4,
				"enableInterrogate": true,
			},
		},
	})
	res := srv.callTool(ctx, "relman_dream_replay", dreamArgs)
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("relman_dream_replay failed: %+v", res)
	}
	var report evolve.DreamReplayReport
	if err := json.Unmarshal([]byte(res.Content[0].Text), &report); err != nil {
		t.Fatalf("decode DreamReplayReport: %v", err)
	}
	if report.BestPolicy == nil || report.BestPolicy.PolicyName != "parallel-4" {
		t.Fatalf("expected BestPolicy=parallel-4, got %+v", report)
	}
}
