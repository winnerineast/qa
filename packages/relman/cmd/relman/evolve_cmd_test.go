package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func TestCLIEvolveSIMRecordExportSyncAndQuery(t *testing.T) {
	tmp := t.TempDir()
	data1 := filepath.Join(tmp, "data1")
	data2 := filepath.Join(tmp, "data2")
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".relman.yaml"), []byte("simMirrorDir: .relman/sim\n"), 0o644); err != nil {
		t.Fatalf("write .relman.yaml: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{
		"evolve", "sim", "record",
		"--data-dir", data1,
		"--repo-dir", repoDir,
		"--mistake-class", "error-swallowing",
		"--risk-surface", "persistence",
		"--surface", "lens",
		"--rationale", "Reject discarded sql.Close error",
		"--predicted", "Zero false positives",
		"--observed", "Verified clean",
		"--model", "claude-sonnet-4",
		"--outcome", "promoted",
		"--json",
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve sim record failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"evolve", "sim", "record",
		"--kind", "rejection",
		"--data-dir", data1,
		"--repo-dir", repoDir,
		"--mistake-class", "error-swallowing",
		"--risk-surface", "persistence",
		"--surface", "prose",
		"--summary", "Ban all underscores",
		"--failure-mode", "over_trigger",
		"--evidence", "fp-09",
		"--json",
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve sim record rejection failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"evolve", "sim", "export",
		"--data-dir", data1,
		"--repo-dir", repoDir,
		"--json",
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve sim export failed (%d): %s", code, errBuf.String())
	}
	var exportStats store.SIMSyncStats
	if err := json.Unmarshal(out.Bytes(), &exportStats); err != nil {
		t.Fatalf("decode export stats: %v", err)
	}
	if exportStats.Clusters != 1 || exportStats.Attempts != 1 || exportStats.Rejections != 1 {
		t.Fatalf("unexpected export stats: %+v", exportStats)
	}

	// Sync into a fresh SQLite data-dir and query back.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"evolve", "sim", "sync",
		"--data-dir", data2,
		"--repo-dir", repoDir,
		"--json",
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve sim sync failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"evolve", "sim", "query",
		"--data-dir", data2,
		"--mistake-class", "error-swallowing",
		"--surface", "lens",
		"--json",
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve sim query failed (%d): %s", code, errBuf.String())
	}
	var qRes evolve.SIMQueryResult
	if err := json.Unmarshal(out.Bytes(), &qRes); err != nil {
		t.Fatalf("decode SIMQueryResult: %v", err)
	}
	if len(qRes.Attempts) != 1 || len(qRes.Clusters) != 1 || len(qRes.Rejections) != 1 {
		t.Fatalf("unexpected queried SIM result: %+v", qRes)
	}
}

func TestCLIEvolveGateAndPrune(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	reqFile := filepath.Join(tmp, "gate_req.json")
	payload, _ := json.Marshal(evolve.HarnessGateRequest{
		MistakeClass:    "error-swallowing",
		RiskSurface:     "persistence",
		TargetSurface:   "lens",
		ProposalSummary: "Scoped error check in lenses.yaml",
		Rationale:       "Keep 0 always-on bytes",
		PredictedEffect: "Catch bug-01 without FP",
		RecordToSIM:     true,
		GateRequest: evolve.SoftHurtGateRequest{
			ChangedFiles: []string{".relman/lenses.yaml"},
			ProposalText: "Verify error returns",
			EvolveBaseline: []evolve.BenchCaseResult{
				{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
				{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 0.0},
			},
			EvolveCandidate: []evolve.BenchCaseResult{
				{ID: "fp-01", Kind: "fp_trap", Split: "evolve", ObeyScore: 1.0},
				{ID: "bug-01", Kind: "real_bug", Split: "evolve", ObeyScore: 1.0},
			},
		},
	})
	if err := os.WriteFile(reqFile, payload, 0o600); err != nil {
		t.Fatalf("write gate_req.json: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"evolve", "gate", "--data-dir", dataDir, "--request", reqFile, "--json"}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve gate failed (%d): %s", code, errBuf.String())
	}
	var gateOut evolve.HarnessGateOutput
	if err := json.Unmarshal(out.Bytes(), &gateOut); err != nil {
		t.Fatalf("decode HarnessGateOutput: %v", err)
	}
	if gateOut.Verdict.Decision != evolve.GatePromotePendingKetchup || gateOut.KetchupMarkdown == "" {
		t.Fatalf("unexpected CLI gateOut: %+v", gateOut)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"evolve", "prune", "--data-dir", dataDir, "--json"}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve prune failed (%d): %s", code, errBuf.String())
	}

	baseTime := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	dreamReqBytes, _ := json.Marshal(dreamCLIRequest{
		Baseline: domain.ReplayPolicy{
			Name: "serial", PromptBudgetBytes: 32768, MaxParallelLayers: 1, EnableInterrogate: true,
		},
		Candidates: []domain.ReplayPolicy{
			{Name: "parallel-4", PromptBudgetBytes: 32768, MaxParallelLayers: 4, EnableInterrogate: true},
		},
		Traces: []domain.ReplayTrace{
			{TraceID: "t1", RecordedAt: baseTime, LayerObs: []domain.ReplayLayerObs{{Layer: domain.LayerDeslop, FixedCount: 1}}},
			{TraceID: "t2", RecordedAt: baseTime.Add(time.Hour), LayerObs: []domain.ReplayLayerObs{{Layer: domain.LayerDeslop, FixedCount: 1}, {Layer: domain.LayerInterrogate, FixedCount: 2, PromptBytes: 16384}}},
			{TraceID: "t3", RecordedAt: baseTime.Add(2 * time.Hour), LayerObs: []domain.ReplayLayerObs{{Layer: domain.LayerDeslop, FixedCount: 1}, {Layer: domain.LayerInterrogate, FixedCount: 2, PromptBytes: 16384}}},
		},
	})
	dreamFile := filepath.Join(tmp, "dream_req.json")
	if err := os.WriteFile(dreamFile, dreamReqBytes, 0o600); err != nil {
		t.Fatalf("write dream_req.json: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"evolve", "dream", "--request", dreamFile, "--json"}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("evolve dream failed (%d): %s", code, errBuf.String())
	}
	var dRep evolve.DreamReplayReport
	if err := json.Unmarshal(out.Bytes(), &dRep); err != nil {
		t.Fatalf("decode DreamReplayReport: %v", err)
	}
	if dRep.BestPolicy == nil || dRep.BestPolicy.PolicyName != "parallel-4" {
		t.Fatalf("unexpected CLI dream report: %+v", dRep)
	}
}
