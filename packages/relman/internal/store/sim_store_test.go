package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestSQLiteAndDualSIMStoreRoundTripAndRedaction(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	db1Path := filepath.Join(tmpDir, "primary.db")
	mirrorDir := filepath.Join(tmpDir, ".relman", "sim")

	t.Setenv("GITHUB_TOKEN", "ghp_super_secret_token_value")

	st1, err := Open(db1Path, "")
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	defer st1.Close()

	dual := NewDualSIMStore(st1, mirrorDir)
	now := time.Now().UTC()

	cluster := domain.SIMCluster{
		ClusterID:      "clu-error-swallowing",
		MistakeClass:   "error-swallowing",
		RiskSurface:    "persistence",
		Signature:      "ignored error with token ghp_super_secret_token_value",
		Occurrences:    3,
		ModelDriftFlag: true,
		UpdatedAt:      now,
	}
	if err := dual.UpsertSIMCluster(ctx, cluster); err != nil {
		t.Fatalf("UpsertSIMCluster: %v", err)
	}

	attempt := domain.SIMAttempt{
		AttemptID:       "att-001",
		ClusterID:       "clu-error-swallowing",
		TargetSurface:   domain.SurfaceLens,
		PatchHash:       "sha256:abc123",
		Rationale:       "Enforce explicit error handling using ghp_super_secret_token_value",
		PredictedEffect: "Catch ignored errors without breaking tests",
		ObservedEffect:  "Caught 2 real bugs and 0 false positives",
		DeltaTP:         2,
		DeltaFP:         0,
		DeltaFN:         0,
		DeltaCostBytes:  180,
		ModelRequested:  "claude-sonnet-4",
		ModelServed:     "claude-sonnet-4",
		HostRuntime:     "antigravity",
		IffCondition:    "ext == .py",
		Outcome:         domain.SIMOutcomePromoted,
		CreatedAt:       now,
	}
	if err := dual.RecordSIMAttempt(ctx, attempt); err != nil {
		t.Fatalf("RecordSIMAttempt: %v", err)
	}

	rej := domain.RejectionEntry{
		Fingerprint:     "fp-001",
		ClusterID:       "clu-error-swallowing",
		TargetSurface:   domain.SurfaceProse,
		ProposalSummary: "Block all underscore assignments",
		FailureMode:     domain.RejectOverTrigger,
		EvidenceRef:     "review_bench/fp-09 token=ghp_super_secret_token_value",
		CreatedAt:       now,
	}
	if err := dual.RecordRejection(ctx, rej); err != nil {
		t.Fatalf("RecordRejection: %v", err)
	}

	trace := domain.ReplayTrace{
		TraceID:      "tr-001",
		DiffBytes:    1024,
		ChangedFiles: 3,
		RiskSurfaces: []string{"persistence"},
		LayerObs: []domain.ReplayLayerObs{
			{Layer: domain.LayerDeslop, Findings: 1, Dropped: 0, DurationMs: 12},
		},
		TotalMS:    15,
		RecordedAt: now,
	}
	if err := dual.RecordReplayTrace(ctx, trace); err != nil {
		t.Fatalf("RecordReplayTrace: %v", err)
	}

	// Verify secret redaction in written mirror files.
	rawAttempts, err := os.ReadFile(filepath.Join(mirrorDir, mirrorAttemptsFile))
	if err != nil {
		t.Fatalf("read mirror attempts.jsonl: %v", err)
	}
	if strings.Contains(string(rawAttempts), "ghp_super_secret_token_value") || !strings.Contains(string(rawAttempts), "[REDACTED]") {
		t.Fatalf("secret leaked or not redacted in attempts.jsonl: %s", string(rawAttempts))
	}

	// Sync mirror into a brand-new SQLite database to verify rebuild/rehydration.
	db2Path := filepath.Join(tmpDir, "rebuilt.db")
	st2, err := Open(db2Path, "")
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	defer st2.Close()

	dual2 := NewDualSIMStore(st2, mirrorDir)
	stats, err := dual2.SyncFromMirror(ctx)
	if err != nil {
		t.Fatalf("SyncFromMirror: %v", err)
	}
	if stats.Clusters != 1 || stats.Attempts != 1 || stats.Rejections != 1 || stats.ReplayTraces != 1 {
		t.Fatalf("unexpected SIMSyncStats: %+v", stats)
	}

	gotAttempts, err := dual2.ListSIMAttempts(ctx, domain.SIMQueryFilter{MistakeClass: "error-swallowing"})
	if err != nil || len(gotAttempts) != 1 || gotAttempts[0].AttemptID != "att-001" {
		t.Fatalf("ListSIMAttempts(MistakeClass) = (%+v, %v), want 1 record", gotAttempts, err)
	}
	gotRej, err := dual2.FindRejection(ctx, "fp-001")
	if err != nil || gotRej == nil || gotRej.FailureMode != domain.RejectOverTrigger {
		t.Fatalf("FindRejection = (%+v, %v)", gotRej, err)
	}
	gotTraces, err := dual2.ListReplayTraces(ctx, 10)
	if err != nil || len(gotTraces) != 1 || gotTraces[0].TraceID != "tr-001" {
		t.Fatalf("ListReplayTraces = (%+v, %v)", gotTraces, err)
	}

	exportStats, err := dual2.ExportToMirror(ctx)
	if err != nil || exportStats.Attempts != 1 || exportStats.Rejections != 1 {
		t.Fatalf("ExportToMirror = (%+v, %v)", exportStats, err)
	}
}
