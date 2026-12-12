package evolve

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func openTestSIMService(t *testing.T) (*SIMService, *store.DualSIMStore) {
	t.Helper()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "sim.db"), "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dual := store.NewDualSIMStore(st, filepath.Join(tmp, ".relman", "sim"))
	svc, err := NewSIMService(dual)
	if err != nil {
		t.Fatalf("NewSIMService: %v", err)
	}
	return svc, dual
}

func TestSIMServiceCrossModelDriftDetection(t *testing.T) {
	ctx := context.Background()
	svc, _ := openTestSIMService(t)
	now := time.Now().UTC()

	// Record 2 successful attempts on Claude Sonnet.
	for i := 0; i < 2; i++ {
		cl, err := svc.RecordAttempt(ctx, "auth-header-leak", "auth", domain.SIMAttempt{
			Rationale:       "Enforce cross-origin Authorization stripping",
			PredictedEffect: "Block cross-origin auth forwarding",
			ObservedEffect:  "Passed all auth tests",
			DeltaTP:         1,
			ModelServed:     "claude-sonnet-4",
			Outcome:         domain.SIMOutcomePromoted,
			TargetSurface:   domain.SurfaceLens,
			CreatedAt:       now.Add(time.Duration(i) * time.Second),
		})
		if err != nil {
			t.Fatalf("RecordAttempt claude %d: %v", i, err)
		}
		if cl.ModelDriftFlag {
			t.Fatalf("expected no drift with only one served model, got drifted=true")
		}
	}

	// Record 2 failed attempts on Gemini for the same cluster -> triggers cross-model drift.
	var finalCluster domain.SIMCluster
	for i := 0; i < 2; i++ {
		cl, err := svc.RecordAttempt(ctx, "auth-header-leak", "auth", domain.SIMAttempt{
			Rationale:       "Broad auth regex reminder",
			PredictedEffect: "Catch missing auth guard",
			ObservedEffect:  "False positives on health routes",
			DeltaFP:         2,
			ModelServed:     "gemini-3-flash",
			Outcome:         domain.SIMOutcomeRejected,
			TargetSurface:   domain.SurfaceLens,
			CreatedAt:       now.Add(time.Duration(10+i) * time.Second),
		})
		if err != nil {
			t.Fatalf("RecordAttempt gemini %d: %v", i, err)
		}
		finalCluster = cl
	}

	if !finalCluster.ModelDriftFlag {
		t.Fatalf("expected ModelDriftFlag=true after 1.00 vs 0.00 cross-model gap, got %+v", finalCluster)
	}
	if finalCluster.Occurrences != 4 {
		t.Fatalf("Occurrences = %d, want 4", finalCluster.Occurrences)
	}

	res, err := svc.Query(ctx, domain.SIMQueryFilter{MistakeClass: "auth-header-leak"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(res.Attempts) != 4 || len(res.Clusters) != 1 || len(res.DriftInfo) != 1 || !res.DriftInfo[0].Drifted {
		t.Fatalf("unexpected Query result: %+v", res)
	}
}

func TestSIMServiceRejectionLedgerDeduplicationAndIffEscape(t *testing.T) {
	ctx := context.Background()
	svc, _ := openTestSIMService(t)
	cid := ComputeClusterID("error-swallowing", "persistence")

	recorded, err := svc.RecordRejection(ctx, domain.RejectionEntry{
		ClusterID:       cid,
		TargetSurface:   domain.SurfaceLens,
		ProposalSummary: "Flag every assignment using underscore identifier",
		FailureMode:     domain.RejectOverTrigger,
		EvidenceRef:     "fp-09-go-keep-list",
	})
	if err != nil {
		t.Fatalf("RecordRejection: %v", err)
	}

	// Same proposal with extra whitespace / casing must hit RejectionLedger.
	found, fpSame, err := svc.CheckDuplicateRejection(ctx, cid, domain.SurfaceLens, "  flag  EVERY assignment using   underscore identifier ", "")
	if err != nil {
		t.Fatalf("CheckDuplicateRejection(same): %v", err)
	}
	if found == nil || fpSame != recorded.Fingerprint {
		t.Fatalf("expected duplicate rejection match %q, got found=%+v fp=%q", recorded.Fingerprint, found, fpSame)
	}

	// Narrowed variant carrying an explicit [iff] condition must get a distinct fingerprint and pass.
	narrowed, fpNarrow, err := svc.CheckDuplicateRejection(ctx, cid, domain.SurfaceLens, "Flag every assignment using underscore identifier", "ext == .go && inside_func == true")
	if err != nil {
		t.Fatalf("CheckDuplicateRejection(narrowed): %v", err)
	}
	if narrowed != nil || fpNarrow == recorded.Fingerprint {
		t.Fatalf("expected distinct non-blocked fingerprint for narrowed [iff], got narrowed=%+v fp=%q", narrowed, fpNarrow)
	}
}

func TestFilterCorrectSuggestionsBlocksRejectedProposals(t *testing.T) {
	ctx := context.Background()
	svc, _ := openTestSIMService(t)

	suggestions := AnalyzeLessons([]ReviewLesson{
		{
			ID:       "sql-concat",
			Kind:     LessonMissedBug,
			File:     "app/store.py",
			Pattern:  "sql concat",
			Summary:  "Unsanitized SQL string interpolation",
		},
		{
			ID:       "auth-admin",
			Kind:     LessonMissedBug,
			File:     "internal/api/admin.go",
			Pattern:  "auth",
			Summary:  "Missing admin middleware",
		},
	})
	if len(suggestions) != 2 {
		t.Fatalf("expected 2 suggestions, got %d", len(suggestions))
	}

	sqlSug := suggestions[0]
	cid := ComputeClusterID(sqlSug.MistakeClass, sqlSug.SuggestedRiskSurface)
	if _, err := svc.RecordRejection(ctx, domain.RejectionEntry{
		ClusterID:       cid,
		TargetSurface:   SuggestionTargetSurface(sqlSug),
		ProposalSummary: sqlSug.ChecklistRule,
		FailureMode:     domain.RejectOverTrigger,
		EvidenceRef:     "previous eval regression",
	}); err != nil {
		t.Fatalf("RecordRejection: %v", err)
	}

	kept, blocked, err := svc.FilterCorrectSuggestions(ctx, suggestions)
	if err != nil {
		t.Fatalf("FilterCorrectSuggestions: %v", err)
	}
	if len(kept) != 1 || len(blocked) != 1 {
		t.Fatalf("expected 1 kept and 1 blocked, got kept=%d blocked=%d", len(kept), len(blocked))
	}
	if blocked[0].ClusterID != cid || kept[0].SuggestedRiskSurface != "auth" {
		t.Fatalf("unexpected filter split: kept=%+v blocked=%+v", kept, blocked)
	}
}
