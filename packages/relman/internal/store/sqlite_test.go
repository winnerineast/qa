package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func sampleRepo() domain.RepoRef {
	return domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "agency/team",
		Name:      "service",
	}
}

func TestSQLitePersistenceAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sub", "relman.db")
	tsvPath := filepath.Join(dir, "audit", "decisions.tsv")

	ctx := context.Background()
	st, err := Open(dbPath, tsvPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Default trust mode before setting must be supervised.
	mode, err := st.GetTrustMode(ctx)
	if err != nil {
		t.Fatalf("GetTrustMode default: %v", err)
	}
	if mode != domain.TrustSupervised {
		t.Fatalf("default trust mode = %q, want supervised", mode)
	}
	if err := st.SetTrustMode(ctx, domain.TrustAuto, "lead-eng", "staging rollout"); err != nil {
		t.Fatalf("SetTrustMode: %v", err)
	}

	// Save multiple verdicts across timestamps and blocking levels.
	repo := sampleRepo()
	t1 := time.Date(2026, 11, 21, 1, 0, 0, 0, time.UTC)
	t2 := t1.Add(500 * time.Millisecond)
	t3 := t1.Add(1 * time.Second)

	v1 := domain.VerificationVerdict{
		ID:            "v1",
		Repo:          repo,
		CRNumber:      101,
		HeadSHA:       "sha1",
		PatchID:       "patch-shared",
		Level:         domain.VerifyUnitTest,
		VerifierActor: "verifier-a",
		AuthorActor:   "dev-1",
		Summary:       "unit tests green",
		EvidencePaths: []string{"logs/unit.txt"},
		CreatedAt:     t1,
	}
	v2 := domain.VerificationVerdict{
		ID:            "v2",
		Repo:          repo,
		CRNumber:      101,
		HeadSHA:       "sha2",
		PatchID:       "patch-shared",
		Level:         domain.VerifyBlocked,
		VerifierActor: "verifier-b",
		AuthorActor:   "dev-1",
		Summary:       "infra timeout",
		CreatedAt:     t2,
	}
	v3 := domain.VerificationVerdict{
		ID:            "v3",
		Repo:          repo,
		CRNumber:      101,
		HeadSHA:       "sha3",
		PatchID:       "patch-latest",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "verifier-c",
		VerifierModel: "gemini-4",
		AuthorActor:   "dev-1",
		Summary:       "live UI checked",
		EvidencePaths: []string{"proof/before.png", "proof/after.png"},
		CreatedAt:     t3,
	}
	for _, v := range []domain.VerificationVerdict{v1, v2, v3} {
		if err := st.SaveVerdict(ctx, v); err != nil {
			t.Fatalf("SaveVerdict(%s): %v", v.ID, err)
		}
	}

	// Raise and clear Andon.
	raisedAt := time.Date(2026, 11, 21, 2, 0, 0, 0, time.UTC)
	if err := st.RaiseAndon(ctx, domain.AndonState{
		Reason:   "prod smoke failed",
		RaisedBy: "verifier-c",
		AgentID:  "agent-7",
		RaisedAt: &raisedAt,
	}); err != nil {
		t.Fatalf("RaiseAndon: %v", err)
	}

	// Record countersign.
	if err := st.RecordCountersign(ctx, domain.CountersignRecord{
		ID:              "cs-1",
		Repo:            repo,
		CRNumber:        101,
		GateName:        "lcp-budget",
		Justification:   "one-time migration asset",
		VerifierProof:   "p95 +4ms",
		RequestedBy:     "dev-1",
		CountersignedBy: "staff-reviewer",
		CreatedAt:       t3,
	}); err != nil {
		t.Fatalf("RecordCountersign: %v", err)
	}

	if err := st.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: t3,
		Phase:     "policy",
		Decision:  "allow",
		Why:       "all gates green",
		Evidence:  "v3",
		Result:    "READY",
	}); err != nil {
		t.Fatalf("AppendDecision: %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close first handle: %v", err)
	}

	// Reopen and verify all persisted state.
	reopened, err := Open(dbPath, tsvPath)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("Close reopened handle: %v", err)
		}
	}()

	gotMode, err := reopened.GetTrustMode(ctx)
	if err != nil || gotMode != domain.TrustAuto {
		t.Fatalf("reopened trust mode = %q, err=%v; want auto", gotMode, err)
	}

	latest, err := reopened.LatestVerdict(ctx, repo, 101)
	if err != nil || latest == nil || latest.ID != "v3" || len(latest.EvidencePaths) != 2 {
		t.Fatalf("LatestVerdict = %+v, err=%v", latest, err)
	}

	// VerdictByPatchID prefers non-blocking v1 over newer blocking v2 for "patch-shared".
	byPatch, err := reopened.VerdictByPatchID(ctx, repo, "PATCH-SHARED")
	if err != nil || byPatch == nil || byPatch.ID != "v1" {
		t.Fatalf("VerdictByPatchID = %+v, err=%v; want v1", byPatch, err)
	}

	// Missing verdict returns (nil, nil).
	missing, err := reopened.LatestVerdict(ctx, repo, 9999)
	if err != nil || missing != nil {
		t.Fatalf("missing LatestVerdict = %+v, err=%v", missing, err)
	}
	missingPatch, err := reopened.VerdictByPatchID(ctx, repo, "nonexistent")
	if err != nil || missingPatch != nil {
		t.Fatalf("missing VerdictByPatchID = %+v, err=%v", missingPatch, err)
	}
	emptyPatch, err := reopened.VerdictByPatchID(ctx, repo, "   ")
	if err != nil || emptyPatch != nil {
		t.Fatalf("empty VerdictByPatchID = %+v, err=%v", emptyPatch, err)
	}

	// Blocking-only patch ID falls back to latest blocking verdict.
	if err := reopened.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "v-block-only",
		Repo:          repo,
		CRNumber:      102,
		HeadSHA:       "sha-blk",
		PatchID:       "patch-blocked-only",
		Level:         domain.VerifyFailed,
		VerifierActor: "verifier-d",
		AuthorActor:   "dev-2",
		Summary:       "smoke failed",
		CreatedAt:     t3.Add(time.Second),
	}); err != nil {
		t.Fatalf("SaveVerdict(v-block-only): %v", err)
	}
	blkOnly, err := reopened.VerdictByPatchID(ctx, repo, "patch-blocked-only")
	if err != nil || blkOnly == nil || blkOnly.ID != "v-block-only" {
		t.Fatalf("blocking fallback VerdictByPatchID = %+v, err=%v", blkOnly, err)
	}

	andon, err := reopened.GetAndon(ctx)
	if err != nil || !andon.Active || andon.Reason != "prod smoke failed" || andon.RaisedBy != "verifier-c" {
		t.Fatalf("reopened Andon = %+v, err=%v", andon, err)
	}

	clearedAt := time.Date(2026, 11, 21, 2, 15, 0, 0, time.UTC)
	if err := reopened.ClearAndon(ctx, "release-lead", clearedAt); err != nil {
		t.Fatalf("ClearAndon: %v", err)
	}
	cleared, err := reopened.GetAndon(ctx)
	if err != nil || cleared.Active || cleared.ClearedBy != "release-lead" || cleared.ClearedAt == nil || !cleared.ClearedAt.Equal(clearedAt) {
		t.Fatalf("cleared Andon = %+v, err=%v", cleared, err)
	}

	csList, err := reopened.ListCountersigns(ctx, repo, 101)
	if err != nil || len(csList) != 1 || csList[0].GateName != "lcp-budget" {
		t.Fatalf("ListCountersigns = %+v, err=%v", csList, err)
	}
}

func TestStoreValidationAndSoDRejections(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "val.db"), "")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	repo := sampleRepo()

	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "bad-sod",
		Repo:          repo,
		CRNumber:      1,
		HeadSHA:       "abc",
		PatchID:       "p1",
		Level:         domain.VerifyUnitTest,
		VerifierActor: "alice",
		AuthorActor:   "Alice",
	}); err == nil {
		t.Fatal("expected SaveVerdict SoD rejection")
	}

	if err := st.RecordCountersign(ctx, domain.CountersignRecord{
		ID:              "bad-cs",
		Repo:            repo,
		CRNumber:        1,
		GateName:        "gate",
		Justification:   "need it",
		VerifierProof:   "proof",
		RequestedBy:     "alice",
		CountersignedBy: "ALICE",
	}); err == nil {
		t.Fatal("expected RecordCountersign SoD rejection")
	}

	if err := st.SetTrustMode(ctx, domain.TrustMode("yolo"), "actor", "test"); err == nil {
		t.Fatal("expected SetTrustMode invalid mode rejection")
	}

	// Host matching is case-insensitive across verdicts and countersigns.
	mixedHost := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "GitHub.IBM.com", Namespace: "org", Name: "app"}
	lowerHost := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}
	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "case-v",
		Repo:          mixedHost,
		CRNumber:      9,
		HeadSHA:       "sha-9",
		PatchID:       "patch-9",
		Level:         domain.VerifyUnitTest,
		VerifierActor: "bob",
		AuthorActor:   "alice",
		Summary:       "case check",
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict mixedHost: %v", err)
	}
	gotLatest, err := st.LatestVerdict(ctx, lowerHost, 9)
	if err != nil || gotLatest == nil || gotLatest.ID != "case-v" {
		t.Fatalf("LatestVerdict case-insensitive host = %+v, err=%v", gotLatest, err)
	}
	gotPatch, err := st.VerdictByPatchID(ctx, lowerHost, "patch-9")
	if err != nil || gotPatch == nil || gotPatch.ID != "case-v" {
		t.Fatalf("VerdictByPatchID case-insensitive host = %+v, err=%v", gotPatch, err)
	}
	if err := st.RecordCountersign(ctx, domain.CountersignRecord{
		ID:              "case-cs",
		Repo:            mixedHost,
		CRNumber:        9,
		GateName:        "gate",
		Justification:   "ok",
		VerifierProof:   "proof",
		RequestedBy:     "alice",
		CountersignedBy: "lead",
		CreatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordCountersign mixedHost: %v", err)
	}
	csGot, err := st.ListCountersigns(ctx, lowerHost, 9)
	if err != nil || len(csGot) != 1 || csGot[0].ID != "case-cs" {
		t.Fatalf("ListCountersigns case-insensitive host = %+v, err=%v", csGot, err)
	}
	if err := st.SetTrustMode(ctx, domain.TrustAuto, "", "test"); err == nil {
		t.Fatal("expected SetTrustMode empty actor rejection")
	}
	if err := st.RaiseAndon(ctx, domain.AndonState{Reason: "", RaisedBy: "a"}); err == nil {
		t.Fatal("expected RaiseAndon empty reason rejection")
	}
	if err := st.RaiseAndon(ctx, domain.AndonState{Reason: "r", RaisedBy: ""}); err == nil {
		t.Fatal("expected RaiseAndon empty raisedBy rejection")
	}
	if err := st.ClearAndon(ctx, "", time.Now()); err == nil {
		t.Fatal("expected ClearAndon empty actor rejection")
	}
}

func TestConcurrentAppendDecisionTSVSanitizationAndOrdering(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "decisions.db")
	tsvPath := filepath.Join(dir, "decisions.tsv")

	st, err := Open(dbPath, tsvPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	ctx := context.Background()
	const total = 20
	var wg sync.WaitGroup
	errs := make(chan error, total)

	baseTime := time.Date(2026, 11, 21, 3, 0, 0, 0, time.UTC)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := st.AppendDecision(ctx, domain.DecisionRow{
				Timestamp: baseTime.Add(time.Duration(idx) * time.Second),
				Phase:     fmt.Sprintf("phase\t%d", idx),
				Decision:  "=CMD('calc')",
				Why:       "line1\nline2",
				Evidence:  "+proof.png",
				Result:    "@PASS",
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AppendDecision error: %v", err)
	}

	// Verify newest-first ordering and limit handling.
	top5, err := st.ListDecisions(ctx, 5)
	if err != nil {
		t.Fatalf("ListDecisions(5): %v", err)
	}
	if len(top5) != 5 {
		t.Fatalf("len(ListDecisions(5)) = %d, want 5", len(top5))
	}

	allRows, err := st.ListDecisions(ctx, 0)
	if err != nil {
		t.Fatalf("ListDecisions(0): %v", err)
	}
	if len(allRows) != total {
		t.Fatalf("len(ListDecisions(0)) = %d, want %d", len(allRows), total)
	}
	for i := 0; i < len(top5); i++ {
		if top5[i] != allRows[i] {
			t.Fatalf("top5[%d] != allRows[%d]", i, i)
		}
	}

	// Verify TSV header uniqueness and formula-injection escaping.
	rawTSV, err := os.ReadFile(tsvPath)
	if err != nil {
		t.Fatalf("ReadFile TSV: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(rawTSV), "\n"), "\n")
	if len(lines) != total+1 {
		t.Fatalf("TSV line count = %d, want %d", len(lines), total+1)
	}
	if lines[0] != domain.TSVHeader {
		t.Fatalf("TSV header = %q, want %q", lines[0], domain.TSVHeader)
	}
	for i := 1; i < len(lines); i++ {
		cols := strings.Split(lines[i], "\t")
		if len(cols) != 6 {
			t.Fatalf("row %d has %d columns: %q", i, len(cols), lines[i])
		}
		if cols[2] != "'=CMD('calc')" {
			t.Errorf("row %d decision not sanitized: %q", i, cols[2])
		}
		if cols[3] != "line1 line2" {
			t.Errorf("row %d why not sanitized: %q", i, cols[3])
		}
		if cols[4] != "'+proof.png" {
			t.Errorf("row %d evidence not sanitized: %q", i, cols[4])
		}
		if cols[5] != "'@PASS" {
			t.Errorf("row %d result not sanitized: %q", i, cols[5])
		}
	}

	// Verify clean Close releases all WAL locks on Windows.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("Windows file lock prevented RemoveAll(%s): %v", dir, err)
	}
}

func TestMemoryStoreBasicLifecycle(t *testing.T) {
	st, err := Open(":memory:", "")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close(:memory:): %v", err)
		}
	}()

	ctx := context.Background()
	mode, err := st.GetTrustMode(ctx)
	if err != nil || mode != domain.TrustSupervised {
		t.Fatalf("GetTrustMode = %q, err=%v", mode, err)
	}
	if err := st.AppendDecision(ctx, domain.DecisionRow{
		Phase:    "init",
		Decision: "start",
		Why:      "memory store check",
		Evidence: "none",
		Result:   "OK",
	}); err != nil {
		t.Fatalf("AppendDecision(:memory:): %v", err)
	}
	rows, err := st.ListDecisions(ctx, 10)
	if err != nil || len(rows) != 1 || rows[0].Phase != "init" {
		t.Fatalf("ListDecisions(:memory:) = %+v, err=%v", rows, err)
	}
}
