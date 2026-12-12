package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func testRepo() domain.RepoRef {
	return domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
}

func readyEntry(number int, base, head string) domain.StackEntry {
	return domain.StackEntry{
		CR: domain.ChangeRequest{
			Number:         number,
			Title:          "feat: change",
			Author:         "dev-alice",
			BaseBranch:     base,
			HeadBranch:     head,
			HeadSHA:        "sha-" + head,
			PatchID:        "patch-" + head,
			State:          domain.CROpen,
			Mergeability:   domain.Mergeable,
			ReviewDecision: domain.ReviewApproved,
			Approvals: domain.ApprovalState{
				RequiredCount: 1,
				ApprovedBy:    []string{"reviewer-bob"},
			},
			UpdatedAt: time.Now().UTC(),
		},
		Verdict: &domain.VerificationVerdict{
			ID:            "v-" + head,
			Repo:          testRepo(),
			CRNumber:      number,
			HeadSHA:       "sha-" + head,
			PatchID:       "patch-" + head,
			Level:         domain.VerifyUnitTest,
			VerifierActor: "verifier-1",
			AuthorActor:   "dev-alice",
			Summary:       "verified",
			CreatedAt:     time.Now().UTC(),
		},
	}
}

func cfChecksFor(level domain.CFLevel) []domain.PipelineCheck {
	cats := level.RequiredCategories()
	checks := make([]domain.PipelineCheck, 0, len(cats))
	for _, cat := range cats {
		checks = append(checks, domain.PipelineCheck{
			Name:       "sec-" + string(cat),
			Category:   cat,
			Conclusion: domain.CheckSuccess,
			Required:   true,
		})
	}
	return checks
}

func TestEvaluateAllTiersAndExitCodes(t *testing.T) {
	cfg := domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevel1,
		Env:                        domain.EnvStaging,
		RequireIndependentVerifier: true,
	}

	t.Run("Tier 0 Andon Active Exit 8", func(t *testing.T) {
		entry := readyEntry(10, "feat/base", "feat/top")
		entry.CR.Mergeability = domain.Conflicting
		dec := EvaluateSingle(entry, cfg, domain.AndonState{
			Active:   true,
			Reason:   "broken trunk",
			RaisedBy: "oncall-eng",
		})
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 8 {
			t.Fatalf("got status=%s exit=%d, want BLOCKER exit 8", dec.Status, dec.ExitCode)
		}
		if dec.Blocker == nil || dec.Blocker.Kind != domain.BlockerAndonActive {
			t.Fatalf("unexpected blocker: %+v", dec.Blocker)
		}
	})

	t.Run("Empty or All Merged Complete Exit 0", func(t *testing.T) {
		empty := EvaluateStack(nil, cfg, domain.AndonState{})
		if empty.Status != domain.StatusComplete || empty.ExitCode != 0 {
			t.Fatalf("empty stack: got status=%s exit=%d", empty.Status, empty.ExitCode)
		}

		merged := readyEntry(10, "feat/base", "feat/one")
		merged.CR.State = domain.CRMerged
		dec := EvaluateSingle(merged, cfg, domain.AndonState{})
		if dec.Status != domain.StatusComplete || dec.ExitCode != 0 {
			t.Fatalf("all merged: got status=%s exit=%d", dec.Status, dec.ExitCode)
		}
	})

	t.Run("Tier 1 Merge Conflicts Exit 2", func(t *testing.T) {
		entry := readyEntry(11, "feat/base", "feat/11")
		entry.CR.Mergeability = domain.Conflicting
		entry.CR.Checks = cfChecksFor(domain.CFLevel1)
		dec := EvaluateSingle(entry, cfg, domain.AndonState{})
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 2 || dec.Blocker.Kind != domain.BlockerMergeConflicts {
			t.Fatalf("got %+v", dec)
		}
		if dec.Blocker.CRNumber != 11 {
			t.Fatalf("CRNumber = %d, want 11", dec.Blocker.CRNumber)
		}
	})

	t.Run("Tier 2 Unresolved Review Threads Exit 3", func(t *testing.T) {
		entry := readyEntry(12, "feat/base", "feat/12")
		entry.CR.Checks = cfChecksFor(domain.CFLevel1)
		entry.CR.Threads = []domain.ReviewThread{
			{ID: "t1", Author: "bot", Resolved: true, Body: "fixed"},
			{ID: "t2", Author: "reviewer", Resolved: false, Body: "handle nil"},
		}
		dec := EvaluateSingle(entry, cfg, domain.AndonState{})
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 3 || dec.Blocker.Kind != domain.BlockerReviewThreads {
			t.Fatalf("got %+v", dec)
		}
		if dec.Blocker.CRNumber != 12 {
			t.Fatalf("CRNumber = %d, want 12", dec.Blocker.CRNumber)
		}
	})

	t.Run("Tier 3A Failing Required Check Exit 4", func(t *testing.T) {
		entry := readyEntry(13, "feat/base", "feat/13")
		entry.CR.Checks = append(cfChecksFor(domain.CFLevel1), domain.PipelineCheck{
			Name:       "unit-tests",
			Category:   domain.CategoryCI,
			Conclusion: domain.CheckFailure,
			Required:   true,
		})
		dec := EvaluateSingle(entry, cfg, domain.AndonState{})
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 4 || dec.Blocker.Kind != domain.BlockerFailingChecks {
			t.Fatalf("got %+v", dec)
		}

		// Cancelled CF category check even when Required=false triggers Tier 3A.
		entry2 := readyEntry(14, "feat/base", "feat/14")
		entry2.CR.Checks = []domain.PipelineCheck{
			{Name: "sast", Category: domain.CategorySAST, Conclusion: domain.CheckCancelled, Required: false},
		}
		dec2 := EvaluateSingle(entry2, cfg, domain.AndonState{})
		if dec2.Status != domain.StatusBlocker || dec2.ExitCode != 4 || dec2.Blocker.Kind != domain.BlockerFailingChecks {
			t.Fatalf("cancelled CF check: got %+v", dec2)
		}
	})

	t.Run("Tier 3B CF_LEVEL Compliance Gap Exit 4", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			level domain.CFLevel
			drop  domain.CheckCategory
		}{
			{"CF1 missing SAST", domain.CFLevel1, domain.CategorySAST},
			{"CF2 missing DAST", domain.CFLevel2, domain.CategoryDAST},
			{"CF3 missing Signing", domain.CFLevel3, domain.CategorySigning},
			{"CF4 missing SBOM_SLSA", domain.CFLevel4, domain.CategorySBOMSLSA},
		} {
			t.Run(tc.name, func(t *testing.T) {
				entry := readyEntry(15, "feat/base", "feat/15")
				for _, chk := range cfChecksFor(tc.level) {
					if chk.Category != tc.drop {
						entry.CR.Checks = append(entry.CR.Checks, chk)
					}
				}
				cfCfg := cfg
				cfCfg.RequiredCFLevel = tc.level
				dec := EvaluateSingle(entry, cfCfg, domain.AndonState{})
				if dec.Status != domain.StatusBlocker || dec.ExitCode != 4 || dec.Blocker.Kind != domain.BlockerCFComplianceGap {
					t.Fatalf("got %+v", dec)
				}
			})
		}
	})

	t.Run("Tier 4 Merge Gate Exit 6", func(t *testing.T) {
		baseChecks := cfChecksFor(domain.CFLevel1)
		cases := []struct {
			name   string
			mutate func(*domain.ChangeRequest, *domain.PolicyConfig)
		}{
			{"closed CR", func(cr *domain.ChangeRequest, _ *domain.PolicyConfig) { cr.State = domain.CRClosed }},
			{"draft CR", func(cr *domain.ChangeRequest, _ *domain.PolicyConfig) { cr.IsDraft = true }},
			{"changes requested", func(cr *domain.ChangeRequest, _ *domain.PolicyConfig) {
				cr.ReviewDecision = domain.ReviewChangesRequested
			}},
			{"blocked by SoD", func(cr *domain.ChangeRequest, _ *domain.PolicyConfig) { cr.Approvals.BlockedBySoD = true }},
			{"insufficient approvals", func(cr *domain.ChangeRequest, _ *domain.PolicyConfig) {
				cr.Approvals.RequiredCount = 2
				cr.Approvals.ApprovedBy = []string{"reviewer-bob"}
			}},
			{"review required", func(cr *domain.ChangeRequest, _ *domain.PolicyConfig) { cr.ReviewDecision = domain.ReviewRequired }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				entry := readyEntry(16, "feat/base", "feat/16")
				entry.CR.Checks = baseChecks
				c := cfg
				tc.mutate(&entry.CR, &c)
				dec := EvaluateSingle(entry, c, domain.AndonState{})
				if dec.Status != domain.StatusBlocker || dec.ExitCode != 6 || dec.Blocker.Kind != domain.BlockerMergeGate {
					t.Fatalf("%s: got %+v", tc.name, dec)
				}
			})
		}

		// AllowDraft permits draft CR to proceed.
		draftEntry := readyEntry(17, "feat/base", "feat/17")
		draftEntry.CR.IsDraft = true
		draftEntry.CR.Checks = baseChecks
		allowCfg := cfg
		allowCfg.AllowDraft = true
		if dec := EvaluateSingle(draftEntry, allowCfg, domain.AndonState{}); dec.Status != domain.StatusReady {
			t.Fatalf("AllowDraft=true got status=%s (%+v)", dec.Status, dec.Blocker)
		}
	})

	t.Run("Independent Verifier Gate Exit 6", func(t *testing.T) {
		entry := readyEntry(18, "feat/base", "feat/18")
		entry.CR.Checks = cfChecksFor(domain.CFLevel1)
		entry.Verdict = nil
		dec := EvaluateSingle(entry, cfg, domain.AndonState{})
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 6 || dec.Blocker.Kind != domain.BlockerMergeGate {
			t.Fatalf("got %+v", dec)
		}
		if dec.CeilingCRNumber == nil || *dec.CeilingCRNumber != 18 {
			t.Fatalf("CeilingCRNumber = %v, want 18", dec.CeilingCRNumber)
		}
	})

	t.Run("Waiting Conditions Exit 0", func(t *testing.T) {
		entry := readyEntry(19, "feat/base", "feat/19")
		entry.CR.Checks = cfChecksFor(domain.CFLevel1)
		entry.CR.Mergeability = domain.MergeabilityUnknown
		dec := EvaluateSingle(entry, cfg, domain.AndonState{})
		if dec.Status != domain.StatusWaiting || dec.ExitCode != 0 || dec.PendingCRNumber == nil || *dec.PendingCRNumber != 19 {
			t.Fatalf("unknown mergeability: got %+v", dec)
		}

		entry2 := readyEntry(20, "feat/base", "feat/20")
		entry2.CR.Checks = []domain.PipelineCheck{
			{Name: "sast", Category: domain.CategorySAST, Conclusion: domain.CheckPending, Required: false},
			{Name: "iac", Category: domain.CategoryIaCSAST, Conclusion: domain.CheckSuccess, Required: false},
			{Name: "sca", Category: domain.CategorySCA, Conclusion: domain.CheckSuccess, Required: false},
			{Name: "secret", Category: domain.CategorySecretDetection, Conclusion: domain.CheckSuccess, Required: false},
		}
		dec2 := EvaluateSingle(entry2, cfg, domain.AndonState{})
		if dec2.Status != domain.StatusWaiting || dec2.ExitCode != 0 {
			t.Fatalf("pending CF category: got %+v", dec2)
		}

		entry3 := readyEntry(21, "feat/base", "feat/21")
		entry3.CR.Checks = append(cfChecksFor(domain.CFLevel1), domain.PipelineCheck{
			Name:       "cursor-bugbot",
			Category:   domain.CategoryReviewAutomation,
			Conclusion: domain.CheckPending,
		})
		dec3 := EvaluateSingle(entry3, cfg, domain.AndonState{})
		if dec3.Status != domain.StatusWaiting || dec3.ExitCode != 0 {
			t.Fatalf("pending review automation: got %+v", dec3)
		}
	})

	t.Run("Ready Exit 0 with CFLevel4", func(t *testing.T) {
		entry := readyEntry(22, "feat/base", "feat/22")
		entry.CR.Checks = cfChecksFor(domain.CFLevel4)
		cf4 := cfg
		cf4.RequiredCFLevel = domain.CFLevel4
		dec := EvaluateSingle(entry, cf4, domain.AndonState{})
		if dec.Status != domain.StatusReady || dec.ExitCode != 0 {
			t.Fatalf("got %+v", dec)
		}
		if len(dec.VerifiedRunIDs) != 1 || dec.VerifiedRunIDs[0] != 22 {
			t.Fatalf("VerifiedRunIDs = %v, want [22]", dec.VerifiedRunIDs)
		}
		if dec.CeilingCRNumber != nil {
			t.Fatalf("CeilingCRNumber = %v, want nil", dec.CeilingCRNumber)
		}
	})
}

func TestTierMajorPrecedenceAcrossStack(t *testing.T) {
	cfg := domain.PolicyConfig{
		Mode:            domain.TrustAuto,
		RequiredCFLevel: domain.CFLevel1,
	}

	// Lower CR (#10) has unresolved thread (Tier 2).
	// Upper CR (#20, stacked on #10) has merge conflict (Tier 1).
	// Tier 1 on #20 MUST win over Tier 2 on #10.
	lower := readyEntry(10, "feat/base", "feat/10")
	lower.CR.Checks = cfChecksFor(domain.CFLevel1)
	lower.CR.Threads = []domain.ReviewThread{{ID: "t1", Author: "bob", Resolved: false}}

	upper := readyEntry(20, "feat/10", "feat/20")
	upper.CR.Checks = cfChecksFor(domain.CFLevel1)
	upper.CR.Mergeability = domain.Conflicting

	dec := EvaluateStack([]domain.StackEntry{upper, lower}, cfg, domain.AndonState{})
	if dec.Status != domain.StatusBlocker || dec.ExitCode != 2 || dec.Blocker.Kind != domain.BlockerMergeConflicts || dec.Blocker.CRNumber != 20 {
		t.Fatalf("expected Tier 1 conflict on CR #20, got %+v", dec)
	}

	// Now fix #20 conflict, give #20 a failing required check (Tier 3A),
	// while #10 still has an unresolved thread (Tier 2). Tier 2 on #10 MUST win.
	upper.CR.Mergeability = domain.Mergeable
	upper.CR.Checks = append(upper.CR.Checks, domain.PipelineCheck{
		Name:       "ci-test",
		Category:   domain.CategoryCI,
		Conclusion: domain.CheckFailure,
		Required:   true,
	})
	dec2 := EvaluateStack([]domain.StackEntry{upper, lower}, cfg, domain.AndonState{})
	if dec2.Status != domain.StatusBlocker || dec2.ExitCode != 3 || dec2.Blocker.Kind != domain.BlockerReviewThreads || dec2.Blocker.CRNumber != 10 {
		t.Fatalf("expected Tier 2 thread on CR #10, got %+v", dec2)
	}

	// Clear #10 thread, drop CF check on #10 (Tier 3B) while #20 still has failing check (Tier 3A).
	// Tier 3A on #20 MUST win over Tier 3B on #10.
	lower.CR.Threads = nil
	lower.CR.Checks = cfChecksFor(domain.CFLevel1)[1:]
	dec3 := EvaluateStack([]domain.StackEntry{upper, lower}, cfg, domain.AndonState{})
	if dec3.Status != domain.StatusBlocker || dec3.ExitCode != 4 || dec3.Blocker.Kind != domain.BlockerFailingChecks || dec3.Blocker.CRNumber != 20 {
		t.Fatalf("expected Tier 3A failing check on CR #20, got %+v", dec3)
	}

	// Fix #20 failing check, give #20 a CF gap (Tier 3B), make #10 a draft (Tier 4) with full CF checks.
	// Tier 3B on #20 MUST win over Tier 4 on #10.
	lower.CR.Checks = cfChecksFor(domain.CFLevel1)
	lower.CR.IsDraft = true
	upper.CR.Checks = cfChecksFor(domain.CFLevel1)[1:]
	dec4 := EvaluateStack([]domain.StackEntry{upper, lower}, cfg, domain.AndonState{})
	if dec4.Status != domain.StatusBlocker || dec4.ExitCode != 4 || dec4.Blocker.Kind != domain.BlockerCFComplianceGap || dec4.Blocker.CRNumber != 20 {
		t.Fatalf("expected Tier 3B CF gap on CR #20, got %+v", dec4)
	}
}

func TestContiguousVerifiedRunAndCeilingRule(t *testing.T) {
	cfg := domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevelNone,
		RequireIndependentVerifier: true,
	}

	cr10 := readyEntry(10, "feat/base", "feat/10")
	cr11 := readyEntry(11, "feat/10", "feat/11")
	cr12 := readyEntry(12, "feat/11", "feat/12")
	cr12.Verdict = nil // gap at #12
	cr13 := readyEntry(13, "feat/12", "feat/13")
	// #13 is verified, but sits above unverified #12 so must NOT enter VerifiedRunIDs.

	// Provide unsorted input order to prove bottom-up topological ordering first.
	dec := EvaluateStack([]domain.StackEntry{cr13, cr11, cr12, cr10}, cfg, domain.AndonState{})
	if dec.Status != domain.StatusReady || dec.ExitCode != 0 {
		t.Fatalf("got status=%s blocker=%+v", dec.Status, dec.Blocker)
	}
	if len(dec.VerifiedRunIDs) != 2 || dec.VerifiedRunIDs[0] != 10 || dec.VerifiedRunIDs[1] != 11 {
		t.Fatalf("VerifiedRunIDs = %v, want [10 11]", dec.VerifiedRunIDs)
	}
	if dec.CeilingCRNumber == nil || *dec.CeilingCRNumber != 12 {
		t.Fatalf("CeilingCRNumber = %v, want 12", dec.CeilingCRNumber)
	}

	// When bottom CR is merged, active evaluation skips it and counts remaining verified CRs.
	cr10.CR.State = domain.CRMerged
	decWithMerged := EvaluateStack([]domain.StackEntry{cr11, cr10}, cfg, domain.AndonState{})
	if decWithMerged.Status != domain.StatusReady || len(decWithMerged.VerifiedRunIDs) != 1 || decWithMerged.VerifiedRunIDs[0] != 11 {
		t.Fatalf("expected [11] after #10 merged, got %+v", decWithMerged)
	}
}

func TestGovPolicyLockAcrossMixedBranches(t *testing.T) {
	cfg := domain.PolicyConfig{
		Mode:           domain.TrustAuto,
		Env:            domain.EnvStaging,
		ProdPolicyLock: true,
	}

	featureCR := readyEntry(10, "feat/base", "feat/10")
	prodCR := readyEntry(20, "main", "feat/20")

	dec := EvaluateStack([]domain.StackEntry{featureCR, prodCR}, cfg, domain.AndonState{})
	if dec.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("EffectiveTrust = %q, want supervised when stack touches main", dec.EffectiveTrust)
	}

	// Manual mode must remain manual even when mixed.
	cfg.Mode = domain.TrustManual
	decManual := EvaluateStack([]domain.StackEntry{featureCR, prodCR}, cfg, domain.AndonState{})
	if decManual.EffectiveTrust != domain.TrustManual {
		t.Fatalf("EffectiveTrust = %q, want manual", decManual.EffectiveTrust)
	}
}

func TestVerdictMatchesCRPatchIDAndSHAAndSoD(t *testing.T) {
	entry := readyEntry(42, "main", "feat/42")
	cr := entry.CR
	v := entry.Verdict

	// Clean rebase changes HeadSHA while keeping PatchID identical.
	cr.HeadSHA = "rebased-sha-999"
	if !VerdictMatchesCR(v, cr) {
		t.Fatal("expected verdict to survive clean rebase via matching PatchID")
	}

	// PatchID mismatch invalidates verdict even if HeadSHA matches.
	crMismatch := entry.CR
	crMismatch.PatchID = "different-patch"
	if VerdictMatchesCR(v, crMismatch) {
		t.Fatal("expected PatchID mismatch to invalidate verdict")
	}

	// Fallback to HeadSHA when CR.PatchID is empty.
	crNoPatch := entry.CR
	crNoPatch.PatchID = ""
	if !VerdictMatchesCR(v, crNoPatch) {
		t.Fatal("expected exact HeadSHA fallback to match when CR.PatchID is empty")
	}
	crNoPatch.HeadSHA = "other-sha"
	if VerdictMatchesCR(v, crNoPatch) {
		t.Fatal("expected HeadSHA mismatch to fail fallback")
	}

	// Blocking verification levels must not match.
	for _, lvl := range []domain.VerificationLevel{domain.VerifyTypeCheckOnly, domain.VerifyBlocked, domain.VerifyFailed} {
		bad := *v
		bad.Level = lvl
		if VerdictMatchesCR(&bad, entry.CR) {
			t.Fatalf("level %s should not match as merge-ready", lvl)
		}
	}

	// SoD violation in verdict fails Validate() and must not match.
	sod := *v
	sod.VerifierActor = strings.ToUpper(sod.AuthorActor)
	if VerdictMatchesCR(&sod, entry.CR) {
		t.Fatal("expected SoD violation to reject verdict")
	}

	// Spoofed AuthorActor must still fail SoD against authoritative cr.Author.
	spoofed := *v
	spoofed.AuthorActor = "someone-else"
	spoofed.VerifierActor = strings.ToUpper(entry.CR.Author)
	if VerdictMatchesCR(&spoofed, entry.CR) {
		t.Fatal("expected SoD check against authoritative CR.Author to reject spoofed verdict")
	}
}

func TestCFLevelRejectsSkippedAndNeutralChecks(t *testing.T) {
	for _, concl := range []domain.CheckConclusion{domain.CheckSkipped, domain.CheckNeutral} {
		entry := readyEntry(88, "main", "feat/skipped-sec")
		entry.CR.Checks = cfChecksFor(domain.CFLevel4)
		entry.CR.Checks[len(entry.CR.Checks)-1].Conclusion = concl

		dec := EvaluateSingle(entry, domain.PolicyConfig{
			Mode:            domain.TrustSupervised,
			RequiredCFLevel: domain.CFLevel4,
			Env:             domain.EnvProd,
			ProdPolicyLock:  true,
		}, domain.AndonState{})
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 4 || dec.Blocker == nil || dec.Blocker.Kind != domain.BlockerCFComplianceGap {
			t.Fatalf("conclusion %q: expected BlockerCFComplianceGap exit 4, got %+v", concl, dec)
		}
	}

	pendingEntry := readyEntry(89, "main", "feat/pending-sec")
	pendingEntry.CR.Checks = cfChecksFor(domain.CFLevel4)
	pendingEntry.CR.Checks[len(pendingEntry.CR.Checks)-1].Conclusion = domain.CheckPending
	waitDec := EvaluateSingle(pendingEntry, domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: domain.CFLevel4,
		Env:             domain.EnvProd,
		ProdPolicyLock:  true,
	}, domain.AndonState{})
	if waitDec.Status != domain.StatusWaiting || waitDec.ExitCode != 0 {
		t.Fatalf("pending CF check: expected StatusWaiting exit 0, got %+v", waitDec)
	}
}

func TestCanonicalPatchHashAndGitPatchID(t *testing.T) {
	diffLF := `diff --git a/app.go b/app.go
index 1111111..2222222 100644
--- a/app.go
+++ b/app.go
@@ -10,4 +10,5 @@ func Run() {
 	step1()
+	stepAdded()
 	step2()
 }
`
	diffRebasedCRLF := strings.ReplaceAll(`diff --git a/app.go b/app.go
index aaaaaaa..bbbbbbb 100644
--- a/app.go
+++ b/app.go
@@ -45,4 +45,5 @@ func Run() {
 	step1()
+	stepAdded()
 	step2()
 }
`, "\n", "\r\n")

	diffChanged := `diff --git a/app.go b/app.go
index 1111111..2222222 100644
--- a/app.go
+++ b/app.go
@@ -10,4 +10,5 @@ func Run() {
 	step1()
+	stepDifferent()
 	step2()
 }
`

	h1 := CanonicalPatchHash(diffLF)
	h2 := CanonicalPatchHash(diffRebasedCRLF)
	h3 := CanonicalPatchHash(diffChanged)
	if h1 != h2 {
		t.Fatalf("clean rebase CanonicalPatchHash mismatch: %s != %s", h1, h2)
	}
	if h1 == h3 {
		t.Fatal("semantic change produced identical CanonicalPatchHash")
	}

	ctx := context.Background()
	p1, err := GitPatchID(ctx, diffLF)
	if err != nil {
		t.Fatalf("GitPatchID(diffLF): %v", err)
	}
	p2, err := GitPatchID(ctx, diffRebasedCRLF)
	if err != nil {
		t.Fatalf("GitPatchID(diffRebasedCRLF): %v", err)
	}
	p3, err := GitPatchID(ctx, diffChanged)
	if err != nil {
		t.Fatalf("GitPatchID(diffChanged): %v", err)
	}
	if p1 != p2 {
		t.Fatalf("clean rebase GitPatchID mismatch: %s != %s", p1, p2)
	}
	if p1 == p3 {
		t.Fatal("semantic change produced identical GitPatchID")
	}
	if _, err := GitPatchID(ctx, "   "); err == nil {
		t.Fatal("expected error for empty diff")
	}
}

func TestOrderStackParentResolutionAndCycles(t *testing.T) {
	parentNum := 50
	c1 := readyEntry(50, "main", "feat/50")
	c2 := readyEntry(30, "wrong-branch", "feat/30")
	c2.CR.ParentNumber = &parentNum
	c3 := readyEntry(10, "feat/30", "feat/10")
	c4 := readyEntry(5, "main", "feat/5")

	ordered, err := OrderStack([]domain.StackEntry{c3, c2, c4, c1})
	if err != nil {
		t.Fatalf("OrderStack failed: %v", err)
	}
	wantOrder := []int{5, 50, 30, 10}
	for i, want := range wantOrder {
		if ordered[i].CR.Number != want {
			t.Fatalf("ordered[%d] = #%d, want #%d (full=%v)", i, ordered[i].CR.Number, want, ordered)
		}
	}

	// Cycle detection via branches.
	a := readyEntry(1, "feat/2", "feat/1")
	b := readyEntry(2, "feat/1", "feat/2")
	if _, err := OrderStack([]domain.StackEntry{a, b}); err == nil {
		t.Fatal("expected cycle error")
	}
	dec := EvaluateStack([]domain.StackEntry{a, b}, domain.PolicyConfig{}, domain.AndonState{})
	if dec.Status != domain.StatusBlocker || dec.ExitCode != 6 || dec.Blocker.Kind != domain.BlockerMergeGate {
		t.Fatalf("expected BlockerMergeGate exit 6 on cycle, got %+v", dec)
	}

	// Self-parent detection.
	selfNum := 99
	self := readyEntry(99, "main", "feat/99")
	self.CR.ParentNumber = &selfNum
	if _, err := OrderStack([]domain.StackEntry{self}); err == nil {
		t.Fatal("expected self-parent error")
	}
}

func TestBackoffAndQueryFailureDecision(t *testing.T) {
	if got := BackoffDuration(10*time.Second, 0); got != 0 {
		t.Fatalf("0 failures = %v, want 0", got)
	}
	cases := []struct {
		base     time.Duration
		failures int
		want     time.Duration
	}{
		{10 * time.Second, 1, 60 * time.Second},
		{10 * time.Second, 2, 120 * time.Second},
		{10 * time.Second, 3, 240 * time.Second},
		{10 * time.Second, 4, 300 * time.Second},
		{10 * time.Second, 100, 300 * time.Second},
		{90 * time.Second, 1, 90 * time.Second},
		{90 * time.Second, 2, 180 * time.Second},
		{90 * time.Second, 3, 300 * time.Second},
		{600 * time.Second, 1, 300 * time.Second},
	}
	for _, tc := range cases {
		if got := BackoffDuration(tc.base, tc.failures); got != tc.want {
			t.Errorf("BackoffDuration(%v, %d) = %v, want %v", tc.base, tc.failures, got, tc.want)
		}
	}

	cfg := domain.PolicyConfig{Mode: domain.TrustAuto, Env: domain.EnvProd, ProdPolicyLock: true}
	waitDec := QueryFailureDecision(2, 0, errors.New("502 bad gateway"), cfg)
	if waitDec.Status != domain.StatusWaiting || waitDec.ExitCode != 0 || waitDec.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("2 failures with default limit 3: got %+v", waitDec)
	}

	blockDec := QueryFailureDecision(3, 0, errors.New("502 bad gateway"), cfg)
	if blockDec.Status != domain.StatusBlocker || blockDec.ExitCode != 7 || blockDec.Blocker == nil || blockDec.Blocker.Kind != domain.BlockerStatusQuery {
		t.Fatalf("3 failures with default limit 3: got %+v", blockDec)
	}
}
