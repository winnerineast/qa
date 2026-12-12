package ship

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

type statefulMockForge struct {
	mu           sync.Mutex
	repo         domain.RepoRef
	crs          map[int]domain.ChangeRequest
	callLog      []string
	mergeErrAt   map[int]error
	skipStateSet bool
	mergeDelay   time.Duration
	onMerge      func(ctx context.Context, crNumber int)
}

func newStatefulMockForge(repo domain.RepoRef, crs ...domain.ChangeRequest) *statefulMockForge {
	m := &statefulMockForge{
		repo:       repo,
		crs:        make(map[int]domain.ChangeRequest, len(crs)),
		mergeErrAt: make(map[int]error),
	}
	for _, cr := range crs {
		m.crs[cr.Number] = cr
	}
	return m
}

func (m *statefulMockForge) Kind() domain.ForgeKind { return m.repo.Forge }
func (m *statefulMockForge) Host() string           { return m.repo.Host }

func (m *statefulMockForge) GetChangeRequest(_ context.Context, _ domain.RepoRef, number int) (domain.ChangeRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callLog = append(m.callLog, fmt.Sprintf("get:%d", number))
	cr, ok := m.crs[number]
	if !ok {
		return domain.ChangeRequest{}, fmt.Errorf("CR #%d not found", number)
	}
	return cr, nil
}

func (m *statefulMockForge) ListOpenChangeRequests(_ context.Context, _ domain.RepoRef) ([]domain.ChangeRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.ChangeRequest
	for _, cr := range m.crs {
		if cr.State == domain.CROpen {
			out = append(out, cr)
		}
	}
	slices.SortFunc(out, func(a, b domain.ChangeRequest) int {
		return a.Number - b.Number
	})
	return out, nil
}

func (m *statefulMockForge) PostComment(context.Context, domain.RepoRef, int, string) error {
	return nil
}

func (m *statefulMockForge) ReplyToThread(context.Context, domain.RepoRef, int, string, string) error {
	return nil
}

func (m *statefulMockForge) ResolveThread(context.Context, domain.RepoRef, int, string) error {
	return nil
}

func (m *statefulMockForge) MergeChangeRequest(ctx context.Context, _ domain.RepoRef, number int, opts domain.MergeOptions) (domain.MergeResult, error) {
	m.mu.Lock()
	delay := m.mergeDelay
	m.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return domain.MergeResult{}, ctx.Err()
		}
	}

	m.mu.Lock()
	m.callLog = append(m.callLog, fmt.Sprintf("merge:%d:%s", number, opts.ExpectedSHA))
	if err, hasErr := m.mergeErrAt[number]; hasErr {
		m.mu.Unlock()
		return domain.MergeResult{}, err
	}
	cr, ok := m.crs[number]
	if !ok {
		m.mu.Unlock()
		return domain.MergeResult{}, fmt.Errorf("CR #%d not found", number)
	}
	if opts.ExpectedSHA != "" && opts.ExpectedSHA != cr.HeadSHA {
		m.mu.Unlock()
		return domain.MergeResult{}, fmt.Errorf("head sha mismatch: got %s want %s", opts.ExpectedSHA, cr.HeadSHA)
	}
	now := time.Now().UTC()
	if !m.skipStateSet {
		cr.State = domain.CRMerged
		cr.MergedAt = &now
		m.crs[number] = cr
	}
	hook := m.onMerge
	m.mu.Unlock()

	if hook != nil {
		hook(ctx, number)
	}

	return domain.MergeResult{
		Merged:   true,
		MergeSHA: fmt.Sprintf("merge-sha-%d", number),
		MergedAt: &now,
	}, nil
}

func (m *statefulMockForge) RetargetBase(_ context.Context, _ domain.RepoRef, number int, newBase string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callLog = append(m.callLog, fmt.Sprintf("retarget:%d:%s", number, newBase))
	cr, ok := m.crs[number]
	if !ok {
		return fmt.Errorf("CR #%d not found", number)
	}
	cr.BaseBranch = newBase
	m.crs[number] = cr
	return nil
}

func (m *statefulMockForge) calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.callLog)
}

func (m *statefulMockForge) crState(number int) domain.ChangeRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.crs[number]
}

func testShipRepo() domain.RepoRef {
	return domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}
}

func makeVerifiedEntry(repo domain.RepoRef, number int, base, head string) domain.StackEntry {
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	sha := fmt.Sprintf("sha-%d", number)
	patch := fmt.Sprintf("patch-%d", number)
	return domain.StackEntry{
		CR: domain.ChangeRequest{
			Number:         number,
			Title:          fmt.Sprintf("feat: step %d", number),
			URL:            fmt.Sprintf("https://gitlab.sgts.gov/sgts/agency/portal/-/merge_requests/%d", number),
			Author:         "dev-alice",
			BaseBranch:     base,
			HeadBranch:     head,
			HeadSHA:        sha,
			PatchID:        patch,
			State:          domain.CROpen,
			Mergeability:   domain.Mergeable,
			ReviewDecision: domain.ReviewApproved,
			Approvals: domain.ApprovalState{
				RequiredCount: 1,
				ApprovedBy:    []string{"reviewer-bob"},
			},
			Checks: []domain.PipelineCheck{
				{Name: "ci/unit", Category: domain.CategoryCI, Conclusion: domain.CheckSuccess, Required: true, URL: fmt.Sprintf("https://gitlab.sgts.gov/jobs/%d", number)},
				{Name: "sec/sast", Category: domain.CategorySAST, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "sec/iac", Category: domain.CategoryIaCSAST, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "sec/sca", Category: domain.CategorySCA, Conclusion: domain.CheckSuccess, Required: true},
				{Name: "sec/secrets", Category: domain.CategorySecretDetection, Conclusion: domain.CheckSuccess, Required: true},
			},
			UpdatedAt: now,
		},
		Verdict: &domain.VerificationVerdict{
			ID:            fmt.Sprintf("verdict-%d", number),
			Repo:          repo,
			CRNumber:      number,
			HeadSHA:       sha,
			PatchID:       patch,
			Level:         domain.VerifyUnitTest,
			VerifierActor: "verifier-carol",
			VerifierModel: "verifier-v1",
			AuthorActor:   "dev-alice",
			Summary:       fmt.Sprintf("CR #%d unit tests verified", number),
			EvidencePaths: []string{fmt.Sprintf("artifacts/cr-%d-proof.log", number)},
			CreatedAt:     now,
		},
	}
}

func openTestStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	st, err := store.Open(":memory:", "")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return st
}

func TestProdPolicyLockForcesDryRunOnMainAndProd(t *testing.T) {
	repo := testShipRepo()

	cases := []struct {
		name string
		base string
		env  domain.EnvTier
	}{
		{name: "main branch forces supervised dry-run", base: "main", env: domain.EnvStaging},
		{name: "prod env on feature branch forces supervised dry-run", base: "feat/topic", env: domain.EnvProd},
		{name: "release branch forces supervised dry-run", base: "release/v1.0", env: domain.EnvUAT},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			e1 := makeVerifiedEntry(repo, 101, tc.base, "feat/part-1")
			e2 := makeVerifiedEntry(repo, 102, "feat/part-1", "feat/part-2")
			forge := newStatefulMockForge(repo, e1.CR, e2.CR)

			shipper := NewShipper(forge, st)
			report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1, e2}, ShipOptions{
				Live: true,
				PolicyConfig: domain.PolicyConfig{
					Mode:                       domain.TrustAuto,
					RequiredCFLevel:            domain.CFLevel1,
					Env:                        tc.env,
					ProdPolicyLock:             true,
					RequireIndependentVerifier: true,
				},
			})
			if err != nil {
				t.Fatalf("Ship returned unexpected error: %v", err)
			}
			if !report.DryRun {
				t.Fatalf("expected DryRun=true under ProdPolicyLock, got false")
			}
			if report.EffectiveTrust != domain.TrustSupervised {
				t.Fatalf("EffectiveTrust = %q, want %q", report.EffectiveTrust, domain.TrustSupervised)
			}
			if len(report.MergedCRs) != 0 {
				t.Fatalf("expected MergedCRs to be nil/empty in dry-run, got %v", report.MergedCRs)
			}
			if len(report.Actions) != 3 {
				t.Fatalf("expected 3 planned actions (merge 101, retarget 102, merge 102), got %d: %+v", len(report.Actions), report.Actions)
			}
			for _, act := range report.Actions {
				if act.Status != StatusPlanned {
					t.Errorf("expected planned status in dry-run, got %+v", act)
				}
			}
			if calls := forge.calls(); len(calls) != 0 {
				t.Fatalf("expected zero mutating forge calls in dry-run, got %v", calls)
			}
		})
	}
}

func TestAutoBottomUpMergeReadbackAndRetargetOnFeatureBranch(t *testing.T) {
	repo := testShipRepo()
	st := openTestStore(t)

	e1 := makeVerifiedEntry(repo, 10, "feat/integration", "feat/step-1")
	e2 := makeVerifiedEntry(repo, 11, "feat/step-1", "feat/step-2")
	e3 := makeVerifiedEntry(repo, 12, "feat/step-2", "feat/step-3")

	// Supply entries out of order to confirm topological bottom-up execution.
	entries := []domain.StackEntry{e3, e1, e2}
	forge := newStatefulMockForge(repo, e1.CR, e2.CR, e3.CR)

	var driftChecked []int
	shipper := NewShipper(forge, st)
	report, err := shipper.Ship(context.Background(), repo, entries, ShipOptions{
		Live:        true,
		MergeMethod: domain.MergeMethodSquash,
		Actor:       "ship-agent",
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvDev,
			ProdPolicyLock:             true,
			RequireIndependentVerifier: true,
		},
		TrunkDriftChecker: func(_ context.Context, _ domain.RepoRef, cr domain.ChangeRequest) (bool, error) {
			driftChecked = append(driftChecked, cr.Number)
			if cr.BaseBranch != "feat/integration" {
				return true, fmt.Errorf("unexpected base branch %q for CR #%d", cr.BaseBranch, cr.Number)
			}
			return false, nil
		},
	})
	if err != nil {
		t.Fatalf("Ship returned error: %v", err)
	}
	if report.DryRun {
		t.Fatal("expected DryRun=false")
	}
	if report.EffectiveTrust != domain.TrustAuto {
		t.Fatalf("EffectiveTrust = %q, want auto", report.EffectiveTrust)
	}
	if !slices.Equal(report.MergedCRs, []int{10, 11, 12}) {
		t.Fatalf("MergedCRs = %v, want [10 11 12]", report.MergedCRs)
	}
	if report.StoppedAtCR != nil {
		t.Fatalf("expected nil StoppedAtCR, got %d", *report.StoppedAtCR)
	}
	if !slices.Equal(driftChecked, []int{10, 11, 12}) {
		t.Fatalf("driftChecked = %v, want [10 11 12]", driftChecked)
	}

	wantCalls := []string{
		"merge:10:sha-10",
		"get:10",
		"retarget:11:feat/integration",
		"merge:11:sha-11",
		"get:11",
		"retarget:12:feat/integration",
		"merge:12:sha-12",
		"get:12",
	}
	if gotCalls := forge.calls(); !slices.Equal(gotCalls, wantCalls) {
		t.Fatalf("forge call log = %v, want %v", gotCalls, wantCalls)
	}

	for _, num := range []int{10, 11, 12} {
		if st := forge.crState(num).State; st != domain.CRMerged {
			t.Errorf("CR #%d state = %q, want merged", num, st)
		}
	}

	decisions, err := st.ListDecisions(context.Background(), 20)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	if len(decisions) != 5 {
		t.Fatalf("expected 5 decision rows (3 merges + 2 retargets), got %d", len(decisions))
	}
}

func TestStopsAtCeilingCRNumber(t *testing.T) {
	repo := testShipRepo()
	st := openTestStore(t)

	e1 := makeVerifiedEntry(repo, 1, "feat/integration", "feat/1")
	e2 := makeVerifiedEntry(repo, 2, "feat/1", "feat/2")
	e3 := makeVerifiedEntry(repo, 3, "feat/2", "feat/3")
	e3.Verdict = nil // Unverified ceiling CR.
	e4 := makeVerifiedEntry(repo, 4, "feat/3", "feat/4")

	forge := newStatefulMockForge(repo, e1.CR, e2.CR, e3.CR, e4.CR)
	shipper := NewShipper(forge, st)

	report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1, e2, e3, e4}, ShipOptions{
		Live: true,
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvDev,
			ProdPolicyLock:             true,
			RequireIndependentVerifier: true,
		},
	})
	if err != nil {
		t.Fatalf("Ship returned unexpected error: %v", err)
	}
	if !slices.Equal(report.MergedCRs, []int{1, 2}) {
		t.Fatalf("MergedCRs = %v, want [1 2]", report.MergedCRs)
	}
	if report.StoppedAtCR == nil || *report.StoppedAtCR != 3 {
		t.Fatalf("StoppedAtCR = %v, want 3", report.StoppedAtCR)
	}
	if !strings.Contains(report.StopReason, "#3") {
		t.Fatalf("expected StopReason to reference ceiling CR #3, got %q", report.StopReason)
	}
	if forge.crState(3).State != domain.CROpen || forge.crState(4).State != domain.CROpen {
		t.Fatalf("CR #3 and #4 must remain open")
	}
	if gotBase := forge.crState(3).BaseBranch; gotBase != "feat/integration" {
		t.Fatalf("ceiling CR #3 baseBranch = %q, want feat/integration", gotBase)
	}
}

func TestMidShipGlobalAndonHalt(t *testing.T) {
	repo := testShipRepo()
	st := openTestStore(t)

	e1 := makeVerifiedEntry(repo, 21, "feat/integration", "feat/21")
	e2 := makeVerifiedEntry(repo, 22, "feat/21", "feat/22")
	e3 := makeVerifiedEntry(repo, 23, "feat/22", "feat/23")

	forge := newStatefulMockForge(repo, e1.CR, e2.CR, e3.CR)
	forge.onMerge = func(ctx context.Context, crNumber int) {
		if crNumber == 21 {
			_ = st.RaiseAndon(ctx, domain.AndonState{
				Active:   true,
				Reason:   "canary error spike after CR #21",
				RaisedBy: "oncall-sre",
			})
		}
	}

	shipper := NewShipper(forge, st)
	report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1, e2, e3}, ShipOptions{
		Live: true,
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvDev,
			RequireIndependentVerifier: true,
		},
	})
	if !errors.Is(err, ErrAndonActive) {
		t.Fatalf("expected ErrAndonActive, got %v", err)
	}
	if !slices.Equal(report.MergedCRs, []int{21}) {
		t.Fatalf("MergedCRs = %v, want [21]", report.MergedCRs)
	}
	if report.StoppedAtCR == nil || *report.StoppedAtCR != 22 {
		t.Fatalf("StoppedAtCR = %v, want 22", report.StoppedAtCR)
	}
	if forge.crState(22).State != domain.CROpen || forge.crState(23).State != domain.CROpen {
		t.Fatalf("CR #22 and #23 must remain open after mid-ship Andon halt")
	}

	decisions, decErr := st.ListDecisions(context.Background(), 10)
	if decErr != nil {
		t.Fatalf("ListDecisions: %v", decErr)
	}
	var sawHalt bool
	for _, d := range decisions {
		if d.Result == StatusHalted && strings.Contains(d.Decision, "22") {
			sawHalt = true
			break
		}
	}
	if !sawHalt {
		t.Fatalf("expected Andon halt decision row in store, got %+v", decisions)
	}
}

func TestTrunkDriftHaltsShipSafely(t *testing.T) {
	t.Run("drifted before second CR", func(t *testing.T) {
		repo := testShipRepo()
		st := openTestStore(t)
		e1 := makeVerifiedEntry(repo, 31, "feat/integration", "feat/31")
		e2 := makeVerifiedEntry(repo, 32, "feat/31", "feat/32")
		forge := newStatefulMockForge(repo, e1.CR, e2.CR)

		shipper := NewShipper(forge, st)
		report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1, e2}, ShipOptions{
			Live: true,
			PolicyConfig: domain.PolicyConfig{
				Mode:                       domain.TrustAuto,
				RequiredCFLevel:            domain.CFLevel1,
				Env:                        domain.EnvDev,
				RequireIndependentVerifier: true,
			},
			TrunkDriftChecker: func(_ context.Context, _ domain.RepoRef, cr domain.ChangeRequest) (bool, error) {
				return cr.Number == 32, nil
			},
		})
		if !errors.Is(err, ErrTrunkDrift) {
			t.Fatalf("expected ErrTrunkDrift, got %v", err)
		}
		if !slices.Equal(report.MergedCRs, []int{31}) {
			t.Fatalf("MergedCRs = %v, want [31]", report.MergedCRs)
		}
		if report.StoppedAtCR == nil || *report.StoppedAtCR != 32 {
			t.Fatalf("StoppedAtCR = %v, want 32", report.StoppedAtCR)
		}
	})

	t.Run("drift checker error halts before first CR", func(t *testing.T) {
		repo := testShipRepo()
		st := openTestStore(t)
		e1 := makeVerifiedEntry(repo, 33, "feat/integration", "feat/33")
		forge := newStatefulMockForge(repo, e1.CR)

		shipper := NewShipper(forge, st)
		report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1}, ShipOptions{
			Live: true,
			PolicyConfig: domain.PolicyConfig{
				Mode:                       domain.TrustAuto,
				RequiredCFLevel:            domain.CFLevel1,
				Env:                        domain.EnvDev,
				RequireIndependentVerifier: true,
			},
			TrunkDriftChecker: func(context.Context, domain.RepoRef, domain.ChangeRequest) (bool, error) {
				return false, errors.New("remote ref fetch failed")
			},
		})
		if !errors.Is(err, ErrTrunkDrift) {
			t.Fatalf("expected ErrTrunkDrift, got %v", err)
		}
		if len(report.MergedCRs) != 0 {
			t.Fatalf("expected no merges, got %v", report.MergedCRs)
		}
		if len(forge.calls()) != 0 {
			t.Fatalf("expected zero forge calls on pre-merge drift check failure, got %v", forge.calls())
		}
	})
}

func TestReadbackNotMergedHaltsShip(t *testing.T) {
	repo := testShipRepo()
	st := openTestStore(t)
	e1 := makeVerifiedEntry(repo, 41, "feat/integration", "feat/41")
	e2 := makeVerifiedEntry(repo, 42, "feat/41", "feat/42")

	forge := newStatefulMockForge(repo, e1.CR, e2.CR)
	forge.skipStateSet = true

	shipper := NewShipper(forge, st)
	report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1, e2}, ShipOptions{
		Live: true,
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvDev,
			RequireIndependentVerifier: true,
		},
	})
	if !errors.Is(err, ErrMergeNotConfirmed) {
		t.Fatalf("expected ErrMergeNotConfirmed, got %v", err)
	}
	if len(report.MergedCRs) != 0 {
		t.Fatalf("expected empty MergedCRs, got %v", report.MergedCRs)
	}
	if got := forge.crState(42).BaseBranch; got != "feat/41" {
		t.Fatalf("child CR #42 must not be retargeted when readback fails, got %q", got)
	}
}

func TestWatchdogTimeoutHaltsHungSideEffect(t *testing.T) {
	repo := testShipRepo()
	st := openTestStore(t)
	e1 := makeVerifiedEntry(repo, 51, "feat/integration", "feat/51")
	forge := newStatefulMockForge(repo, e1.CR)
	forge.mergeDelay = 250 * time.Millisecond

	shipper := NewShipper(forge, st)
	start := time.Now()
	report, err := shipper.Ship(context.Background(), repo, []domain.StackEntry{e1}, ShipOptions{
		Live:            true,
		WatchdogTimeout: 30 * time.Millisecond,
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvDev,
			RequireIndependentVerifier: true,
		},
	})
	elapsed := time.Since(start)
	if !errors.Is(err, ErrWatchdogTimeout) {
		t.Fatalf("expected ErrWatchdogTimeout, got %v", err)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("watchdog took too long (%s), expected prompt timeout", elapsed)
	}
	if report.StoppedAtCR == nil || *report.StoppedAtCR != 51 {
		t.Fatalf("StoppedAtCR = %v, want 51", report.StoppedAtCR)
	}
}

func TestLoadStackAndShip(t *testing.T) {
	repo := testShipRepo()
	st := openTestStore(t)

	e1 := makeVerifiedEntry(repo, 61, "feat/integration", "feat/61")
	if err := st.SaveVerdict(context.Background(), *e1.Verdict); err != nil {
		t.Fatalf("SaveVerdict: %v", err)
	}

	forge := newStatefulMockForge(repo, e1.CR)
	shipper := NewShipper(forge, st)

	loaded, err := shipper.LoadStack(context.Background(), repo)
	if err != nil {
		t.Fatalf("LoadStack: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Verdict == nil {
		t.Fatalf("expected 1 loaded entry with verdict, got %+v", loaded)
	}

	report, err := shipper.Ship(context.Background(), repo, loaded, ShipOptions{
		Live: true,
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvDev,
			RequireIndependentVerifier: true,
		},
	})
	if err != nil {
		t.Fatalf("Ship: %v", err)
	}
	if !slices.Equal(report.MergedCRs, []int{61}) {
		t.Fatalf("MergedCRs = %v, want [61]", report.MergedCRs)
	}
}

func TestBuildKetchupBriefing(t *testing.T) {
	repo := testShipRepo()
	cfg := domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevel1,
		Env:                        domain.EnvProd,
		ProdPolicyLock:             true,
		RequireIndependentVerifier: true,
	}

	e1 := makeVerifiedEntry(repo, 70, "main", "feat/base-merged")
	e1.CR.State = domain.CRMerged
	e2 := makeVerifiedEntry(repo, 71, "main", "feat/core-api")
	e3 := makeVerifiedEntry(repo, 72, "feat/core-api", "feat/ui-followup")
	e3.Verdict = nil // Ceiling CR without independent verification.

	entries := []domain.StackEntry{e1, e2, e3}
	dec := policy.NewEngine().EvaluateStack(entries, cfg, domain.AndonState{})

	shipper := NewShipper(newStatefulMockForge(repo, e2.CR, e3.CR), openTestStore(t))
	shipReport, err := shipper.Ship(context.Background(), repo, entries, ShipOptions{
		Live:         true,
		PolicyConfig: cfg,
	})
	if err != nil {
		t.Fatalf("Ship dry-run: %v", err)
	}

	fixedTime := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	briefing := BuildKetchupBriefing(repo, entries, dec, KetchupOptions{
		PolicyConfig:         cfg,
		DashboardURL:         "http://127.0.0.1:8080/",
		AdditionalProofLinks: []string{"artifacts/validation-proof.json"},
		ShipReport:           &shipReport,
		Now:                  func() time.Time { return fixedTime },
	})

	if briefing.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("EffectiveTrust = %q, want supervised", briefing.EffectiveTrust)
	}
	if briefing.StackStatus != domain.StatusReady {
		t.Fatalf("StackStatus = %q, want READY", briefing.StackStatus)
	}
	if !slices.Equal(briefing.VerifiedRunIDs, []int{71}) {
		t.Fatalf("VerifiedRunIDs = %v, want [71]", briefing.VerifiedRunIDs)
	}
	if briefing.CeilingCRNumber == nil || *briefing.CeilingCRNumber != 72 {
		t.Fatalf("CeilingCRNumber = %v, want 72", briefing.CeilingCRNumber)
	}
	if len(briefing.PendingDecisions) != 2 {
		t.Fatalf("expected 2 pending decisions (#71 and #72), got %d", len(briefing.PendingDecisions))
	}
	if !strings.Contains(briefing.PendingDecisions[0].Recommendation, "Approve") {
		t.Errorf("expected approval recommendation for #71, got %q", briefing.PendingDecisions[0].Recommendation)
	}
	if !strings.Contains(briefing.PendingDecisions[1].Recommendation, "Hold CR #72") {
		t.Errorf("expected ceiling hold recommendation for #72, got %q", briefing.PendingDecisions[1].Recommendation)
	}

	for _, wantFlow := range []string{"flowchart TD", "cr_71", "cr_72", "cr_71 --> cr_72", "CEILING (unverified)"} {
		if !strings.Contains(briefing.MermaidFlow, wantFlow) {
			t.Errorf("MermaidFlow missing %q:\n%s", wantFlow, briefing.MermaidFlow)
		}
	}

	for _, wantMD := range []string{
		"## Executive Summary",
		"## Stack Topology",
		"```mermaid",
		"## Pending Decisions & Agent Recommendations",
		"## Evidence & Proof Links",
		"## Explicit Risk Callouts",
		"ProdPolicyLock",
		"artifacts/cr-71-proof.log",
		"artifacts/validation-proof.json",
	} {
		if !strings.Contains(briefing.Markdown, wantMD) {
			t.Errorf("Markdown missing %q", wantMD)
		}
	}

	rawJSON, err := FormatBriefingJSON(briefing)
	if err != nil {
		t.Fatalf("FormatBriefingJSON: %v", err)
	}
	var decoded domain.KetchupBriefing
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal briefing JSON: %v", err)
	}
	if decoded.Repo != repo || decoded.CeilingCRNumber == nil || *decoded.CeilingCRNumber != 72 {
		t.Fatalf("round-trip decoded briefing mismatch: %+v", decoded)
	}
}
