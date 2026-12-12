package ship

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
)

const defaultWatchdogTimeout = 30 * time.Second

// Action and status constants recorded in domain.ShipAction entries.
const (
	ActionMerge       = "merge"
	ActionRetarget    = "retarget"
	ActionAndonCheck  = "andon_check"
	ActionDriftCheck  = "drift_check"
	ActionReadback    = "readback"
	ActionCeilingStop = "ceiling_stop"

	StatusPlanned    = "planned"
	StatusMerged     = "merged"
	StatusRetargeted = "retargeted"
	StatusHalted     = "halted"
	StatusFailed     = "failed"
	StatusStopped    = "stopped"
)

var (
	// ErrAndonActive indicates shipping was halted because the global Andon stop is active.
	ErrAndonActive = errors.New("global andon stop active")
	// ErrTrunkDrift indicates trunk drift was detected or could not be checked safely before merge.
	ErrTrunkDrift = errors.New("trunk drift check failed")
	// ErrWatchdogTimeout indicates a side-effecting ship operation exceeded WatchdogTimeout.
	ErrWatchdogTimeout = errors.New("side-effect liveness watchdog timeout")
	// ErrStackNotReady indicates live shipping could not start because the stack is not READY.
	ErrStackNotReady = errors.New("stack is not ready for live shipping")
	// ErrMergeNotConfirmed indicates forge merge readback did not confirm CRMerged state.
	ErrMergeNotConfirmed = errors.New("forge merge readback did not confirm merged state")
)

// TrunkDriftChecker is an optional pre-merge safety callback invoked before each CR merge.
// Returning drifted=true or a non-nil error halts shipping immediately before mutating the forge.
type TrunkDriftChecker func(ctx context.Context, repo domain.RepoRef, cr domain.ChangeRequest) (drifted bool, err error)

// ShipOptions configures stack evaluation and contiguous bottom-up shipping.
type ShipOptions struct {
	PolicyConfig      domain.PolicyConfig
	Live              bool
	MergeMethod       domain.MergeMethod
	Actor             string
	WatchdogTimeout   time.Duration
	TrunkDriftChecker TrunkDriftChecker
	Clock             func() time.Time
}

// Shipper executes policy-gated, contiguous bottom-up shipping over verified PR/MR stacks.
type Shipper struct {
	forge  domain.ForgeAdapter
	store  domain.Store
	engine *policy.Engine
}

// NewShipper constructs a Shipper backed by the given forge adapter and audit store.
func NewShipper(forge domain.ForgeAdapter, store domain.Store) *Shipper {
	return &Shipper{
		forge:  forge,
		store:  store,
		engine: policy.NewEngine(),
	}
}

// LoadStack fetches open change requests from the forge and attaches matching verdicts from the store.
func (s *Shipper) LoadStack(ctx context.Context, repo domain.RepoRef) ([]domain.StackEntry, error) {
	if s == nil || s.forge == nil || s.store == nil {
		return nil, errors.New("shipper requires non-nil forge and store")
	}
	if err := repo.Validate(); err != nil {
		return nil, fmt.Errorf("invalid repo: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	crs, err := s.forge.ListOpenChangeRequests(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("list open change requests: %w", err)
	}

	entries := make([]domain.StackEntry, 0, len(crs))
	for _, cr := range crs {
		verdict, err := s.resolveVerdict(ctx, repo, cr)
		if err != nil {
			return nil, fmt.Errorf("resolve verdict for CR #%d: %w", cr.Number, err)
		}
		entries = append(entries, domain.StackEntry{
			CR:      cr,
			Verdict: verdict,
		})
	}
	return entries, nil
}

func (s *Shipper) resolveVerdict(ctx context.Context, repo domain.RepoRef, cr domain.ChangeRequest) (*domain.VerificationVerdict, error) {
	latest, err := s.store.LatestVerdict(ctx, repo, cr.Number)
	if err != nil {
		return nil, err
	}
	if policy.VerdictMatchesCR(latest, cr) {
		return latest, nil
	}
	if strings.TrimSpace(cr.PatchID) != "" {
		byPatch, err := s.store.VerdictByPatchID(ctx, repo, cr.PatchID)
		if err != nil {
			return nil, err
		}
		if policy.VerdictMatchesCR(byPatch, cr) {
			return byPatch, nil
		}
	}
	return nil, nil
}

// Ship evaluates the stack and either builds a dry-run ship plan or executes live
// bottom-up merges over the contiguous verified prefix up to CeilingCRNumber.
func (s *Shipper) Ship(ctx context.Context, repo domain.RepoRef, entries []domain.StackEntry, opts ShipOptions) (domain.ShipReport, error) {
	if s == nil || s.store == nil {
		return domain.ShipReport{}, errors.New("shipper requires a non-nil store")
	}
	if err := repo.Validate(); err != nil {
		return domain.ShipReport{}, fmt.Errorf("invalid repo: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	opts = normalizeOptions(opts)
	now := opts.Clock

	andon, err := runWithWatchdog(ctx, opts.WatchdogTimeout, func(c context.Context) (domain.AndonState, error) {
		return s.store.GetAndon(c)
	})
	if err != nil {
		return domain.ShipReport{
			Repo:        repo,
			DryRun:      !opts.Live,
			GeneratedAt: now().UTC(),
		}, fmt.Errorf("query initial andon state: %w", err)
	}

	decision := s.engine.EvaluateStack(entries, opts.PolicyConfig, andon)
	report := domain.ShipReport{
		Repo:           repo,
		DryRun:         !opts.Live || decision.EffectiveTrust != domain.TrustAuto,
		EffectiveTrust: decision.EffectiveTrust,
		Decision:       decision,
		GeneratedAt:    now().UTC(),
	}

	orderedActive := buildOrderedActive(entries)

	if decision.EffectiveTrust != domain.TrustAuto || !opts.Live {
		return buildDryRunReport(report, orderedActive, opts, now), nil
	}

	if decision.Status == domain.StatusComplete {
		report.DryRun = false
		report.StopReason = "all change requests already merged"
		return report, nil
	}

	if decision.Status != domain.StatusReady {
		return nonReadyLiveReport(report, decision)
	}

	if s.forge == nil {
		return report, errors.New("forge adapter is required for live ship execution")
	}

	return s.executeLiveShip(ctx, repo, report, orderedActive, opts)
}

func normalizeOptions(opts ShipOptions) ShipOptions {
	if opts.MergeMethod == "" {
		opts.MergeMethod = domain.MergeMethodSquash
	}
	if strings.TrimSpace(opts.Actor) == "" {
		opts.Actor = "relman-shipper"
	}
	if opts.WatchdogTimeout <= 0 {
		opts.WatchdogTimeout = defaultWatchdogTimeout
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return opts
}

func buildOrderedActive(entries []domain.StackEntry) []domain.ChangeRequest {
	ordered, err := policy.OrderStack(entries)
	if err != nil {
		ordered = entries
	}
	active := make([]domain.ChangeRequest, 0, len(ordered))
	for _, entry := range ordered {
		if entry.CR.State != domain.CRMerged {
			active = append(active, entry.CR)
		}
	}
	return active
}

func buildDryRunReport(report domain.ShipReport, orderedActive []domain.ChangeRequest, opts ShipOptions, now func() time.Time) domain.ShipReport {
	report.DryRun = true
	report.MergedCRs = nil

	working := make(map[int]domain.ChangeRequest, len(orderedActive))
	order := make([]int, 0, len(orderedActive))
	for _, cr := range orderedActive {
		working[cr.Number] = cr
		order = append(order, cr.Number)
	}

	dec := report.Decision
	for _, crNum := range dec.VerifiedRunIDs {
		if dec.CeilingCRNumber != nil && crNum == *dec.CeilingCRNumber {
			break
		}
		cr, ok := working[crNum]
		if !ok || cr.State == domain.CRMerged {
			continue
		}

		report.Actions = append(report.Actions, domain.ShipAction{
			CRNumber:    cr.Number,
			Action:      ActionMerge,
			ExpectedSHA: cr.HeadSHA,
			Status:      StatusPlanned,
			Detail:      fmt.Sprintf("dry-run: merge CR #%d (%s -> %s)", cr.Number, cr.HeadBranch, cr.BaseBranch),
			Timestamp:   now().UTC(),
		})

		cr.State = domain.CRMerged
		working[cr.Number] = cr

		for _, childNum := range order {
			if childNum == cr.Number {
				continue
			}
			child := working[childNum]
			if child.State == domain.CRMerged || child.State == domain.CRClosed {
				continue
			}
			if isChildCR(child, cr) && strings.TrimSpace(child.BaseBranch) != strings.TrimSpace(cr.BaseBranch) {
				oldBase := child.BaseBranch
				child.BaseBranch = cr.BaseBranch
				working[childNum] = child
				report.Actions = append(report.Actions, domain.ShipAction{
					CRNumber:      cr.Number,
					Action:        ActionRetarget,
					RetargetedCR:  child.Number,
					NewBaseBranch: cr.BaseBranch,
					Status:        StatusPlanned,
					Detail:        fmt.Sprintf("dry-run: retarget CR #%d base from %s to %s", child.Number, oldBase, cr.BaseBranch),
					Timestamp:     now().UTC(),
				})
			}
		}
	}

	if dec.EffectiveTrust != domain.TrustAuto {
		if dec.Blocker != nil {
			report.StopReason = fmt.Sprintf("dry-run plan under %s mode (%s); human confirmation required", dec.EffectiveTrust, dec.Blocker.Summary)
		} else {
			report.StopReason = fmt.Sprintf("dry-run plan under %s mode; human confirmation required before merge", dec.EffectiveTrust)
		}
		return report
	}

	if dec.Blocker != nil {
		report.StopReason = fmt.Sprintf("dry-run plan blocked (%s)", dec.Blocker.Summary)
	} else if dec.CeilingCRNumber != nil {
		c := *dec.CeilingCRNumber
		report.StoppedAtCR = &c
		report.StopReason = fmt.Sprintf("dry-run plan up to ceiling CR #%d", c)
	} else {
		report.StopReason = "dry-run plan generated; set Live=true under auto trust to execute"
	}
	return report
}

func nonReadyLiveReport(report domain.ShipReport, decision domain.StackDecision) (domain.ShipReport, error) {
	report.DryRun = false
	report.MergedCRs = nil
	if decision.Blocker != nil {
		report.StopReason = decision.Blocker.Summary
		if decision.Blocker.CRNumber > 0 {
			n := decision.Blocker.CRNumber
			report.StoppedAtCR = &n
		}
		if decision.Blocker.Kind == domain.BlockerAndonActive {
			return report, fmt.Errorf("%w: %s", ErrAndonActive, decision.Blocker.Summary)
		}
		return report, fmt.Errorf("%w: %s", ErrStackNotReady, decision.Blocker.Summary)
	}
	if decision.PendingCRNumber != nil {
		n := *decision.PendingCRNumber
		report.StoppedAtCR = &n
		report.StopReason = fmt.Sprintf("waiting on CR #%d", n)
	} else {
		report.StopReason = fmt.Sprintf("stack status is %s", decision.Status)
	}
	return report, fmt.Errorf("%w: %s", ErrStackNotReady, report.StopReason)
}

func (s *Shipper) executeLiveShip(
	ctx context.Context,
	repo domain.RepoRef,
	report domain.ShipReport,
	orderedActive []domain.ChangeRequest,
	opts ShipOptions,
) (domain.ShipReport, error) {
	report.DryRun = false
	now := opts.Clock
	dec := report.Decision

	working := make(map[int]domain.ChangeRequest, len(orderedActive))
	order := make([]int, 0, len(orderedActive))
	for _, cr := range orderedActive {
		working[cr.Number] = cr
		order = append(order, cr.Number)
	}

	halt := func(crNum int, action, status, reason string, cause error) (domain.ShipReport, error) {
		n := crNum
		report.StoppedAtCR = &n
		report.StopReason = reason
		report.Actions = append(report.Actions, domain.ShipAction{
			CRNumber:  crNum,
			Action:    action,
			Status:    status,
			Detail:    reason,
			Timestamp: now().UTC(),
		})
		auditCtx := auditContext(ctx)
		if logErr := s.appendDecision(auditCtx, opts.WatchdogTimeout, domain.DecisionRow{
			Timestamp: now().UTC(),
			Phase:     "ship",
			Decision:  fmt.Sprintf("halt_%s:%d", action, crNum),
			Why:       reason,
			Evidence:  fmt.Sprintf("repo=%s actor=%s merged=%v", repo.FullName(), opts.Actor, report.MergedCRs),
			Result:    status,
		}); logErr != nil {
			return report, errors.Join(cause, logErr)
		}
		return report, cause
	}

	for _, crNum := range dec.VerifiedRunIDs {
		if dec.CeilingCRNumber != nil && crNum == *dec.CeilingCRNumber {
			break
		}
		cr, ok := working[crNum]
		if !ok || cr.State == domain.CRMerged {
			continue
		}

		// Re-check global Andon cord immediately before every CR merge.
		andon, err := runWithWatchdog(ctx, opts.WatchdogTimeout, func(c context.Context) (domain.AndonState, error) {
			return s.store.GetAndon(c)
		})
		if err != nil {
			return halt(crNum, ActionAndonCheck, StatusFailed, fmt.Sprintf("re-check andon before CR #%d: %v", crNum, err), err)
		}
		if andon.Active {
			reason := strings.TrimSpace(andon.Reason)
			if reason == "" {
				reason = "global andon stop activated mid-ship"
			}
			msg := fmt.Sprintf("halted before CR #%d: global Andon active (%s)", crNum, reason)
			return halt(crNum, ActionAndonCheck, StatusHalted, msg, fmt.Errorf("%w: %s", ErrAndonActive, msg))
		}

		// Optional pre-merge trunk drift callback.
		if opts.TrunkDriftChecker != nil {
			drifted, err := runWithWatchdog(ctx, opts.WatchdogTimeout, func(c context.Context) (bool, error) {
				return opts.TrunkDriftChecker(c, repo, cr)
			})
			if err != nil {
				msg := fmt.Sprintf("halted before CR #%d: trunk drift check error: %v", crNum, err)
				return halt(crNum, ActionDriftCheck, StatusHalted, msg, fmt.Errorf("%w: %v", ErrTrunkDrift, err))
			}
			if drifted {
				msg := fmt.Sprintf("halted before CR #%d: trunk drift detected on base branch %s", crNum, cr.BaseBranch)
				return halt(crNum, ActionDriftCheck, StatusHalted, msg, fmt.Errorf("%w: %s", ErrTrunkDrift, msg))
			}
		}

		mergeOpts := domain.MergeOptions{
			Method:      opts.MergeMethod,
			ExpectedSHA: cr.HeadSHA,
			CommitTitle: fmt.Sprintf("%s (#%d)", cr.Title, cr.Number),
		}
		mergeRes, err := runWithWatchdog(ctx, opts.WatchdogTimeout, func(c context.Context) (domain.MergeResult, error) {
			return s.forge.MergeChangeRequest(c, repo, cr.Number, mergeOpts)
		})
		if err != nil {
			msg := fmt.Sprintf("merge CR #%d failed: %v", cr.Number, err)
			return halt(cr.Number, ActionMerge, StatusFailed, msg, err)
		}
		if !mergeRes.Merged {
			msg := fmt.Sprintf("merge CR #%d did not complete immediately (queued=%v)", cr.Number, mergeRes.Queued)
			return halt(cr.Number, ActionMerge, StatusFailed, msg, fmt.Errorf("%w: %s", ErrMergeNotConfirmed, msg))
		}

		// Read back from forge to confirm CRMerged state before mutating child CRs.
		readback, err := runWithWatchdog(ctx, opts.WatchdogTimeout, func(c context.Context) (domain.ChangeRequest, error) {
			return s.forge.GetChangeRequest(c, repo, cr.Number)
		})
		if err != nil {
			msg := fmt.Sprintf("readback CR #%d after merge failed: %v", cr.Number, err)
			return halt(cr.Number, ActionReadback, StatusFailed, msg, err)
		}
		if readback.State != domain.CRMerged {
			msg := fmt.Sprintf("readback CR #%d state is %q, expected %q", cr.Number, readback.State, domain.CRMerged)
			return halt(cr.Number, ActionReadback, StatusFailed, msg, fmt.Errorf("%w: %s", ErrMergeNotConfirmed, msg))
		}

		cr.State = domain.CRMerged
		working[cr.Number] = cr
		report.MergedCRs = append(report.MergedCRs, cr.Number)
		report.Actions = append(report.Actions, domain.ShipAction{
			CRNumber:    cr.Number,
			Action:      ActionMerge,
			ExpectedSHA: cr.HeadSHA,
			MergeSHA:    mergeRes.MergeSHA,
			Status:      StatusMerged,
			Detail:      fmt.Sprintf("merged CR #%d into %s and confirmed via readback", cr.Number, cr.BaseBranch),
			Timestamp:   now().UTC(),
		})

		if err := s.appendDecision(ctx, opts.WatchdogTimeout, domain.DecisionRow{
			Timestamp: now().UTC(),
			Phase:     "ship",
			Decision:  fmt.Sprintf("merge_cr:%d", cr.Number),
			Why:       fmt.Sprintf("contiguous verified stack merge into %s", cr.BaseBranch),
			Evidence:  fmt.Sprintf("expectedSha=%s mergeSha=%s actor=%s", cr.HeadSHA, mergeRes.MergeSHA, opts.Actor),
			Result:    StatusMerged,
		}); err != nil {
			return report, fmt.Errorf("record merge decision for CR #%d: %w", cr.Number, err)
		}

		// Retarget direct open child CRs onto the merged CR's base branch.
		for _, childNum := range order {
			if childNum == cr.Number {
				continue
			}
			child := working[childNum]
			if child.State == domain.CRMerged || child.State == domain.CRClosed {
				continue
			}
			if !isChildCR(child, cr) || strings.TrimSpace(child.BaseBranch) == strings.TrimSpace(cr.BaseBranch) {
				continue
			}

			oldBase := child.BaseBranch
			targetBase := cr.BaseBranch
			if _, err := runWithWatchdog(ctx, opts.WatchdogTimeout, func(c context.Context) (struct{}, error) {
				return struct{}{}, s.forge.RetargetBase(c, repo, child.Number, targetBase)
			}); err != nil {
				msg := fmt.Sprintf("retarget child CR #%d from %s to %s failed: %v", child.Number, oldBase, targetBase, err)
				return halt(child.Number, ActionRetarget, StatusFailed, msg, err)
			}

			child.BaseBranch = targetBase
			working[childNum] = child
			report.Actions = append(report.Actions, domain.ShipAction{
				CRNumber:      cr.Number,
				Action:        ActionRetarget,
				RetargetedCR:  child.Number,
				NewBaseBranch: targetBase,
				Status:        StatusRetargeted,
				Detail:        fmt.Sprintf("retargeted child CR #%d base from %s to %s", child.Number, oldBase, targetBase),
				Timestamp:     now().UTC(),
			})

			if err := s.appendDecision(ctx, opts.WatchdogTimeout, domain.DecisionRow{
				Timestamp: now().UTC(),
				Phase:     "ship",
				Decision:  fmt.Sprintf("retarget_cr:%d", child.Number),
				Why:       fmt.Sprintf("parent CR #%d merged into %s", cr.Number, targetBase),
				Evidence:  fmt.Sprintf("parentCr=#%d childCr=#%d oldBase=%s newBase=%s", cr.Number, child.Number, oldBase, targetBase),
				Result:    StatusRetargeted,
			}); err != nil {
				return report, fmt.Errorf("record retarget decision for CR #%d: %w", child.Number, err)
			}
		}
	}

	if dec.CeilingCRNumber != nil {
		c := *dec.CeilingCRNumber
		report.StoppedAtCR = &c
		report.StopReason = fmt.Sprintf("stopped at ceiling CR #%d (unverified)", c)
		report.Actions = append(report.Actions, domain.ShipAction{
			CRNumber:  c,
			Action:    ActionCeilingStop,
			Status:    StatusStopped,
			Detail:    report.StopReason,
			Timestamp: now().UTC(),
		})
		if err := s.appendDecision(ctx, opts.WatchdogTimeout, domain.DecisionRow{
			Timestamp: now().UTC(),
			Phase:     "ship",
			Decision:  fmt.Sprintf("stop_at_ceiling:%d", c),
			Why:       "contiguous verified run reached unverified ceiling CR",
			Evidence:  fmt.Sprintf("mergedCrs=%v ceilingCr=#%d", report.MergedCRs, c),
			Result:    StatusStopped,
		}); err != nil {
			return report, fmt.Errorf("record ceiling stop decision for CR #%d: %w", c, err)
		}
	}

	return report, nil
}

func (s *Shipper) appendDecision(ctx context.Context, timeout time.Duration, row domain.DecisionRow) error {
	_, err := runWithWatchdog(ctx, timeout, func(c context.Context) (struct{}, error) {
		return struct{}{}, s.store.AppendDecision(c, row)
	})
	return err
}

func isChildCR(child, parent domain.ChangeRequest) bool {
	if child.ParentNumber != nil {
		return *child.ParentNumber == parent.Number
	}
	parentHead := strings.TrimSpace(parent.HeadBranch)
	childBase := strings.TrimSpace(child.BaseBranch)
	return parentHead != "" && childBase == parentHead
}

func auditContext(ctx context.Context) context.Context {
	if ctx != nil && ctx.Err() == nil {
		return ctx
	}
	return context.Background()
}

func runWithWatchdog[T any](ctx context.Context, timeout time.Duration, op func(context.Context) (T, error)) (T, error) {
	var zero T
	if timeout <= 0 {
		return op(ctx)
	}
	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type result struct {
		val T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		val, err := op(stepCtx)
		ch <- result{val: val, err: err}
	}()

	select {
	case res := <-ch:
		if res.err != nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return zero, fmt.Errorf("%w: %v", ErrWatchdogTimeout, res.err)
		}
		return res.val, res.err
	case <-stepCtx.Done():
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		return zero, fmt.Errorf("%w after %s", ErrWatchdogTimeout, timeout)
	}
}
