package policy

import (
	"fmt"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// Engine evaluates change-request stacks deterministically under tier-major blocker precedence.
type Engine struct{}

// NewEngine constructs a stateless Engine instance.
func NewEngine() *Engine {
	return &Engine{}
}

// EvaluateStack evaluates a stack of change requests using the default engine.
func EvaluateStack(entries []domain.StackEntry, cfg domain.PolicyConfig, andon domain.AndonState) domain.StackDecision {
	return NewEngine().EvaluateStack(entries, cfg, andon)
}

// EvaluateSingle evaluates a single change request as a 1-element stack.
func EvaluateSingle(entry domain.StackEntry, cfg domain.PolicyConfig, andon domain.AndonState) domain.StackDecision {
	return NewEngine().EvaluateStack([]domain.StackEntry{entry}, cfg, andon)
}

// EvaluateStack evaluates entries bottom-up using strict tier-major blocker precedence
// and the contiguous verified run ceiling rule.
func (e *Engine) EvaluateStack(entries []domain.StackEntry, cfg domain.PolicyConfig, andon domain.AndonState) domain.StackDecision {
	effectiveTrust := computeEffectiveTrust(entries, cfg)

	if andon.Active {
		detail := strings.TrimSpace(andon.Reason)
		if actor := strings.TrimSpace(andon.RaisedBy); actor != "" {
			if detail != "" {
				detail = fmt.Sprintf("%s (raised by %s)", detail, actor)
			} else {
				detail = fmt.Sprintf("raised by %s", actor)
			}
		}
		return domain.StackDecision{
			Status:         domain.StatusBlocker,
			ExitCode:       domain.BlockerAndonActive.ExitCode(),
			EffectiveTrust: effectiveTrust,
			Blocker: &domain.MergeBlocker{
				Kind:    domain.BlockerAndonActive,
				Summary: "global Andon stop is active",
				Detail:  detail,
			},
		}
	}

	if len(entries) == 0 || allMerged(entries) {
		return domain.StackDecision{
			Status:         domain.StatusComplete,
			ExitCode:       0,
			EffectiveTrust: effectiveTrust,
		}
	}

	ordered, err := OrderStack(entries)
	if err != nil {
		return blockerDecision(effectiveTrust, domain.BlockerMergeGate, 0, "invalid stack dependency graph", err.Error())
	}

	active := make([]domain.StackEntry, 0, len(ordered))
	for _, entry := range ordered {
		if entry.CR.State != domain.CRMerged {
			active = append(active, entry)
		}
	}

	reqCats := requiredCategorySet(cfg.RequiredCFLevel)

	for _, entry := range active {
		if entry.CR.Mergeability == domain.Conflicting {
			return blockerDecision(
				effectiveTrust,
				domain.BlockerMergeConflicts,
				entry.CR.Number,
				fmt.Sprintf("CR #%d has merge conflicts", entry.CR.Number),
				fmt.Sprintf("branch %s requires rebase onto %s", entry.CR.HeadBranch, entry.CR.BaseBranch),
			)
		}
	}

	for _, entry := range active {
		if count, sample := unresolvedThreadSummary(entry.CR.Threads); count > 0 {
			return blockerDecision(
				effectiveTrust,
				domain.BlockerReviewThreads,
				entry.CR.Number,
				fmt.Sprintf("CR #%d has %d unresolved review thread(s)", entry.CR.Number, count),
				sample,
			)
		}
	}

	for _, entry := range active {
		for _, chk := range entry.CR.Checks {
			if (chk.Conclusion == domain.CheckFailure || chk.Conclusion == domain.CheckCancelled) &&
				(chk.Required || reqCats[chk.Category]) {
				return blockerDecision(
					effectiveTrust,
					domain.BlockerFailingChecks,
					entry.CR.Number,
					fmt.Sprintf("CR #%d has failing required check %q", entry.CR.Number, chk.Name),
					fmt.Sprintf("category=%s conclusion=%s", chk.Category, chk.Conclusion),
				)
			}
		}
	}

	if cfg.RequiredCFLevel > domain.CFLevelNone {
		reqList := cfg.RequiredCFLevel.RequiredCategories()
		for _, entry := range active {
			for _, cat := range reqList {
				if reason := cfCategoryGap(entry.CR.Checks, cat); reason != "" {
					return blockerDecision(
						effectiveTrust,
						domain.BlockerCFComplianceGap,
						entry.CR.Number,
						fmt.Sprintf("CR #%d fails CF_LEVEL %d requirement for %s", entry.CR.Number, cfg.RequiredCFLevel, cat),
						reason,
					)
				}
			}
		}
	}

	for _, entry := range active {
		if msg := mergeGateReason(entry.CR, cfg); msg != "" {
			return blockerDecision(
				effectiveTrust,
				domain.BlockerMergeGate,
				entry.CR.Number,
				fmt.Sprintf("CR #%d blocked at merge gate", entry.CR.Number),
				msg,
			)
		}
	}

	var verifiedRunIDs []int
	var ceilingCR *int
	for _, entry := range active {
		if VerdictMatchesCR(entry.Verdict, entry.CR) {
			verifiedRunIDs = append(verifiedRunIDs, entry.CR.Number)
			continue
		}
		num := entry.CR.Number
		ceilingCR = &num
		break
	}

	for _, entry := range active {
		if isCRWaiting(entry.CR, cfg.RequiredCFLevel) {
			pending := entry.CR.Number
			return domain.StackDecision{
				Status:          domain.StatusWaiting,
				ExitCode:        0,
				EffectiveTrust:  effectiveTrust,
				VerifiedRunIDs:  verifiedRunIDs,
				CeilingCRNumber: ceilingCR,
				PendingCRNumber: &pending,
			}
		}
	}

	if cfg.RequireIndependentVerifier && len(verifiedRunIDs) == 0 {
		crNum := 0
		if ceilingCR != nil {
			crNum = *ceilingCR
		}
		return domain.StackDecision{
			Status:          domain.StatusBlocker,
			ExitCode:        domain.BlockerMergeGate.ExitCode(),
			EffectiveTrust:  effectiveTrust,
			CeilingCRNumber: ceilingCR,
			Blocker: &domain.MergeBlocker{
				Kind:     domain.BlockerMergeGate,
				CRNumber: crNum,
				Summary:  "independent verification verdict is required before merge",
				Detail:   fmt.Sprintf("CR #%d lacks a matching independent verification verdict", crNum),
			},
		}
	}

	return domain.StackDecision{
		Status:          domain.StatusReady,
		ExitCode:        0,
		EffectiveTrust:  effectiveTrust,
		VerifiedRunIDs:  verifiedRunIDs,
		CeilingCRNumber: ceilingCR,
	}
}

func computeEffectiveTrust(entries []domain.StackEntry, cfg domain.PolicyConfig) domain.TrustMode {
	effective := cfg.EffectiveTrustMode("")
	for _, entry := range entries {
		candidate := cfg.EffectiveTrustMode(entry.CR.BaseBranch)
		if TrustRank(candidate) < TrustRank(effective) {
			effective = candidate
		}
	}
	return effective
}

// TrustRank orders trust modes from strictest (manual=0) to most permissive (auto=2).
func TrustRank(mode domain.TrustMode) int {
	switch mode {
	case domain.TrustManual:
		return 0
	case domain.TrustSupervised:
		return 1
	case domain.TrustAuto:
		return 2
	default:
		return 1
	}
}

func allMerged(entries []domain.StackEntry) bool {
	for _, entry := range entries {
		if entry.CR.State != domain.CRMerged {
			return false
		}
	}
	return true
}

func requiredCategorySet(level domain.CFLevel) map[domain.CheckCategory]bool {
	cats := level.RequiredCategories()
	if len(cats) == 0 {
		return nil
	}
	set := make(map[domain.CheckCategory]bool, len(cats))
	for _, c := range cats {
		set[c] = true
	}
	return set
}

func blockerDecision(trust domain.TrustMode, kind domain.BlockerKind, crNumber int, summary, detail string) domain.StackDecision {
	return domain.StackDecision{
		Status:         domain.StatusBlocker,
		ExitCode:       kind.ExitCode(),
		EffectiveTrust: trust,
		Blocker: &domain.MergeBlocker{
			Kind:     kind,
			CRNumber: crNumber,
			Summary:  summary,
			Detail:   detail,
		},
	}
}

func unresolvedThreadSummary(threads []domain.ReviewThread) (int, string) {
	count := 0
	var first string
	for _, th := range threads {
		if th.Resolved {
			continue
		}
		count++
		if first == "" {
			if th.Path != "" {
				first = fmt.Sprintf("thread %s by %s on %s", th.ID, th.Author, th.Path)
			} else {
				first = fmt.Sprintf("thread %s by %s", th.ID, th.Author)
			}
		}
	}
	return count, first
}

func cfCategoryGap(checks []domain.PipelineCheck, cat domain.CheckCategory) string {
	found := false
	hasSuccess := false
	hasPending := false
	var lastNonPass domain.CheckConclusion
	var lastName string

	for _, chk := range checks {
		if chk.Category != cat {
			continue
		}
		found = true
		switch chk.Conclusion {
		case domain.CheckFailure, domain.CheckCancelled:
			return fmt.Sprintf("check %q concluded with %s", chk.Name, chk.Conclusion)
		case domain.CheckSuccess:
			hasSuccess = true
		case domain.CheckPending:
			hasPending = true
		default:
			lastNonPass = chk.Conclusion
			lastName = chk.Name
		}
	}
	if !found {
		return fmt.Sprintf("missing required security/compliance check for category %s", cat)
	}
	if !hasSuccess && !hasPending {
		return fmt.Sprintf("required category %s check %q concluded with %s (expected success)", cat, lastName, lastNonPass)
	}
	return ""
}

func mergeGateReason(cr domain.ChangeRequest, cfg domain.PolicyConfig) string {
	if cr.State == domain.CRClosed {
		return "change request is closed"
	}
	if cr.IsDraft && !cfg.AllowDraft {
		return "change request is in draft state"
	}
	if cr.ReviewDecision == domain.ReviewChangesRequested {
		return "changes have been requested by reviewers"
	}
	if cr.Approvals.BlockedBySoD {
		return "blocked by segregation of duties (author cannot approve own change)"
	}
	if cr.Approvals.RequiredCount > 0 && len(cr.Approvals.ApprovedBy) < cr.Approvals.RequiredCount {
		return fmt.Sprintf("requires %d approvals, currently has %d", cr.Approvals.RequiredCount, len(cr.Approvals.ApprovedBy))
	}
	if cr.ReviewDecision == domain.ReviewRequired {
		return "review approval is required"
	}
	return ""
}

func isCRWaiting(cr domain.ChangeRequest, level domain.CFLevel) bool {
	if cr.Mergeability == domain.MergeabilityUnknown {
		return true
	}
	for _, chk := range cr.Checks {
		if chk.Required && chk.Conclusion == domain.CheckPending {
			return true
		}
		if chk.Category == domain.CategoryReviewAutomation && chk.Conclusion == domain.CheckPending {
			return true
		}
	}
	if level > domain.CFLevelNone {
		for _, cat := range level.RequiredCategories() {
			if cfCategoryPending(cr.Checks, cat) {
				return true
			}
		}
	}
	return false
}

func cfCategoryPending(checks []domain.PipelineCheck, cat domain.CheckCategory) bool {
	hasSuccess := false
	hasPending := false
	for _, chk := range checks {
		if chk.Category != cat {
			continue
		}
		switch chk.Conclusion {
		case domain.CheckSuccess:
			hasSuccess = true
		case domain.CheckPending:
			hasPending = true
		}
	}
	return !hasSuccess && hasPending
}
