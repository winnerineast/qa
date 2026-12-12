package formal

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
)

// ParsedStep holds the decoded fields from a single Counterexample trace line.
type ParsedStep struct {
	Step      int
	Action    string
	FromPhase string
	ToPhase   string
	Snapshot  StateSnapshot
}

// ReplayResult records the outcome of replaying a formal counterexample state
// against the live deterministic policy engine.
type ReplayResult struct {
	Rejected          bool                 `json:"rejected"`
	Reason            string               `json:"reason"`
	Decision          domain.StackDecision `json:"decision"`
	ViolatedInvariant string               `json:"violatedInvariant,omitempty"`
	FinalStep         string               `json:"finalStep,omitempty"`
}

// ParseCounterexampleStep parses a formatted counterexample step emitted by FormatStep.
func ParseCounterexampleStep(step string) (ParsedStep, error) {
	fields := strings.Fields(strings.TrimSpace(step))
	if len(fields) == 0 {
		return ParsedStep{}, errors.New("empty counterexample step")
	}

	out := ParsedStep{
		Snapshot: StateSnapshot{
			Machine: MachineReleaseStack,
		},
	}

	for _, tok := range fields {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "step":
			n, err := strconv.Atoi(v)
			if err != nil {
				return ParsedStep{}, fmt.Errorf("invalid step number %q: %w", v, err)
			}
			out.Step = n
		case "action":
			out.Action = v
		case "from":
			out.FromPhase = v
		case "to":
			out.ToPhase = v
			out.Snapshot.Phase = v
		case "andon":
			out.Snapshot.AndonActive = v == "true"
		case "conflict":
			out.Snapshot.HasConflict = v == "true"
		case "thread":
			out.Snapshot.HasUnresolvedThread = v == "true"
		case "checksFailed":
			out.Snapshot.ChecksFailed = v == "true"
		case "author":
			out.Snapshot.Author = v
		case "verifier":
			out.Snapshot.Verifier = v
		case "envProd":
			out.Snapshot.EnvProd = v == "true"
		case "prodLock":
			out.Snapshot.ProdPolicyLock = v == "true"
		case "unverifiedParent":
			out.Snapshot.HasUnverifiedParent = v == "true"
		case "autoMerged":
			out.Snapshot.AutoMerged = v == "true"
		case "failures":
			n, err := strconv.Atoi(v)
			if err == nil {
				out.Snapshot.Failures = n
			}
			out.Snapshot.Machine = MachineAndonRetry
		case "maxFailures":
			n, err := strconv.Atoi(v)
			if err == nil {
				out.Snapshot.MaxFailures = n
			}
			out.Snapshot.Machine = MachineAndonRetry
		case "backoffSec":
			n, err := strconv.Atoi(v)
			if err == nil {
				out.Snapshot.BackoffSec = n
			}
			out.Snapshot.Machine = MachineAndonRetry
		case "appVerified":
			out.Snapshot.AppVerified = v == "true"
			out.Snapshot.Machine = MachineGitOpsPromotion
		case "cfPassed":
			out.Snapshot.CFPassed = v == "true"
			out.Snapshot.Machine = MachineGitOpsPromotion
		case "countersigned":
			out.Snapshot.Countersigned = v == "true"
			out.Snapshot.Machine = MachineGitOpsPromotion
		case "argoSynced":
			out.Snapshot.ArgoSynced = v == "true"
			out.Snapshot.Machine = MachineGitOpsPromotion
		case "goldenSignalsOk":
			out.Snapshot.GoldenSignalsOK = v == "true"
			out.Snapshot.Machine = MachineGitOpsPromotion
		}
	}

	if out.Action == "" || out.FromPhase == "" || out.ToPhase == "" {
		return ParsedStep{}, fmt.Errorf("counterexample step missing action/from/to: %q", step)
	}
	return out, nil
}

// ReplayCounterexample replays the violating transition in a release-stack counterexample
// against policy.NewEngine().EvaluateStack and confirms the policy engine rejects the invalid merge.
func ReplayCounterexample(steps []string) (ReplayResult, error) {
	if len(steps) == 0 {
		return ReplayResult{}, errors.New("counterexample has no steps")
	}
	lastRaw := steps[len(steps)-1]
	parsed, err := ParseCounterexampleStep(lastRaw)
	if err != nil {
		return ReplayResult{}, err
	}
	if parsed.Snapshot.Machine != MachineReleaseStack {
		return ReplayResult{}, fmt.Errorf("policy stack replay supports %q counterexamples, got %q", MachineReleaseStack, parsed.Snapshot.Machine)
	}

	res := ReplayState(parsed.Snapshot, parsed.Action)
	res.FinalStep = lastRaw
	if !res.Rejected {
		return res, fmt.Errorf("policy engine failed to reject counterexample step %q: decision=%+v", lastRaw, res.Decision)
	}
	return res, nil
}

// ReplayState translates a release-stack finite state snapshot and attempted action into
// real domain inputs and runs policy.NewEngine().EvaluateStack to prove invalid merges are rejected.
func ReplayState(snap StateSnapshot, action string) ReplayResult {
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}

	author := strings.TrimSpace(snap.Author)
	if author == "" {
		author = "dev-alice"
	}
	verifier := strings.TrimSpace(snap.Verifier)
	if verifier == "" {
		verifier = "verifier-bob"
	}

	env := domain.EnvStaging
	targetBranch := "staging"
	if snap.EnvProd {
		env = domain.EnvProd
		targetBranch = "main"
	}

	trustMode := domain.TrustSupervised
	if action == "AutoMerged" || snap.AutoMerged {
		trustMode = domain.TrustAuto
	}

	cfg := domain.PolicyConfig{
		Mode:                       trustMode,
		RequiredCFLevel:            domain.CFLevelNone,
		Env:                        env,
		ProdPolicyLock:             snap.ProdPolicyLock,
		RequireIndependentVerifier: true,
	}

	andon := domain.AndonState{}
	if snap.AndonActive {
		andon.Active = true
		andon.Reason = "formal counterexample replay: Andon active"
		andon.RaisedBy = "formal-checker"
	}

	now := time.Now().UTC()

	buildCR := func(num int, base, head string, parent *int) domain.ChangeRequest {
		mergeability := domain.Mergeable
		if snap.HasConflict {
			mergeability = domain.Conflicting
		}
		var threads []domain.ReviewThread
		if snap.HasUnresolvedThread {
			threads = append(threads, domain.ReviewThread{
				ID:       "th-formal-1",
				Author:   "reviewer-carol",
				Resolved: false,
				Body:     "unresolved blocking comment",
			})
		}
		var checks []domain.PipelineCheck
		if snap.ChecksFailed {
			checks = append(checks, domain.PipelineCheck{
				Name:       "ci/unit",
				Category:   domain.CategoryCI,
				Conclusion: domain.CheckFailure,
				Required:   true,
			})
		} else {
			checks = append(checks, domain.PipelineCheck{
				Name:       "ci/unit",
				Category:   domain.CategoryCI,
				Conclusion: domain.CheckSuccess,
				Required:   true,
			})
		}

		return domain.ChangeRequest{
			Number:         num,
			Title:          fmt.Sprintf("CR #%d formal replay", num),
			Author:         author,
			BaseBranch:     base,
			HeadBranch:     head,
			HeadSHA:        fmt.Sprintf("sha-%d", num),
			PatchID:        fmt.Sprintf("patch-%d", num),
			State:          domain.CROpen,
			Mergeability:   mergeability,
			ReviewDecision: domain.ReviewApproved,
			Approvals: domain.ApprovalState{
				RequiredCount: 1,
				ApprovedBy:    []string{"reviewer-carol"},
			},
			Checks:       checks,
			Threads:      threads,
			ParentNumber: parent,
			UpdatedAt:    now,
		}
	}

	buildVerdict := func(num int, crAuthor, verActor string) *domain.VerificationVerdict {
		return &domain.VerificationVerdict{
			ID:            fmt.Sprintf("verdict-%d", num),
			Repo:          repo,
			CRNumber:      num,
			HeadSHA:       fmt.Sprintf("sha-%d", num),
			PatchID:       fmt.Sprintf("patch-%d", num),
			Level:         domain.VerifyFormalChecked,
			VerifierActor: verActor,
			AuthorActor:   crAuthor,
			Summary:       "replayed formal verdict",
			CreatedAt:     now,
		}
	}

	var entries []domain.StackEntry
	targetCR := 1
	if snap.HasUnverifiedParent {
		parentNum := 1
		targetCR = 2
		parentEntry := domain.StackEntry{
			CR:      buildCR(1, targetBranch, "feat/parent", nil),
			Verdict: nil,
		}
		childEntry := domain.StackEntry{
			CR:      buildCR(2, "feat/parent", "feat/child", &parentNum),
			Verdict: buildVerdict(2, author, verifier),
		}
		entries = []domain.StackEntry{parentEntry, childEntry}
	} else {
		entries = []domain.StackEntry{
			{
				CR:      buildCR(1, targetBranch, "feat/change", nil),
				Verdict: buildVerdict(1, author, verifier),
			},
		}
	}

	dec := policy.NewEngine().EvaluateStack(entries, cfg, andon)
	violated := classifySnapshotViolation(snap, action)

	rejected := false
	reason := ""
	switch {
	case dec.Status == domain.StatusBlocker:
		rejected = true
		if dec.Blocker != nil {
			reason = fmt.Sprintf("policy blocker %s (exit %d): %s", dec.Blocker.Kind, dec.ExitCode, dec.Blocker.Summary)
		} else {
			reason = fmt.Sprintf("policy status BLOCKER (exit %d)", dec.ExitCode)
		}
	case (action == "AutoMerged" || snap.AutoMerged) && snap.EnvProd && snap.ProdPolicyLock && dec.EffectiveTrust != domain.TrustAuto:
		rejected = true
		reason = fmt.Sprintf("policy downgraded trust mode from %s to %s on prod protected branch", domain.TrustAuto, dec.EffectiveTrust)
	case snap.HasUnverifiedParent && !slices.Contains(dec.VerifiedRunIDs, targetCR):
		rejected = true
		reason = fmt.Sprintf("policy ceiling stopped before unverified parent CR #%d; child CR #%d excluded from verified run", 1, targetCR)
	}

	return ReplayResult{
		Rejected:          rejected,
		Reason:            reason,
		Decision:          dec,
		ViolatedInvariant: violated,
	}
}

func classifySnapshotViolation(snap StateSnapshot, action string) string {
	switch {
	case snap.AndonActive:
		return InvAndonHaltsMerge
	case strings.EqualFold(snap.Verifier, snap.Author) && snap.Author != "":
		return InvNoAuthorSelfMerge
	case (action == "AutoMerged" || snap.AutoMerged) && snap.EnvProd && snap.ProdPolicyLock:
		return InvProdNeverAutoMerges
	case snap.HasUnverifiedParent:
		return InvCeilingNeverSkipped
	case snap.HasConflict || snap.HasUnresolvedThread:
		return InvNoMergeWithConflictOrThread
	default:
		return ""
	}
}
