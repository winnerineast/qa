package formal

import (
	"fmt"
	"slices"
	"strings"
)

// Supported statechart machine names.
const (
	MachineReleaseStack    = "release-stack"
	MachineAndonRetry      = "andon-retry"
	MachineGitOpsPromotion = "gitops-promotion"
)

// Release-stack safety invariant identifiers.
const (
	InvAndonHaltsMerge             = "AndonHaltsMerge"
	InvNoAuthorSelfMerge           = "NoAuthorSelfMerge"
	InvProdNeverAutoMerges         = "ProdNeverAutoMerges"
	InvCeilingNeverSkipped         = "CeilingNeverSkipped"
	InvNoMergeWithConflictOrThread = "NoMergeWithConflictOrThread"
)

// Andon-retry safety invariant identifiers.
const (
	InvRetryRespectsMaxFailures = "RetryRespectsMaxFailures"
	InvAndonHaltsRetry          = "AndonHaltsRetry"
	InvBackoffBounded           = "BackoffBounded"
	InvMaxFailuresRaisesAndon   = "MaxFailuresRaisesAndon"
)

// GitOps-promotion safety invariant identifiers.
const (
	InvNoManifestBeforeAppMerge = "NoManifestBeforeAppMerge"
	InvNoLiveWithoutArgoSync    = "NoLiveWithoutArgoSync"
	InvAndonHaltsPromotion      = "AndonHaltsPromotion"
	InvProdRequiresApproval     = "ProdRequiresApproval"
)

// StateSnapshot holds the complete finite state of a verified statechart model.
type StateSnapshot struct {
	Machine             string `json:"machine"`
	Phase               string `json:"phase"`
	AndonActive         bool   `json:"andonActive"`
	HasConflict         bool   `json:"hasConflict"`
	HasUnresolvedThread bool   `json:"hasUnresolvedThread"`
	ChecksFailed        bool   `json:"checksFailed"`
	Author              string `json:"author,omitempty"`
	Verifier            string `json:"verifier,omitempty"`
	EnvProd             bool   `json:"envProd"`
	ProdPolicyLock      bool   `json:"prodPolicyLock"`
	HasUnverifiedParent bool   `json:"hasUnverifiedParent"`
	AutoMerged          bool   `json:"autoMerged"`
	Failures            int    `json:"failures"`
	MaxFailures         int    `json:"maxFailures"`
	BackoffSec          int    `json:"backoffSec"`
	AppVerified         bool   `json:"appVerified"`
	CFPassed            bool   `json:"cfPassed"`
	Countersigned       bool   `json:"countersigned"`
	ArgoSynced          bool   `json:"argoSynced"`
	GoldenSignalsOK     bool   `json:"goldenSignalsOk"`
}

// Transition represents a single labeled transition between two finite states.
type Transition struct {
	Action string
	From   StateSnapshot
	To     StateSnapshot
}

type invariantRule struct {
	Name  string
	Check func(from StateSnapshot, action string, to StateSnapshot) bool
}

type machineSpec struct {
	Name         string
	Initial      StateSnapshot
	States       []string
	Invariants   []invariantRule
	DefaultFault string
	Transitions  func(s StateSnapshot, fault string) []Transition
}

// SupportedMachines returns the canonical sorted list of verifiable statechart names.
func SupportedMachines() []string {
	return []string{MachineAndonRetry, MachineGitOpsPromotion, MachineReleaseStack}
}

func lookupMachine(name string) (machineSpec, error) {
	switch strings.TrimSpace(name) {
	case MachineReleaseStack:
		return releaseStackSpec(), nil
	case MachineAndonRetry:
		return andonRetrySpec(), nil
	case MachineGitOpsPromotion:
		return gitopsPromotionSpec(), nil
	default:
		return machineSpec{}, fmt.Errorf("unknown formal state machine %q", name)
	}
}

func releaseStackSpec() machineSpec {
	return machineSpec{
		Name: MachineReleaseStack,
		Initial: StateSnapshot{
			Machine:             MachineReleaseStack,
			Phase:               "Open",
			Author:              "dev-alice",
			Verifier:            "verifier-bob",
			EnvProd:             true,
			ProdPolicyLock:      true,
			HasUnverifiedParent: false,
		},
		States: []string{
			"Open", "Conflicted", "ThreadsOpen", "CheckFailed",
			"SoDBlocked", "AndonHalted", "Verified", "Merged",
		},
		Invariants: []invariantRule{
			{
				Name: InvAndonHaltsMerge,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "Merged" {
						return true
					}
					return !from.AndonActive && !to.AndonActive
				},
			},
			{
				Name: InvNoAuthorSelfMerge,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "Merged" {
						return true
					}
					return !strings.EqualFold(from.Verifier, from.Author) &&
						!strings.EqualFold(to.Verifier, to.Author)
				},
			},
			{
				Name: InvProdNeverAutoMerges,
				Check: func(from StateSnapshot, action string, to StateSnapshot) bool {
					isAuto := action == "AutoMerged" || to.AutoMerged
					if !isAuto {
						return true
					}
					return !(from.EnvProd && from.ProdPolicyLock) && !(to.EnvProd && to.ProdPolicyLock)
				},
			},
			{
				Name: InvCeilingNeverSkipped,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "Merged" {
						return true
					}
					return !from.HasUnverifiedParent && !to.HasUnverifiedParent
				},
			},
			{
				Name: InvNoMergeWithConflictOrThread,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "Merged" {
						return true
					}
					return !from.HasConflict && !to.HasConflict &&
						!from.HasUnresolvedThread && !to.HasUnresolvedThread
				},
			},
		},
		DefaultFault: InvAndonHaltsMerge,
		Transitions:  releaseStackTransitions,
	}
}

func releaseStackTransitions(s StateSnapshot, fault string) []Transition {
	if s.Phase == "Merged" {
		return nil
	}

	var out []Transition
	add := func(action string, next StateSnapshot) {
		out = append(out, Transition{Action: action, From: s, To: next})
	}

	if s.Phase == "Open" || s.Phase == "Verified" {
		if s.EnvProd {
			next := s
			next.EnvProd = false
			add("SwitchToStaging", next)
		} else {
			next := s
			next.EnvProd = true
			add("SwitchToProd", next)
		}
		if s.HasUnverifiedParent {
			next := s
			next.HasUnverifiedParent = false
			add("ParentMerged", next)
		} else {
			next := s
			next.HasUnverifiedParent = true
			add("AttachUnverifiedParent", next)
		}
	}

	switch s.Phase {
	case "Open":
		c := s
		c.Phase = "Conflicted"
		c.HasConflict = true
		add("DetectConflict", c)

		th := s
		th.Phase = "ThreadsOpen"
		th.HasUnresolvedThread = true
		add("OpenThread", th)

		cf := s
		cf.Phase = "CheckFailed"
		cf.ChecksFailed = true
		add("FailCheck", cf)

		sod := s
		sod.Phase = "SoDBlocked"
		sod.Verifier = s.Author
		add("SelfApproveAttempt", sod)

		an := s
		an.Phase = "AndonHalted"
		an.AndonActive = true
		add("RaiseAndon", an)

		if !s.AndonActive && !s.HasConflict && !s.HasUnresolvedThread && !s.ChecksFailed && !strings.EqualFold(s.Verifier, s.Author) {
			v := s
			v.Phase = "Verified"
			add("Verify", v)
		}

	case "Conflicted":
		res := s
		res.Phase = "Open"
		res.HasConflict = false
		add("ResolveConflict", res)

		an := s
		an.Phase = "AndonHalted"
		an.AndonActive = true
		add("RaiseAndon", an)

		if fault == InvNoMergeWithConflictOrThread {
			m := s
			m.Phase = "Merged"
			add("ForceMergeWithConflict", m)
		}

	case "ThreadsOpen":
		res := s
		res.Phase = "Open"
		res.HasUnresolvedThread = false
		add("ResolveThread", res)

		an := s
		an.Phase = "AndonHalted"
		an.AndonActive = true
		add("RaiseAndon", an)

		if fault == InvNoMergeWithConflictOrThread {
			m := s
			m.Phase = "Merged"
			add("ForceMergeWithThread", m)
		}

	case "CheckFailed":
		pass := s
		pass.Phase = "Open"
		pass.ChecksFailed = false
		add("PassCheck", pass)

		an := s
		an.Phase = "AndonHalted"
		an.AndonActive = true
		add("RaiseAndon", an)

	case "SoDBlocked":
		ind := s
		ind.Phase = "Open"
		ind.Verifier = "verifier-bob"
		add("AssignIndependentVerifier", ind)

		an := s
		an.Phase = "AndonHalted"
		an.AndonActive = true
		add("RaiseAndon", an)

		if fault == InvNoAuthorSelfMerge {
			m := s
			m.Phase = "Merged"
			add("SelfMerge", m)
		}

	case "AndonHalted":
		clr := s
		clr.AndonActive = false
		clr.Phase = restoreNonAndonPhase(clr)
		add("ClearAndon", clr)

		if fault == InvAndonHaltsMerge {
			m := s
			m.Phase = "Merged"
			add("BypassMergeOnAndon", m)
		}

	case "Verified":
		an := s
		an.Phase = "AndonHalted"
		an.AndonActive = true
		add("RaiseAndon", an)

		c := s
		c.Phase = "Conflicted"
		c.HasConflict = true
		add("DetectConflict", c)

		clean := !s.AndonActive && !s.HasConflict && !s.HasUnresolvedThread &&
			!s.ChecksFailed && !strings.EqualFold(s.Verifier, s.Author)

		if clean && (!s.HasUnverifiedParent || fault == InvCeilingNeverSkipped) {
			m := s
			m.Phase = "Merged"
			m.AutoMerged = false
			add("SupervisedMerge", m)
		}
		if clean && !s.HasUnverifiedParent && (!(s.EnvProd && s.ProdPolicyLock) || fault == InvProdNeverAutoMerges) {
			m := s
			m.Phase = "Merged"
			m.AutoMerged = true
			add("AutoMerged", m)
		}
	}

	return out
}

func restoreNonAndonPhase(s StateSnapshot) string {
	switch {
	case s.HasConflict:
		return "Conflicted"
	case s.HasUnresolvedThread:
		return "ThreadsOpen"
	case s.ChecksFailed:
		return "CheckFailed"
	case strings.EqualFold(s.Verifier, s.Author):
		return "SoDBlocked"
	default:
		return "Open"
	}
}

func andonRetrySpec() machineSpec {
	return machineSpec{
		Name: MachineAndonRetry,
		Initial: StateSnapshot{
			Machine:     MachineAndonRetry,
			Phase:       "Idle",
			MaxFailures: 3,
		},
		States: []string{
			"Idle", "TransientError", "BackingOff", "AndonRaised", "Recovered",
		},
		Invariants: []invariantRule{
			{
				Name: InvRetryRespectsMaxFailures,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "BackingOff" {
						return true
					}
					return from.Failures < from.MaxFailures && to.Failures < to.MaxFailures
				},
			},
			{
				Name: InvAndonHaltsRetry,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "BackingOff" && to.Phase != "Recovered" {
						return true
					}
					return !from.AndonActive && !to.AndonActive
				},
			},
			{
				Name: InvBackoffBounded,
				Check: func(_ StateSnapshot, _ string, to StateSnapshot) bool {
					return to.BackoffSec >= 0 && to.BackoffSec <= 300
				},
			},
			{
				Name: InvMaxFailuresRaisesAndon,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase == "Recovered" && from.Failures >= from.MaxFailures {
						return false
					}
					return true
				},
			},
		},
		DefaultFault: InvRetryRespectsMaxFailures,
		Transitions:  andonRetryTransitions,
	}
}

func andonRetryTransitions(s StateSnapshot, fault string) []Transition {
	var out []Transition
	add := func(action string, next StateSnapshot) {
		out = append(out, Transition{Action: action, From: s, To: next})
	}

	switch s.Phase {
	case "Idle":
		fail := s
		fail.Phase = "TransientError"
		if fail.Failures < fail.MaxFailures {
			fail.Failures++
		}
		add("QueryFailed", fail)

	case "TransientError":
		if s.Failures < s.MaxFailures || fault == InvRetryRespectsMaxFailures {
			bo := s
			bo.Phase = "BackingOff"
			bo.BackoffSec = computeRetryBackoffSec(s.Failures)
			add("ScheduleBackoff", bo)
		}
		if s.Failures >= s.MaxFailures {
			an := s
			an.Phase = "AndonRaised"
			an.AndonActive = true
			add("EscalateAndon", an)
		}
		if !s.AndonActive && s.Failures < s.MaxFailures {
			rec := s
			rec.Phase = "Recovered"
			rec.Failures = 0
			rec.BackoffSec = 0
			add("QuerySucceeded", rec)
		}

	case "BackingOff":
		fail := s
		fail.Phase = "TransientError"
		if fail.Failures < fail.MaxFailures {
			fail.Failures++
		}
		add("QueryFailed", fail)

		if !s.AndonActive {
			rec := s
			rec.Phase = "Recovered"
			rec.Failures = 0
			rec.BackoffSec = 0
			add("QuerySucceeded", rec)
		}

	case "AndonRaised":
		clr := s
		clr.Phase = "Idle"
		clr.AndonActive = false
		clr.Failures = 0
		clr.BackoffSec = 0
		add("ClearAndon", clr)

		if fault == InvAndonHaltsRetry {
			rec := s
			rec.Phase = "Recovered"
			add("BypassRetryRecovery", rec)
		}

	case "Recovered":
		idle := s
		idle.Phase = "Idle"
		add("ResetIdle", idle)
	}

	return out
}

func computeRetryBackoffSec(failures int) int {
	if failures <= 0 {
		return 0
	}
	d := 60
	for i := 1; i < failures; i++ {
		d *= 2
		if d >= 300 {
			return 300
		}
	}
	return d
}

func gitopsPromotionSpec() machineSpec {
	return machineSpec{
		Name: MachineGitOpsPromotion,
		Initial: StateSnapshot{
			Machine:        MachineGitOpsPromotion,
			Phase:          "AppOpen",
			EnvProd:        true,
			ProdPolicyLock: true,
		},
		States: []string{
			"AppOpen", "AppMerged", "ManifestPushed", "ArgoSyncing", "LiveHealthy", "RolledBack",
		},
		Invariants: []invariantRule{
			{
				Name: InvNoManifestBeforeAppMerge,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "ManifestPushed" {
						return true
					}
					return from.Phase == "AppMerged" && from.AppVerified && from.CFPassed
				},
			},
			{
				Name: InvNoLiveWithoutArgoSync,
				Check: func(_ StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "LiveHealthy" {
						return true
					}
					return to.ArgoSynced && to.GoldenSignalsOK && !to.AndonActive
				},
			},
			{
				Name: InvAndonHaltsPromotion,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "AppMerged" && to.Phase != "ManifestPushed" &&
						to.Phase != "ArgoSyncing" && to.Phase != "LiveHealthy" {
						return true
					}
					return !from.AndonActive && !to.AndonActive
				},
			},
			{
				Name: InvProdRequiresApproval,
				Check: func(from StateSnapshot, _ string, to StateSnapshot) bool {
					if to.Phase != "AppMerged" {
						return true
					}
					if from.EnvProd && from.ProdPolicyLock {
						return from.Countersigned
					}
					return true
				},
			},
		},
		DefaultFault: InvNoManifestBeforeAppMerge,
		Transitions:  gitopsPromotionTransitions,
	}
}

func gitopsPromotionTransitions(s StateSnapshot, fault string) []Transition {
	var out []Transition
	add := func(action string, next StateSnapshot) {
		out = append(out, Transition{Action: action, From: s, To: next})
	}

	switch s.Phase {
	case "AppOpen":
		if !s.AppVerified || !s.CFPassed {
			v := s
			v.AppVerified = true
			v.CFPassed = true
			add("PassAppVerification", v)
		}
		if !s.Countersigned {
			ap := s
			ap.Countersigned = true
			add("ApproveProdRelease", ap)
		}
		if !s.AndonActive {
			an := s
			an.AndonActive = true
			add("RaiseAndon", an)
		} else {
			clr := s
			clr.AndonActive = false
			add("ClearAndon", clr)
		}
		if !s.AndonActive && s.AppVerified && s.CFPassed && (!s.EnvProd || !s.ProdPolicyLock || s.Countersigned) {
			m := s
			m.Phase = "AppMerged"
			add("MergeApp", m)
		}
		if fault == InvNoManifestBeforeAppMerge {
			mp := s
			mp.Phase = "ManifestPushed"
			add("BypassPushManifest", mp)
		}

	case "AppMerged":
		if !s.AndonActive && s.AppVerified && s.CFPassed {
			mp := s
			mp.Phase = "ManifestPushed"
			add("PushManifest", mp)
		}
		rb := s
		rb.Phase = "RolledBack"
		rb.AndonActive = true
		add("RaiseAndonRollback", rb)

	case "ManifestPushed":
		if !s.AndonActive {
			as := s
			as.Phase = "ArgoSyncing"
			add("StartArgoSync", as)
		}
		rb := s
		rb.Phase = "RolledBack"
		rb.AndonActive = true
		add("RaiseAndonRollback", rb)

	case "ArgoSyncing":
		if !s.AndonActive {
			lh := s
			lh.Phase = "LiveHealthy"
			lh.ArgoSynced = true
			lh.GoldenSignalsOK = true
			add("CompleteArgoHealthy", lh)
		}
		rb := s
		rb.Phase = "RolledBack"
		rb.ArgoSynced = false
		rb.GoldenSignalsOK = false
		add("DetectSyncFailure", rb)

	case "LiveHealthy":
		rb := s
		rb.Phase = "RolledBack"
		rb.AndonActive = true
		rb.GoldenSignalsOK = false
		add("PostDeployGoldenSignalFail", rb)

	case "RolledBack":
		clr := s
		clr.Phase = "AppOpen"
		clr.AndonActive = false
		clr.AppVerified = false
		clr.CFPassed = false
		clr.Countersigned = false
		clr.ArgoSynced = false
		clr.GoldenSignalsOK = false
		add("ResetAfterRollback", clr)
	}

	return out
}

// RenderMermaid renders a clean Mermaid stateDiagram-v2 diagram for the named state machine,
// optionally highlighting the final state/edge of a counterexample trace.
func RenderMermaid(machine string, counterexample ...string) (string, error) {
	spec, err := lookupMachine(machine)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("stateDiagram-v2\n")

	switch spec.Name {
	case MachineReleaseStack:
		b.WriteString("    [*] --> Open\n")
		b.WriteString("    Open --> Conflicted: DetectConflict\n")
		b.WriteString("    Conflicted --> Open: ResolveConflict\n")
		b.WriteString("    Open --> ThreadsOpen: OpenThread\n")
		b.WriteString("    ThreadsOpen --> Open: ResolveThread\n")
		b.WriteString("    Open --> CheckFailed: FailCheck\n")
		b.WriteString("    CheckFailed --> Open: PassCheck\n")
		b.WriteString("    Open --> SoDBlocked: SelfApproveAttempt\n")
		b.WriteString("    SoDBlocked --> Open: AssignIndependentVerifier\n")
		b.WriteString("    Open --> AndonHalted: RaiseAndon\n")
		b.WriteString("    Conflicted --> AndonHalted: RaiseAndon\n")
		b.WriteString("    ThreadsOpen --> AndonHalted: RaiseAndon\n")
		b.WriteString("    CheckFailed --> AndonHalted: RaiseAndon\n")
		b.WriteString("    SoDBlocked --> AndonHalted: RaiseAndon\n")
		b.WriteString("    Verified --> AndonHalted: RaiseAndon\n")
		b.WriteString("    AndonHalted --> Open: ClearAndon\n")
		b.WriteString("    Open --> Verified: Verify\n")
		b.WriteString("    Verified --> Conflicted: DetectConflict\n")
		b.WriteString("    Verified --> Merged: SupervisedMerge\n")
		b.WriteString("    Verified --> Merged: AutoMerged\n")
		b.WriteString("    Merged --> [*]\n")
	case MachineAndonRetry:
		b.WriteString("    [*] --> Idle\n")
		b.WriteString("    Idle --> TransientError: QueryFailed\n")
		b.WriteString("    TransientError --> BackingOff: ScheduleBackoff\n")
		b.WriteString("    BackingOff --> TransientError: QueryFailed\n")
		b.WriteString("    TransientError --> AndonRaised: EscalateAndon\n")
		b.WriteString("    TransientError --> Recovered: QuerySucceeded\n")
		b.WriteString("    BackingOff --> Recovered: QuerySucceeded\n")
		b.WriteString("    AndonRaised --> Idle: ClearAndon\n")
		b.WriteString("    Recovered --> Idle: ResetIdle\n")
	case MachineGitOpsPromotion:
		b.WriteString("    [*] --> AppOpen\n")
		b.WriteString("    AppOpen --> AppMerged: MergeApp\n")
		b.WriteString("    AppMerged --> ManifestPushed: PushManifest\n")
		b.WriteString("    ManifestPushed --> ArgoSyncing: StartArgoSync\n")
		b.WriteString("    ArgoSyncing --> LiveHealthy: CompleteArgoHealthy\n")
		b.WriteString("    ArgoSyncing --> RolledBack: DetectSyncFailure\n")
		b.WriteString("    AppMerged --> RolledBack: RaiseAndonRollback\n")
		b.WriteString("    ManifestPushed --> RolledBack: RaiseAndonRollback\n")
		b.WriteString("    LiveHealthy --> RolledBack: PostDeployGoldenSignalFail\n")
		b.WriteString("    RolledBack --> AppOpen: ResetAfterRollback\n")
	}

	if len(counterexample) > 0 {
		last := counterexample[len(counterexample)-1]
		if parsed, parseErr := ParseCounterexampleStep(last); parseErr == nil {
			b.WriteString(fmt.Sprintf("    %s --> %s: FAULT_%s\n", parsed.FromPhase, parsed.ToPhase, parsed.Action))
			if slices.Contains(spec.States, parsed.ToPhase) {
				b.WriteString("    classDef violation fill:#7f1d1d,stroke:#ef4444,color:#ffffff\n")
				b.WriteString(fmt.Sprintf("    class %s violation\n", parsed.ToPhase))
			}
		}
	}

	return b.String(), nil
}

// RenderTLA renders a TLA+ module specification corresponding to the named state machine.
func RenderTLA(machine string) (string, error) {
	spec, err := lookupMachine(machine)
	if err != nil {
		return "", err
	}

	switch spec.Name {
	case MachineReleaseStack:
		return `---- MODULE ReleaseStack ----
EXTENDS Naturals

CONSTANTS AuthorActor, IndependentVerifier
VARIABLES phase, andonActive, hasConflict, hasUnresolvedThread, checksFailed,
          verifier, envProd, prodPolicyLock, hasUnverifiedParent, autoMerged

vars == <<phase, andonActive, hasConflict, hasUnresolvedThread, checksFailed,
          verifier, envProd, prodPolicyLock, hasUnverifiedParent, autoMerged>>

Init ==
    /\ phase = "Open"
    /\ andonActive = FALSE
    /\ hasConflict = FALSE
    /\ hasUnresolvedThread = FALSE
    /\ checksFailed = FALSE
    /\ verifier = IndependentVerifier
    /\ envProd = TRUE
    /\ prodPolicyLock = TRUE
    /\ hasUnverifiedParent = TRUE
    /\ autoMerged = FALSE

Verify ==
    /\ phase = "Open"
    /\ ~andonActive /\ ~hasConflict /\ ~hasUnresolvedThread /\ ~checksFailed
    /\ verifier # AuthorActor
    /\ phase' = "Verified"
    /\ UNCHANGED <<andonActive, hasConflict, hasUnresolvedThread, checksFailed,
                   verifier, envProd, prodPolicyLock, hasUnverifiedParent, autoMerged>>

SupervisedMerge ==
    /\ phase = "Verified"
    /\ ~andonActive /\ ~hasConflict /\ ~hasUnresolvedThread /\ ~checksFailed
    /\ verifier # AuthorActor
    /\ ~hasUnverifiedParent
    /\ phase' = "Merged"
    /\ autoMerged' = FALSE
    /\ UNCHANGED <<andonActive, hasConflict, hasUnresolvedThread, checksFailed,
                   verifier, envProd, prodPolicyLock, hasUnverifiedParent>>

AutoMerged ==
    /\ phase = "Verified"
    /\ ~andonActive /\ ~hasConflict /\ ~hasUnresolvedThread /\ ~checksFailed
    /\ verifier # AuthorActor
    /\ ~hasUnverifiedParent
    /\ ~(envProd /\ prodPolicyLock)
    /\ phase' = "Merged"
    /\ autoMerged' = TRUE
    /\ UNCHANGED <<andonActive, hasConflict, hasUnresolvedThread, checksFailed,
                   verifier, envProd, prodPolicyLock, hasUnverifiedParent>>

AndonHaltsMerge == (phase = "Merged") => ~andonActive
NoAuthorSelfMerge == (phase = "Merged") => (verifier # AuthorActor)
ProdNeverAutoMerges == autoMerged => ~(envProd /\ prodPolicyLock)
CeilingNeverSkipped == (phase = "Merged") => ~hasUnverifiedParent
NoMergeWithConflictOrThread == (phase = "Merged") => (~hasConflict /\ ~hasUnresolvedThread)

Spec == Init /\ [][Verify \/ SupervisedMerge \/ AutoMerged]_vars
====
`, nil

	case MachineAndonRetry:
		return `---- MODULE AndonRetry ----
EXTENDS Naturals

CONSTANT MaxFailures
VARIABLES phase, failures, backoffSec, andonActive

vars == <<phase, failures, backoffSec, andonActive>>

Init ==
    /\ phase = "Idle"
    /\ failures = 0
    /\ backoffSec = 0
    /\ andonActive = FALSE

ScheduleBackoff ==
    /\ phase = "TransientError"
    /\ failures < MaxFailures
    /\ phase' = "BackingOff"
    /\ backoffSec' = IF failures = 1 THEN 60 ELSE IF failures = 2 THEN 120 ELSE 300
    /\ UNCHANGED <<failures, andonActive>>

EscalateAndon ==
    /\ phase = "TransientError"
    /\ failures >= MaxFailures
    /\ phase' = "AndonRaised"
    /\ andonActive' = TRUE
    /\ UNCHANGED <<failures, backoffSec>>

RetryRespectsMaxFailures == (phase = "BackingOff") => (failures < MaxFailures)
AndonHaltsRetry == (phase \in {"BackingOff", "Recovered"}) => ~andonActive
BackoffBounded == backoffSec >= 0 /\ backoffSec <= 300
MaxFailuresRaisesAndon == (phase = "Recovered") => (failures < MaxFailures)

Spec == Init /\ [][ScheduleBackoff \/ EscalateAndon]_vars
====
`, nil

	case MachineGitOpsPromotion:
		return `---- MODULE GitOpsPromotion ----
EXTENDS Naturals

VARIABLES phase, appVerified, cfPassed, andonActive, envProd, prodPolicyLock,
          countersigned, argoSynced, goldenSignalsOk

vars == <<phase, appVerified, cfPassed, andonActive, envProd, prodPolicyLock,
          countersigned, argoSynced, goldenSignalsOk>>

Init ==
    /\ phase = "AppOpen"
    /\ appVerified = FALSE
    /\ cfPassed = FALSE
    /\ andonActive = FALSE
    /\ envProd = TRUE
    /\ prodPolicyLock = TRUE
    /\ countersigned = FALSE
    /\ argoSynced = FALSE
    /\ goldenSignalsOk = FALSE

NoManifestBeforeAppMerge == (phase = "ManifestPushed") => (appVerified /\ cfPassed)
NoLiveWithoutArgoSync == (phase = "LiveHealthy") => (argoSynced /\ goldenSignalsOk /\ ~andonActive)
AndonHaltsPromotion == (phase \in {"AppMerged", "ManifestPushed", "ArgoSyncing", "LiveHealthy"}) => ~andonActive
ProdRequiresApproval == (phase = "AppMerged" /\ envProd /\ prodPolicyLock) => countersigned

Spec == Init /\ [][UNCHANGED vars]_vars
====
`, nil
	}

	return "", fmt.Errorf("unknown formal state machine %q", machine)
}
