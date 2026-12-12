package formal

import (
	"slices"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestReachableStatesCoverAllMachines(t *testing.T) {
	want := map[string][]string{
		MachineReleaseStack: {
			"AndonHalted", "CheckFailed", "Conflicted", "Merged",
			"Open", "SoDBlocked", "ThreadsOpen", "Verified",
		},
		MachineAndonRetry: {
			"AndonRaised", "BackingOff", "Idle", "Recovered", "TransientError",
		},
		MachineGitOpsPromotion: {
			"AppMerged", "AppOpen", "ArgoSyncing", "LiveHealthy", "ManifestPushed", "RolledBack",
		},
	}

	for _, machine := range SupportedMachines() {
		phases, err := ReachablePhases(machine)
		if err != nil {
			t.Fatalf("ReachablePhases(%s): %v", machine, err)
		}
		if !slices.Equal(phases, want[machine]) {
			t.Fatalf("%s phases = %v, want %v", machine, phases, want[machine])
		}
	}
}

func TestCheckWithFalsifiabilityAllMachines(t *testing.T) {
	const syncSHA = "44a95b3c8253075d8c4cb71602c2a8c1875e05f6"

	for _, machine := range SupportedMachines() {
		t.Run(machine, func(t *testing.T) {
			report, err := CheckWithFalsifiability(machine, syncSHA)
			if err != nil {
				t.Fatalf("CheckWithFalsifiability(%s): %v", machine, err)
			}
			if report.MachineName != machine {
				t.Fatalf("MachineName = %q, want %q", report.MachineName, machine)
			}
			if report.SyncCommitSHA != syncSHA {
				t.Fatalf("SyncCommitSHA = %q, want %q", report.SyncCommitSHA, syncSHA)
			}
			if report.Verdict != domain.LayerPass {
				t.Fatalf("Verdict = %s, want PASS (violated=%s ce=%v)", report.Verdict, report.ViolatedInvariant, report.Counterexample)
			}
			if !report.FalsifiabilityOK {
				t.Fatal("expected FalsifiabilityOK = true")
			}
			if report.StatesExplored < 5 || report.TransitionsChecked < 5 {
				t.Fatalf("unexpectedly small state space: states=%d transitions=%d", report.StatesExplored, report.TransitionsChecked)
			}
			if len(report.InvariantsChecked) == 0 {
				t.Fatal("expected non-empty InvariantsChecked")
			}
			if len(report.Counterexample) == 0 || report.ViolatedInvariant == "" {
				t.Fatal("expected falsifiability counterexample and violated invariant")
			}
			if !strings.HasPrefix(report.MermaidDiagram, "stateDiagram-v2\n") {
				t.Fatalf("invalid MermaidDiagram header: %q", report.MermaidDiagram)
			}
			if !strings.Contains(report.MermaidDiagram, "classDef violation") {
				t.Fatalf("expected counterexample violation highlight in MermaidDiagram:\n%s", report.MermaidDiagram)
			}
			if !strings.Contains(report.TLASpec, "---- MODULE ") || !strings.Contains(report.TLASpec, "====") {
				t.Fatalf("invalid TLASpec:\n%s", report.TLASpec)
			}
		})
	}
}

func TestReleaseStackAllFiveInvariantsFalsifiedAndReplayed(t *testing.T) {
	cases := []struct {
		invariant     string
		maxSteps      int
		checkDecision func(t *testing.T, res ReplayResult)
	}{
		{
			invariant: InvAndonHaltsMerge,
			maxSteps:  2,
			checkDecision: func(t *testing.T, res ReplayResult) {
				t.Helper()
				if res.Decision.Status != domain.StatusBlocker || res.Decision.Blocker == nil || res.Decision.Blocker.Kind != domain.BlockerAndonActive {
					t.Fatalf("expected BlockerAndonActive, got %+v", res.Decision)
				}
			},
		},
		{
			invariant: InvNoAuthorSelfMerge,
			maxSteps:  2,
			checkDecision: func(t *testing.T, res ReplayResult) {
				t.Helper()
				if res.Decision.Status != domain.StatusBlocker || res.Decision.Blocker == nil || res.Decision.Blocker.Kind != domain.BlockerMergeGate {
					t.Fatalf("expected BlockerMergeGate for SoD self-merge, got %+v", res.Decision)
				}
			},
		},
		{
			invariant: InvProdNeverAutoMerges,
			maxSteps:  3,
			checkDecision: func(t *testing.T, res ReplayResult) {
				t.Helper()
				if res.Decision.EffectiveTrust != domain.TrustSupervised {
					t.Fatalf("expected ProdPolicyLock to downgrade EffectiveTrust to supervised, got %s", res.Decision.EffectiveTrust)
				}
			},
		},
		{
			invariant: InvCeilingNeverSkipped,
			maxSteps:  3,
			checkDecision: func(t *testing.T, res ReplayResult) {
				t.Helper()
				if res.Decision.CeilingCRNumber == nil || *res.Decision.CeilingCRNumber != 1 {
					t.Fatalf("expected CeilingCRNumber=1, got %v", res.Decision.CeilingCRNumber)
				}
				if len(res.Decision.VerifiedRunIDs) != 0 {
					t.Fatalf("expected empty VerifiedRunIDs before unverified parent, got %v", res.Decision.VerifiedRunIDs)
				}
			},
		},
		{
			invariant: InvNoMergeWithConflictOrThread,
			maxSteps:  2,
			checkDecision: func(t *testing.T, res ReplayResult) {
				t.Helper()
				if res.Decision.Status != domain.StatusBlocker || res.Decision.Blocker == nil {
					t.Fatalf("expected policy blocker for conflict/thread, got %+v", res.Decision)
				}
				kind := res.Decision.Blocker.Kind
				if kind != domain.BlockerMergeConflicts && kind != domain.BlockerReviewThreads {
					t.Fatalf("expected conflict or review thread blocker, got %s", kind)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.invariant, func(t *testing.T) {
			report, err := CheckFaultyVariant(MachineReleaseStack, tc.invariant, "deadbeef")
			if err != nil {
				t.Fatalf("CheckFaultyVariant(%s): %v", tc.invariant, err)
			}
			if report.Verdict != domain.LayerFail {
				t.Fatalf("expected LayerFail for faulty variant %s, got %s", tc.invariant, report.Verdict)
			}
			if report.ViolatedInvariant != tc.invariant {
				t.Fatalf("ViolatedInvariant = %q, want %q", report.ViolatedInvariant, tc.invariant)
			}
			if len(report.Counterexample) == 0 || len(report.Counterexample) > tc.maxSteps {
				t.Fatalf("expected shortest counterexample <= %d steps, got %d: %v", tc.maxSteps, len(report.Counterexample), report.Counterexample)
			}

			replay, err := ReplayCounterexample(report.Counterexample)
			if err != nil {
				t.Fatalf("ReplayCounterexample(%s): %v", tc.invariant, err)
			}
			if !replay.Rejected {
				t.Fatalf("expected policy engine rejection for %s, got %+v", tc.invariant, replay)
			}
			if replay.ViolatedInvariant != tc.invariant {
				t.Fatalf("replay ViolatedInvariant = %q, want %q", replay.ViolatedInvariant, tc.invariant)
			}
			tc.checkDecision(t, replay)
		})
	}
}

func TestReplayStateUnresolvedThreadAndChecksFailed(t *testing.T) {
	threadRes := ReplayState(StateSnapshot{
		Machine:             MachineReleaseStack,
		Phase:               "Merged",
		HasUnresolvedThread: true,
		Author:              "dev-alice",
		Verifier:            "verifier-bob",
	}, "ForceMergeWithThread")
	if !threadRes.Rejected || threadRes.Decision.Blocker == nil || threadRes.Decision.Blocker.Kind != domain.BlockerReviewThreads {
		t.Fatalf("expected BlockerReviewThreads, got %+v", threadRes)
	}

	checksRes := ReplayState(StateSnapshot{
		Machine:      MachineReleaseStack,
		Phase:        "Merged",
		ChecksFailed: true,
		Author:       "dev-alice",
		Verifier:     "verifier-bob",
	}, "ForceMergeWithFailingCheck")
	if !checksRes.Rejected || checksRes.Decision.Blocker == nil || checksRes.Decision.Blocker.Kind != domain.BlockerFailingChecks {
		t.Fatalf("expected BlockerFailingChecks, got %+v", checksRes)
	}
}

func TestCheckMachineValidPassesCleanly(t *testing.T) {
	for _, machine := range SupportedMachines() {
		report, err := CheckMachine(machine, "sync-sha-1")
		if err != nil {
			t.Fatalf("CheckMachine(%s): %v", machine, err)
		}
		if report.Verdict != domain.LayerPass {
			t.Fatalf("%s Verdict = %s, want PASS", machine, report.Verdict)
		}
		if len(report.Counterexample) != 0 {
			t.Fatalf("%s unexpected counterexample: %v", machine, report.Counterexample)
		}
	}
}

func TestRenderAndReplayErrorPaths(t *testing.T) {
	if _, err := CheckWithFalsifiability("missing-machine", ""); err == nil {
		t.Fatal("expected error for unknown machine")
	}
	if _, err := CheckFaultyVariant(MachineReleaseStack, "NonExistentInvariant", ""); err == nil {
		t.Fatal("expected error for unknown invariant")
	}
	if _, err := RenderMermaid("missing-machine"); err == nil {
		t.Fatal("expected error from RenderMermaid on unknown machine")
	}
	if _, err := RenderTLA("missing-machine"); err == nil {
		t.Fatal("expected error from RenderTLA on unknown machine")
	}
	if _, err := ReplayCounterexample(nil); err == nil {
		t.Fatal("expected error replaying empty counterexample")
	}
	if _, err := ParseCounterexampleStep("invalid"); err == nil {
		t.Fatal("expected error parsing malformed counterexample step")
	}

	andonFail, err := CheckFaultyVariant(MachineAndonRetry, InvAndonHaltsRetry, "")
	if err != nil {
		t.Fatalf("CheckFaultyVariant(andon-retry): %v", err)
	}
	if _, err := ReplayCounterexample(andonFail.Counterexample); err == nil {
		t.Fatal("expected ReplayCounterexample to reject non-release-stack counterexample")
	}
}
