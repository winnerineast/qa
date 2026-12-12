package formal

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type parentEdge struct {
	Prev   StateSnapshot
	Action string
	Has    bool
}

type exploreSummary struct {
	Report          domain.FormalCheckReport
	ReachablePhases []string
}

// CheckMachine explores all reachable states of the valid named statechart via explicit-state BFS
// and verifies every safety invariant on every transition.
func CheckMachine(machine string, syncSHA string) (domain.FormalCheckReport, error) {
	spec, err := lookupMachine(machine)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	res, err := explore(spec, "", syncSHA)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	return res.Report, nil
}

// CheckFaultyVariant explores an intentionally broken variant of the named state machine
// where the specified invariant guard is dropped, proving the BFS checker finds a shortest counterexample.
func CheckFaultyVariant(machine string, faultInvariant string, syncSHA string) (domain.FormalCheckReport, error) {
	spec, err := lookupMachine(machine)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	fault := strings.TrimSpace(faultInvariant)
	if fault == "" {
		fault = spec.DefaultFault
	}
	if !hasInvariant(spec, fault) {
		return domain.FormalCheckReport{}, fmt.Errorf("machine %q does not define invariant %q", spec.Name, fault)
	}
	res, err := explore(spec, fault, syncSHA)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	return res.Report, nil
}

// CheckWithFalsifiability verifies both that the valid state machine passes all invariants
// (Verdict: LayerPass) and that an injected faulty variant intentionally violates an invariant
// (FalsifiabilityOK: true) with a shortest counterexample path.
func CheckWithFalsifiability(machine string, syncSHA string) (domain.FormalCheckReport, error) {
	spec, err := lookupMachine(machine)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}

	validRes, err := explore(spec, "", syncSHA)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	report := validRes.Report
	if report.Verdict != domain.LayerPass {
		return report, nil
	}

	faultRes, err := explore(spec, spec.DefaultFault, syncSHA)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	if faultRes.Report.Verdict != domain.LayerFail || len(faultRes.Report.Counterexample) == 0 {
		report.FalsifiabilityOK = false
		report.Verdict = domain.LayerFail
		return report, nil
	}

	report.FalsifiabilityOK = true
	report.ViolatedInvariant = faultRes.Report.ViolatedInvariant
	report.Counterexample = faultRes.Report.Counterexample

	mermaid, err := RenderMermaid(spec.Name, report.Counterexample...)
	if err != nil {
		return domain.FormalCheckReport{}, err
	}
	report.MermaidDiagram = mermaid
	return report, nil
}

// ReachablePhases runs explicit-state BFS on the valid machine and returns all visited control phases.
func ReachablePhases(machine string) ([]string, error) {
	spec, err := lookupMachine(machine)
	if err != nil {
		return nil, err
	}
	res, err := explore(spec, "", "")
	if err != nil {
		return nil, err
	}
	return res.ReachablePhases, nil
}

func hasInvariant(spec machineSpec, name string) bool {
	for _, inv := range spec.Invariants {
		if inv.Name == name {
			return true
		}
	}
	return false
}

func explore(spec machineSpec, fault string, syncSHA string) (exploreSummary, error) {
	invNames := make([]string, len(spec.Invariants))
	for i, inv := range spec.Invariants {
		invNames[i] = inv.Name
	}

	mermaid, err := RenderMermaid(spec.Name)
	if err != nil {
		return exploreSummary{}, err
	}
	tlaSpec, err := RenderTLA(spec.Name)
	if err != nil {
		return exploreSummary{}, err
	}

	visited := make(map[StateSnapshot]bool)
	parents := make(map[StateSnapshot]parentEdge)
	phasesSeen := make(map[string]bool)

	queue := []StateSnapshot{spec.Initial}
	visited[spec.Initial] = true
	phasesSeen[spec.Initial.Phase] = true

	transitionsChecked := 0
	var violatedInv string
	var counterexample []string

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		edges := spec.Transitions(cur, fault)
		for _, tr := range edges {
			transitionsChecked++
			if broken := firstBrokenInvariant(spec.Invariants, tr); broken != "" {
				violatedInv = broken
				counterexample = reconstructPath(parents, tr)
				break
			}
			if !visited[tr.To] {
				visited[tr.To] = true
				phasesSeen[tr.To.Phase] = true
				parents[tr.To] = parentEdge{Prev: cur, Action: tr.Action, Has: true}
				queue = append(queue, tr.To)
			}
		}
		if violatedInv != "" {
			break
		}
	}

	verdict := domain.LayerPass
	if violatedInv != "" {
		verdict = domain.LayerFail
		if mErr, rErr := RenderMermaid(spec.Name, counterexample...); rErr == nil {
			mermaid = mErr
		}
	}

	phases := make([]string, 0, len(phasesSeen))
	for p := range phasesSeen {
		phases = append(phases, p)
	}
	slices.Sort(phases)

	return exploreSummary{
		Report: domain.FormalCheckReport{
			MachineName:        spec.Name,
			SyncCommitSHA:      strings.TrimSpace(syncSHA),
			StatesExplored:     len(visited),
			TransitionsChecked: transitionsChecked,
			InvariantsChecked:  invNames,
			Verdict:            verdict,
			Counterexample:     counterexample,
			ViolatedInvariant:  violatedInv,
			MermaidDiagram:     mermaid,
			TLASpec:            tlaSpec,
			GeneratedAt:        time.Now().UTC(),
		},
		ReachablePhases: phases,
	}, nil
}

func firstBrokenInvariant(invariants []invariantRule, tr Transition) string {
	for _, inv := range invariants {
		if !inv.Check(tr.From, tr.Action, tr.To) {
			return inv.Name
		}
	}
	return ""
}

func reconstructPath(parents map[StateSnapshot]parentEdge, violating Transition) []string {
	var chain []Transition
	cur := violating.From
	for {
		pe, ok := parents[cur]
		if !ok || !pe.Has {
			break
		}
		chain = append(chain, Transition{
			Action: pe.Action,
			From:   pe.Prev,
			To:     cur,
		})
		cur = pe.Prev
	}
	slices.Reverse(chain)
	chain = append(chain, violating)

	steps := make([]string, len(chain))
	for i, tr := range chain {
		steps[i] = FormatStep(i+1, tr)
	}
	return steps
}

// FormatStep formats a transition into a compact deterministic string suitable for
// FormalCheckReport.Counterexample and counterexample replay.
func FormatStep(stepNum int, tr Transition) string {
	s := tr.To
	switch tr.From.Machine {
	case MachineAndonRetry:
		return fmt.Sprintf(
			"step=%d action=%s from=%s to=%s failures=%d maxFailures=%d backoffSec=%d andon=%t",
			stepNum, tr.Action, tr.From.Phase, s.Phase,
			s.Failures, s.MaxFailures, s.BackoffSec, s.AndonActive,
		)
	case MachineGitOpsPromotion:
		return fmt.Sprintf(
			"step=%d action=%s from=%s to=%s appVerified=%t cfPassed=%t andon=%t envProd=%t prodLock=%t countersigned=%t argoSynced=%t goldenSignalsOk=%t",
			stepNum, tr.Action, tr.From.Phase, s.Phase,
			s.AppVerified, s.CFPassed, s.AndonActive, s.EnvProd, s.ProdPolicyLock,
			s.Countersigned, s.ArgoSynced, s.GoldenSignalsOK,
		)
	default:
		return fmt.Sprintf(
			"step=%d action=%s from=%s to=%s andon=%t conflict=%t thread=%t checksFailed=%t author=%s verifier=%s envProd=%t prodLock=%t unverifiedParent=%t autoMerged=%t",
			stepNum, tr.Action, tr.From.Phase, s.Phase,
			s.AndonActive, s.HasConflict, s.HasUnresolvedThread, s.ChecksFailed,
			s.Author, s.Verifier, s.EnvProd, s.ProdPolicyLock, s.HasUnverifiedParent, s.AutoMerged,
		)
	}
}
