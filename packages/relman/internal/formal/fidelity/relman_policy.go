package fidelity

import (
	"fmt"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
)

// AdapterAndonMergeGate compares the Lean allowMerge predicate in
// formal/lean/RelmanPolicy.lean with the Go policy engine, on the one dimension
// the two can be set up to share in this adapter: the global Andon stop.
//
// The Go side evaluates an empty stack with the Andon state set. The engine
// blocks whenever Andon is active, and reports complete otherwise. "Allowed"
// means the decision is not BLOCKER. The Lean side fixes every other
// allowMerge input to a value that passes, so only andonActive varies.
//
// This adapter does not cover conflicts, unresolved threads, checks, or
// segregation of duties. Those inputs are not varied, so the adapter says
// nothing about them.
const AdapterAndonMergeGate = "andon-merge-gate"

// AndonMergeGateAdapter returns the adapter for AdapterAndonMergeGate.
func AndonMergeGateAdapter() Adapter {
	return Adapter{
		Name: AdapterAndonMergeGate,
		Params: []Param{
			{Name: "andonActive", Values: []string{"true", "false"}},
		},
		Go: func(args map[string]string) (string, error) {
			active, err := boolArg(args, "andonActive")
			if err != nil {
				return "", err
			}
			decision := policy.EvaluateStack(nil, domain.PolicyConfig{}, domain.AndonState{Active: active})
			if decision.Status == domain.StatusBlocker {
				return "false", nil
			}
			return "true", nil
		},
		LeanExpr: func(args map[string]string) string {
			return fmt.Sprintf(
				"RelmanPolicy.allowMerge { andonActive := %s, hasConflict := false, hasUnresolvedThread := false, checksPassed := true, author := \"dev-a\", verifier := \"dev-b\", env := RelmanPolicy.EnvTier.dev, prodPolicyLock := false, storedTrust := RelmanPolicy.TrustMode.manual }",
				args["andonActive"],
			)
		},
	}
}

// AdapterByName returns a built-in adapter, or false when the name is unknown.
func AdapterByName(name string) (Adapter, bool) {
	switch name {
	case AdapterAndonMergeGate:
		return AndonMergeGateAdapter(), true
	}
	return Adapter{}, false
}

// AdapterNames lists the built-in adapter names.
func AdapterNames() []string {
	return []string{AdapterAndonMergeGate}
}

func boolArg(args map[string]string, name string) (bool, error) {
	switch args[name] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("argument %s is not a bool: %q", name, args[name])
}
