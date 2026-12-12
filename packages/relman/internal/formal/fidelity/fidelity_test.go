package fidelity

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// evalFunc adapts a function to LeanEvaluator for tests.
type evalFunc func(ctx context.Context, exprs []string) ([]string, error)

func (f evalFunc) Eval(ctx context.Context, exprs []string) ([]string, error) {
	return f(ctx, exprs)
}

func twoParamAdapter(goFn func(map[string]string) (string, error), leanFn func(map[string]string) string) Adapter {
	return Adapter{
		Name: "test",
		Params: []Param{
			{Name: "a", Values: []string{"true", "false"}},
			{Name: "b", Values: []string{"x", "y", "z"}},
		},
		Go:       goFn,
		LeanExpr: leanFn,
	}
}

// leanFromArgs builds a fake Lean output that echoes the expression's own
// argument markers, so tests can control agreement per input.
func leanEchoExpr(args map[string]string) string {
	return "a=" + args["a"] + ";b=" + args["b"]
}

func TestEnumerateCoversCartesianProductInStableOrder(t *testing.T) {
	cases := Enumerate([]Param{
		{Name: "a", Values: []string{"true", "false"}},
		{Name: "b", Values: []string{"x", "y", "z"}},
	})
	if len(cases) != 6 {
		t.Fatalf("want 6 cases, got %d", len(cases))
	}
	if cases[0]["a"] != "true" || cases[0]["b"] != "x" {
		t.Fatalf("first case = %v, want a=true b=x", cases[0])
	}
	if cases[5]["a"] != "false" || cases[5]["b"] != "z" {
		t.Fatalf("last case = %v, want a=false b=z", cases[5])
	}
}

func TestRunMatchReportsAgreement(t *testing.T) {
	a := twoParamAdapter(
		func(args map[string]string) (string, error) { return "true", nil },
		leanEchoExpr,
	)
	lean := evalFunc(func(_ context.Context, exprs []string) ([]string, error) {
		out := make([]string, len(exprs))
		for i := range exprs {
			out[i] = "true"
		}
		return out, nil
	})

	rep := Run(context.Background(), a, lean, "model.lean")
	if rep.Verdict != VerdictMatch || rep.Mismatches != 0 || rep.Total != 6 {
		t.Fatalf("report = %+v, want MATCH with 6 cases and 0 mismatches", rep)
	}
	if !strings.Contains(rep.Reason, "not a proof") {
		t.Fatalf("MATCH reason %q must say it is not a proof", rep.Reason)
	}
}

func TestRunMismatchesListedFirst(t *testing.T) {
	a := twoParamAdapter(
		func(args map[string]string) (string, error) {
			if args["a"] == "true" {
				return "true", nil
			}
			return "false", nil
		},
		leanEchoExpr,
	)
	// Lean disagrees only where a=false and b=y.
	lean := evalFunc(func(_ context.Context, exprs []string) ([]string, error) {
		out := make([]string, len(exprs))
		for i, e := range exprs {
			if strings.Contains(e, "a=false;b=y") {
				out[i] = "true"
			} else if strings.HasPrefix(e, "a=true") {
				out[i] = "true"
			} else {
				out[i] = "false"
			}
		}
		return out, nil
	})

	rep := Run(context.Background(), a, lean, "")
	if rep.Verdict != VerdictMismatch || rep.Mismatches != 1 {
		t.Fatalf("report = %+v, want MISMATCH with 1 mismatch", rep)
	}
	first := rep.Results[0]
	if first.Match || first.Inputs["a"] != "false" || first.Inputs["b"] != "y" {
		t.Fatalf("first result = %+v, want the mismatch a=false b=y", first)
	}
	if first.GoResult != "false" || first.LeanResult != "true" {
		t.Fatalf("mismatch shows Go=%q Lean=%q, want Go=false Lean=true", first.GoResult, first.LeanResult)
	}
}

func TestRunInconclusiveWithoutEvaluator(t *testing.T) {
	a := twoParamAdapter(
		func(args map[string]string) (string, error) { return "true", nil },
		leanEchoExpr,
	)
	rep := Run(context.Background(), a, nil, "")
	if rep.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %s, want INCONCLUSIVE", rep.Verdict)
	}
	if len(rep.Results) != 6 || rep.Results[0].GoResult != "true" {
		t.Fatalf("Go results should still be reported, got %+v", rep.Results)
	}
}

func TestRunInconclusiveWhenLeanFails(t *testing.T) {
	a := twoParamAdapter(
		func(args map[string]string) (string, error) { return "true", nil },
		leanEchoExpr,
	)
	lean := evalFunc(func(_ context.Context, _ []string) ([]string, error) {
		return nil, errors.New("lean not installed")
	})
	rep := Run(context.Background(), a, lean, "")
	if rep.Verdict != VerdictInconclusive || !strings.Contains(rep.Reason, "lean not installed") {
		t.Fatalf("report = %+v, want INCONCLUSIVE with the Lean error", rep)
	}
}

func TestRunInconclusiveOnLineCountMismatch(t *testing.T) {
	a := twoParamAdapter(
		func(args map[string]string) (string, error) { return "true", nil },
		leanEchoExpr,
	)
	lean := evalFunc(func(_ context.Context, _ []string) ([]string, error) {
		return []string{"true"}, nil
	})
	rep := Run(context.Background(), a, lean, "")
	if rep.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %s, want INCONCLUSIVE on line-count mismatch", rep.Verdict)
	}
}

func TestAndonAdapterGoSide(t *testing.T) {
	a := AndonMergeGateAdapter()
	got, err := a.Go(map[string]string{"andonActive": "true"})
	if err != nil || got != "false" {
		t.Fatalf("andon active: Go = %q, err %v; want false", got, err)
	}
	got, err = a.Go(map[string]string{"andonActive": "false"})
	if err != nil || got != "true" {
		t.Fatalf("andon clear: Go = %q, err %v; want true", got, err)
	}
	if _, err := a.Go(map[string]string{"andonActive": "maybe"}); err == nil {
		t.Fatal("non-bool argument should error")
	}
}

func TestAndonAdapterMatchesFakeLean(t *testing.T) {
	a := AndonMergeGateAdapter()
	// A Lean stand-in that applies the model's rule: allowed exactly when the
	// Andon stop is clear, given the other fixed inputs pass.
	lean := evalFunc(func(_ context.Context, exprs []string) ([]string, error) {
		out := make([]string, len(exprs))
		for i, e := range exprs {
			if strings.Contains(e, "andonActive := true") {
				out[i] = "false"
			} else {
				out[i] = "true"
			}
		}
		return out, nil
	})
	rep := Run(context.Background(), a, lean, "")
	if rep.Verdict != VerdictMatch || rep.Total != 2 {
		t.Fatalf("report = %+v, want MATCH over 2 cases", rep)
	}
	if !strings.Contains(a.LeanExpr(map[string]string{"andonActive": "true"}), "RelmanPolicy.allowMerge") {
		t.Fatal("LeanExpr should call RelmanPolicy.allowMerge")
	}
}

func TestLeanCLIFailsWhenBinaryMissing(t *testing.T) {
	l := LeanCLI{ModelPath: filepath.Join(t.TempDir(), "missing.lean"), LeanBin: "relman-no-such-lean-binary"}
	if _, err := l.Eval(context.Background(), []string{"true"}); err == nil {
		t.Fatal("Eval with a missing binary should fail")
	}
}

func TestAdapterByName(t *testing.T) {
	if _, ok := AdapterByName(AdapterAndonMergeGate); !ok {
		t.Fatal("built-in adapter should be found")
	}
	if _, ok := AdapterByName("nope"); ok {
		t.Fatal("unknown adapter should not be found")
	}
}

// TestRealLeanAgainstModelWhenInstalled runs the Andon adapter through the real
// lean binary. It is skipped when lean is not on PATH.
func TestRealLeanAgainstModelWhenInstalled(t *testing.T) {
	if _, err := exec.LookPath("lean"); err != nil {
		t.Skip("lean not installed")
	}
	model := filepath.Join("..", "..", "..", "formal", "lean", "RelmanPolicy.lean")
	rep := Run(context.Background(), AndonMergeGateAdapter(), LeanCLI{ModelPath: model}, model)
	if rep.Verdict != VerdictMatch {
		t.Fatalf("real Lean report = %+v, want MATCH", rep)
	}
}
