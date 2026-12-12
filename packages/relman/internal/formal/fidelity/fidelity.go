// Package fidelity runs the differential check of design section 9.3 (S2):
// the same enumerated inputs go through a real Go function and through its Lean
// model, and any disagreement is reported with the input. It does not translate
// code and does not decide what a model should be. A human reviews every
// mismatch.
//
// A Lean model is hand-written. A MATCH only means the model agrees with the Go
// code on the enumerated inputs for that adapter. It is not a proof about the
// Go code, and it does not cover inputs outside the enumeration.
package fidelity

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Verdict values for a fidelity report.
const (
	VerdictMatch        = "MATCH"
	VerdictMismatch     = "MISMATCH"
	VerdictInconclusive = "INCONCLUSIVE"
)

// Param is one input of an adapter. Its domain is finite: a bool has "true" and
// "false"; an enum has the values listed in Values.
type Param struct {
	Name   string
	Values []string
}

// Adapter ties one Go function to one Lean definition over the same inputs.
// Args map parameter names to values from their domains.
type Adapter struct {
	Name   string
	Params []Param
	// Go evaluates the real Go code. It returns the result rendered as text,
	// for example "true" or "false".
	Go func(args map[string]string) (string, error)
	// LeanExpr returns a Lean expression of type Bool or String for the same
	// inputs. The runner wraps it in IO.println (toString ...).
	LeanExpr func(args map[string]string) string
}

// CaseResult is the outcome for one enumerated input.
type CaseResult struct {
	Inputs     map[string]string `json:"inputs"`
	GoResult   string            `json:"goResult"`
	LeanResult string            `json:"leanResult"`
	Match      bool              `json:"match"`
	Error      string            `json:"error,omitempty"`
}

// Report is the outcome of running one adapter.
type Report struct {
	Adapter    string        `json:"adapter"`
	Verdict    string        `json:"verdict"`
	Reason     string        `json:"reason"`
	LeanModel  string        `json:"leanModel,omitempty"`
	Total      int           `json:"total"`
	Mismatches int           `json:"mismatches"`
	Results    []CaseResult  `json:"results"`
	Duration   time.Duration `json:"durationNs"`
}

// LeanEvaluator evaluates a batch of Lean expressions and returns one output
// line per expression, in order. Returning an error means the batch was not
// evaluated.
type LeanEvaluator interface {
	Eval(ctx context.Context, exprs []string) ([]string, error)
}

// Enumerate returns every combination of parameter values in a stable order,
// with the first parameter varying slowest.
func Enumerate(params []Param) []map[string]string {
	cases := []map[string]string{{}}
	for _, p := range params {
		var next []map[string]string
		for _, c := range cases {
			for _, v := range p.Values {
				n := make(map[string]string, len(c)+1)
				for k, val := range c {
					n[k] = val
				}
				n[p.Name] = v
				next = append(next, n)
			}
		}
		cases = next
	}
	return cases
}

// Run enumerates the adapter's inputs and compares the Go and Lean results.
// When the evaluator is nil or cannot run, the verdict is INCONCLUSIVE and the
// Go results are still reported.
func Run(ctx context.Context, a Adapter, lean LeanEvaluator, leanModel string) Report {
	start := time.Now()
	rep := Report{Adapter: a.Name, LeanModel: leanModel}
	cases := Enumerate(a.Params)
	rep.Total = len(cases)

	results := make([]CaseResult, len(cases))
	exprs := make([]string, len(cases))
	for i, c := range cases {
		results[i] = CaseResult{Inputs: c}
		exprs[i] = a.LeanExpr(c)
		goRes, err := a.Go(c)
		results[i].GoResult = goRes
		if err != nil {
			results[i].Error = "go: " + err.Error()
		}
	}

	if lean == nil {
		rep.Verdict = VerdictInconclusive
		rep.Reason = "no Lean evaluator configured; Go results only"
		rep.Results = results
		rep.Duration = time.Since(start)
		return rep
	}

	leanOut, err := lean.Eval(ctx, exprs)
	if err != nil {
		rep.Verdict = VerdictInconclusive
		rep.Reason = "Lean evaluation did not run: " + err.Error()
		rep.Results = results
		rep.Duration = time.Since(start)
		return rep
	}
	if len(leanOut) != len(cases) {
		rep.Verdict = VerdictInconclusive
		rep.Reason = fmt.Sprintf("Lean returned %d lines for %d cases", len(leanOut), len(cases))
		rep.Results = results
		rep.Duration = time.Since(start)
		return rep
	}

	for i := range results {
		results[i].LeanResult = strings.TrimSpace(leanOut[i])
		if results[i].Error != "" {
			continue
		}
		results[i].Match = results[i].GoResult == results[i].LeanResult
		if !results[i].Match {
			rep.Mismatches++
		}
	}

	// Mismatches first, then the rest in enumeration order.
	sort.SliceStable(results, func(i, j int) bool {
		return !results[i].Match && results[j].Match
	})
	rep.Results = results

	switch {
	case rep.Mismatches > 0:
		rep.Verdict = VerdictMismatch
		rep.Reason = fmt.Sprintf("%d of %d inputs disagree between Go and the Lean model", rep.Mismatches, rep.Total)
	case anyErrors(results):
		rep.Verdict = VerdictInconclusive
		rep.Reason = "some Go evaluations failed; see per-case errors"
	default:
		rep.Verdict = VerdictMatch
		rep.Reason = fmt.Sprintf("all %d enumerated inputs agree; this is not a proof about the Go code outside these inputs", rep.Total)
	}
	rep.Duration = time.Since(start)
	return rep
}

func anyErrors(results []CaseResult) bool {
	for _, r := range results {
		if r.Error != "" {
			return true
		}
	}
	return false
}

// LeanCLI evaluates expressions by writing a standalone Lean file that holds the
// model source followed by one IO.println per expression, then running the lean
// binary on it. It needs the lean executable on PATH.
type LeanCLI struct {
	ModelPath string
	LeanBin   string // optional; defaults to "lean" on PATH
	Timeout   time.Duration
}

// Eval implements LeanEvaluator.
func (l LeanCLI) Eval(ctx context.Context, exprs []string) ([]string, error) {
	bin := l.LeanBin
	if bin == "" {
		found, err := exec.LookPath("lean")
		if err != nil {
			return nil, fmt.Errorf("lean not installed: %w", err)
		}
		bin = found
	}
	model, err := os.ReadFile(l.ModelPath)
	if err != nil {
		return nil, fmt.Errorf("read model: %w", err)
	}

	var src bytes.Buffer
	src.Write(model)
	src.WriteString("\n")
	for _, e := range exprs {
		fmt.Fprintf(&src, "#eval IO.println (toString (%s))\n", e)
	}

	dir, err := os.MkdirTemp("", "relman-fidelity-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "Fidelity.lean")
	if err := os.WriteFile(file, src.Bytes(), 0o600); err != nil {
		return nil, err
	}

	timeout := l.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, file)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("lean exited with error: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	raw := strings.TrimRight(stdout.String(), "\r\n")
	if raw == "" {
		return []string{}, nil
	}
	return strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n"), nil
}
