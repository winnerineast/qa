// Package validate note (benny.go): frozen for standalone Gate-Only compatibility.
// Full-Suite deployments delegate sandboxed bug-fix reproduction loops to the Sovereign Lab and import proof-receipt.v1.
package validate

import (
	"context"
	"fmt"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// BennyVerdict represents the outcome of a twice-reproduced baseline vs. patched verification.
type BennyVerdict string

const (
	BennyProvenFixed  BennyVerdict = "PROVEN_FIXED"
	BennyNotFixed     BennyVerdict = "NOT_FIXED"
	BennyInconclusive BennyVerdict = "INCONCLUSIVE"
)

// ReproObservation captures the result of one reproduction attempt against baseline or patched builds.
type ReproObservation struct {
	SymptomObserved bool     `json:"symptomObserved"`
	Detail          string   `json:"detail,omitempty"`
	EvidencePaths   []string `json:"evidencePaths,omitempty"`
}

// ReproducerFn executes a single reproduction attempt (attempt is 1 or 2).
type ReproducerFn func(ctx context.Context, attempt int) (ReproObservation, error)

// BennyResult records full 2x baseline vs. 2x patched reproduction telemetry and its mapped probe.
type BennyResult struct {
	Name             string                       `json:"name"`
	Verdict          BennyVerdict                 `json:"verdict"`
	BaselineRuns     int                          `json:"baselineRuns"`
	BaselineObserved int                          `json:"baselineObserved"`
	PatchedRuns      int                          `json:"patchedRuns"`
	PatchedResolved  int                          `json:"patchedResolved"`
	PatchedObserved  int                          `json:"patchedObserved"`
	BaselineDetails  []ReproObservation           `json:"baselineDetails,omitempty"`
	PatchedDetails   []ReproObservation           `json:"patchedDetails,omitempty"`
	Reason           string                       `json:"reason"`
	Probe            domain.ValidationProbeResult `json:"probe"`
}

// VerifyBugFix runs the benny twice-reproduced baseline vs. patched verification protocol.
// Baseline must reproduce the symptom 2/2 times and patched must resolve it 2/2 times to yield PROVEN_FIXED.
func VerifyBugFix(ctx context.Context, name string, runBaseline, runPatched ReproducerFn) (BennyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(name) == "" {
		name = "benny-bugfix"
	}

	res := BennyResult{Name: name}
	if runBaseline == nil || runPatched == nil {
		res.Verdict = BennyInconclusive
		res.Reason = "both runBaseline and runPatched reproducers are required"
		res.Probe = buildBennyProbe(res, nil)
		return res, nil
	}

	var evidence []string
	for attempt := 1; attempt <= 2; attempt++ {
		obs, err := runBaseline(ctx, attempt)
		res.BaselineRuns++
		if err != nil {
			res.Verdict = BennyInconclusive
			res.Reason = fmt.Sprintf("baseline attempt %d failed to measure: %v", attempt, err)
			res.Probe = buildBennyProbe(res, evidence)
			return res, nil
		}
		res.BaselineDetails = append(res.BaselineDetails, obs)
		evidence = append(evidence, obs.EvidencePaths...)
		if obs.SymptomObserved {
			res.BaselineObserved++
		}
	}

	if res.BaselineObserved != 2 {
		res.Verdict = BennyInconclusive
		res.Reason = fmt.Sprintf("baseline symptom observed %d/2 times (requires 2/2 before testing patch)", res.BaselineObserved)
		res.Probe = buildBennyProbe(res, evidence)
		return res, nil
	}

	for attempt := 1; attempt <= 2; attempt++ {
		obs, err := runPatched(ctx, attempt)
		res.PatchedRuns++
		if err != nil {
			res.Verdict = BennyInconclusive
			res.Reason = fmt.Sprintf("patched attempt %d failed to measure: %v", attempt, err)
			res.Probe = buildBennyProbe(res, evidence)
			return res, nil
		}
		res.PatchedDetails = append(res.PatchedDetails, obs)
		evidence = append(evidence, obs.EvidencePaths...)
		if obs.SymptomObserved {
			res.PatchedObserved++
		} else {
			res.PatchedResolved++
		}
	}

	if res.PatchedResolved == 2 {
		res.Verdict = BennyProvenFixed
		res.Reason = "baseline symptom reproduced 2/2 and resolved 2/2 on patched build"
	} else {
		res.Verdict = BennyNotFixed
		res.Reason = fmt.Sprintf("baseline reproduced 2/2, but patched build still exhibited symptom %d/2 times", res.PatchedObserved)
	}
	res.Probe = buildBennyProbe(res, evidence)
	return res, nil
}

func buildBennyProbe(res BennyResult, evidence []string) domain.ValidationProbeResult {
	layerVerdict := domain.LayerFail
	if res.Verdict == BennyProvenFixed {
		layerVerdict = domain.LayerPass
	}

	summary := fmt.Sprintf("%s: %s", res.Verdict, res.Reason)
	return domain.ValidationProbeResult{
		Name:          res.Name,
		Kind:          "benny",
		Verdict:       layerVerdict,
		Summary:       summary,
		Detail:        res.Reason,
		EvidencePaths: dedupeNonEmptyStrings(evidence),
		Metrics: map[string]any{
			"bennyVerdict":     string(res.Verdict),
			"baselineRuns":     res.BaselineRuns,
			"baselineObserved": res.BaselineObserved,
			"patchedRuns":      res.PatchedRuns,
			"patchedResolved":  res.PatchedResolved,
			"patchedObserved":  res.PatchedObserved,
		},
	}
}

func dedupeNonEmptyStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
