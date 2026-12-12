package sgts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	defaultEndpointTimeout   = 5 * time.Second
	defaultEndpointLatencyMs = 1000.0
	maxProbeBodyBytes        = 1 << 20
)

// ErrGoldenSignalsFailed indicates one or more StackOps Four Golden Signals or endpoint probe checks failed.
var ErrGoldenSignalsFailed = errors.New("stackops golden signals probe failed")

// GoldenSignals holds observed StackOps telemetry for the Four Golden Signals.
type GoldenSignals struct {
	P95Ms          float64 `json:"p95Ms"`
	P99Ms          float64 `json:"p99Ms"`
	RequestsPerSec float64 `json:"requestsPerSec"`
	ErrorRatePct   float64 `json:"errorRatePct"`
	CPUPct         float64 `json:"cpuPct"`
	MemoryPct      float64 `json:"memoryPct"`
}

// GoldenSignalsBudget defines acceptable post-deploy thresholds and an optional live endpoint check.
type GoldenSignalsBudget struct {
	MaxP95Ms             float64       `json:"maxP95Ms"`
	MaxP99Ms             float64       `json:"maxP99Ms"`
	MinRequestsPerSec    float64       `json:"minRequestsPerSec"`
	MaxErrorRatePct      float64       `json:"maxErrorRatePct"`
	MaxCPUPct            float64       `json:"maxCpuPct"`
	MaxMemoryPct         float64       `json:"maxMemoryPct"`
	EndpointURL          string        `json:"endpointUrl,omitempty"`
	EndpointTimeout      time.Duration `json:"endpointTimeout,omitempty"`
	MaxEndpointLatencyMs float64       `json:"maxEndpointLatencyMs,omitempty"`
	ExpectedStatusCode   int           `json:"expectedStatusCode,omitempty"`
	HTTPClient           *http.Client  `json:"-"`
}

// DefaultGoldenSignalsBudget returns baseline SGTS StackOps post-deploy thresholds.
func DefaultGoldenSignalsBudget() GoldenSignalsBudget {
	return GoldenSignalsBudget{
		MaxP95Ms:             500,
		MaxP99Ms:             1000,
		MinRequestsPerSec:    1.0,
		MaxErrorRatePct:      1.0,
		MaxCPUPct:            80.0,
		MaxMemoryPct:         85.0,
		EndpointTimeout:      defaultEndpointTimeout,
		MaxEndpointLatencyMs: 500,
		ExpectedStatusCode:   http.StatusOK,
	}
}

// SignalEvaluation captures the outcome of a single golden signal or live endpoint probe.
type SignalEvaluation struct {
	Signal   string             `json:"signal"`
	Passed   bool               `json:"passed"`
	Summary  string             `json:"summary"`
	Observed map[string]float64 `json:"observed,omitempty"`
	Budget   map[string]float64 `json:"budget,omitempty"`
}

// StackOpsReport summarizes the post-deploy Four Golden Signals and optional HTTP smoke check.
type StackOpsReport struct {
	Passed             bool                `json:"passed"`
	Verdict            domain.LayerVerdict `json:"verdict"`
	Signals            []SignalEvaluation  `json:"signals"`
	Metrics            GoldenSignals       `json:"metrics"`
	EndpointURL        string              `json:"endpointUrl,omitempty"`
	EndpointStatusCode int                 `json:"endpointStatusCode,omitempty"`
	EndpointLatencyMs  float64             `json:"endpointLatencyMs,omitempty"`
	Violations         []string            `json:"violations,omitempty"`
	Summary            string              `json:"summary"`
	EvaluatedAt        time.Time           `json:"evaluatedAt"`
}

// ToValidationReport adapts a StackOpsReport into a domain.ValidationReport for proof bundles.
func (r StackOpsReport) ToValidationReport(id string) domain.ValidationReport {
	if strings.TrimSpace(id) == "" {
		id = "stackops-golden-signals"
	}
	level := domain.VerifyBenchmarkVetted
	if r.EndpointURL != "" {
		level = domain.VerifyLiveUI
	}
	if !r.Passed {
		level = domain.VerifyFailed
	}

	probes := make([]domain.ValidationProbeResult, 0, len(r.Signals))
	for _, sig := range r.Signals {
		verdict := domain.LayerPass
		if !sig.Passed {
			verdict = domain.LayerFail
		}
		metrics := make(map[string]any, len(sig.Observed))
		for k, v := range sig.Observed {
			metrics[k] = v
		}
		probes = append(probes, domain.ValidationProbeResult{
			Name:    sig.Signal,
			Kind:    "stackops",
			Verdict: verdict,
			Summary: sig.Summary,
			Metrics: metrics,
		})
	}

	return domain.ValidationReport{
		ID:             id,
		TargetURL:      r.EndpointURL,
		OverallLevel:   level,
		OverallVerdict: r.Verdict,
		Probes:         probes,
		GeneratedAt:    r.EvaluatedAt,
	}
}

// EvaluateStackOps evaluates Latency, Traffic, Errors, Saturation, and an optional
// live HTTP endpoint smoke check against the configured StackOps budget.
func EvaluateStackOps(ctx context.Context, signals GoldenSignals, budget GoldenSignalsBudget) (StackOpsReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()

	if err := validateSignalInputs(signals, budget); err != nil {
		return StackOpsReport{
			Passed:      false,
			Verdict:     domain.LayerFail,
			Metrics:     signals,
			EndpointURL: strings.TrimSpace(budget.EndpointURL),
			Violations:  []string{err.Error()},
			Summary:     err.Error(),
			EvaluatedAt: now,
		}, fmt.Errorf("%w: %v", ErrGoldenSignalsFailed, err)
	}

	var evals []SignalEvaluation
	var violations []string

	// 1. Latency (P95Ms, P99Ms vs budget).
	var latViolations []string
	if signals.P95Ms > budget.MaxP95Ms {
		latViolations = append(latViolations, fmt.Sprintf("p95 latency %.2fms exceeds budget %.2fms", signals.P95Ms, budget.MaxP95Ms))
	}
	if signals.P99Ms > budget.MaxP99Ms {
		latViolations = append(latViolations, fmt.Sprintf("p99 latency %.2fms exceeds budget %.2fms", signals.P99Ms, budget.MaxP99Ms))
	}
	latPass := len(latViolations) == 0
	latSummary := fmt.Sprintf("p95=%.2fms (max %.2fms), p99=%.2fms (max %.2fms)", signals.P95Ms, budget.MaxP95Ms, signals.P99Ms, budget.MaxP99Ms)
	if !latPass {
		latSummary = strings.Join(latViolations, "; ")
		violations = append(violations, latViolations...)
	}
	evals = append(evals, SignalEvaluation{
		Signal:   "latency",
		Passed:   latPass,
		Summary:  latSummary,
		Observed: map[string]float64{"p95Ms": signals.P95Ms, "p99Ms": signals.P99Ms},
		Budget:   map[string]float64{"maxP95Ms": budget.MaxP95Ms, "maxP99Ms": budget.MaxP99Ms},
	})

	// 2. Traffic (RequestsPerSec > min).
	trafPass := signals.RequestsPerSec > budget.MinRequestsPerSec
	trafSummary := fmt.Sprintf("throughput=%.2f rps (> min %.2f rps)", signals.RequestsPerSec, budget.MinRequestsPerSec)
	if !trafPass {
		msg := fmt.Sprintf("traffic %.2f rps must exceed minimum %.2f rps", signals.RequestsPerSec, budget.MinRequestsPerSec)
		trafSummary = msg
		violations = append(violations, msg)
	}
	evals = append(evals, SignalEvaluation{
		Signal:   "traffic",
		Passed:   trafPass,
		Summary:  trafSummary,
		Observed: map[string]float64{"requestsPerSec": signals.RequestsPerSec},
		Budget:   map[string]float64{"minRequestsPerSec": budget.MinRequestsPerSec},
	})

	// 3. Errors (ErrorRatePct <= max).
	errPass := signals.ErrorRatePct <= budget.MaxErrorRatePct
	errSummary := fmt.Sprintf("errorRate=%.2f%% (<= max %.2f%%)", signals.ErrorRatePct, budget.MaxErrorRatePct)
	if !errPass {
		msg := fmt.Sprintf("error rate %.2f%% exceeds budget %.2f%%", signals.ErrorRatePct, budget.MaxErrorRatePct)
		errSummary = msg
		violations = append(violations, msg)
	}
	evals = append(evals, SignalEvaluation{
		Signal:   "errors",
		Passed:   errPass,
		Summary:  errSummary,
		Observed: map[string]float64{"errorRatePct": signals.ErrorRatePct},
		Budget:   map[string]float64{"maxErrorRatePct": budget.MaxErrorRatePct},
	})

	// 4. Saturation (CPUPct, MemoryPct <= max).
	var satViolations []string
	if signals.CPUPct > budget.MaxCPUPct {
		satViolations = append(satViolations, fmt.Sprintf("CPU %.2f%% exceeds budget %.2f%%", signals.CPUPct, budget.MaxCPUPct))
	}
	if signals.MemoryPct > budget.MaxMemoryPct {
		satViolations = append(satViolations, fmt.Sprintf("memory %.2f%% exceeds budget %.2f%%", signals.MemoryPct, budget.MaxMemoryPct))
	}
	satPass := len(satViolations) == 0
	satSummary := fmt.Sprintf("cpu=%.2f%% (<= %.2f%%), memory=%.2f%% (<= %.2f%%)", signals.CPUPct, budget.MaxCPUPct, signals.MemoryPct, budget.MaxMemoryPct)
	if !satPass {
		satSummary = strings.Join(satViolations, "; ")
		violations = append(violations, satViolations...)
	}
	evals = append(evals, SignalEvaluation{
		Signal:   "saturation",
		Passed:   satPass,
		Summary:  satSummary,
		Observed: map[string]float64{"cpuPct": signals.CPUPct, "memoryPct": signals.MemoryPct},
		Budget:   map[string]float64{"maxCpuPct": budget.MaxCPUPct, "maxMemoryPct": budget.MaxMemoryPct},
	})

	report := StackOpsReport{
		Metrics:     signals,
		EndpointURL: strings.TrimSpace(budget.EndpointURL),
		EvaluatedAt: now,
	}

	// 5. Optional live HTTP endpoint probe (200 OK + latency budget).
	if report.EndpointURL != "" {
		probeEval, statusCode, latencyMs, probeViolation := probeEndpoint(ctx, report.EndpointURL, budget)
		evals = append(evals, probeEval)
		report.EndpointStatusCode = statusCode
		report.EndpointLatencyMs = latencyMs
		if probeViolation != "" {
			violations = append(violations, probeViolation)
		}
	}

	report.Signals = evals
	report.Violations = violations
	if len(violations) > 0 {
		report.Passed = false
		report.Verdict = domain.LayerFail
		report.Summary = fmt.Sprintf("StackOps probe failed (%d violation(s)): %s", len(violations), strings.Join(violations, "; "))
		return report, fmt.Errorf("%w: %s", ErrGoldenSignalsFailed, strings.Join(violations, "; "))
	}

	report.Passed = true
	report.Verdict = domain.LayerPass
	report.Summary = "StackOps Four Golden Signals passed within budget"
	if report.EndpointURL != "" {
		report.Summary = fmt.Sprintf("StackOps Four Golden Signals and live endpoint %s (%d, %.2fms) passed within budget", report.EndpointURL, report.EndpointStatusCode, report.EndpointLatencyMs)
	}
	return report, nil
}

func validateSignalInputs(s GoldenSignals, b GoldenSignalsBudget) error {
	checks := []struct {
		name string
		val  float64
		max  float64
	}{
		{"p95Ms", s.P95Ms, -1},
		{"p99Ms", s.P99Ms, -1},
		{"requestsPerSec", s.RequestsPerSec, -1},
		{"errorRatePct", s.ErrorRatePct, 100},
		{"cpuPct", s.CPUPct, 100},
		{"memoryPct", s.MemoryPct, 100},
		{"maxP95Ms", b.MaxP95Ms, -1},
		{"maxP99Ms", b.MaxP99Ms, -1},
		{"minRequestsPerSec", b.MinRequestsPerSec, -1},
		{"maxErrorRatePct", b.MaxErrorRatePct, 100},
		{"maxCpuPct", b.MaxCPUPct, 100},
		{"maxMemoryPct", b.MaxMemoryPct, 100},
	}
	for _, c := range checks {
		if math.IsNaN(c.val) || math.IsInf(c.val, 0) {
			return fmt.Errorf("%s must be a finite number", c.name)
		}
		if c.val < 0 {
			return fmt.Errorf("%s must be non-negative (got %.2f)", c.name, c.val)
		}
		if c.max >= 0 && c.val > c.max {
			return fmt.Errorf("%s must be <= %.2f (got %.2f)", c.name, c.max, c.val)
		}
	}
	if b.MaxEndpointLatencyMs < 0 || math.IsNaN(b.MaxEndpointLatencyMs) || math.IsInf(b.MaxEndpointLatencyMs, 0) {
		return errors.New("maxEndpointLatencyMs must be a finite non-negative number")
	}
	return nil
}

func probeEndpoint(ctx context.Context, rawURL string, budget GoldenSignalsBudget) (SignalEvaluation, int, float64, string) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		msg := fmt.Sprintf("invalid endpoint URL %q", rawURL)
		return SignalEvaluation{
			Signal:  "endpoint_probe",
			Passed:  false,
			Summary: msg,
		}, 0, 0, msg
	}

	timeout := budget.EndpointTimeout
	if timeout <= 0 {
		timeout = defaultEndpointTimeout
	}
	expectedStatus := budget.ExpectedStatusCode
	if expectedStatus <= 0 {
		expectedStatus = http.StatusOK
	}
	latencyBudgetMs := budget.MaxEndpointLatencyMs
	if latencyBudgetMs <= 0 {
		if budget.MaxP95Ms > 0 {
			latencyBudgetMs = budget.MaxP95Ms
		} else {
			latencyBudgetMs = defaultEndpointLatencyMs
		}
	}

	client := budget.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		msg := fmt.Sprintf("build endpoint probe request: %v", err)
		return SignalEvaluation{
			Signal:  "endpoint_probe",
			Passed:  false,
			Summary: msg,
		}, 0, 0, msg
	}

	start := time.Now()
	resp, err := client.Do(req)
	latencyMs := float64(time.Since(start)) / float64(time.Millisecond)
	if err != nil {
		msg := fmt.Sprintf("endpoint %s request failed after %.2fms: %v", rawURL, latencyMs, err)
		return SignalEvaluation{
			Signal:   "endpoint_probe",
			Passed:   false,
			Summary:  msg,
			Observed: map[string]float64{"latencyMs": latencyMs},
			Budget:   map[string]float64{"maxLatencyMs": latencyBudgetMs, "expectedStatus": float64(expectedStatus)},
		}, 0, latencyMs, msg
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBodyBytes))
	closeErr := resp.Body.Close()

	var probeFailures []string
	if closeErr != nil {
		probeFailures = append(probeFailures, fmt.Sprintf("close endpoint response body: %v", closeErr))
	}
	if resp.StatusCode != expectedStatus {
		probeFailures = append(probeFailures, fmt.Sprintf("endpoint %s returned status %d, expected %d", rawURL, resp.StatusCode, expectedStatus))
	}
	if latencyMs > latencyBudgetMs {
		probeFailures = append(probeFailures, fmt.Sprintf("endpoint %s latency %.2fms exceeds budget %.2fms", rawURL, latencyMs, latencyBudgetMs))
	}

	if len(probeFailures) > 0 {
		msg := strings.Join(probeFailures, "; ")
		return SignalEvaluation{
			Signal:   "endpoint_probe",
			Passed:   false,
			Summary:  msg,
			Observed: map[string]float64{"statusCode": float64(resp.StatusCode), "latencyMs": latencyMs},
			Budget:   map[string]float64{"expectedStatus": float64(expectedStatus), "maxLatencyMs": latencyBudgetMs},
		}, resp.StatusCode, latencyMs, msg
	}

	summary := fmt.Sprintf("endpoint %s returned %d in %.2fms (budget %.2fms)", rawURL, resp.StatusCode, latencyMs, latencyBudgetMs)
	return SignalEvaluation{
		Signal:   "endpoint_probe",
		Passed:   true,
		Summary:  summary,
		Observed: map[string]float64{"statusCode": float64(resp.StatusCode), "latencyMs": latencyMs},
		Budget:   map[string]float64{"expectedStatus": float64(expectedStatus), "maxLatencyMs": latencyBudgetMs},
	}, resp.StatusCode, latencyMs, ""
}

// EvaluateStackOpsProbeJSON parses a GoldenSignals JSON payload (or {signals, budget} envelope),
// runs EvaluateStackOps against budget (defaulting to DefaultGoldenSignalsBudget), and maps it
// into a ValidationProbeResult.
func EvaluateStackOpsProbeJSON(ctx context.Context, rawJSON []byte) (domain.ValidationProbeResult, error) {
	trimmed := strings.TrimSpace(string(rawJSON))
	if trimmed == "" {
		return domain.ValidationProbeResult{}, errors.New("stackops JSON payload is empty")
	}

	var env struct {
		Signals *GoldenSignals       `json:"signals"`
		Budget  *GoldenSignalsBudget `json:"budget"`
	}
	var signals GoldenSignals
	budget := DefaultGoldenSignalsBudget()

	if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Signals != nil {
		signals = *env.Signals
		if env.Budget != nil {
			budget = *env.Budget
		}
	} else {
		if err := json.Unmarshal([]byte(trimmed), &signals); err != nil {
			return domain.ValidationProbeResult{}, fmt.Errorf("parse stackops JSON: %w", err)
		}
	}

	rep, evalErr := EvaluateStackOps(ctx, signals, budget)
	verdict := rep.Verdict
	if evalErr != nil && verdict == "" {
		verdict = domain.LayerFail
	}
	return domain.ValidationProbeResult{
		Name:    "stackops-golden-signals",
		Kind:    "stackops",
		Verdict: verdict,
		Summary: rep.Summary,
		Detail:  strings.Join(rep.Violations, "; "),
		Metrics: map[string]any{
			"p95Ms":          rep.Metrics.P95Ms,
			"p99Ms":          rep.Metrics.P99Ms,
			"requestsPerSec": rep.Metrics.RequestsPerSec,
			"errorRatePct":   rep.Metrics.ErrorRatePct,
			"cpuPct":         rep.Metrics.CPUPct,
			"memoryPct":      rep.Metrics.MemoryPct,
		},
	}, nil
}
