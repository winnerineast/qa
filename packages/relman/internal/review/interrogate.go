package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// CandidateFinding represents an unverified claim emitted by an adversary or deterministic check
// before proof execution and evidence gating determine its tier.
type CandidateFinding struct {
	Model           string   `json:"model,omitempty"`
	RootCauseKey    string   `json:"rootCauseKey,omitempty"`
	Severity        string   `json:"severity"`
	File            string   `json:"file,omitempty"`
	Line            int      `json:"line,omitempty"`
	Summary         string   `json:"summary"`
	Evidence        string   `json:"evidence,omitempty"`
	FailurePath     string   `json:"failurePath,omitempty"`
	CitedSymbols    []string `json:"citedSymbols,omitempty"`
	ReproCommand    string   `json:"reproCommand"`
	WorkDir         string   `json:"workDir,omitempty"`
	ProveOnZeroExit bool     `json:"proveOnZeroExit,omitempty"`
}

// InterrogateRequest supplies code context to adversarial review runners.
type InterrogateRequest struct {
	Target      string             `json:"target,omitempty"`
	Intent      string             `json:"intent,omitempty"`
	RawDiff     string             `json:"rawDiff,omitempty"`
	Diffs       []FileDiff         `json:"diffs,omitempty"`
	WorkDir     string             `json:"workDir,omitempty"`
	ContextPack *ChangeContextPack `json:"contextPack,omitempty"`
}

// AdversaryRunner produces candidate findings for proof-only verification.
type AdversaryRunner interface {
	Name() string
	Interrogate(ctx context.Context, req InterrogateRequest) ([]CandidateFinding, error)
}

// ProofExecution holds the outcome of executing a verification command for a candidate finding.
type ProofExecution struct {
	Proven   bool   `json:"proven"`
	Output   string `json:"output"`
	ExitCode int    `json:"exitCode"`
	Err      error  `json:"-"`
}

// CommandExecutor executes a candidate's reproduction command in a working directory.
type CommandExecutor interface {
	Execute(ctx context.Context, workDir string, command string) ProofExecution
}

// OSCommandExecutor runs verification commands using the host OS shell with bounded timeouts.
type OSCommandExecutor struct {
	Timeout time.Duration
}

// Execute runs command in workDir and treats a non-zero exit (excluding missing binary/timeout errors)
// as proof that the failure condition reproduced.
func (e *OSCommandExecutor) Execute(ctx context.Context, workDir string, command string) ProofExecution {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return ProofExecution{Proven: false, ExitCode: -1, Err: errors.New("empty repro command")}
	}

	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(runCtx, "cmd", "/C", trimmed)
	} else {
		cmd = exec.CommandContext(runCtx, "sh", "-c", trimmed)
	}
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}

	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined

	err := cmd.Run()
	output := strings.TrimSpace(combined.String())
	if runCtx.Err() != nil {
		return ProofExecution{Proven: false, Output: output, ExitCode: -1, Err: runCtx.Err()}
	}
	if err == nil {
		return ProofExecution{Proven: false, Output: output, ExitCode: 0}
	}

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return ProofExecution{Proven: false, Output: output, ExitCode: -1, Err: err}
	}

	code := exitErr.ExitCode()
	if isMissingBinaryOutput(code, output) {
		return ProofExecution{Proven: false, Output: output, ExitCode: code, Err: err}
	}
	return ProofExecution{Proven: true, Output: output, ExitCode: code, Err: err}
}

// ExecuteArgv runs bin with structured args directly via OS process invocation when executor is nil,
// or delegates to a custom CommandExecutor (used in deterministic tests) using formatted argv.
func ExecuteArgv(ctx context.Context, executor CommandExecutor, timeout time.Duration, workDir, bin string, args ...string) ProofExecution {
	if ctx == nil {
		ctx = context.Background()
	}
	if executor != nil {
		return executor.Execute(ctx, workDir, formatArgvCommand(bin, args))
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined

	err := cmd.Run()
	output := strings.TrimSpace(combined.String())
	if runCtx.Err() != nil {
		return ProofExecution{Proven: false, Output: output, ExitCode: -1, Err: runCtx.Err()}
	}
	if err == nil {
		return ProofExecution{Proven: false, Output: output, ExitCode: 0}
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return ProofExecution{Proven: false, Output: output, ExitCode: -1, Err: err}
	}
	code := exitErr.ExitCode()
	if isMissingBinaryOutput(code, output) {
		return ProofExecution{Proven: false, Output: output, ExitCode: code, Err: err}
	}
	return ProofExecution{Proven: true, Output: output, ExitCode: code, Err: err}
}

func formatArgvCommand(bin string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, quoteCmdToken(bin))
	for _, a := range args {
		parts = append(parts, quoteCmdToken(a))
	}
	return strings.Join(parts, " ")
}

func quoteCmdToken(tok string) string {
	if tok == "" {
		return `""`
	}
	if !strings.ContainsAny(tok, " \t\n\r\"'&|;<>()$") {
		return tok
	}
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(tok, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(tok, "'", `'\''`) + "'"
}

func isMissingBinaryOutput(exitCode int, output string) bool {
	if exitCode == 127 || exitCode == 9009 {
		return true
	}
	lower := strings.ToLower(output)
	return strings.Contains(lower, "is not recognized as an internal or external command") ||
		strings.Contains(lower, "command not found") ||
		strings.Contains(lower, "python was not found")
}

// OpenAICompatConfig configures an optional OpenAI-compatible HTTP adversary model runner.
type OpenAICompatConfig struct {
	BaseURL    string
	APIKey     string
	Model      string
	HTTPClient *http.Client
	Timeout    time.Duration
}

// OpenAICompatRunner queries an OpenAI-compatible chat completions endpoint for candidate bugs.
type OpenAICompatRunner struct {
	cfg         OpenAICompatConfig
	mu          sync.Mutex
	servedModel string
}

// NewOpenAICompatRunner builds an OpenAICompatRunner from cfg.
func NewOpenAICompatRunner(cfg OpenAICompatConfig) (*OpenAICompatRunner, error) {
	norm, err := normalizeOpenAICompatConfig(cfg, "openai-compatible")
	if err != nil {
		return nil, err
	}
	return &OpenAICompatRunner{cfg: norm}, nil
}

func normalizeOpenAICompatConfig(cfg OpenAICompatConfig, component string) (OpenAICompatConfig, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return OpenAICompatConfig{}, fmt.Errorf("%s baseURL is required", component)
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return OpenAICompatConfig{}, fmt.Errorf("%s model is required", component)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 45 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	return cfg, nil
}

// Name returns the configured model identifier.
func (r *OpenAICompatRunner) Name() string {
	return r.cfg.Model
}

// ServedModelTag returns requested->served if the server returned a distinct snapshot model ID.
func (r *OpenAICompatRunner) ServedModelTag() string {
	r.mu.Lock()
	served := strings.TrimSpace(r.servedModel)
	r.mu.Unlock()
	return formatServedModelTag(r.cfg.Model, served)
}

func formatServedModelTag(requested, served string) string {
	reqTrim := strings.TrimSpace(requested)
	servedTrim := strings.TrimSpace(served)
	if servedTrim == "" || servedTrim == reqTrim {
		return reqTrim
	}
	return reqTrim + "->" + servedTrim
}

type servedModelReporter interface {
	ServedModelTag() string
}

type chatCompletionReq struct {
	Model       string        `json:"model"`
	Temperature float64       `json:"temperature"`
	Messages    []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResp struct {
	Model   string `json:"model,omitempty"`
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
}

// Interrogate prompts the configured model endpoint and parses candidate findings with repro commands or failure paths.
func (r *OpenAICompatRunner) Interrogate(ctx context.Context, req InterrogateRequest) ([]CandidateFinding, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(r.cfg.BaseURL), "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	sysPrompt, userPrompt := buildInterrogatePrompts(req)

	payload := chatCompletionReq{
		Model:       r.cfg.Model,
		Temperature: 0,
		Messages: []chatMessage{
			{Role: "system", Content: sysPrompt},
			{Role: "user", Content: userPrompt},
		},
	}

	rawReq, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(r.cfg.APIKey) != "" {
		httpReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(r.cfg.APIKey))
	}

	resp, err := r.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("adversary endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed chatCompletionResp
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode completion JSON: %w", err)
	}
	if strings.TrimSpace(parsed.Model) != "" {
		r.mu.Lock()
		r.servedModel = strings.TrimSpace(parsed.Model)
		r.mu.Unlock()
	}
	if len(parsed.Choices) == 0 {
		return nil, nil
	}

	candidates, err := parseCandidateJSON(parsed.Choices[0].Message.Content)
	if err != nil {
		return nil, fmt.Errorf("parse adversary candidates: %w", err)
	}
	tag := r.ServedModelTag()
	for i := range candidates {
		if strings.TrimSpace(candidates[i].Model) == "" {
			candidates[i].Model = tag
		}
	}
	return candidates, nil
}

func buildInterrogatePrompts(req InterrogateRequest) (string, string) {
	if req.ContextPack != nil {
		rendered := RenderPromptContext(*req.ContextPack, req.Target, req.Intent, req.ContextPack.PromptBudgetBytes)
		return rendered.SystemPrompt, rendered.UserPrompt
	}
	diffBody := req.RawDiff
	if diffBody == "" && len(req.Diffs) > 0 {
		diffBody = summarizeDiffsForPrompt(req.Diffs)
	}
	sys := "You are a proof-only adversarial code reviewer. Every candidate must include an exact reproCommand or a grounded failurePath."
	user := fmt.Sprintf(
		"Analyze this change for concrete functional bugs. Return ONLY JSON {\"candidates\": [{\"rootCauseKey\":\"...\",\"severity\":\"high|medium|low\",\"file\":\"...\",\"line\":1,\"summary\":\"...\",\"evidence\":\"...\",\"failurePath\":\"...\",\"citedSymbols\":[\"...\"],\"reproCommand\":\"...\"}]}.\nTarget: %s\nIntent: %s\nDiff:\n%s",
		req.Target, req.Intent, diffBody,
	)
	return sys, user
}

func summarizeDiffsForPrompt(diffs []FileDiff) string {
	var b strings.Builder
	for _, fd := range diffs {
		fmt.Fprintf(&b, "--- %s\n", fd.Path)
		for _, dl := range fd.AddedLines {
			fmt.Fprintf(&b, "+%d: %s\n", dl.LineNum, dl.Content)
		}
	}
	return b.String()
}

func parseCandidateJSON(raw string) ([]CandidateFinding, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "```json")
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return nil, nil
	}

	if strings.HasPrefix(cleaned, "[") {
		var list []CandidateFinding
		if err := json.Unmarshal([]byte(cleaned), &list); err != nil {
			return nil, err
		}
		return list, nil
	}

	var envelope struct {
		Candidates []CandidateFinding `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(cleaned), &envelope); err != nil {
		return nil, err
	}
	return envelope.Candidates, nil
}

// InterrogateConfig configures Layer 3 proof-only and evidence-gated adversarial interrogation.
type InterrogateConfig struct {
	Target             string
	Intent             string
	RawDiff            string
	Diffs              []FileDiff
	WorkDir            string
	ContextPack        *ChangeContextPack
	Runners            []AdversaryRunner
	OpenAIConfigs      []OpenAICompatConfig
	GatewayAskConfig   *GatewayAskConfig
	Candidates         []CandidateFinding
	Executor           CommandExecutor
	SkepticalVerifier  SkepticalVerifier
	StrictCorroborated bool
}

// OpenAIConfigsFromEnv returns OpenAICompatConfig entries configured via
// RELMAN_INTERROGATE_BASE_URL, RELMAN_INTERROGATE_MODEL, and optional RELMAN_INTERROGATE_API_KEY.
func OpenAIConfigsFromEnv() []OpenAICompatConfig {
	baseURL := strings.TrimSpace(os.Getenv("RELMAN_INTERROGATE_BASE_URL"))
	model := strings.TrimSpace(os.Getenv("RELMAN_INTERROGATE_MODEL"))
	if baseURL == "" || model == "" {
		return nil
	}
	return []OpenAICompatConfig{{
		BaseURL: baseURL,
		APIKey:  strings.TrimSpace(os.Getenv("RELMAN_INTERROGATE_API_KEY")),
		Model:   model,
	}}
}

// RunInterrogate executes Layer 3 adversarial interrogation, enforcing the 3-tier evidence gate
// (PROVEN, CORROBORATED, DROPPED) and deduplicating survivors by root cause.
func RunInterrogate(ctx context.Context, cfg InterrogateConfig) (domain.ReviewLayerResult, error) {
	start := time.Now()
	runners := append([]AdversaryRunner(nil), cfg.Runners...)
	for _, oai := range cfg.OpenAIConfigs {
		r, err := NewOpenAICompatRunner(oai)
		if err != nil {
			return domain.ReviewLayerResult{}, err
		}
		runners = append(runners, r)
	}
	if cfg.GatewayAskConfig != nil {
		gwRunner, err := NewGatewayAskRunner(*cfg.GatewayAskConfig)
		if err != nil {
			return domain.ReviewLayerResult{}, err
		}
		runners = append(runners, gwRunner)
	}
	if len(runners) == 0 && len(cfg.Candidates) == 0 {
		return domain.ReviewLayerResult{
			Layer:      domain.LayerInterrogate,
			Verdict:    domain.LayerSkipped,
			Summary:    "skipped: no adversary runners or candidate repros configured (set RELMAN_INTERROGATE_BASE_URL + RELMAN_INTERROGATE_MODEL or pass candidates)",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	executor := cfg.Executor
	if executor == nil {
		executor = &SafeCommandExecutor{Timeout: 30 * time.Second}
	}

	req := InterrogateRequest{
		Target:      cfg.Target,
		Intent:      cfg.Intent,
		RawDiff:     cfg.RawDiff,
		Diffs:       cfg.Diffs,
		WorkDir:     cfg.WorkDir,
		ContextPack: cfg.ContextPack,
	}

	allCandidates, modelsUsed, runnerErrs := collectCandidates(ctx, runners, req, cfg.Candidates)
	findings, provenCount, corroboratedCount, droppedCount := evaluateEvidenceGate(ctx, cfg, allCandidates, executor)

	verdict := computeInterrogateVerdict(provenCount, corroboratedCount, cfg.StrictCorroborated, runnerErrs, len(runners), len(cfg.Candidates))
	summary := formatInterrogateSummary(provenCount, corroboratedCount, droppedCount, runnerErrs)

	return domain.ReviewLayerResult{
		Layer:        domain.LayerInterrogate,
		Verdict:      verdict,
		Findings:     findings,
		DroppedCount: droppedCount,
		ModelsUsed:   modelsUsed,
		Summary:      summary,
		DurationMs:   time.Since(start).Milliseconds(),
	}, nil
}

func computeInterrogateVerdict(provenCount, corroboratedCount int, strictCorroborated bool, runnerErrs []string, runnerTotal, seededTotal int) domain.LayerVerdict {
	if provenCount > 0 || (strictCorroborated && corroboratedCount > 0) {
		return domain.LayerFail
	}
	if len(runnerErrs) > 0 && len(runnerErrs) == runnerTotal && seededTotal == 0 {
		return domain.LayerFail
	}
	if corroboratedCount > 0 || len(runnerErrs) > 0 {
		return domain.LayerPassNotes
	}
	return domain.LayerPass
}

func formatInterrogateSummary(provenCount, corroboratedCount, droppedCount int, runnerErrs []string) string {
	summary := fmt.Sprintf("interrogate proved %d finding(s), dropped %d unproven candidate(s)", provenCount, droppedCount)
	if corroboratedCount > 0 {
		summary = fmt.Sprintf("interrogate proved %d, corroborated %d finding(s), dropped %d candidate(s)", provenCount, corroboratedCount, droppedCount)
	}
	if len(runnerErrs) > 0 {
		summary = fmt.Sprintf("%s (%d runner error(s): %s)", summary, len(runnerErrs), strings.Join(runnerErrs, "; "))
	}
	return summary
}

type mergedSurvivor struct {
	finding domain.ReviewFinding
	models  []string
	seenMod map[string]bool
}

func newMergedSurvivor(rootKey, sev, modelName string, cand CandidateFinding, res ProofExecution) *mergedSurvivor {
	evidence := strings.TrimSpace(cand.Evidence)
	if evidence == "" {
		evidence = fmt.Sprintf("verified by %s (exit=%d)", modelName, res.ExitCode)
	} else {
		evidence = fmt.Sprintf("%s (verified by %s, exit=%d)", evidence, modelName, res.ExitCode)
	}
	return &mergedSurvivor{
		finding: domain.ReviewFinding{
			Layer:        domain.LayerInterrogate,
			Axis:         rootKey,
			Severity:     sev,
			File:         cand.File,
			Line:         cand.Line,
			Summary:      strings.TrimSpace(cand.Summary),
			Evidence:     evidence,
			FailurePath:  strings.TrimSpace(cand.FailurePath),
			EvidenceTier: domain.EvidenceTierProven,
			ReproCommand: strings.TrimSpace(cand.ReproCommand),
			ReproOutput:  truncateOutput(res.Output, 1024),
			Proven:       true,
			Confidence:   ConfidenceCodeScriptFailed,
		},
		models:  []string{modelName},
		seenMod: map[string]bool{modelName: true},
	}
}

func mergeSurvivor(existing *mergedSurvivor, sev, modelName string) {
	if severityRank(sev) > severityRank(existing.finding.Severity) {
		existing.finding.Severity = sev
	}
	if existing.seenMod[modelName] {
		return
	}
	existing.seenMod[modelName] = true
	existing.models = append(existing.models, modelName)
	existing.finding.Evidence = fmt.Sprintf("%s; corroborated by %s", existing.finding.Evidence, modelName)
	if existing.finding.Confidence < ConfidenceLiveReproduced {
		existing.finding.Confidence = ConfidenceLiveReproduced
	}
}

func resolveRunnerReportedName(r AdversaryRunner) string {
	if reporter, ok := r.(servedModelReporter); ok {
		if tag := strings.TrimSpace(reporter.ServedModelTag()); tag != "" {
			return tag
		}
	}
	return r.Name()
}

func collectCandidates(
	ctx context.Context,
	runners []AdversaryRunner,
	req InterrogateRequest,
	seeded []CandidateFinding,
) ([]CandidateFinding, []string, []string) {
	type runnerOut struct {
		name       string
		candidates []CandidateFinding
		err        error
	}

	results := make([]runnerOut, len(runners))
	var wg sync.WaitGroup
	for i, runner := range runners {
		wg.Add(1)
		go func(idx int, r AdversaryRunner) {
			defer wg.Done()
			cands, err := r.Interrogate(ctx, req)
			results[idx] = runnerOut{
				name:       resolveRunnerReportedName(r),
				candidates: cands,
				err:        err,
			}
		}(i, runner)
	}
	wg.Wait()

	var all []CandidateFinding
	var models []string
	var errs []string
	seenModels := make(map[string]bool)

	for _, out := range results {
		name := strings.TrimSpace(out.name)
		if name != "" && !seenModels[name] {
			seenModels[name] = true
			models = append(models, name)
		}
		if out.err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, out.err))
			continue
		}
		for _, c := range out.candidates {
			if strings.TrimSpace(c.Model) == "" {
				c.Model = name
			}
			all = append(all, c)
		}
	}

	if len(seeded) > 0 {
		if len(models) == 0 {
			models = append(models, "deterministic-fallback")
		}
		all = append(all, seeded...)
	}

	return all, models, errs
}

func canonicalRootCause(c CandidateFinding) string {
	if key := strings.TrimSpace(c.RootCauseKey); key != "" {
		return strings.ToLower(strings.Join(strings.Fields(key), "-"))
	}
	file := strings.ToLower(strings.TrimSpace(c.File))
	words := strings.Join(meaningfulTokens(c.Summary), "-")
	if words == "" {
		words = strings.ToLower(strings.TrimSpace(c.Summary))
	}
	return fmt.Sprintf("%s:%s", file, words)
}

func normalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "high"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high", "critical":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func truncateOutput(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}
