package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// GroundingResult reports whether an LLM candidate matches verified files, line ranges, and symbols.
type GroundingResult struct {
	Grounded bool   `json:"grounded"`
	Reason   string `json:"reason,omitempty"`
}

// SkepticalVerifier performs a secondary skeptical verification pass for grounded non-repro candidates.
type SkepticalVerifier interface {
	Verify(ctx context.Context, pack ChangeContextPack, cand CandidateFinding) (bool, string, error)
}

// OpenAISkepticalVerifier queries an OpenAI-compatible model endpoint to confirm or refute a grounded claim.
type OpenAISkepticalVerifier struct {
	cfg OpenAICompatConfig
}

// NewOpenAISkepticalVerifier validates cfg and constructs an OpenAISkepticalVerifier.
func NewOpenAISkepticalVerifier(cfg OpenAICompatConfig) (*OpenAISkepticalVerifier, error) {
	norm, err := normalizeOpenAICompatConfig(cfg, "skeptical verifier")
	if err != nil {
		return nil, err
	}
	return &OpenAISkepticalVerifier{cfg: norm}, nil
}

// Verify asks the configured endpoint to confirm or refute cand against the bounded ChangeContextPack.
func (v *OpenAISkepticalVerifier) Verify(ctx context.Context, pack ChangeContextPack, cand CandidateFinding) (bool, string, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(v.cfg.BaseURL), "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	rendered := RenderPromptContext(pack, cand.File, cand.Summary, pack.PromptBudgetBytes)
	claimPrompt := fmt.Sprintf(
		"%s\n\nSkeptical Check Target:\nFile: %s:%d\nSeverity: %s\nSummary: %s\nFailurePath: %s\nEvidence: %s\n\nTry to DISPROVE this claim using only the grounded code context above. Respond ONLY with JSON {\"confirmed\":true|false,\"reason\":\"...\"}.",
		rendered.UserPrompt, cand.File, cand.Line, cand.Severity, cand.Summary, cand.FailurePath, cand.Evidence,
	)

	payload := chatCompletionReq{
		Model:       v.cfg.Model,
		Temperature: 0,
		Messages: []chatMessage{
			{Role: "system", Content: "You are a skeptical code review verifier. Confirm ONLY if the code context proves the failure path exists; refute otherwise."},
			{Role: "user", Content: claimPrompt},
		},
	}
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return false, "", fmt.Errorf("marshal skeptical request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return false, "", fmt.Errorf("create skeptical request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(v.cfg.APIKey) != "" {
		httpReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(v.cfg.APIKey))
	}

	resp, err := v.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return false, "", fmt.Errorf("skeptical verifier request %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false, "", fmt.Errorf("read skeptical verifier response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, "", fmt.Errorf("skeptical endpoint HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var parsed chatCompletionResp
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return false, "", fmt.Errorf("decode skeptical completion: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return false, "empty verifier response", nil
	}
	return parseSkepticalVerdict(parsed.Choices[0].Message.Content)
}

func parseSkepticalVerdict(raw string) (bool, string, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "```json")
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	cleaned = strings.TrimSpace(cleaned)
	var out struct {
		Confirmed bool   `json:"confirmed"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(cleaned), &out); err != nil {
		return false, "", fmt.Errorf("parse skeptical JSON: %w", err)
	}
	return out.Confirmed, strings.TrimSpace(out.Reason), nil
}

var (
	backtickSpanRe     = regexp.MustCompile("`([^`\n]+)`")
	identSyntaxRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{2,}$`)
	genericUpperTermRe = regexp.MustCompile(`^[A-Z0-9_]+$`)
)

// VerifyCandidateGrounding verifies that cand references a valid changed file, in-bounds line number,
// and real symbol identifiers present in pack.
func VerifyCandidateGrounding(cand CandidateFinding, pack *ChangeContextPack) GroundingResult {
	if pack == nil || len(pack.FileLineBounds) == 0 {
		return GroundingResult{Grounded: false, Reason: "no grounded file line bounds available"}
	}
	normFile := normalizeRepoRelPath(cand.File)
	if normFile == "" {
		return GroundingResult{Grounded: false, Reason: "candidate missing file path"}
	}
	maxLine, ok := lookupFileLineBound(pack.FileLineBounds, normFile)
	if !ok {
		return GroundingResult{Grounded: false, Reason: fmt.Sprintf("file %q not in changed context", normFile)}
	}
	if cand.Line < 1 || cand.Line > maxLine {
		return GroundingResult{Grounded: false, Reason: fmt.Sprintf("line %d out of bounds for %s (1..%d)", cand.Line, normFile, maxLine)}
	}

	symbols := collectCandidateCitedSymbols(cand)
	if len(symbols) == 0 {
		return GroundingResult{Grounded: true}
	}
	corpus := buildGroundedCorpus(normFile, pack)
	for _, sym := range symbols {
		if !hasIdentifierToken(corpus, sym) {
			return GroundingResult{Grounded: false, Reason: fmt.Sprintf("cited symbol %q not found in grounded context", sym)}
		}
	}
	return GroundingResult{Grounded: true}
}

func normalizeRepoRelPath(p string) string {
	slash := filepath.ToSlash(strings.TrimSpace(p))
	return strings.TrimPrefix(slash, "./")
}

func lookupFileLineBound(bounds map[string]int, normFile string) (int, bool) {
	if maxLine, ok := bounds[normFile]; ok {
		return maxLine, true
	}
	for k, v := range bounds {
		if normalizeRepoRelPath(k) == normFile {
			return v, true
		}
	}
	return 0, false
}

func buildGroundedCorpus(normFile string, pack *ChangeContextPack) string {
	var b strings.Builder
	for _, fd := range pack.Diffs {
		if normalizeRepoRelPath(fd.Path) != normFile {
			continue
		}
		b.WriteString(fd.RawContent)
		b.WriteByte('\n')
		for _, dl := range fd.AllLines {
			b.WriteString(dl.Content)
			b.WriteByte('\n')
		}
		for _, dl := range fd.AddedLines {
			b.WriteString(dl.Content)
			b.WriteByte('\n')
		}
	}
	for _, sym := range pack.Symbols {
		b.WriteString(sym.Name)
		b.WriteByte('\n')
		if normalizeRepoRelPath(sym.File) == normFile {
			b.WriteString(sym.Definition)
			b.WriteByte('\n')
		}
		for _, caller := range sym.Callers {
			if normalizeRepoRelPath(sym.File) == normFile || normalizeRepoRelPath(caller.File) == normFile {
				b.WriteString(caller.Symbol)
				b.WriteByte('\n')
				b.WriteString(caller.Snippet)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func collectCandidateCitedSymbols(cand CandidateFinding) []string {
	seen := make(map[string]bool)
	var out []string
	addSym := func(s string) {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	for _, s := range cand.CitedSymbols {
		addSym(s)
	}
	for _, text := range []string{cand.Summary, cand.FailurePath} {
		for _, m := range backtickSpanRe.FindAllStringSubmatch(text, -1) {
			if isCodeIdentifierBacktick(m[1]) {
				addSym(m[1])
			}
		}
	}
	return out
}

func isCodeIdentifierBacktick(tok string) bool {
	if !identSyntaxRe.MatchString(tok) || genericUpperTermRe.MatchString(tok) {
		return false
	}
	return strings.Contains(tok, "_") || hasMixedCaseRune(tok)
}

func hasMixedCaseRune(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

type corroborationGroup struct {
	rootKey   string
	firstCand CandidateFinding
	models    []string
	seenMod   map[string]bool
	maxSev    string
	count     int
}

func evaluateEvidenceGate(
	ctx context.Context,
	cfg InterrogateConfig,
	allCandidates []CandidateFinding,
	executor CommandExecutor,
) ([]domain.ReviewFinding, int, int, int) {
	_, isOSExecutor := executor.(*OSCommandExecutor)
	_, isSafeExecutor := executor.(*SafeCommandExecutor)
	allowZeroExit := isOSExecutor || isSafeExecutor
	hasPack := cfg.ContextPack != nil && len(cfg.ContextPack.FileLineBounds) > 0

	survivors := make(map[string]*mergedSurvivor)
	var provenKeys []string
	corroborateByKey := make(map[string]*corroborationGroup)
	var corroborateOrder []*corroborationGroup
	droppedCount := 0

	for _, cand := range allCandidates {
		if hasPack {
			if g := VerifyCandidateGrounding(cand, cfg.ContextPack); !g.Grounded {
				droppedCount++
				continue
			}
		}
		proven, res, unsafe := tryExecuteRepro(ctx, cfg.WorkDir, executor, allowZeroExit, cand)
		if proven {
			recordProvenSurvivor(survivors, &provenKeys, cand, res)
			continue
		}
		if unsafe || !hasPack || strings.TrimSpace(cand.FailurePath) == "" {
			droppedCount++
			continue
		}
		addCorroborationCandidate(&corroborateOrder, corroborateByKey, cand)
	}

	corroborated, corDropped := resolveCorroborationGroups(ctx, cfg, corroborateOrder, survivors)
	droppedCount += corDropped

	findings := make([]domain.ReviewFinding, 0, len(provenKeys)+len(corroborated))
	for _, key := range provenKeys {
		f := survivors[key].finding
		f.ID = fmt.Sprintf("INTERR-%03d", len(findings)+1)
		findings = append(findings, f)
	}
	for _, f := range corroborated {
		f.ID = fmt.Sprintf("INTERR-%03d", len(findings)+1)
		findings = append(findings, f)
	}
	return findings, len(provenKeys), len(corroborated), droppedCount
}

func tryExecuteRepro(
	ctx context.Context,
	defaultWorkDir string,
	executor CommandExecutor,
	allowZeroExit bool,
	cand CandidateFinding,
) (bool, ProofExecution, bool) {
	if strings.TrimSpace(cand.ReproCommand) == "" {
		return false, ProofExecution{}, false
	}
	workDir := strings.TrimSpace(cand.WorkDir)
	if workDir == "" {
		workDir = defaultWorkDir
	}
	res := executor.Execute(ctx, workDir, cand.ReproCommand)
	proven := res.Proven
	if allowZeroExit && cand.ProveOnZeroExit {
		proven = res.ExitCode == 0 && res.Err == nil
	}
	if proven {
		return true, res, false
	}
	return false, res, errors.Is(res.Err, ErrUnsafeCommand)
}

func recordProvenSurvivor(
	survivors map[string]*mergedSurvivor,
	orderedKeys *[]string,
	cand CandidateFinding,
	res ProofExecution,
) {
	rootKey := canonicalRootCause(cand)
	sev := normalizeSeverity(cand.Severity)
	modelName := effectiveCandidateModel(cand, "deterministic-repro")
	existing, ok := survivors[rootKey]
	if !ok {
		survivors[rootKey] = newMergedSurvivor(rootKey, sev, modelName, cand, res)
		*orderedKeys = append(*orderedKeys, rootKey)
		return
	}
	mergeSurvivor(existing, sev, modelName)
}

func addCorroborationCandidate(
	order *[]*corroborationGroup,
	byKey map[string]*corroborationGroup,
	cand CandidateFinding,
) {
	rootKey := canonicalRootCause(cand)
	sev := normalizeSeverity(cand.Severity)
	modelName := effectiveCandidateModel(cand, "semantic-reviewer")
	grp, ok := byKey[rootKey]
	if !ok {
		grp = &corroborationGroup{
			rootKey:   rootKey,
			firstCand: cand,
			models:    []string{modelName},
			seenMod:   map[string]bool{modelName: true},
			maxSev:    sev,
			count:     1,
		}
		byKey[rootKey] = grp
		*order = append(*order, grp)
		return
	}
	grp.count++
	if severityRank(sev) > severityRank(grp.maxSev) {
		grp.maxSev = sev
	}
	if !grp.seenMod[modelName] {
		grp.seenMod[modelName] = true
		grp.models = append(grp.models, modelName)
	}
}

func resolveCorroborationGroups(
	ctx context.Context,
	cfg InterrogateConfig,
	groups []*corroborationGroup,
	provenSurvivors map[string]*mergedSurvivor,
) ([]domain.ReviewFinding, int) {
	var out []domain.ReviewFinding
	dropped := 0
	for _, grp := range groups {
		if existing, exists := provenSurvivors[grp.rootKey]; exists {
			for _, m := range grp.models {
				mergeSurvivor(existing, grp.maxSev, m)
			}
			continue
		}
		reason, ok := verifyGroupCorroboration(ctx, cfg, grp)
		if !ok {
			dropped += grp.count
			continue
		}
		out = append(out, buildCorroboratedFinding(grp, reason))
	}
	return out, dropped
}

func verifyGroupCorroboration(ctx context.Context, cfg InterrogateConfig, grp *corroborationGroup) (string, bool) {
	if len(grp.models) >= 2 {
		return fmt.Sprintf("corroborated by %d independent models (%s)", len(grp.models), strings.Join(grp.models, ", ")), true
	}
	if cfg.SkepticalVerifier == nil || cfg.ContextPack == nil {
		return "", false
	}
	confirmed, reason, err := cfg.SkepticalVerifier.Verify(ctx, *cfg.ContextPack, grp.firstCand)
	if err != nil || !confirmed {
		return "", false
	}
	detail := strings.TrimSpace(reason)
	if detail == "" {
		detail = "confirmed by skeptical verifier"
	}
	return fmt.Sprintf("corroborated by skeptical pass (%s): %s", grp.models[0], detail), true
}

func buildCorroboratedFinding(grp *corroborationGroup, corroborationNote string) domain.ReviewFinding {
	ev := strings.TrimSpace(grp.firstCand.Evidence)
	if ev == "" {
		ev = corroborationNote
	} else {
		ev = fmt.Sprintf("%s (%s)", ev, corroborationNote)
	}
	return domain.ReviewFinding{
		Layer:        domain.LayerInterrogate,
		Axis:         grp.rootKey,
		Severity:     grp.maxSev,
		File:         grp.firstCand.File,
		Line:         grp.firstCand.Line,
		Summary:      strings.TrimSpace(grp.firstCand.Summary),
		Evidence:     ev,
		FailurePath:  strings.TrimSpace(grp.firstCand.FailurePath),
		EvidenceTier: domain.EvidenceTierCorroborated,
		Proven:       false,
		Confidence:   ConfidenceWalkedFailure,
	}
}

func effectiveCandidateModel(cand CandidateFinding, fallback string) string {
	if trimmed := strings.TrimSpace(cand.Model); trimmed != "" {
		return trimmed
	}
	return fallback
}
