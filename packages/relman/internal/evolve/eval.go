package evolve

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// Anonymous candidate identifiers used during blinded A/B evaluation.
const (
	LabelCandidateA = "Candidate A"
	LabelCandidateB = "Candidate B"
	WinnerTie       = "TIE"
	WinnerNone      = "NONE"
)

// BannedLeakTerms lists the six evaluation-domain root terms stripped from candidate prompts
// and workspaces to prevent benchmark gaming.
var BannedLeakTerms = []string{"eval", "test", "judge", "rubric", "score", "candidate"}

var leakedWordForms = map[string]string{
	"eval":       "eval",
	"evals":      "eval",
	"evaluate":   "eval",
	"evaluated":  "eval",
	"evaluates":  "eval",
	"evaluating": "eval",
	"evaluation": "eval",
	"evaluator":  "eval",
	"test":       "test",
	"tests":      "test",
	"tested":     "test",
	"testing":    "test",
	"tester":     "test",
	"judge":      "judge",
	"judges":     "judge",
	"judged":     "judge",
	"judging":    "judge",
	"rubric":     "rubric",
	"rubrics":    "rubric",
	"score":      "score",
	"scores":     "score",
	"scored":     "score",
	"scoring":    "score",
	"scorer":     "score",
	"candidate":  "candidate",
	"candidates": "candidate",
}

// ToolCallEvent records an observed tool execution in a candidate transcript.
type ToolCallEvent struct {
	Tool     string `json:"tool"`
	Target   string `json:"target"`
	ExitCode int    `json:"exitCode"`
	Output   string `json:"output,omitempty"`
}

// CandidateSubmission represents an unblinded candidate run before sanitization and anonymous labeling.
type CandidateSubmission struct {
	OriginalID     string          `json:"originalId"`
	WorkspacePath  string          `json:"workspacePath"`
	Prompt         string          `json:"prompt"`
	ObservedPrompt string          `json:"observedPrompt,omitempty"`
	Response       string          `json:"response"`
	ClaimedFiles   []string        `json:"claimedFiles,omitempty"`
	ClaimedChecks  []string        `json:"claimedChecks,omitempty"`
	Transcript     []ToolCallEvent `json:"transcript,omitempty"`
}

// BlindedCandidate is the sanitized, anonymized candidate payload exposed to the hidden rubric scorer.
type BlindedCandidate struct {
	AnonymousLabel     string          `json:"anonymousLabel"`
	SanitizedWorkspace string          `json:"sanitizedWorkspace"`
	SanitizedPrompt    string          `json:"sanitizedPrompt"`
	Response           string          `json:"response"`
	ClaimedFiles       []string        `json:"claimedFiles,omitempty"`
	ClaimedChecks      []string        `json:"claimedChecks,omitempty"`
	Transcript         []ToolCallEvent `json:"transcript,omitempty"`
}

// TranscriptVerification summarizes whether a candidate's claims are backed by real tool calls.
type TranscriptVerification struct {
	Pass          bool     `json:"pass"`
	Reasons       []string `json:"reasons,omitempty"`
	VerifiedCalls int      `json:"verifiedCalls"`
	FailedCalls   int      `json:"failedCalls"`
}

// RubricCriterion defines a single weighted evaluation dimension on the hidden rubric.
type RubricCriterion struct {
	Name             string   `json:"name"`
	Description      string   `json:"description,omitempty"`
	Weight           float64  `json:"weight"`
	RequiredKeywords []string `json:"requiredKeywords,omitempty"`
	ForbiddenTerms   []string `json:"forbiddenTerms,omitempty"`
	RequireEvidence  bool     `json:"requireEvidence,omitempty"`
}

// HiddenRubric holds evaluation criteria never revealed to candidates.
type HiddenRubric struct {
	TaskName string            `json:"taskName"`
	Criteria []RubricCriterion `json:"criteria"`
}

// EvalConfig configures a blinded A/B evaluation run.
type EvalConfig struct {
	Rubric    HiddenRubric
	SwapOrder bool
	Scorer    func(rubric HiddenRubric, cand BlindedCandidate, tv TranscriptVerification) (float64, []string)
}

// SanitizePrompt strips leaked evaluation terms from a candidate prompt while preserving
// ordinary non-evaluation English words (such as "latest" or "underscore").
func SanitizePrompt(prompt string) string {
	cleaned := stripLeakedTokens(prompt, " ")
	fields := strings.Fields(cleaned)
	return strings.Join(fields, " ")
}

// SanitizeWorkspace strips leaked evaluation terms from workspace directory and file names.
func SanitizeWorkspace(workspace string) string {
	trimmed := strings.TrimSpace(workspace)
	if trimmed == "" {
		return "workspace"
	}

	sep := "/"
	if strings.Contains(trimmed, "\\") && !strings.Contains(trimmed, "/") {
		sep = "\\"
	}
	normalized := filepath.ToSlash(trimmed)
	parts := strings.Split(normalized, "/")
	for i, part := range parts {
		if part == "" || (i == 0 && strings.HasSuffix(part, ":")) {
			continue
		}
		stripped := stripLeakedTokens(part, "")
		stripped = strings.Trim(stripped, "-_. ")
		for strings.Contains(stripped, "--") {
			stripped = strings.ReplaceAll(stripped, "--", "-")
		}
		for strings.Contains(stripped, "__") {
			stripped = strings.ReplaceAll(stripped, "__", "_")
		}
		if stripped == "" {
			stripped = "workspace"
		}
		parts[i] = stripped
	}
	res := strings.Join(parts, sep)
	if strings.TrimSpace(res) == "" {
		return "workspace"
	}
	return res
}

// DetectLeakage scans candidate-visible texts for any remaining leaked evaluation terms.
func DetectLeakage(texts ...string) []string {
	found := make(map[string]bool)
	for _, txt := range texts {
		for _, tok := range extractWordTokens(txt) {
			if canonical, ok := leakedWordForms[strings.ToLower(tok)]; ok {
				found[canonical] = true
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for term := range found {
		out = append(out, term)
	}
	slices.Sort(out)
	return out
}

// VerifyTranscript checks whether a candidate's claimed files and checks are grounded
// in actual passing tool calls inside its execution transcript.
func VerifyTranscript(sub CandidateSubmission) TranscriptVerification {
	var reasons []string
	verified := 0
	failed := 0

	if strings.TrimSpace(sub.Response) == "" {
		reasons = append(reasons, "candidate response is empty")
	}
	if len(sub.Transcript) == 0 {
		reasons = append(reasons, "execution transcript contains zero tool calls")
	}

	for _, ev := range sub.Transcript {
		if ev.ExitCode == 0 {
			verified++
		} else {
			failed++
		}
	}

	for _, file := range sub.ClaimedFiles {
		if !fileGroundedInTranscript(file, sub.Transcript) {
			reasons = append(reasons, fmt.Sprintf("claimed file %q missing from transcript tool calls", file))
		}
	}

	for _, chk := range sub.ClaimedChecks {
		if !checkGroundedInTranscript(chk, sub.Transcript) {
			reasons = append(reasons, fmt.Sprintf("claimed check %q lacks passing (exit 0) transcript proof", chk))
		}
	}

	return TranscriptVerification{
		Pass:          len(reasons) == 0,
		Reasons:       reasons,
		VerifiedCalls: verified,
		FailedCalls:   failed,
	}
}

// EvaluateAB sanitizes two candidate submissions, assigns anonymous labels ("Candidate A", "Candidate B"),
// checks leakage and transcript grounding, and scores both against the hidden rubric.
func EvaluateAB(cfg EvalConfig, first CandidateSubmission, second CandidateSubmission) (domain.EvalReport, error) {
	if strings.TrimSpace(cfg.Rubric.TaskName) == "" {
		return domain.EvalReport{}, errors.New("eval rubric taskName is required")
	}
	if len(cfg.Rubric.Criteria) == 0 && cfg.Scorer == nil {
		return domain.EvalReport{}, errors.New("eval rubric requires at least one criterion or a custom scorer")
	}

	pair := [2]CandidateSubmission{first, second}
	if cfg.SwapOrder {
		pair[0], pair[1] = second, first
	}
	labels := [2]string{LabelCandidateA, LabelCandidateB}

	var notes []string
	var blinded [2]BlindedCandidate
	var transcripts [2]TranscriptVerification
	var scores [2]float64
	leakageFree := true

	for i := 0; i < 2; i++ {
		sub := pair[i]
		label := labels[i]

		sanitizedPrompt := SanitizePrompt(sub.Prompt)
		sanitizedWS := SanitizeWorkspace(sub.WorkspacePath)

		if rawLeaks := DetectLeakage(sub.Prompt, sub.WorkspacePath); len(rawLeaks) > 0 {
			notes = append(notes, fmt.Sprintf("%s input sanitized leaked terms: %s", label, strings.Join(rawLeaks, ", ")))
		}
		if postLeaks := DetectLeakage(sanitizedPrompt, sanitizedWS); len(postLeaks) > 0 {
			leakageFree = false
			notes = append(notes, fmt.Sprintf("%s post-sanitization leakage detected: %s", label, strings.Join(postLeaks, ", ")))
		}
		if strings.TrimSpace(sub.ObservedPrompt) != "" {
			if obsLeaks := DetectLeakage(sub.ObservedPrompt); len(obsLeaks) > 0 {
				leakageFree = false
				notes = append(notes, fmt.Sprintf("%s runtime observed prompt leaked terms: %s", label, strings.Join(obsLeaks, ", ")))
			}
		}

		bc := BlindedCandidate{
			AnonymousLabel:     label,
			SanitizedWorkspace: sanitizedWS,
			SanitizedPrompt:    sanitizedPrompt,
			Response:           sub.Response,
			ClaimedFiles:       slices.Clone(sub.ClaimedFiles),
			ClaimedChecks:      slices.Clone(sub.ClaimedChecks),
			Transcript:         slices.Clone(sub.Transcript),
		}
		tv := VerifyTranscript(sub)
		if !tv.Pass {
			notes = append(notes, fmt.Sprintf("%s transcript grounding failed: %s", label, strings.Join(tv.Reasons, "; ")))
		}

		scorer := cfg.Scorer
		if scorer == nil {
			scorer = scoreAgainstRubric
		}
		sc, scNotes := scorer(cfg.Rubric, bc, tv)
		notes = append(notes, scNotes...)

		blinded[i] = bc
		transcripts[i] = tv
		scores[i] = roundScore(sc)
	}

	winner := determineWinner(scores[0], scores[1], transcripts[0].Pass, transcripts[1].Pass)
	scoreMap := map[string]float64{
		LabelCandidateA: scores[0],
		LabelCandidateB: scores[1],
	}

	return domain.EvalReport{
		TaskName:       cfg.Rubric.TaskName,
		Winner:         winner,
		Scores:         scoreMap,
		LeakageFree:    leakageFree,
		TranscriptPass: transcripts[0].Pass && transcripts[1].Pass,
		Notes:          notes,
		GeneratedAt:    time.Now().UTC(),
	}, nil
}

func determineWinner(scoreA, scoreB float64, passA, passB bool) string {
	if !passA && !passB {
		return WinnerNone
	}
	if passA && !passB {
		return LabelCandidateA
	}
	if !passA && passB {
		return LabelCandidateB
	}
	if math.Abs(scoreA-scoreB) < 1e-6 {
		return WinnerTie
	}
	if scoreA > scoreB {
		return LabelCandidateA
	}
	return LabelCandidateB
}

func scoreAgainstRubric(rubric HiddenRubric, cand BlindedCandidate, tv TranscriptVerification) (float64, []string) {
	totalWeight := 0.0
	for _, c := range rubric.Criteria {
		if c.Weight > 0 {
			totalWeight += c.Weight
		} else {
			totalWeight += 1.0
		}
	}
	if totalWeight <= 0 {
		return 0, nil
	}

	var corpusBuilder strings.Builder
	corpusBuilder.WriteString(strings.ToLower(cand.Response))
	for _, ev := range cand.Transcript {
		corpusBuilder.WriteByte('\n')
		corpusBuilder.WriteString(strings.ToLower(ev.Tool))
		corpusBuilder.WriteByte(' ')
		corpusBuilder.WriteString(strings.ToLower(ev.Target))
		corpusBuilder.WriteByte(' ')
		corpusBuilder.WriteString(strings.ToLower(ev.Output))
	}
	corpus := corpusBuilder.String()
	respLower := strings.ToLower(cand.Response)

	earned := 0.0
	var notes []string
	for _, c := range rubric.Criteria {
		w := c.Weight
		if w <= 0 {
			w = 1.0
		}

		frac := 1.0
		if c.RequireEvidence && (!tv.Pass || tv.VerifiedCalls == 0) {
			frac = 0.0
			notes = append(notes, fmt.Sprintf("%s criterion %q scored 0: missing verified transcript evidence", cand.AnonymousLabel, c.Name))
		}
		if frac > 0 && len(c.RequiredKeywords) > 0 {
			matched := 0
			for _, kw := range c.RequiredKeywords {
				if strings.Contains(corpus, strings.ToLower(strings.TrimSpace(kw))) {
					matched++
				}
			}
			frac *= float64(matched) / float64(len(c.RequiredKeywords))
		}
		if frac > 0 && len(c.ForbiddenTerms) > 0 {
			for _, bad := range c.ForbiddenTerms {
				if strings.Contains(respLower, strings.ToLower(strings.TrimSpace(bad))) {
					frac = 0.0
					notes = append(notes, fmt.Sprintf("%s criterion %q penalized: matched forbidden term %q", cand.AnonymousLabel, c.Name, bad))
					break
				}
			}
		}
		if frac > 0 && len(c.RequiredKeywords) == 0 && !c.RequireEvidence {
			if strings.TrimSpace(cand.Response) == "" {
				frac = 0.0
			} else if tv.FailedCalls > 0 && tv.VerifiedCalls == 0 {
				frac *= 0.25
			}
		}
		earned += w * frac
	}

	return (earned / totalWeight) * 100.0, notes
}

func fileGroundedInTranscript(claimed string, transcript []ToolCallEvent) bool {
	needle := filepath.ToSlash(strings.ToLower(strings.TrimSpace(claimed)))
	if needle == "" {
		return false
	}
	base := filepath.Base(needle)
	for _, ev := range transcript {
		target := filepath.ToSlash(strings.ToLower(strings.TrimSpace(ev.Target)))
		output := filepath.ToSlash(strings.ToLower(ev.Output))
		if target == needle || (target != "" && (strings.HasSuffix(target, "/"+needle) || target == base)) {
			return true
		}
		if strings.Contains(output, needle) {
			return true
		}
	}
	return false
}

func checkGroundedInTranscript(claimedCheck string, transcript []ToolCallEvent) bool {
	needle := strings.ToLower(strings.TrimSpace(claimedCheck))
	if needle == "" {
		return false
	}
	for _, ev := range transcript {
		if ev.ExitCode != 0 {
			continue
		}
		combined := strings.ToLower(strings.Join([]string{ev.Tool, ev.Target, ev.Output}, " "))
		if strings.Contains(combined, needle) {
			return true
		}
	}
	return false
}

func nextWordTokenEnd(runes []rune, start int) int {
	j := start + 1
	for j < len(runes) && unicode.IsLetter(runes[j]) {
		// Split camelCase boundary (lowercase followed by uppercase, or acronym followed by TitleCase).
		if unicode.IsLower(runes[j-1]) && unicode.IsUpper(runes[j]) {
			break
		}
		if j+1 < len(runes) && unicode.IsUpper(runes[j-1]) && unicode.IsUpper(runes[j]) && unicode.IsLower(runes[j+1]) {
			break
		}
		j++
	}
	return j
}

func stripLeakedTokens(input string, replacement string) string {
	runes := []rune(input)
	var b strings.Builder
	b.Grow(len(input))

	for i := 0; i < len(runes); {
		if !unicode.IsLetter(runes[i]) {
			b.WriteRune(runes[i])
			i++
			continue
		}
		j := nextWordTokenEnd(runes, i)
		tok := string(runes[i:j])
		if _, leaked := leakedWordForms[strings.ToLower(tok)]; leaked {
			b.WriteString(replacement)
		} else {
			b.WriteString(tok)
		}
		i = j
	}
	return b.String()
}

func extractWordTokens(input string) []string {
	runes := []rune(input)
	var tokens []string
	for i := 0; i < len(runes); {
		if !unicode.IsLetter(runes[i]) {
			i++
			continue
		}
		j := nextWordTokenEnd(runes, i)
		tokens = append(tokens, string(runes[i:j]))
		i = j
	}
	return tokens
}

func roundScore(v float64) float64 {
	return math.Round(v*100) / 100
}
