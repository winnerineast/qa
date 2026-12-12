package evolve

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// Poteto Pyramid enforcement levels ordered from highest structural leverage (1) to lowest (4).
const (
	PyramidArchitecture   = "1. Architecture"
	PyramidStaticTypeLint = "2. Static Type/Lint"
	PyramidBehavioralTest = "3. Behavioral Test"
	PyramidProseRule      = "4. Prose Rule"
)

// Rule enforcement lifecycle statuses in the rule-to-enforcement table.
const (
	RuleStatusActive    = "active"
	RuleStatusEnforced  = "enforced"
	RuleStatusDeletable = "deletable"
)

type mistakeRuleSpec struct {
	MistakeClass    string
	Keywords        []string
	PyramidLevel    string
	EnforcementType string
	TargetFile      string
	CleanSample     string
	BadTokenHint    string
	RemediationHint string
}

var canonicalMistakeSpecs = []mistakeRuleSpec{
	{
		MistakeClass:    "sod-self-approval",
		Keywords:        []string{"segregation of duties", "self-merge", "self-approve", "verifier == author", "author == verifier", "authoractor", "countersign", "sod"},
		PyramidLevel:    PyramidArchitecture,
		EnforcementType: "architecture-boundary",
		TargetFile:      "internal/domain/policy.go",
		CleanSample:     "author=dev-alice verifier=verifier-bob",
		BadTokenHint:    "author=dev-alice verifier=dev-alice",
		RemediationHint: "enforce independent verifier != author at domain.VerificationVerdict.Validate",
	},
	{
		MistakeClass:    "auth-header-leak",
		Keywords:        []string{"authorization", "bearer", "redirect", "secret", "credential", "token leak", "sd-8"},
		PyramidLevel:    PyramidArchitecture,
		EnforcementType: "architecture-boundary",
		TargetFile:      "internal/forge/github/client.go",
		CleanSample:     "redirect_host=same-origin strip_auth=true",
		BadTokenHint:    "redirect_host=cross-origin keep_authorization=true",
		RemediationHint: "strip Authorization header across cross-origin redirects at forge HTTP client boundary",
	},
	{
		MistakeClass:    "unchecked-state-transition",
		Keywords:        []string{"state transition", "andonactive", "andon halt", "andon bypass", "andon state", "race condition", "data race", "concurrent", "mutex", "ceiling", "prodpolicylock", "bypass"},
		PyramidLevel:    PyramidArchitecture,
		EnforcementType: "architecture-statechart",
		TargetFile:      "internal/formal/statechart.go",
		CleanSample:     "andon=false envProd=true prodLock=true mode=supervised",
		BadTokenHint:    "andon=true transition=Merged",
		RemediationHint: "make invalid merge transitions unrepresentable in formal statechart and policy engine",
	},
	{
		MistakeClass:    "non-english-artifact",
		Keywords:        []string{"cjk", "non-english", "check-english", "chinese"},
		PyramidLevel:    PyramidStaticTypeLint,
		EnforcementType: "static-lint",
		TargetFile:      "scripts/check-english/main.go",
		CleanSample:     "english_only=true",
		BadTokenHint:    "non_english_rune_detected",
		RemediationHint: "fail CI immediately via scripts/check-english when non-English runes appear",
	},
	{
		MistakeClass:    "error-swallowing",
		Keywords:        []string{"swallow", "ignored error", "unchecked error", "errcheck", "silent fallback", "_ = err"},
		PyramidLevel:    PyramidStaticTypeLint,
		EnforcementType: "static-lint",
		TargetFile:      "internal/policy/lint_errcheck_test.go",
		CleanSample:     "if err != nil { return err }",
		BadTokenHint:    "_ = doOperation()",
		RemediationHint: "forbid discarded errors via AST static check naming explicit error return",
	},
	{
		MistakeClass:    "ai-slop-comments",
		Keywords:        []string{"slop", "comment sicko", "eslint-disable", "ts-ignore", "nolint", "narrating comment", "dead shim", "workaround"},
		PyramidLevel:    PyramidStaticTypeLint,
		EnforcementType: "static-lint",
		TargetFile:      "scripts/sloplint/main.go",
		CleanSample:     "clean_diff_no_suppressions",
		BadTokenHint:    "// nolint:errcheck workaround",
		RemediationHint: "reject suppression directives and narrating slop comments in static diff lint",
	},
	{
		MistakeClass:    "type-safety-violation",
		Keywords:        []string{"stringly-typed", "any cast", "type assertion", "untyped", "invalid enum", "type-check"},
		PyramidLevel:    PyramidStaticTypeLint,
		EnforcementType: "type-check",
		TargetFile:      "internal/domain/policy.go",
		CleanSample:     "typed_enum=domain.TrustSupervised",
		BadTokenHint:    "raw_unvalidated_string_cast",
		RemediationHint: "replace raw stringly-typed values with validated domain enum types",
	},
	{
		MistakeClass:    "hook-command-parsing",
		Keywords:        []string{"hook", "shell", "powershell", "pwsh", "xargs", "parser", "parsing", "quoting", "wrapper", "slice bounds"},
		PyramidLevel:    PyramidBehavioralTest,
		EnforcementType: "behavioral-test",
		TargetFile:      "cmd/relman/hook_test.go",
		CleanSample:     "git status",
		BadTokenHint:    "pwsh -i -Command git push --force",
		RemediationHint: "add behavioral table-driven parser test covering shell wrapper and bounds edge cases",
	},
	{
		MistakeClass:    "compliance-gate-bypass",
		Keywords:        []string{"cf_level", "skipped", "neutral", "mergeable_state", "not_approved", "merge gate", "allowdraft"},
		PyramidLevel:    PyramidBehavioralTest,
		EnforcementType: "behavioral-test",
		TargetFile:      "internal/policy/engine_test.go",
		CleanSample:     "cf_conclusion=success review=approved",
		BadTokenHint:    "cf_conclusion=skipped allow_merge=true",
		RemediationHint: "assert policy engine blocks skipped/neutral CF checks and unapproved gates",
	},
	{
		MistakeClass:    "brittle-mock-test",
		Keywords:        []string{"mock", "tautolog", "flaky", "no assertion", "test-only"},
		PyramidLevel:    PyramidBehavioralTest,
		EnforcementType: "behavioral-test",
		TargetFile:      "internal/policy/behavior_test.go",
		CleanSample:     "real_execution_assertion=true",
		BadTokenHint:    "mock_only_tautology=true",
		RemediationHint: "replace brittle mock-only assertions with real end-to-end behavioral assertions",
	},
	{
		MistakeClass:    "prose-judgment-guideline",
		Keywords:        []string{"tone", "wording", "prose", "subjective", "readability"},
		PyramidLevel:    PyramidProseRule,
		EnforcementType: "prose-rule",
		TargetFile:      "AGENT.md",
		CleanSample:     "clear_concise_prose",
		BadTokenHint:    "ambiguous_judgment_note",
		RemediationHint: "keep strictly as minimal human judgment prose rule",
	},
}

type mistakeEvent struct {
	MistakeClass    string
	PyramidLevel    string
	EnforcementType string
	TargetFile      string
	EvidenceText    string
	CleanSample     string
	BadTokenHint    string
	RemediationHint string
}

type mistakeCluster struct {
	Spec     mistakeRuleSpec
	Count    int
	Examples []string
	Files    []string
}

var stopWords = map[string]bool{
	"the": true, "a": true, "an": true, "and": true, "or": true, "of": true,
	"to": true, "in": true, "on": true, "for": true, "with": true, "by": true,
	"from": true, "at": true, "as": true, "is": true, "was": true, "are": true,
	"be": true, "this": true, "that": true, "it": true, "into": true, "when": true,
	"after": true, "before": true, "all": true, "fix": true, "harden": true,
	"remediate": true, "ensure": true, "check": true,
}

// MineMistakeClasses scans historical decision logs and source review findings, clusters recurring
// mistake classes (>= 2 occurrences), recommends the highest sustainable Poteto Pyramid level,
// and emits structural enforcement rows with parseable Go check scaffolds.
func MineMistakeClasses(decisions []domain.DecisionRow, findings []domain.ReviewFinding) []domain.RuleEnforcementRow {
	clusters := make(map[string]*mistakeCluster)

	addEvent := func(ev mistakeEvent) {
		cl, ok := clusters[ev.MistakeClass]
		if !ok {
			cl = &mistakeCluster{
				Spec: mistakeRuleSpec{
					MistakeClass:    ev.MistakeClass,
					PyramidLevel:    ev.PyramidLevel,
					EnforcementType: ev.EnforcementType,
					TargetFile:      ev.TargetFile,
					CleanSample:     ev.CleanSample,
					BadTokenHint:    ev.BadTokenHint,
					RemediationHint: ev.RemediationHint,
				},
			}
			clusters[ev.MistakeClass] = cl
		}
		cl.Count++
		if PyramidRank(ev.PyramidLevel) < PyramidRank(cl.Spec.PyramidLevel) {
			cl.Spec.PyramidLevel = ev.PyramidLevel
			cl.Spec.EnforcementType = ev.EnforcementType
		}
		if text := strings.TrimSpace(ev.EvidenceText); text != "" && len(cl.Examples) < 5 {
			cl.Examples = append(cl.Examples, text)
		}
		if f := strings.TrimSpace(ev.TargetFile); f != "" && !slices.Contains(cl.Files, f) {
			cl.Files = append(cl.Files, f)
		}
	}

	for _, row := range decisions {
		if !isMistakeDecision(row) {
			continue
		}
		combined := strings.TrimSpace(strings.Join([]string{row.Phase, row.Decision, row.Why, row.Result}, " "))
		ev := classifyMistake(combined, "", row.Evidence)
		ev.EvidenceText = strings.TrimSpace(row.Decision)
		if ev.EvidenceText == "" {
			ev.EvidenceText = strings.TrimSpace(row.Why)
		}
		addEvent(ev)
	}

	for _, f := range findings {
		combined := strings.TrimSpace(strings.Join([]string{f.Axis, string(f.Layer), f.Summary, f.Evidence}, " "))
		ev := classifyMistake(combined, f.Axis, f.File)
		ev.EvidenceText = strings.TrimSpace(f.Summary)
		if ev.EvidenceText == "" {
			ev.EvidenceText = strings.TrimSpace(f.Evidence)
		}
		addEvent(ev)
	}

	rows := make([]domain.RuleEnforcementRow, 0, len(clusters))
	for _, cl := range clusters {
		if cl.Count < 2 {
			continue
		}
		targetFile := cl.Spec.TargetFile
		if targetFile == "" && len(cl.Files) > 0 {
			targetFile = suggestTestFile(cl.Files[0])
		}
		status := RuleStatusEnforced
		generated := ""
		if cl.Spec.PyramidLevel == PyramidProseRule {
			status = RuleStatusActive
		} else {
			generated = generateGoCheckScaffold(cl)
		}

		rows = append(rows, domain.RuleEnforcementRow{
			MistakeClass:    cl.Spec.MistakeClass,
			Occurrences:     cl.Count,
			PyramidLevel:    cl.Spec.PyramidLevel,
			EnforcementType: cl.Spec.EnforcementType,
			TargetFile:      targetFile,
			Status:          status,
			GeneratedCheck:  generated,
		})
	}

	sortEnforcementRows(rows)
	return rows
}

// ReconcileEnforcementTable updates an existing rule-to-enforcement table with newly mined
// structural checks and marks prose rules "deletable" once structural checks enforce them.
func ReconcileEnforcementTable(existing []domain.RuleEnforcementRow, mined []domain.RuleEnforcementRow) []domain.RuleEnforcementRow {
	structuralByClass := make(map[string]domain.RuleEnforcementRow)
	proseByClass := make(map[string]domain.RuleEnforcementRow)

	ingestRow := func(row domain.RuleEnforcementRow) {
		cls := strings.TrimSpace(row.MistakeClass)
		if cls == "" {
			return
		}
		if row.PyramidLevel == PyramidProseRule {
			prev, ok := proseByClass[cls]
			if !ok || row.Occurrences > prev.Occurrences {
				proseByClass[cls] = row
			}
			return
		}
		prev, ok := structuralByClass[cls]
		if !ok {
			if row.Status == "" {
				row.Status = RuleStatusEnforced
			}
			structuralByClass[cls] = row
			return
		}
		merged := prev
		if row.Occurrences > merged.Occurrences {
			merged.Occurrences = row.Occurrences
		}
		if PyramidRank(row.PyramidLevel) < PyramidRank(merged.PyramidLevel) {
			merged.PyramidLevel = row.PyramidLevel
			merged.EnforcementType = row.EnforcementType
			if row.TargetFile != "" {
				merged.TargetFile = row.TargetFile
			}
		}
		if row.GeneratedCheck != "" {
			merged.GeneratedCheck = row.GeneratedCheck
		}
		if merged.Status == "" || merged.Status == RuleStatusActive {
			merged.Status = RuleStatusEnforced
		}
		structuralByClass[cls] = merged
	}

	for _, r := range existing {
		ingestRow(r)
	}
	for _, r := range mined {
		ingestRow(r)
	}

	out := make([]domain.RuleEnforcementRow, 0, len(structuralByClass)+len(proseByClass))
	for _, sr := range structuralByClass {
		out = append(out, sr)
	}
	for cls, pr := range proseByClass {
		if sr, enforced := structuralByClass[cls]; enforced {
			pr.Status = RuleStatusDeletable
			if sr.Occurrences > pr.Occurrences {
				pr.Occurrences = sr.Occurrences
			}
		} else if pr.Status == "" {
			pr.Status = RuleStatusActive
		}
		out = append(out, pr)
	}

	sortEnforcementRows(out)
	return out
}

// Correct runs the full /correct pipeline: mines recurring mistake classes from decisions and
// review findings, reconciles them against the rule-to-enforcement table, and marks superseded
// prose rules as "deletable".
func Correct(decisions []domain.DecisionRow, findings []domain.ReviewFinding, existing []domain.RuleEnforcementRow) []domain.RuleEnforcementRow {
	mined := MineMistakeClasses(decisions, findings)
	return ReconcileEnforcementTable(existing, mined)
}

// DeletableProseRules returns the subset of enforcement rows marked "deletable" after structural
// checks enforce their mistake class.
func DeletableProseRules(table []domain.RuleEnforcementRow) []domain.RuleEnforcementRow {
	var out []domain.RuleEnforcementRow
	for _, r := range table {
		if r.Status == RuleStatusDeletable {
			out = append(out, r)
		}
	}
	return out
}

// LessonKind identifies whether a review lesson captures a missed bug or a false positive.
type LessonKind string

const (
	LessonMissedBug     LessonKind = "missed_bug"
	LessonFalsePositive LessonKind = "false_positive"
)

// ReviewLesson captures a real escaped bug or false-positive incident fed back into /correct.
type ReviewLesson struct {
	ID          string     `json:"id,omitempty"`
	Kind        LessonKind `json:"kind"`
	Language    string     `json:"language,omitempty"`
	File        string     `json:"file,omitempty"`
	Layer       string     `json:"layer,omitempty"`
	Pattern     string     `json:"pattern,omitempty"`
	Summary     string     `json:"summary"`
	Evidence    string     `json:"evidence,omitempty"`
	Occurrences int        `json:"occurrences,omitempty"`
}

// EvolutionSuggestion pairs a Poteto Pyramid classification with a review_bench skeleton and Stage 2 RiskLens rule.
type EvolutionSuggestion struct {
	MistakeClass          string `json:"mistakeClass"`
	Kind                  string `json:"kind"`
	PyramidLevel          string `json:"pyramidLevel"`
	SuggestedRiskSurface  string `json:"suggestedRiskSurface,omitempty"`
	ChecklistRule         string `json:"checklistRule"`
	BenchmarkSubdir       string `json:"benchmarkSubdir"`
	BenchmarkManifestJSON string `json:"benchmarkManifestJson"`
}

// CorrectOutput bundles mined enforcement rows, deletable prose rules, and review_bench / RiskLens suggestions.
type CorrectOutput struct {
	EnforcementRows []domain.RuleEnforcementRow `json:"enforcementRows"`
	DeletableProse  []domain.RuleEnforcementRow `json:"deletableProse"`
	Suggestions     []EvolutionSuggestion       `json:"suggestions,omitempty"`
}

// AnalyzeLessons converts false-positive and missed-bug lessons into review_bench manifests and RiskLens checklist suggestions.
func AnalyzeLessons(lessons []ReviewLesson) []EvolutionSuggestion {
	if len(lessons) == 0 {
		return nil
	}
	out := make([]EvolutionSuggestion, 0, len(lessons))
	for idx, l := range lessons {
		out = append(out, buildLessonSuggestion(idx+1, l))
	}
	return out
}

// BuildCorrectOutput executes /correct and enriches enforcement rows with review_bench and RiskLens suggestions.
func BuildCorrectOutput(
	decisions []domain.DecisionRow,
	findings []domain.ReviewFinding,
	existing []domain.RuleEnforcementRow,
	lessons []ReviewLesson,
) CorrectOutput {
	table := Correct(decisions, findings, existing)
	deletable := DeletableProseRules(table)
	effectiveLessons := lessons
	if len(effectiveLessons) == 0 {
		effectiveLessons = deriveLessonsFromRows(table)
	}
	return CorrectOutput{
		EnforcementRows: table,
		DeletableProse:  deletable,
		Suggestions:     AnalyzeLessons(effectiveLessons),
	}
}

func deriveLessonsFromRows(rows []domain.RuleEnforcementRow) []ReviewLesson {
	var out []ReviewLesson
	for _, r := range rows {
		if r.Status == RuleStatusDeletable {
			continue
		}
		out = append(out, ReviewLesson{
			ID:          r.MistakeClass,
			Kind:        LessonMissedBug,
			File:        r.TargetFile,
			Summary:     fmt.Sprintf("Prevent recurring %s violation", r.MistakeClass),
			Pattern:     r.MistakeClass,
			Occurrences: r.Occurrences,
		})
	}
	return out
}

func buildLessonSuggestion(seq int, l ReviewLesson) EvolutionSuggestion {
	combined := strings.TrimSpace(strings.Join([]string{l.Summary, l.Evidence, l.Pattern, l.File}, " "))
	ev := classifyMistake(combined, "", l.File)
	surface := inferRiskSurfaceFromText(combined, l.File)

	lang := strings.TrimSpace(l.Language)
	if lang == "" {
		lang = inferLanguageFromPath(l.File)
	}
	pattern := strings.TrimSpace(l.Pattern)
	if pattern == "" {
		pattern = ev.MistakeClass
	}

	slug := sanitizeSlug(l.ID)
	if strings.TrimSpace(l.ID) == "" {
		slug = fmt.Sprintf("%02d-%s", seq, ev.MistakeClass)
	}

	kind := "real_bug"
	subdir := "real_bugs/" + slug
	if l.Kind == LessonFalsePositive {
		kind = "fp_trap"
		subdir = "fp_traps/" + slug
	}

	expectedLayers := resolveLessonExpectedLayers(l, surface)
	mode := "deterministic"
	if l.Kind != LessonFalsePositive && slices.Contains(expectedLayers, "interrogate") {
		mode = "semantic"
	}

	manifest := ReviewBenchCaseManifest{
		ID:             slug,
		Kind:           kind,
		Mode:           mode,
		Language:       lang,
		InputType:      "diff",
		DiffFile:       "diff.patch",
		ExpectedLayers: expectedLayers,
		ExpectedMax:    0,
		Description:    strings.TrimSpace(l.Summary),
	}
	if kind == "fp_trap" {
		manifest.MustNotFlag = []string{pattern}
	} else {
		manifest.MustFlag = []string{pattern}
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	manifestJSON := ""
	if err == nil {
		manifestJSON = string(manifestBytes) + "\n"
	}

	checklist := fmt.Sprintf("Add deterministic/semantic guard for %s (%s): %s", ev.MistakeClass, ev.PyramidLevel, strings.TrimSpace(l.Summary))
	if l.Kind == LessonFalsePositive {
		checklist = fmt.Sprintf("Refine lexical/exclusion rule so benign %q patterns do not false-positive.", pattern)
	} else if surface != "" {
		checklist = fmt.Sprintf("Add to RiskLens(%s) checklist: verify %s.", surface, strings.TrimSpace(l.Summary))
	}

	return EvolutionSuggestion{
		MistakeClass:          ev.MistakeClass,
		Kind:                  kind,
		PyramidLevel:          ev.PyramidLevel,
		SuggestedRiskSurface:  surface,
		ChecklistRule:         checklist,
		BenchmarkSubdir:       subdir,
		BenchmarkManifestJSON: manifestJSON,
	}
}

func resolveLessonExpectedLayers(l ReviewLesson, surface string) []string {
	if trimmed := strings.TrimSpace(l.Layer); trimmed != "" {
		return []string{trimmed}
	}
	if l.Kind == LessonFalsePositive {
		return []string{"deslop", "comment-sicko"}
	}
	if surface == "auth" || surface == "persistence" || surface == "concurrency" || surface == "api-contract" {
		return []string{"interrogate"}
	}
	return []string{"deslop"}
}

func inferRiskSurfaceFromText(text, filePath string) string {
	lower := strings.ToLower(text + " " + filePath)
	switch {
	case containsAnySubstring(lower, "auth", "middleware", "rbac", "jwt", "oauth", "idor", "permission", "login", "session", "csrf", "cors"):
		return "auth"
	case containsAnySubstring(lower, "sql", "query", "migration", "transaction", "rollback", "database", "sqlite", "postgres", "orm"):
		return "persistence"
	case containsAnySubstring(lower, "race", "concurrent", "mutex", "goroutine", "async", "deadlock", "atomic", "channel"):
		return "concurrency"
	case containsAnySubstring(lower, "signature", "contract", "caller", "schema", "openapi", "breaking", "endpoint", "route"):
		return "api-contract"
	case containsAnySubstring(lower, "iac", "terraform", "helm", "k8s", "kubernetes", "cf_level", "iam", "privileged", "tls"):
		return "iac-security"
	default:
		return ""
	}
}

func containsAnySubstring(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func inferLanguageFromPath(path string) string {
	lower := strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.HasSuffix(lower, ".py"):
		return "python"
	case strings.HasSuffix(lower, ".ts"), strings.HasSuffix(lower, ".tsx"), strings.HasSuffix(lower, ".js"), strings.HasSuffix(lower, ".jsx"):
		return "typescript"
	default:
		return "go"
	}
}

// PyramidRank returns the numeric Poteto Pyramid priority (1 = highest structural leverage, 4 = prose).
func PyramidRank(level string) int {
	switch strings.TrimSpace(level) {
	case PyramidArchitecture:
		return 1
	case PyramidStaticTypeLint:
		return 2
	case PyramidBehavioralTest:
		return 3
	case PyramidProseRule:
		return 4
	default:
		return 5
	}
}

func isMistakeDecision(row domain.DecisionRow) bool {
	res := strings.ToLower(row.Result)
	phase := strings.ToLower(row.Phase)
	text := strings.ToLower(row.Decision + " " + row.Why)

	negativeResults := []string{"fail", "revert", "block", "error", "violation", "remediate", "broken", "fix", "harden", "rebuilt"}
	for _, tok := range negativeResults {
		if strings.Contains(res, tok) {
			return true
		}
	}
	defectPhases := []string{"fix", "revert", "review", "incident", "correct", "triage", "finding", "bug", "harden"}
	for _, tok := range defectPhases {
		if strings.Contains(phase, tok) {
			return true
		}
	}
	defectSignals := []string{
		"remediate", "finding", "harden", "revert", "bug", "violation",
		"bypass", "leak", "panic", "swallow", "unsafe", "race", "failing",
	}
	for _, tok := range defectSignals {
		if strings.Contains(text, tok) {
			return true
		}
	}
	return strings.TrimSpace(row.Result) == "" && strings.TrimSpace(row.Decision) != ""
}

func containsKeyword(lower, kw string, exactEnd bool) bool {
	if kw == "" {
		return false
	}
	isAlnum := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	offset := 0
	for {
		idx := strings.Index(lower[offset:], kw)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(kw)
		startOK := pos == 0 || !isAlnum(kw[0]) || !isAlnum(lower[pos-1])
		endOK := !exactEnd || end == len(lower) || !isAlnum(kw[len(kw)-1]) || !isAlnum(lower[end])
		if startOK && endOK {
			return true
		}
		offset = pos + 1
	}
}

func classifyMistake(text, axis, fileHint string) mistakeEvent {
	lower := strings.ToLower(text)

	bestScore := 0
	var bestSpec mistakeRuleSpec
	for _, spec := range canonicalMistakeSpecs {
		hits := 0
		lenSum := 0
		for _, kw := range spec.Keywords {
			if containsKeyword(lower, kw, len(kw) <= 4) {
				hits++
				lenSum += len(kw)
			}
		}
		if hits > 0 {
			score := hits*100 + lenSum
			if score > bestScore {
				bestScore = score
				bestSpec = spec
			}
		}
	}
	if bestScore > 0 {
		return mistakeEvent{
			MistakeClass:    bestSpec.MistakeClass,
			PyramidLevel:    bestSpec.PyramidLevel,
			EnforcementType: bestSpec.EnforcementType,
			TargetFile:      bestSpec.TargetFile,
			CleanSample:     bestSpec.CleanSample,
			BadTokenHint:    bestSpec.BadTokenHint,
			RemediationHint: bestSpec.RemediationHint,
		}
	}

	slug := buildFallbackSlug(axis, lower)
	level, enfType := inferPyramidLevel(lower)
	targetFile := suggestTestFile(fileHint)
	if level == PyramidProseRule && targetFile == "" {
		targetFile = "AGENT.md"
	}

	return mistakeEvent{
		MistakeClass:    slug,
		PyramidLevel:    level,
		EnforcementType: enfType,
		TargetFile:      targetFile,
		CleanSample:     "clean_verified_input",
		BadTokenHint:    slug + "_past_mistake",
		RemediationHint: "enforce structural check for " + slug,
	}
}

func inferPyramidLevel(lower string) (string, string) {
	archKeywords := []string{
		"architecture", "isolation", "ownership", "package boundary",
		"permission boundary", "trust boundary", "concurrent", "data race",
		"mutex", "privilege", "single owner", "single source of truth",
	}
	for _, kw := range archKeywords {
		if containsKeyword(lower, kw, true) {
			return PyramidArchitecture, "architecture-boundary"
		}
	}
	lintKeywords := []string{"lint", "ast", "type", "types", "static", "syntax", "import", "unused", "nil", "error"}
	for _, kw := range lintKeywords {
		if containsKeyword(lower, kw, true) {
			return PyramidStaticTypeLint, "static-lint"
		}
	}
	proseKeywords := []string{"subjective", "style", "tone", "prose", "judgment", "wording"}
	for _, kw := range proseKeywords {
		if containsKeyword(lower, kw, true) {
			return PyramidProseRule, "prose-rule"
		}
	}
	return PyramidBehavioralTest, "behavioral-test"
}

func buildFallbackSlug(axis, lower string) string {
	if a := strings.TrimSpace(strings.ToLower(axis)); a != "" {
		return sanitizeSlug(a)
	}
	rawTokens := strings.FieldsFunc(lower, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	var kept []string
	for _, tok := range rawTokens {
		if len(tok) < 3 || stopWords[tok] {
			continue
		}
		if !slices.Contains(kept, tok) {
			kept = append(kept, tok)
		}
		if len(kept) == 3 {
			break
		}
	}
	if len(kept) == 0 {
		return "recurring-defect"
	}
	return strings.Join(kept, "-")
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "recurring-defect"
	}
	return res
}

func suggestTestFile(sourceFile string) string {
	f := strings.TrimSpace(sourceFile)
	if f == "" {
		return "internal/evolve/generated_checks_test.go"
	}
	if strings.HasSuffix(f, "_test.go") {
		return f
	}
	if strings.HasSuffix(f, ".go") {
		return strings.TrimSuffix(f, ".go") + "_test.go"
	}
	return f + "_test.go"
}

func sortEnforcementRows(rows []domain.RuleEnforcementRow) {
	slices.SortFunc(rows, func(a, b domain.RuleEnforcementRow) int {
		if ra, rb := PyramidRank(a.PyramidLevel), PyramidRank(b.PyramidLevel); ra != rb {
			return ra - rb
		}
		if a.Occurrences != b.Occurrences {
			return b.Occurrences - a.Occurrences
		}
		return strings.Compare(a.MistakeClass, b.MistakeClass)
	})
}

func generateGoCheckScaffold(cl *mistakeCluster) string {
	fnSuffix := toExportedCamel(cl.Spec.MistakeClass)
	pastEvidence := cl.Spec.BadTokenHint
	if len(cl.Examples) > 0 && strings.TrimSpace(cl.Examples[0]) != "" {
		pastEvidence = cl.Examples[0]
	}

	var b strings.Builder
	b.WriteString("package evolve_checks\n\n")
	b.WriteString("import (\n")
	b.WriteString("\t\"errors\"\n")
	b.WriteString("\t\"strings\"\n")
	b.WriteString("\t\"testing\"\n")
	b.WriteString(")\n\n")
	b.WriteString(fmt.Sprintf("// MistakeClass: %s (%d occurrences)\n", cl.Spec.MistakeClass, cl.Count))
	b.WriteString(fmt.Sprintf("// PyramidLevel: %s (%s)\n", cl.Spec.PyramidLevel, cl.Spec.EnforcementType))
	b.WriteString(fmt.Sprintf("// Remediation: %s\n", cl.Spec.RemediationHint))
	b.WriteString(fmt.Sprintf("func check%s(sample string) error {\n", fnSuffix))
	b.WriteString(fmt.Sprintf("\tbadPattern := %s\n", strconv.Quote(cl.Spec.BadTokenHint)))
	b.WriteString(fmt.Sprintf("\tpastEvidence := %s\n", strconv.Quote(pastEvidence)))
	b.WriteString("\tif strings.Contains(sample, badPattern) || sample == pastEvidence {\n")
	b.WriteString(fmt.Sprintf("\t\treturn errors.New(%s)\n", strconv.Quote("structural check failed: "+cl.Spec.MistakeClass+" violated ("+cl.Spec.RemediationHint+")")))
	b.WriteString("\t}\n")
	b.WriteString("\treturn nil\n")
	b.WriteString("}\n\n")
	b.WriteString(fmt.Sprintf("func TestPrevent%s(t *testing.T) {\n", fnSuffix))
	b.WriteString(fmt.Sprintf("\tpastMistake := %s\n", strconv.Quote(pastEvidence)))
	b.WriteString("\tif err := check" + fnSuffix + "(pastMistake); err == nil {\n")
	b.WriteString("\t\tt.Fatalf(\"expected structural check to fail against past mistake %q\", pastMistake)\n")
	b.WriteString("\t}\n\n")
	b.WriteString(fmt.Sprintf("\tcleanInput := %s\n", strconv.Quote(cl.Spec.CleanSample)))
	b.WriteString("\tif err := check" + fnSuffix + "(cleanInput); err != nil {\n")
	b.WriteString("\t\tt.Fatalf(\"clean input failed structural check: %v\", err)\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

func toExportedCamel(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(parts) == 0 {
		return "RecurringMistake"
	}
	var b strings.Builder
	for _, p := range parts {
		runes := []rune(p)
		if len(runes) == 0 {
			continue
		}
		if unicode.IsDigit(runes[0]) && b.Len() == 0 {
			b.WriteString("Rule")
		}
		b.WriteRune(unicode.ToUpper(runes[0]))
		for _, r := range runes[1:] {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	if b.Len() == 0 {
		return "RecurringMistake"
	}
	return b.String()
}

// MatchingRepoProseRules synthesizes baseline active prose enforcement rows matching mined mistake classes.
func MatchingRepoProseRules(mined []domain.RuleEnforcementRow) []domain.RuleEnforcementRow {
	catalog := map[string]string{
		"sod-self-approval":          "plugins/antigravity/rules/AGENTS.md",
		"unchecked-state-transition": "plugins/antigravity/rules/AGENTS.md",
		"compliance-gate-bypass":     "plugins/antigravity/rules/AGENTS.md",
		"auth-header-leak":           "plugins/antigravity/rules/AGENTS.md",
		"non-english-artifact":       "AGENT.md",
		"hook-command-parsing":       "plugins/antigravity/rules/AGENTS.md",
	}
	var out []domain.RuleEnforcementRow
	for _, row := range mined {
		if target, ok := catalog[row.MistakeClass]; ok {
			out = append(out, domain.RuleEnforcementRow{
				MistakeClass:    row.MistakeClass,
				Occurrences:     row.Occurrences,
				PyramidLevel:    PyramidProseRule,
				EnforcementType: "prose-rule",
				TargetFile:      target,
				Status:          RuleStatusActive,
			})
		}
	}
	return out
}
