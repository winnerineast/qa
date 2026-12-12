package review

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// RiskLens defines an additive semantic checklist tied to a code risk domain.
type RiskLens struct {
	Surface       RiskSurface `json:"surface"`
	Title         string      `json:"title"`
	Checklist     []string    `json:"checklist"`
	PromotionNote string      `json:"promotionNote,omitempty"`
}

// RenderedPrompt holds the budgeted system and user prompt components for Stage 2 interrogation.
type RenderedPrompt struct {
	SystemPrompt     string   `json:"systemPrompt"`
	UserPrompt       string   `json:"userPrompt"`
	Truncated        bool     `json:"truncated"`
	IncludedSections []string `json:"includedSections,omitempty"`
	ByteLen          int      `json:"byteLen"`
}

// BaseSemanticRubric returns the baseline semantic checklist always applied regardless of risk surface tags.
func BaseSemanticRubric() []string {
	return []string{
		"Check boundary conditions, off-by-one indexing, and control-flow edge cases on modified code paths.",
		"Verify nil, empty, and zero-value handling before dereferencing pointers, slices, maps, or decoded payloads.",
		"Check that errors, failed validations, and context cancellations propagate rather than being swallowed or defaulted silently.",
		"Check resource lifecycles (files, HTTP bodies, transactions, locks, goroutines) for leaks or missing timeouts.",
		"Compare changed behavior against surrounding handlers, callers, and stated intent to catch broken invariants.",
	}
}

// BuiltInRiskLenses returns the catalog of additive semantic risk lenses keyed by RiskSurface.
func BuiltInRiskLenses() map[RiskSurface]RiskLens {
	return map[RiskSurface]RiskLens{
		SurfaceAuth: {
			Surface: SurfaceAuth,
			Title:   "Authentication & Authorization Lens",
			Checklist: []string{
				"Verify privileged, admin, or mutating routes attach authentication and role/ownership middleware consistently with sibling routes.",
				"Check for tenant, user, or resource IDOR gaps where caller identity is not bound to fetched records.",
				"Inspect session, JWT, OAuth, CSRF, and CORS checks for bypass paths or fail-open defaults.",
				"Verify privilege escalation is blocked across role transitions and API boundaries.",
			},
			PromotionNote: "Add deterministic route-middleware or AST policy check once pattern recurs cleanly.",
		},
		SurfacePersistence: {
			Surface: SurfacePersistence,
			Title:   "Persistence & Query Safety Lens",
			Checklist: []string{
				"Check SQL and datastore queries for string concatenation, unparameterized interpolation, or injection sinks.",
				"Verify multi-step writes wrap mutations in explicit transactions with rollback on error.",
				"Inspect migrations and schema changes for destructive drops, unsafe locks, or unindexed scans.",
				"Check query bounds, pagination limits, and N+1 loops inside request paths.",
			},
			PromotionNote: "Promote unsafe query patterns to AST/linter rules or database invariant checks.",
		},
		SurfaceConcurrency: {
			Surface: SurfaceConcurrency,
			Title:   "Concurrency & Cancellation Lens",
			Checklist: []string{
				"Check shared mutable state across goroutines, async workers, or threads for missing mutex or atomic synchronization.",
				"Verify mutexes and leases release on early return and panic/error paths.",
				"Check spawned goroutines, channels, and background workers for leak paths or missing context cancellation.",
				"Verify retries and asynchronous handlers guard idempotency and timeout budgets.",
			},
			PromotionNote: "Model state transitions in TLA+/formal statechart or go test -race regression.",
		},
		SurfaceAPIContract: {
			Surface: SurfaceAPIContract,
			Title:   "API & Caller Contract Lens",
			Checklist: []string{
				"Verify changed function signatures, struct tags, status codes, or response schemas keep all callers in CallerRef slices compatible.",
				"Check for silent default value changes or swapped parameter positions across callers.",
				"Verify validation and HTTP/RPC error contracts match caller expectations.",
			},
			PromotionNote: "Promote breaking caller contracts to Blast Radius AST rules or contract tests.",
		},
		SurfaceIaCSecurity: {
			Surface: SurfaceIaCSecurity,
			Title:   "Infrastructure & Pipeline Security Lens",
			Checklist: []string{
				"Check IAM, RBAC, and network policies for wildcard permissions, 0.0.0.0/0 exposure, or privileged container defaults.",
				"Verify TLS verification and credential handling never default to InsecureSkipVerify or hardcoded secrets.",
				"Check CI/CD and SHIP-HATS definitions to confirm CF_LEVEL security gates are never disabled or soft-failed.",
			},
			PromotionNote: "Add policy-as-code / k8s / CI gate rule or formal guard check.",
		},
	}
}

// MatchRiskLenses returns unique built-in lenses matching surfaces in canonical order,
// always preserving additive-only semantics on top of BaseSemanticRubric.
func MatchRiskLenses(surfaces []RiskSurface) []RiskLens {
	if len(surfaces) == 0 {
		return nil
	}
	want := make(map[RiskSurface]bool, len(surfaces))
	for _, s := range surfaces {
		want[s] = true
	}
	catalog := BuiltInRiskLenses()
	order := []RiskSurface{
		SurfaceAuth,
		SurfacePersistence,
		SurfaceConcurrency,
		SurfaceAPIContract,
		SurfaceIaCSecurity,
	}
	matched := make([]RiskLens, 0, len(want))
	for _, surface := range order {
		if want[surface] {
			if lens, ok := catalog[surface]; ok {
				matched = append(matched, lens)
			}
		}
	}
	return matched
}

// RenderPromptContext builds the Stage 2 system prompt (base rubric + additive lenses)
// and priority-ordered user prompt strictly capped at maxBytes.
func RenderPromptContext(pack ChangeContextPack, target, intent string, maxBytes int) RenderedPrompt {
	budget := maxBytes
	if budget <= 0 {
		budget = pack.PromptBudgetBytes
	}
	if budget <= 0 {
		budget = defaultPromptBudgetBytes
	}

	lenses := MatchRiskLenses(pack.RiskSurfaces)
	sysPrompt := renderSystemPromptWithLenses(lenses)
	userPrompt, sections, truncated := renderBudgetedUserPrompt(pack, target, intent, budget)

	return RenderedPrompt{
		SystemPrompt:     sysPrompt,
		UserPrompt:       userPrompt,
		Truncated:        truncated,
		IncludedSections: sections,
		ByteLen:          len(userPrompt),
	}
}

func renderSystemPromptWithLenses(lenses []RiskLens) string {
	var b strings.Builder
	b.WriteString("You are an evidence-gated adversarial code reviewer.\n")
	b.WriteString("Return ONLY JSON matching {\"candidates\":[{\"rootCauseKey\":\"...\",\"severity\":\"high|medium|low\",\"file\":\"...\",\"line\":1,\"summary\":\"...\",\"evidence\":\"...\",\"failurePath\":\"...\",\"citedSymbols\":[\"...\"],\"reproCommand\":\"...\"}]}.\n")
	b.WriteString("Every candidate MUST cite a real file and line within the provided FileLineBounds, list exact identifier names in citedSymbols, and provide either a concrete failurePath tracing trigger->invariant break or a non-shell reproCommand.\n\n")
	b.WriteString("Base Semantic Rubric (always evaluate):\n")
	for i, item := range BaseSemanticRubric() {
		fmt.Fprintf(&b, "%d. %s\n", i+1, item)
	}
	if len(lenses) > 0 {
		b.WriteString("\nAdditive Risk Lenses:\n")
		for _, lens := range lenses {
			fmt.Fprintf(&b, "## %s (%s)\n", lens.Title, lens.Surface)
			for _, item := range lens.Checklist {
				fmt.Fprintf(&b, "- %s\n", item)
			}
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderBudgetedUserPrompt(pack ChangeContextPack, target, intent string, budget int) (string, []string, bool) {
	var b strings.Builder
	var sections []string
	truncated := false

	header := renderPromptHeader(pack, target, intent)
	diffSection := renderDiffHunksSection(pack.Diffs)
	primary := header + diffSection
	if len(primary) <= budget {
		b.WriteString(primary)
		if diffSection != "" {
			sections = append(sections, "diff_hunks")
		}
	} else {
		clipped := clipStringToBytes(primary, budget)
		b.WriteString(clipped)
		if diffSection != "" && len(clipped) > len(header) {
			sections = append(sections, "diff_hunks")
		}
		return b.String(), sections, true
	}

	candidates := []struct {
		tag     string
		content string
	}{
		{tag: "symbol_definitions", content: renderSymbolDefsSection(pack.Symbols)},
		{tag: "callers", content: renderCallersSection(pack.Symbols)},
		{tag: "related_tests", content: renderRelatedTestsSection(pack.Symbols)},
		{tag: "deterministic_digest", content: renderDeterministicDigestSection(pack.DeterministicFindings)},
	}

	for _, sec := range candidates {
		if sec.content == "" {
			continue
		}
		remaining := budget - b.Len()
		if remaining <= 0 {
			truncated = true
			break
		}
		if len(sec.content) <= remaining {
			b.WriteString(sec.content)
			sections = append(sections, sec.tag)
			continue
		}
		truncated = true
		clipped := clipSectionPartial(sec.content, remaining)
		if clipped != "" {
			b.WriteString(clipped)
			sections = append(sections, sec.tag)
		}
		break
	}

	return b.String(), sections, truncated
}

func renderPromptHeader(pack ChangeContextPack, target, intent string) string {
	var b strings.Builder
	if strings.TrimSpace(target) != "" {
		fmt.Fprintf(&b, "Target: %s\n", strings.TrimSpace(target))
	}
	if strings.TrimSpace(intent) != "" {
		fmt.Fprintf(&b, "Intent: %s\n", strings.TrimSpace(intent))
	}
	if len(pack.RiskSurfaces) > 0 {
		names := make([]string, 0, len(pack.RiskSurfaces))
		for _, s := range pack.RiskSurfaces {
			names = append(names, string(s))
		}
		fmt.Fprintf(&b, "Risk Surfaces: %s\n", strings.Join(names, ", "))
	}
	if len(pack.FileLineBounds) > 0 {
		paths := make([]string, 0, len(pack.FileLineBounds))
		for p := range pack.FileLineBounds {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		b.WriteString("FileLineBounds:\n")
		for _, p := range paths {
			fmt.Fprintf(&b, "- %s: 1..%d\n", p, pack.FileLineBounds[p])
		}
	}
	return b.String()
}

func renderDiffHunksSection(diffs []FileDiff) string {
	if len(diffs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nDiff Hunks:\n")
	for _, fd := range diffs {
		fmt.Fprintf(&b, "--- %s\n", fd.Path)
		lines := fd.AllLines
		if len(lines) == 0 {
			lines = fd.AddedLines
		}
		for _, dl := range lines {
			prefix := " "
			if dl.Kind == DiffAdded {
				prefix = "+"
			} else if dl.Kind == DiffRemoved {
				prefix = "-"
			}
			fmt.Fprintf(&b, "%s%d: %s\n", prefix, dl.LineNum, dl.Content)
		}
	}
	return b.String()
}

func renderSymbolDefsSection(symbols []SymbolContext) string {
	var b strings.Builder
	for _, sym := range symbols {
		if strings.TrimSpace(sym.Definition) == "" {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("\nModified Symbol Definitions:\n")
		}
		fmt.Fprintf(&b, "[%s] %s:%d-%d\n%s\n", sym.Name, sym.File, sym.StartLine, sym.EndLine, sym.Definition)
	}
	return b.String()
}

func renderCallersSection(symbols []SymbolContext) string {
	var b strings.Builder
	for _, sym := range symbols {
		if sym.BreakingDelta == "" && len(sym.Callers) == 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("\n1-Hop Callers & Contract Deltas:\n")
		}
		if sym.BreakingDelta != "" {
			fmt.Fprintf(&b, "- %s breaking delta: %s\n", sym.Name, sym.BreakingDelta)
		}
		for _, c := range sym.Callers {
			fmt.Fprintf(&b, "- %s:%d (%s): %s\n", c.File, c.Line, c.Symbol, c.Snippet)
		}
	}
	return b.String()
}

func renderRelatedTestsSection(symbols []SymbolContext) string {
	seen := make(map[string]bool)
	var ordered []string
	for _, sym := range symbols {
		for _, t := range sym.RelatedTests {
			if !seen[t] {
				seen[t] = true
				ordered = append(ordered, t)
			}
		}
	}
	if len(ordered) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nRelated Test Files:\n")
	for _, t := range ordered {
		fmt.Fprintf(&b, "- %s\n", t)
	}
	return b.String()
}

func renderDeterministicDigestSection(findings []domain.ReviewFinding) string {
	if len(findings) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nDeterministic Findings Digest (already reported by Stage 1; avoid duplicate reports):\n")
	for _, f := range findings {
		loc := strings.TrimSpace(f.File)
		if loc != "" && f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		} else if loc == "" {
			loc = "general"
		}
		fmt.Fprintf(&b, "- %s [%s/%s] %s\n", loc, f.Layer, f.Severity, strings.TrimSpace(f.Summary))
	}
	return b.String()
}

func clipSectionPartial(section string, maxBytes int) string {
	if maxBytes <= 32 {
		return ""
	}
	return clipStringToBytes(section, maxBytes)
}

func clipStringToBytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const marker = "\n...[truncated]"
	if maxBytes <= len(marker) {
		end := maxBytes
		for end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		return s[:end]
	}
	cut := maxBytes - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}
