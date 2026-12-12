package review

import (
	"fmt"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestBuiltInRiskLensesCoverageAndConstraints(t *testing.T) {
	catalog := BuiltInRiskLenses()
	expected := []RiskSurface{
		SurfaceAuth,
		SurfacePersistence,
		SurfaceConcurrency,
		SurfaceAPIContract,
		SurfaceIaCSecurity,
	}
	if len(catalog) != len(expected) {
		t.Fatalf("BuiltInRiskLenses count = %d, want %d", len(catalog), len(expected))
	}
	for _, surface := range expected {
		lens, ok := catalog[surface]
		if !ok {
			t.Fatalf("missing built-in lens for surface %q", surface)
		}
		if lens.Title == "" || len(lens.Checklist) == 0 || len(lens.Checklist) > 6 {
			t.Fatalf("invalid lens definition for %q: %+v", surface, lens)
		}
	}
}

func TestRenderPromptContextAdditiveProperty(t *testing.T) {
	baseRubric := BaseSemanticRubric()
	if len(baseRubric) == 0 {
		t.Fatal("BaseSemanticRubric returned empty slice")
	}

	packNoSurface := ChangeContextPack{
		Diffs: []FileDiff{
			{
				Path:       "pkg/util.go",
				AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 5, Content: "return v + 1"}},
			},
		},
		FileLineBounds: map[string]int{"pkg/util.go": 20},
	}
	rZero := RenderPromptContext(packNoSurface, "PR #1", "increment helper", 32768)
	for _, item := range baseRubric {
		if !strings.Contains(rZero.SystemPrompt, item) {
			t.Fatalf("zero-surface prompt missing base rubric item %q", item)
		}
	}
	if strings.Contains(rZero.SystemPrompt, "Additive Risk Lenses:") {
		t.Fatalf("zero-surface prompt unexpectedly included additive lens header")
	}

	packOne := packNoSurface
	packOne.RiskSurfaces = []RiskSurface{SurfaceAuth}
	rOne := RenderPromptContext(packOne, "PR #2", "add admin route", 32768)
	for _, item := range baseRubric {
		if !strings.Contains(rOne.SystemPrompt, item) {
			t.Fatalf("auth-surface prompt dropped base rubric item %q", item)
		}
	}
	baseIdx := strings.Index(rOne.SystemPrompt, "Base Semantic Rubric")
	lensIdx := strings.Index(rOne.SystemPrompt, "Authentication & Authorization Lens")
	if baseIdx < 0 || lensIdx <= baseIdx {
		t.Fatalf("expected additive auth lens appended after base rubric (baseIdx=%d, lensIdx=%d)", baseIdx, lensIdx)
	}

	packAll := packNoSurface
	packAll.RiskSurfaces = []RiskSurface{
		SurfaceIaCSecurity,
		SurfaceAuth,
		SurfaceAuth,
		SurfaceConcurrency,
		SurfacePersistence,
		SurfaceAPIContract,
	}
	rAll := RenderPromptContext(packAll, "PR #3", "full stack", 32768)
	for _, item := range baseRubric {
		if !strings.Contains(rAll.SystemPrompt, item) {
			t.Fatalf("all-surface prompt dropped base rubric item %q", item)
		}
	}
	if strings.Count(rAll.SystemPrompt, "Authentication & Authorization Lens") != 1 {
		t.Fatalf("duplicate surface was not deduplicated cleanly")
	}
	for _, lens := range BuiltInRiskLenses() {
		if !strings.Contains(rAll.SystemPrompt, lens.Title) {
			t.Fatalf("missing lens title %q in all-surface prompt", lens.Title)
		}
	}
}

func TestRenderPromptContextByteBudgetAndPriorityOrder(t *testing.T) {
	largeBody := strings.Repeat("func step(x int) int { return x + 1 }\n", 1800)
	var largeDiffLines []DiffLine
	for i := 1; i <= 120; i++ {
		largeDiffLines = append(largeDiffLines, DiffLine{
			Kind:    DiffAdded,
			LineNum: i,
			Content: fmt.Sprintf("val%d := compute(%d, %q)", i, i, strings.Repeat("a", 80)),
		})
	}

	var largeSymbols []SymbolContext
	for i := 0; i < 60; i++ {
		largeSymbols = append(largeSymbols, SymbolContext{
			Name:       fmt.Sprintf("HandleOp%d", i),
			File:       "pkg/service.go",
			StartLine:  10 + i*10,
			EndLine:    18 + i*10,
			Definition: fmt.Sprintf("func HandleOp%d() {\n%s\n}", i, largeBody[:1800]),
			Callers: []CallerRef{
				{
					File:    "pkg/router.go",
					Line:    20 + i,
					Symbol:  fmt.Sprintf("HandleOp%d", i),
					Snippet: fmt.Sprintf("router.HandleOp%d(ctx, req) // caller-%s", i, strings.Repeat("c", 120)),
				},
			},
			RelatedTests:  []string{fmt.Sprintf("pkg/service_%d_test.go", i)},
			BreakingDelta: fmt.Sprintf("changed arity on HandleOp%d", i),
		})
	}

	var detFindings []domain.ReviewFinding
	for i := 0; i < 120; i++ {
		detFindings = append(detFindings, domain.ReviewFinding{
			ID:       fmt.Sprintf("DESLOP-%03d", i+1),
			Layer:    domain.LayerDeslop,
			Severity: "medium",
			File:     "pkg/service.go",
			Line:     i + 1,
			Summary:  fmt.Sprintf("ignored error %d %s", i, strings.Repeat("x", 100)),
		})
	}

	pack := ChangeContextPack{
		Diffs: []FileDiff{
			{
				Path:       "pkg/service.go",
				AddedLines: largeDiffLines,
				AllLines:   largeDiffLines,
			},
		},
		FileLineBounds:        map[string]int{"pkg/service.go": 1500},
		Symbols:               largeSymbols,
		RiskSurfaces:          []RiskSurface{SurfaceAuth, SurfaceAPIContract},
		DeterministicFindings: detFindings,
		PromptBudgetBytes:     32768,
	}

	rendered32K := RenderPromptContext(pack, "PR #99", "service refactor", 32768)
	if len(rendered32K.UserPrompt) > 32768 {
		t.Fatalf("32 KiB budget exceeded: len=%d", len(rendered32K.UserPrompt))
	}
	if rendered32K.ByteLen != len(rendered32K.UserPrompt) {
		t.Fatalf("ByteLen mismatch: got %d want %d", rendered32K.ByteLen, len(rendered32K.UserPrompt))
	}
	if !rendered32K.Truncated {
		t.Fatalf("expected Truncated=true for >200 KiB synthetic context")
	}
	if !hasStringInSlice(rendered32K.IncludedSections, "diff_hunks") {
		t.Fatalf("expected diff_hunks in included sections, got %v", rendered32K.IncludedSections)
	}
	if !hasStringInSlice(rendered32K.IncludedSections, "symbol_definitions") {
		t.Fatalf("expected symbol_definitions to fit before lower-priority sections, got %v", rendered32K.IncludedSections)
	}
	if hasStringInSlice(rendered32K.IncludedSections, "deterministic_digest") {
		t.Fatalf("expected low-priority deterministic_digest to be dropped first, got %v", rendered32K.IncludedSections)
	}

	smallRendered := RenderPromptContext(pack, "PR #99", "tiny budget", 2048)
	if len(smallRendered.UserPrompt) > 2048 || !smallRendered.Truncated {
		t.Fatalf("2048 budget violated: len=%d truncated=%v", len(smallRendered.UserPrompt), smallRendered.Truncated)
	}
}

func hasStringInSlice(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
