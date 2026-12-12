package review

import (
	"path/filepath"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestAllowListRoundTripAndInvalidEntries(t *testing.T) {
	findings := []domain.ReviewFinding{
		{
			Layer:    domain.LayerStructuredAxis,
			Severity: "medium",
			File:     "internal/app/foo.go",
			Line:     12,
			Summary:  "#3 [standards] deep nesting depth 5",
			Evidence: "if a { if b { ... } }",
		},
		{
			Layer:    domain.LayerDeslop,
			Key:      "custom::explicit-key",
			Severity: "high",
			File:     "internal/app/bar.go",
			Line:     40,
			Summary:  "ignored error",
		},
	}

	al := NewAllowListFromFindings(findings)
	if al.Len() != 2 {
		t.Fatalf("expected 2 entries, got %d", al.Len())
	}

	path := filepath.Join(t.TempDir(), ".relman.allow")
	if err := al.WriteFile(path); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	reloaded, err := ReadAllowList(path)
	if err != nil {
		t.Fatalf("ReadAllowList: %v", err)
	}
	if reloaded.Len() != 2 {
		t.Fatalf("reloaded len=%d, want 2", reloaded.Len())
	}

	// Same finding shifted to another line with a renumbered #7 prefix stays allowed.
	shifted := findings[0]
	shifted.Line = 99
	shifted.Summary = "#7 [standards] deep nesting depth 5"
	if !reloaded.IsAllowed(shifted) {
		t.Fatalf("expected line-shifted and renumbered finding to remain allowed")
	}

	// Unknown layer or malformed line fails clearly with line number.
	if _, err := ParseAllowList("deslop ok\nunknown-layer key1\n"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("expected line 2 parse error for unknown layer, got %v", err)
	}
	if _, err := ParseAllowList("missing_key_only\n"); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("expected line 1 parse error for missing key, got %v", err)
	}
}

func TestAllowListMonotonicSubsetCyclesAndFixedCount(t *testing.T) {
	al, err := ParseAllowList(strings.Join([]string{
		"blast-radius tangle:a::<(A, B) as T>::run,a::Y,b::Z",
		"deslop module/a.go::ignored-err::deadbeef",
		"comment-sicko module/c.go::must-kill::cafebabe",
	}, "\n"))
	if err != nil {
		t.Fatalf("ParseAllowList: %v", err)
	}

	// Shrinking a tangle (fewer members, even with commas inside generics) remains allowed.
	shrunk := domain.ReviewFinding{
		Layer: domain.LayerBlastRadius,
		Key:   "tangle:a::<(A, B) as T>::run,b::Z",
	}
	if !al.IsAllowed(shrunk) {
		t.Fatalf("expected shrunk tangle to remain allowed")
	}

	// Expanding a tangle with a new member fails the monotonic ratchet.
	expanded := domain.ReviewFinding{
		Layer: domain.LayerBlastRadius,
		Key:   "tangle:a::<(A, B) as T>::run,a::Y,b::Z,c::New",
	}
	if al.IsAllowed(expanded) {
		t.Fatalf("expected expanded tangle not to be allowed")
	}

	// Generic comma safety: a::C is not allowed even though "<(A, B)" contains a comma.
	wrongGeneric := domain.ReviewFinding{
		Layer: domain.LayerBlastRadius,
		Key:   "tangle:a::<(A, C) as T>::run,a::Y",
	}
	if al.IsAllowed(wrongGeneric) {
		t.Fatalf("expected different generic signature not to be covered")
	}

	// FixedCount ignores unchecked layers (comment-sicko) and counts resolved entries in checked layers (deslop).
	checked := map[domain.ReviewLayer]bool{
		domain.LayerBlastRadius: true,
		domain.LayerDeslop:      true,
	}
	if fixed := al.FixedCount([]domain.ReviewFinding{shrunk}, checked); fixed != 1 {
		t.Fatalf("FixedCount = %d, want 1", fixed)
	}
}
