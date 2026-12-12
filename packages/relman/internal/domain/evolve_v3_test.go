package domain

import (
	"slices"
	"testing"
	"time"
)

func TestIsImmutableKernelPath(t *testing.T) {
	globs := ImmutableKernelGlobs()
	if !slices.Contains(globs, "internal/policy/**") || !slices.Contains(globs, "internal/formal/**") {
		t.Fatalf("unexpected ImmutableKernelGlobs: %v", globs)
	}

	protected := []string{
		"internal/domain/policy.go",
		`internal\policy\engine.go`,
		"./internal/formal/statechart.go",
		"/internal/ship/ship.go",
		"internal/review/evidence_gate.go",
		`Internal\Review\AllowList.go`,
		"testagent.arch.toml",
		"foo/../internal/policy/stack.go",
		"../outside/secret.go",
		"",
		".",
		`C:\internal\domain\audit.go`,
	}
	for _, p := range protected {
		if !IsImmutableKernelPath(p) {
			t.Errorf("IsImmutableKernelPath(%q) = false, want true", p)
		}
	}

	evolvable := []string{
		"plugins/antigravity/skills/relman-review/SKILL.md",
		"plugins/antigravity/rules/AGENTS.md",
		".relman/lenses.yaml",
		"internal/evolve/sim.go",
		"internal/review/lenses.go",
		"cmd/relman/hook_interlock.go",
	}
	for _, p := range evolvable {
		if IsImmutableKernelPath(p) {
			t.Errorf("IsImmutableKernelPath(%q) = true, want false", p)
		}
	}
}

func TestInterlockConfigNormalizedAndValidate(t *testing.T) {
	def := (InterlockConfig{}).Normalized()
	if def.Mode != InterlockModeSoft || def.Scope != InterlockScopeRepo || def.MaxBlocks != 2 || def.ContractFile != ".relman/turn_contract.json" {
		t.Fatalf("unexpected normalized default InterlockConfig: %+v", def)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("default InterlockConfig.Validate() unexpected error: %v", err)
	}

	strict := InterlockConfig{
		Mode:         InterlockModeStrict,
		Scope:        InterlockScopeGlobal,
		ContractFile: ".relman/custom_contract.json",
	}
	if err := strict.Validate(); err != nil {
		t.Fatalf("strict InterlockConfig.Validate() unexpected error: %v", err)
	}

	if err := (InterlockConfig{Mode: "invalid"}).Validate(); err == nil {
		t.Fatal("expected error for invalid InterlockMode")
	}
	if err := (InterlockConfig{Scope: "invalid"}).Validate(); err == nil {
		t.Fatal("expected error for invalid InterlockScope")
	}
	if err := (InterlockConfig{Mode: InterlockModeStrict, MaxBlocks: -1}).Validate(); err == nil {
		t.Fatal("expected error for negative MaxBlocks")
	}
}

func TestSIMAttemptAndRejectionEntryValidate(t *testing.T) {
	now := time.Now().UTC()
	validAttempt := SIMAttempt{
		AttemptID:       "att-1",
		ClusterID:       "clu-error-swallowing",
		TargetSurface:   SurfaceLens,
		Rationale:       "Add Python bare-except check with [iff] ext=.py",
		PredictedEffect: "Catch py bare except without Go false positives",
		Outcome:         SIMOutcomePromoted,
		CreatedAt:       now,
	}
	if err := validAttempt.Validate(); err != nil {
		t.Fatalf("valid SIMAttempt rejected: %v", err)
	}

	invalidAttempt := validAttempt
	invalidAttempt.Outcome = "unknown"
	if err := invalidAttempt.Validate(); err == nil {
		t.Fatal("expected error for invalid SIMOutcome")
	}

	missingRationale := validAttempt
	missingRationale.Rationale = ""
	if err := missingRationale.Validate(); err == nil {
		t.Fatal("expected error for empty Rationale")
	}

	validRej := RejectionEntry{
		Fingerprint:     "fp-sha256",
		ClusterID:       "clu-error-swallowing",
		TargetSurface:   SurfaceProse,
		ProposalSummary: "Always warn on every _ assignment",
		FailureMode:     RejectOverTrigger,
		CreatedAt:       now,
	}
	if err := validRej.Validate(); err != nil {
		t.Fatalf("valid RejectionEntry rejected: %v", err)
	}

	invalidRej := validRej
	invalidRej.FailureMode = "invalid_mode"
	if err := invalidRej.Validate(); err == nil {
		t.Fatal("expected error for invalid RejectionFailureMode")
	}
}
