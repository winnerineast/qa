package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

func TestMCPServer_SuiteProfileRestrictsToTwelveTools(t *testing.T) {
	_, st, _, _, _ := testFixture()
	defer st.Close()

	srv := NewServer(Dependencies{
		Store:   st,
		Profile: "suite",
	})

	defs := srv.toolDefinitions()
	if len(defs) != 12 {
		t.Fatalf("suite profile tool count = %d, want 12", len(defs))
	}

	seen := make(map[string]bool, len(defs))
	for _, d := range defs {
		seen[d.Name] = true
	}
	for _, want := range []string{
		"relman_status",
		"relman_run_review",
		"relman_validate_app",
		"relman_formal_check",
		"relman_evaluate_stack",
		"relman_record_verdict",
		"relman_ketchup_briefing",
		"relman_ship_stack",
		"relman_andon_raise",
		"relman_andon_clear",
		"relman_export_bundle",
		"relman_correct_mine",
	} {
		if !seen[want] {
			t.Errorf("suite profile missing expected tool %q", want)
		}
	}

	res := srv.callTool(context.Background(), "relman_sim_query", json.RawMessage(`{}`))
	if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, `disabled in profile "suite"`) {
		t.Fatalf("expected fail-closed error for disabled tool in suite profile, got %+v", res)
	}
}

func TestMCPValidateApp_AcceptsSignedProofReceipt(t *testing.T) {
	_, st, _, _, _ := testFixture()
	defer st.Close()

	srv := NewServer(Dependencies{Store: st, Profile: "suite"})

	doc := map[string]any{
		"schema_version": "proof-receipt.v1",
		"receipt_id":     "rcpt-mcp-01",
		"producer":       map[string]any{"name": "testagent", "version": "1.4.0", "mode": "quick"},
		"target": map[string]any{
			"name":             "demo",
			"repo_fingerprint": "sha256:" + strings.Repeat("1", 64),
			"head_sha":         "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
			"patch_id":         "9f8e7d6c5b4a32109876543210fedcba01234567",
		},
		"triage":          map[string]any{"rigor": "production", "traits": []string{"+code"}},
		"overall_level":   "unit-test-verified",
		"overall_verdict": "PASS",
		"summary":         "Clean lab run",
		"checks": map[string]any{
			"code": map[string]any{"verdict": "PASS", "passed": 5, "failed": 0, "skipped": 0},
		},
		"evidence_paths":  []string{"runs/r1/report.json"},
		"artifact_hashes": map[string]string{"report.json": strings.Repeat("a", 64)},
		"generated_at":    "2026-12-06T12:00:00Z",
	}
	noHash, _ := json.Marshal(doc)
	sha, err := validate.ComputeProofReceiptSHA256(noHash)
	if err != nil {
		t.Fatalf("ComputeProofReceiptSHA256: %v", err)
	}
	doc["receipt_sha256"] = sha
	argsBytes, _ := json.Marshal(map[string]any{"proofReceipt": doc})

	res := srv.callTool(context.Background(), "relman_validate_app", argsBytes)
	if res.IsError {
		t.Fatalf("relman_validate_app(proofReceipt) returned error: %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "lab:code") {
		t.Fatalf("expected lab:code probe in output, got %s", res.Content[0].Text)
	}
}
