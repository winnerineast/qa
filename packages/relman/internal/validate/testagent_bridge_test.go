package validate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func buildSignedReceiptBytes(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	doc := map[string]any{
		"schema_version": "proof-receipt.v1",
		"receipt_id":     "rcpt-go-test-01",
		"producer": map[string]any{
			"name":    "testagent",
			"version": "1.4.0",
			"mode":    "standard",
		},
		"target": map[string]any{
			"name":             "demo-app",
			"repo_fingerprint": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
			"head_sha":         "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
			"patch_id":         "9f8e7d6c5b4a32109876543210fedcba01234567",
		},
		"triage": map[string]any{
			"rigor":  "production",
			"traits": []string{"+code", "+ui", "+arch_fr"},
		},
		"overall_level":   "live-ui-verified",
		"overall_verdict": "PASS",
		"summary":         "All lab checks passed.",
		"checks": map[string]any{
			"code": map[string]any{"verdict": "PASS", "passed": 10, "failed": 0, "skipped": 0},
			"ui":   map[string]any{"verdict": "PASS", "routes_covered": 3, "visual_diff_pixels": 0, "rbac_enforced": true},
			"arch": map[string]any{"verdict": "PASS", "cycles": 0, "fr_ok": true, "entropy_delta": 0.0},
		},
		"evidence_paths": []string{"runs/rcpt/report.json"},
		"artifact_hashes": map[string]string{
			"report.json": strings.Repeat("a", 64),
		},
		"generated_at": "2026-12-06T10:30:00Z",
	}
	if mutate != nil {
		mutate(doc)
	}
	rawNoHash, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal draft: %v", err)
	}
	sum, err := ComputeProofReceiptSHA256(rawNoHash)
	if err != nil {
		t.Fatalf("compute hash: %v", err)
	}
	doc["receipt_sha256"] = sum
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal final: %v", err)
	}
	return out
}

func TestParseAndVerifyProofReceipt_SuccessAndConversions(t *testing.T) {
	raw := buildSignedReceiptBytes(t, nil)
	receipt, err := ParseAndVerifyProofReceipt(raw)
	if err != nil {
		t.Fatalf("ParseAndVerifyProofReceipt failed: %v", err)
	}
	if receipt.OverallLevel != domain.VerifyLiveUI || receipt.OverallVerdict != domain.LayerPass {
		t.Fatalf("unexpected receipt header: %+v", receipt)
	}

	report := ProofReceiptToValidationReport(receipt)
	if len(report.Probes) != 3 {
		t.Fatalf("expected 3 lab probes, got %d", len(report.Probes))
	}
	if report.Probes[0].Name != "lab:code" || report.Probes[1].Name != "lab:ui" || report.Probes[2].Name != "lab:arch" {
		t.Fatalf("unexpected probe names: %+v", report.Probes)
	}

	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}
	verdict, err := ProofReceiptToVerdict(receipt, repo, 42, "qa-verifier", "dev-author")
	if err != nil {
		t.Fatalf("ProofReceiptToVerdict failed: %v", err)
	}
	if verdict.CRNumber != 42 || verdict.HeadSHA != receipt.Target.HeadSHA || verdict.PatchID != receipt.Target.PatchID {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}

	if _, sodErr := ProofReceiptToVerdict(receipt, repo, 42, "dev-author", "dev-author"); sodErr == nil {
		t.Fatal("expected SoD error when verifier equals author")
	}
}

func TestParseAndVerifyProofReceipt_RejectsUnknownVersionAndTamper(t *testing.T) {
	badVer := buildSignedReceiptBytes(t, func(m map[string]any) {
		m["schema_version"] = "proof-receipt.v99"
	})
	if _, err := ParseAndVerifyProofReceipt(badVer); err == nil || !strings.Contains(err.Error(), "unsupported proof receipt schema_version") {
		t.Fatalf("expected schema version error, got %v", err)
	}

	valid := buildSignedReceiptBytes(t, nil)
	tampered := strings.Replace(string(valid), `"PASS"`, `"FAIL"`, 1)
	if _, err := ParseAndVerifyProofReceipt([]byte(tampered)); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch on tampered payload, got %v", err)
	}
}

func TestParseAndVerifyProofReceipt_MatchesMonorepoGoldenFixtures(t *testing.T) {
	validPath := filepath.Join("..", "..", "..", "..", "contracts", "fixtures", "proof_receipt_valid.json")
	rawValid, err := os.ReadFile(validPath)
	if err != nil {
		t.Skipf("monorepo fixture not present in standalone checkout: %v", err)
	}
	receipt, err := ParseAndVerifyProofReceipt(rawValid)
	if err != nil {
		t.Fatalf("golden proof_receipt_valid.json failed verification: %v", err)
	}
	if receipt.ReceiptID != "rcpt-20261206-0001" {
		t.Fatalf("unexpected fixture receipt_id: %s", receipt.ReceiptID)
	}

	invalidPath := filepath.Join("..", "..", "..", "..", "contracts", "fixtures", "proof_receipt_invalid_version.json")
	rawInvalid, err := os.ReadFile(invalidPath)
	if err != nil {
		t.Fatalf("read invalid fixture: %v", err)
	}
	if _, err := ParseAndVerifyProofReceipt(rawInvalid); err == nil {
		t.Fatal("expected invalid version fixture to fail closed")
	}
}
