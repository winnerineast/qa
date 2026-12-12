package evolve

import (
	"context"
	"path/filepath"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

func TestIngestLabReceiptTelemetry_CleanNoOpAndAnomalyRecording(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "relman.db"), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	svc, err := NewSIMService(st)
	if err != nil {
		t.Fatalf("NewSIMService: %v", err)
	}

	cleanReceipt := validate.ProofReceipt{
		SchemaVersion:  validate.ProofReceiptSchemaVersion,
		ReceiptID:      "rcpt-clean",
		Producer:       validate.ProofProducer{Name: "testagent", Version: "1.4.0", Mode: "quick"},
		Target:         validate.ProofTarget{Name: "app", RepoFingerprint: "sha256:aa", HeadSHA: "a1b2c3d", PatchID: "p1"},
		Triage:         validate.ProofTriage{Rigor: "production", Traits: []string{"+code"}},
		OverallLevel:   domain.VerifyUnitTest,
		OverallVerdict: domain.LayerPass,
		Telemetry:      &validate.ProofTelemetry{DeadEndCount: 0, BrokenInvariants: 0, CrossModelDriftCount: 0},
	}

	cl, err := IngestLabReceiptTelemetry(context.Background(), svc, cleanReceipt)
	if err != nil {
		t.Fatalf("clean telemetry error: %v", err)
	}
	if cl != nil {
		t.Fatalf("expected nil cluster for clean receipt, got %+v", cl)
	}

	anomReceipt := cleanReceipt
	anomReceipt.ReceiptID = "rcpt-anom"
	anomReceipt.OverallVerdict = domain.LayerFail
	anomReceipt.Telemetry = &validate.ProofTelemetry{
		DeadEndCount:         2,
		BrokenInvariants:     1,
		CrossModelDriftCount: 0,
		StandingRulesActive:  1,
		TopFailureTaxonomy:   "flaky_timeout",
	}

	cl, err = IngestLabReceiptTelemetry(context.Background(), svc, anomReceipt)
	if err != nil {
		t.Fatalf("anomalous telemetry error: %v", err)
	}
	if cl == nil || cl.MistakeClass != "flaky_timeout" || cl.Occurrences != 1 {
		t.Fatalf("unexpected SIM cluster: %+v", cl)
	}
}
