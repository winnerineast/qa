package domain

import (
	"strings"
	"testing"
	"time"
)

func TestRepoRefValidate(t *testing.T) {
	valid := RepoRef{
		Forge:     ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid RepoRef, got %v", err)
	}
	if got := valid.FullName(); got != "ling-li2/ReleaseManager" {
		t.Fatalf("FullName() = %q, want ling-li2/ReleaseManager", got)
	}

	cases := []struct {
		name string
		ref  RepoRef
	}{
		{"invalid forge", RepoRef{Forge: "bitbucket", Host: "x", Namespace: "a", Name: "b"}},
		{"missing host", RepoRef{Forge: ForgeGitLab, Namespace: "a", Name: "b"}},
		{"missing namespace", RepoRef{Forge: ForgeGitLab, Host: "ship.gov", Name: "b"}},
		{"missing name", RepoRef{Forge: ForgeGitLab, Host: "ship.gov", Namespace: "a"}},
	}
	for _, tc := range cases {
		if err := tc.ref.Validate(); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestCFLevelRequiredCategories(t *testing.T) {
	if got := CFLevelNone.RequiredCategories(); len(got) != 0 {
		t.Fatalf("CFLevelNone = %v, want empty", got)
	}
	l1 := CFLevel1.RequiredCategories()
	if len(l1) != 4 {
		t.Fatalf("CFLevel1 count = %d, want 4", len(l1))
	}
	l4 := CFLevel4.RequiredCategories()
	want := map[CheckCategory]bool{
		CategorySAST:            true,
		CategoryIaCSAST:         true,
		CategorySCA:             true,
		CategorySecretDetection: true,
		CategoryDAST:            true,
		CategorySigning:         true,
		CategorySBOMSLSA:        true,
	}
	if len(l4) != len(want) {
		t.Fatalf("CFLevel4 count = %d, want %d (%v)", len(l4), len(want), l4)
	}
	for _, cat := range l4 {
		if !want[cat] {
			t.Errorf("unexpected category %q in CFLevel4", cat)
		}
	}
}

func TestEffectiveTrustModeGovPolicyLock(t *testing.T) {
	cfg := PolicyConfig{
		Mode:           TrustAuto,
		Env:            EnvProd,
		ProdPolicyLock: true,
	}
	if got := cfg.EffectiveTrustMode("feature/x"); got != TrustSupervised {
		t.Fatalf("prod env with ProdPolicyLock: got %q, want supervised", got)
	}

	stagingCfg := PolicyConfig{
		Mode:              TrustAuto,
		Env:               EnvStaging,
		ProtectedBranches: []string{"release-candidate"},
		ProdPolicyLock:    true,
	}
	if got := stagingCfg.EffectiveTrustMode("main"); got != TrustSupervised {
		t.Fatalf("main branch with ProdPolicyLock: got %q, want supervised", got)
	}
	if got := stagingCfg.EffectiveTrustMode("release-candidate"); got != TrustSupervised {
		t.Fatalf("configured protected branch: got %q, want supervised", got)
	}
	if got := stagingCfg.EffectiveTrustMode("feat/ui-polish"); got != TrustAuto {
		t.Fatalf("unprotected staging branch: got %q, want auto", got)
	}

	cfg.Mode = TrustManual
	if got := cfg.EffectiveTrustMode("main"); got != TrustManual {
		t.Fatalf("manual mode must stay manual, got %q", got)
	}
}

func TestVerificationVerdictEnforcesSoD(t *testing.T) {
	base := VerificationVerdict{
		ID:            "v-1",
		Repo:          RepoRef{Forge: ForgeGitLab, Host: "gitlab.sgts.gov", Namespace: "agency", Name: "portal"},
		CRNumber:      42,
		HeadSHA:       "abc123",
		PatchID:       "patch999",
		Level:         VerifyLiveUI,
		VerifierActor: "verifier-agent-1",
		AuthorActor:   "dev-alice",
		Summary:       "Verified checkout flow",
		CreatedAt:     time.Now().UTC(),
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid verdict, got %v", err)
	}

	selfVerified := base
	selfVerified.VerifierActor = "Dev-Alice"
	if err := selfVerified.Validate(); err == nil {
		t.Fatal("expected SoD error when verifier matches author")
	}

	missingAuthor := base
	missingAuthor.AuthorActor = "   "
	if err := missingAuthor.Validate(); err == nil {
		t.Fatal("expected error when authorActor is missing")
	}

	if !VerifyBlocked.BlocksMerge() || VerifyLiveUI.BlocksMerge() || VerifyUnitTest.BlocksMerge() ||
		VerifyBenchmarkVetted.BlocksMerge() || VerifyOobee.BlocksMerge() || VerifyFormalChecked.BlocksMerge() {
		t.Fatal("BlocksMerge semantics mismatch")
	}
	for _, lvl := range []VerificationLevel{VerifyBenchmarkVetted, VerifyOobee, VerifyFormalChecked} {
		if !lvl.Valid() {
			t.Errorf("expected level %q to be Valid()", lvl)
		}
	}
}

func TestCountersignRecordEnforcesSoD(t *testing.T) {
	rec := CountersignRecord{
		ID:              "cs-1",
		Repo:            RepoRef{Forge: ForgeGitHub, Host: "github.ibm.com", Namespace: "ling-li2", Name: "ReleaseManager"},
		CRNumber:        7,
		GateName:        "lcp-budget",
		Justification:   "Approved temporary asset addition",
		VerifierProof:   "p95 delta +12ms within SLA",
		RequestedBy:     "agent-owner",
		CountersignedBy: "lead-reviewer",
		CreatedAt:       time.Now().UTC(),
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("expected valid countersign, got %v", err)
	}

	rec.CountersignedBy = "agent-owner"
	if err := rec.Validate(); err == nil {
		t.Fatal("expected error when requester countersigns own relaxation")
	}
}

func TestDecisionRowFormatTSVSanitizesInjectionAndWhitespace(t *testing.T) {
	row := DecisionRow{
		Timestamp: time.Date(2026, 11, 21, 2, 0, 0, 0, time.UTC),
		Phase:     "gate\tcheck",
		Decision:  "=CMD('evil')",
		Why:       "multi\nline\rreason",
		Evidence:  "+proof.png",
		Result:    "@pass",
	}
	tsv := row.FormatTSV()
	fields := strings.Split(tsv, "\t")
	if len(fields) != 6 {
		t.Fatalf("expected 6 TSV columns, got %d: %q", len(fields), tsv)
	}
	if fields[0] != "2026-11-21T02:00:00Z" {
		t.Errorf("timestamp = %q", fields[0])
	}
	if fields[1] != "gate check" {
		t.Errorf("phase = %q", fields[1])
	}
	if fields[2] != "'=CMD('evil')" {
		t.Errorf("decision formula prefix not escaped: %q", fields[2])
	}
	if fields[3] != "multi line reason" {
		t.Errorf("why newlines not stripped: %q", fields[3])
	}
	if fields[4] != "'+proof.png" {
		t.Errorf("evidence + prefix not escaped: %q", fields[4])
	}
	if fields[5] != "'@pass" {
		t.Errorf("result @ prefix not escaped: %q", fields[5])
	}
}
