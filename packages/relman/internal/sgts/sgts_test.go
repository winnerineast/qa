package sgts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/ship"
)

func testSGTSRepo() domain.RepoRef {
	return domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal-manifests",
	}
}

func TestEvaluateGitOpsPromotion(t *testing.T) {
	validStatus := GitOpsPromotionStatus{
		AppCRNumber:       88,
		AppMerged:         true,
		ManifestRepo:      "sgts/agency/portal-manifests",
		ManifestCommitSHA: "9f8e7d6c5b4a3210",
		ArgoSyncStatus:    ArgoSyncSynced,
		ArgoHealthStatus:  ArgoHealthHealthy,
		TargetNamespace:   "agency-portal-prod",
	}
	validExp := GitOpsPromotionExpectation{
		ExpectedCommitSHA:    "9f8e7d6c5b4a3210",
		ExpectedManifestRepo: "sgts/agency/portal-manifests",
		ExpectedNamespace:    "agency-portal-prod",
	}

	t.Run("synced and healthy matching commit passes", func(t *testing.T) {
		rep, err := EvaluateGitOpsPromotion(validStatus, validExp)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if !rep.Passed || rep.Verdict != domain.LayerPass {
			t.Fatalf("expected Passed=true PASS, got %+v", rep)
		}
		if len(rep.Failures) != 0 {
			t.Fatalf("expected zero failures, got %v", rep.Failures)
		}
	})

	failCases := []struct {
		name   string
		mutate func(*GitOpsPromotionStatus)
		want   string
	}{
		{
			name:   "out of sync fails",
			mutate: func(s *GitOpsPromotionStatus) { s.ArgoSyncStatus = ArgoSyncOutOfSync },
			want:   "OutOfSync",
		},
		{
			name:   "degraded health fails",
			mutate: func(s *GitOpsPromotionStatus) { s.ArgoHealthStatus = ArgoHealthDegraded },
			want:   "Degraded",
		},
		{
			name:   "progressing health fails",
			mutate: func(s *GitOpsPromotionStatus) { s.ArgoHealthStatus = ArgoHealthProgressing },
			want:   "Progressing",
		},
		{
			name:   "manifest commit mismatch fails",
			mutate: func(s *GitOpsPromotionStatus) { s.ManifestCommitSHA = "0000deadbeef1111" },
			want:   "does not match expected promotion",
		},
		{
			name:   "unmerged application CR fails",
			mutate: func(s *GitOpsPromotionStatus) { s.AppMerged = false },
			want:   "not merged",
		},
		{
			name:   "non-positive app CR number fails",
			mutate: func(s *GitOpsPromotionStatus) { s.AppCRNumber = 0 },
			want:   "appCrNumber",
		},
		{
			name:   "manifest repo mismatch fails",
			mutate: func(s *GitOpsPromotionStatus) { s.ManifestRepo = "sgts/other/repo" },
			want:   "manifestRepo",
		},
		{
			name:   "target namespace mismatch fails",
			mutate: func(s *GitOpsPromotionStatus) { s.TargetNamespace = "agency-portal-sit" },
			want:   "targetNamespace",
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			st := validStatus
			tc.mutate(&st)
			rep, err := EvaluateGitOpsPromotion(st, validExp)
			if !errors.Is(err, ErrGitOpsGateFailed) {
				t.Fatalf("expected ErrGitOpsGateFailed, got %v", err)
			}
			if rep.Passed || rep.Verdict != domain.LayerFail {
				t.Fatalf("expected Passed=false FAIL, got %+v", rep)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestEvaluateStackOpsGoldenSignals(t *testing.T) {
	budget := DefaultGoldenSignalsBudget()
	healthySignals := GoldenSignals{
		P95Ms:          180,
		P99Ms:          420,
		RequestsPerSec: 42.5,
		ErrorRatePct:   0.25,
		CPUPct:         55.0,
		MemoryPct:      62.5,
	}

	t.Run("all golden signals within budget pass", func(t *testing.T) {
		rep, err := EvaluateStackOps(context.Background(), healthySignals, budget)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if !rep.Passed || rep.Verdict != domain.LayerPass {
			t.Fatalf("expected pass, got %+v", rep)
		}
		if len(rep.Signals) != 4 {
			t.Fatalf("expected 4 golden signal evaluations, got %d", len(rep.Signals))
		}
	})

	t.Run("boundary values respect strict traffic greater-than and inclusive max", func(t *testing.T) {
		boundaryPass := GoldenSignals{
			P95Ms:          budget.MaxP95Ms,
			P99Ms:          budget.MaxP99Ms,
			RequestsPerSec: budget.MinRequestsPerSec + 0.01,
			ErrorRatePct:   budget.MaxErrorRatePct,
			CPUPct:         budget.MaxCPUPct,
			MemoryPct:      budget.MaxMemoryPct,
		}
		if _, err := EvaluateStackOps(context.Background(), boundaryPass, budget); err != nil {
			t.Fatalf("expected boundary pass, got %v", err)
		}

		equalMinTraffic := boundaryPass
		equalMinTraffic.RequestsPerSec = budget.MinRequestsPerSec
		if _, err := EvaluateStackOps(context.Background(), equalMinTraffic, budget); !errors.Is(err, ErrGoldenSignalsFailed) {
			t.Fatalf("expected traffic == min to fail (> min required), got %v", err)
		}
	})

	violations := []struct {
		name   string
		mutate func(*GoldenSignals)
		want   string
	}{
		{
			name:   "p95 latency exceeded",
			mutate: func(s *GoldenSignals) { s.P95Ms = 650 },
			want:   "p95 latency",
		},
		{
			name:   "p99 latency exceeded",
			mutate: func(s *GoldenSignals) { s.P99Ms = 1250 },
			want:   "p99 latency",
		},
		{
			name:   "traffic below minimum",
			mutate: func(s *GoldenSignals) { s.RequestsPerSec = 0.5 },
			want:   "traffic",
		},
		{
			name:   "error rate exceeded",
			mutate: func(s *GoldenSignals) { s.ErrorRatePct = 2.4 },
			want:   "error rate",
		},
		{
			name:   "cpu saturation exceeded",
			mutate: func(s *GoldenSignals) { s.CPUPct = 91.2 },
			want:   "CPU",
		},
		{
			name:   "memory saturation exceeded",
			mutate: func(s *GoldenSignals) { s.MemoryPct = 94.0 },
			want:   "memory",
		},
		{
			name:   "negative metric rejected",
			mutate: func(s *GoldenSignals) { s.P95Ms = -1 },
			want:   "non-negative",
		},
	}

	for _, tc := range violations {
		t.Run(tc.name, func(t *testing.T) {
			sig := healthySignals
			tc.mutate(&sig)
			rep, err := EvaluateStackOps(context.Background(), sig, budget)
			if !errors.Is(err, ErrGoldenSignalsFailed) {
				t.Fatalf("expected ErrGoldenSignalsFailed, got %v", err)
			}
			if rep.Passed || rep.Verdict != domain.LayerFail {
				t.Fatalf("expected FAIL report, got %+v", rep)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error mentioning %q, got %v", tc.want, err)
			}
		})
	}
}

func TestEvaluateStackOpsLiveEndpointProbe(t *testing.T) {
	healthySignals := GoldenSignals{
		P95Ms:          110,
		P99Ms:          240,
		RequestsPerSec: 30,
		ErrorRatePct:   0.1,
		CPUPct:         40,
		MemoryPct:      50,
	}

	t.Run("200 OK within latency budget passes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		defer srv.Close()

		budget := DefaultGoldenSignalsBudget()
		budget.EndpointURL = srv.URL + "/healthz"
		budget.MaxEndpointLatencyMs = 500
		budget.HTTPClient = srv.Client()

		rep, err := EvaluateStackOps(context.Background(), healthySignals, budget)
		if err != nil {
			t.Fatalf("expected live probe pass, got %v", err)
		}
		if rep.EndpointStatusCode != http.StatusOK {
			t.Fatalf("EndpointStatusCode = %d, want 200", rep.EndpointStatusCode)
		}
		if len(rep.Signals) != 5 {
			t.Fatalf("expected 5 evaluations (4 signals + endpoint_probe), got %d", len(rep.Signals))
		}

		valRep := rep.ToValidationReport("sgts-smoke")
		if valRep.OverallLevel != domain.VerifyLiveUI || valRep.OverallVerdict != domain.LayerPass {
			t.Fatalf("unexpected ToValidationReport: %+v", valRep)
		}
	})

	t.Run("non-200 status fails cleanly", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		budget := DefaultGoldenSignalsBudget()
		budget.EndpointURL = srv.URL
		budget.HTTPClient = srv.Client()

		rep, err := EvaluateStackOps(context.Background(), healthySignals, budget)
		if !errors.Is(err, ErrGoldenSignalsFailed) {
			t.Fatalf("expected ErrGoldenSignalsFailed, got %v", err)
		}
		if rep.EndpointStatusCode != http.StatusServiceUnavailable {
			t.Fatalf("EndpointStatusCode = %d, want 503", rep.EndpointStatusCode)
		}
	})

	t.Run("endpoint latency over budget fails cleanly", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(60 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		budget := DefaultGoldenSignalsBudget()
		budget.EndpointURL = srv.URL
		budget.MaxEndpointLatencyMs = 15
		budget.HTTPClient = srv.Client()

		rep, err := EvaluateStackOps(context.Background(), healthySignals, budget)
		if !errors.Is(err, ErrGoldenSignalsFailed) {
			t.Fatalf("expected ErrGoldenSignalsFailed, got %v", err)
		}
		if rep.Passed {
			t.Fatal("expected Passed=false when endpoint latency exceeds budget")
		}
	})
}

func TestAuditBundleExportAndTamperDetection(t *testing.T) {
	repo := testSGTSRepo()
	now := time.Date(2026, 11, 21, 13, 30, 0, 0, time.UTC)

	gitopsRep, err := EvaluateGitOpsPromotion(GitOpsPromotionStatus{
		AppCRNumber:       101,
		AppMerged:         true,
		ManifestRepo:      repo.FullName(),
		ManifestCommitSHA: "abcdef1234567890",
		ArgoSyncStatus:    ArgoSyncSynced,
		ArgoHealthStatus:  ArgoHealthHealthy,
		TargetNamespace:   "agency-portal-prod",
	}, GitOpsPromotionExpectation{
		ExpectedCommitSHA:    "abcdef1234567890",
		ExpectedManifestRepo: repo.FullName(),
		ExpectedNamespace:    "agency-portal-prod",
	})
	if err != nil {
		t.Fatalf("EvaluateGitOpsPromotion: %v", err)
	}

	stackopsRep, err := EvaluateStackOps(context.Background(), GoldenSignals{
		P95Ms:          120,
		P99Ms:          260,
		RequestsPerSec: 25,
		ErrorRatePct:   0.05,
		CPUPct:         35,
		MemoryPct:      48,
	}, DefaultGoldenSignalsBudget())
	if err != nil {
		t.Fatalf("EvaluateStackOps: %v", err)
	}

	briefing := ship.BuildKetchupBriefing(repo, nil, domain.StackDecision{
		Status:         domain.StatusReady,
		EffectiveTrust: domain.TrustSupervised,
	}, ship.KetchupOptions{
		Now: func() time.Time { return now },
	})

	input := BundleInput{
		Repo: repo,
		Decisions: []domain.DecisionRow{
			{
				Timestamp: now,
				Phase:     "ship",
				Decision:  "merge_cr:101",
				Why:       "verified contiguous prefix",
				Evidence:  "sha=abcdef1234567890",
				Result:    "merged",
			},
			{
				Timestamp: now.Add(time.Minute),
				Phase:     "sgts",
				Decision:  "=CMD('formula-escape-test')",
				Why:       "gitops + stackops verified",
				Evidence:  "argo=Synced/Healthy",
				Result:    "PASS",
			},
		},
		ReviewMatrix: &domain.ReviewMatrix{
			ID:             "rm-101",
			Target:         repo.FullName(),
			HeadSHA:        "abcdef1234567890",
			OverallVerdict: domain.LayerPass,
			Layers: []domain.ReviewLayerResult{
				{
					Layer:   domain.LayerStructuredAxis,
					Verdict: domain.LayerPass,
					Summary: "no defects",
				},
			},
			GeneratedAt: now,
		},
		GitOpsGate:      &gitopsRep,
		StackOpsReport:  &stackopsRep,
		KetchupBriefing: &briefing,
		SBOMSLSA: &SBOMSLSAReceipt{
			SchemaVersion:  "sgts.im8.sbom-slsa/v1",
			Repo:           repo,
			CommitSHA:      "abcdef1234567890",
			SLSALevel:      "SLSA-Build-Level-3",
			SBOMFormat:     "CycloneDX-1.5",
			SBOMDigest:     "sha256:1111222233334444",
			BuilderID:      "https://gitlab.sgts.gov/runners/hardened",
			SignatureRef:   "cosign://registry.sgts.gov/portal:v1.0.sig",
			SignerIdentity: "ci-signer@sgts.gov",
			Artifacts: []ReceiptArtifact{
				{Name: "portal-linux-amd64", Digest: "sha256:9999888877776666"},
			},
			AttestedAt: now,
		},
		CreatedAt: now,
	}

	t.Run("export and verify clean bundle", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "cab-bundle")
		manifest, err := ExportAuditBundle(context.Background(), outDir, input)
		if err != nil {
			t.Fatalf("ExportAuditBundle: %v", err)
		}
		if len(manifest.FileDigests) != 5 {
			t.Fatalf("expected 5 file digests, got %d", len(manifest.FileDigests))
		}

		for _, name := range []string{
			FileDecisionsTSV,
			FileReviewMatrix,
			FileValidationProof,
			FileKetchupBriefing,
			FileSBOMSLSAReceipt,
			FileManifestSHA256,
		} {
			path := filepath.Join(outDir, name)
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("read %s: %v", name, readErr)
			}
			if name != FileManifestSHA256 {
				sum := sha256.Sum256(data)
				gotHex := hex.EncodeToString(sum[:])
				if manifest.FileDigests[name] != gotHex {
					t.Errorf("manifest digest mismatch for %s: got %s, want %s", name, manifest.FileDigests[name], gotHex)
				}
			}
		}

		tsvData, _ := os.ReadFile(filepath.Join(outDir, FileDecisionsTSV))
		if !strings.HasPrefix(string(tsvData), domain.TSVHeader+"\n") {
			t.Fatalf("decisions.tsv missing canonical TSVHeader")
		}
		if !strings.Contains(string(tsvData), "'=CMD('formula-escape-test')") {
			t.Fatalf("decisions.tsv did not sanitize formula prefix")
		}

		var proofDoc ValidationProofDocument
		valData, _ := os.ReadFile(filepath.Join(outDir, FileValidationProof))
		if err := json.Unmarshal(valData, &proofDoc); err != nil {
			t.Fatalf("decode validation-proof.json: %v", err)
		}
		if proofDoc.GitOpsGate == nil || !proofDoc.GitOpsGate.Passed {
			t.Fatalf("expected GitOpsGate passed in validation-proof.json")
		}
		if proofDoc.ValidationReport == nil || proofDoc.ValidationReport.OverallVerdict != domain.LayerPass {
			t.Fatalf("expected ValidationReport adapted from StackOpsReport")
		}

		if err := VerifyAuditBundle(outDir); err != nil {
			t.Fatalf("VerifyAuditBundle failed on clean bundle: %v", err)
		}
	})

	t.Run("detects 1-byte modification", func(t *testing.T) {
		for _, targetFile := range []string{FileDecisionsTSV, FileSBOMSLSAReceipt, FileValidationProof} {
			outDir := filepath.Join(t.TempDir(), "tamper-1byte")
			if _, err := ExportAuditBundle(context.Background(), outDir, input); err != nil {
				t.Fatalf("ExportAuditBundle: %v", err)
			}

			targetPath := filepath.Join(outDir, targetFile)
			data, err := os.ReadFile(targetPath)
			if err != nil {
				t.Fatalf("read %s: %v", targetFile, err)
			}
			data[len(data)/2] ^= 0x01 // Flip 1 bit (1-byte modification).
			if err := os.WriteFile(targetPath, data, 0o644); err != nil {
				t.Fatalf("write modified %s: %v", targetFile, err)
			}

			err = VerifyAuditBundle(outDir)
			if !errors.Is(err, ErrBundleTampered) {
				t.Fatalf("expected ErrBundleTampered for 1-byte tamper on %s, got %v", targetFile, err)
			}
		}
	})

	t.Run("detects missing file", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "missing-file")
		if _, err := ExportAuditBundle(context.Background(), outDir, input); err != nil {
			t.Fatalf("ExportAuditBundle: %v", err)
		}
		if err := os.Remove(filepath.Join(outDir, FileKetchupBriefing)); err != nil {
			t.Fatalf("remove file: %v", err)
		}
		if err := VerifyAuditBundle(outDir); !errors.Is(err, ErrMissingBundleFile) {
			t.Fatalf("expected ErrMissingBundleFile, got %v", err)
		}
	})

	t.Run("detects extra untrusted file", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "extra-file")
		if _, err := ExportAuditBundle(context.Background(), outDir, input); err != nil {
			t.Fatalf("ExportAuditBundle: %v", err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "untrusted-payload.sh"), []byte("#!/bin/sh\n"), 0o644); err != nil {
			t.Fatalf("write extra file: %v", err)
		}
		if err := VerifyAuditBundle(outDir); !errors.Is(err, ErrUntrustedBundleFile) {
			t.Fatalf("expected ErrUntrustedBundleFile, got %v", err)
		}
	})

	t.Run("detects truncated manifest.sha256", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "truncated-manifest")
		if _, err := ExportAuditBundle(context.Background(), outDir, input); err != nil {
			t.Fatalf("ExportAuditBundle: %v", err)
		}
		manifestPath := filepath.Join(outDir, FileManifestSHA256)
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatalf("read manifest: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if err := os.WriteFile(manifestPath, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o644); err != nil {
			t.Fatalf("truncate manifest: %v", err)
		}
		if err := VerifyAuditBundle(outDir); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})
}

func TestExportAuditBundleFailClosedSecretScan(t *testing.T) {
	repo := testSGTSRepo()
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

	cleanInput := BundleInput{
		Repo: repo,
		Decisions: []domain.DecisionRow{
			{
				Timestamp: now,
				Phase:     "verify",
				Decision:  "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				Why:       "verified against github.ibm.com and gitlab.sgts.gov",
				Evidence:  "Authorization: Bearer [REDACTED]; Set-Cookie: session=REDACTED",
				Result:    "PASS",
			},
		},
		CreatedAt: now,
	}

	cleanDir := filepath.Join(t.TempDir(), "clean-bundle")
	if _, err := ExportAuditBundle(context.Background(), cleanDir, cleanInput); err != nil {
		t.Fatalf("expected clean bundle with SHA-256 and [REDACTED] to succeed, got %v", err)
	}
	if err := VerifyAuditBundle(cleanDir); err != nil {
		t.Fatalf("VerifyAuditBundle(cleanDir): %v", err)
	}

	secretCases := []struct {
		name   string
		secret string
	}{
		{name: "gitlab pat", secret: "glpat-FakeSecretToken123456"},
		{name: "github pat", secret: "ghp_1234567890abcdefghijklmnop"},
		{name: "private key header", secret: "-----BEGIN RSA PRIVATE KEY-----"},
		{name: "aws access key", secret: "AKIAIOSFODNN7EXAMPLE"},
		{name: "unredacted bearer", secret: "Authorization: Bearer live-secret-jwt-payload-999"},
		{name: "unredacted set-cookie", secret: "Set-Cookie: sid=live-session-cookie-abc"},
	}

	for _, tc := range secretCases {
		t.Run(tc.name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "aborted-bundle")
			dirty := cleanInput
			dirty.Decisions = []domain.DecisionRow{
				{
					Timestamp: now,
					Phase:     "audit",
					Decision:  "leaked payload",
					Why:       "accidental secret capture",
					Evidence:  tc.secret,
					Result:    "FAIL",
				},
			}
			_, err := ExportAuditBundle(context.Background(), outDir, dirty)
			if !errors.Is(err, ErrBundleSecretLeak) {
				t.Fatalf("expected ErrBundleSecretLeak for %s, got %v", tc.name, err)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error echoed raw secret literal %q: %v", tc.secret, err)
			}
			if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected fail-closed export to leave zero files/dir at %s, statErr=%v", outDir, statErr)
			}
		})
	}
}
