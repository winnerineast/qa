package formal

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
)

type mockFormalExec struct {
	fn func(workDir, command string) review.ProofExecution
}

func (m *mockFormalExec) Execute(_ context.Context, workDir string, command string) review.ProofExecution {
	return m.fn(workDir, command)
}

func TestRunLeanCheckDogfoodedRelmanPolicy(t *testing.T) {
	leanDir := filepath.Join("..", "..", "formal", "lean")
	res, err := RunLeanCheck(context.Background(), LeanCheckRequest{
		LeanDir:  leanDir,
		LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
	})
	if err != nil {
		t.Fatalf("RunLeanCheck(dogfood) error: %v", err)
	}
	if res.TheoremsCount != 4 {
		t.Fatalf("TheoremsCount = %d, want 4", res.TheoremsCount)
	}
	if len(res.ForbiddenHits) != 0 {
		t.Fatalf("expected 0 forbidden soundness hits in RelmanPolicy.lean, got %+v", res.ForbiddenHits)
	}
	if res.Verdict != domain.LayerSkipped || res.ToolAvailable {
		t.Fatalf("expected honest SKIPPED when lean/lake unavailable, got verdict=%q avail=%t", res.Verdict, res.ToolAvailable)
	}
}

func TestAuditLeanSourceAndKernelExecution(t *testing.T) {
	cleanWithComments := strings.Join([]string{
		"-- @relman-sync-sha abcdef123456",
		"-- Note: do not use sorry or axiom in real proofs",
		"/- nested comment /- with sorry and admit and axiom fake -/ still comment sorry -/",
		"import Mathlib.Data.List.Basic",
		"",
		"def msg : String := \"sorry axiom unsafe\"",
		"",
		"theorem policy_holds : 1 + 1 = 2 := by",
		"  rfl",
	}, "\n")

	audit := AuditLeanSource("Proof.lean", cleanWithComments, "abcdef123456", nil)
	if len(audit.ForbiddenHits) != 0 {
		t.Fatalf("comment/string stripping failed; unexpected hits: %+v", audit.ForbiddenHits)
	}
	if !audit.UsesMathlib || len(audit.Theorems) != 1 || audit.Theorems[0] != "policy_holds" || audit.SyncDrift {
		t.Fatalf("unexpected clean audit metadata: %+v", audit)
	}

	dirtyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirtyDir, "lakefile.toml"), []byte("name = \"dirty\"\n"), 0o600)
	dirtyLean := strings.Join([]string{
		"-- @relman-sync-sha deadbeef1111",
		"axiom unvetted_backdoor : False",
		"theorem cheat : False := by",
		"  sorry",
	}, "\n")
	_ = os.WriteFile(filepath.Join(dirtyDir, "Cheat.lean"), []byte(dirtyLean), 0o600)

	dirtyRes, err := RunLeanCheck(context.Background(), LeanCheckRequest{
		LeanDir:         dirtyDir,
		ExpectedSyncSHA: "cafebabe2222",
		LookPath:        func(string) (string, error) { return "/usr/bin/lake", nil },
		Executor: &mockFormalExec{fn: func(_, _ string) review.ProofExecution {
			t.Fatal("executor must not run when static soundness audit already detected sorry/axiom")
			return review.ProofExecution{}
		}},
	})
	if err != nil {
		t.Fatalf("RunLeanCheck(dirty) error: %v", err)
	}
	if dirtyRes.Verdict != domain.LayerFail || dirtyRes.VerificationLevel != domain.VerifyFailed {
		t.Fatalf("expected FAIL + verifier-failed on sorry/axiom, got verdict=%q level=%q", dirtyRes.Verdict, dirtyRes.VerificationLevel)
	}
	if len(dirtyRes.ForbiddenHits) != 2 {
		t.Fatalf("expected 2 forbidden hits (axiom + sorry), got %+v", dirtyRes.ForbiddenHits)
	}

	// Clean Mathlib project with mocked `lake build` passing.
	cleanDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(cleanDir, "lakefile.toml"), []byte("name = \"mathlib_proofs\"\n[[require]]\nname = \"mathlib\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cleanDir, "Spec.lean"), []byte(cleanWithComments), 0o600)

	passRes, err := RunLeanCheck(context.Background(), LeanCheckRequest{
		LeanDir:         cleanDir,
		ExpectedSyncSHA: "abcdef123456",
		LookPath: func(bin string) (string, error) {
			if bin == "lake" {
				return "/usr/bin/lake", nil
			}
			return "", exec.ErrNotFound
		},
		Executor: &mockFormalExec{fn: func(_, cmd string) review.ProofExecution {
			if !strings.Contains(cmd, "build") {
				t.Fatalf("expected lake build command, got %q", cmd)
			}
			return review.ProofExecution{ExitCode: 0, Output: "Build completed successfully."}
		}},
	})
	if err != nil {
		t.Fatalf("RunLeanCheck(pass) error: %v", err)
	}
	if passRes.Verdict != domain.LayerPass || passRes.VerificationLevel != domain.VerifyFormalChecked || !passRes.UsesMathlib {
		t.Fatalf("expected PASS + formal-checked + usesMathlib, got %+v", passRes)
	}

	// Compiler warning "declaration uses 'sorry'" must still fail.
	warnRes, err := RunLeanCheck(context.Background(), LeanCheckRequest{
		LeanDir:  cleanDir,
		LookPath: func(bin string) (string, error) { return "/usr/bin/" + bin, nil },
		Executor: &mockFormalExec{fn: func(_, _ string) review.ProofExecution {
			return review.ProofExecution{ExitCode: 0, Output: "warning: declaration uses 'sorry'"}
		}},
	})
	if err != nil {
		t.Fatalf("RunLeanCheck(warn sorry) error: %v", err)
	}
	if warnRes.Verdict != domain.LayerFail {
		t.Fatalf("expected FAIL when lake build warns about sorry, got %+v", warnRes)
	}
}

func TestRunTLACheckDiscoveryMockAndCounterexample(t *testing.T) {
	dir := t.TempDir()
	tlaContent := strings.Join([]string{
		`\* @relman-sync-sha aabbcc112233`,
		`---- MODULE QueueLock ----`,
		`EXTENDS Naturals`,
		`VARIABLE state`,
		`Init == state = "Idle"`,
		`Next == state' = "Active"`,
		`Safety == state # "Corrupt"`,
		`====`,
	}, "\n")
	cfgContent := "INIT Init\nNEXT Next\nINVARIANT Safety\n"
	_ = os.WriteFile(filepath.Join(dir, "QueueLock.tla"), []byte(tlaContent), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "QueueLock.cfg"), []byte(cfgContent), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, ".venv"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".venv", "Ignored.tla"), []byte("broken\n"), 0o600)

	// 1. Missing TLC yields honest SKIPPED + ignores .venv/Ignored.tla.
	skipRes, err := RunTLACheck(context.Background(), TLACheckRequest{
		RepoRoot: dir,
		LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
	})
	if err != nil {
		t.Fatalf("RunTLACheck(skip) error: %v", err)
	}
	if skipRes.Verdict != domain.LayerSkipped || len(skipRes.Modules) != 1 || skipRes.Modules[0].ModuleName != "QueueLock" {
		t.Fatalf("expected 1 QueueLock module SKIPPED, got %+v", skipRes)
	}

	// 2. Sync drift + mock TLC pass.
	passRes, err := RunTLACheck(context.Background(), TLACheckRequest{
		RepoRoot:        dir,
		ExpectedSyncSHA: "ffffffff0000",
		LookPath: func(bin string) (string, error) {
			if bin == "tlc" {
				return "/usr/bin/tlc", nil
			}
			return "", exec.ErrNotFound
		},
		Executor: &mockFormalExec{fn: func(_, _ string) review.ProofExecution {
			return review.ProofExecution{
				ExitCode: 0,
				Output:   "Model checking completed. No error has been found.\n12 states generated, 4 distinct states found, 0 states left on queue.",
			}
		}},
	})
	if err != nil {
		t.Fatalf("RunTLACheck(pass) error: %v", err)
	}
	if passRes.Verdict != domain.LayerPassNotes || !passRes.Modules[0].SyncDrift || passRes.Modules[0].StatesGenerated != 12 {
		t.Fatalf("expected PASS+NOTES with SyncDrift and 12 states, got %+v", passRes)
	}

	// 3. Mock TLC invariant violation parses counterexample steps.
	failRes, err := RunTLACheck(context.Background(), TLACheckRequest{
		RepoRoot: dir,
		LookPath: func(bin string) (string, error) {
			if bin == "tlc" {
				return "/usr/bin/tlc", nil
			}
			return "", exec.ErrNotFound
		},
		Executor: &mockFormalExec{fn: func(_, _ string) review.ProofExecution {
			return review.ProofExecution{
				Proven:   true,
				ExitCode: 12,
				Output:   "Error: Invariant Safety is violated.\nState 1: <Initial predicate>\nstate = \"Idle\"\nState 2: <Next>\nstate = \"Corrupt\"\n",
			}
		}},
	})
	if err != nil {
		t.Fatalf("RunTLACheck(fail) error: %v", err)
	}
	if failRes.Verdict != domain.LayerFail || failRes.Modules[0].ViolatedInvariant != "Safety" || len(failRes.Modules[0].Counterexample) != 2 {
		t.Fatalf("expected FAIL + Safety + 2 counterexample states, got %+v", failRes)
	}
}
