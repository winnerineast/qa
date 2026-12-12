package review

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestRunStaticLintersRealGoVet(t *testing.T) {
	dir := t.TempDir()
	goMod := "module example.com/lintfixture\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	badGo := "package main\n\nimport \"fmt\"\n\nfunc main() {\n\t_ = fmt.Sprintf(\"%d\", \"not-an-int\")\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(badGo), 0o600); err != nil {
		t.Fatalf("write bad main.go: %v", err)
	}

	rep, err := RunStaticLinters(context.Background(), LintConfig{
		RepoRoot: dir,
		Enabled:  []string{"go-vet"},
	})
	if err != nil {
		t.Fatalf("RunStaticLinters(bad) error: %v", err)
	}
	if len(rep.Tools) != 1 || rep.Tools[0].Status != "fail" {
		t.Fatalf("expected go-vet fail status on printf mismatch, got %+v", rep.Tools)
	}
	if len(rep.Findings) == 0 || rep.Findings[0].File != "main.go" || rep.Findings[0].Line <= 0 {
		t.Fatalf("expected parsed main.go line finding from go vet, got %+v", rep.Findings)
	}

	cleanGo := "package main\n\nimport \"fmt\"\n\nfunc main() {\n\t_ = fmt.Sprintf(\"%s\", \"ok\")\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(cleanGo), 0o600); err != nil {
		t.Fatalf("write clean main.go: %v", err)
	}
	cleanRep, err := RunStaticLinters(context.Background(), LintConfig{
		RepoRoot: dir,
		Enabled:  []string{"go-vet"},
	})
	if err != nil {
		t.Fatalf("RunStaticLinters(clean) error: %v", err)
	}
	if len(cleanRep.Tools) != 1 || cleanRep.Tools[0].Status != "pass" || len(cleanRep.Findings) != 0 {
		t.Fatalf("expected clean go-vet pass with 0 findings, got %+v", cleanRep)
	}
}

func TestRunStaticLintersRealPyCompileAndExcludes(t *testing.T) {
	if _, ok := findPythonBinary("", exec.LookPath); !ok {
		t.Skip("real python interpreter not available")
	}

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "app"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".venv"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[project]\nname='fixture'\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "app", "broken.py"), []byte("def broken(:\n    return 1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, ".venv", "ignored.py"), []byte("def ignored(:\n    return 2\n"), 0o600)

	rep, err := RunStaticLinters(context.Background(), LintConfig{
		RepoRoot:     dir,
		ChangedFiles: []string{"app/broken.py", ".venv/ignored.py"},
		Enabled:      []string{"py-compile"},
	})
	if err != nil {
		t.Fatalf("RunStaticLinters(py-compile) error: %v", err)
	}
	if len(rep.Tools) != 1 || rep.Tools[0].Status != "fail" {
		t.Fatalf("expected py-compile fail status, got %+v", rep.Tools)
	}
	if len(rep.Findings) == 0 || rep.Findings[0].File != "app/broken.py" {
		t.Fatalf("expected app/broken.py syntax finding from py-compile, got %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.File, ".venv") {
			t.Fatalf("excluded .venv path leaked into py-compile findings: %+v", f)
		}
	}

	// Clean Python file passes py-compile with 0 findings.
	_ = os.WriteFile(filepath.Join(dir, "app", "broken.py"), []byte("def fixed():\n    return 1\n"), 0o600)
	cleanRep, err := RunStaticLinters(context.Background(), LintConfig{
		RepoRoot:     dir,
		ChangedFiles: []string{"app/broken.py"},
		Enabled:      []string{"py-compile"},
	})
	if err != nil {
		t.Fatalf("RunStaticLinters(py-compile clean) error: %v", err)
	}
	if len(cleanRep.Tools) != 1 || cleanRep.Tools[0].Status != "pass" || len(cleanRep.Findings) != 0 {
		t.Fatalf("expected clean py-compile pass with 0 findings, got %+v", cleanRep)
	}
}

type mockLintExecutor struct {
	outcomes map[string]ProofExecution
}

func (m *mockLintExecutor) Execute(_ context.Context, _ string, command string) ProofExecution {
	for key, val := range m.outcomes {
		if strings.Contains(command, key) {
			return val
		}
	}
	return ProofExecution{Proven: false, ExitCode: 0}
}

func TestRunStaticLintersMockParsersAndUnavailable(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".venv-tools"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("pytest\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "mod.py"), []byte("import os\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "ui.js"), []byte("x = 1;\n"), 0o600)

	fakeLook := func(name string) (string, error) {
		switch name {
		case "ruff", "eslint":
			return "/usr/bin/" + name, nil
		default:
			return "", exec.ErrNotFound
		}
	}

	execMock := &mockLintExecutor{
		outcomes: map[string]ProofExecution{
			"ruff": {
				Proven:   true,
				ExitCode: 1,
				Output:   "pkg/mod.py:1:1: F401 `os` imported but unused\n.venv-tools/lib.py:9:1: E999 should be filtered",
			},
			"eslint": {
				Proven:   true,
				ExitCode: 1,
				Output:   "pkg/ui.js: line 1, col 1, Error - 'x' is not defined. (no-undef)",
			},
		},
	}

	rep, err := RunStaticLinters(context.Background(), LintConfig{
		RepoRoot:     dir,
		ChangedFiles: []string{"pkg/mod.py", "pkg/ui.js"},
		LookPath:     fakeLook,
		Executor:     execMock,
	})
	if err != nil {
		t.Fatalf("RunStaticLinters(mock) error: %v", err)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 non-excluded findings (ruff + eslint), got %+v", rep.Findings)
	}
	if rep.Findings[0].File != "pkg/mod.py" || rep.Findings[1].File != "pkg/ui.js" {
		t.Fatalf("unexpected parsed findings: %+v", rep.Findings)
	}

	sawUnavail := false
	for _, tool := range rep.Tools {
		if tool.Tool == "bandit" && tool.Status == "unavailable" {
			sawUnavail = true
		}
	}
	if !sawUnavail {
		t.Fatalf("expected unavailable status for uninstalled bandit, got %+v", rep.Tools)
	}
}

func TestHonestSkippedSemanticsForUnconfiguredLayers(t *testing.T) {
	cleanDiff := strings.Join([]string{
		"diff --git a/pkg/ok.go b/pkg/ok.go",
		"--- a/pkg/ok.go",
		"+++ b/pkg/ok.go",
		"@@ -1,1 +1,4 @@",
		"+package pkg",
		"+// Hello greets.",
		"+func Hello() string { return \"hi\" }",
	}, "\n")

	matrix, err := RunReview(context.Background(), ReviewRequest{
		Target:  "honest-skip-check",
		RawDiff: cleanDiff,
	})
	if err != nil {
		t.Fatalf("RunReview error: %v", err)
	}
	wantSkipped := map[domain.ReviewLayer]bool{
		domain.LayerInterrogate: true,
		domain.LayerBotTriage:   true,
		domain.LayerAuditTrail:  true,
	}
	for _, lr := range matrix.Layers {
		if wantSkipped[lr.Layer] && lr.Verdict != domain.LayerSkipped {
			t.Errorf("unconfigured layer %s = %q, want SKIPPED (never fake PASS)", lr.Layer, lr.Verdict)
		}
		if !wantSkipped[lr.Layer] && lr.Verdict != domain.LayerPass {
			t.Errorf("clean code layer %s = %q, want PASS", lr.Layer, lr.Verdict)
		}
	}
}

func TestFindPythonBinarySkipsWindowsAppsStub(t *testing.T) {
	stubOnly := func(name string) (string, error) {
		if name == "python3" {
			return `C:\Users\me\AppData\Local\Microsoft\WindowsApps\python3.exe`, nil
		}
		return "", exec.ErrNotFound
	}
	if got, ok := findPythonBinary("", stubOnly); ok {
		t.Fatalf("expected WindowsApps stub alone not to count as available, got %q", got)
	}

	withReal := func(name string) (string, error) {
		switch name {
		case "python3":
			return `C:\Users\me\AppData\Local\Microsoft\WindowsApps\python3.exe`, nil
		case "python":
			return `C:\Python313\python.exe`, nil
		default:
			return "", exec.ErrNotFound
		}
	}
	got, ok := findPythonBinary("", withReal)
	if !ok || got != `C:\Python313\python.exe` {
		t.Fatalf("expected findPythonBinary to skip WindowsApps stub and select real python.exe, got (%q, %v)", got, ok)
	}
}

func TestRunStaticLintersDeslopPleaseJSONAndKeyMapping(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/dp\n\ngo 1.24\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".venv"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "queue.go"), []byte("package pkg\n"), 0o600)

	jsonOut := `{
  "ok": false,
  "count": 3,
  "diagnostics": [
    {"lint": "tangle", "key": "a::Foo,b::Bar", "message": "2 things know each other in a circle", "notes": ["note 1"], "file": "pkg/queue.go", "line": 12},
    {"lint": "module-cycle", "key": "a,b", "message": "2 modules cycle", "notes": [], "file": "pkg/queue.go", "line": 4},
    {"lint": "field-leak", "key": "ignored::X", "message": "excluded file leak", "notes": [], "file": ".venv/ignored.py", "line": 3}
  ]
}`
	execMock := &mockLintExecutor{
		outcomes: map[string]ProofExecution{
			"deslop-please": {Proven: true, ExitCode: 1, Output: jsonOut},
		},
	}
	fakeLook := func(name string) (string, error) {
		if name == "deslop-please" {
			return "/usr/local/bin/deslop-please", nil
		}
		return "", exec.ErrNotFound
	}

	rep, err := RunStaticLinters(context.Background(), LintConfig{
		RepoRoot: dir,
		Enabled:  []string{"deslop-please"},
		LookPath: fakeLook,
		Executor: execMock,
	})
	if err != nil {
		t.Fatalf("RunStaticLinters(deslop-please) error: %v", err)
	}
	if len(rep.Tools) != 1 || rep.Tools[0].Status != "fail" {
		t.Fatalf("expected deslop-please fail result, got %+v", rep.Tools)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 non-excluded deslop-please findings, got %+v", rep.Findings)
	}
	if rep.Findings[0].Key != "tangle:a::Foo,b::Bar" || rep.Findings[1].Key != "cycle:a,b" {
		t.Fatalf("unexpected allowlist key mapping: got %q and %q", rep.Findings[0].Key, rep.Findings[1].Key)
	}
}
