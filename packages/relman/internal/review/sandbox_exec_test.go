package review

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSafeCommandExecutorRejectsShellInjectionAndUnsafeCommands(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	exec := &SafeCommandExecutor{Timeout: 10 * time.Second}

	unsafeCases := []struct {
		name string
		cmd  string
	}{
		{name: "shell and-chain", cmd: "go test ./... && rm -rf /"},
		{name: "shell semicolon chain", cmd: "go test ./... ; whoami"},
		{name: "shell pipe", cmd: "go test ./... | cat"},
		{name: "subshell dollar parens", cmd: "go test $(cat /etc/passwd)"},
		{name: "subshell backtick", cmd: "go test `id`"},
		{name: "output redirect", cmd: "go test ./... > out.txt"},
		{name: "newline injection", cmd: "go test ./...\nwhoami"},
		{name: "disallowed curl", cmd: "curl https://example.com"},
		{name: "disallowed bash", cmd: "bash -c ls"},
		{name: "disallowed powershell", cmd: "powershell -Command Get-ChildItem"},
		{name: "absolute shell binary", cmd: "/bin/sh -c true"},
		{name: "go test exec flag", cmd: "go test -exec=sh ./..."},
		{name: "go test toolexec flag", cmd: "go test -toolexec mytool ./..."},
		{name: "relative parent traversal", cmd: "go test ../secret"},
		{name: "pytest parent traversal", cmd: "pytest ../../etc/passwd"},
		{name: "abs path outside workdir", cmd: "pytest " + filepath.Join(t.TempDir(), "escape_test.py")},
		{name: "unclosed quote", cmd: `go test -run "TestUnclosed`},
	}

	for _, tc := range unsafeCases {
		t.Run(tc.name, func(t *testing.T) {
			res := exec.Execute(ctx, workDir, tc.cmd)
			if res.Proven {
				t.Fatalf("unsafe command %q unexpectedly marked Proven=true", tc.cmd)
			}
			if !errors.Is(res.Err, ErrUnsafeCommand) {
				t.Fatalf("unsafe command %q err = %v, want ErrUnsafeCommand", tc.cmd, res.Err)
			}
		})
	}
}

func TestSafeCommandExecutorAllowsValidCommandsAndDotDotDotPattern(t *testing.T) {
	workDir := t.TempDir()
	validCmds := []string{
		"go test -run TestAuth ./internal/...",
		"go test ./...",
		"go vet ./...",
		"go version",
		"pytest tests/test_auth.py -k foo",
		"python -m pytest tests/test_auth.py",
		"python3 -m unittest discover",
		"python -m py_compile app/main.py",
		"npm test",
		"npx tsc --noEmit",
		"node --test",
		"cargo test",
		"cargo check",
	}

	for _, cmd := range validCmds {
		argv, err := ParseSafeArgv(cmd)
		if err != nil {
			t.Fatalf("ParseSafeArgv(%q) unexpected error: %v", cmd, err)
		}
		if err := ValidateSafeArgv(argv, workDir, nil); err != nil {
			t.Fatalf("ValidateSafeArgv(%q) unexpected error: %v", cmd, err)
		}
	}
}

func TestScrubSecretEnvRemovesCredentialsAndPreservesRuntime(t *testing.T) {
	rawEnv := []string{
		"PATH=/usr/bin:/bin",
		"GOPATH=/tmp/gopath",
		"GITHUB_TOKEN=ghp_secret",
		"RELMAN_GITHUB_TOKEN=ghp_relman",
		"RELMAN_GITLAB_TOKEN=glpat-relman",
		"GITLAB_TOKEN=glpat-abc",
		"RELMAN_INTERROGATE_API_KEY=sk-test-key",
		"OPENAI_API_KEY=sk-openai",
		"AWS_SECRET_ACCESS_KEY=aws-secret",
		"CUSTOM_SERVICE_SECRET=top-secret",
		"SAFE_FEATURE_FLAG=true",
	}
	scrubbed := ScrubSecretEnv(rawEnv)
	joined := strings.Join(scrubbed, "\n")

	for _, leaked := range []string{
		"GITHUB_TOKEN", "RELMAN_GITHUB_TOKEN", "RELMAN_GITLAB_TOKEN",
		"GITLAB_TOKEN", "RELMAN_INTERROGATE_API_KEY", "OPENAI_API_KEY",
		"AWS_SECRET_ACCESS_KEY", "CUSTOM_SERVICE_SECRET",
	} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("ScrubSecretEnv retained secret variable %s", leaked)
		}
	}
	for _, kept := range []string{"PATH=/usr/bin:/bin", "GOPATH=/tmp/gopath", "SAFE_FEATURE_FLAG=true"} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("ScrubSecretEnv dropped non-secret entry %s", kept)
		}
	}
}

func TestSafeCommandExecutorLiveGoTestAndEnvScrubbing(t *testing.T) {
	ctx := context.Background()
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module safe.local/repro\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	testSrc := strings.Join([]string{
		"package repro",
		"import (",
		`	"os"`,
		`	"testing"`,
		")",
		"func TestReproFailsAndChecksEnv(t *testing.T) {",
		`	if v := os.Getenv("RELMAN_INTERROGATE_API_KEY"); v != "" {`,
		`		t.Fatalf("leaked secret env: %s", v)`,
		"	}",
		`	t.Fatal("confirmed bug repro")`,
		"}",
		"func TestPassingCheck(t *testing.T) {",
		`	if v := os.Getenv("GITHUB_TOKEN"); v != "" {`,
		`		t.Fatalf("leaked GITHUB_TOKEN: %s", v)`,
		"	}",
		"}",
	}, "\n")
	if err := os.WriteFile(filepath.Join(modDir, "repro_test.go"), []byte(testSrc), 0o600); err != nil {
		t.Fatalf("write repro_test.go: %v", err)
	}

	t.Setenv("RELMAN_INTERROGATE_API_KEY", "super-secret-value")
	t.Setenv("GITHUB_TOKEN", "ghp-super-secret")

	exec := &SafeCommandExecutor{Timeout: 30 * time.Second}
	failRes := exec.Execute(ctx, modDir, "go test . -run TestReproFailsAndChecksEnv")
	if !failRes.Proven || failRes.ExitCode == 0 {
		t.Fatalf("expected failing go test to produce Proven=true, got %+v", failRes)
	}
	if !strings.Contains(failRes.Output, "confirmed bug repro") {
		t.Fatalf("expected failure output message, got %q", failRes.Output)
	}
	if strings.Contains(failRes.Output, "leaked secret env") {
		t.Fatalf("secret leaked into sandbox child env: %s", failRes.Output)
	}

	passRes := exec.Execute(ctx, modDir, "go test . -run TestPassingCheck")
	if passRes.Proven || passRes.ExitCode != 0 {
		t.Fatalf("expected passing go test to produce Proven=false exit=0, got %+v", passRes)
	}
}
