package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookInterlockInactiveRepoAllows(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "unmanaged-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{
		"hook", "pre-stop",
		"--data-dir", dataDir,
		"--repo-dir", repoDir,
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"allow"`) {
		t.Fatalf("expected allow on inactive repo, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestHookInterlockSoftModeRedlineAndCap(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "managed-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".relman.yaml"), []byte("interlockMode: soft\n"), 0o644); err != nil {
		t.Fatalf("write .relman.yaml: %v", err)
	}
	srcPath := filepath.Join(repoDir, "worker.go")
	if err := os.WriteFile(srcPath, []byte("package worker\nfunc f() {\n\t//nolint:errcheck\n}\n"), 0o600); err != nil {
		t.Fatalf("write worker.go: %v", err)
	}

	editPayload := []byte(`{"toolCall":{"name":"edit_file","args":{"path":"worker.go"}}}`)
	var out, errBuf bytes.Buffer
	code := run([]string{
		"hook", "post-tool-use",
		"--data-dir", dataDir,
		"--repo-dir", repoDir,
	}, bytes.NewReader(editPayload), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "[relman-interlock]") || !strings.Contains(out.String(), "//nolint") {
		t.Fatalf("expected post-tool-use redline advisory, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	for attempt := 1; attempt <= 2; attempt++ {
		out.Reset()
		code = run([]string{
			"hook", "pre-stop",
			"--data-dir", dataDir,
			"--repo-dir", repoDir,
		}, &bytes.Buffer{}, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"deny"`) {
			t.Fatalf("soft pre-stop #%d expected deny, got code=%d out=%s", attempt, code, out.String())
		}
	}

	out.Reset()
	code = run([]string{
		"hook", "pre-stop",
		"--data-dir", dataDir,
		"--repo-dir", repoDir,
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"allow"`) {
		t.Fatalf("soft pre-stop #3 expected anti-deadlock allow, got code=%d out=%s", code, out.String())
	}

	out.Reset()
	code = run([]string{"hook", "post-tool-use", "--data-dir", dataDir, "--repo-dir", repoDir}, bytes.NewReader(editPayload), &out, &errBuf)
	if code != 0 {
		t.Fatalf("post-tool-use re-edit failed: %s", errBuf.String())
	}

	testCmdPayload := []byte(`{"toolCall":{"name":"run_command","args":{"commandLine":"go test ./..."}},"exitCode":0}`)
	out.Reset()
	code = run([]string{"hook", "post-tool-use", "--data-dir", dataDir, "--repo-dir", repoDir}, bytes.NewReader(testCmdPayload), &out, &errBuf)
	if code != 0 {
		t.Fatalf("post-tool-use command failed: %s", errBuf.String())
	}

	out.Reset()
	code = run([]string{"hook", "pre-stop", "--data-dir", dataDir, "--repo-dir", repoDir}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"allow"`) {
		t.Fatalf("pre-stop after passing go test expected allow, got out=%s", out.String())
	}
}

func TestHookInterlockStrictContractAndClaudeHost(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "strict-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".relman.yaml"), []byte("interlockMode: strict\n"), 0o644); err != nil {
		t.Fatalf("write .relman.yaml: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{
		"hook", "contract",
		"--repo-dir", repoDir,
		"--task-id", "T-100",
		"--check", "go test ./...",
		"--file", "report.txt",
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("hook contract failed: %s", errBuf.String())
	}

	for attempt := 1; attempt <= 3; attempt++ {
		out.Reset()
		code = run([]string{
			"hook", "pre-stop",
			"--host", "claude-code",
			"--data-dir", dataDir,
			"--repo-dir", repoDir,
		}, &bytes.Buffer{}, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"decision":"block"`) || !strings.Contains(out.String(), "[relman-interlock strict]") {
			t.Fatalf("strict pre-stop #%d expected claude-code block, got code=%d out=%s", attempt, code, out.String())
		}
	}

	t.Setenv("RELMAN_INTERLOCK_BYPASS", "1")
	out.Reset()
	code = run([]string{
		"hook", "pre-stop",
		"--host", "claude-code",
		"--data-dir", dataDir,
		"--repo-dir", repoDir,
	}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("strict pre-stop with bypass expected '{}', got %s", out.String())
	}
	t.Setenv("RELMAN_INTERLOCK_BYPASS", "")

	if err := os.WriteFile(filepath.Join(repoDir, "report.txt"), []byte("verified\n"), 0o600); err != nil {
		t.Fatalf("write report.txt: %v", err)
	}
	bashPayload := []byte(`{"tool_name":"Bash","tool_input":{"command":"go test ./..."},"exit_code":0}`)
	out.Reset()
	code = run([]string{"hook", "post-tool-use", "--host", "claude-code", "--data-dir", dataDir, "--repo-dir", repoDir}, bytes.NewReader(bashPayload), &out, &errBuf)
	if code != 0 {
		t.Fatalf("claude-code post-tool-use failed: %s", errBuf.String())
	}

	out.Reset()
	code = run([]string{"hook", "pre-stop", "--host", "claude-code", "--data-dir", dataDir, "--repo-dir", repoDir}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("strict pre-stop after contract satisfied expected '{}', got %s", out.String())
	}

	if err := saveInterlockState(dataDir, interlockState{DirtyFiles: []string{"stale.go"}}); err != nil {
		t.Fatalf("saveInterlockState: %v", err)
	}
	out.Reset()
	code = run([]string{"hook", "session-start", "--data-dir", dataDir, "--repo-dir", repoDir}, &bytes.Buffer{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("session-start failed: %s", errBuf.String())
	}
	if loaded := loadInterlockState(dataDir); len(loaded.DirtyFiles) != 0 {
		t.Fatalf("session-start did not clear dirty files: %+v", loaded)
	}
}
