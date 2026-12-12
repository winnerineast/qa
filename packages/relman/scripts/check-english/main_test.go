package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanRootPassesCleanEnglish(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "README.md"), []byte("# ReleaseManager\nPure English content.\n"))
	writeTestFile(t, filepath.Join(dir, "pkg", "app.go"), []byte("package pkg\n// Clean English comment\nfunc Ok() {}\n"))

	violations, err := scanRoot(dir)
	if err != nil {
		t.Fatalf("scanRoot failed: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected zero violations, got %+v", violations)
	}
}

func TestScanRootCatchesCJKAtExactLocation(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("line one\nok " + string(rune(0x4E2D)) + string(rune(0x6587)) + "\n")
	writeTestFile(t, filepath.Join(dir, "bad.md"), payload)

	violations, err := scanRoot(dir)
	if err != nil {
		t.Fatalf("scanRoot failed: %v", err)
	}
	if len(violations) != 2 {
		t.Fatalf("expected 2 violations, got %d (%+v)", len(violations), violations)
	}
	if violations[0].File != "bad.md" || violations[0].Line != 2 || violations[0].Col != 4 || violations[0].Rune != 0x4E2D {
		t.Fatalf("unexpected first violation: %+v", violations[0])
	}
	if violations[1].Line != 2 || violations[1].Col != 5 || violations[1].Rune != 0x6587 {
		t.Fatalf("unexpected second violation: %+v", violations[1])
	}
}

func TestScanRootSkipsIgnoredDirsAndBinaryFiles(t *testing.T) {
	dir := t.TempDir()
	cjk := []byte(string(rune(0x6D4B)))
	writeTestFile(t, filepath.Join(dir, ".git", "HEAD"), cjk)
	writeTestFile(t, filepath.Join(dir, "bin", "relman.exe"), cjk)
	writeTestFile(t, filepath.Join(dir, ".relman", "cache.txt"), cjk)
	writeTestFile(t, filepath.Join(dir, ".venv", "pyvenv.cfg"), cjk)
	writeTestFile(t, filepath.Join(dir, ".venv-tools", "site-packages", "mod.py"), cjk)
	writeTestFile(t, filepath.Join(dir, ".venv-312", "mod.py"), cjk)
	writeTestFile(t, filepath.Join(dir, "pkg.egg-info", "top_level.txt"), cjk)
	writeTestFile(t, filepath.Join(dir, "Third_Party", "dep.go"), cjk)
	writeTestFile(t, filepath.Join(dir, "workspaces", "tmp.md"), cjk)
	writeTestFile(t, filepath.Join(dir, "image.png"), append([]byte{0x89, 0x50, 0x00}, cjk...))

	violations, err := scanRoot(dir)
	if err != nil {
		t.Fatalf("scanRoot failed: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected skipped dirs and binary files to yield zero violations, got %+v", violations)
	}
}

func TestRepositoryContainsNoCJK(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	violations, err := scanRoot(repoRoot)
	if err != nil {
		t.Fatalf("scanRoot(repoRoot) failed: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("repository violates English-only rule: %+v", violations)
	}
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
