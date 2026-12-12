package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDocSyncPassesOnLiveRepo(t *testing.T) {
	violations, err := checkDocSync(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("checkDocSync on live repo error: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected 0 doc-sync violations on live repo, got:\n%s", strings.Join(violations, "\n"))
	}
}

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func buildSyntheticSyncRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, root, "internal/mcp/tools.go", `package mcp
type Tool struct { Name string }
var list = []Tool{{Name: "relman_status"}}
`)
	writeFixtureFile(t, root, "cmd/relman/main.go", `package main
func run(rest []string) int {
	switch rest[0] {
	case "check":
		return 0
	}
	return 1
}
func printFullUsage() string { return "check" }
`)
	writeFixtureFile(t, root, "internal/domain/v2.go", `package domain
type ReviewLayer string
const LayerDeslop ReviewLayer = "deslop"
`)
	writeFixtureFile(t, root, "internal/validate/probes.go", `package validate
type HTTPProbeKind string
const HTTPProbeHealth HTTPProbeKind = "http-health"
`)
	writeFixtureFile(t, root, "plugins/antigravity/plugin.json", `{"logo": "assets/logo.svg"}`)
	writeFixtureFile(t, root, "plugins/antigravity/assets/logo.svg", "<svg/>")
	writeFixtureFile(t, root, "plugins/antigravity/skills/relman/SKILL.md", "# skill\n")
	writeFixtureFile(t, root, "plugins/claude-code/skills/relman/SKILL.md", "# skill\n")
	writeFixtureFile(t, root, "design.md", "## Review\nLayer: deslop\n")
	writeFixtureFile(t, root, "README.md", "# Demo\nUses `relman_status`, `relman check`, `deslop`, and `http-health`.\n")
	return root
}

func TestCheckDocSyncFalsifiability(t *testing.T) {
	cleanRoot := buildSyntheticSyncRepo(t)
	if v, err := checkDocSync(cleanRoot); err != nil || len(v) != 0 {
		t.Fatalf("expected clean synthetic fixture to pass, err=%v violations=%v", err, v)
	}

	t.Run("missing registered MCP tool fails", func(t *testing.T) {
		r := buildSyntheticSyncRepo(t)
		writeFixtureFile(t, r, "README.md", "# Demo\nUses `relman check`, `deslop`, and `http-health`.\n")
		v, err := checkDocSync(r)
		if err != nil || !containsViolation(v, "relman_status") {
			t.Fatalf("expected violation for missing relman_status, err=%v v=%v", err, v)
		}
	})

	t.Run("phantom MCP tool in README fails", func(t *testing.T) {
		r := buildSyntheticSyncRepo(t)
		writeFixtureFile(t, r, "README.md", "# Demo\nUses `relman_status`, `relman_ghost_tool`, `relman check`, `deslop`, and `http-health`.\n")
		v, err := checkDocSync(r)
		if err != nil || !containsViolation(v, "relman_ghost_tool") {
			t.Fatalf("expected violation for phantom relman_ghost_tool, err=%v v=%v", err, v)
		}
	})

	t.Run("phantom CLI subcommand in README fails", func(t *testing.T) {
		r := buildSyntheticSyncRepo(t)
		writeFixtureFile(t, r, "README.md", "# Demo\nUses `relman_status`, `relman check`, `relman ghostcmd`, `deslop`, and `http-health`.\n")
		v, err := checkDocSync(r)
		if err != nil || !containsViolation(v, "relman ghostcmd") {
			t.Fatalf("expected violation for phantom relman ghostcmd, err=%v v=%v", err, v)
		}
	})

	t.Run("missing ReviewLayer in design.md fails", func(t *testing.T) {
		r := buildSyntheticSyncRepo(t)
		writeFixtureFile(t, r, "design.md", "# Empty design\n")
		v, err := checkDocSync(r)
		if err != nil || !containsViolation(v, "deslop") {
			t.Fatalf("expected violation for missing layer in design.md, err=%v v=%v", err, v)
		}
	})

	t.Run("missing plugin logo fails", func(t *testing.T) {
		r := buildSyntheticSyncRepo(t)
		if err := os.Remove(filepath.Join(r, "plugins", "antigravity", "assets", "logo.svg")); err != nil {
			t.Fatalf("remove logo: %v", err)
		}
		v, err := checkDocSync(r)
		if err != nil || !containsViolation(v, "logo.svg") {
			t.Fatalf("expected violation for missing logo.svg, err=%v v=%v", err, v)
		}
	})
}

func containsViolation(violations []string, needle string) bool {
	for _, v := range violations {
		if strings.Contains(v, needle) {
			return true
		}
	}
	return false
}
