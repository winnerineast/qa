package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

func TestAntigravityPluginManifestAndAssets(t *testing.T) {
	root := repoRoot(t)
	pluginDir := filepath.Join(root, "plugins", "antigravity")

	manifestBytes, err := os.ReadFile(filepath.Join(pluginDir, "plugin.json"))
	if err != nil {
		t.Fatalf("read antigravity plugin.json: %v", err)
	}

	var rawMap map[string]any
	if err := json.Unmarshal(manifestBytes, &rawMap); err != nil {
		t.Fatalf("parse antigravity plugin.json: %v", err)
	}

	allowedKeys := map[string]bool{
		"name":             true,
		"displayName":      true,
		"version":          true,
		"description":      true,
		"author":           true,
		"homepage":         true,
		"repository":       true,
		"logo":             true,
		"suggestedPrompts": true,
		"disabled":         true,
	}
	for k := range rawMap {
		if !allowedKeys[k] {
			t.Errorf("antigravity plugin.json contains disallowed top-level key %q", k)
		}
	}

	var manifest struct {
		Name             string   `json:"name"`
		DisplayName      string   `json:"displayName"`
		Version          string   `json:"version"`
		Description      string   `json:"description"`
		Author           any      `json:"author"`
		Repository       string   `json:"repository"`
		Logo             string   `json:"logo"`
		SuggestedPrompts []string `json:"suggestedPrompts"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("unmarshal typed manifest: %v", err)
	}
	if manifest.Name != "relman" {
		t.Errorf("name = %q, want relman", manifest.Name)
	}
	if manifest.DisplayName != "ReleaseManager" {
		t.Errorf("displayName = %q, want ReleaseManager", manifest.DisplayName)
	}
	if manifest.Version != "2.0.0" {
		t.Errorf("version = %q, want 2.0.0", manifest.Version)
	}
	if strings.TrimSpace(manifest.Description) == "" {
		t.Error("description must be non-empty")
	}
	if manifest.Author == nil {
		t.Error("author must be set")
	}
	if manifest.Repository != "https://github.ibm.com/ling-li2/QA" {
		t.Errorf("repository = %q", manifest.Repository)
	}
	if len(manifest.SuggestedPrompts) < 3 {
		t.Fatalf("expected at least 3 suggestedPrompts, got %d", len(manifest.SuggestedPrompts))
	}
	for i, p := range manifest.SuggestedPrompts {
		if strings.TrimSpace(p) == "" {
			t.Errorf("suggestedPrompts[%d] is empty", i)
		}
	}
	if !strings.HasSuffix(manifest.Logo, ".svg") {
		t.Fatalf("logo %q must end with .svg", manifest.Logo)
	}
	logoBytes, err := os.ReadFile(filepath.Join(pluginDir, filepath.FromSlash(manifest.Logo)))
	if err != nil {
		t.Fatalf("read logo %q: %v", manifest.Logo, err)
	}
	if !strings.Contains(string(logoBytes), `viewBox="0 0 128 128"`) {
		t.Error("logo.svg must define viewBox=\"0 0 128 128\"")
	}

	// Ensure hooks.json is at plugin root and NOT nested under hooks/hooks.json.
	if _, err := os.Stat(filepath.Join(pluginDir, "hooks", "hooks.json")); err == nil {
		t.Fatal("antigravity hooks.json must live at plugin root, not hooks/hooks.json")
	}
	hooksBytes, err := os.ReadFile(filepath.Join(pluginDir, "hooks.json"))
	if err != nil {
		t.Fatalf("read antigravity hooks.json: %v", err)
	}
	var agyHooks map[string]struct {
		Enabled      bool `json:"enabled"`
		SessionStart []struct {
			Type    string `json:"type"`
			Command string `json:"command"`
			Timeout int    `json:"timeout"`
		} `json:"SessionStart"`
		PreToolUse []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				Timeout int    `json:"timeout"`
			} `json:"hooks"`
		} `json:"PreToolUse"`
		PostToolUse []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				Timeout int    `json:"timeout"`
			} `json:"hooks"`
		} `json:"PostToolUse"`
		Stop []struct {
			Type    string `json:"type"`
			Command string `json:"command"`
			Timeout int    `json:"timeout"`
		} `json:"Stop"`
	}
	if err := json.Unmarshal(hooksBytes, &agyHooks); err != nil {
		t.Fatalf("parse antigravity hooks.json: %v", err)
	}
	guard, ok := agyHooks["relman-andon-guard"]
	if !ok || !guard.Enabled {
		t.Fatalf("expected enabled relman-andon-guard hook, got %+v", agyHooks)
	}
	if len(guard.SessionStart) == 0 || guard.SessionStart[0].Command != "relman hook session-start" {
		t.Errorf("unexpected SessionStart hook: %+v", guard.SessionStart)
	}
	if len(guard.PreToolUse) == 0 || guard.PreToolUse[0].Matcher != "run_command" || len(guard.PreToolUse[0].Hooks) == 0 || guard.PreToolUse[0].Hooks[0].Command != "relman hook pre-tool-use" {
		t.Errorf("unexpected PreToolUse hook: %+v", guard.PreToolUse)
	}
	if len(guard.PostToolUse) == 0 || len(guard.PostToolUse[0].Hooks) == 0 || guard.PostToolUse[0].Hooks[0].Command != "relman hook post-tool-use" {
		t.Errorf("unexpected PostToolUse hook: %+v", guard.PostToolUse)
	}
	if len(guard.Stop) == 0 || guard.Stop[0].Command != "relman hook pre-stop" {
		t.Errorf("unexpected Stop hook: %+v", guard.Stop)
	}

	// Verify rules/AGENTS.md exists without YAML frontmatter and reflects v2.0.
	agentsBytes, err := os.ReadFile(filepath.Join(pluginDir, "rules", "AGENTS.md"))
	if err != nil {
		t.Fatalf("read rules/AGENTS.md: %v", err)
	}
	trimmedAgents := strings.TrimSpace(string(agentsBytes))
	if trimmedAgents == "" || strings.HasPrefix(trimmedAgents, "---") {
		t.Fatal("rules/AGENTS.md must be non-empty plain Markdown with NO YAML frontmatter")
	}
	for _, want := range []string{"23 MCP tools", "relman_run_review", "relman_validate_app", "relman_ketchup_briefing", "relman_formal_check", "relman_evolve_gate", "ProdPolicyLock"} {
		if !strings.Contains(trimmedAgents, want) {
			t.Errorf("rules/AGENTS.md missing v2.0 reference %q", want)
		}
	}

	// Verify mcp_config.json.
	validateMCPConfigFile(t, filepath.Join(pluginDir, "mcp_config.json"))

	// Verify README.md exists and documents v2.0.
	readmeBytes, err := os.ReadFile(filepath.Join(pluginDir, "README.md"))
	if err != nil || strings.TrimSpace(string(readmeBytes)) == "" {
		t.Fatalf("antigravity README.md missing or empty: %v", err)
	}
	if !strings.Contains(string(readmeBytes), "2.0.0") || !strings.Contains(string(readmeBytes), "relman_formal_check") {
		t.Errorf("antigravity README.md must document v2.0 and all 16 tools")
	}

	// Verify all 8 skills.
	validateSkillsDir(t, filepath.Join(pluginDir, "skills"))
}

func TestClaudeCodePluginManifestAndAssets(t *testing.T) {
	root := repoRoot(t)
	pluginDir := filepath.Join(root, "plugins", "claude-code")

	manifestBytes, err := os.ReadFile(filepath.Join(pluginDir, ".claude-plugin", "plugin.json"))
	if err != nil {
		t.Fatalf("read claude-code plugin.json: %v", err)
	}
	var manifest struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		Description string `json:"description"`
		Author      any    `json:"author"`
		Repository  string `json:"repository"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("parse claude-code plugin.json: %v", err)
	}
	if manifest.Name != "relman" || manifest.Version != "2.0.0" {
		t.Errorf("unexpected claude-code manifest header: %+v", manifest)
	}
	if strings.TrimSpace(manifest.Description) == "" || manifest.Author == nil || manifest.Repository == "" {
		t.Errorf("incomplete claude-code manifest: %+v", manifest)
	}

	validateMCPConfigFile(t, filepath.Join(pluginDir, ".mcp.json"))

	hooksBytes, err := os.ReadFile(filepath.Join(pluginDir, "hooks", "hooks.json"))
	if err != nil {
		t.Fatalf("read claude-code hooks/hooks.json: %v", err)
	}
	var ccHooks struct {
		Hooks struct {
			SessionStart []struct {
				Hooks []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
					Timeout int    `json:"timeout"`
				} `json:"hooks"`
			} `json:"SessionStart"`
			PreToolUse []struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
					Timeout int    `json:"timeout"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
			PostToolUse []struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
					Timeout int    `json:"timeout"`
				} `json:"hooks"`
			} `json:"PostToolUse"`
			Stop []struct {
				Hooks []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
					Timeout int    `json:"timeout"`
				} `json:"hooks"`
			} `json:"Stop"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(hooksBytes, &ccHooks); err != nil {
		t.Fatalf("parse claude-code hooks/hooks.json: %v", err)
	}
	if len(ccHooks.Hooks.SessionStart) == 0 || len(ccHooks.Hooks.SessionStart[0].Hooks) == 0 {
		t.Fatalf("expected SessionStart hook in claude-code hooks.json")
	}
	if len(ccHooks.Hooks.PreToolUse) == 0 || ccHooks.Hooks.PreToolUse[0].Matcher != "Bash" || len(ccHooks.Hooks.PreToolUse[0].Hooks) == 0 {
		t.Fatalf("expected Bash PreToolUse matcher in claude-code hooks.json: %+v", ccHooks.Hooks.PreToolUse)
	}
	if ccHooks.Hooks.PreToolUse[0].Hooks[0].Command != "relman hook pre-tool-use --host claude-code" {
		t.Errorf("unexpected PreToolUse command: %q", ccHooks.Hooks.PreToolUse[0].Hooks[0].Command)
	}
	if len(ccHooks.Hooks.PostToolUse) == 0 || len(ccHooks.Hooks.PostToolUse[0].Hooks) == 0 || ccHooks.Hooks.PostToolUse[0].Hooks[0].Command != "relman hook post-tool-use --host claude-code" {
		t.Errorf("unexpected claude-code PostToolUse hook: %+v", ccHooks.Hooks.PostToolUse)
	}
	if len(ccHooks.Hooks.Stop) == 0 || len(ccHooks.Hooks.Stop[0].Hooks) == 0 || ccHooks.Hooks.Stop[0].Hooks[0].Command != "relman hook pre-stop --host claude-code" {
		t.Errorf("unexpected claude-code Stop hook: %+v", ccHooks.Hooks.Stop)
	}

	readmeBytes, err := os.ReadFile(filepath.Join(pluginDir, "README.md"))
	if err != nil || strings.TrimSpace(string(readmeBytes)) == "" {
		t.Fatalf("claude-code README.md missing or empty: %v", err)
	}
	if !strings.Contains(string(readmeBytes), "2.0.0") || !strings.Contains(string(readmeBytes), "relman_formal_check") {
		t.Errorf("claude-code README.md must document v2.0 and all 16 tools")
	}

	validateSkillsDir(t, filepath.Join(pluginDir, "skills"))
	validatePluginSkillParity(t, filepath.Join(root, "plugins", "antigravity", "skills"), filepath.Join(pluginDir, "skills"))
}

func validateMCPConfigFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	srv, ok := cfg.MCPServers["relman"]
	if !ok {
		t.Fatalf("%s missing mcpServers.relman entry", path)
	}
	if srv.Command != "relman" || !reflect.DeepEqual(srv.Args, []string{"mcp", "--transport", "stdio"}) {
		t.Errorf("%s unexpected relman config: %+v", path, srv)
	}
}

func validateSkillsDir(t *testing.T, skillsDir string) {
	t.Helper()
	expectedSkills := []string{
		"relman",
		"relman-watch", "relman-verify", "relman-ship", "relman-andon",
		"relman-review", "relman-validate", "relman-ketchup", "relman-formal",
		"relman-formal-review",
	}
	for _, skillName := range expectedSkills {
		skillPath := filepath.Join(skillsDir, skillName, "SKILL.md")
		data, err := os.ReadFile(skillPath)
		if err != nil {
			t.Fatalf("read %s: %v", skillPath, err)
		}
		name, desc, ok := parseFrontmatter(string(data))
		if !ok {
			t.Fatalf("%s missing valid YAML frontmatter", skillPath)
		}
		if name != skillName {
			t.Errorf("%s frontmatter name = %q, want %q", skillPath, name, skillName)
		}
		if strings.TrimSpace(desc) == "" {
			t.Errorf("%s frontmatter description is empty", skillPath)
		}
	}
}

func validatePluginSkillParity(t *testing.T, agySkillsDir, ccSkillsDir string) {
	t.Helper()
	for _, skillName := range []string{"relman", "relman-review", "relman-validate", "relman-ketchup", "relman-formal", "relman-formal-review"} {
		agyBytes, err := os.ReadFile(filepath.Join(agySkillsDir, skillName, "SKILL.md"))
		if err != nil {
			t.Fatalf("read antigravity skill %s: %v", skillName, err)
		}
		ccBytes, err := os.ReadFile(filepath.Join(ccSkillsDir, skillName, "SKILL.md"))
		if err != nil {
			t.Fatalf("read claude-code skill %s: %v", skillName, err)
		}
		if string(agyBytes) != string(ccBytes) {
			t.Errorf("skill %s differs between antigravity and claude-code plugins", skillName)
		}
	}
}

func parseFrontmatter(content string) (name string, description string, ok bool) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return "", "", false
	}
	rest := normalized[4:]
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		return "", "", false
	}
	block := rest[:end]
	lines := strings.Split(block, "\n")
	var collectingDesc bool
	var descLines []string
	for _, line := range lines {
		if collectingDesc {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				descLines = append(descLines, strings.TrimSpace(line))
				continue
			}
			collectingDesc = false
		}
		if strings.HasPrefix(line, "name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "name:"))
			name = strings.Trim(name, `"'`)
		} else if strings.HasPrefix(line, "description:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "description:"))
			if val == ">-" || val == ">" || val == "|-" || val == "|" {
				collectingDesc = true
			} else {
				description = strings.Trim(val, `"'`)
			}
		}
	}
	if len(descLines) > 0 && description == "" {
		description = strings.Join(descLines, " ")
	}
	return name, description, true
}
