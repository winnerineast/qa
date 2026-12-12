package gitctx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestParseRemoteURLFormats(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantForge domain.ForgeKind
		wantHost  string
		wantNS    string
		wantRepo  string
		wantErr   bool
	}{
		{
			name:      "GHES HTTPS",
			raw:       "https://github.ibm.com/ling-li2/ReleaseManager.git",
			wantForge: domain.ForgeGitHub,
			wantHost:  "github.ibm.com",
			wantNS:    "ling-li2",
			wantRepo:  "ReleaseManager",
		},
		{
			name:      "GHES SCP SSH",
			raw:       "git@github.ibm.com:ling-li2/CISAgent.git",
			wantForge: domain.ForgeGitHub,
			wantHost:  "github.ibm.com",
			wantNS:    "ling-li2",
			wantRepo:  "CISAgent",
		},
		{
			name:      "SHIP-HATS GitLab Nested Subgroup",
			raw:       "https://gitlab.sgts.gov/sgts/agency/portal.git",
			wantForge: domain.ForgeGitLab,
			wantHost:  "gitlab.sgts.gov",
			wantNS:    "sgts/agency",
			wantRepo:  "portal",
		},
		{
			name:      "GitLab SSH URL with port",
			raw:       "ssh://git@gitlab.example.com:2222/team/sub/service.git",
			wantForge: domain.ForgeGitLab,
			wantHost:  "gitlab.example.com",
			wantNS:    "team/sub",
			wantRepo:  "service",
		},
		{
			name:    "Empty invalid URL",
			raw:     "",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseRemoteURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRemoteURL(%q) error: %v", tc.raw, err)
			}
			if got.Forge != tc.wantForge || got.Host != tc.wantHost || got.Namespace != tc.wantNS || got.Name != tc.wantRepo {
				t.Fatalf("got %+v, want forge=%s host=%s ns=%s name=%s", got, tc.wantForge, tc.wantHost, tc.wantNS, tc.wantRepo)
			}
		})
	}
}

func TestLoadRepoConfigYAML(t *testing.T) {
	dir := t.TempDir()
	yamlContent := `
# Optional ReleaseManager defaults
forge: gitlab
host: gitlab.sgts.gov
repo: sgts/agency/portal
default_branch: develop
env: prod
cf_level: 2
require_verifier: true
excludeDirs:
  - generated
  - "vendor/custom"
`
	if err := os.WriteFile(filepath.Join(dir, ".relman.yaml"), []byte(yamlContent), 0o644); err != nil {
		t.Fatalf("write .relman.yaml: %v", err)
	}

	cfg, found, err := LoadRepoConfig(dir)
	if err != nil {
		t.Fatalf("LoadRepoConfig error: %v", err)
	}
	if !found {
		t.Fatal("expected .relman.yaml to be found")
	}
	if cfg.Forge != domain.ForgeGitLab || cfg.Host != "gitlab.sgts.gov" || cfg.Repo != "sgts/agency/portal" {
		t.Fatalf("unexpected forge/repo fields: %+v", cfg)
	}
	if cfg.DefaultBranch != "develop" || cfg.Env != domain.EnvProd {
		t.Fatalf("unexpected branch/env: %+v", cfg)
	}
	if cfg.CFLevel == nil || *cfg.CFLevel != 2 {
		t.Fatalf("expected cfLevel=2, got %v", cfg.CFLevel)
	}
	if cfg.RequireVerifier == nil || !*cfg.RequireVerifier {
		t.Fatalf("expected requireVerifier=true, got %v", cfg.RequireVerifier)
	}
	if len(cfg.ExcludeDirs) != 2 || cfg.ExcludeDirs[0] != "generated" || cfg.ExcludeDirs[1] != "vendor/custom" {
		t.Fatalf("unexpected excludeDirs: %+v", cfg.ExcludeDirs)
	}
}

func TestDiscoverCollectLocalDiffAndDefaultDataDir(t *testing.T) {
	repoDir := t.TempDir()
	runGitTest(t, repoDir, "init")
	runGitTest(t, repoDir, "config", "user.name", "Alice Developer")
	runGitTest(t, repoDir, "config", "user.email", "alice@example.com")
	runGitTest(t, repoDir, "checkout", "-b", "main")
	runGitTest(t, repoDir, "remote", "add", "origin", "https://github.ibm.com/org/sample.git")

	writeTestRepoFile(t, repoDir, "app.go", "package main\nfunc main() {}\n")
	writeTestRepoFile(t, repoDir, ".venv-tools/ignored.go", "package ig\nfunc X() {}\n")
	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "init")

	t.Setenv("RELMAN_DATA_DIR", "")
	dataDir := DefaultDataDir(repoDir)
	if strings.Contains(strings.ToLower(dataDir), strings.ToLower(filepath.Clean(repoDir))) {
		t.Fatalf("DefaultDataDir %q must NOT live inside repository directory %q", dataDir, repoDir)
	}
	if !strings.Contains(dataDir, "github.ibm.com__org__sample") {
		t.Fatalf("expected repo slug in DefaultDataDir, got %q", dataDir)
	}

	// Clean repo yields empty diff cleanly without error.
	emptyRes, err := CollectLocalDiff(context.Background(), repoDir, DiffModeAuto, "", nil)
	if err != nil {
		t.Fatalf("CollectLocalDiff clean repo error: %v", err)
	}
	if emptyRes.RawDiff != "" || emptyRes.EmptyReason == "" {
		t.Fatalf("expected empty diff + EmptyReason on clean repo, got %+v", emptyRes)
	}

	// Create feature branch with committed diff (including .venv-tools + third_party edits that must be filtered).
	runGitTest(t, repoDir, "checkout", "-b", "feat/dx-upgrade")
	writeTestRepoFile(t, repoDir, "app.go", "package main\n// Greet prints hello.\nfunc Greet() string { return \"hi\" }\n")
	writeTestRepoFile(t, repoDir, ".venv-tools/ignored.go", "package ig\n// TODO: skip me\nfunc X() {}\n")
	writeTestRepoFile(t, repoDir, "third_party/lib.js", "console.log('noise');\n")
	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "feat: add greet")

	dctx := Discover(context.Background(), repoDir)
	if !dctx.IsGitRepo || dctx.Branch != "feat/dx-upgrade" || dctx.DefaultBranch != "main" {
		t.Fatalf("unexpected Discover context: %+v", dctx)
	}
	if dctx.Repo == nil || dctx.Repo.FullName() != "org/sample" || dctx.Repo.Host != "github.ibm.com" {
		t.Fatalf("unexpected inferred Repo: %+v", dctx.Repo)
	}

	branchRes, err := CollectLocalDiff(context.Background(), repoDir, DiffModeAuto, "", nil)
	if err != nil {
		t.Fatalf("CollectLocalDiff branch auto error: %v", err)
	}
	if len(branchRes.ChangedFiles) != 1 || branchRes.ChangedFiles[0] != "app.go" {
		t.Fatalf("expected only app.go after filtering .venv-tools and third_party, got %+v", branchRes)
	}
	if len(branchRes.SkippedFiles) != 2 {
		t.Fatalf("expected 2 skipped files, got %+v", branchRes.SkippedFiles)
	}

	patchID, err := ComputePatchID(context.Background(), repoDir, "")
	if err != nil || len(patchID) < 32 {
		t.Fatalf("ComputePatchID failed: %q err=%v", patchID, err)
	}

	// Stage a change on main -> DiffModeStaged captures it cleanly.
	runGitTest(t, repoDir, "checkout", "main")
	writeTestRepoFile(t, repoDir, "staged.go", "package main\nfunc Staged() {}\n")
	runGitTest(t, repoDir, "add", "staged.go")
	stagedRes, err := CollectLocalDiff(context.Background(), repoDir, DiffModeStaged, "", nil)
	if err != nil {
		t.Fatalf("CollectLocalDiff staged error: %v", err)
	}
	if len(stagedRes.ChangedFiles) != 1 || stagedRes.ChangedFiles[0] != "staged.go" {
		t.Fatalf("expected staged.go in staged diff, got %+v", stagedRes)
	}

	t.Setenv("RELMAN_DATA_DIR", filepath.Join(t.TempDir(), "custom-override"))
	if got := DefaultDataDir(repoDir); !strings.HasSuffix(got, "custom-override") {
		t.Fatalf("expected RELMAN_DATA_DIR override to take precedence, got %q", got)
	}
}

func runGitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func writeTestRepoFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestCollectLocalDiffDefaultBranchAheadOfUpstream(t *testing.T) {
	bareOrigin := t.TempDir()
	runGitTest(t, bareOrigin, "init", "--bare", "--initial-branch=main")

	localDir := t.TempDir()
	runGitTest(t, localDir, "init", "-b", "main")
	runGitTest(t, localDir, "config", "user.name", "Relman Tester")
	runGitTest(t, localDir, "config", "user.email", "tester@example.com")
	runGitTest(t, localDir, "remote", "add", "origin", bareOrigin)

	writeTestRepoFile(t, localDir, "base.go", "package main\nfunc Base() {}\n")
	runGitTest(t, localDir, "add", "base.go")
	runGitTest(t, localDir, "commit", "-m", "chore: initial commit")
	runGitTest(t, localDir, "push", "-u", "origin", "main")

	// Add an unpushed commit directly on default branch `main` (`main [ahead 1]`),
	// keeping the working tree completely clean.
	writeTestRepoFile(t, localDir, "unpushed.go", "package main\nfunc Unpushed() {}\n")
	runGitTest(t, localDir, "add", "unpushed.go")
	runGitTest(t, localDir, "commit", "-m", "feat: unpushed commit on main")

	res, err := CollectLocalDiff(context.Background(), localDir, DiffModeAuto, "", nil)
	if err != nil {
		t.Fatalf("CollectLocalDiff error on main [ahead 1]: %v", err)
	}
	if len(res.ChangedFiles) != 1 || res.ChangedFiles[0] != "unpushed.go" {
		t.Fatalf("expected unpushed.go from @{upstream}..HEAD, got %+v", res)
	}
	if !strings.Contains(res.Source, "upstream:") || !strings.Contains(res.Source, "ahead 1") {
		t.Fatalf("expected upstream ahead diff source, got %q", res.Source)
	}
	if !strings.Contains(res.RawDiff, "func Unpushed()") {
		t.Fatalf("expected diff body to include Unpushed, got:\n%s", res.RawDiff)
	}
}

func TestLoadRepoConfigEvolveV3Fields(t *testing.T) {
	dir := t.TempDir()
	yamlContent := `
interlock_mode: strict
interlock_scope: global
interlock_max_blocks: 3
sim_mirror_dir: .relman/sim
lenses_file: .relman/lenses.yaml
`
	if err := os.WriteFile(filepath.Join(dir, ".relman.yaml"), []byte(yamlContent), 0o644); err != nil {
		t.Fatalf("write .relman.yaml: %v", err)
	}
	cfg, found, err := LoadRepoConfig(dir)
	if err != nil {
		t.Fatalf("LoadRepoConfig error: %v", err)
	}
	if !found {
		t.Fatal("expected .relman.yaml to be found")
	}
	if cfg.InterlockMode != domain.InterlockModeStrict {
		t.Fatalf("InterlockMode = %q, want strict", cfg.InterlockMode)
	}
	if cfg.InterlockScope != domain.InterlockScopeGlobal {
		t.Fatalf("InterlockScope = %q, want global", cfg.InterlockScope)
	}
	if cfg.InterlockMaxBlocks == nil || *cfg.InterlockMaxBlocks != 3 {
		t.Fatalf("InterlockMaxBlocks = %v, want 3", cfg.InterlockMaxBlocks)
	}
	if cfg.SIMMirrorDir != ".relman/sim" {
		t.Fatalf("SIMMirrorDir = %q, want .relman/sim", cfg.SIMMirrorDir)
	}
	if cfg.LensesFile != ".relman/lenses.yaml" {
		t.Fatalf("LensesFile = %q, want .relman/lenses.yaml", cfg.LensesFile)
	}

	// Verify soft mode also parses cleanly.
	softDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(softDir, ".relman.yaml"), []byte("interlockMode: soft\n"), 0o644); err != nil {
		t.Fatalf("write soft .relman.yaml: %v", err)
	}
	softCfg, _, err := LoadRepoConfig(softDir)
	if err != nil || softCfg.InterlockMode != domain.InterlockModeSoft {
		t.Fatalf("soft interlockMode parse failed: cfg=%+v err=%v", softCfg, err)
	}

	// Invalid values must fail explicitly.
	invalidCases := []string{
		"interlockMode: permissive\n",
		"interlockScope: universe\n",
		"interlockMaxBlocks: -1\n",
	}
	for _, raw := range invalidCases {
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, ".relman.yaml"), []byte(raw), 0o644); err != nil {
			t.Fatalf("write invalid .relman.yaml: %v", err)
		}
		if _, _, err := LoadRepoConfig(badDir); err == nil {
			t.Fatalf("expected error for invalid config %q", raw)
		}
	}
}
