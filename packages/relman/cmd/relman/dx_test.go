package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
)

func runGitTestCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir(%q): %v", dir, err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(oldWD)
	})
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

func TestCLICheckAutoDiffStagedAllAndExcludes(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary required")
	}

	cacheDir := filepath.Join(t.TempDir(), "cache")
	t.Setenv("LOCALAPPDATA", cacheDir)
	t.Setenv("XDG_CACHE_HOME", cacheDir)

	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	runGitTestCmd(t, repoDir, "init", "-b", "main")
	runGitTestCmd(t, repoDir, "config", "user.name", "Alice Dev")
	runGitTestCmd(t, repoDir, "config", "user.email", "alice@example.com")
	runGitTestCmd(t, repoDir, "remote", "add", "origin", "https://github.ibm.com/org/app.git")

	writeTestRepoFile(t, repoDir, ".relman.yaml", "excludeDirs:\n  - custom_gen\n")
	writeTestRepoFile(t, repoDir, "app/clean.go", "package app\n\n// Ready returns ok.\nfunc Ready() string { return \"ok\" }\n")
	runGitTestCmd(t, repoDir, "add", ".")
	runGitTestCmd(t, repoDir, "commit", "-m", "initial clean commit")
	baseSHA := runGitTestCmd(t, repoDir, "rev-parse", "HEAD")
	runGitTestCmd(t, repoDir, "update-ref", "refs/remotes/origin/main", baseSHA)

	chdirForTest(t, repoDir)

	// 1. Clean repo prints CLEAN and exits 0.
	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("clean check --json exit = %d, stderr=%s", code, errBuf.String())
	}
	var cleanPayload struct {
		OverallVerdict domain.LayerVerdict `json:"overallVerdict"`
		SurvivingTotal int                 `json:"survivingTotal"`
	}
	if err := json.Unmarshal(out.Bytes(), &cleanPayload); err != nil {
		t.Fatalf("decode clean check json: %v (%s)", err, out.String())
	}
	if cleanPayload.OverallVerdict != domain.LayerPass || cleanPayload.SurvivingTotal != 0 {
		t.Fatalf("unexpected clean payload: %+v", cleanPayload)
	}

	// 2. Dirty working tree with excluded dirs: auto diff ignores .venv* / *.egg-info / custom_gen.
	slopGo := "package app\nimport \"fmt\"\n// TODO: remove\nfunc Bad() { fmt.Println(\"slop\") }\n"
	writeTestRepoFile(t, repoDir, "app/dirty.go", slopGo)
	writeTestRepoFile(t, repoDir, ".venv/ignored.go", slopGo)
	writeTestRepoFile(t, repoDir, ".venv-tools/ignored.go", slopGo)
	writeTestRepoFile(t, repoDir, "pkg.egg-info/ignored.go", slopGo)
	writeTestRepoFile(t, repoDir, "custom_gen/ignored.go", slopGo)

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("default check exit = %d, stderr=%s", code, errBuf.String())
	}
	txt := out.String()
	if !strings.Contains(txt, "app/dirty.go") {
		t.Fatalf("expected compact output to cite app/dirty.go, got:\n%s", txt)
	}
	for _, excluded := range []string{".venv/", ".venv-tools/", "pkg.egg-info/", "custom_gen/", "[SKIPPED]"} {
		if strings.Contains(txt, excluded) {
			t.Fatalf("compact output leaked excluded/skipped entry %q:\n%s", excluded, txt)
		}
	}

	// Working tree must remain free of .relman directory.
	if _, err := os.Stat(filepath.Join(repoDir, ".relman")); !os.IsNotExist(err) {
		t.Fatalf("expected no .relman directory inside git workspace, stat err=%v", err)
	}

	// Strict mode exits 1 on failing findings.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--strict"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("check --strict exit = %d, want 1", code)
	}

	// 3. Staged mode only inspects staged changes.
	writeTestRepoFile(t, repoDir, "app/staged.go", "package app\n\nimport \"fmt\"\n\nfunc Staged() { fmt.Println(\"staged\") }\n")
	runGitTestCmd(t, repoDir, "add", "app/staged.go")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--staged", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check --staged --json exit = %d, stderr=%s", code, errBuf.String())
	}
	var stagedPayload struct {
		Source       string   `json:"source"`
		ChangedFiles []string `json:"changedFiles"`
	}
	if err := json.Unmarshal(out.Bytes(), &stagedPayload); err != nil {
		t.Fatalf("decode staged json: %v (%s)", err, out.String())
	}
	if stagedPayload.Source != "staged" || len(stagedPayload.ChangedFiles) != 1 || stagedPayload.ChangedFiles[0] != "app/staged.go" {
		t.Fatalf("unexpected staged payload: %+v", stagedPayload)
	}

	// 4. Feature branch diff against origin/main.
	runGitTestCmd(t, repoDir, "checkout", "-b", "feat/demo")
	runGitTestCmd(t, repoDir, "commit", "-m", "feat: add staged debug")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("branch check --json exit = %d, stderr=%s", code, errBuf.String())
	}
	var branchPayload struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(out.Bytes(), &branchPayload); err != nil {
		t.Fatalf("decode branch json: %v", err)
	}
	if branchPayload.Source != "branch:origin/main...HEAD" {
		t.Fatalf("branch source = %q, want branch:origin/main...HEAD", branchPayload.Source)
	}

	// 5. Full repo scan with --all skips excluded dirs while finding dirty code.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--all", "--strict", "--json"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("check --all --strict exit = %d, want 1", code)
	}
	if strings.Contains(out.String(), ".venv-tools") || strings.Contains(out.String(), "custom_gen") {
		t.Fatalf("check --all scanned excluded directory: %s", out.String())
	}
}

func TestCLIPRAndPassWithMockForgeAndSoD(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary required")
	}

	cacheDir := filepath.Join(t.TempDir(), "cache")
	t.Setenv("LOCALAPPDATA", cacheDir)
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	t.Setenv("GITHUB_TOKEN", "test-token")

	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	runGitTestCmd(t, repoDir, "init", "-b", "main")
	runGitTestCmd(t, repoDir, "config", "user.name", "alice-dev")
	runGitTestCmd(t, repoDir, "config", "user.email", "alice@example.com")
	runGitTestCmd(t, repoDir, "remote", "add", "origin", "https://github.ibm.com/org/app.git")

	writeTestRepoFile(t, repoDir, ".relman.yaml", "env: prod\ncfLevel: 1\nrequireVerifier: true\n")
	writeTestRepoFile(t, repoDir, "main.go", "package main\n\n// Ok returns one.\nfunc Ok() int { return 1 }\n")
	runGitTestCmd(t, repoDir, "add", ".")
	runGitTestCmd(t, repoDir, "commit", "-m", "base commit")
	baseSHA := runGitTestCmd(t, repoDir, "rev-parse", "HEAD")
	runGitTestCmd(t, repoDir, "update-ref", "refs/remotes/origin/main", baseSHA)

	runGitTestCmd(t, repoDir, "checkout", "-b", "feat/core")
	writeTestRepoFile(t, repoDir, "feature.go", "package main\n\n// Feat returns two.\nfunc Feat() int { return 2 }\n")
	runGitTestCmd(t, repoDir, "add", "feature.go")
	runGitTestCmd(t, repoDir, "commit", "-m", "feat: core")
	headSHA := runGitTestCmd(t, repoDir, "rev-parse", "HEAD")

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		prObj := map[string]any{
			"number":          42,
			"title":           "feat: zero-param PR",
			"html_url":        "https://github.ibm.com/org/app/pull/42",
			"state":           "open",
			"draft":           false,
			"mergeable":       true,
			"mergeable_state": "clean",
			"user":            map[string]any{"login": "alice-dev"},
			"base":            map[string]any{"ref": "main"},
			"head":            map[string]any{"ref": "feat/core", "sha": headSHA},
			"updated_at":      time.Now().UTC(),
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/org/app/pulls":
			_ = json.NewEncoder(w).Encode([]map[string]any{prObj})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/org/app/pulls/42":
			_ = json.NewEncoder(w).Encode(prObj)
		case strings.HasSuffix(r.URL.Path, "/check-runs"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 4,
				"check_runs": []map[string]any{
					{"name": "semgrep-sast", "status": "completed", "conclusion": "success"},
					{"name": "kics-iac", "status": "completed", "conclusion": "success"},
					{"name": "snyk-sca", "status": "completed", "conclusion": "success"},
					{"name": "gitleaks-secret", "status": "completed", "conclusion": "success"},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/status"):
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "success", "statuses": []any{}})
		case strings.HasSuffix(r.URL.Path, "/reviews"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"user": map[string]any{"login": "bob-reviewer"}, "state": "APPROVED"},
			})
		case r.URL.Path == "/api/graphql":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"pullRequest": map[string]any{
							"reviewThreads": map[string]any{
								"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
								"nodes":    []any{},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	chdirForTest(t, repoDir)

	// 1. Zero-arg PR evaluation infers repo + branch PR #42 + .relman.yaml policy defaults, blocked on missing verifier.
	var out, errBuf bytes.Buffer
	code := run([]string{"pr", "--base-url", ghSrv.URL + "/api/v3", "--graphql-url", ghSrv.URL + "/api/graphql", "--allow-gh-cli=false", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != domain.BlockerMergeGate.ExitCode() {
		t.Fatalf("pr initial exit = %d, want ExitMergeGate(%d); out=%s err=%s", code, domain.BlockerMergeGate.ExitCode(), out.String(), errBuf.String())
	}
	var prResp struct {
		Status         domain.VerdictStatus `json:"status"`
		ExitCode       int                  `json:"exitCode"`
		EffectiveTrust domain.TrustMode     `json:"effectiveTrust"`
		ProdPolicyLock bool                 `json:"prodPolicyLock"`
		Blocker        *domain.MergeBlocker `json:"blocker"`
		Entries        []domain.StackEntry  `json:"entries"`
	}
	if err := json.Unmarshal(out.Bytes(), &prResp); err != nil {
		t.Fatalf("decode pr payload: %v (%s)", err, out.String())
	}
	if !prResp.ProdPolicyLock || len(prResp.Entries) != 1 || prResp.Entries[0].CR.Number != 42 {
		t.Fatalf("expected ProdPolicyLock + inferred PR #42, got %+v", prResp)
	}

	// 2. SoD rejects verifier == author.
	out.Reset()
	errBuf.Reset()
	sodCode := run([]string{"pass", "--base-url", ghSrv.URL + "/api/v3", "--graphql-url", ghSrv.URL + "/api/graphql", "--allow-gh-cli=false", "--verifier", "alice-dev"}, strings.NewReader(""), &out, &errBuf)
	if sodCode == 0 || !strings.Contains(strings.ToLower(errBuf.String()), "segregation") {
		t.Fatalf("expected SoD failure when verifier == author, got code=%d stderr=%s", sodCode, errBuf.String())
	}

	// 3. Zero-config pass infers PR #42, HeadSHA, PatchID, Author=alice-dev and emits /ketchup briefing.
	out.Reset()
	errBuf.Reset()
	passCode := run([]string{"pass", "--base-url", ghSrv.URL + "/api/v3", "--graphql-url", ghSrv.URL + "/api/graphql", "--allow-gh-cli=false", "--ketchup", "--json"}, strings.NewReader(""), &out, &errBuf)
	if passCode != 0 {
		t.Fatalf("pass exit = %d, stderr=%s", passCode, errBuf.String())
	}
	var passResp struct {
		Verdict domain.VerificationVerdict `json:"verdict"`
		Ketchup *domain.KetchupBriefing    `json:"ketchup"`
	}
	if err := json.Unmarshal(out.Bytes(), &passResp); err != nil {
		t.Fatalf("decode pass json: %v (%s)", err, out.String())
	}
	if passResp.Verdict.CRNumber != 42 || passResp.Verdict.HeadSHA != headSHA || passResp.Verdict.AuthorActor != "alice-dev" {
		t.Fatalf("unexpected auto-filled verdict: %+v", passResp.Verdict)
	}
	if passResp.Verdict.VerifierActor != "relman-independent-verifier" || passResp.Verdict.Level != domain.VerifyUnitTest {
		t.Fatalf("unexpected default verifier/level: %+v", passResp.Verdict)
	}
	if passResp.Verdict.PatchID == "" || passResp.Ketchup == nil || passResp.Ketchup.MermaidFlow == "" {
		t.Fatalf("expected computed PatchID and /ketchup briefing, got %+v", passResp)
	}

	// 4. Subsequent relman pr finds persisted verdict in local cache and returns READY (exit 0).
	out.Reset()
	errBuf.Reset()
	readyCode := run([]string{"pr", "--base-url", ghSrv.URL + "/api/v3", "--graphql-url", ghSrv.URL + "/api/graphql", "--allow-gh-cli=false", "--json"}, strings.NewReader(""), &out, &errBuf)
	if readyCode != 0 {
		t.Fatalf("pr after pass exit = %d, want 0; out=%s err=%s", readyCode, out.String(), errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".relman")); !os.IsNotExist(err) {
		t.Fatalf("expected no .relman directory inside git workspace, stat err=%v", err)
	}
}

func TestInstallRendersPathsAndAntigravityDefault(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	if got, want := defaultPluginTarget(tmpHome, "", "antigravity", false), filepath.Join(tmpHome, ".gemini", "config", "plugins", "relman"); got != want {
		t.Fatalf("default antigravity target = %q, want %q", got, want)
	}

	// Verify Windows vs POSIX command quoting rules (normalize Windows separators to forward slashes so Git Bash preserves them).
	if got := formatHookCommand(`C:\bin\relman.exe`, `C:\cache\relman`, "hook pre-tool-use", "windows"); got != `C:/bin/relman.exe --data-dir C:/cache/relman hook pre-tool-use` {
		t.Fatalf("windows no-space command = %q", got)
	}
	if got := formatHookCommand(`C:\Program Files\RelMan\relman.exe`, `C:\Users\Alice Lee\AppData\Local\relman`, "hook pre-tool-use", "windows"); got != `"C:/Program Files/RelMan/relman.exe" --data-dir "C:/Users/Alice Lee/AppData/Local/relman" hook pre-tool-use` {
		t.Fatalf("windows spaced command = %q", got)
	}
	if got := formatHookCommand(`/opt/relman/bin with space/relman`, `/var/cache/relman`, "hook pre-tool-use", "linux"); got != `'/opt/relman/bin with space/relman' --data-dir /var/cache/relman hook pre-tool-use` {
		t.Fatalf("linux spaced command = %q", got)
	}

	sourcePlugins := filepath.Join("..", "..", "plugins")
	exePath := `C:\Program Files\RelMan\relman.exe`
	dataDir := `C:\Users\Alice\AppData\Local\relman`

	var out, errBuf bytes.Buffer
	code := run([]string{"install", "--host", "antigravity", "--source", sourcePlugins, "--binary", exePath, "--data-dir", dataDir}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("install antigravity exit = %d, stderr=%s", code, errBuf.String())
	}

	installedRoot := filepath.Join(tmpHome, ".gemini", "config", "plugins", "relman")
	if _, err := os.Stat(filepath.Join(installedRoot, "skills", "relman", "SKILL.md")); err != nil {
		t.Fatalf("expected installed unified skill SKILL.md: %v", err)
	}

	mcpBytes, err := os.ReadFile(filepath.Join(installedRoot, "mcp_config.json"))
	if err != nil {
		t.Fatalf("read installed mcp_config.json: %v", err)
	}
	var mcpDoc struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(mcpBytes, &mcpDoc); err != nil {
		t.Fatalf("decode installed mcp_config.json: %v", err)
	}
	srv := mcpDoc.MCPServers["relman"]
	if srv.Command != exePath {
		t.Fatalf("installed mcp command = %q, want %q", srv.Command, exePath)
	}
	if srv.Env["RELMAN_DATA_DIR"] != dataDir {
		t.Fatalf("installed mcp RELMAN_DATA_DIR = %q, want %q", srv.Env["RELMAN_DATA_DIR"], dataDir)
	}

	hooksBytes, err := os.ReadFile(filepath.Join(installedRoot, "hooks.json"))
	if err != nil {
		t.Fatalf("read installed hooks.json: %v", err)
	}
	hooksText := string(hooksBytes)
	if !strings.Contains(hooksText, "hook pre-tool-use") {
		t.Fatalf("expected rendered hooks.json to preserve hook subcommand, got:\n%s", hooksText)
	}
	forwardDataDir := strings.ReplaceAll(dataDir, `\`, "/")
	if !strings.Contains(hooksText, dataDir) && !strings.Contains(hooksText, strings.ReplaceAll(dataDir, `\`, `\\`)) && !strings.Contains(hooksText, forwardDataDir) {
		t.Fatalf("expected rendered hooks.json to include RELMAN_DATA_DIR path %q, got:\n%s", dataDir, hooksText)
	}
	if !strings.Contains(hooksText, "Program Files") {
		t.Fatalf("expected rendered hooks.json to include resolved executable path %q, got:\n%s", exePath, hooksText)
	}
}

func TestCLICheckStaticLintAndFormalExternal(t *testing.T) {
	// 1. Real go vet failure surfaces in `relman check --strict` when go.mod exists.
	goProj := t.TempDir()
	writeTestRepoFile(t, goProj, "go.mod", "module example.com/chk\n\ngo 1.24\n")
	writeTestRepoFile(t, goProj, "main.go", "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tprintln(fmt.Sprintf(\"%d\", \"bad\"))\n}\n")

	var out, errBuf bytes.Buffer
	strictCode := run([]string{"check", "--repo-dir", goProj, "--lint", "--strict"}, strings.NewReader(""), &out, &errBuf)
	if strictCode != 1 {
		t.Fatalf("expected check --lint --strict exit=1 on go vet error, got %d; out=%s err=%s", strictCode, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[go-vet]") || !strings.Contains(out.String(), "Skipped layers (") {
		t.Fatalf("expected [go-vet] finding and transparent Skipped layers summary, got:\n%s", out.String())
	}

	// 2. Clean Lean 4 project in formal/lean passes soundness audit via `relman formal`.
	out.Reset()
	errBuf.Reset()
	leanDir := filepath.Join("..", "..", "formal", "lean")
	if code := run([]string{"formal", "--repo-dir", leanDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("formal --repo-dir %s exit = %d, stderr=%s", leanDir, code, errBuf.String())
	}
	var formalResp struct {
		Statechart *domain.FormalCheckReport `json:"statechart"`
		LeanCheck  struct {
			Verdict       domain.LayerVerdict `json:"verdict"`
			TheoremsCount int                 `json:"theoremsCount"`
		} `json:"leanCheck"`
	}
	if err := json.Unmarshal(out.Bytes(), &formalResp); err != nil {
		t.Fatalf("decode formal --repo-dir JSON: %v (%s)", err, out.String())
	}
	if formalResp.Statechart == nil || formalResp.LeanCheck.TheoremsCount != 4 {
		t.Fatalf("expected statechart + 4 Lean theorems, got %+v", formalResp)
	}

	// 3. Lean file with sorry fails `relman formal --lean-dir` immediately even offline.
	badLeanDir := t.TempDir()
	writeTestRepoFile(t, badLeanDir, "lakefile.toml", "name = \"bad\"\n")
	writeTestRepoFile(t, badLeanDir, "Bad.lean", "theorem cheat : False := by\n  sorry\n")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"formal", "--machine", "", "--lean-dir", badLeanDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected formal --lean-dir exit=1 on sorry, got %d; out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestCLICheckDefaultBranchAheadAndCommentSickoCompactNoise(t *testing.T) {
	bareOrigin := t.TempDir()
	runGitTestCmd(t, bareOrigin, "init", "--bare", "--initial-branch=main")

	repoDir := t.TempDir()
	runGitTestCmd(t, repoDir, "init", "-b", "main")
	runGitTestCmd(t, repoDir, "config", "user.name", "Relman Tester")
	runGitTestCmd(t, repoDir, "config", "user.email", "tester@example.com")
	runGitTestCmd(t, repoDir, "remote", "add", "origin", bareOrigin)

	writeTestRepoFile(t, repoDir, "init.py", "def init():\n    return 1\n")
	runGitTestCmd(t, repoDir, "add", "init.py")
	runGitTestCmd(t, repoDir, "commit", "-m", "chore: base")
	runGitTestCmd(t, repoDir, "push", "-u", "origin", "main")

	// Unpushed commit on `main` (`main [ahead 1]`):
	// - docs/notes.md & assets/spec.pdf must produce 0 findings
	// - Python docstring with `main: any` must NOT trigger TS `: any` FAIL
	// - Python low style comment (`# Increment value`) is hidden in compact mode unless --verbose/--json
	// - High/MUST_KILL comment (`# noqa`) remains visible even in compact mode
	writeTestRepoFile(t, repoDir, "README.md", "# Heading\n`main: any` console.log('doc')\n")
	writeTestRepoFile(t, repoDir, "assets/spec.pdf", "%PDF-1.4\n\x00binary: any")
	writeTestRepoFile(t, repoDir, "tests/test_ocr_parse_cli.py",
		`"""CLI tests for scripts/ocr_parse.py.`+"\n"+
			`Locks in the catch-all in `+"`main`"+`: any parse failure must exit 2.`+"\n"+
			`"""`+"\n"+
			"def test_ok():\n"+
			"    # Initialize counter to zero\n"+
			"    count = 0\n"+
			"    # noqa: F401 temporary bypass\n"+
			"    return count + 1\n")
	runGitTestCmd(t, repoDir, "add", ".")
	runGitTestCmd(t, repoDir, "commit", "-m", "feat: add tests and docs")

	t.Setenv("RELMAN_DATA_DIR", filepath.Join(t.TempDir(), "state"))

	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--repo-dir", repoDir}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("check (ahead 1) non-strict exited %d; out=%s err=%s", code, out.String(), errBuf.String())
	}
	compactOut := out.String()
	if !strings.Contains(compactOut, "upstream:") || !strings.Contains(compactOut, "ahead 1") {
		t.Fatalf("expected check on main [ahead 1] to scan upstream..HEAD diff, got:\n%s", compactOut)
	}
	if strings.Contains(compactOut, "README.md") || strings.Contains(compactOut, "spec.pdf") {
		t.Fatalf("expected 0 findings on .md and .pdf in compact check, got:\n%s", compactOut)
	}
	if strings.Contains(compactOut, "type escape") || strings.Contains(compactOut, "test_ocr_parse_cli.py:2") {
		t.Fatalf("expected Python docstring not to be flagged as type escape, got:\n%s", compactOut)
	}
	if strings.Contains(compactOut, "Initialize counter to zero") {
		t.Fatalf("expected pure low comment-sicko noise to be collapsed in compact output, got:\n%s", compactOut)
	}
	if !strings.Contains(compactOut, "style hint(s) hidden") {
		t.Fatalf("expected collapsed low-severity count hint in compact output, got:\n%s", compactOut)
	}
	if !strings.Contains(compactOut, "noqa") && !strings.Contains(compactOut, "MUST_KILL") {
		t.Fatalf("expected high-value MUST_KILL comment finding to remain visible in compact output, got:\n%s", compactOut)
	}

	// `--verbose` expands the low-severity comment-sicko details.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--repo-dir", repoDir, "--verbose"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check --verbose exit=%d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "test_ocr_parse_cli.py:5") {
		t.Fatalf("expected --verbose to expand low-severity comment-sicko line, got:\n%s", out.String())
	}

	// `--all --json` reports zero findings on .md/.pdf while preserving raw JSON structure.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--repo-dir", repoDir, "--all", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check --all --json exit=%d: %s", code, errBuf.String())
	}
	var matrix domain.ReviewMatrix
	if err := json.Unmarshal(out.Bytes(), &matrix); err != nil {
		t.Fatalf("decode check --all --json: %v\n%s", err, out.String())
	}
	for _, lr := range matrix.Layers {
		for _, f := range lr.Findings {
			if strings.HasSuffix(f.File, ".md") || strings.HasSuffix(f.File, ".pdf") {
				t.Fatalf("expected 0 findings for .md/.pdf in --all --json, got %+v", f)
			}
		}
	}
}

func TestCLICheckEvidenceTierBadgesAndStrictCorroboratedFlag(t *testing.T) {
	var out bytes.Buffer
	matrix := domain.ReviewMatrix{
		Target:         "org/repo",
		OverallVerdict: domain.LayerFail,
		SurvivingTotal: 2,
		Layers: []domain.ReviewLayerResult{
			{
				Layer:   domain.LayerInterrogate,
				Verdict: domain.LayerFail,
				Summary: "interrogate proved 1, corroborated 1 finding(s), dropped 0 candidate(s)",
				Findings: []domain.ReviewFinding{
					{
						ID:           "INTERR-001",
						Layer:        domain.LayerInterrogate,
						Severity:     "high",
						File:         "auth/verify.go",
						Line:         12,
						Summary:      "Nil header dereference",
						EvidenceTier: domain.EvidenceTierProven,
						Proven:       true,
					},
					{
						ID:           "INTERR-002",
						Layer:        domain.LayerInterrogate,
						Severity:     "medium",
						File:         "auth/routes.go",
						Line:         24,
						Summary:      "Missing admin middleware",
						EvidenceTier: domain.EvidenceTierCorroborated,
						Proven:       false,
					},
				},
			},
		},
	}

	printCompactCheckSummary(&out, matrix, gitctx.Context{Branch: "main"}, "branch", nil, false)
	summary := out.String()
	if !strings.Contains(summary, "auth/verify.go:12 [PROVEN] [high] Nil header dereference") {
		t.Fatalf("compact summary missing [PROVEN] badge:\n%s", summary)
	}
	if !strings.Contains(summary, "auth/routes.go:24 [CORROBORATED] [medium] Missing admin middleware") {
		t.Fatalf("compact summary missing [CORROBORATED] badge:\n%s", summary)
	}

	if _, err := exec.LookPath("git"); err == nil {
		repoDir := t.TempDir()
		runGitTestCmd(t, repoDir, "init", "-b", "main")
		runGitTestCmd(t, repoDir, "config", "user.name", "Alice Dev")
		runGitTestCmd(t, repoDir, "config", "user.email", "alice@example.com")
		writeTestRepoFile(t, repoDir, "app.go", "package main\n\n// Main returns zero.\nfunc Main() int { return 0 }\n")
		runGitTestCmd(t, repoDir, "add", ".")
		runGitTestCmd(t, repoDir, "commit", "-m", "init")
		t.Setenv("RELMAN_DATA_DIR", filepath.Join(t.TempDir(), "state"))

		var cliOut, cliErr bytes.Buffer
		if code := run([]string{"check", "--repo-dir", repoDir, "--strict-corroborated", "--json"}, strings.NewReader(""), &cliOut, &cliErr); code != 0 {
			t.Fatalf("check --strict-corroborated failed code=%d err=%s", code, cliErr.String())
		}
	}
}

func TestCLIInstallManifestAndSafeUninstall(t *testing.T) {
	sourcePlugins := filepath.Join("..", "..", "plugins")
	targetRoot := filepath.Join(t.TempDir(), "installed-plugins")

	var out, errBuf bytes.Buffer
	if code := run([]string{
		"install", "--host", "all", "--source", sourcePlugins, "--target", targetRoot,
		"--binary", `C:\bin\relman.exe`, "--data-dir", `C:\cache\relman`,
	}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("install all failed code=%d err=%s", code, errBuf.String())
	}

	for _, h := range []string{"antigravity", "claude-code"} {
		manifestPath := filepath.Join(targetRoot, h, installManifestFile)
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatalf("read manifest for %s: %v", h, err)
		}
		var m installManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("decode manifest for %s: %v", h, err)
		}
		if m.Host != h || len(m.Files) < 10 {
			t.Fatalf("unexpected manifest metadata for %s: %+v", h, m)
		}
	}

	// uninstall --dry-run preserves files.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"uninstall", "--host", "all", "--target", targetRoot, "--dry-run"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("uninstall --dry-run failed code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(targetRoot, "antigravity", "plugin.json")); err != nil {
		t.Fatalf("dry-run deleted plugin.json: %v", err)
	}

	// Clean uninstall removes managed files and manifests.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"uninstall", "--host", "all", "--target", targetRoot}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("clean uninstall failed code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(targetRoot, "antigravity", installManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("expected antigravity manifest removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(targetRoot, "claude-code", ".mcp.json")); !os.IsNotExist(err) {
		t.Fatalf("expected claude-code .mcp.json removed, stat err=%v", err)
	}

	// Reinstall antigravity, modify one file locally, add an unrelated user file:
	// uninstall without --force must abort and leave managed files intact; --force removes managed files and keeps user file.
	agyTarget := filepath.Join(t.TempDir(), "agy-single")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"install", "--host", "antigravity", "--source", sourcePlugins, "--target", agyTarget}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("reinstall antigravity failed code=%d err=%s", code, errBuf.String())
	}
	editedPath := filepath.Join(agyTarget, "rules", "AGENTS.md")
	if err := os.WriteFile(editedPath, []byte("# custom local edit\n"), 0o644); err != nil {
		t.Fatalf("write local edit: %v", err)
	}
	userNote := filepath.Join(agyTarget, "user-note.txt")
	if err := os.WriteFile(userNote, []byte("keep me\n"), 0o644); err != nil {
		t.Fatalf("write userNote: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"uninstall", "--host", "antigravity", "--target", agyTarget}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected uninstall without --force to fail on local edit")
	}
	if !strings.Contains(errBuf.String(), "rules/AGENTS.md") {
		t.Fatalf("expected conflict message naming rules/AGENTS.md, got: %s", errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(agyTarget, "plugin.json")); err != nil {
		t.Fatalf("expected aborted uninstall to leave plugin.json untouched: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"uninstall", "--host", "antigravity", "--target", agyTarget, "--force"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("uninstall --force failed code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(editedPath); !os.IsNotExist(err) {
		t.Fatalf("expected --force to delete edited managed file, err=%v", err)
	}
	if _, err := os.Stat(userNote); err != nil {
		t.Fatalf("expected unrelated user file preserved after uninstall: %v", err)
	}
}

func TestCLIDoctorAndToolsCommands(t *testing.T) {
	projDir := t.TempDir()
	writeTestRepoFile(t, projDir, "go.mod", "module example.com/doc\n\ngo 1.24\n")
	writeTestRepoFile(t, projDir, "app.py", "print('ok')\n")
	t.Setenv("RELMAN_TOOLS_DIR", filepath.Join(t.TempDir(), "tools-cache"))
	t.Setenv("RELMAN_OFFLINE", "1")

	var out, errBuf bytes.Buffer
	if code := run([]string{"doctor", "--repo-dir", projDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("doctor exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"golangci-lint"`) || !strings.Contains(out.String(), `"ruff"`) {
		t.Fatalf("expected golangci-lint and ruff in doctor report, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"tools", "list", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("tools list exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"tla2tools"`) {
		t.Fatalf("expected tla2tools in tools list output, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"tools", "install", "ruff", "--dry-run", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("tools install --dry-run exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"dryRun":true`) {
		t.Fatalf("expected dryRun=true in tools install --dry-run output, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"tools", "install", "ruff"}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected tools install to fail in offline mode, stdout=%s", out.String())
	}
	if !strings.Contains(errBuf.String(), "offline mode") {
		t.Fatalf("expected offline mode error message, got: %s", errBuf.String())
	}
}

func TestCLICheckAllowListAndRegressionBlock(t *testing.T) {
	projDir := t.TempDir()
	slopGo := "package app\n\nimport \"fmt\"\n\n// Bad prints slop.\nfunc Bad() { fmt.Println(\"slop\") }\n"
	writeTestRepoFile(t, projDir, "app/bad.go", slopGo)
	allowPath := filepath.Join(projDir, ".relman.allow")

	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--all", "--lint=false", "--layers", "deslop,structured-review", "--update-allow", allowPath, "--repo-dir", projDir}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check --update-allow exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Wrote ") {
		t.Fatalf("expected allowlist confirmation, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--all", "--lint=false", "--layers", "deslop,structured-review", "--allow", allowPath, "--strict", "--repo-dir", projDir}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check --allow --strict exit=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "allowed=") || !strings.Contains(out.String(), "surviving=0") {
		t.Fatalf("expected suppressed debt and 0 surviving, got:\n%s", out.String())
	}

	writeTestRepoFile(t, projDir, "app/new_bad.go", "package app\n\nfunc Ignored() { _ = doWork() }\nfunc doWork() error { return nil }\n")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--all", "--lint=false", "--layers", "deslop,structured-review", "--allow", allowPath, "--strict", "--repo-dir", projDir}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected new regression with --strict to exit 1, got %d (out=%s)", code, out.String())
	}
}
