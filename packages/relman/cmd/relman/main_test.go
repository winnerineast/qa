package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func TestVersionHelpAndUnknownCommands(t *testing.T) {
	for _, flag := range []string{"version", "--version", "-v"} {
		var out, errBuf bytes.Buffer
		code := run([]string{flag}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s exit code = %d, want 0", flag, code)
		}
		if !strings.Contains(out.String(), "relman "+Version) {
			t.Errorf("%s output = %q", flag, out.String())
		}
	}

	for _, flag := range []string{"help", "--help", "-h"} {
		var out, errBuf bytes.Buffer
		code := run([]string{flag}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s exit code = %d, want 0", flag, code)
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Errorf("%s missing Usage: %q", flag, out.String())
		}
	}

	var out, errBuf bytes.Buffer
	if code := run(nil, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Errorf("empty args exit = %d, want 1", code)
	}
	if code := run([]string{"bogus"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Errorf("unknown command exit = %d, want 1", code)
	}
}

func TestStatusAndonTrustAndVerifySubcommands(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("RELMAN_DATA_DIR", dataDir)

	// 1. Initial status.
	var out, errBuf bytes.Buffer
	code := run([]string{"status", "--json", "--branch", "main", "--env", "prod"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("status failed (%d): %s", code, errBuf.String())
	}
	var stPayload struct {
		Andon          domain.AndonState `json:"andon"`
		TrustMode      domain.TrustMode  `json:"trustMode"`
		EffectiveTrust domain.TrustMode  `json:"effectiveTrust"`
		ProdPolicyLock bool              `json:"prodPolicyLock"`
	}
	if err := json.Unmarshal(out.Bytes(), &stPayload); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if stPayload.Andon.Active || stPayload.TrustMode != domain.TrustSupervised || stPayload.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("unexpected initial status: %+v", stPayload)
	}

	// Verify default TSV was created inside dataDir (never repo root).
	tsvPath := filepath.Join(dataDir, "decisions.tsv")

	// 2. Andon raise -> status -> clear.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"andon", "raise", "--reason", "broken trunk", "--by", "alice", "--agent", "agent-1", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("andon raise failed (%d): %s", code, errBuf.String())
	}
	var raised domain.AndonState
	if err := json.Unmarshal(out.Bytes(), &raised); err != nil {
		t.Fatalf("decode raised: %v", err)
	}
	if !raised.Active || raised.Reason != "broken trunk" || raised.RaisedBy != "alice" {
		t.Fatalf("unexpected andon raise state: %+v", raised)
	}

	out.Reset()
	if code := run([]string{"andon", "status", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("andon status failed: %d", code)
	}
	var stAndon domain.AndonState
	_ = json.Unmarshal(out.Bytes(), &stAndon)
	if !stAndon.Active {
		t.Fatal("expected andon status active=true")
	}

	out.Reset()
	if code := run([]string{"andon", "clear", "--by", "bob", "--reason", "fixed", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("andon clear failed (%d): %s", code, errBuf.String())
	}
	var cleared domain.AndonState
	_ = json.Unmarshal(out.Bytes(), &cleared)
	if cleared.Active || cleared.ClearedBy != "bob" {
		t.Fatalf("unexpected cleared state: %+v", cleared)
	}

	// 3. Trust set (auto clamped to supervised on main under ProdPolicyLock) & get.
	out.Reset()
	if code := run([]string{"trust", "set", "--mode", "auto", "--by", "lead", "--reason", "enable auto", "--branch", "main", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("trust set failed (%d): %s", code, errBuf.String())
	}
	var trustOut struct {
		Mode           domain.TrustMode `json:"mode"`
		EffectiveTrust domain.TrustMode `json:"effectiveTrust"`
		ProdPolicyLock bool             `json:"prodPolicyLock"`
	}
	if err := json.Unmarshal(out.Bytes(), &trustOut); err != nil {
		t.Fatalf("decode trust set: %v", err)
	}
	if trustOut.Mode != domain.TrustAuto || trustOut.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("unexpected trust set result: %+v", trustOut)
	}

	out.Reset()
	if code := run([]string{"trust", "get", "--branch", "feat/ui", "--env", "dev", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("trust get failed: %d", code)
	}
	var trustFeat struct {
		Mode           domain.TrustMode `json:"mode"`
		EffectiveTrust domain.TrustMode `json:"effectiveTrust"`
	}
	_ = json.Unmarshal(out.Bytes(), &trustFeat)
	if trustFeat.Mode != domain.TrustAuto || trustFeat.EffectiveTrust != domain.TrustAuto {
		t.Fatalf("expected auto on dev feat branch, got %+v", trustFeat)
	}

	// 4. Verify record: SoD violation fails with exit 1, valid verdict succeeds.
	out.Reset()
	errBuf.Reset()
	sodArgs := []string{
		"verify", "record",
		"--forge", "github", "--host", "github.ibm.com", "--repo", "ling-li2/ReleaseManager",
		"--cr", "12", "--head-sha", "sha12", "--patch-id", "pid12",
		"--level", "live-ui-verified", "--verifier", "Alice", "--author", "alice",
		"--summary", "self verify",
	}
	if code := run(sodArgs, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("SoD verify record exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "segregation of duties") {
		t.Errorf("expected SoD message, got %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	missingAuthorArgs := []string{
		"verify", "record",
		"--forge", "github", "--host", "github.ibm.com", "--repo", "ling-li2/ReleaseManager",
		"--cr", "12", "--head-sha", "sha12", "--patch-id", "pid12",
		"--level", "live-ui-verified", "--verifier", "alice",
		"--summary", "missing author",
	}
	if code := run(missingAuthorArgs, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("missing --author verify record exit = %d, want 1", code)
	}

	out.Reset()
	errBuf.Reset()
	validArgs := []string{
		"verify", "record",
		"--forge", "github", "--host", "github.ibm.com", "--repo", "ling-li2/ReleaseManager",
		"--cr", "12", "--head-sha", "sha12", "--patch-id", "pid12",
		"--level", "live-ui-verified", "--verifier", "verifier-2", "--author", "alice",
		"--model", "gemini-4-neon", "--evidence", "artifacts/a.png,artifacts/b.log",
		"--summary", "live ui verified", "--json",
	}
	if code := run(validArgs, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("valid verify record failed (%d): %s", code, errBuf.String())
	}
	var verdict domain.VerificationVerdict
	if err := json.Unmarshal(out.Bytes(), &verdict); err != nil {
		t.Fatalf("decode verdict: %v", err)
	}
	if verdict.CRNumber != 12 || verdict.Level != domain.VerifyLiveUI || len(verdict.EvidencePaths) != 2 {
		t.Fatalf("unexpected saved verdict: %+v", verdict)
	}

	tsvBytes, err := os.ReadFile(tsvPath)
	if err != nil {
		t.Fatalf("read data-dir decisions.tsv: %v", err)
	}
	if !strings.Contains(string(tsvBytes), "record_verdict:live-ui-verified") || !strings.Contains(string(tsvBytes), "andon_raise") {
		t.Errorf("decisions.tsv missing expected entries:\n%s", string(tsvBytes))
	}
}

func TestWatchDeterministicExitCodesAgainstMockGHESAndGitLab(t *testing.T) {
	t.Setenv("RELMAN_GITHUB_TOKEN", "gh-test-token")
	t.Setenv("RELMAN_GITLAB_TOKEN", "gl-test-token")

	type ghScenario struct {
		mergeableState string
		draft          bool
		unresolved     bool
		checkConcl     string
		reviewState    string
		failQuery      bool
	}
	var ghMu sync.Mutex
	ghCfg := ghScenario{
		mergeableState: "clean",
		checkConcl:     "success",
		reviewState:    "APPROVED",
	}

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghMu.Lock()
		sc := ghCfg
		ghMu.Unlock()

		if sc.failQuery {
			http.Error(w, "upstream failure", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/graphql":
			threadResolved := !sc.unresolved
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"pullRequest": map[string]any{
							"reviewThreads": map[string]any{
								"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
								"nodes": []map[string]any{
									{
										"id":         "th-1",
										"isResolved": threadResolved,
										"comments": map[string]any{
											"nodes": []map[string]any{
												{
													"body":   "check nil edge",
													"path":   "main.go",
													"line":   10,
													"author": map[string]any{"login": "reviewer", "__typename": "User"},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			})
		case r.URL.Path == "/api/v3/repos/org/app/pulls/1":
			mergeable := sc.mergeableState != "dirty"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":          1,
				"title":           "feat: core change",
				"html_url":        "https://github.ibm.com/org/app/pull/1",
				"state":           "open",
				"draft":           sc.draft,
				"mergeable":       mergeable,
				"mergeable_state": sc.mergeableState,
				"user":            map[string]any{"login": "alice"},
				"base":            map[string]any{"ref": "main"},
				"head":            map[string]any{"ref": "feat/core", "sha": "sha-1"},
				"updated_at":      time.Now().UTC(),
			})
		case r.URL.Path == "/api/v3/repos/org/app/commits/sha-1/check-runs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 4,
				"check_runs": []map[string]any{
					{"name": "semgrep-sast", "status": "completed", "conclusion": sc.checkConcl},
					{"name": "kics-iac", "status": "completed", "conclusion": "success"},
					{"name": "snyk-sca", "status": "completed", "conclusion": "success"},
					{"name": "gitleaks-secret", "status": "completed", "conclusion": "success"},
				},
			})
		case r.URL.Path == "/api/v3/repos/org/app/commits/sha-1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "success", "statuses": []any{}})
		case r.URL.Path == "/api/v3/repos/org/app/pulls/1/reviews":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"user": map[string]any{"login": "bob"}, "state": sc.reviewState},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	var glMu sync.Mutex
	glIncludeAllCF := true
	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		glMu.Lock()
		allCF := glIncludeAllCF
		glMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case "/api/v4/projects/sgts%2Fportal/merge_requests/5":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"iid":                   5,
				"title":                 "feat: release cut",
				"web_url":               "https://gitlab.sgts.gov/sgts/portal/-/merge_requests/5",
				"state":                 "opened",
				"source_branch":         "feat/release",
				"target_branch":         "main",
				"sha":                   "gl-sha-5",
				"author":                map[string]any{"username": "alice"},
				"head_pipeline":         map[string]any{"id": 77, "sha": "gl-sha-5", "status": "success"},
				"detailed_merge_status": "mergeable",
				"updated_at":            time.Now().UTC(),
			})
		case "/api/v4/projects/sgts%2Fportal/merge_requests/5/approvals":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"approvals_required": 1,
				"approvals_left":     0,
				"approved":           true,
				"approved_by": []map[string]any{
					{"user": map[string]any{"username": "bob"}},
				},
			})
		case "/api/v4/projects/sgts%2Fportal/pipelines/77/jobs":
			jobs := []map[string]any{
				{"id": 1, "name": "semgrep-sast", "stage": "test", "status": "success"},
				{"id": 2, "name": "kics-iac-sast", "stage": "test", "status": "success"},
				{"id": 3, "name": "gemnasium-dependency_scanning", "stage": "test", "status": "success"},
			}
			if allCF {
				jobs = append(jobs, map[string]any{"id": 4, "name": "secret_detection", "stage": "test", "status": "success"})
			}
			_ = json.NewEncoder(w).Encode(jobs)
		case "/api/v4/projects/sgts%2Fportal/merge_requests/5/discussions":
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer glSrv.Close()

	dataDir := t.TempDir()
	runGHWatch := func(extra ...string) (int, string) {
		args := append([]string{
			"--data-dir", dataDir,
			"watch", "--forge", "github", "--host", "github.ibm.com", "--repo", "org/app",
			"--cr", "1", "--once", "--cf-level", "1",
			"--base-url", ghSrv.URL + "/api/v3",
			"--graphql-url", ghSrv.URL + "/api/graphql",
			"--allow-gh-cli=false", "--json",
		}, extra...)
		var out, errBuf bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errBuf)
		return code, out.String()
	}

	// Exit 0: Ready.
	if code, out := runGHWatch(); code != 0 {
		t.Fatalf("ready GH watch exit = %d, want 0 (%s)", code, out)
	}

	// Exit 2: Merge conflicts.
	ghMu.Lock()
	ghCfg.mergeableState = "dirty"
	ghMu.Unlock()
	if code, out := runGHWatch(); code != 2 {
		t.Fatalf("conflict GH watch exit = %d, want 2 (%s)", code, out)
	}

	// Exit 3: Unresolved review threads.
	ghMu.Lock()
	ghCfg.mergeableState = "clean"
	ghCfg.unresolved = true
	ghMu.Unlock()
	if code, out := runGHWatch(); code != 3 {
		t.Fatalf("threads GH watch exit = %d, want 3 (%s)", code, out)
	}

	// Exit 4: Failing check.
	ghMu.Lock()
	ghCfg.unresolved = false
	ghCfg.checkConcl = "failure"
	ghMu.Unlock()
	if code, out := runGHWatch(); code != 4 {
		t.Fatalf("failing check GH watch exit = %d, want 4 (%s)", code, out)
	}

	// Exit 6: Merge gate (draft).
	ghMu.Lock()
	ghCfg.checkConcl = "success"
	ghCfg.draft = true
	ghMu.Unlock()
	if code, out := runGHWatch(); code != 6 {
		t.Fatalf("draft GH watch exit = %d, want 6 (%s)", code, out)
	}

	// Exit 7: Query failure.
	ghMu.Lock()
	ghCfg.draft = false
	ghCfg.failQuery = true
	ghMu.Unlock()
	if code, out := runGHWatch(); code != 7 {
		t.Fatalf("query fail GH watch exit = %d, want 7 (%s)", code, out)
	}

	// Exit 8: Andon active.
	ghMu.Lock()
	ghCfg.failQuery = false
	ghMu.Unlock()
	var tmpOut, tmpErr bytes.Buffer
	if code := run([]string{"--data-dir", dataDir, "andon", "raise", "--reason", "halt", "--by", "alice"}, strings.NewReader(""), &tmpOut, &tmpErr); code != 0 {
		t.Fatalf("raise andon failed: %s", tmpErr.String())
	}
	if code, out := runGHWatch(); code != 8 {
		t.Fatalf("andon GH watch exit = %d, want 8 (%s)", code, out)
	}
	_ = run([]string{"--data-dir", dataDir, "andon", "clear", "--by", "alice"}, strings.NewReader(""), &tmpOut, &tmpErr)

	// GitLab watch: CF_LEVEL 1 pass (exit 0) then CF_LEVEL gap (exit 4).
	glArgs := []string{
		"--data-dir", dataDir,
		"watch", "--forge", "gitlab", "--host", "gitlab.sgts.gov", "--repo", "sgts/portal",
		"--cr", "5", "--once", "--base-url", glSrv.URL + "/api/v4", "--cf-level", "1", "--json",
	}
	var glOut, glErr bytes.Buffer
	if code := run(glArgs, strings.NewReader(""), &glOut, &glErr); code != 0 {
		t.Fatalf("GitLab CF1 watch exit = %d, want 0 (%s / %s)", code, glOut.String(), glErr.String())
	}

	glMu.Lock()
	glIncludeAllCF = false
	glMu.Unlock()
	glOut.Reset()
	glErr.Reset()
	if code := run(glArgs, strings.NewReader(""), &glOut, &glErr); code != 4 {
		t.Fatalf("GitLab CF1 gap watch exit = %d, want 4 (%s)", code, glOut.String())
	}
}

func TestMCPStdioRoundTripAndUILifecycle(t *testing.T) {
	dataDir := t.TempDir()

	// 1. MCP stdio round-trip.
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"relman_status","arguments":{"targetBranch":"main","env":"prod"}}}`,
	}, "\n") + "\n"

	var mcpOut, mcpErr bytes.Buffer
	code := run([]string{"--data-dir", dataDir, "mcp", "--transport", "stdio"}, strings.NewReader(requests), &mcpOut, &mcpErr)
	if code != 0 {
		t.Fatalf("mcp stdio exit = %d, stderr=%s", code, mcpErr.String())
	}

	lines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses, got %d:\n%s", len(lines), mcpOut.String())
	}
	if !strings.Contains(lines[1], "relman_evaluate_stack") || !strings.Contains(lines[2], "supervised") {
		t.Errorf("unexpected mcp stdio responses: %v", lines)
	}

	// 2. UI lifecycle with bound random port 127.0.0.1:0.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	var uiErr bytes.Buffer
	uiDone := make(chan int, 1)
	go func() {
		defer pw.Close()
		uiDone <- runUIWithContext(ctx, []string{"--addr", "127.0.0.1:0"}, globalOpts{dataDir: dataDir}, pw, &uiErr)
	}()

	reader := bufio.NewReader(pr)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read UI listening line: %v (%s)", err, uiErr.String())
	}
	const prefix = "ReleaseManager UI listening on "
	if !strings.HasPrefix(line, prefix) {
		t.Fatalf("unexpected UI output: %q", line)
	}
	baseURL := strings.TrimSpace(strings.TrimPrefix(line, prefix))

	client := &http.Client{Timeout: 3 * time.Second}
	healthResp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d", healthResp.StatusCode)
	}

	stateResp, err := client.Get(baseURL + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	_ = stateResp.Body.Close()
	if stateResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/state status = %d", stateResp.StatusCode)
	}

	mcpResp, err := client.Post(baseURL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp status = %d", mcpResp.StatusCode)
	}

	cancel()
	if exitCode := <-uiDone; exitCode != 0 {
		t.Fatalf("ui exit code = %d, stderr=%s", exitCode, uiErr.String())
	}
}

func TestHooksSessionStartAndPreToolUse(t *testing.T) {
	// 1. Missing DB must treat Andon as inactive without creating relman.db.
	emptyDir := filepath.Join(t.TempDir(), "nonexistent-data")
	var out, errBuf bytes.Buffer
	if code := run([]string{"--data-dir", emptyDir, "hook", "session-start"}, strings.NewReader(`{}`), &out, &errBuf); code != 0 {
		t.Fatalf("hook session-start without db exit = %d: %s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "{}" {
		t.Errorf("expected {}, got %q", out.String())
	}
	if _, err := os.Stat(emptyDir); !os.IsNotExist(err) {
		t.Fatalf("hook must not create missing data dir/db, stat err = %v", err)
	}

	// 2. Active Andon DB tests for Antigravity and Claude Code.
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "relman.db"), filepath.Join(dataDir, "decisions.tsv"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.RaiseAndon(context.Background(), domain.AndonState{
		Active:   true,
		Reason:   "security regression",
		RaisedBy: "sec-bot",
	}); err != nil {
		_ = st.Close()
		t.Fatalf("RaiseAndon: %v", err)
	}
	_ = st.Close()

	// Antigravity SessionStart.
	out.Reset()
	if code := run([]string{"--data-dir", dataDir, "hook", "session-start"}, strings.NewReader(`{}`), &out, &errBuf); code != 0 {
		t.Fatalf("agy session-start exit = %d", code)
	}
	var agyStart struct {
		InjectSteps []struct {
			SystemMessage struct {
				SystemMessage string `json:"systemMessage"`
			} `json:"systemMessage"`
		} `json:"injectSteps"`
	}
	if err := json.Unmarshal(out.Bytes(), &agyStart); err != nil {
		t.Fatalf("decode agy session-start: %v (%s)", err, out.String())
	}
	if len(agyStart.InjectSteps) != 1 || !strings.Contains(agyStart.InjectSteps[0].SystemMessage.SystemMessage, "STOP: ReleaseManager global Andon cord is active") {
		t.Fatalf("unexpected agy session-start payload: %+v", agyStart)
	}

	// Claude Code SessionStart.
	out.Reset()
	if code := run([]string{"--data-dir", dataDir, "hook", "session-start", "--host", "claude-code"}, strings.NewReader(`{}`), &out, &errBuf); code != 0 {
		t.Fatalf("cc session-start exit = %d", code)
	}
	var ccStart map[string]string
	_ = json.Unmarshal(out.Bytes(), &ccStart)
	if !strings.Contains(ccStart["systemMessage"], "STOP: ReleaseManager global Andon cord is active") {
		t.Fatalf("unexpected cc session-start payload: %+v", ccStart)
	}

	// Antigravity PreToolUse deny (both CommandLine and lowercase commandLine) and allow.
	for _, cmdJSON := range []string{
		`{"toolCall":{"args":{"CommandLine":"git push origin main"}}}`,
		`{"toolCall":{"args":{"commandLine":"gh pr merge 42 --squash"}}}`,
		`{"toolCall":{"args":{"CommandLine":"git -C repo merge feat && echo done"}}}`,
		`{"toolCall":{"args":{"CommandLine":"glab mr merge 5"}}}`,
		`{"toolCall":{"args":{"CommandLine":"relman ship --repo org/app"}}}`,
		`{"toolCall":{"args":{"CommandLine":"relman --data-dir /tmp/d ship --repo org/app"}}}`,
		`{"toolCall":{"args":{"CommandLine":"gh -R org/app pr merge 42 --squash"}}}`,
		`{"toolCall":{"args":{"CommandLine":"glab -R sgts/portal mr merge 5"}}}`,
		`{"toolCall":{"args":{"CommandLine":"git --namespace team push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"bash -c \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"sh -lc 'gh -R org/app pr merge 1'"}}}`,
		`{"toolCall":{"args":{"CommandLine":"cmd /c \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"cmd /c\"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"cmd /r \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"cmd /r\"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"pwsh -NoProfile -Command \"gh pr merge 1\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -Co \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -Com \"gh pr merge 1\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"pwsh -NoProfile \"relman ship\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -ExecutionPolicy Bypass \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -wd . -Command \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -wd . \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -if Text -Command \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -of Text -Command \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -in Text -Command \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -in Text \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -i Text -Command \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -i Text \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"pwsh -NoProfile -i \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -EncodedCommand ZwBpAHQAIABwAHUAcwBoACAAbwByAGkAZwBpAG4AIABtAGEAaQBuAA=="}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -Command \"& { git push origin main }\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"pwsh -Command \"& { git push origin main }\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"bash -ce \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"bash -o pipefail -ec \"gh pr merge 42\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"bash -c \"exec git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"exec -a mygit git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"exec -ca mygit git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"exec -a ; git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs -n && git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"env -u && git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo -u ; git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo --user ; git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo --user alice git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo -C 3 git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo -D /tmp git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo --chdir /tmp --group wheel git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"git --attr-source HEAD push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo origin main | xargs git push"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo origin main | xargs -n 2 git push"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo {} | xargs -i git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo {} | xargs --replace git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs -e git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs --eof git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs -l git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs --max-lines git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"command -p git push origin main"}}}`,
		`{"toolCall":{"args":{"CommandLine":"env -S \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"env --split-string=\"glab mr merge 5\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"{ git push origin main; }"}}}` ,
		`{"toolCall":{"args":{"CommandLine":"eval \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"iex \"git push origin main\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo \"don't bypass $(git push origin main)\""}}}`,
	} {
		out.Reset()
		if code := run([]string{"--data-dir", dataDir, "hook", "pre-tool-use"}, strings.NewReader(cmdJSON), &out, &errBuf); code != 0 {
			t.Fatalf("agy pre-tool-use exit = %d", code)
		}
		var resp map[string]string
		_ = json.Unmarshal(out.Bytes(), &resp)
		if resp["decision"] != "deny" {
			t.Errorf("expected deny for %s, got %+v", cmdJSON, resp)
		}
	}

	for _, safeJSON := range []string{
		`{"toolCall":{"args":{"CommandLine":"git status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"relman andon clear --by alice"}}}`,
		`{"toolCall":{"args":{"CommandLine":"git commit -m \"avoid git push while frozen\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"git commit -m \"{ git push }\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"gh pr list -R org/app"}}}`,
		`{"toolCall":{"args":{"CommandLine":"env -S \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"cmd /c\"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"cmd /r \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"{ git status; }"}}}`,
		`{"toolCall":{"args":{"CommandLine":"pwsh -Command \"& { git status }\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -File scripts/check.ps1"}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -wd . -Command \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -if Text -of Text \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -in Text -Command \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"powershell -NoProfile -i Text \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"pwsh -NoProfile -i \"git status\""}}}`,
		`{"toolCall":{"args":{"CommandLine":"exec -a"}}}`,
		`{"toolCall":{"args":{"CommandLine":"env -u"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs -n"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo -u"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo --user"}}}`,
		`{"toolCall":{"args":{"CommandLine":"sudo --user alice git status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo {} | xargs -i git status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a | xargs --max-lines git status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"exec git status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"git --attr-source HEAD status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"echo a b | xargs git status"}}}`,
		`{"toolCall":{"args":{"CommandLine":"command -v git push"}}}`,
		`{"toolCall":{"args":{"CommandLine":"bash -e scripts/check.sh"}}}`,
	} {
		out.Reset()
		_ = run([]string{"--data-dir", dataDir, "hook", "pre-tool-use"}, strings.NewReader(safeJSON), &out, &errBuf)
		var resp map[string]string
		_ = json.Unmarshal(out.Bytes(), &resp)
		if resp["decision"] != "allow" {
			t.Errorf("expected allow for %s, got %+v", safeJSON, resp)
		}
	}

	// Claude Code PreToolUse deny & allow.
	out.Reset()
	_ = run([]string{"--data-dir", dataDir, "hook", "pre-tool-use", "--host", "claude-code"},
		strings.NewReader(`{"tool_input":{"command":"git push"}}`), &out, &errBuf)
	var ccDeny struct {
		HookSpecificOutput struct {
			HookEventName      string `json:"hookEventName"`
			PermissionDecision string `json:"permissionDecision"`
			Reason             string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &ccDeny); err != nil {
		t.Fatalf("decode cc deny: %v", err)
	}
	if ccDeny.HookSpecificOutput.HookEventName != "PreToolUse" || ccDeny.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("unexpected cc deny: %+v", ccDeny)
	}

	out.Reset()
	_ = run([]string{"--data-dir", dataDir, "hook", "pre-tool-use", "--host", "claude-code"},
		strings.NewReader(`{"tool_input":{"command":"go test ./..."}}`), &out, &errBuf)
	if strings.TrimSpace(out.String()) != "{}" {
		t.Errorf("expected {} for safe cc command, got %q", out.String())
	}

	// Clear Andon -> mutating command is now allowed.
	st2, err := store.Open(filepath.Join(dataDir, "relman.db"), filepath.Join(dataDir, "decisions.tsv"))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	_ = st2.ClearAndon(context.Background(), "alice", time.Now().UTC())
	_ = st2.Close()

	out.Reset()
	_ = run([]string{"--data-dir", dataDir, "hook", "pre-tool-use"},
		strings.NewReader(`{"toolCall":{"args":{"CommandLine":"git push"}}}`), &out, &errBuf)
	var agyAllow map[string]string
	_ = json.Unmarshal(out.Bytes(), &agyAllow)
	if agyAllow["decision"] != "allow" {
		t.Errorf("expected allow after clear, got %+v", agyAllow)
	}
}

func TestInstallDryRunAndRealCopy(t *testing.T) {
	srcPlugins, err := filepath.Abs(filepath.Join("..", "..", "plugins"))
	if err != nil {
		t.Fatalf("resolve plugins path: %v", err)
	}

	dryTarget := filepath.Join(t.TempDir(), "dry-dest")
	var out, errBuf bytes.Buffer
	if code := run([]string{"install", "--host", "all", "--source", srcPlugins, "--target", dryTarget, "--dry-run"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("install --dry-run failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "[dry-run]") {
		t.Errorf("expected [dry-run] output, got %q", out.String())
	}
	if _, err := os.Stat(dryTarget); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create target dir, stat err = %v", err)
	}

	realTarget := filepath.Join(t.TempDir(), "real-dest")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"install", "--host", "all", "--source", srcPlugins, "--target", realTarget}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("install failed (%d): %s", code, errBuf.String())
	}

	for _, expected := range []string{
		filepath.Join(realTarget, "antigravity", "plugin.json"),
		filepath.Join(realTarget, "antigravity", "hooks.json"),
		filepath.Join(realTarget, "antigravity", "mcp_config.json"),
		filepath.Join(realTarget, "antigravity", "rules", "AGENTS.md"),
		filepath.Join(realTarget, "antigravity", "skills", "relman-watch", "SKILL.md"),
		filepath.Join(realTarget, "claude-code", ".claude-plugin", "plugin.json"),
		filepath.Join(realTarget, "claude-code", ".mcp.json"),
		filepath.Join(realTarget, "claude-code", "hooks", "hooks.json"),
		filepath.Join(realTarget, "claude-code", "skills", "relman-ship", "SKILL.md"),
	} {
		if _, err := os.Stat(expected); err != nil {
			t.Errorf("missing installed file %s: %v", expected, err)
		}
	}
}
