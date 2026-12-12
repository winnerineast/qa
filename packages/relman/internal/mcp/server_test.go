package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type mockStore struct {
	mu           sync.Mutex
	verdicts     []domain.VerificationVerdict
	andon        domain.AndonState
	trustMode    domain.TrustMode
	countersigns []domain.CountersignRecord
	decisions    []domain.DecisionRow
}

func (m *mockStore) SaveVerdict(_ context.Context, v domain.VerificationVerdict) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verdicts = append(m.verdicts, v)
	return nil
}

func (m *mockStore) LatestVerdict(_ context.Context, repo domain.RepoRef, crNumber int) (*domain.VerificationVerdict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.verdicts) - 1; i >= 0; i-- {
		v := m.verdicts[i]
		if v.Repo == repo && v.CRNumber == crNumber {
			cp := v
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockStore) VerdictByPatchID(_ context.Context, repo domain.RepoRef, patchID string) (*domain.VerificationVerdict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.verdicts) - 1; i >= 0; i-- {
		v := m.verdicts[i]
		if v.Repo == repo && v.PatchID == patchID {
			cp := v
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockStore) GetAndon(_ context.Context) (domain.AndonState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.andon, nil
}

func (m *mockStore) RaiseAndon(_ context.Context, state domain.AndonState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.andon = state
	return nil
}

func (m *mockStore) ClearAndon(_ context.Context, actor string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.andon.Active = false
	m.andon.ClearedBy = actor
	t := at.UTC()
	m.andon.ClearedAt = &t
	return nil
}

func (m *mockStore) GetTrustMode(_ context.Context) (domain.TrustMode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.trustMode, nil
}

func (m *mockStore) SetTrustMode(_ context.Context, mode domain.TrustMode, _ string, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.trustMode = mode
	return nil
}

func (m *mockStore) RecordCountersign(_ context.Context, rec domain.CountersignRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.countersigns = append(m.countersigns, rec)
	return nil
}

func (m *mockStore) ListCountersigns(_ context.Context, repo domain.RepoRef, crNumber int) ([]domain.CountersignRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.CountersignRecord
	for _, cs := range m.countersigns {
		if cs.Repo == repo && cs.CRNumber == crNumber {
			out = append(out, cs)
		}
	}
	return out, nil
}

func (m *mockStore) AppendDecision(_ context.Context, row domain.DecisionRow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decisions = append(m.decisions, row)
	return nil
}

func (m *mockStore) ListDecisions(_ context.Context, limit int) ([]domain.DecisionRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 || limit >= len(m.decisions) {
		out := make([]domain.DecisionRow, len(m.decisions))
		copy(out, m.decisions)
		return out, nil
	}
	out := make([]domain.DecisionRow, limit)
	copy(out, m.decisions[len(m.decisions)-limit:])
	return out, nil
}

func (m *mockStore) Close() error { return nil }

type mockForge struct {
	kind domain.ForgeKind
	host string
	crs  map[int]domain.ChangeRequest
	list []domain.ChangeRequest
}

func (f *mockForge) Kind() domain.ForgeKind { return f.kind }
func (f *mockForge) Host() string           { return f.host }

func (f *mockForge) GetChangeRequest(_ context.Context, _ domain.RepoRef, number int) (domain.ChangeRequest, error) {
	cr, ok := f.crs[number]
	if !ok {
		return domain.ChangeRequest{}, fmt.Errorf("CR #%d not found", number)
	}
	return cr, nil
}

func (f *mockForge) ListOpenChangeRequests(_ context.Context, _ domain.RepoRef) ([]domain.ChangeRequest, error) {
	out := make([]domain.ChangeRequest, len(f.list))
	copy(out, f.list)
	return out, nil
}

func (f *mockForge) PostComment(context.Context, domain.RepoRef, int, string) error { return nil }
func (f *mockForge) ReplyToThread(context.Context, domain.RepoRef, int, string, string) error {
	return nil
}
func (f *mockForge) ResolveThread(context.Context, domain.RepoRef, int, string) error { return nil }
func (f *mockForge) MergeChangeRequest(context.Context, domain.RepoRef, int, domain.MergeOptions) (domain.MergeResult, error) {
	return domain.MergeResult{}, nil
}
func (f *mockForge) RetargetBase(context.Context, domain.RepoRef, int, string) error { return nil }

type stubPolicy struct {
	mu          sync.Mutex
	lastEntries []domain.StackEntry
	lastConfig  domain.PolicyConfig
	lastAndon   domain.AndonState
}

func (p *stubPolicy) EvaluateStack(entries []domain.StackEntry, cfg domain.PolicyConfig, andon domain.AndonState) domain.StackDecision {
	p.mu.Lock()
	p.lastEntries = append([]domain.StackEntry(nil), entries...)
	p.lastConfig = cfg
	p.lastAndon = andon
	p.mu.Unlock()

	targetBranch := "main"
	if len(entries) > 0 && entries[0].CR.BaseBranch != "" {
		targetBranch = entries[0].CR.BaseBranch
	}
	effective := cfg.EffectiveTrustMode(targetBranch)

	if andon.Active {
		return domain.StackDecision{
			Status:         domain.StatusBlocker,
			ExitCode:       domain.BlockerAndonActive.ExitCode(),
			EffectiveTrust: effective,
			Blocker: &domain.MergeBlocker{
				Kind:    domain.BlockerAndonActive,
				Summary: andon.Reason,
			},
		}
	}

	var verifiedRun []int
	var ceiling *int
	var pending *int
	for _, entry := range entries {
		if entry.CR.Mergeability == domain.Conflicting {
			num := entry.CR.Number
			return domain.StackDecision{
				Status:         domain.StatusBlocker,
				ExitCode:       domain.BlockerMergeConflicts.ExitCode(),
				EffectiveTrust: effective,
				Blocker: &domain.MergeBlocker{
					Kind:     domain.BlockerMergeConflicts,
					CRNumber: num,
					Summary:  "merge conflict detected",
				},
				VerifiedRunIDs:  verifiedRun,
				CeilingCRNumber: ceiling,
			}
		}
		if entry.Verdict != nil && !entry.Verdict.Level.BlocksMerge() {
			if pending == nil {
				num := entry.CR.Number
				verifiedRun = append(verifiedRun, num)
				ceiling = &num
			}
		} else if pending == nil {
			num := entry.CR.Number
			pending = &num
		}
	}

	status := domain.StatusReady
	if len(entries) == 0 {
		status = domain.StatusComplete
	}
	return domain.StackDecision{
		Status:          status,
		ExitCode:        0,
		EffectiveTrust:  effective,
		VerifiedRunIDs:  verifiedRun,
		CeilingCRNumber: ceiling,
		PendingCRNumber: pending,
	}
}

func testFixture() (*Server, *mockStore, *mockForge, *stubPolicy, domain.RepoRef) {
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
	store := &mockStore{}
	p10 := 10
	p11 := 11
	forge := &mockForge{
		kind: domain.ForgeGitHub,
		host: "github.ibm.com",
		crs: map[int]domain.ChangeRequest{
			10: {
				Number:         10,
				Title:          "feat: base foundation",
				URL:            "https://github.ibm.com/ling-li2/ReleaseManager/pull/10",
				Author:         "alice",
				BaseBranch:     "main",
				HeadBranch:     "feat/base",
				HeadSHA:        "sha-10",
				PatchID:        "patch-10",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewApproved,
				Checks: []domain.PipelineCheck{
					{Name: "unit-tests", Category: domain.CategoryCI, Conclusion: domain.CheckSuccess, Required: true},
					{Name: "sast", Category: domain.CategorySAST, Conclusion: domain.CheckPending, Required: true},
				},
				Threads: []domain.ReviewThread{
					{ID: "t1", Author: "reviewer", Resolved: true, Body: "looks good"},
					{ID: "t2", Author: "bot", IsBot: true, Resolved: false, Body: "check header"},
				},
			},
			11: {
				Number:         11,
				Title:          "feat: middle layer",
				URL:            "https://github.ibm.com/ling-li2/ReleaseManager/pull/11",
				Author:         "bob",
				BaseBranch:     "feat/base",
				HeadBranch:     "feat/mid",
				HeadSHA:        "sha-11-rebased",
				PatchID:        "patch-11",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewApproved,
				ParentNumber:   &p10,
			},
			12: {
				Number:         12,
				Title:          "feat: top layer",
				URL:            "https://github.ibm.com/ling-li2/ReleaseManager/pull/12",
				Author:         "carol",
				BaseBranch:     "feat/mid",
				HeadBranch:     "feat/top",
				HeadSHA:        "sha-12",
				PatchID:        "patch-12",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewRequired,
				ParentNumber:   &p11,
			},
		},
	}
	forge.list = []domain.ChangeRequest{forge.crs[12], forge.crs[10], forge.crs[11]}

	policy := &stubPolicy{}
	srv := NewServer(Dependencies{
		Store: store,
		ResolveForge: func(r domain.RepoRef) (domain.ForgeAdapter, error) {
			if r.Host != repo.Host {
				return nil, fmt.Errorf("unknown host %s", r.Host)
			}
			return forge, nil
		},
		Policy: policy,
		DefaultPolicy: domain.PolicyConfig{
			Mode:                       domain.TrustSupervised,
			RequiredCFLevel:            domain.CFLevel1,
			Env:                        domain.EnvStaging,
			ProdPolicyLock:             true,
			RequireIndependentVerifier: true,
		},
		DashboardBaseURL: "http://127.0.0.1:8080/",
		ServerVersion:    "0.1.0-test",
	})
	return srv, store, forge, policy, repo
}

func callToolStdio(t *testing.T, srv *Server, id int, name string, args any) ToolCallResult {
	t.Helper()
	rawArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	rawParams, err := json.Marshal(ToolCallParams{
		Name:      name,
		Arguments: rawArgs,
	})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	reqLine, err := json.Marshal(Request{
		JSONRPC: JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", id)),
		Method:  "tools/call",
		Params:  rawParams,
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), bytes.NewReader(append(reqLine, '\n')), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", out.String(), err)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected RPC error: %+v", resp.Error)
	}
	resBytes, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var toolRes ToolCallResult
	if err := json.Unmarshal(resBytes, &toolRes); err != nil {
		t.Fatalf("unmarshal ToolCallResult: %v", err)
	}
	return toolRes
}

func TestStdioLifecycleAndFraming(t *testing.T) {
	srv, _, _, _, _ := testFixture()

	input := strings.Join([]string{
		"",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1.0"}}}`,
		`   `,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"unknown/method"}`,
		`{"not valid json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 response lines (notifications produce 0), got %d:\n%s", len(lines), out.String())
	}

	var initResp Response
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("decode init response: %v", err)
	}
	rawInit, _ := json.Marshal(initResp.Result)
	var initResult InitializeResult
	if err := json.Unmarshal(rawInit, &initResult); err != nil {
		t.Fatalf("decode init result: %v", err)
	}
	if initResult.ProtocolVersion != "2025-03-26" {
		t.Errorf("protocolVersion = %q, want 2025-03-26", initResult.ProtocolVersion)
	}
	if initResult.Capabilities.Tools == nil || initResult.Capabilities.Tools.ListChanged {
		t.Errorf("expected capabilities.tools.listChanged=false, got %+v", initResult.Capabilities.Tools)
	}
	if initResult.ServerInfo.Name != "relman" || initResult.ServerInfo.Version != "0.1.0-test" {
		t.Errorf("unexpected serverInfo: %+v", initResult.ServerInfo)
	}

	var pingResp Response
	if err := json.Unmarshal([]byte(lines[1]), &pingResp); err != nil {
		t.Fatalf("decode ping response: %v", err)
	}
	if string(pingResp.ID) != "2" || pingResp.Error != nil {
		t.Errorf("unexpected ping response: %+v", pingResp)
	}

	var listResp Response
	if err := json.Unmarshal([]byte(lines[2]), &listResp); err != nil {
		t.Fatalf("decode tools/list response: %v", err)
	}
	rawList, _ := json.Marshal(listResp.Result)
	var listResult ToolsListResult
	if err := json.Unmarshal(rawList, &listResult); err != nil {
		t.Fatalf("decode ToolsListResult: %v", err)
	}
	if len(listResult.Tools) != 23 {
		t.Fatalf("expected 23 tools, got %d", len(listResult.Tools))
	}
	seenTools := map[string]bool{}
	for _, tool := range listResult.Tools {
		seenTools[tool.Name] = true
		if tool.InputSchema["type"] != "object" {
			t.Errorf("tool %s schema missing object type", tool.Name)
		}
	}
	for _, want := range []string{
		"relman_status",
		"relman_evaluate_cr",
		"relman_evaluate_stack",
		"relman_record_verdict",
		"relman_andon_raise",
		"relman_andon_clear",
		"relman_set_trust_mode",
		"relman_record_countersign",
		"relman_list_decisions",
		"relman_run_review",
		"relman_validate_app",
		"relman_ship_stack",
		"relman_ketchup_briefing",
		"relman_export_bundle",
		"relman_formal_check",
		"relman_correct_mine",
		"relman_formal_run_start",
		"relman_formal_status",
		"relman_formal_decide",
		"relman_sim_query",
		"relman_sim_record",
		"relman_evolve_gate",
		"relman_dream_replay",
	} {
		if !seenTools[want] {
			t.Errorf("missing expected tool %q", want)
		}
	}

	var unknownResp Response
	if err := json.Unmarshal([]byte(lines[3]), &unknownResp); err != nil {
		t.Fatalf("decode unknown method response: %v", err)
	}
	if unknownResp.Error == nil || unknownResp.Error.Code != ErrCodeMethodNotFound {
		t.Errorf("expected -32601 Method not found, got %+v", unknownResp.Error)
	}

	var parseResp Response
	if err := json.Unmarshal([]byte(lines[4]), &parseResp); err != nil {
		t.Fatalf("decode parse error response: %v", err)
	}
	if parseResp.Error == nil || parseResp.Error.Code != ErrCodeParse {
		t.Errorf("expected -32700 parse error, got %+v", parseResp.Error)
	}
}

func TestStdioLargeMessageExceedingScannerLimitAndCancel(t *testing.T) {
	srv, _, _, _, repo := testFixture()

	largeSummary := strings.Repeat("verified-ok-", 8000) // ~96 KiB > 64 KiB bufio.Scanner limit
	res := callToolStdio(t, srv, 1, "relman_record_verdict", map[string]any{
		"repo":          repo,
		"crNumber":      10,
		"headSha":       "sha-10",
		"patchId":       "patch-10",
		"level":         "unit-test-verified",
		"verifierActor": "verifier-1",
		"authorActor":   "alice",
		"summary":       largeSummary,
	})
	if res.IsError {
		t.Fatalf("unexpected tool error on large >64KB payload: %s", res.Content[0].Text)
	}

	// Trailing request without newline still processed cleanly before EOF returns nil.
	var noNLOut bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"ping"}`), &noNLOut); err != nil {
		t.Fatalf("ServeStdio no-newline EOF failed: %v", err)
	}
	if !strings.Contains(noNLOut.String(), `"id":99`) {
		t.Fatalf("expected ping response before EOF, got %q", noNLOut.String())
	}

	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeStdio(ctx, pr, io.Discard)
	}()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil exit on context cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStdio did not stop promptly on context cancellation")
	}
}

func TestHTTPLifecycleAndGuards(t *testing.T) {
	srv, _, _, _, _ := testFixture()
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()

	client := ts.Client()

	getResp, err := client.Get(ts.URL + "/mcp")
	if err != nil {
		t.Fatalf("GET /mcp failed: %v", err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", getResp.StatusCode)
	}
	if allow := getResp.Header.Get("Allow"); allow != http.MethodPost {
		t.Errorf("Allow header = %q, want POST", allow)
	}

	// Notification over /mcp -> 202 Accepted with empty body.
	notifResp, err := client.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil {
		t.Fatalf("POST notification failed: %v", err)
	}
	notifBody, _ := io.ReadAll(notifResp.Body)
	notifResp.Body.Close()
	if notifResp.StatusCode != http.StatusAccepted {
		t.Errorf("notification status = %d, want 202", notifResp.StatusCode)
	}
	if len(notifBody) != 0 {
		t.Errorf("expected empty body for notification, got %q", string(notifBody))
	}

	// Notification with id: null over /mcp -> 202 Accepted with empty body.
	nullNotifResp, err := client.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}`))
	if err != nil {
		t.Fatalf("POST id:null notification failed: %v", err)
	}
	nullNotifBody, _ := io.ReadAll(nullNotifResp.Body)
	nullNotifResp.Body.Close()
	if nullNotifResp.StatusCode != http.StatusAccepted || len(nullNotifBody) != 0 {
		t.Errorf("id:null notification status=%d body=%q, want 202 empty", nullNotifResp.StatusCode, string(nullNotifBody))
	}

	// Root mount initialize -> 200 OK.
	initResp, err := client.Post(ts.URL+"/", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatalf("POST initialize failed: %v", err)
	}
	initBytes, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", initResp.StatusCode)
	}
	if ct := initResp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var rpcInit Response
	if err := json.Unmarshal(initBytes, &rpcInit); err != nil {
		t.Fatalf("decode init HTTP response: %v", err)
	}
	if rpcInit.Error != nil {
		t.Fatalf("unexpected RPC error on HTTP initialize: %+v", rpcInit.Error)
	}

	// Malformed JSON -> 400 Bad Request with -32700.
	badResp, err := client.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0"`))
	if err != nil {
		t.Fatalf("POST malformed JSON failed: %v", err)
	}
	badBytes, _ := io.ReadAll(badResp.Body)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed JSON status = %d, want 400", badResp.StatusCode)
	}
	var rpcBad Response
	if err := json.Unmarshal(badBytes, &rpcBad); err != nil {
		t.Fatalf("decode parse error: %v", err)
	}
	if rpcBad.Error == nil || rpcBad.Error.Code != ErrCodeParse {
		t.Errorf("expected -32700 parse error, got %+v", rpcBad.Error)
	}

	// Oversized request (> 1 MiB) -> 413 Request Entity Too Large.
	oversized := `{"jsonrpc":"2.0","id":9,"method":"ping","params":{"pad":"` + strings.Repeat("a", (1<<20)+1024) + `"}}`
	bigResp, err := client.Post(ts.URL+"/mcp", "application/json", strings.NewReader(oversized))
	if err != nil {
		t.Fatalf("POST oversized body failed: %v", err)
	}
	bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body status = %d, want 413", bigResp.StatusCode)
	}

	// Cross-site Origin on /mcp -> 403 Forbidden.
	evilReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"ping"}`))
	evilReq.Header.Set("Content-Type", "application/json")
	evilReq.Header.Set("Origin", "https://evil.example")
	evilResp, err := client.Do(evilReq)
	if err != nil {
		t.Fatalf("POST cross-origin /mcp failed: %v", err)
	}
	evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin /mcp status = %d, want 403", evilResp.StatusCode)
	}

	// Non-JSON Content-Type (e.g. CORS-safelisted text/plain) -> 415 Unsupported Media Type.
	textReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"ping"}`))
	textReq.Header.Set("Content-Type", "text/plain")
	textResp, err := client.Do(textReq)
	if err != nil {
		t.Fatalf("POST text/plain /mcp failed: %v", err)
	}
	textResp.Body.Close()
	if textResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain /mcp status = %d, want 415", textResp.StatusCode)
	}
}

func TestAllNineToolsAndGovernanceFlows(t *testing.T) {
	srv, store, _, policy, repo := testFixture()

	// 1. relman_status (default fallback + ProdPolicyLock check).
	res := callToolStdio(t, srv, 1, "relman_status", map[string]any{
		"targetBranch": "main",
		"env":          "prod",
	})
	if res.IsError {
		t.Fatalf("relman_status failed: %s", res.Content[0].Text)
	}
	var st statusOutput
	if err := json.Unmarshal([]byte(res.Content[0].Text), &st); err != nil {
		t.Fatalf("decode statusOutput: %v", err)
	}
	if st.TrustMode != domain.TrustSupervised || st.EffectiveTrust != domain.TrustSupervised {
		t.Errorf("unexpected trust mode: %+v", st)
	}
	if st.DashboardURL != "http://127.0.0.1:8080/" {
		t.Errorf("dashboardUrl = %q", st.DashboardURL)
	}

	// 2. relman_set_trust_mode: set auto, check ProdPolicyLock on main vs feature branch.
	res = callToolStdio(t, srv, 2, "relman_set_trust_mode", map[string]any{
		"mode":         "auto",
		"actor":        "release-lead",
		"reason":       "enable auto on staging feature branches",
		"targetBranch": "main",
	})
	if res.IsError {
		t.Fatalf("relman_set_trust_mode failed: %s", res.Content[0].Text)
	}
	var trustOut setTrustModeOutput
	if err := json.Unmarshal([]byte(res.Content[0].Text), &trustOut); err != nil {
		t.Fatalf("decode setTrustModeOutput: %v", err)
	}
	if trustOut.TrustMode != domain.TrustAuto || trustOut.EffectiveTrust != domain.TrustSupervised {
		t.Errorf("expected stored=auto, effective=supervised on main under ProdPolicyLock, got %+v", trustOut)
	}

	// 3. relman_record_verdict: SoD rejection returns isError: true without crashing.
	sodRes := callToolStdio(t, srv, 3, "relman_record_verdict", map[string]any{
		"repo":          repo,
		"crNumber":      10,
		"headSha":       "sha-10",
		"patchId":       "patch-10",
		"level":         "live-ui-verified",
		"verifierActor": "Alice",
		"authorActor":   "alice",
		"summary":       "self check",
	})
	if !sodRes.IsError || !strings.Contains(sodRes.Content[0].Text, "segregation of duties") {
		t.Fatalf("expected SoD error result, got %+v", sodRes)
	}

	// Record valid verdicts for CR 10 and CR 11 (CR 11 recorded on old SHA with same patchId to test rebase survival).
	for _, tc := range []map[string]any{
		{
			"repo":          repo,
			"crNumber":      10,
			"headSha":       "sha-10",
			"patchId":       "patch-10",
			"level":         "live-ui-verified",
			"verifierActor": "verifier-gemini",
			"verifierModel": "gemini-4-neon",
			"authorActor":   "alice",
			"summary":       "verified live UI flow",
			"evidencePaths": []string{"artifacts/cr10.png"},
		},
		{
			"repo":          repo,
			"crNumber":      11,
			"headSha":       "sha-11-old-before-rebase",
			"patchId":       "patch-11",
			"level":         "unit-test-verified",
			"verifierActor": "verifier-claude",
			"authorActor":   "bob",
			"summary":       "unit tests pass",
		},
	} {
		vRes := callToolStdio(t, srv, 4, "relman_record_verdict", tc)
		if vRes.IsError {
			t.Fatalf("relman_record_verdict failed: %s", vRes.Content[0].Text)
		}
	}

	// 4. relman_evaluate_cr on CR 10 with policy overrides.
	evalRes := callToolStdio(t, srv, 5, "relman_evaluate_cr", map[string]any{
		"repo":                       repo,
		"number":                     10,
		"env":                        "uat",
		"requiredCfLevel":            2,
		"allowDraft":                 true,
		"requireIndependentVerifier": true,
	})
	if evalRes.IsError {
		t.Fatalf("relman_evaluate_cr failed: %s", evalRes.Content[0].Text)
	}
	var crOut evaluateCROutput
	if err := json.Unmarshal([]byte(evalRes.Content[0].Text), &crOut); err != nil {
		t.Fatalf("decode evaluateCROutput: %v", err)
	}
	if crOut.Status != domain.StatusReady || crOut.Verdict == nil || crOut.Verdict.Level != domain.VerifyLiveUI {
		t.Errorf("unexpected evaluate_cr output: %+v", crOut)
	}
	if crOut.Checks.Total != 2 || crOut.Checks.Success != 1 || crOut.Checks.Pending != 1 {
		t.Errorf("unexpected check summary: %+v", crOut.Checks)
	}
	if crOut.UnresolvedThreadCount != 1 {
		t.Errorf("unresolvedThreadCount = %d, want 1", crOut.UnresolvedThreadCount)
	}
	if !strings.HasPrefix(crOut.DashboardURL, "http://127.0.0.1:8080/?") || !strings.Contains(crOut.DashboardURL, "cr=10") {
		t.Errorf("unexpected dashboardUrl %q", crOut.DashboardURL)
	}
	if policy.lastConfig.Env != domain.EnvUAT || policy.lastConfig.RequiredCFLevel != domain.CFLevel2 || !policy.lastConfig.AllowDraft {
		t.Errorf("policy overrides not propagated: %+v", policy.lastConfig)
	}

	// 5. relman_evaluate_stack using ListOpenChangeRequests (expects topological order 10, 11, 12 and patch-id survival on 11).
	stackRes := callToolStdio(t, srv, 6, "relman_evaluate_stack", map[string]any{
		"repo": repo,
	})
	if stackRes.IsError {
		t.Fatalf("relman_evaluate_stack failed: %s", stackRes.Content[0].Text)
	}
	var stackOut evaluateStackOutput
	if err := json.Unmarshal([]byte(stackRes.Content[0].Text), &stackOut); err != nil {
		t.Fatalf("decode evaluateStackOutput: %v", err)
	}
	if stackOut.CRCount != 3 || len(stackOut.Entries) != 3 {
		t.Fatalf("expected 3 CRs, got %+v", stackOut)
	}
	if stackOut.Entries[0].Number != 10 || stackOut.Entries[1].Number != 11 || stackOut.Entries[2].Number != 12 {
		t.Errorf("unexpected stack order: %+v", stackOut.Entries)
	}
	if len(stackOut.VerifiedRunIDs) != 2 || stackOut.VerifiedRunIDs[0] != 10 || stackOut.VerifiedRunIDs[1] != 11 {
		t.Errorf("expected contiguous verified run [10, 11] via patch-id survival, got %v", stackOut.VerifiedRunIDs)
	}
	if stackOut.CeilingCRNumber == nil || *stackOut.CeilingCRNumber != 11 {
		t.Errorf("expected ceiling 11, got %v", stackOut.CeilingCRNumber)
	}
	if stackOut.PendingCRNumber == nil || *stackOut.PendingCRNumber != 12 {
		t.Errorf("expected pending 12, got %v", stackOut.PendingCRNumber)
	}

	// Explicit numbers subset.
	subRes := callToolStdio(t, srv, 7, "relman_evaluate_stack", map[string]any{
		"repo":    repo,
		"numbers": []int{10, 11},
	})
	if subRes.IsError {
		t.Fatalf("relman_evaluate_stack(numbers) failed: %s", subRes.Content[0].Text)
	}

	// 6. relman_record_countersign: SoD failure vs valid countersign.
	badCS := callToolStdio(t, srv, 8, "relman_record_countersign", map[string]any{
		"repo":            repo,
		"crNumber":        10,
		"gateName":        "lcp-budget",
		"justification":   "temporary font load",
		"verifierProof":   "p95 +10ms",
		"requestedBy":     "alice",
		"countersignedBy": "ALICE",
	})
	if !badCS.IsError || !strings.Contains(badCS.Content[0].Text, "segregation of duties") {
		t.Fatalf("expected countersign SoD error, got %+v", badCS)
	}

	goodCS := callToolStdio(t, srv, 9, "relman_record_countersign", map[string]any{
		"repo":            repo,
		"crNumber":        10,
		"gateName":        "lcp-budget",
		"justification":   "temporary font load",
		"verifierProof":   "p95 +10ms",
		"requestedBy":     "alice",
		"countersignedBy": "security-lead",
	})
	if goodCS.IsError {
		t.Fatalf("relman_record_countersign failed: %s", goodCS.Content[0].Text)
	}

	// 7. relman_andon_raise & relman_andon_clear.
	raiseRes := callToolStdio(t, srv, 10, "relman_andon_raise", map[string]any{
		"reason":   "trunk CI red on main",
		"raisedBy": "verifier-1",
		"agentId":  "agent-v1",
	})
	if raiseRes.IsError {
		t.Fatalf("relman_andon_raise failed: %s", raiseRes.Content[0].Text)
	}
	var raiseOut andonOutput
	if err := json.Unmarshal([]byte(raiseRes.Content[0].Text), &raiseOut); err != nil {
		t.Fatalf("decode raiseOut: %v", err)
	}
	if !raiseOut.Active || raiseOut.DashboardURL != "http://127.0.0.1:8080/#andon" {
		t.Errorf("unexpected raiseOut: %+v", raiseOut)
	}

	// Evaluating CR while Andon is active should report BlockerAndonActive.
	blockedEval := callToolStdio(t, srv, 11, "relman_evaluate_cr", map[string]any{
		"repo":   repo,
		"number": 10,
	})
	var blockedOut evaluateCROutput
	_ = json.Unmarshal([]byte(blockedEval.Content[0].Text), &blockedOut)
	if blockedOut.Status != domain.StatusBlocker || blockedOut.ExitCode != 8 || blockedOut.Blocker == nil || blockedOut.Blocker.Kind != domain.BlockerAndonActive {
		t.Errorf("expected Andon blocker during active cord, got %+v", blockedOut)
	}

	clearRes := callToolStdio(t, srv, 12, "relman_andon_clear", map[string]any{
		"actor":  "release-lead",
		"reason": "trunk recovered",
	})
	if clearRes.IsError {
		t.Fatalf("relman_andon_clear failed: %s", clearRes.Content[0].Text)
	}
	var clearOut andonOutput
	if err := json.Unmarshal([]byte(clearRes.Content[0].Text), &clearOut); err != nil {
		t.Fatalf("decode clearOut: %v", err)
	}
	if clearOut.Active || clearOut.ClearedBy != "release-lead" || clearOut.ClearedAt == nil {
		t.Errorf("unexpected clearOut: %+v", clearOut)
	}

	// Stale verdict (neither HeadSHA nor PatchID matches) is ignored on evaluate_cr.
	_ = store.SaveVerdict(context.Background(), domain.VerificationVerdict{
		ID:            "v-stale-12",
		Repo:          repo,
		CRNumber:      12,
		HeadSHA:       "sha-12-old",
		PatchID:       "patch-12-old",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "verifier-1",
		AuthorActor:   "carol",
		Summary:       "stale run",
		CreatedAt:     time.Now().UTC(),
	})
	staleEval := callToolStdio(t, srv, 12, "relman_evaluate_cr", map[string]any{
		"repo":   repo,
		"number": 12,
	})
	if staleEval.IsError {
		t.Fatalf("relman_evaluate_cr stale check failed: %s", staleEval.Content[0].Text)
	}
	var staleOut evaluateCROutput
	if err := json.Unmarshal([]byte(staleEval.Content[0].Text), &staleOut); err != nil {
		t.Fatalf("decode staleOut: %v", err)
	}
	if staleOut.Verdict != nil {
		t.Errorf("expected stale verdict to be ignored, got %+v", staleOut.Verdict)
	}

	// Negative limit and invalid env return isError: true.
	negLimit := callToolStdio(t, srv, 12, "relman_list_decisions", map[string]any{"limit": -5})
	if !negLimit.IsError {
		t.Errorf("expected isError=true for negative limit, got %+v", negLimit)
	}
	badEnv := callToolStdio(t, srv, 12, "relman_status", map[string]any{"env": "unknown-tier"})
	if !badEnv.IsError {
		t.Errorf("expected isError=true for invalid env, got %+v", badEnv)
	}

	// Empty DashboardBaseURL omits dashboardUrl field.
	noDashSrv := NewServer(Dependencies{
		Store:         store,
		DefaultPolicy: domain.PolicyConfig{Mode: domain.TrustSupervised},
	})
	noDashRes := callToolStdio(t, noDashSrv, 12, "relman_status", map[string]any{})
	if noDashRes.IsError || strings.Contains(noDashRes.Content[0].Text, "dashboardUrl") {
		t.Errorf("expected dashboardUrl omitted when DashboardBaseURL empty, got %s", noDashRes.Content[0].Text)
	}

	// 8. relman_list_decisions: default 20 and cap 100.
	for i := 0; i < 120; i++ {
		_ = store.AppendDecision(context.Background(), domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "test",
			Decision:  fmt.Sprintf("d-%d", i),
			Why:       "seed",
			Evidence:  "mock",
			Result:    "ok",
		})
	}

	defaultListRes := callToolStdio(t, srv, 13, "relman_list_decisions", map[string]any{})
	if defaultListRes.IsError {
		t.Fatalf("relman_list_decisions default failed: %s", defaultListRes.Content[0].Text)
	}
	var defaultList listDecisionsOutput
	if err := json.Unmarshal([]byte(defaultListRes.Content[0].Text), &defaultList); err != nil {
		t.Fatalf("decode defaultList: %v", err)
	}
	if defaultList.Limit != 20 || defaultList.Count != 20 || len(defaultList.Decisions) != 20 {
		t.Errorf("expected 20 decisions by default, got limit=%d count=%d len=%d", defaultList.Limit, defaultList.Count, len(defaultList.Decisions))
	}

	cappedRes := callToolStdio(t, srv, 14, "relman_list_decisions", map[string]any{"limit": 500})
	if cappedRes.IsError {
		t.Fatalf("relman_list_decisions capped failed: %s", cappedRes.Content[0].Text)
	}
	var cappedList listDecisionsOutput
	if err := json.Unmarshal([]byte(cappedRes.Content[0].Text), &cappedList); err != nil {
		t.Fatalf("decode cappedList: %v", err)
	}
	if cappedList.Limit != 100 || cappedList.Count != 100 || len(cappedList.Decisions) != 100 {
		t.Errorf("expected cap at 100 decisions, got limit=%d count=%d len=%d", cappedList.Limit, cappedList.Count, len(cappedList.Decisions))
	}

	// Unknown tool returns isError: true.
	unknownTool := callToolStdio(t, srv, 15, "relman_nonexistent", map[string]any{})
	if !unknownTool.IsError {
		t.Errorf("expected isError=true for unknown tool, got %+v", unknownTool)
	}

	// Nil store fails gracefully with tool error rather than panic.
	nilSrv := NewServer(Dependencies{})
	nilRes := callToolStdio(t, nilSrv, 16, "relman_status", map[string]any{})
	if !nilRes.IsError {
		t.Errorf("expected tool error when store is nil")
	}

	// Verify forge error path also returns isError: true.
	errForgeSrv := NewServer(Dependencies{
		Store: store,
		ResolveForge: func(domain.RepoRef) (domain.ForgeAdapter, error) {
			return nil, errors.New("forge unreachable")
		},
		Policy: policy,
	})
	forgeErrRes := callToolStdio(t, errForgeSrv, 17, "relman_evaluate_cr", map[string]any{
		"repo":   repo,
		"number": 10,
	})
	if !forgeErrRes.IsError || !strings.Contains(forgeErrRes.Content[0].Text, "forge unreachable") {
		t.Errorf("expected forge error in ToolCallResult, got %+v", forgeErrRes)
	}

	// Missing authorActor must fail validation in relman_record_verdict.
	missingAuthorRes := callToolStdio(t, srv, 18, "relman_record_verdict", map[string]any{
		"repo":          repo,
		"crNumber":      10,
		"headSha":       "sha-10",
		"patchId":       "patch-10",
		"level":         "live-ui-verified",
		"verifierActor": "alice",
		"summary":       "missing author",
	})
	if !missingAuthorRes.IsError || !strings.Contains(missingAuthorRes.Content[0].Text, "authorActor") {
		t.Errorf("expected authorActor validation error, got %+v", missingAuthorRes)
	}

	// Cross-CR VerdictByPatchID guard prevents attaching CR #10 verdict to CR #11.
	_ = store.SaveVerdict(context.Background(), domain.VerificationVerdict{
		ID:            "v-cr10-only",
		Repo:          repo,
		CRNumber:      10,
		HeadSHA:       "sha-shared",
		PatchID:       "patch-11",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "verifier-x",
		AuthorActor:   "bob",
		Summary:       "wrong CR number",
		CreatedAt:     time.Now().UTC(),
	})
	crossCR := callToolStdio(t, srv, 19, "relman_evaluate_cr", map[string]any{
		"repo":   repo,
		"number": 11,
	})
	if crossCR.IsError {
		t.Fatalf("crossCR evaluate failed: %s", crossCR.Content[0].Text)
	}
	var crossOut evaluateCROutput
	_ = json.Unmarshal([]byte(crossCR.Content[0].Text), &crossOut)
	if crossOut.Verdict != nil && crossOut.Verdict.ID == "v-cr10-only" {
		t.Errorf("expected cross-CR patch verdict to be rejected, got %+v", crossOut.Verdict)
	}

	// ProdPolicyLock & non-weakening policyOverrides checks.
	prodSrv := NewServer(Dependencies{
		Store: store,
		ResolveForge: func(domain.RepoRef) (domain.ForgeAdapter, error) {
			return &mockForge{kind: domain.ForgeGitHub, host: repo.Host, crs: map[int]domain.ChangeRequest{
				10: {Number: 10, Author: "alice", BaseBranch: "staging", HeadBranch: "feat/x", HeadSHA: "s", State: domain.CROpen},
			}}, nil
		},
		Policy: policy,
		DefaultPolicy: domain.PolicyConfig{
			Mode:                       domain.TrustSupervised,
			RequiredCFLevel:            domain.CFLevel4,
			Env:                        domain.EnvProd,
			ProdPolicyLock:             true,
			RequireIndependentVerifier: true,
		},
	})
	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
	}{
		{"status downgrade env", "relman_status", map[string]any{"env": "dev", "targetBranch": "staging"}},
		{"evaluate downgrade env", "relman_evaluate_cr", map[string]any{"repo": repo, "number": 10, "env": "dev"}},
		{"evaluate lower cfLevel", "relman_evaluate_cr", map[string]any{"repo": repo, "number": 10, "requiredCfLevel": 1}},
		{"evaluate disable verifier", "relman_evaluate_cr", map[string]any{"repo": repo, "number": 10, "requireIndependentVerifier": false}},
		{"evaluate allowDraft in prod", "relman_evaluate_cr", map[string]any{"repo": repo, "number": 10, "allowDraft": true}},
	} {
		r := callToolStdio(t, prodSrv, 20, tc.tool, tc.args)
		if !r.IsError {
			t.Errorf("%s: expected downward policy override rejection, got %+v", tc.name, r)
		}
	}

	// Dev server with ProdPolicyLock=true must reject {"env":"prod","allowDraft":true} and clamp inherited AllowDraft=true in prod.
	devLockPolicy := &stubPolicy{}
	devWithProdLockSrv := NewServer(Dependencies{
		Store: store,
		ResolveForge: func(domain.RepoRef) (domain.ForgeAdapter, error) {
			return &mockForge{kind: domain.ForgeGitHub, host: repo.Host, crs: map[int]domain.ChangeRequest{
				10: {
					Number:         10,
					Author:         "alice",
					BaseBranch:     "main",
					HeadBranch:     "feat/draft",
					HeadSHA:        "sha-draft",
					State:          domain.CROpen,
					IsDraft:        true,
					Mergeability:   domain.Mergeable,
					ReviewDecision: domain.ReviewApproved,
				},
			}}, nil
		},
		Policy: devLockPolicy,
		DefaultPolicy: domain.PolicyConfig{
			Mode:           domain.TrustSupervised,
			Env:            domain.EnvDev,
			ProdPolicyLock: true,
			AllowDraft:     true,
		},
	})
	prodDraftReject := callToolStdio(t, devWithProdLockSrv, 21, "relman_evaluate_cr", map[string]any{
		"repo":       repo,
		"number":     10,
		"env":        "prod",
		"allowDraft": true,
	})
	if !prodDraftReject.IsError || !strings.Contains(prodDraftReject.Content[0].Text, "cannot allow draft CRs in prod under ProdPolicyLock") {
		t.Errorf("expected prod allowDraft rejection under ProdPolicyLock when DefaultPolicy.Env=dev, got %+v", prodDraftReject)
	}

	prodDraftClamped := callToolStdio(t, devWithProdLockSrv, 22, "relman_evaluate_cr", map[string]any{
		"repo":   repo,
		"number": 10,
		"env":    "prod",
	})
	if prodDraftClamped.IsError {
		t.Fatalf("prodDraftClamped unexpected error: %s", prodDraftClamped.Content[0].Text)
	}
	devLockPolicy.mu.Lock()
	gotCfg := devLockPolicy.lastConfig
	devLockPolicy.mu.Unlock()
	if gotCfg.Env != domain.EnvProd || gotCfg.AllowDraft {
		t.Errorf("expected effective PolicyConfig in prod under ProdPolicyLock to clamp AllowDraft=false, got env=%q allowDraft=%v", gotCfg.Env, gotCfg.AllowDraft)
	}
}
