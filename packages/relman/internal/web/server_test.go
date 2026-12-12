package web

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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/mcp"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

type stubForge struct {
	mu   sync.Mutex
	crs  []domain.ChangeRequest
	err  error
	kind domain.ForgeKind
	host string
}

func (f *stubForge) Kind() domain.ForgeKind { return f.kind }
func (f *stubForge) Host() string           { return f.host }

func (f *stubForge) GetChangeRequest(_ context.Context, _ domain.RepoRef, number int) (domain.ChangeRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return domain.ChangeRequest{}, f.err
	}
	for _, cr := range f.crs {
		if cr.Number == number {
			return cr, nil
		}
	}
	return domain.ChangeRequest{}, fmt.Errorf("CR #%d not found", number)
}

func (f *stubForge) ListOpenChangeRequests(_ context.Context, _ domain.RepoRef) ([]domain.ChangeRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make([]domain.ChangeRequest, len(f.crs))
	copy(out, f.crs)
	return out, nil
}

func (f *stubForge) PostComment(context.Context, domain.RepoRef, int, string) error { return nil }
func (f *stubForge) ReplyToThread(context.Context, domain.RepoRef, int, string, string) error {
	return nil
}
func (f *stubForge) ResolveThread(context.Context, domain.RepoRef, int, string) error { return nil }
func (f *stubForge) MergeChangeRequest(context.Context, domain.RepoRef, int, domain.MergeOptions) (domain.MergeResult, error) {
	return domain.MergeResult{}, nil
}
func (f *stubForge) RetargetBase(context.Context, domain.RepoRef, int, string) error { return nil }

func newTestStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "relman.db"), filepath.Join(dir, "decisions.tsv"))
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func testRepoRef() domain.RepoRef {
	return domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
}

func TestNewServerRequiresStore(t *testing.T) {
	if _, err := NewServer(Config{}); err == nil {
		t.Fatal("expected error when Store is nil")
	}
}

func TestBrokerMonotonicSequencesAndCancel(t *testing.T) {
	b := NewBroker()
	ctx, cancel := context.WithCancel(context.Background())
	ch := b.Subscribe(ctx)
	if got := b.SubscriberCount(); got != 1 {
		t.Fatalf("SubscriberCount = %d, want 1", got)
	}

	ev1 := b.Publish("state", "org/repo", 10, "first", nil)
	ev2 := b.Publish("state", "org/repo", 11, "second", nil)
	if ev1.Sequence != 1 || ev2.Sequence != 2 {
		t.Fatalf("unexpected sequences: %d, %d", ev1.Sequence, ev2.Sequence)
	}

	got1 := <-ch
	got2 := <-ch
	if got1.Sequence != 1 || got2.Sequence != 2 {
		t.Fatalf("received out-of-order sequences: %d, %d", got1.Sequence, got2.Sequence)
	}

	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b.SubscriberCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if b.SubscriberCount() != 0 {
		t.Fatalf("SubscriberCount after cancel = %d, want 0", b.SubscriberCount())
	}
}

func TestStaticRoutesAndSecurityHeaders(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{
		Version: "0.1.0-test",
		Store:   st,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	for _, tc := range []struct {
		path        string
		wantType    string
		wantSnippet string
	}{
		{"/", "text/html; charset=utf-8", "ReleaseManager"},
		{"/styles.css", "text/css; charset=utf-8", "color-scheme: light dark"},
		{"/app.js", "application/javascript; charset=utf-8", "/api/events"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != tc.wantType {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.wantType)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("X-Frame-Options = %q", got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("Referrer-Policy = %q", got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != cspPolicy {
			t.Errorf("Content-Security-Policy = %q, want %q", got, cspPolicy)
		}
		if !strings.Contains(rec.Body.String(), tc.wantSnippet) {
			t.Errorf("GET %s body missing %q", tc.path, tc.wantSnippet)
		}
	}

	// Unknown static path returns 404.
	req404 := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	rec404 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Errorf("unknown path status = %d, want 404", rec404.Code)
	}
}

func TestHealthzAndMCPMount(t *testing.T) {
	st := newTestStore(t)

	// Without MCPHandler, /mcp returns 404.
	srvNoMCP, err := NewServer(Config{Version: "0.1.0-test", Store: st})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	rec := httptest.NewRecorder()
	srvNoMCP.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
	var health map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode /healthz: %v", err)
	}
	if health["status"] != "ok" || health["version"] != "0.1.0-test" {
		t.Errorf("unexpected /healthz body: %+v", health)
	}

	recMCP404 := httptest.NewRecorder()
	srvNoMCP.Handler().ServeHTTP(recMCP404, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)))
	if recMCP404.Code != http.StatusNotFound {
		t.Errorf("/mcp without handler status = %d, want 404", recMCP404.Code)
	}

	// With MCPHandler, /mcp delegates cleanly.
	mcpSrv := mcp.NewServer(mcp.Dependencies{
		Store:         st,
		Policy:        policy.NewEngine(),
		ServerVersion: "0.1.0-test",
	})
	srvWithMCP, err := NewServer(Config{
		Version:    "0.1.0-test",
		Store:      st,
		MCPHandler: mcpSrv.HTTPHandler(),
	})
	if err != nil {
		t.Fatalf("NewServer with MCP: %v", err)
	}
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpRec := httptest.NewRecorder()
	srvWithMCP.Handler().ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("/mcp ping status = %d, want 200 (%s)", mcpRec.Code, mcpRec.Body.String())
	}

	// Cross-origin and text/plain requests to mounted /mcp are rejected.
	mcpEvilReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	mcpEvilReq.Host = "127.0.0.1:8787"
	mcpEvilReq.Header.Set("Origin", "https://evil.example")
	mcpEvilReq.Header.Set("Content-Type", "application/json")
	mcpEvilRec := httptest.NewRecorder()
	srvWithMCP.Handler().ServeHTTP(mcpEvilRec, mcpEvilReq)
	if mcpEvilRec.Code != http.StatusForbidden {
		t.Fatalf("/mcp cross-origin status = %d, want 403", mcpEvilRec.Code)
	}

	mcpTextReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"ping"}`))
	mcpTextReq.Header.Set("Content-Type", "text/plain")
	mcpTextRec := httptest.NewRecorder()
	srvWithMCP.Handler().ServeHTTP(mcpTextRec, mcpTextReq)
	if mcpTextRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("/mcp text/plain status = %d, want 415", mcpTextRec.Code)
	}
}

func TestRefreshAndVerdictRebaseMatchingAndForgeErrors(t *testing.T) {
	st := newTestStore(t)
	repo := testRepoRef()
	parentNum := 10
	forge := &stubForge{
		kind: domain.ForgeGitHub,
		host: "github.ibm.com",
		crs: []domain.ChangeRequest{
			{
				Number:         11,
				Title:          "child feature",
				Author:         "dev-bob",
				BaseBranch:     "feat/base",
				HeadBranch:     "feat/child",
				HeadSHA:        "sha-11-new",
				PatchID:        "patch-11",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewApproved,
				ParentNumber:   &parentNum,
			},
			{
				Number:         10,
				Title:          "base feature",
				Author:         "dev-alice",
				BaseBranch:     "main",
				HeadBranch:     "feat/base",
				HeadSHA:        "sha-10-rebased",
				PatchID:        "patch-10",
				State:          domain.CROpen,
				Mergeability:   domain.Mergeable,
				ReviewDecision: domain.ReviewApproved,
			},
		},
	}

	// Record a passing verdict for CR #10 against its pre-rebase SHA with matching PatchID.
	if err := st.SaveVerdict(context.Background(), domain.VerificationVerdict{
		ID:            "v-10",
		Repo:          repo,
		CRNumber:      10,
		HeadSHA:       "sha-10-old",
		PatchID:       "patch-10",
		Level:         domain.VerifyUnitTest,
		VerifierActor: "verifier-1",
		AuthorActor:   "dev-alice",
		Summary:       "unit suite passed",
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict: %v", err)
	}

	srv, err := NewServer(Config{
		Version: "0.1.0-test",
		Store:   st,
		Forge:   forge,
		Repo:    &repo,
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustAuto,
			Env:                        domain.EnvDev,
			RequiredCFLevel:            domain.CFLevelNone,
			ProdPolicyLock:             true,
			RequireIndependentVerifier: true,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Initial state before refresh.
	recState := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if recState.Code != http.StatusOK {
		t.Fatalf("GET /api/state status = %d", recState.Code)
	}

	// Refresh populates ordered stack (#10 then #11), attaches #10 verdict via PatchID, sets ceiling at #11.
	recRefresh := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRefresh, httptest.NewRequest(http.MethodPost, "/api/refresh", strings.NewReader("{}")))
	if recRefresh.Code != http.StatusOK {
		t.Fatalf("POST /api/refresh status = %d: %s", recRefresh.Code, recRefresh.Body.String())
	}
	var snap StateSnapshot
	if err := json.Unmarshal(recRefresh.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode refresh snapshot: %v", err)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("entries len = %d, want 2", len(snap.Entries))
	}
	if snap.Entries[0].CR.Number != 10 || snap.Entries[1].CR.Number != 11 {
		t.Fatalf("unexpected stack order: %d, %d", snap.Entries[0].CR.Number, snap.Entries[1].CR.Number)
	}
	if snap.Entries[0].Verdict == nil || snap.Entries[0].Verdict.ID != "v-10" {
		t.Fatalf("expected CR #10 verdict attached via PatchID, got %+v", snap.Entries[0].Verdict)
	}
	if snap.StackDecision == nil || len(snap.StackDecision.VerifiedRunIDs) != 1 || snap.StackDecision.VerifiedRunIDs[0] != 10 {
		t.Fatalf("unexpected StackDecision: %+v", snap.StackDecision)
	}
	if snap.StackDecision.CeilingCRNumber == nil || *snap.StackDecision.CeilingCRNumber != 11 {
		t.Fatalf("expected CeilingCRNumber=11, got %v", snap.StackDecision.CeilingCRNumber)
	}
	if snap.EffectiveTrust != domain.TrustSupervised {
		t.Errorf("expected EffectiveTrust clamped to supervised due to main base branch, got %s", snap.EffectiveTrust)
	}

	// Forge error redacts secrets and records lastError cleanly.
	t.Setenv("GITHUB_TOKEN", "secret-token-xyz")
	forge.mu.Lock()
	forge.err = errors.New("upstream 502 with secret-token-xyz")
	forge.mu.Unlock()

	recErr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recErr, httptest.NewRequest(http.MethodPost, "/api/refresh", nil))
	if recErr.Code != http.StatusOK {
		t.Fatalf("POST /api/refresh on forge error status = %d", recErr.Code)
	}
	var errSnap StateSnapshot
	if err := json.Unmarshal(recErr.Body.Bytes(), &errSnap); err != nil {
		t.Fatalf("decode error snapshot: %v", err)
	}
	if errSnap.LastError == "" || strings.Contains(errSnap.LastError, "secret-token-xyz") {
		t.Fatalf("expected sanitized lastError without token leak, got %q", errSnap.LastError)
	}
}

func TestAndonTrustVerdictsDecisionsAndOriginChecks(t *testing.T) {
	st := newTestStore(t)
	repo := testRepoRef()
	srv, err := NewServer(Config{
		Version: "0.1.0-test",
		Store:   st,
		Repo:    &repo,
		PolicyConfig: domain.PolicyConfig{
			Mode:           domain.TrustSupervised,
			Env:            domain.EnvDev,
			ProdPolicyLock: true,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Cross-origin POST /api/* rejected with 403.
	evilReq := httptest.NewRequest(http.MethodPost, "/api/andon/raise", strings.NewReader(`{"reason":"x","raisedBy":"alice"}`))
	evilReq.Host = "127.0.0.1:8787"
	evilReq.Header.Set("Origin", "https://evil.example")
	evilRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status = %d, want 403", evilRec.Code)
	}

	// Different port on localhost is also rejected with 403.
	wrongPortReq := httptest.NewRequest(http.MethodPost, "/api/andon/raise", strings.NewReader(`{"reason":"x","raisedBy":"alice"}`))
	wrongPortReq.Host = "127.0.0.1:8787"
	wrongPortReq.Header.Set("Origin", "http://localhost:9999")
	wrongPortRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wrongPortRec, wrongPortReq)
	if wrongPortRec.Code != http.StatusForbidden {
		t.Fatalf("different port origin status = %d, want 403", wrongPortRec.Code)
	}

	// Loopback alias on same port is allowed.
	loopReq := httptest.NewRequest(http.MethodPost, "/api/andon/raise", strings.NewReader(`{"reason":"broken trunk","raisedBy":"alice","agentId":"agent-1"}`))
	loopReq.Host = "127.0.0.1:8787"
	loopReq.Header.Set("Origin", "http://localhost:8787")
	loopRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loopRec, loopReq)
	if loopRec.Code != http.StatusOK {
		t.Fatalf("loopback raise andon status = %d: %s", loopRec.Code, loopRec.Body.String())
	}
	var raiseSnap StateSnapshot
	if err := json.Unmarshal(loopRec.Body.Bytes(), &raiseSnap); err != nil {
		t.Fatalf("decode raise snapshot: %v", err)
	}
	if !raiseSnap.Andon.Active || raiseSnap.Andon.Reason != "broken trunk" {
		t.Fatalf("unexpected Andon state after raise: %+v", raiseSnap.Andon)
	}
	if raiseSnap.StackDecision == nil || raiseSnap.StackDecision.ExitCode != 8 {
		t.Fatalf("expected exit code 8 when Andon active, got %+v", raiseSnap.StackDecision)
	}

	// Clear Andon.
	clearReq := httptest.NewRequest(http.MethodPost, "/api/andon/clear", strings.NewReader(`{"actor":"bob","reason":"trunk fixed"}`))
	clearRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(clearRec, clearReq)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("clear andon status = %d: %s", clearRec.Code, clearRec.Body.String())
	}
	var clearSnap StateSnapshot
	if err := json.Unmarshal(clearRec.Body.Bytes(), &clearSnap); err != nil {
		t.Fatalf("decode clear snapshot: %v", err)
	}
	if clearSnap.Andon.Active || clearSnap.Andon.ClearedBy != "bob" {
		t.Fatalf("unexpected Andon state after clear: %+v", clearSnap.Andon)
	}

	// 2. Trust mode with ProdPolicyLock clamping on main vs feature branch.
	trustMainReq := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(`{"mode":"auto","actor":"lead","reason":"enable auto","targetBranch":"main"}`))
	trustMainRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(trustMainRec, trustMainReq)
	if trustMainRec.Code != http.StatusOK {
		t.Fatalf("POST /api/trust status = %d: %s", trustMainRec.Code, trustMainRec.Body.String())
	}
	var trustMain trustResponse
	if err := json.Unmarshal(trustMainRec.Body.Bytes(), &trustMain); err != nil {
		t.Fatalf("decode trust response: %v", err)
	}
	if trustMain.Mode != domain.TrustAuto || trustMain.EffectiveTrust != domain.TrustSupervised || !trustMain.ProdPolicyLock {
		t.Fatalf("expected auto clamped to supervised on main, got %+v", trustMain)
	}

	trustFeatReq := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(`{"mode":"auto","actor":"lead","reason":"feature branch","targetBranch":"feat/ui"}`))
	trustFeatRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(trustFeatRec, trustFeatReq)
	if trustFeatRec.Code != http.StatusOK {
		t.Fatalf("POST /api/trust feature status = %d", trustFeatRec.Code)
	}
	var trustFeat trustResponse
	if err := json.Unmarshal(trustFeatRec.Body.Bytes(), &trustFeat); err != nil {
		t.Fatalf("decode trust feature response: %v", err)
	}
	if trustFeat.EffectiveTrust != domain.TrustAuto {
		t.Fatalf("expected effectiveTrust=auto on dev feature branch, got %+v", trustFeat)
	}

	// 3. Verdict SoD rejection (400) and valid verdict (201).
	badVerdictBody := `{
		"repo":{"forge":"github","host":"github.ibm.com","namespace":"ling-li2","name":"ReleaseManager"},
		"crNumber":42,"headSha":"abc123","patchId":"pid42","level":"live-ui-verified",
		"verifierActor":"Alice","authorActor":"alice","summary":"self check"
	}`
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/verdicts", strings.NewReader(badVerdictBody)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("SoD violation status = %d, want 400", badRec.Code)
	}

	missingAuthorBody := `{
		"repo":{"forge":"github","host":"github.ibm.com","namespace":"ling-li2","name":"ReleaseManager"},
		"crNumber":42,"headSha":"abc123","patchId":"pid42","level":"live-ui-verified",
		"verifierActor":"alice","summary":"missing author"
	}`
	missingRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingRec, httptest.NewRequest(http.MethodPost, "/api/verdicts", strings.NewReader(missingAuthorBody)))
	if missingRec.Code != http.StatusBadRequest {
		t.Fatalf("missing authorActor verdict status = %d, want 400", missingRec.Code)
	}

	goodVerdictBody := `{
		"repo":{"forge":"github","host":"github.ibm.com","namespace":"ling-li2","name":"ReleaseManager"},
		"crNumber":42,"headSha":"abc123","patchId":"pid42","level":"live-ui-verified",
		"verifierActor":"verifier-2","authorActor":"alice","summary":"verified UI","evidencePaths":["a.png"]
	}`
	goodRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(goodRec, httptest.NewRequest(http.MethodPost, "/api/verdicts", strings.NewReader(goodVerdictBody)))
	if goodRec.Code != http.StatusCreated {
		t.Fatalf("valid verdict status = %d, want 201 (%s)", goodRec.Code, goodRec.Body.String())
	}

	// 4. GET /api/decisions.
	decRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(decRec, httptest.NewRequest(http.MethodGet, "/api/decisions?limit=10", nil))
	if decRec.Code != http.StatusOK {
		t.Fatalf("GET /api/decisions status = %d", decRec.Code)
	}
	var decPayload struct {
		Count     int                  `json:"count"`
		Decisions []domain.DecisionRow `json:"decisions"`
	}
	if err := json.Unmarshal(decRec.Body.Bytes(), &decPayload); err != nil {
		t.Fatalf("decode decisions: %v", err)
	}
	if decPayload.Count < 4 {
		t.Errorf("expected at least 4 recorded decisions, got %d", decPayload.Count)
	}

	// 5. Oversized POST body (> 1 MiB) returns 413.
	tooBig := bytes.Repeat([]byte("a"), (1<<20)+64)
	bigRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bigRec, httptest.NewRequest(http.MethodPost, "/api/andon/raise", bytes.NewReader(tooBig)))
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized POST status = %d, want 413", bigRec.Code)
	}
}

func TestSSEInitialSnapshotLivePushAndCleanCancel(t *testing.T) {
	st := newTestStore(t)
	srv, err := NewServer(Config{
		Version:           "0.1.0-test",
		Store:             st,
		KeepaliveInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer func() {
		ts.CloseClientConnections()
		ts.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/events", nil)
	if err != nil {
		t.Fatalf("build SSE request: %v", err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("connect /api/events: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("SSE Content-Type = %q", ct)
	}

	type sseFrame struct {
		event string
		data  string
	}
	frames := make(chan sseFrame, 16)
	readErr := make(chan error, 1)
	go func() {
		br := bufio.NewReader(resp.Body)
		var curEvent, curData string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				readErr <- err
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if curEvent != "" || curData != "" {
					frames <- sseFrame{event: curEvent, data: curData}
					curEvent = ""
					curData = ""
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				frames <- sseFrame{event: "keepalive", data: line}
				continue
			}
			if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				curData = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
	}()

	// Expect immediate initial state event.
	select {
	case f := <-frames:
		if f.event != "state" {
			t.Fatalf("first SSE event = %q, want state", f.event)
		}
		var ev domain.Event
		if err := json.Unmarshal([]byte(f.data), &ev); err != nil {
			t.Fatalf("decode initial SSE payload: %v", err)
		}
		if ev.Type != "state" {
			t.Errorf("initial event type = %q, want state", ev.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial SSE state frame")
	}

	// Trigger a live mutation and verify live SSE push.
	raiseBody := `{"reason":"live sse check","raisedBy":"alice"}`
	postResp, err := ts.Client().Post(ts.URL+"/api/andon/raise", "application/json", strings.NewReader(raiseBody))
	if err != nil {
		t.Fatalf("POST /api/andon/raise: %v", err)
	}
	_, _ = io.Copy(io.Discard, postResp.Body)
	_ = postResp.Body.Close()

	var liveReceived bool
	var keepaliveSeen bool
	deadline := time.After(2 * time.Second)
	for !liveReceived || !keepaliveSeen {
		select {
		case f := <-frames:
			if f.event == "keepalive" {
				keepaliveSeen = true
				continue
			}
			if f.event == "state" {
				var ev struct {
					Sequence int64         `json:"sequence"`
					Payload  StateSnapshot `json:"payload"`
				}
				if err := json.Unmarshal([]byte(f.data), &ev); err != nil {
					t.Fatalf("decode live SSE event: %v", err)
				}
				if ev.Payload.Andon.Active && ev.Payload.Andon.Reason == "live sse check" && ev.Sequence >= 1 {
					liveReceived = true
				}
			}
		case err := <-readErr:
			t.Fatalf("SSE reader failed early: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for live SSE update (live=%v keepalive=%v)", liveReceived, keepaliveSeen)
		}
	}

	// Cancel client context and verify clean subscriber cleanup.
	cancel()
	cleanupDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(cleanupDeadline) {
		if srv.Broker().SubscriberCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.Broker().SubscriberCount(); got != 0 {
		t.Errorf("SubscriberCount after SSE cancel = %d, want 0", got)
	}
}

func TestResolveVerdictRejectsSpoofedAuthorOnPatchIDFallback(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	repo := testRepoRef()

	forge := &stubForge{
		kind: domain.ForgeGitHub,
		host: "github.ibm.com",
		crs: []domain.ChangeRequest{
			{
				Number:       10,
				Title:        "feat: enforce SoD on PatchID fallback",
				Author:       "alice",
				BaseBranch:   "main",
				HeadBranch:   "feat/sod-fallback",
				HeadSHA:      "sha-new",
				PatchID:      "patch-same",
				State:        domain.CROpen,
				Mergeability: domain.Mergeable,
			},
		},
	}

	srv, err := NewServer(Config{
		Version: "0.1.0-test",
		Store:   st,
		Forge:   forge,
		Repo:    &repo,
		Policy:  policy.NewEngine(),
		PolicyConfig: domain.PolicyConfig{
			Mode:                       domain.TrustSupervised,
			Env:                        domain.EnvDev,
			RequireIndependentVerifier: true,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Store a spoofed verdict whose AuthorActor differs from CR.Author, but VerifierActor equals CR.Author.
	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "verdict-spoofed-patch",
		Repo:          repo,
		CRNumber:      10,
		HeadSHA:       "sha-old",
		PatchID:       "patch-same",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "Alice",
		AuthorActor:   "decoy-author",
		Summary:       "spoofed author self-verification",
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveVerdict spoofed: %v", err)
	}

	snap, err := srv.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh after spoofed verdict: %v", err)
	}
	if len(snap.Entries) != 1 {
		t.Fatalf("Entries len = %d, want 1", len(snap.Entries))
	}
	if snap.Entries[0].Verdict != nil {
		t.Fatalf("expected spoofed verdict rejected on VerdictByPatchID fallback, got %+v", snap.Entries[0].Verdict)
	}
	if snap.StackDecision == nil || snap.StackDecision.Status != domain.StatusBlocker || snap.StackDecision.ExitCode != 6 {
		t.Fatalf("expected BlockerMergeGate exit 6 with spoofed verdict rejected, got %+v", snap.StackDecision)
	}

	// Recording an independent verifier verdict for the same PatchID should attach cleanly.
	if err := st.SaveVerdict(ctx, domain.VerificationVerdict{
		ID:            "verdict-independent-patch",
		Repo:          repo,
		CRNumber:      10,
		HeadSHA:       "sha-old",
		PatchID:       "patch-same",
		Level:         domain.VerifyLiveUI,
		VerifierActor: "bob",
		AuthorActor:   "alice",
		Summary:       "independent live UI verification",
		CreatedAt:     time.Now().UTC().Add(time.Second),
	}); err != nil {
		t.Fatalf("SaveVerdict independent: %v", err)
	}

	snap2, err := srv.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh after independent verdict: %v", err)
	}
	if snap2.Entries[0].Verdict == nil || snap2.Entries[0].Verdict.ID != "verdict-independent-patch" {
		t.Fatalf("expected independent verdict attached, got %+v", snap2.Entries[0].Verdict)
	}
	if snap2.StackDecision == nil || snap2.StackDecision.Status != domain.StatusReady || snap2.StackDecision.ExitCode != 0 {
		t.Fatalf("expected StatusReady exit 0 after independent verdict, got %+v", snap2.StackDecision)
	}
}
