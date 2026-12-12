package github

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/conformance"
)

type mockPRRecord struct {
	PR           ghPullRequest
	CheckRuns    []ghCheckRun
	Statuses     []ghCommitStatus
	Reviews      []ghReview
	Threads      []*mockThreadRecord
	QueueOnMerge bool
}

type mockThreadRecord struct {
	ID           string
	IsResolved   bool
	Comments     []ghGraphQLComment
	ReplyCounter int
}

type mockGHES struct {
	mu            sync.Mutex
	expectedToken string
	pageSize      int
	prs           map[int]*mockPRRecord
	prOrder       []int
	comments      map[int][]string
	graphQLErr    string
	lastMergeReq  map[string]any
	server        *httptest.Server
}

func newMockGHES(t *testing.T, expectedToken string) *mockGHES {
	t.Helper()
	m := &mockGHES{
		expectedToken: expectedToken,
		prs:           make(map[int]*mockPRRecord),
		comments:      make(map[int][]string),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(func() {
		m.server.CloseClientConnections()
		m.server.Close()
	})
	return m
}

func (m *mockGHES) addPR(rec *mockPRRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.prs[rec.PR.Number]; !exists {
		m.prOrder = append(m.prOrder, rec.PR.Number)
	}
	m.prs[rec.PR.Number] = rec
}

func (m *mockGHES) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if m.expectedToken != "" {
		want := "Bearer " + m.expectedToken
		if r.Header.Get("Authorization") != want {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}

	if r.URL.Path == "/api/graphql" && r.Method == http.MethodPost {
		m.handleGraphQL(w, r)
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/api/v3/repos/") {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v3/repos/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 3 {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	sub := parts[2:]
	switch {
	case len(sub) == 1 && sub[0] == "pulls" && r.Method == http.MethodGet:
		m.handleListPRs(w, r)
	case len(sub) == 2 && sub[0] == "pulls" && r.Method == http.MethodGet:
		m.handleGetPR(w, sub[1])
	case len(sub) == 2 && sub[0] == "pulls" && r.Method == http.MethodPatch:
		m.handlePatchPR(w, r, sub[1])
	case len(sub) == 3 && sub[0] == "pulls" && sub[2] == "reviews" && r.Method == http.MethodGet:
		m.handleGetReviews(w, sub[1])
	case len(sub) == 3 && sub[0] == "pulls" && sub[2] == "merge" && r.Method == http.MethodPut:
		m.handleMergePR(w, r, sub[1])
	case len(sub) == 3 && sub[0] == "issues" && sub[2] == "comments" && r.Method == http.MethodPost:
		m.handlePostComment(w, r, sub[1])
	case len(sub) == 3 && sub[0] == "commits" && sub[2] == "check-runs" && r.Method == http.MethodGet:
		m.handleCheckRuns(w, sub[1])
	case len(sub) == 3 && sub[0] == "commits" && sub[2] == "status" && r.Method == http.MethodGet:
		m.handleCommitStatus(w, sub[1])
	default:
		writeJSONError(w, http.StatusNotFound, "endpoint not implemented")
	}
}

func (m *mockGHES) handleListPRs(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stateFilter := r.URL.Query().Get("state")
	if stateFilter == "" {
		stateFilter = "open"
	}

	var matched []ghPullRequest
	for _, num := range m.prOrder {
		rec := m.prs[num]
		if stateFilter == "all" || strings.EqualFold(rec.PR.State, stateFilter) {
			matched = append(matched, rec.PR)
		}
	}

	if m.pageSize > 0 && len(matched) > m.pageSize {
		page := 1
		if rawPage := r.URL.Query().Get("page"); rawPage != "" {
			if p, err := strconv.Atoi(rawPage); err == nil && p > 0 {
				page = p
			}
		}
		start := (page - 1) * m.pageSize
		if start >= len(matched) {
			writeJSON(w, http.StatusOK, []ghPullRequest{})
			return
		}
		end := min(start+m.pageSize, len(matched))
		if end < len(matched) {
			nextURL := fmt.Sprintf("http://%s%s?state=%s&per_page=%d&page=%d", r.Host, r.URL.Path, stateFilter, m.pageSize, page+1)
			w.Header().Set("Link", fmt.Sprintf("<%s>; rel=\"next\"", nextURL))
		}
		writeJSON(w, http.StatusOK, matched[start:end])
		return
	}

	if matched == nil {
		matched = []ghPullRequest{}
	}
	writeJSON(w, http.StatusOK, matched)
}

func (m *mockGHES) handleGetPR(w http.ResponseWriter, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.prs[num]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "pull request not found")
		return
	}
	writeJSON(w, http.StatusOK, rec.PR)
}

func (m *mockGHES) handlePatchPR(w http.ResponseWriter, r *http.Request, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	var body struct {
		Base string `json:"base"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.prs[num]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "pull request not found")
		return
	}
	rec.PR.Base.Ref = body.Base
	rec.PR.UpdatedAt = time.Now().UTC()
	writeJSON(w, http.StatusOK, rec.PR)
}

func (m *mockGHES) handleGetReviews(w http.ResponseWriter, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.prs[num]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "pull request not found")
		return
	}
	reviews := rec.Reviews
	if reviews == nil {
		reviews = []ghReview{}
	}
	writeJSON(w, http.StatusOK, reviews)
}

func (m *mockGHES) handleMergePR(w http.ResponseWriter, r *http.Request, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	var req map[string]any
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastMergeReq = req
	rec, ok := m.prs[num]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "pull request not found")
		return
	}
	if expectedSHA, _ := req["sha"].(string); expectedSHA != "" && expectedSHA != rec.PR.Head.SHA {
		writeJSONError(w, http.StatusConflict, "head branch was modified")
		return
	}
	if rec.QueueOnMerge {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"merged":  false,
			"queued":  true,
			"message": "queued in merge queue",
		})
		return
	}

	now := time.Now().UTC()
	mergeSHA := "merged-" + rec.PR.Head.SHA
	rec.PR.Merged = true
	rec.PR.MergedAt = &now
	rec.PR.State = "closed"
	rec.PR.UpdatedAt = now
	writeJSON(w, http.StatusOK, map[string]any{
		"sha":     mergeSHA,
		"merged":  true,
		"message": "Pull Request successfully merged",
	})
}

func (m *mockGHES) handlePostComment(w http.ResponseWriter, r *http.Request, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	var body struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.prs[num]; !ok {
		writeJSONError(w, http.StatusNotFound, "pull request not found")
		return
	}
	m.comments[num] = append(m.comments[num], body.Body)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":   len(m.comments[num]),
		"body": body.Body,
	})
}

func (m *mockGHES) handleCheckRuns(w http.ResponseWriter, sha string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rec := range m.prs {
		if rec.PR.Head.SHA == sha {
			runs := rec.CheckRuns
			if runs == nil {
				runs = []ghCheckRun{}
			}
			writeJSON(w, http.StatusOK, ghCheckRunsResponse{
				TotalCount: len(runs),
				CheckRuns:  runs,
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, ghCheckRunsResponse{CheckRuns: []ghCheckRun{}})
}

func (m *mockGHES) handleCommitStatus(w http.ResponseWriter, sha string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rec := range m.prs {
		if rec.PR.Head.SHA == sha {
			statuses := rec.Statuses
			if statuses == nil {
				statuses = []ghCommitStatus{}
			}
			state := "pending"
			if len(statuses) > 0 {
				state = statuses[0].State
			}
			writeJSON(w, http.StatusOK, ghCombinedStatus{
				State:    state,
				Statuses: statuses,
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, ghCombinedStatus{State: "pending", Statuses: []ghCommitStatus{}})
}

func (m *mockGHES) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid GraphQL payload")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.graphQLErr != "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"data": nil,
			"errors": []map[string]string{
				{"message": m.graphQLErr},
			},
		})
		return
	}

	switch {
	case strings.Contains(req.Query, "reviewThreads"):
		numFloat, _ := req.Variables["number"].(float64)
		num := int(numFloat)
		rec, ok := m.prs[num]
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"pullRequest": nil,
					},
				},
			})
			return
		}
		nodes := make([]map[string]any, 0, len(rec.Threads))
		for _, th := range rec.Threads {
			commentNodes := make([]map[string]any, 0, len(th.Comments))
			for _, c := range th.Comments {
				var author any
				if c.Author != nil {
					author = map[string]any{
						"__typename": c.Author.TypeName,
						"login":      c.Author.Login,
					}
				}
				commentNodes = append(commentNodes, map[string]any{
					"author":       author,
					"body":         c.Body,
					"path":         c.Path,
					"line":         c.Line,
					"originalLine": c.OriginalLine,
				})
			}
			nodes = append(nodes, map[string]any{
				"id":         th.ID,
				"isResolved": th.IsResolved,
				"comments": map[string]any{
					"nodes": commentNodes,
				},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"repository": map[string]any{
					"pullRequest": map[string]any{
						"reviewThreads": map[string]any{
							"pageInfo": map[string]any{
								"hasNextPage": false,
								"endCursor":   "",
							},
							"nodes": nodes,
						},
					},
				},
			},
		})

	case strings.Contains(req.Query, "addPullRequestReviewThreadReply"):
		threadID, _ := req.Variables["threadId"].(string)
		body, _ := req.Variables["body"].(string)
		th := m.findThreadLocked(threadID)
		if th == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"errors": []map[string]string{{"message": "thread not found"}},
			})
			return
		}
		th.ReplyCounter++
		th.Comments = append(th.Comments, ghGraphQLComment{
			Author: &ghGraphQLAuthor{TypeName: "User", Login: "responder"},
			Body:   body,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"addPullRequestReviewThreadReply": map[string]any{
					"comment": map[string]any{
						"id": fmt.Sprintf("reply-%d", th.ReplyCounter),
					},
				},
			},
		})

	case strings.Contains(req.Query, "resolveReviewThread"):
		threadID, _ := req.Variables["threadId"].(string)
		th := m.findThreadLocked(threadID)
		if th == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"errors": []map[string]string{{"message": "thread not found"}},
			})
			return
		}
		th.IsResolved = true
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"resolveReviewThread": map[string]any{
					"thread": map[string]any{
						"id":         th.ID,
						"isResolved": true,
					},
				},
			},
		})

	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"errors": []map[string]string{{"message": "unsupported GraphQL operation"}},
		})
	}
}

func (m *mockGHES) findThreadLocked(threadID string) *mockThreadRecord {
	for _, rec := range m.prs {
		for _, th := range rec.Threads {
			if th.ID == threadID {
				return th
			}
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

func TestConformance(t *testing.T) {
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}

	conformance.Run(t, func(t *testing.T) conformance.Fixture {
		t.Helper()
		srv := newMockGHES(t, "test-ghes-token")
		now := time.Now().UTC()
		mergedAt := now.Add(-2 * time.Hour)
		line := 42

		srv.addPR(&mockPRRecord{
			PR: ghPullRequest{
				Number:         101,
				Title:          "feat: add deterministic gate",
				HTMLURL:        "https://github.ibm.com/ling-li2/ReleaseManager/pull/101",
				State:          "open",
				Mergeable:      boolPtr(true),
				MergeableState: "clean",
				UpdatedAt:      now,
				User:           ghUser{Login: "alice"},
				Head:           ghBranch{Ref: "feat/gate", SHA: "sha-open-101"},
				Base:           ghBranch{Ref: "main", SHA: "sha-main"},
			},
			CheckRuns: []ghCheckRun{
				{Name: "CodeQL", Status: "completed", Conclusion: "success", HTMLURL: "https://github.ibm.com/run/1"},
			},
			Reviews: []ghReview{
				{ID: 1, User: ghUser{Login: "bob"}, State: "APPROVED", SubmittedAt: now},
			},
			Threads: []*mockThreadRecord{
				{
					ID:         "PRRT_kwDO_1",
					IsResolved: false,
					Comments: []ghGraphQLComment{
						{
							Author: &ghGraphQLAuthor{TypeName: "Bot", Login: "bugbot[bot]"},
							Body:   "Ensure nil guard is tested.",
							Path:   "internal/policy/gate.go",
							Line:   &line,
						},
					},
				},
			},
		})

		srv.addPR(&mockPRRecord{
			PR: ghPullRequest{
				Number:    99,
				Title:     "chore: bootstrap",
				HTMLURL:   "https://github.ibm.com/ling-li2/ReleaseManager/pull/99",
				State:     "closed",
				Merged:    true,
				MergedAt:  &mergedAt,
				UpdatedAt: mergedAt,
				User:      ghUser{Login: "alice"},
				Head:      ghBranch{Ref: "chore/boot", SHA: "sha-merged-99"},
				Base:      ghBranch{Ref: "main", SHA: "sha-main"},
			},
		})

		adapter, err := New(Config{
			Host:       "github.ibm.com",
			BaseURL:    srv.server.URL + "/api/v3",
			GraphQLURL: srv.server.URL + "/api/graphql",
			Token:      "test-ghes-token",
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		return conformance.Fixture{
			Adapter:        adapter,
			Repo:           repo,
			OpenCRNumber:   101,
			MergedCRNumber: 99,
			ThreadID:       "PRRT_kwDO_1",
		}
	})
}

func TestConfigAndTokenResolution(t *testing.T) {
	t.Run("DefaultAndNormalizedHosts", func(t *testing.T) {
		t.Setenv("RELMAN_GITHUB_TOKEN", "")
		t.Setenv("GH_ENTERPRISE_TOKEN", "")
		t.Setenv("GITHUB_TOKEN", "")

		aDefault, err := New(Config{})
		if err != nil {
			t.Fatalf("New default: %v", err)
		}
		if aDefault.Host() != "github.ibm.com" {
			t.Errorf("Host = %q, want github.ibm.com", aDefault.Host())
		}
		if aDefault.baseURL != "https://github.ibm.com/api/v3" || aDefault.graphQLURL != "https://github.ibm.com/api/graphql" {
			t.Errorf("endpoints = (%q, %q)", aDefault.baseURL, aDefault.graphQLURL)
		}

		aPublic, err := New(Config{Host: "HTTPS://GitHub.com/org/repo/"})
		if err != nil {
			t.Fatalf("New github.com: %v", err)
		}
		if aPublic.Host() != "github.com" {
			t.Errorf("Host = %q, want github.com", aPublic.Host())
		}
		if aPublic.baseURL != "https://api.github.com" || aPublic.graphQLURL != "https://api.github.com/graphql" {
			t.Errorf("github.com endpoints = (%q, %q)", aPublic.baseURL, aPublic.graphQLURL)
		}

		aBaseOnly, err := New(Config{BaseURL: "https://ghes.internal.example:8443/api/v3/"})
		if err != nil {
			t.Fatalf("New base only: %v", err)
		}
		if aBaseOnly.Host() != "ghes.internal.example:8443" {
			t.Errorf("Host = %q, want ghes.internal.example:8443", aBaseOnly.Host())
		}
		if aBaseOnly.baseURL != "https://ghes.internal.example:8443/api/v3" {
			t.Errorf("baseURL = %q", aBaseOnly.baseURL)
		}
		if aBaseOnly.graphQLURL != "https://ghes.internal.example:8443/api/v3/graphql" {
			t.Errorf("graphQLURL = %q", aBaseOnly.graphQLURL)
		}
	})

	t.Run("TokenPrecedenceAndSecretRedaction", func(t *testing.T) {
		origCmd := ghTokenCommand
		t.Cleanup(func() { ghTokenCommand = origCmd })
		ghTokenCommand = func(_ context.Context, host string) (string, error) {
			return "cli-tok-" + host + "\n", nil
		}

		t.Setenv("RELMAN_GITHUB_TOKEN", "relman-env-tok")
		t.Setenv("GH_ENTERPRISE_TOKEN", "ghe-env-tok")
		t.Setenv("GITHUB_TOKEN", "gh-env-tok")

		a1, err := New(Config{Token: "explicit-tok", AllowGHCLIFallback: true})
		if err != nil {
			t.Fatalf("New explicit: %v", err)
		}
		if a1.token != "explicit-tok" {
			t.Errorf("token = %q, want explicit-tok", a1.token)
		}

		a2, err := New(Config{AllowGHCLIFallback: true})
		if err != nil {
			t.Fatalf("New RELMAN_GITHUB_TOKEN: %v", err)
		}
		if a2.token != "relman-env-tok" {
			t.Errorf("token = %q, want relman-env-tok", a2.token)
		}

		t.Setenv("RELMAN_GITHUB_TOKEN", "")
		a3, err := New(Config{AllowGHCLIFallback: true})
		if err != nil {
			t.Fatalf("New GH_ENTERPRISE_TOKEN: %v", err)
		}
		if a3.token != "ghe-env-tok" {
			t.Errorf("token = %q, want ghe-env-tok", a3.token)
		}

		t.Setenv("GH_ENTERPRISE_TOKEN", "")
		a4, err := New(Config{AllowGHCLIFallback: true})
		if err != nil {
			t.Fatalf("New GITHUB_TOKEN: %v", err)
		}
		if a4.token != "gh-env-tok" {
			t.Errorf("token = %q, want gh-env-tok", a4.token)
		}

		t.Setenv("GITHUB_TOKEN", "")
		a5, err := New(Config{Host: "github.ibm.com", AllowGHCLIFallback: true})
		if err != nil {
			t.Fatalf("New gh cli fallback: %v", err)
		}
		if a5.token != "cli-tok-github.ibm.com" {
			t.Errorf("token = %q, want cli-tok-github.ibm.com", a5.token)
		}

		secretTok := "super-secret-value-123"
		echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSONError(w, http.StatusBadRequest, "bad token "+secretTok)
		}))
		t.Cleanup(func() {
			echoSrv.CloseClientConnections()
			echoSrv.Close()
		})

		aSecret, err := New(Config{
			Host:    "github.ibm.com",
			BaseURL: echoSrv.URL,
			Token:   secretTok,
		})
		if err != nil {
			t.Fatalf("New secret server: %v", err)
		}
		err = aSecret.PostComment(context.Background(), domain.RepoRef{
			Forge:     domain.ForgeGitHub,
			Host:      "github.ibm.com",
			Namespace: "o",
			Name:      "r",
		}, 1, "hi")
		if err == nil {
			t.Fatal("expected error from 400 server")
		}
		if strings.Contains(err.Error(), secretTok) {
			t.Fatalf("error leaked token value: %v", err)
		}
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Errorf("expected redacted marker in error, got: %v", err)
		}
	})

	t.Run("InvalidCAFileErrors", func(t *testing.T) {
		if _, err := New(Config{CAFile: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
			t.Fatal("expected error for missing CAFile")
		}

		badPEM := filepath.Join(t.TempDir(), "invalid.pem")
		if err := os.WriteFile(badPEM, []byte("not a valid certificate"), 0o600); err != nil {
			t.Fatalf("write bad PEM: %v", err)
		}
		if _, err := New(Config{CAFile: badPEM}); err == nil {
			t.Fatal("expected error for invalid PEM CAFile")
		}
	})
}

func TestRetargetBase(t *testing.T) {
	srv := newMockGHES(t, "tok")
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 12,
			Title:  "stacked child",
			State:  "open",
			User:   ghUser{Login: "dev"},
			Head:   ghBranch{Ref: "feat/child", SHA: "sha-12"},
			Base:   ghBranch{Ref: "feat/parent", SHA: "sha-11"},
		},
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}
	if err := adapter.RetargetBase(context.Background(), repo, 12, "main"); err != nil {
		t.Fatalf("RetargetBase: %v", err)
	}

	cr, err := adapter.GetChangeRequest(context.Background(), repo, 12)
	if err != nil {
		t.Fatalf("GetChangeRequest: %v", err)
	}
	if cr.BaseBranch != "main" {
		t.Fatalf("BaseBranch = %q, want main", cr.BaseBranch)
	}
}

func TestMergeabilityStates(t *testing.T) {
	srv := newMockGHES(t, "tok")
	srv.addPR(&mockPRRecord{PR: ghPullRequest{Number: 1, State: "open", Mergeable: boolPtr(false), MergeableState: "blocked", User: ghUser{Login: "a"}, Head: ghBranch{Ref: "b1", SHA: "s1"}, Base: ghBranch{Ref: "main"}}})
	srv.addPR(&mockPRRecord{PR: ghPullRequest{Number: 2, State: "open", Mergeable: nil, MergeableState: "dirty", User: ghUser{Login: "a"}, Head: ghBranch{Ref: "b2", SHA: "s2"}, Base: ghBranch{Ref: "main"}}})
	srv.addPR(&mockPRRecord{PR: ghPullRequest{Number: 3, State: "open", Mergeable: boolPtr(true), MergeableState: "clean", User: ghUser{Login: "a"}, Head: ghBranch{Ref: "b3", SHA: "s3"}, Base: ghBranch{Ref: "main"}}})
	srv.addPR(&mockPRRecord{PR: ghPullRequest{Number: 4, State: "open", Mergeable: nil, MergeableState: "unknown", User: ghUser{Login: "a"}, Head: ghBranch{Ref: "b4", SHA: "s4"}, Base: ghBranch{Ref: "main"}}})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}
	cases := []struct {
		num  int
		want domain.Mergeability
	}{
		{1, domain.Conflicting},
		{2, domain.Conflicting},
		{3, domain.Mergeable},
		{4, domain.MergeabilityUnknown},
	}

	for _, tc := range cases {
		cr, err := adapter.GetChangeRequest(context.Background(), repo, tc.num)
		if err != nil {
			t.Fatalf("PR #%d: %v", tc.num, err)
		}
		if cr.Mergeability != tc.want {
			t.Errorf("PR #%d Mergeability = %q, want %q", tc.num, cr.Mergeability, tc.want)
		}
	}
}

func TestCheckClassificationAndConclusions(t *testing.T) {
	catCases := []struct {
		name string
		want domain.CheckCategory
	}{
		{"CodeQL (go)", domain.CategorySAST},
		{"semgrep/sast", domain.CategorySAST},
		{"Fortify Static Scan", domain.CategorySAST},
		{"iac-sast / checkov", domain.CategoryIaCSAST},
		{"kics-scan", domain.CategoryIaCSAST},
		{"tfsec", domain.CategoryIaCSAST},
		{"trivy-iac", domain.CategoryIaCSAST},
		{"dependabot/npm", domain.CategorySCA},
		{"snyk-test", domain.CategorySCA},
		{"trivy-fs", domain.CategorySCA},
		{"nexus-iq-sca", domain.CategorySCA},
		{"GitHub Advanced Security / secret-scanning", domain.CategorySecretDetection},
		{"gitleaks", domain.CategorySecretDetection},
		{"trufflehog-verified", domain.CategorySecretDetection},
		{"OWASP ZAP DAST", domain.CategoryDAST},
		{"invicti-dast", domain.CategoryDAST},
		{"SonarQube Quality Gate", domain.CategorySonarQube},
		{"cosign-signing", domain.CategorySigning},
		{"sigstore / notary", domain.CategorySigning},
		{"CycloneDX SBOM", domain.CategorySBOMSLSA},
		{"slsa-provenance-attest", domain.CategorySBOMSLSA},
		{"Oobee WCAG Scan", domain.CategoryOobeeA11y},
		{"purple-a11y", domain.CategoryOobeeA11y},
		{"Cursor Bugbot", domain.CategoryReviewAutomation},
		{"copilot-review", domain.CategoryReviewAutomation},
		{"CodeRabbit", domain.CategoryReviewAutomation},
		{"review-bot", domain.CategoryReviewAutomation},
		{"danger", domain.CategoryReviewAutomation},
		{"ci/jenkins/build", domain.CategoryCI},
		{"golangci-lint", domain.CategoryCI},
		{"unit-tests", domain.CategoryCI},
		{"tekton-e2e-check", domain.CategoryCI},
		{"custom-scan", domain.CategoryOther},
		{"license/cla", domain.CategoryOther},
	}

	for _, tc := range catCases {
		if got := ClassifyCheck(tc.name); got != tc.want {
			t.Errorf("ClassifyCheck(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}

	concCases := []struct {
		status     string
		conclusion string
		want       domain.CheckConclusion
	}{
		{"queued", "", domain.CheckPending},
		{"in_progress", "", domain.CheckPending},
		{"waiting", "", domain.CheckPending},
		{"pending", "", domain.CheckPending},
		{"requested", "", domain.CheckPending},
		{"", "pending", domain.CheckPending},
		{"completed", "success", domain.CheckSuccess},
		{"completed", "failure", domain.CheckFailure},
		{"completed", "timed_out", domain.CheckFailure},
		{"completed", "action_required", domain.CheckFailure},
		{"completed", "startup_failure", domain.CheckFailure},
		{"", "error", domain.CheckFailure},
		{"completed", "cancelled", domain.CheckCancelled},
		{"completed", "skipped", domain.CheckSkipped},
		{"completed", "neutral", domain.CheckNeutral},
		{"completed", "stale", domain.CheckNeutral},
	}

	for _, tc := range concCases {
		if got := NormalizeCheckConclusion(tc.status, tc.conclusion); got != tc.want {
			t.Errorf("NormalizeCheckConclusion(%q, %q) = %q, want %q", tc.status, tc.conclusion, got, tc.want)
		}
	}

	srv := newMockGHES(t, "tok")
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 20,
			State:  "open",
			User:   ghUser{Login: "alice"},
			Head:   ghBranch{Ref: "feat/checks", SHA: "sha-checks"},
			Base:   ghBranch{Ref: "main"},
		},
		CheckRuns: []ghCheckRun{
			{Name: "CodeQL", Status: "completed", Conclusion: "success", HTMLURL: "https://github.ibm.com/cr/1"},
			{Name: "Cursor Bugbot", Status: "in_progress", DetailsURL: "https://github.ibm.com/cr/2"},
		},
		Statuses: nil, // Empty statuses must not produce a phantom pending check.
	})
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 21,
			State:  "open",
			User:   ghUser{Login: "alice"},
			Head:   ghBranch{Ref: "feat/status", SHA: "sha-status"},
			Base:   ghBranch{Ref: "main"},
		},
		Statuses: []ghCommitStatus{
			{Context: "jenkins/build", State: "error", TargetURL: "https://jenkins.example/1"},
		},
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "o", Name: "r"}

	cr20, err := adapter.GetChangeRequest(context.Background(), repo, 20)
	if err != nil {
		t.Fatalf("PR #20: %v", err)
	}
	if len(cr20.Checks) != 2 {
		t.Fatalf("PR #20 checks = %d, want 2 (%+v)", len(cr20.Checks), cr20.Checks)
	}
	if cr20.Checks[0].Category != domain.CategorySAST || cr20.Checks[0].Conclusion != domain.CheckSuccess || !cr20.Checks[0].Required {
		t.Errorf("check[0] = %+v", cr20.Checks[0])
	}
	if cr20.Checks[1].Category != domain.CategoryReviewAutomation || cr20.Checks[1].Conclusion != domain.CheckPending || cr20.Checks[1].Required || cr20.Checks[1].URL != "https://github.ibm.com/cr/2" {
		t.Errorf("check[1] = %+v", cr20.Checks[1])
	}

	cr21, err := adapter.GetChangeRequest(context.Background(), repo, 21)
	if err != nil {
		t.Fatalf("PR #21: %v", err)
	}
	if len(cr21.Checks) != 1 || cr21.Checks[0].Category != domain.CategoryCI || cr21.Checks[0].Conclusion != domain.CheckFailure || !cr21.Checks[0].Required {
		t.Errorf("PR #21 checks = %+v", cr21.Checks)
	}

	// MergeableState "blocked" with no reviews and no failing/pending checks sets ReviewRequired;
	// with a pending check it stays ReviewNone so policy reports StatusWaiting.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 22, State: "open", Mergeable: boolPtr(true), MergeableState: "blocked", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b22", SHA: "s22"}, Base: ghBranch{Ref: "main"}},
	})
	cr22, err := adapter.GetChangeRequest(context.Background(), repo, 22)
	if err != nil {
		t.Fatalf("PR #22: %v", err)
	}
	if cr22.ReviewDecision != domain.ReviewRequired {
		t.Errorf("PR #22 blocked without pending checks: ReviewDecision = %q, want review_required", cr22.ReviewDecision)
	}

	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 23, State: "open", Mergeable: boolPtr(true), MergeableState: "blocked", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b23", SHA: "s23"}, Base: ghBranch{Ref: "main"}},
		CheckRuns: []ghCheckRun{
			{Name: "unit-tests", Status: "in_progress"},
		},
	})
	cr23, err := adapter.GetChangeRequest(context.Background(), repo, 23)
	if err != nil {
		t.Fatalf("PR #23: %v", err)
	}
	if cr23.ReviewDecision != domain.ReviewNone {
		t.Errorf("PR #23 blocked with pending check: ReviewDecision = %q, want none", cr23.ReviewDecision)
	}

	// MergeableState "blocked" with failing non-required ReviewAutomation check must still set ReviewRequired.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 24, State: "open", Mergeable: boolPtr(true), MergeableState: "blocked", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b24", SHA: "s24"}, Base: ghBranch{Ref: "main"}},
		CheckRuns: []ghCheckRun{
			{Name: "unit-tests", Status: "completed", Conclusion: "success"},
			{Name: "Cursor Bugbot", Status: "completed", Conclusion: "failure"},
		},
	})
	cr24, err := adapter.GetChangeRequest(context.Background(), repo, 24)
	if err != nil {
		t.Fatalf("PR #24: %v", err)
	}
	if cr24.ReviewDecision != domain.ReviewRequired {
		t.Errorf("PR #24 blocked with failing non-required bugbot: ReviewDecision = %q, want review_required", cr24.ReviewDecision)
	}

	// MergeableState "blocked" with 1 non-author APPROVED review must upgrade ReviewApproved -> ReviewRequired.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 25, State: "open", Mergeable: boolPtr(true), MergeableState: "blocked", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b25", SHA: "s25"}, Base: ghBranch{Ref: "main"}},
		CheckRuns: []ghCheckRun{
			{Name: "unit-tests", Status: "completed", Conclusion: "success"},
		},
		Reviews: []ghReview{
			{User: ghUser{Login: "bob"}, State: "APPROVED"},
		},
	})
	cr25, err := adapter.GetChangeRequest(context.Background(), repo, 25)
	if err != nil {
		t.Fatalf("PR #25: %v", err)
	}
	if cr25.ReviewDecision != domain.ReviewRequired {
		t.Errorf("PR #25 blocked with 1 approval: ReviewDecision = %q, want review_required", cr25.ReviewDecision)
	}

	// MergeableState "blocked" with pending non-required ReviewAutomation check preserves ReviewNone (StatusWaiting).
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 26, State: "open", Mergeable: boolPtr(true), MergeableState: "blocked", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b26", SHA: "s26"}, Base: ghBranch{Ref: "main"}},
		CheckRuns: []ghCheckRun{
			{Name: "unit-tests", Status: "completed", Conclusion: "success"},
			{Name: "Cursor Bugbot", Status: "in_progress"},
		},
	})
	cr26, err := adapter.GetChangeRequest(context.Background(), repo, 26)
	if err != nil {
		t.Fatalf("PR #26: %v", err)
	}
	if cr26.ReviewDecision != domain.ReviewNone {
		t.Errorf("PR #26 blocked with pending bugbot: ReviewDecision = %q, want none", cr26.ReviewDecision)
	}
}

func TestReviewDecisionPrecedenceAndSoD(t *testing.T) {
	srv := newMockGHES(t, "tok")
	// PR 1: CHANGES_REQUESTED overrides APPROVED; COMMENTED does not clear APPROVED.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 1, State: "open", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b1", SHA: "s1"}, Base: ghBranch{Ref: "main"}},
		Reviews: []ghReview{
			{User: ghUser{Login: "bob"}, State: "APPROVED"},
			{User: ghUser{Login: "bob"}, State: "COMMENTED"},
			{User: ghUser{Login: "carol"}, State: "CHANGES_REQUESTED"},
		},
	})
	// PR 2: DISMISSED clears CHANGES_REQUESTED, leaving bob's APPROVED.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 2, State: "open", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b2", SHA: "s2"}, Base: ghBranch{Ref: "main"}},
		Reviews: []ghReview{
			{User: ghUser{Login: "carol"}, State: "CHANGES_REQUESTED"},
			{User: ghUser{Login: "carol"}, State: "DISMISSED"},
			{User: ghUser{Login: "bob"}, State: "APPROVED"},
			{User: ghUser{Login: "bob"}, State: "COMMENTED"},
		},
	})
	// PR 3: PR author approves own PR -> BlockedBySoD=true, excluded from ApprovedBy, ReviewRequired.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 3, State: "open", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b3", SHA: "s3"}, Base: ghBranch{Ref: "main"}},
		Reviews: []ghReview{
			{User: ghUser{Login: "Alice"}, State: "APPROVED"},
			{User: ghUser{Login: "bob"}, State: "APPROVED"},
		},
	})
	// PR 4: No meaningful reviews -> ReviewNone.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 4, State: "open", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b4", SHA: "s4"}, Base: ghBranch{Ref: "main"}},
		Reviews: []ghReview{
			{User: ghUser{Login: "bob"}, State: "COMMENTED"},
		},
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "o", Name: "r"}

	cr1, err := adapter.GetChangeRequest(context.Background(), repo, 1)
	if err != nil {
		t.Fatalf("PR #1: %v", err)
	}
	if cr1.ReviewDecision != domain.ReviewChangesRequested {
		t.Errorf("PR #1 ReviewDecision = %q, want changes_requested", cr1.ReviewDecision)
	}
	if !slices.Equal(cr1.Approvals.ApprovedBy, []string{"bob"}) {
		t.Errorf("PR #1 ApprovedBy = %v, want [bob]", cr1.Approvals.ApprovedBy)
	}

	cr2, err := adapter.GetChangeRequest(context.Background(), repo, 2)
	if err != nil {
		t.Fatalf("PR #2: %v", err)
	}
	if cr2.ReviewDecision != domain.ReviewApproved || cr2.Approvals.BlockedBySoD {
		t.Errorf("PR #2 decision=%q sod=%v", cr2.ReviewDecision, cr2.Approvals.BlockedBySoD)
	}

	cr3, err := adapter.GetChangeRequest(context.Background(), repo, 3)
	if err != nil {
		t.Fatalf("PR #3: %v", err)
	}
	if !cr3.Approvals.BlockedBySoD {
		t.Error("PR #3 expected BlockedBySoD=true")
	}
	if cr3.ReviewDecision != domain.ReviewRequired {
		t.Errorf("PR #3 ReviewDecision = %q, want review_required", cr3.ReviewDecision)
	}
	if !slices.Equal(cr3.Approvals.ApprovedBy, []string{"bob"}) {
		t.Errorf("PR #3 ApprovedBy = %v, want [bob] (author excluded)", cr3.Approvals.ApprovedBy)
	}

	cr4, err := adapter.GetChangeRequest(context.Background(), repo, 4)
	if err != nil {
		t.Fatalf("PR #4: %v", err)
	}
	if cr4.ReviewDecision != domain.ReviewNone {
		t.Errorf("PR #4 ReviewDecision = %q, want none", cr4.ReviewDecision)
	}
}

func TestReviewThreadsBotDetectionAndGraphQLErrors(t *testing.T) {
	srv := newMockGHES(t, "tok")
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 55, State: "open", User: ghUser{Login: "alice"}, Head: ghBranch{Ref: "b", SHA: "s"}, Base: ghBranch{Ref: "main"}},
		Threads: []*mockThreadRecord{
			{
				ID:         "T_bot_type",
				IsResolved: false,
				Comments: []ghGraphQLComment{
					{Author: &ghGraphQLAuthor{TypeName: "Bot", Login: "copilot"}, Body: "bot comment", Path: "a.go", OriginalLine: intPtr(19)},
				},
			},
			{
				ID:         "T_bot_suffix",
				IsResolved: false,
				Comments: []ghGraphQLComment{
					{Author: &ghGraphQLAuthor{TypeName: "User", Login: "coderabbitai[bot]"}, Body: "suffix bot", Path: "b.go", Line: intPtr(7)},
				},
			},
			{
				ID:         "T_human",
				IsResolved: true,
				Comments: []ghGraphQLComment{
					{Author: &ghGraphQLAuthor{TypeName: "User", Login: "reviewer"}, Body: "looks good", Path: "c.go", Line: intPtr(3)},
				},
			},
		},
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "o", Name: "r"}

	cr, err := adapter.GetChangeRequest(context.Background(), repo, 55)
	if err != nil {
		t.Fatalf("GetChangeRequest: %v", err)
	}
	if len(cr.Threads) != 3 {
		t.Fatalf("Threads len = %d, want 3", len(cr.Threads))
	}
	if !cr.Threads[0].IsBot || cr.Threads[0].Line != 19 {
		t.Errorf("thread[0] = %+v", cr.Threads[0])
	}
	if !cr.Threads[1].IsBot || cr.Threads[1].Line != 7 {
		t.Errorf("thread[1] = %+v", cr.Threads[1])
	}
	if cr.Threads[2].IsBot || !cr.Threads[2].Resolved {
		t.Errorf("thread[2] = %+v", cr.Threads[2])
	}

	srv.mu.Lock()
	srv.graphQLErr = "rate limit exceeded"
	srv.mu.Unlock()

	if _, err := adapter.GetChangeRequest(context.Background(), repo, 55); err == nil || !strings.Contains(err.Error(), "rate limit exceeded") {
		t.Fatalf("expected GraphQL error, got %v", err)
	}
}

func TestMergeModesAndQueue(t *testing.T) {
	srv := newMockGHES(t, "tok")
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{Number: 10, State: "open", User: ghUser{Login: "a"}, Head: ghBranch{Ref: "f1", SHA: "sha-10"}, Base: ghBranch{Ref: "main"}},
	})
	srv.addPR(&mockPRRecord{
		PR:           ghPullRequest{Number: 11, State: "open", User: ghUser{Login: "a"}, Head: ghBranch{Ref: "f2", SHA: "sha-11"}, Base: ghBranch{Ref: "main"}},
		QueueOnMerge: true,
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "o", Name: "r"}

	if _, err := adapter.MergeChangeRequest(context.Background(), repo, 10, domain.MergeOptions{Method: "fast-forward"}); err == nil {
		t.Fatal("expected error for unsupported merge method")
	}
	if _, err := adapter.MergeChangeRequest(context.Background(), repo, 10, domain.MergeOptions{ExpectedSHA: "wrong-sha"}); err == nil {
		t.Fatal("expected 409 SHA mismatch error")
	}

	res, err := adapter.MergeChangeRequest(context.Background(), repo, 10, domain.MergeOptions{ExpectedSHA: "sha-10"})
	if err != nil {
		t.Fatalf("MergeChangeRequest default method: %v", err)
	}
	if !res.Merged || res.Queued || res.MergeSHA == "" || res.MergedAt == nil {
		t.Fatalf("unexpected merge result: %+v", res)
	}
	srv.mu.Lock()
	gotMethod := srv.lastMergeReq["merge_method"]
	srv.mu.Unlock()
	if gotMethod != "squash" {
		t.Errorf("default merge_method = %v, want squash", gotMethod)
	}

	queuedRes, err := adapter.MergeChangeRequest(context.Background(), repo, 11, domain.MergeOptions{Method: domain.MergeMethodRebase})
	if err != nil {
		t.Fatalf("MergeChangeRequest queued: %v", err)
	}
	if !queuedRes.Queued || queuedRes.Merged {
		t.Fatalf("expected Queued=true, Merged=false, got %+v", queuedRes)
	}
}

func TestHostIsolationAndRepoValidation(t *testing.T) {
	adapter, err := New(Config{Host: "github.ibm.com", Token: "tok"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	badRepos := []struct {
		name string
		repo domain.RepoRef
	}{
		{
			name: "wrong host IM8 SD-8",
			repo: domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.com", Namespace: "org", Name: "repo"},
		},
		{
			name: "wrong forge kind",
			repo: domain.RepoRef{Forge: domain.ForgeGitLab, Host: "github.ibm.com", Namespace: "org", Name: "repo"},
		},
		{
			name: "invalid repo missing name",
			repo: domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org"},
		},
		{
			name: "nested slash namespace",
			repo: domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org/sub", Name: "repo"},
		},
	}

	ctx := context.Background()
	for _, tc := range badRepos {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := adapter.GetChangeRequest(ctx, tc.repo, 1); err == nil {
				t.Error("GetChangeRequest: expected error")
			}
			if _, err := adapter.ListOpenChangeRequests(ctx, tc.repo); err == nil {
				t.Error("ListOpenChangeRequests: expected error")
			}
			if err := adapter.PostComment(ctx, tc.repo, 1, "hi"); err == nil {
				t.Error("PostComment: expected error")
			}
			if err := adapter.ReplyToThread(ctx, tc.repo, 1, "t1", "hi"); err == nil {
				t.Error("ReplyToThread: expected error")
			}
			if err := adapter.ResolveThread(ctx, tc.repo, 1, "t1"); err == nil {
				t.Error("ResolveThread: expected error")
			}
			if _, err := adapter.MergeChangeRequest(ctx, tc.repo, 1, domain.MergeOptions{}); err == nil {
				t.Error("MergeChangeRequest: expected error")
			}
			if err := adapter.RetargetBase(ctx, tc.repo, 1, "main"); err == nil {
				t.Error("RetargetBase: expected error")
			}
		})
	}
}

func TestCustomCATLS(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v3/repos/org/app/pulls" {
			writeJSON(w, http.StatusOK, []ghPullRequest{})
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	}))
	t.Cleanup(func() {
		tlsSrv.CloseClientConnections()
		tlsSrv.Close()
	})

	cert := tlsSrv.Certificate()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	caFile := filepath.Join(t.TempDir(), "custom-ca.pem")
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}

	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}

	// Without custom CA, TLS verification must fail (no InsecureSkipVerify).
	t.Setenv("SSL_CERT_FILE", "")
	untrusted, err := New(Config{
		Host:    "github.ibm.com",
		BaseURL: tlsSrv.URL + "/api/v3",
		Token:   "tok",
	})
	if err != nil {
		t.Fatalf("New untrusted: %v", err)
	}
	if _, err := untrusted.ListOpenChangeRequests(context.Background(), repo); err == nil {
		t.Fatal("expected TLS verification failure without custom CA")
	}

	// Explicit CAFile must succeed.
	withCAFile, err := New(Config{
		Host:    "github.ibm.com",
		BaseURL: tlsSrv.URL + "/api/v3",
		Token:   "tok",
		CAFile:  caFile,
	})
	if err != nil {
		t.Fatalf("New with CAFile: %v", err)
	}
	if _, err := withCAFile.ListOpenChangeRequests(context.Background(), repo); err != nil {
		t.Fatalf("ListOpenChangeRequests with CAFile: %v", err)
	}

	// SSL_CERT_FILE fallback must succeed.
	t.Setenv("SSL_CERT_FILE", caFile)
	withEnvCA, err := New(Config{
		Host:    "github.ibm.com",
		BaseURL: tlsSrv.URL + "/api/v3",
		Token:   "tok",
	})
	if err != nil {
		t.Fatalf("New with SSL_CERT_FILE: %v", err)
	}
	if _, err := withEnvCA.ListOpenChangeRequests(context.Background(), repo); err != nil {
		t.Fatalf("ListOpenChangeRequests with SSL_CERT_FILE: %v", err)
	}
}

func TestListOpenChangeRequestsPaginationAndStackInference(t *testing.T) {
	srv := newMockGHES(t, "tok")
	srv.pageSize = 1

	sameRepo := &ghRepoInfo{FullName: "org/app"}
	forkRepo := &ghRepoInfo{FullName: "contributor/app"}

	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 10,
			Title:  "stack base",
			State:  "open",
			User:   ghUser{Login: "alice"},
			Head:   ghBranch{Ref: "feat/base", SHA: "sha-10", Repo: sameRepo},
			Base:   ghBranch{Ref: "main", SHA: "sha-main", Repo: sameRepo},
		},
	})
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 11,
			Title:  "stack mid",
			State:  "open",
			User:   ghUser{Login: "alice"},
			Head:   ghBranch{Ref: "feat/mid", SHA: "sha-11", Repo: sameRepo},
			Base:   ghBranch{Ref: "feat/base", SHA: "sha-10", Repo: sameRepo},
		},
	})
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 12,
			Title:  "stack top",
			State:  "open",
			User:   ghUser{Login: "alice"},
			Head:   ghBranch{Ref: "feat/top", SHA: "sha-12", Repo: sameRepo},
			Base:   ghBranch{Ref: "feat/mid", SHA: "sha-11", Repo: sameRepo},
		},
	})
	// Fork PR whose head branch is named "main" must not hijack PR #10's parent.
	srv.addPR(&mockPRRecord{
		PR: ghPullRequest{
			Number: 13,
			Title:  "fork PR from main",
			State:  "open",
			User:   ghUser{Login: "ext"},
			Head:   ghBranch{Ref: "main", SHA: "sha-13", Repo: forkRepo},
			Base:   ghBranch{Ref: "develop", SHA: "sha-dev", Repo: sameRepo},
		},
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    srv.server.URL + "/api/v3",
		GraphQLURL: srv.server.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "org", Name: "app"}

	crs, err := adapter.ListOpenChangeRequests(context.Background(), repo)
	if err != nil {
		t.Fatalf("ListOpenChangeRequests: %v", err)
	}
	if len(crs) != 4 {
		t.Fatalf("len(crs) = %d, want 4", len(crs))
	}

	byNum := make(map[int]domain.ChangeRequest, len(crs))
	for _, cr := range crs {
		byNum[cr.Number] = cr
	}

	if byNum[10].ParentNumber != nil {
		t.Errorf("PR #10 ParentNumber = %v, want nil", *byNum[10].ParentNumber)
	}
	if byNum[11].ParentNumber == nil || *byNum[11].ParentNumber != 10 {
		t.Errorf("PR #11 ParentNumber = %v, want 10", byNum[11].ParentNumber)
	}
	if byNum[12].ParentNumber == nil || *byNum[12].ParentNumber != 11 {
		t.Errorf("PR #12 ParentNumber = %v, want 11", byNum[12].ParentNumber)
	}
	if byNum[13].ParentNumber != nil {
		t.Errorf("PR #13 ParentNumber = %v, want nil", *byNum[13].ParentNumber)
	}
}

func TestBoundedResponseAndContextCancellation(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/repos/o/r/pulls/1":
			w.WriteHeader(http.StatusOK)
			chunk := make([]byte, 64*1024)
			for i := range chunk {
				chunk[i] = ' '
			}
			for total := 0; total <= maxResponseBytes+64*1024; total += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		default:
			<-r.Context().Done()
		}
	}))
	t.Cleanup(func() {
		httpSrv.CloseClientConnections()
		httpSrv.Close()
	})

	adapter, err := New(Config{
		Host:       "github.ibm.com",
		BaseURL:    httpSrv.URL + "/api/v3",
		GraphQLURL: httpSrv.URL + "/api/graphql",
		Token:      "tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitHub, Host: "github.ibm.com", Namespace: "o", Name: "r"}

	if _, err := adapter.GetChangeRequest(context.Background(), repo, 1); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected bounded read error, got %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := adapter.GetChangeRequest(ctx, repo, 2); err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestRedirectStripsAuthorizationOnHostOrSchemeChange(t *testing.T) {
	adapter, err := New(Config{
		Host:  "github.ibm.com",
		Token: "secret-gh-tok",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if adapter.httpClient.CheckRedirect == nil {
		t.Fatal("expected CheckRedirect policy to be configured on adapter httpClient")
	}

	origReq := httptest.NewRequest(http.MethodGet, "https://github.ibm.com/api/v3/pulls", nil)
	origReq.Header.Set("Authorization", "Bearer secret-gh-tok")

	for _, targetURL := range []string{
		"https://evil.github.ibm.com/steal",
		"http://github.ibm.com/api/v3/pulls",
		"https://evil.example/steal",
	} {
		nextReq := httptest.NewRequest(http.MethodGet, targetURL, nil)
		nextReq.Header.Set("Authorization", "Bearer secret-gh-tok")
		if err := adapter.httpClient.CheckRedirect(nextReq, []*http.Request{origReq}); err != nil {
			t.Fatalf("CheckRedirect(%s) unexpected error: %v", targetURL, err)
		}
		if got := nextReq.Header.Get("Authorization"); got != "" {
			t.Errorf("CheckRedirect(%s) leaked Authorization header %q", targetURL, got)
		}
	}

	sameOriginReq := httptest.NewRequest(http.MethodGet, "https://github.ibm.com/api/v3/pulls?page=2", nil)
	sameOriginReq.Header.Set("Authorization", "Bearer secret-gh-tok")
	if err := adapter.httpClient.CheckRedirect(sameOriginReq, []*http.Request{origReq}); err != nil {
		t.Fatalf("same-origin CheckRedirect unexpected error: %v", err)
	}
	if got := sameOriginReq.Header.Get("Authorization"); got != "Bearer secret-gh-tok" {
		t.Errorf("same-origin redirect stripped Authorization header, got %q", got)
	}

	manyVia := make([]*http.Request, 10)
	for i := range manyVia {
		manyVia[i] = origReq
	}
	if err := adapter.httpClient.CheckRedirect(sameOriginReq, manyVia); err == nil {
		t.Fatal("expected CheckRedirect to reject redirect chain >= 10 hops")
	}
}

func TestLiveGHESListOpenChangeRequests(t *testing.T) {
	if os.Getenv("RELMAN_LIVE_GHES") != "1" {
		t.Skip("set RELMAN_LIVE_GHES=1 to run live GHES test")
	}

	adapter, err := New(Config{
		Host:               "github.ibm.com",
		AllowGHCLIFallback: true,
	})
	if err != nil {
		t.Fatalf("New live GHES adapter: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repo := domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "ling-li2",
		Name:      "ReleaseManager",
	}
	crs, err := adapter.ListOpenChangeRequests(ctx, repo)
	if err != nil {
		t.Fatalf("ListOpenChangeRequests live GHES: %v", err)
	}
	t.Logf("live GHES %s open PR count: %d", repo.FullName(), len(crs))
}
