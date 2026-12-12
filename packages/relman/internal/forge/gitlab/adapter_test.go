package gitlab_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/conformance"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/gitlab"
)

type mockNote struct {
	ID         int           `json:"id"`
	Body       string        `json:"body"`
	Author     mockUser      `json:"author"`
	System     bool          `json:"system"`
	Resolvable bool          `json:"resolvable"`
	Resolved   bool          `json:"resolved"`
	Position   *mockPosition `json:"position,omitempty"`
}

type mockPosition struct {
	NewPath string `json:"new_path,omitempty"`
	OldPath string `json:"old_path,omitempty"`
	NewLine *int   `json:"new_line,omitempty"`
	OldLine *int   `json:"old_line,omitempty"`
}

type mockDiscussion struct {
	ID    string     `json:"id"`
	Notes []mockNote `json:"notes"`
}

type mockUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Bot      bool   `json:"bot"`
}

type mockPipeline struct {
	ID     int    `json:"id"`
	SHA    string `json:"sha"`
	Status string `json:"status"`
	WebURL string `json:"web_url"`
}

type mockJob struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	Stage        string `json:"stage"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allow_failure"`
	WebURL       string `json:"web_url"`
}

type mockApproverEntry struct {
	User mockUser `json:"user"`
}

type mockApprovals struct {
	ApprovalsRequired int                 `json:"approvals_required"`
	ApprovalsLeft     int                 `json:"approvals_left"`
	Approved          bool                `json:"approved"`
	ApprovedBy        []mockApproverEntry `json:"approved_by"`
}

type mockMR struct {
	IID                       int           `json:"iid"`
	Title                     string        `json:"title"`
	WebURL                    string        `json:"web_url"`
	State                     string        `json:"state"`
	Draft                     bool          `json:"draft"`
	WorkInProgress            bool          `json:"work_in_progress"`
	SourceBranch              string        `json:"source_branch"`
	TargetBranch              string        `json:"target_branch"`
	SHA                       string        `json:"sha"`
	MergeCommitSHA            string        `json:"merge_commit_sha,omitempty"`
	Author                    mockUser      `json:"author"`
	HeadPipeline              *mockPipeline `json:"head_pipeline"`
	HasConflicts              bool          `json:"has_conflicts"`
	DetailedMergeStatus       string        `json:"detailed_merge_status"`
	MergeWhenPipelineSucceeds bool          `json:"merge_when_pipeline_succeeds"`
	AutoMergeEnabled          bool          `json:"auto_merge_enabled"`
	MergedAt                  *time.Time    `json:"merged_at,omitempty"`
	UpdatedAt                 time.Time     `json:"updated_at"`
}

type mockGitLabServer struct {
	mu              sync.Mutex
	expectedToken   string
	projectEscaped  string
	mrs             map[int]*mockMR
	approvals       map[int]mockApprovals
	mrPipelines     map[int][]mockPipeline
	pipelineJobs    map[int][]mockJob
	discussions     map[int][]*mockDiscussion
	comments        map[int][]string
	escapedPaths    []string
	lastMergeReq    map[string]any
	lastRetargetReq map[string]any
	queueOnMerge    bool
	queueStatusCode int
	listPageSize    int
}

func newMockShipHatsServer(t *testing.T, token string) (*mockGitLabServer, *httptest.Server) {
	t.Helper()
	now := time.Date(2026, 11, 21, 3, 0, 0, 0, time.UTC)
	mergedAt := now.Add(-2 * time.Hour)
	line42 := 42

	s := &mockGitLabServer{
		expectedToken:  token,
		projectEscaped: "sgts%2Fagency%2Fportal",
		mrs: map[int]*mockMR{
			42: {
				IID:                 42,
				Title:               "feat(portal): add CF_LEVEL 4 release qualification",
				WebURL:              "https://gitlab.sgts.gov/sgts/agency/portal/-/merge_requests/42",
				State:               "opened",
				SourceBranch:        "feat/cf4-qualification",
				TargetBranch:        "main",
				SHA:                 "abc123def456",
				Author:              mockUser{ID: 1, Username: "alice", Name: "Alice"},
				HeadPipeline:        &mockPipeline{ID: 9001, SHA: "abc123def456", Status: "success"},
				DetailedMergeStatus: "mergeable",
				UpdatedAt:           now,
			},
			17: {
				IID:                 17,
				Title:               "chore: baseline portal release config",
				WebURL:              "https://gitlab.sgts.gov/sgts/agency/portal/-/merge_requests/17",
				State:               "merged",
				SourceBranch:        "chore/baseline",
				TargetBranch:        "main",
				SHA:                 "111222333444",
				MergeCommitSHA:      "999888777666",
				Author:              mockUser{ID: 1, Username: "alice", Name: "Alice"},
				HeadPipeline:        &mockPipeline{ID: 8001, SHA: "111222333444", Status: "success"},
				DetailedMergeStatus: "mergeable",
				MergedAt:            &mergedAt,
				UpdatedAt:           mergedAt,
			},
		},
		approvals: map[int]mockApprovals{
			42: {
				ApprovalsRequired: 1,
				ApprovalsLeft:     0,
				Approved:          true,
				ApprovedBy: []mockApproverEntry{
					{User: mockUser{ID: 2, Username: "bob", Name: "Bob"}},
				},
			},
			17: {
				ApprovalsRequired: 1,
				ApprovalsLeft:     0,
				Approved:          true,
				ApprovedBy: []mockApproverEntry{
					{User: mockUser{ID: 2, Username: "bob", Name: "Bob"}},
				},
			},
		},
		mrPipelines: map[int][]mockPipeline{},
		pipelineJobs: map[int][]mockJob{
			9001: {
				{ID: 1, Name: "semgrep-sast", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/1"},
				{ID: 2, Name: "kics-iac-sast", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/2"},
				{ID: 3, Name: "gemnasium-dependency_scanning", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/3"},
				{ID: 4, Name: "secret_detection", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/4"},
				{ID: 5, Name: "dast_api", Stage: "dast", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/5"},
				{ID: 6, Name: "cosign", Stage: "package", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/6"},
				{ID: 7, Name: "cyclonedx", Stage: "package", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/7"},
				{ID: 8, Name: "slsa-provenance", Stage: "package", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/8"},
				{ID: 9, Name: "oobee", Stage: "a11y", Status: "success", AllowFailure: true, WebURL: "https://gitlab.sgts.gov/jobs/9"},
				{ID: 10, Name: "sonarqube", Stage: "quality", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/10"},
				{ID: 11, Name: "go-unit-test", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/11"},
			},
			8001: {
				{ID: 20, Name: "semgrep-sast", Stage: "test", Status: "success"},
			},
		},
		discussions: map[int][]*mockDiscussion{
			42: {
				{
					ID: "disc-101",
					Notes: []mockNote{
						{
							ID:         501,
							Body:       "Verify nil guard on portal handler.",
							Author:     mockUser{ID: 99, Username: "project_42_bot_a1b2c3", Name: "SGTS Review Bot"},
							Resolvable: true,
							Resolved:   false,
							Position: &mockPosition{
								NewPath: "internal/portal/handler.go",
								NewLine: &line42,
							},
						},
					},
				},
			},
		},
		comments: make(map[int][]string),
	}

	srv := httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(srv.Close)
	return s, srv
}

func (s *mockGitLabServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.expectedToken != "" && r.Header.Get("PRIVATE-TOKEN") != s.expectedToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
		return
	}

	escaped := r.URL.EscapedPath()
	s.escapedPaths = append(s.escapedPaths, escaped)

	prefix := "/api/v4/projects/" + s.projectEscaped
	if !strings.HasPrefix(escaped, prefix) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, `{"message":"project path not matched: %s"}`, escaped)
		return
	}
	rest := strings.TrimPrefix(escaped, prefix)

	switch {
	case r.Method == http.MethodGet && rest == "/merge_requests":
		s.handleListMRs(w, r)
	case strings.HasPrefix(rest, "/merge_requests/"):
		s.handleMRRoutes(w, r, strings.TrimPrefix(rest, "/merge_requests/"))
	case strings.HasPrefix(rest, "/pipelines/"):
		s.handlePipelineRoutes(w, r, strings.TrimPrefix(rest, "/pipelines/"))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *mockGitLabServer) handleListMRs(w http.ResponseWriter, r *http.Request) {
	stateFilter := r.URL.Query().Get("state")
	var open []*mockMR
	for iid := 1; iid <= 500; iid++ {
		mr, ok := s.mrs[iid]
		if !ok {
			continue
		}
		if stateFilter != "" && mr.State != stateFilter {
			continue
		}
		open = append(open, mr)
	}

	if s.listPageSize > 0 && len(open) > s.listPageSize {
		page := 1
		if pStr := r.URL.Query().Get("page"); pStr != "" {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
				page = p
			}
		}
		start := (page - 1) * s.listPageSize
		if start >= len(open) {
			writeJSON(w, http.StatusOK, []*mockMR{})
			return
		}
		end := start + s.listPageSize
		if end < len(open) {
			w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
		} else {
			end = len(open)
		}
		writeJSON(w, http.StatusOK, open[start:end])
		return
	}

	writeJSON(w, http.StatusOK, open)
}

func (s *mockGitLabServer) handleMRRoutes(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	iid, err := strconv.Atoi(parts[0])
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	mr, ok := s.mrs[iid]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"404 Not Found"}`))
		return
	}

	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, mr)

	case len(parts) == 1 && r.Method == http.MethodPut:
		var body map[string]any
		if decodeJSON(w, r, &body) {
			s.lastRetargetReq = body
			if tb, ok := body["target_branch"].(string); ok && tb != "" {
				mr.TargetBranch = tb
			}
			writeJSON(w, http.StatusOK, mr)
		}

	case len(parts) == 2 && parts[1] == "approvals" && r.Method == http.MethodGet:
		ap, exists := s.approvals[iid]
		if !exists {
			ap = mockApprovals{}
		}
		writeJSON(w, http.StatusOK, ap)

	case len(parts) == 2 && parts[1] == "pipelines" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.mrPipelines[iid])

	case len(parts) == 2 && parts[1] == "discussions" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.discussions[iid])

	case len(parts) == 2 && parts[1] == "notes" && r.Method == http.MethodPost:
		var body struct {
			Body string `json:"body"`
		}
		if decodeJSON(w, r, &body) {
			s.comments[iid] = append(s.comments[iid], body.Body)
			writeJSON(w, http.StatusCreated, map[string]any{"id": len(s.comments[iid]), "body": body.Body})
		}

	case len(parts) == 3 && parts[1] == "discussions" && r.Method == http.MethodPut:
		discID := parts[2]
		var body struct {
			Resolved bool `json:"resolved"`
		}
		if decodeJSON(w, r, &body) {
			for _, d := range s.discussions[iid] {
				if d.ID == discID {
					for i := range d.Notes {
						if d.Notes[i].Resolvable {
							d.Notes[i].Resolved = body.Resolved
						}
					}
					writeJSON(w, http.StatusOK, d)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}

	case len(parts) == 4 && parts[1] == "discussions" && parts[3] == "notes" && r.Method == http.MethodPost:
		discID := parts[2]
		var body struct {
			Body string `json:"body"`
		}
		if decodeJSON(w, r, &body) {
			for _, d := range s.discussions[iid] {
				if d.ID == discID {
					d.Notes = append(d.Notes, mockNote{
						ID:         900 + len(d.Notes),
						Body:       body.Body,
						Author:     mockUser{ID: 1, Username: "alice"},
						Resolvable: true,
						Resolved:   false,
					})
					writeJSON(w, http.StatusCreated, d.Notes[len(d.Notes)-1])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}

	case len(parts) == 2 && parts[1] == "merge" && r.Method == http.MethodPut:
		var body map[string]any
		if !decodeJSON(w, r, &body) {
			return
		}
		s.lastMergeReq = body
		if sha, ok := body["sha"].(string); ok && sha != "" && sha != mr.SHA {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"SHA does not match HEAD of source branch"}`))
			return
		}
		if s.queueOnMerge {
			mr.MergeWhenPipelineSucceeds = true
			mr.AutoMergeEnabled = true
			status := s.queueStatusCode
			if status == 0 {
				status = http.StatusOK
			}
			writeJSON(w, status, mr)
			return
		}
		mergedAt := time.Now().UTC()
		mr.State = "merged"
		mr.MergeCommitSHA = "mergedsha999"
		mr.MergedAt = &mergedAt
		writeJSON(w, http.StatusOK, mr)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *mockGitLabServer) handlePipelineRoutes(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	if len(parts) != 2 || parts[1] != "jobs" || r.Method != http.MethodGet {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	pid, err := strconv.Atoi(parts[0])
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, s.pipelineJobs[pid])
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	if err := json.Unmarshal(data, dst); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestConformanceSuite(t *testing.T) {
	conformance.Run(t, func(t *testing.T) conformance.Fixture {
		mock, srv := newMockShipHatsServer(t, "test-gitlab-token")
		adapter, err := gitlab.New(gitlab.Config{
			Host:       "gitlab.sgts.gov",
			BaseURL:    srv.URL,
			Token:      "test-gitlab-token",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("gitlab.New: %v", err)
		}

		t.Cleanup(func() {
			mock.mu.Lock()
			defer mock.mu.Unlock()
			for _, p := range mock.escapedPaths {
				if strings.Contains(p, "%252F") {
					t.Errorf("double-escaped subgroup path observed: %s", p)
				}
				if !strings.Contains(p, "sgts%2Fagency%2Fportal") {
					t.Errorf("expected sgts%%2Fagency%%2Fportal in path, got %s", p)
				}
			}
		})

		return conformance.Fixture{
			Adapter: adapter,
			Repo: domain.RepoRef{
				Forge:     domain.ForgeGitLab,
				Host:      "gitlab.sgts.gov",
				Namespace: "sgts/agency",
				Name:      "portal",
			},
			OpenCRNumber:   42,
			MergedCRNumber: 17,
			ThreadID:       "disc-101",
		}
	})
}

func TestNestedSubgroupEscapedPathAndCFLevel4Checks(t *testing.T) {
	mock, srv := newMockShipHatsServer(t, "tok-1")
	adapter, err := gitlab.New(gitlab.Config{
		Host:       "gitlab.sgts.gov",
		BaseURL:    srv.URL,
		Token:      "tok-1",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}

	cr, err := adapter.GetChangeRequest(context.Background(), repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest: %v", err)
	}

	mock.mu.Lock()
	paths := append([]string(nil), mock.escapedPaths...)
	mock.mu.Unlock()

	if len(paths) == 0 {
		t.Fatal("expected HTTP calls to be recorded")
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/api/v4/projects/sgts%2Fagency%2Fportal/") {
			t.Fatalf("expected raw %%2F subgroup encoding in %q", p)
		}
		if strings.Contains(p, "%252F") {
			t.Fatalf("unexpected double-escaped %%252F in %q", p)
		}
	}

	gotCats := make(map[domain.CheckCategory]domain.PipelineCheck, len(cr.Checks))
	for _, chk := range cr.Checks {
		gotCats[chk.Category] = chk
	}
	for _, reqCat := range domain.CFLevel4.RequiredCategories() {
		chk, ok := gotCats[reqCat]
		if !ok {
			t.Fatalf("missing CF_LEVEL 4 required category %q in checks: %+v", reqCat, cr.Checks)
		}
		if chk.Conclusion != domain.CheckSuccess {
			t.Errorf("category %q conclusion = %q, want success", reqCat, chk.Conclusion)
		}
		if !chk.Required {
			t.Errorf("category %q expected Required=true", reqCat)
		}
	}
	if oobee, ok := gotCats[domain.CategoryOobeeA11y]; !ok || oobee.Required {
		t.Errorf("oobee job with allow_failure=true should be CategoryOobeeA11y with Required=false, got %+v", oobee)
	}
}

func TestClassifyCheckAndMapJobStatus(t *testing.T) {
	categoryCases := []struct {
		job  string
		want domain.CheckCategory
	}{
		{"sast", domain.CategorySAST},
		{"semgrep-sast", domain.CategorySAST},
		{"fortify_scan", domain.CategorySAST},
		{"bandit", domain.CategorySAST},
		{"gosec-sast", domain.CategorySAST},
		{"brakeman", domain.CategorySAST},
		{"codeql-analysis", domain.CategorySAST},
		{"nodejs-scan", domain.CategorySAST},
		{"kics", domain.CategoryIaCSAST},
		{"iac_sast", domain.CategoryIaCSAST},
		{"iac-sast", domain.CategoryIaCSAST},
		{"kics-iac_sast", domain.CategoryIaCSAST},
		{"checkov", domain.CategoryIaCSAST},
		{"tfsec", domain.CategoryIaCSAST},
		{"trivy-config", domain.CategoryIaCSAST},
		{"dependency_scanning", domain.CategorySCA},
		{"gemnasium-dependency_scanning", domain.CategorySCA},
		{"nexus-iq", domain.CategorySCA},
		{"snyk", domain.CategorySCA},
		{"sca", domain.CategorySCA},
		{"trivy-fs", domain.CategorySCA},
		{"retire", domain.CategorySCA},
		{"secret_detection", domain.CategorySecretDetection},
		{"gitleaks", domain.CategorySecretDetection},
		{"trufflehog", domain.CategorySecretDetection},
		{"dast", domain.CategoryDAST},
		{"dast_api", domain.CategoryDAST},
		{"zap", domain.CategoryDAST},
		{"invicti", domain.CategoryDAST},
		{"sonarqube", domain.CategorySonarQube},
		{"sonar", domain.CategorySonarQube},
		{"sonar-scanner", domain.CategorySonarQube},
		{"cosign", domain.CategorySigning},
		{"sign", domain.CategorySigning},
		{"artifact_sign", domain.CategorySigning},
		{"notary", domain.CategorySigning},
		{"sbom", domain.CategorySBOMSLSA},
		{"cyclonedx", domain.CategorySBOMSLSA},
		{"slsa", domain.CategorySBOMSLSA},
		{"provenance", domain.CategorySBOMSLSA},
		{"attest", domain.CategorySBOMSLSA},
		{"syft", domain.CategorySBOMSLSA},
		{"oobee", domain.CategoryOobeeA11y},
		{"purple-a11y", domain.CategoryOobeeA11y},
		{"purple_a11y", domain.CategoryOobeeA11y},
		{"a11y", domain.CategoryOobeeA11y},
		{"review-bot", domain.CategoryReviewAutomation},
		{"bugbot", domain.CategoryReviewAutomation},
		{"danger", domain.CategoryReviewAutomation},
		{"code-review-bot", domain.CategoryReviewAutomation},
		{"go-unit-test", domain.CategoryCI},
		{"ui-design-lint", domain.CategoryCI},
		{"build-container-scan", domain.CategoryCI},
	}
	for _, tc := range categoryCases {
		if got := gitlab.ClassifyCheck(tc.job); got != tc.want {
			t.Errorf("ClassifyCheck(%q) = %q, want %q", tc.job, got, tc.want)
		}
	}

	statusCases := []struct {
		status string
		want   domain.CheckConclusion
	}{
		{"success", domain.CheckSuccess},
		{"failed", domain.CheckFailure},
		{"running", domain.CheckPending},
		{"pending", domain.CheckPending},
		{"created", domain.CheckPending},
		{"waiting_for_resource", domain.CheckPending},
		{"preparing", domain.CheckPending},
		{"manual", domain.CheckPending},
		{"canceled", domain.CheckCancelled},
		{"skipped", domain.CheckSkipped},
		{"unexpected_status", domain.CheckNeutral},
	}
	for _, tc := range statusCases {
		if got := gitlab.MapJobStatus(tc.status); got != tc.want {
			t.Errorf("MapJobStatus(%q) = %q, want %q", tc.status, got, tc.want)
		}
	}
}

func TestSoDApprovalFilteringAndReviewDecisions(t *testing.T) {
	mock, srv := newMockShipHatsServer(t, "tok")
	adapter, err := gitlab.New(gitlab.Config{
		Host:       "gitlab.sgts.gov",
		BaseURL:    srv.URL,
		Token:      "tok",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}
	ctx := context.Background()

	// Case 1: Author self-approved along with one reviewer while GitLab reports approved=true.
	mock.mu.Lock()
	mock.approvals[42] = mockApprovals{
		ApprovalsRequired: 1,
		ApprovalsLeft:     0,
		Approved:          true,
		ApprovedBy: []mockApproverEntry{
			{User: mockUser{ID: 1, Username: "Alice"}},
			{User: mockUser{ID: 2, Username: "bob"}},
		},
	}
	mock.mu.Unlock()

	cr, err := adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest SoD: %v", err)
	}
	if !cr.Approvals.BlockedBySoD {
		t.Fatal("expected BlockedBySoD=true when MR author appears in approved_by")
	}
	if len(cr.Approvals.ApprovedBy) != 1 || cr.Approvals.ApprovedBy[0] != "bob" {
		t.Fatalf("ApprovedBy = %v, want [bob] (author excluded)", cr.Approvals.ApprovedBy)
	}
	if cr.ReviewDecision != domain.ReviewRequired {
		t.Fatalf("ReviewDecision = %q, want %q when BlockedBySoD=true", cr.ReviewDecision, domain.ReviewRequired)
	}

	// Case 2: detailed_merge_status == "requested_changes" overrides approvals.
	mock.mu.Lock()
	mock.approvals[42] = mockApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []mockApproverEntry{{User: mockUser{ID: 2, Username: "bob"}}},
	}
	mock.mrs[42].DetailedMergeStatus = "requested_changes"
	mock.mu.Unlock()

	cr, err = adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest requested_changes: %v", err)
	}
	if cr.ReviewDecision != domain.ReviewChangesRequested {
		t.Fatalf("ReviewDecision = %q, want %q", cr.ReviewDecision, domain.ReviewChangesRequested)
	}

	// Case 3: No approvals required and not approved -> ReviewNone.
	mock.mu.Lock()
	mock.mrs[42].DetailedMergeStatus = "mergeable"
	mock.approvals[42] = mockApprovals{ApprovalsRequired: 0, Approved: false}
	mock.mu.Unlock()

	cr, err = adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest ReviewNone: %v", err)
	}
	if cr.ReviewDecision != domain.ReviewNone {
		t.Fatalf("ReviewDecision = %q, want %q", cr.ReviewDecision, domain.ReviewNone)
	}

	// Case 4: detailed_merge_status == "not_approved" with approvals_required == 0 -> ReviewRequired.
	mock.mu.Lock()
	mock.mrs[42].DetailedMergeStatus = "not_approved"
	mock.approvals[42] = mockApprovals{ApprovalsRequired: 0, Approved: false}
	mock.mu.Unlock()

	cr, err = adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest not_approved zero required: %v", err)
	}
	if cr.ReviewDecision != domain.ReviewRequired {
		t.Fatalf("ReviewDecision = %q, want %q for detailed_merge_status=not_approved", cr.ReviewDecision, domain.ReviewRequired)
	}

	// Case 5: detailed_merge_status == "not_approved" overrides partial approved=true -> ReviewRequired.
	mock.mu.Lock()
	mock.mrs[42].DetailedMergeStatus = "not_approved"
	mock.approvals[42] = mockApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []mockApproverEntry{{User: mockUser{ID: 2, Username: "bob"}}},
	}
	mock.mu.Unlock()

	cr, err = adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest not_approved partial approval: %v", err)
	}
	if cr.ReviewDecision != domain.ReviewRequired {
		t.Fatalf("ReviewDecision = %q, want %q when not_approved overrides partial approval", cr.ReviewDecision, domain.ReviewRequired)
	}
}

func TestMergeabilityPipelineFallbackAndDiscussions(t *testing.T) {
	mock, srv := newMockShipHatsServer(t, "tok")
	adapter, err := gitlab.New(gitlab.Config{
		Host:       "gitlab.sgts.gov",
		BaseURL:    srv.URL,
		Token:      "tok",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}
	ctx := context.Background()

	oldLine := 18
	mock.mu.Lock()
	mock.mrs[42].HeadPipeline = nil
	mock.mrs[42].Draft = true
	mock.mrs[42].HasConflicts = true
	mock.mrPipelines[42] = []mockPipeline{
		{ID: 700, SHA: "old", Status: "failed"},
		{ID: 9001, SHA: "abc123def456", Status: "success"},
	}
	mock.discussions[42] = []*mockDiscussion{
		{
			ID: "system-note",
			Notes: []mockNote{
				{ID: 1, Body: "added 1 commit", System: true, Resolvable: false},
			},
		},
		{
			ID: "bot-project",
			Notes: []mockNote{
				{ID: 2, Body: "Fix issue", Author: mockUser{Username: "project_77_bot"}, Resolvable: true, Resolved: true},
				{ID: 3, Body: "Still pending", Author: mockUser{Username: "alice"}, Resolvable: true, Resolved: false},
			},
		},
		{
			ID: "bot-group",
			Notes: []mockNote{
				{
					ID:         4,
					Body:       "Group bot check",
					Author:     mockUser{Username: "group_12_bot_9f8e"},
					Resolvable: true,
					Resolved:   true,
					Position:   &mockPosition{OldPath: "old/file.go", OldLine: &oldLine},
				},
			},
		},
		{
			ID: "bot-suffix",
			Notes: []mockNote{
				{ID: 5, Body: "Dependency bump", Author: mockUser{Username: "renovate[bot]"}, Resolvable: true, Resolved: false},
			},
		},
		{
			ID: "bot-flag",
			Notes: []mockNote{
				{ID: 6, Body: "Flag bot", Author: mockUser{Username: "scanner", Bot: true}, Resolvable: true, Resolved: true},
			},
		},
		{
			ID: "human-thread",
			Notes: []mockNote{
				{ID: 7, Body: "LGTM", Author: mockUser{Username: "bob"}, Resolvable: true, Resolved: true},
			},
		},
	}
	mock.mu.Unlock()

	cr, err := adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest: %v", err)
	}
	if !cr.IsDraft {
		t.Error("expected IsDraft=true")
	}
	if cr.Mergeability != domain.Conflicting {
		t.Errorf("Mergeability = %q, want %q", cr.Mergeability, domain.Conflicting)
	}
	if len(cr.Checks) != 11 {
		t.Errorf("expected 11 checks from fallback latest pipeline 9001, got %d", len(cr.Checks))
	}
	if len(cr.Threads) != 5 {
		t.Fatalf("expected 5 resolvable threads (system note excluded), got %d", len(cr.Threads))
	}

	byID := make(map[string]domain.ReviewThread, len(cr.Threads))
	for _, th := range cr.Threads {
		byID[th.ID] = th
	}
	if th := byID["bot-project"]; !th.IsBot || th.Resolved {
		t.Errorf("bot-project expected IsBot=true, Resolved=false (mixed note resolution), got %+v", th)
	}
	if th := byID["bot-group"]; !th.IsBot || !th.Resolved || th.Path != "old/file.go" || th.Line != 18 {
		t.Errorf("bot-group unexpected mapping: %+v", th)
	}
	if th := byID["bot-suffix"]; !th.IsBot || th.Resolved {
		t.Errorf("bot-suffix expected IsBot=true, Resolved=false, got %+v", th)
	}
	if th := byID["bot-flag"]; !th.IsBot || !th.Resolved {
		t.Errorf("bot-flag expected IsBot=true, Resolved=true, got %+v", th)
	}
	if th := byID["human-thread"]; th.IsBot || !th.Resolved {
		t.Errorf("human-thread expected IsBot=false, Resolved=true, got %+v", th)
	}

	for _, status := range []string{"checking", "unchecked", "cannot_be_merged_recheck"} {
		mock.mu.Lock()
		mock.mrs[42].HasConflicts = false
		mock.mrs[42].DetailedMergeStatus = status
		mock.mu.Unlock()

		got, err := adapter.GetChangeRequest(ctx, repo, 42)
		if err != nil {
			t.Fatalf("GetChangeRequest(%s): %v", status, err)
		}
		if got.Mergeability != domain.MergeabilityUnknown {
			t.Errorf("status %q: Mergeability = %q, want %q", status, got.Mergeability, domain.MergeabilityUnknown)
		}
	}

	mock.mu.Lock()
	mock.mrs[42].DetailedMergeStatus = "conflict"
	mock.mu.Unlock()
	got, err := adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest(conflict): %v", err)
	}
	if got.Mergeability != domain.Conflicting {
		t.Errorf("status conflict: Mergeability = %q, want %q", got.Mergeability, domain.Conflicting)
	}
}

func TestListOpenChangeRequestsPaginationAndStackInference(t *testing.T) {
	mock, srv := newMockShipHatsServer(t, "tok")
	now := time.Now().UTC()

	mock.mu.Lock()
	mock.listPageSize = 2
	mock.mrs = map[int]*mockMR{
		10: {
			IID: 10, Title: "base", State: "opened",
			SourceBranch: "feat/base", TargetBranch: "main", SHA: "sha10",
			Author: mockUser{Username: "alice"}, UpdatedAt: now,
		},
		11: {
			IID: 11, Title: "child", State: "opened",
			SourceBranch: "feat/child", TargetBranch: "feat/base", SHA: "sha11",
			Author: mockUser{Username: "alice"}, UpdatedAt: now,
		},
		12: {
			IID: 12, Title: "grandchild", State: "opened",
			SourceBranch: "feat/grandchild", TargetBranch: "feat/child", SHA: "sha12",
			Author: mockUser{Username: "alice"}, UpdatedAt: now,
		},
		13: {
			IID: 13, Title: "merged-parent-ignored", State: "merged",
			SourceBranch: "feat/merged", TargetBranch: "main", SHA: "sha13",
			Author: mockUser{Username: "alice"}, UpdatedAt: now,
		},
		14: {
			IID: 14, Title: "independent", State: "opened",
			SourceBranch: "feat/solo", TargetBranch: "main", SHA: "sha14",
			Author: mockUser{Username: "bob"}, UpdatedAt: now,
		},
	}
	mock.mu.Unlock()

	adapter, err := gitlab.New(gitlab.Config{
		Host:       "gitlab.sgts.gov",
		BaseURL:    srv.URL,
		Token:      "tok",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}

	repo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}
	crs, err := adapter.ListOpenChangeRequests(context.Background(), repo)
	if err != nil {
		t.Fatalf("ListOpenChangeRequests: %v", err)
	}
	if len(crs) != 4 {
		t.Fatalf("expected 4 open CRs across 2 pages, got %d", len(crs))
	}

	byNum := make(map[int]domain.ChangeRequest, len(crs))
	for _, cr := range crs {
		byNum[cr.Number] = cr
	}
	if byNum[10].ParentNumber != nil {
		t.Errorf("CR #10 targeting main should have nil ParentNumber, got %d", *byNum[10].ParentNumber)
	}
	if byNum[11].ParentNumber == nil || *byNum[11].ParentNumber != 10 {
		t.Errorf("CR #11 ParentNumber = %v, want 10", byNum[11].ParentNumber)
	}
	if byNum[12].ParentNumber == nil || *byNum[12].ParentNumber != 11 {
		t.Errorf("CR #12 ParentNumber = %v, want 11", byNum[12].ParentNumber)
	}
	if byNum[14].ParentNumber != nil {
		t.Errorf("CR #14 targeting main should have nil ParentNumber, got %d", *byNum[14].ParentNumber)
	}

	// Verify ListOpenChangeRequests hydrates approvals/SoD, checks, and threads per MR.
	mock.mu.Lock()
	mock.mrs[10].HeadPipeline = &mockPipeline{ID: 9910, SHA: "sha10", Status: "failed"}
	mock.pipelineJobs[9910] = []mockJob{{ID: 1, Name: "semgrep-sast", Status: "failed"}}
	mock.approvals[10] = mockApprovals{
		ApprovalsRequired: 1,
		Approved:          true,
		ApprovedBy:        []mockApproverEntry{{User: mockUser{Username: "alice"}}},
	}
	mock.discussions[10] = []*mockDiscussion{
		{ID: "d-hydrated", Notes: []mockNote{{ID: 1, Body: "fix it", Author: mockUser{Username: "bob"}, Resolvable: true, Resolved: false}}},
	}
	mock.mu.Unlock()

	hydrated, err := adapter.ListOpenChangeRequests(context.Background(), repo)
	if err != nil {
		t.Fatalf("ListOpenChangeRequests hydrated: %v", err)
	}
	var cr10 domain.ChangeRequest
	for _, c := range hydrated {
		if c.Number == 10 {
			cr10 = c
		}
	}
	if !cr10.Approvals.BlockedBySoD || len(cr10.Checks) != 1 || cr10.Checks[0].Conclusion != domain.CheckFailure || len(cr10.Threads) != 1 || cr10.Threads[0].Resolved {
		t.Fatalf("expected hydrated MR #10 checks/threads/SoD, got %+v", cr10)
	}

	// Verify cross-host redirects strip PRIVATE-TOKEN.
	var targetSeenToken string
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetSeenToken = r.Header.Get("PRIVATE-TOKEN")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer redirectTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/other", http.StatusFound)
	}))
	defer redirector.Close()

	redirAdapter, err := gitlab.New(gitlab.Config{
		Host:    "gitlab.sgts.gov",
		BaseURL: redirector.URL,
		Token:   "secret-gl-tok",
	})
	if err != nil {
		t.Fatalf("gitlab.New redirector: %v", err)
	}
	_, _ = redirAdapter.GetChangeRequest(context.Background(), repo, 1)
	if targetSeenToken != "" {
		t.Fatalf("cross-host redirect leaked PRIVATE-TOKEN: %q", targetSeenToken)
	}
}

func TestMergeQueuedAutoMergeAndRetargetBase(t *testing.T) {
	mock, srv := newMockShipHatsServer(t, "tok")
	adapter, err := gitlab.New(gitlab.Config{
		Host:       "gitlab.sgts.gov",
		BaseURL:    srv.URL,
		Token:      "tok",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "gitlab.sgts.gov",
		Namespace: "sgts/agency",
		Name:      "portal",
	}
	ctx := context.Background()

	// RetargetBase updates target_branch.
	if err := adapter.RetargetBase(ctx, repo, 42, "release/v2"); err != nil {
		t.Fatalf("RetargetBase: %v", err)
	}
	cr, err := adapter.GetChangeRequest(ctx, repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest after retarget: %v", err)
	}
	if cr.BaseBranch != "release/v2" {
		t.Fatalf("BaseBranch = %q, want release/v2", cr.BaseBranch)
	}

	// Merge train / auto-merge queued (HTTP 200 with merge_when_pipeline_succeeds).
	mock.mu.Lock()
	mock.queueOnMerge = true
	mock.queueStatusCode = http.StatusOK
	mock.mu.Unlock()

	qRes, err := adapter.MergeChangeRequest(ctx, repo, 42, domain.MergeOptions{
		Method:      domain.MergeMethodMerge,
		ExpectedSHA: cr.HeadSHA,
		CommitTitle: "merge: release v2",
	})
	if err != nil {
		t.Fatalf("MergeChangeRequest queued: %v", err)
	}
	if !qRes.Queued || qRes.Merged {
		t.Fatalf("expected Queued=true, Merged=false, got %+v", qRes)
	}
	mock.mu.Lock()
	if squash, _ := mock.lastMergeReq["squash"].(bool); squash {
		t.Errorf("expected squash=false for MergeMethodMerge")
	}
	if msg, _ := mock.lastMergeReq["merge_commit_message"].(string); msg != "merge: release v2" {
		t.Errorf("merge_commit_message = %q, want 'merge: release v2'", msg)
	}
	mock.queueStatusCode = http.StatusAccepted
	mock.mu.Unlock()

	// HTTP 202 Accepted queued.
	q202, err := adapter.MergeChangeRequest(ctx, repo, 42, domain.MergeOptions{ExpectedSHA: cr.HeadSHA})
	if err != nil {
		t.Fatalf("MergeChangeRequest 202: %v", err)
	}
	if !q202.Queued || q202.Merged {
		t.Fatalf("expected Queued=true for 202, got %+v", q202)
	}
	mock.mu.Lock()
	if squash, _ := mock.lastMergeReq["squash"].(bool); !squash {
		t.Errorf("expected default squash=true when Method is empty")
	}
	mock.queueOnMerge = false
	mock.mu.Unlock()

	// Immediate merge with Squash + CommitTitle.
	mRes, err := adapter.MergeChangeRequest(ctx, repo, 42, domain.MergeOptions{
		Method:      domain.MergeMethodSquash,
		ExpectedSHA: cr.HeadSHA,
		CommitTitle: "feat: squash title",
	})
	if err != nil {
		t.Fatalf("MergeChangeRequest immediate: %v", err)
	}
	if !mRes.Merged || mRes.Queued || mRes.MergeSHA != "mergedsha999" || mRes.MergedAt == nil {
		t.Fatalf("unexpected immediate merge result: %+v", mRes)
	}
	mock.mu.Lock()
	if msg, _ := mock.lastMergeReq["squash_commit_message"].(string); msg != "feat: squash title" {
		t.Errorf("squash_commit_message = %q, want 'feat: squash title'", msg)
	}
	mock.mu.Unlock()
}

func TestIM8HostAndForgeIsolation(t *testing.T) {
	_, srv := newMockShipHatsServer(t, "tok")
	adapter, err := gitlab.New(gitlab.Config{
		Host:       "gitlab.sgts.gov",
		BaseURL:    srv.URL,
		Token:      "tok",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}

	badRepos := []domain.RepoRef{
		{Forge: domain.ForgeGitHub, Host: "gitlab.sgts.gov", Namespace: "sgts/agency", Name: "portal"},
		{Forge: domain.ForgeGitLab, Host: "github.ibm.com", Namespace: "sgts/agency", Name: "portal"},
		{Forge: domain.ForgeGitLab, Host: "", Namespace: "sgts/agency", Name: "portal"},
	}

	ctx := context.Background()
	for _, bad := range badRepos {
		if _, err := adapter.GetChangeRequest(ctx, bad, 42); err == nil {
			t.Errorf("GetChangeRequest(%+v) expected error, got nil", bad)
		}
		if _, err := adapter.ListOpenChangeRequests(ctx, bad); err == nil {
			t.Errorf("ListOpenChangeRequests(%+v) expected error, got nil", bad)
		}
		if err := adapter.PostComment(ctx, bad, 42, "hi"); err == nil {
			t.Errorf("PostComment(%+v) expected error, got nil", bad)
		}
		if err := adapter.ReplyToThread(ctx, bad, 42, "disc-101", "hi"); err == nil {
			t.Errorf("ReplyToThread(%+v) expected error, got nil", bad)
		}
		if err := adapter.ResolveThread(ctx, bad, 42, "disc-101"); err == nil {
			t.Errorf("ResolveThread(%+v) expected error, got nil", bad)
		}
		if _, err := adapter.MergeChangeRequest(ctx, bad, 42, domain.MergeOptions{}); err == nil {
			t.Errorf("MergeChangeRequest(%+v) expected error, got nil", bad)
		}
		if err := adapter.RetargetBase(ctx, bad, 42, "main"); err == nil {
			t.Errorf("RetargetBase(%+v) expected error, got nil", bad)
		}
	}

	// Case-insensitive host match must succeed.
	upperHostRepo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      "GITLAB.SGTS.GOV",
		Namespace: "sgts/agency",
		Name:      "portal",
	}
	if _, err := adapter.GetChangeRequest(ctx, upperHostRepo, 42); err != nil {
		t.Fatalf("case-insensitive host match failed: %v", err)
	}
}

func TestConfigNormalizationTokenResolutionAndSecretHygiene(t *testing.T) {
	// Missing host and baseURL fails.
	if _, err := gitlab.New(gitlab.Config{}); err == nil {
		t.Fatal("expected error when both Host and BaseURL are empty")
	}

	// Normalize Host with scheme, uppercase, trailing slash.
	a, err := gitlab.New(gitlab.Config{Host: "HTTPS://GitLab.SGTS.gov/"})
	if err != nil {
		t.Fatalf("gitlab.New: %v", err)
	}
	if a.Kind() != domain.ForgeGitLab || a.Host() != "gitlab.sgts.gov" {
		t.Fatalf("Kind=%q Host=%q, want gitlab / gitlab.sgts.gov", a.Kind(), a.Host())
	}

	// Extract Host from BaseURL with /api/v4 suffix.
	aFromBase, err := gitlab.New(gitlab.Config{BaseURL: "https://GitLab.Agency.sg/api/v4/"})
	if err != nil {
		t.Fatalf("gitlab.New from BaseURL: %v", err)
	}
	if aFromBase.Host() != "gitlab.agency.sg" {
		t.Fatalf("Host() = %q, want gitlab.agency.sg", aFromBase.Host())
	}

	// Token precedence: cfg.Token > RELMAN_GITLAB_TOKEN > GITLAB_TOKEN.
	secretTok := "glpat-super-secret-value-999"
	t.Setenv("GITLAB_TOKEN", "fallback-gitlab-token")
	t.Setenv("RELMAN_GITLAB_TOKEN", "relman-env-token")

	var seenHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader = r.Header.Get("PRIVATE-TOKEN")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"error":"rejected token %s"}`, seenHeader)
	}))
	defer srv.Close()

	// 1) RELMAN_GITLAB_TOKEN takes precedence over GITLAB_TOKEN.
	envAdapter, err := gitlab.New(gitlab.Config{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New envAdapter: %v", err)
	}
	repo := domain.RepoRef{Forge: domain.ForgeGitLab, Host: envAdapter.Host(), Namespace: "sgts/agency", Name: "portal"}
	_, err = envAdapter.GetChangeRequest(context.Background(), repo, 1)
	if err == nil {
		t.Fatal("expected 401 error")
	}
	if seenHeader != "relman-env-token" {
		t.Fatalf("PRIVATE-TOKEN = %q, want relman-env-token", seenHeader)
	}
	if strings.Contains(err.Error(), "relman-env-token") {
		t.Fatalf("error leaked token: %v", err)
	}

	// 2) GITLAB_TOKEN used when RELMAN_GITLAB_TOKEN is unset.
	t.Setenv("RELMAN_GITLAB_TOKEN", "")
	fallbackAdapter, err := gitlab.New(gitlab.Config{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New fallbackAdapter: %v", err)
	}
	_, _ = fallbackAdapter.GetChangeRequest(context.Background(), repo, 1)
	if seenHeader != "fallback-gitlab-token" {
		t.Fatalf("PRIVATE-TOKEN = %q, want fallback-gitlab-token", seenHeader)
	}

	// 3) Explicit cfg.Token overrides both env vars and is never leaked in errors.
	explicitAdapter, err := gitlab.New(gitlab.Config{
		BaseURL:    srv.URL,
		Token:      secretTok,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("gitlab.New explicitAdapter: %v", err)
	}
	_, err = explicitAdapter.GetChangeRequest(context.Background(), repo, 1)
	if err == nil {
		t.Fatal("expected error from 401")
	}
	if seenHeader != secretTok {
		t.Fatalf("PRIVATE-TOKEN = %q, want explicit token", seenHeader)
	}
	if strings.Contains(err.Error(), secretTok) {
		t.Fatalf("error message leaked explicit token: %v", err)
	}
}

func TestCustomCATLS(t *testing.T) {
	mock, _ := newMockShipHatsServer(t, "tls-token")
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(mock.handle))
	defer tlsSrv.Close()

	cert := tlsSrv.Certificate()
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ship-hats-ca.pem")
	if err := os.WriteFile(caPath, pemData, 0o600); err != nil {
		t.Fatalf("write temp CA file: %v", err)
	}

	// Clear SSL_CERT_FILE first and confirm untrusted TLS server fails (no InsecureSkipVerify).
	t.Setenv("SSL_CERT_FILE", "")
	untrustedAdapter, err := gitlab.New(gitlab.Config{
		BaseURL: tlsSrv.URL,
		Token:   "tls-token",
	})
	if err != nil {
		t.Fatalf("gitlab.New untrusted: %v", err)
	}
	repo := domain.RepoRef{
		Forge:     domain.ForgeGitLab,
		Host:      untrustedAdapter.Host(),
		Namespace: "sgts/agency",
		Name:      "portal",
	}
	if _, err := untrustedAdapter.GetChangeRequest(context.Background(), repo, 42); err == nil {
		t.Fatal("expected TLS verification failure without custom CA")
	}

	// Explicit CAFile succeeds.
	caAdapter, err := gitlab.New(gitlab.Config{
		BaseURL: tlsSrv.URL,
		Token:   "tls-token",
		CAFile:  caPath,
	})
	if err != nil {
		t.Fatalf("gitlab.New with CAFile: %v", err)
	}
	cr, err := caAdapter.GetChangeRequest(context.Background(), repo, 42)
	if err != nil {
		t.Fatalf("GetChangeRequest via custom CAFile failed: %v", err)
	}
	if cr.Number != 42 {
		t.Fatalf("Number = %d, want 42", cr.Number)
	}

	// Fallback SSL_CERT_FILE succeeds when CAFile is empty.
	t.Setenv("SSL_CERT_FILE", caPath)
	envCAAdapter, err := gitlab.New(gitlab.Config{
		BaseURL: tlsSrv.URL,
		Token:   "tls-token",
	})
	if err != nil {
		t.Fatalf("gitlab.New with SSL_CERT_FILE: %v", err)
	}
	if _, err := envCAAdapter.GetChangeRequest(context.Background(), repo, 42); err != nil {
		t.Fatalf("GetChangeRequest via SSL_CERT_FILE failed: %v", err)
	}

	// Missing explicit CAFile returns clear error.
	if _, err := gitlab.New(gitlab.Config{
		Host:   "gitlab.sgts.gov",
		CAFile: filepath.Join(tmpDir, "missing-ca.pem"),
	}); err == nil {
		t.Fatal("expected error for missing CAFile")
	}

	// Invalid PEM content in explicit CAFile returns clear error.
	badCAPath := filepath.Join(tmpDir, "bad-ca.pem")
	if err := os.WriteFile(badCAPath, []byte("not a valid certificate"), 0o600); err != nil {
		t.Fatalf("write invalid CA file: %v", err)
	}
	if _, err := gitlab.New(gitlab.Config{
		Host:   "gitlab.sgts.gov",
		CAFile: badCAPath,
	}); err == nil {
		t.Fatal("expected error for invalid PEM in CAFile")
	}
}
