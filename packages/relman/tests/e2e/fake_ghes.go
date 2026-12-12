package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const maxFakeBodyBytes = 1 << 20

// GHESCheckRun models a GitHub Actions / GHES check-run record.
type GHESCheckRun struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	HTMLURL    string `json:"html_url,omitempty"`
	DetailsURL string `json:"details_url,omitempty"`
}

// GHESCommitStatus models a GitHub commit status context entry.
type GHESCommitStatus struct {
	Context     string `json:"context"`
	State       string `json:"state"`
	Description string `json:"description,omitempty"`
	TargetURL   string `json:"target_url,omitempty"`
}

// GHESReview models a GitHub pull request review submission.
type GHESReview struct {
	ID          int64     `json:"id"`
	AuthorLogin string    `json:"-"`
	AuthorType  string    `json:"-"`
	State       string    `json:"state"`
	SubmittedAt time.Time `json:"submitted_at"`
}

// GHESThreadComment models a comment inside a GraphQL review thread.
type GHESThreadComment struct {
	AuthorType   string
	AuthorLogin  string
	Body         string
	Path         string
	Line         int
	OriginalLine int
}

// GHESThread models a stateful GraphQL pull request review thread.
type GHESThread struct {
	ID           string
	IsResolved   bool
	Comments     []GHESThreadComment
	ReplyCounter int
}

// GHESPR models a stateful pull request on the fake GHES server.
type GHESPR struct {
	Number         int
	Title          string
	HTMLURL        string
	Author         string
	BaseBranch     string
	HeadBranch     string
	HeadSHA        string
	State          string
	Draft          bool
	Merged         bool
	MergedAt       *time.Time
	UpdatedAt      time.Time
	Mergeable      *bool
	MergeableState string
	Reviews        []GHESReview
	Threads        []*GHESThread
	QueueOnMerge   bool
	MergeSHA       string
}

type ghesRepoState struct {
	fullName       string
	prs            map[int]*GHESPR
	prOrder        []int
	checkRunsBySHA map[string][]GHESCheckRun
	statusesBySHA  map[string][]GHESCommitStatus
	comments       map[int][]string
	threadsByID    map[string]*GHESThread
}

type transientHTTPError struct {
	pathContains string
	remaining    int
	statusCode   int
	message      string
}

type transientGraphQLError struct {
	opContains string
	remaining  int
	message    string
}

// FakeGHES provides a stateful in-process GHES REST + GraphQL httptest.Server.
type FakeGHES struct {
	mu            sync.Mutex
	expectedToken string
	pageSize      int
	repos         map[string]*ghesRepoState
	requestCount  int
	httpErrors    []*transientHTTPError
	gqlErrors     []*transientGraphQLError
	lastMergeReq  map[string]any
	server        *httptest.Server
}

// NewFakeGHES starts an in-process fake GHES server and registers cleanup on t.
func NewFakeGHES(t *testing.T, expectedToken string) *FakeGHES {
	t.Helper()
	f := &FakeGHES{
		expectedToken: expectedToken,
		repos:         make(map[string]*ghesRepoState),
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(func() {
		f.server.CloseClientConnections()
		f.server.Close()
	})
	return f
}

// BaseURL returns the GHES REST API v3 base URL.
func (f *FakeGHES) BaseURL() string {
	return f.server.URL + "/api/v3"
}

// GraphQLURL returns the GHES GraphQL endpoint URL.
func (f *FakeGHES) GraphQLURL() string {
	return f.server.URL + "/api/graphql"
}

// SetPageSize configures optional pagination for list endpoints.
func (f *FakeGHES) SetPageSize(size int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pageSize = size
}

// RequestCount returns the total number of HTTP requests received by the server.
func (f *FakeGHES) RequestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requestCount
}

// InjectTransientError causes the next count matching REST requests to fail.
func (f *FakeGHES) InjectTransientError(pathContains string, count, statusCode int, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if count <= 0 {
		return
	}
	f.httpErrors = append(f.httpErrors, &transientHTTPError{
		pathContains: pathContains,
		remaining:    count,
		statusCode:   statusCode,
		message:      message,
	})
}

// InjectGraphQLTransientError causes the next count matching GraphQL calls to return GraphQL errors.
func (f *FakeGHES) InjectGraphQLTransientError(opContains string, count int, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if count <= 0 {
		return
	}
	f.gqlErrors = append(f.gqlErrors, &transientGraphQLError{
		opContains: opContains,
		remaining:  count,
		message:    message,
	})
}

func (f *FakeGHES) ensureRepoLocked(owner, repo string) *ghesRepoState {
	key := strings.ToLower(strings.TrimSpace(owner) + "/" + strings.TrimSpace(repo))
	if st, ok := f.repos[key]; ok {
		return st
	}
	st := &ghesRepoState{
		fullName:       strings.TrimSpace(owner) + "/" + strings.TrimSpace(repo),
		prs:            make(map[int]*GHESPR),
		checkRunsBySHA: make(map[string][]GHESCheckRun),
		statusesBySHA:  make(map[string][]GHESCommitStatus),
		comments:       make(map[int][]string),
		threadsByID:    make(map[string]*GHESThread),
	}
	f.repos[key] = st
	return st
}

func (f *FakeGHES) repoLocked(owner, repo string) (*ghesRepoState, bool) {
	key := strings.ToLower(strings.TrimSpace(owner) + "/" + strings.TrimSpace(repo))
	st, ok := f.repos[key]
	return st, ok
}

// AddPR registers or replaces a pull request in owner/repo.
func (f *FakeGHES) AddPR(owner, repo string, pr *GHESPR) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureRepoLocked(owner, repo)
	cp := cloneGHESPR(pr)
	if cp.State == "" {
		cp.State = "open"
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	if cp.HTMLURL == "" {
		cp.HTMLURL = fmt.Sprintf("https://github.ibm.com/%s/pull/%d", st.fullName, cp.Number)
	}
	if _, exists := st.prs[cp.Number]; !exists {
		st.prOrder = append(st.prOrder, cp.Number)
	}
	st.prs[cp.Number] = cp
	for _, th := range cp.Threads {
		st.threadsByID[th.ID] = th
	}
}

// SetCheckRuns sets check-runs for a commit SHA in owner/repo.
func (f *FakeGHES) SetCheckRuns(owner, repo, sha string, runs []GHESCheckRun) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureRepoLocked(owner, repo)
	copied := make([]GHESCheckRun, len(runs))
	copy(copied, runs)
	st.checkRunsBySHA[sha] = copied
}

// SetCommitStatuses sets commit status contexts for a commit SHA in owner/repo.
func (f *FakeGHES) SetCommitStatuses(owner, repo, sha string, statuses []GHESCommitStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureRepoLocked(owner, repo)
	copied := make([]GHESCommitStatus, len(statuses))
	copy(copied, statuses)
	st.statusesBySHA[sha] = copied
}

// SetPRConflict mutates PR mergeability between conflicting and mergeable.
func (f *FakeGHES) SetPRConflict(owner, repo string, number int, conflicting bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return
	}
	pr, ok := st.prs[number]
	if !ok {
		return
	}
	m := !conflicting
	pr.Mergeable = &m
	if conflicting {
		pr.MergeableState = "dirty"
	} else {
		pr.MergeableState = "clean"
	}
	pr.UpdatedAt = time.Now().UTC()
}

// SetPRMergeabilityUnknown sets a PR's mergeable status to unknown/computing.
func (f *FakeGHES) SetPRMergeabilityUnknown(owner, repo string, number int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return
	}
	pr, ok := st.prs[number]
	if !ok {
		return
	}
	pr.Mergeable = nil
	pr.MergeableState = "unknown"
	pr.UpdatedAt = time.Now().UTC()
}

// AddThread attaches a GraphQL review thread to a pull request.
func (f *FakeGHES) AddThread(owner, repo string, number int, th *GHESThread) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return
	}
	pr, ok := st.prs[number]
	if !ok {
		return
	}
	cp := cloneGHESThread(th)
	pr.Threads = append(pr.Threads, cp)
	st.threadsByID[cp.ID] = cp
	pr.UpdatedAt = time.Now().UTC()
}

// AddReview appends a review submission to a pull request.
func (f *FakeGHES) AddReview(owner, repo string, number int, rev GHESReview) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return
	}
	pr, ok := st.prs[number]
	if !ok {
		return
	}
	if rev.SubmittedAt.IsZero() {
		rev.SubmittedAt = time.Now().UTC()
	}
	pr.Reviews = append(pr.Reviews, rev)
	pr.UpdatedAt = time.Now().UTC()
}

// RebasePR updates HeadSHA to simulate a rebase and optionally clones checks from the previous SHA.
func (f *FakeGHES) RebasePR(owner, repo string, number int, newSHA string, copyChecks bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return
	}
	pr, ok := st.prs[number]
	if !ok {
		return
	}
	oldSHA := pr.HeadSHA
	pr.HeadSHA = newSHA
	m := true
	pr.Mergeable = &m
	pr.MergeableState = "clean"
	pr.UpdatedAt = time.Now().UTC()
	if copyChecks && oldSHA != "" {
		if runs, exists := st.checkRunsBySHA[oldSHA]; exists {
			copied := make([]GHESCheckRun, len(runs))
			copy(copied, runs)
			st.checkRunsBySHA[newSHA] = copied
		}
		if statuses, exists := st.statusesBySHA[oldSHA]; exists {
			copied := make([]GHESCommitStatus, len(statuses))
			copy(copied, statuses)
			st.statusesBySHA[newSHA] = copied
		}
	}
}

// Comments returns all issue/PR conversation comments recorded for a PR.
func (f *FakeGHES) Comments(owner, repo string, number int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return nil
	}
	out := make([]string, len(st.comments[number]))
	copy(out, st.comments[number])
	return out
}

// PRSnapshot returns a copy of the stored PR state for test assertions.
func (f *FakeGHES) PRSnapshot(owner, repo string, number int) (GHESPR, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		return GHESPR{}, false
	}
	pr, ok := st.prs[number]
	if !ok {
		return GHESPR{}, false
	}
	return *cloneGHESPR(pr), true
}

func (f *FakeGHES) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requestCount++
	expectedToken := f.expectedToken
	f.mu.Unlock()

	if expectedToken != "" && r.Header.Get("Authorization") != "Bearer "+expectedToken {
		writeFakeJSONError(w, http.StatusUnauthorized, "Bad credentials")
		return
	}

	if errRule := f.popHTTPError(r.URL.Path); errRule != nil {
		writeFakeJSONError(w, errRule.statusCode, errRule.message)
		return
	}

	if r.URL.Path == "/api/graphql" && r.Method == http.MethodPost {
		f.handleGraphQL(w, r)
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/api/v3/repos/") {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v3/repos/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 3 {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}

	owner, repo := parts[0], parts[1]
	sub := parts[2:]

	switch {
	case len(sub) == 1 && sub[0] == "pulls" && r.Method == http.MethodGet:
		f.handleListPRs(w, r, owner, repo)
	case len(sub) == 2 && sub[0] == "pulls" && r.Method == http.MethodGet:
		f.handleGetPR(w, owner, repo, sub[1])
	case len(sub) == 2 && sub[0] == "pulls" && r.Method == http.MethodPatch:
		f.handlePatchPR(w, r, owner, repo, sub[1])
	case len(sub) == 3 && sub[0] == "pulls" && sub[2] == "reviews" && r.Method == http.MethodGet:
		f.handleGetReviews(w, owner, repo, sub[1])
	case len(sub) == 3 && sub[0] == "pulls" && sub[2] == "merge" && r.Method == http.MethodPut:
		f.handleMergePR(w, r, owner, repo, sub[1])
	case len(sub) == 3 && sub[0] == "issues" && sub[2] == "comments" && r.Method == http.MethodPost:
		f.handlePostComment(w, r, owner, repo, sub[1])
	case len(sub) == 3 && sub[0] == "commits" && sub[2] == "check-runs" && r.Method == http.MethodGet:
		f.handleCheckRuns(w, r, owner, repo, sub[1])
	case len(sub) == 3 && sub[0] == "commits" && sub[2] == "status" && r.Method == http.MethodGet:
		f.handleCommitStatus(w, owner, repo, sub[1])
	default:
		writeFakeJSONError(w, http.StatusNotFound, "endpoint not implemented")
	}
}

func (f *FakeGHES) popHTTPError(path string) *transientHTTPError {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rule := range f.httpErrors {
		if rule.remaining > 0 && (rule.pathContains == "" || strings.Contains(path, rule.pathContains)) {
			rule.remaining--
			cp := *rule
			return &cp
		}
	}
	return nil
}

func (f *FakeGHES) popGraphQLError(query string) *transientGraphQLError {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rule := range f.gqlErrors {
		if rule.remaining > 0 && (rule.opContains == "" || strings.Contains(query, rule.opContains)) {
			rule.remaining--
			cp := *rule
			return &cp
		}
	}
	return nil
}

func (f *FakeGHES) handleListPRs(w http.ResponseWriter, r *http.Request, owner, repo string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}

	stateFilter := r.URL.Query().Get("state")
	if stateFilter == "" {
		stateFilter = "open"
	}

	matched := make([]map[string]any, 0, len(st.prOrder))
	for _, num := range st.prOrder {
		pr := st.prs[num]
		if stateFilter == "all" || strings.EqualFold(pr.State, stateFilter) {
			matched = append(matched, encodeGHESPR(st.fullName, pr))
		}
	}

	if f.pageSize > 0 && len(matched) > f.pageSize {
		page := parsePositiveQueryInt(r, "page", 1)
		start := (page - 1) * f.pageSize
		if start >= len(matched) {
			writeFakeJSON(w, http.StatusOK, []any{})
			return
		}
		end := min(start+f.pageSize, len(matched))
		if end < len(matched) {
			nextURL := fmt.Sprintf("http://%s%s?state=%s&per_page=%d&page=%d", r.Host, r.URL.Path, stateFilter, f.pageSize, page+1)
			w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="next"`, nextURL))
		}
		writeFakeJSON(w, http.StatusOK, matched[start:end])
		return
	}

	writeFakeJSON(w, http.StatusOK, matched)
}

func (f *FakeGHES) handleGetPR(w http.ResponseWriter, owner, repo, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	pr, ok := st.prs[num]
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	writeFakeJSON(w, http.StatusOK, encodeGHESPR(st.fullName, pr))
}

func (f *FakeGHES) handlePatchPR(w http.ResponseWriter, r *http.Request, owner, repo, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	var body struct {
		Base string `json:"base"`
	}
	if !decodeFakeJSON(w, r, &body) {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	pr, ok := st.prs[num]
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	if strings.TrimSpace(body.Base) != "" {
		pr.BaseBranch = strings.TrimSpace(body.Base)
	}
	pr.UpdatedAt = time.Now().UTC()
	writeFakeJSON(w, http.StatusOK, encodeGHESPR(st.fullName, pr))
}

func (f *FakeGHES) handleGetReviews(w http.ResponseWriter, owner, repo, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	pr, ok := st.prs[num]
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	out := make([]map[string]any, 0, len(pr.Reviews))
	for _, rev := range pr.Reviews {
		userType := rev.AuthorType
		if userType == "" {
			userType = "User"
		}
		out = append(out, map[string]any{
			"id":           rev.ID,
			"state":        rev.State,
			"submitted_at": rev.SubmittedAt,
			"user": map[string]any{
				"login": rev.AuthorLogin,
				"type":  userType,
			},
		})
	}
	writeFakeJSON(w, http.StatusOK, out)
}

func (f *FakeGHES) handleMergePR(w http.ResponseWriter, r *http.Request, owner, repo, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	var req map[string]any
	if !decodeFakeJSON(w, r, &req) {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastMergeReq = req
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	pr, ok := st.prs[num]
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	if pr.Merged || strings.EqualFold(pr.State, "closed") {
		writeFakeJSONError(w, http.StatusMethodNotAllowed, "Pull Request is not mergeable")
		return
	}
	if expectedSHA, _ := req["sha"].(string); expectedSHA != "" && expectedSHA != pr.HeadSHA {
		writeFakeJSONError(w, http.StatusConflict, "Head branch was modified")
		return
	}
	if pr.QueueOnMerge {
		writeFakeJSON(w, http.StatusAccepted, map[string]any{
			"merged":  false,
			"queued":  true,
			"message": "Pull request added to merge queue",
		})
		return
	}

	now := time.Now().UTC()
	mergeSHA := pr.MergeSHA
	if mergeSHA == "" {
		mergeSHA = "merged-" + pr.HeadSHA
	}
	pr.Merged = true
	pr.MergedAt = &now
	pr.State = "closed"
	pr.UpdatedAt = now

	writeFakeJSON(w, http.StatusOK, map[string]any{
		"sha":     mergeSHA,
		"merged":  true,
		"message": "Pull Request successfully merged",
	})
}

func (f *FakeGHES) handlePostComment(w http.ResponseWriter, r *http.Request, owner, repo, rawNum string) {
	num, err := strconv.Atoi(rawNum)
	if err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "invalid pull number")
		return
	}
	var body struct {
		Body string `json:"body"`
	}
	if !decodeFakeJSON(w, r, &body) {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	if _, ok := st.prs[num]; !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	st.comments[num] = append(st.comments[num], body.Body)
	writeFakeJSON(w, http.StatusCreated, map[string]any{
		"id":   len(st.comments[num]),
		"body": body.Body,
	})
}

func (f *FakeGHES) handleCheckRuns(w http.ResponseWriter, r *http.Request, owner, repo, sha string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	runs := st.checkRunsBySHA[sha]
	if runs == nil {
		runs = []GHESCheckRun{}
	}

	if f.pageSize > 0 && len(runs) > f.pageSize {
		page := parsePositiveQueryInt(r, "page", 1)
		start := (page - 1) * f.pageSize
		if start >= len(runs) {
			writeFakeJSON(w, http.StatusOK, map[string]any{
				"total_count": len(runs),
				"check_runs":  []GHESCheckRun{},
			})
			return
		}
		end := min(start+f.pageSize, len(runs))
		if end < len(runs) {
			nextURL := fmt.Sprintf("http://%s%s?per_page=%d&page=%d", r.Host, r.URL.Path, f.pageSize, page+1)
			w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="next"`, nextURL))
		}
		writeFakeJSON(w, http.StatusOK, map[string]any{
			"total_count": len(runs),
			"check_runs":  runs[start:end],
		})
		return
	}

	writeFakeJSON(w, http.StatusOK, map[string]any{
		"total_count": len(runs),
		"check_runs":  runs,
	})
}

func (f *FakeGHES) handleCommitStatus(w http.ResponseWriter, owner, repo, sha string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.repoLocked(owner, repo)
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	statuses := st.statusesBySHA[sha]
	if statuses == nil {
		statuses = []GHESCommitStatus{}
	}
	combined := "pending"
	if len(statuses) > 0 {
		combined = statuses[0].State
		for _, s := range statuses {
			if s.State == "failure" || s.State == "error" {
				combined = "failure"
				break
			}
		}
	}
	writeFakeJSON(w, http.StatusOK, map[string]any{
		"state":    combined,
		"statuses": statuses,
	})
}

func (f *FakeGHES) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if !decodeFakeJSON(w, r, &req) {
		return
	}

	if errRule := f.popGraphQLError(req.Query); errRule != nil {
		writeFakeJSON(w, http.StatusOK, map[string]any{
			"data": nil,
			"errors": []map[string]string{
				{"message": errRule.message},
			},
		})
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case strings.Contains(req.Query, "reviewThreads"):
		owner, _ := req.Variables["owner"].(string)
		repo, _ := req.Variables["repo"].(string)
		numFloat, _ := req.Variables["number"].(float64)
		num := int(numFloat)

		st, ok := f.repoLocked(owner, repo)
		if !ok {
			writeFakeJSON(w, http.StatusOK, map[string]any{
				"data": map[string]any{
					"repository": nil,
				},
			})
			return
		}
		pr, ok := st.prs[num]
		if !ok {
			writeFakeJSON(w, http.StatusOK, map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"pullRequest": nil,
					},
				},
			})
			return
		}

		nodes := make([]map[string]any, 0, len(pr.Threads))
		for _, th := range pr.Threads {
			commentNodes := make([]map[string]any, 0, len(th.Comments))
			for _, c := range th.Comments {
				var author any
				if c.AuthorLogin != "" || c.AuthorType != "" {
					typ := c.AuthorType
					if typ == "" {
						typ = "User"
					}
					author = map[string]any{
						"__typename": typ,
						"login":      c.AuthorLogin,
					}
				}
				node := map[string]any{
					"author": author,
					"body":   c.Body,
					"path":   c.Path,
				}
				if c.Line > 0 {
					node["line"] = c.Line
				}
				if c.OriginalLine > 0 {
					node["originalLine"] = c.OriginalLine
				}
				commentNodes = append(commentNodes, node)
			}
			nodes = append(nodes, map[string]any{
				"id":         th.ID,
				"isResolved": th.IsResolved,
				"comments": map[string]any{
					"nodes": commentNodes,
				},
			})
		}

		writeFakeJSON(w, http.StatusOK, map[string]any{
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
		th := f.findThreadLocked(threadID)
		if th == nil {
			writeFakeJSON(w, http.StatusOK, map[string]any{
				"errors": []map[string]string{{"message": "review thread not found"}},
			})
			return
		}
		th.ReplyCounter++
		th.Comments = append(th.Comments, GHESThreadComment{
			AuthorType:  "User",
			AuthorLogin: "responder",
			Body:        body,
		})
		writeFakeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"addPullRequestReviewThreadReply": map[string]any{
					"comment": map[string]any{
						"id": fmt.Sprintf("reply-%s-%d", th.ID, th.ReplyCounter),
					},
				},
			},
		})

	case strings.Contains(req.Query, "resolveReviewThread"):
		threadID, _ := req.Variables["threadId"].(string)
		th := f.findThreadLocked(threadID)
		if th == nil {
			writeFakeJSON(w, http.StatusOK, map[string]any{
				"errors": []map[string]string{{"message": "review thread not found"}},
			})
			return
		}
		th.IsResolved = true
		writeFakeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"resolveReviewThread": map[string]any{
					"thread": map[string]any{
						"id":         th.ID,
						"isResolved": th.IsResolved,
					},
				},
			},
		})

	default:
		writeFakeJSON(w, http.StatusOK, map[string]any{
			"errors": []map[string]string{{"message": "unsupported GraphQL operation"}},
		})
	}
}

func (f *FakeGHES) findThreadLocked(threadID string) *GHESThread {
	for _, st := range f.repos {
		if th, ok := st.threadsByID[threadID]; ok {
			return th
		}
	}
	return nil
}

func encodeGHESPR(fullName string, pr *GHESPR) map[string]any {
	return map[string]any{
		"number":          pr.Number,
		"title":           pr.Title,
		"html_url":        pr.HTMLURL,
		"state":           pr.State,
		"draft":           pr.Draft,
		"merged":          pr.Merged,
		"merged_at":       pr.MergedAt,
		"updated_at":      pr.UpdatedAt,
		"mergeable":       pr.Mergeable,
		"mergeable_state": pr.MergeableState,
		"user": map[string]any{
			"login": pr.Author,
			"type":  "User",
		},
		"head": map[string]any{
			"ref": pr.HeadBranch,
			"sha": pr.HeadSHA,
			"repo": map[string]any{
				"full_name": fullName,
			},
		},
		"base": map[string]any{
			"ref": pr.BaseBranch,
			"repo": map[string]any{
				"full_name": fullName,
			},
		},
	}
}

func cloneGHESPR(pr *GHESPR) *GHESPR {
	cp := *pr
	if pr.Mergeable != nil {
		m := *pr.Mergeable
		cp.Mergeable = &m
	}
	if pr.MergedAt != nil {
		t := *pr.MergedAt
		cp.MergedAt = &t
	}
	if pr.Reviews != nil {
		cp.Reviews = make([]GHESReview, len(pr.Reviews))
		copy(cp.Reviews, pr.Reviews)
	}
	if pr.Threads != nil {
		cp.Threads = make([]*GHESThread, len(pr.Threads))
		for i, th := range pr.Threads {
			cp.Threads[i] = cloneGHESThread(th)
		}
	}
	return &cp
}

func cloneGHESThread(th *GHESThread) *GHESThread {
	cp := *th
	if th.Comments != nil {
		cp.Comments = make([]GHESThreadComment, len(th.Comments))
		copy(cp.Comments, th.Comments)
	}
	return &cp
}

func parsePositiveQueryInt(r *http.Request, key string, fallback int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func decodeFakeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxFakeBodyBytes+1))
	if err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return false
	}
	if len(data) > maxFakeBodyBytes {
		writeFakeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
		return false
	}
	if err := json.Unmarshal(data, dst); err != nil {
		writeFakeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return false
	}
	return true
}

func writeFakeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeFakeJSONError(w http.ResponseWriter, status int, message string) {
	writeFakeJSON(w, status, map[string]string{"message": message})
}
