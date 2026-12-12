package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// GLUser models a GitLab user or bot service account.
type GLUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Bot      bool   `json:"bot"`
}

// GLPipeline models a GitLab pipeline reference.
type GLPipeline struct {
	ID     int    `json:"id"`
	SHA    string `json:"sha"`
	Status string `json:"status"`
	WebURL string `json:"web_url"`
}

// GLJob models a GitLab CI job (including SHIP-HATS CF_LEVEL security jobs).
type GLJob struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	Stage        string `json:"stage"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allow_failure"`
	WebURL       string `json:"web_url"`
}

// GLApproverEntry models an entry in GitLab MR approvals approved_by list.
type GLApproverEntry struct {
	User     *GLUser `json:"user,omitempty"`
	Username string  `json:"username,omitempty"`
}

// GLApprovals models GitLab MR approval rules and SoD state.
type GLApprovals struct {
	ApprovalsRequired int               `json:"approvals_required"`
	ApprovalsLeft     int               `json:"approvals_left"`
	Approved          bool              `json:"approved"`
	ApprovedBy        []GLApproverEntry `json:"approved_by"`
}

// GLPosition models a GitLab diff line position for inline discussion notes.
type GLPosition struct {
	NewPath string `json:"new_path,omitempty"`
	OldPath string `json:"old_path,omitempty"`
	NewLine *int   `json:"new_line,omitempty"`
	OldLine *int   `json:"old_line,omitempty"`
}

// GLNote models a note inside a GitLab MR discussion.
type GLNote struct {
	ID         int         `json:"id"`
	Body       string      `json:"body"`
	Author     GLUser      `json:"author"`
	System     bool        `json:"system"`
	Resolvable bool        `json:"resolvable"`
	Resolved   bool        `json:"resolved"`
	Position   *GLPosition `json:"position,omitempty"`
}

// GLDiscussion models a GitLab MR discussion thread.
type GLDiscussion struct {
	ID    string   `json:"id"`
	Notes []GLNote `json:"notes"`
}

// GLMR models a stateful GitLab Merge Request.
type GLMR struct {
	IID                       int         `json:"iid"`
	Title                     string      `json:"title"`
	WebURL                    string      `json:"web_url"`
	State                     string      `json:"state"`
	Draft                     bool        `json:"draft"`
	WorkInProgress            bool        `json:"work_in_progress"`
	SourceBranch              string      `json:"source_branch"`
	TargetBranch              string      `json:"target_branch"`
	SHA                       string      `json:"sha"`
	MergeCommitSHA            string      `json:"merge_commit_sha,omitempty"`
	SquashCommitSHA           string      `json:"squash_commit_sha,omitempty"`
	Author                    GLUser      `json:"author"`
	HeadPipeline              *GLPipeline `json:"head_pipeline"`
	HasConflicts              bool        `json:"has_conflicts"`
	DetailedMergeStatus       string      `json:"detailed_merge_status"`
	MergeStatus               string      `json:"merge_status,omitempty"`
	MergeWhenPipelineSucceeds bool        `json:"merge_when_pipeline_succeeds"`
	AutoMergeEnabled          bool        `json:"auto_merge_enabled"`
	MergedAt                  *time.Time  `json:"merged_at,omitempty"`
	UpdatedAt                 time.Time   `json:"updated_at"`
	QueueOnMerge              bool        `json:"-"`
}

type glProjectState struct {
	fullPath     string
	escapedPath  string
	mrs          map[int]*GLMR
	approvals    map[int]GLApprovals
	mrPipelines  map[int][]GLPipeline
	pipelineJobs map[int][]GLJob
	discussions  map[int][]*GLDiscussion
	comments     map[int][]string
}

// FakeGitLab provides a stateful in-process SHIP-HATS GitLab REST v4 httptest.Server.
type FakeGitLab struct {
	mu                 sync.Mutex
	expectedToken      string
	pageSize           int
	projects           map[string]*glProjectState
	escapedPaths       []string
	doubleEscapedPaths []string
	requestCount       int
	httpErrors         []*transientHTTPError
	lastMergeReq       map[string]any
	server             *httptest.Server
}

// NewFakeGitLab starts an in-process fake SHIP-HATS GitLab server and registers cleanup on t.
func NewFakeGitLab(t *testing.T, expectedToken string) *FakeGitLab {
	t.Helper()
	f := &FakeGitLab{
		expectedToken: expectedToken,
		projects:      make(map[string]*glProjectState),
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(func() {
		f.server.CloseClientConnections()
		f.server.Close()
	})
	return f
}

// BaseURL returns the GitLab REST v4 base URL.
func (f *FakeGitLab) BaseURL() string {
	return f.server.URL + "/api/v4"
}

// RequestCount returns the total number of HTTP requests received by the server.
func (f *FakeGitLab) RequestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requestCount
}

// EscapedPaths returns a copy of every r.URL.EscapedPath() observed by the server.
func (f *FakeGitLab) EscapedPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.escapedPaths))
	copy(out, f.escapedPaths)
	return out
}

// DoubleEscapedPaths returns any observed paths containing %252F.
func (f *FakeGitLab) DoubleEscapedPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.doubleEscapedPaths))
	copy(out, f.doubleEscapedPaths)
	return out
}

// InjectTransientError causes the next count matching requests to fail.
func (f *FakeGitLab) InjectTransientError(pathContains string, count, statusCode int, message string) {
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

func (f *FakeGitLab) ensureProjectLocked(projectPath string) *glProjectState {
	clean := strings.Trim(strings.TrimSpace(projectPath), "/")
	if st, ok := f.projects[clean]; ok {
		return st
	}
	st := &glProjectState{
		fullPath:     clean,
		escapedPath:  url.PathEscape(clean),
		mrs:          make(map[int]*GLMR),
		approvals:    make(map[int]GLApprovals),
		mrPipelines:  make(map[int][]GLPipeline),
		pipelineJobs: make(map[int][]GLJob),
		discussions:  make(map[int][]*GLDiscussion),
		comments:     make(map[int][]string),
	}
	f.projects[clean] = st
	return st
}

// AddProject explicitly registers a GitLab project path (such as sgts/agency/portal).
func (f *FakeGitLab) AddProject(projectPath string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureProjectLocked(projectPath)
}

// AddMR registers or replaces a merge request in projectPath.
func (f *FakeGitLab) AddMR(projectPath string, mr *GLMR) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	cp := cloneGLMR(mr)
	if cp.State == "" {
		cp.State = "opened"
	}
	if cp.DetailedMergeStatus == "" {
		cp.DetailedMergeStatus = "mergeable"
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	if cp.WebURL == "" {
		cp.WebURL = fmt.Sprintf("https://gitlab.sgts.gov/%s/-/merge_requests/%d", st.fullPath, cp.IID)
	}
	st.mrs[cp.IID] = cp
}

// SetApprovals sets approval requirements and approver list (including SoD test cases).
func (f *FakeGitLab) SetApprovals(projectPath string, iid int, ap GLApprovals) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	copied := ap
	if ap.ApprovedBy != nil {
		copied.ApprovedBy = make([]GLApproverEntry, len(ap.ApprovedBy))
		copy(copied.ApprovedBy, ap.ApprovedBy)
	}
	st.approvals[iid] = copied
}

// SetMRPipelines sets the pipeline history returned by GET /merge_requests/{iid}/pipelines.
func (f *FakeGitLab) SetMRPipelines(projectPath string, iid int, pipelines []GLPipeline) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	copied := make([]GLPipeline, len(pipelines))
	copy(copied, pipelines)
	st.mrPipelines[iid] = copied
}

// SetPipelineJobs sets jobs for pipelineID in projectPath.
func (f *FakeGitLab) SetPipelineJobs(projectPath string, pipelineID int, jobs []GLJob) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	copied := make([]GLJob, len(jobs))
	copy(copied, jobs)
	st.pipelineJobs[pipelineID] = copied
}

// AddDiscussion adds a discussion thread to an MR.
func (f *FakeGitLab) AddDiscussion(projectPath string, iid int, disc *GLDiscussion) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	st.discussions[iid] = append(st.discussions[iid], cloneGLDiscussion(disc))
}

// SetMRConflict mutates MR conflict status.
func (f *FakeGitLab) SetMRConflict(projectPath string, iid int, hasConflicts bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	mr, ok := st.mrs[iid]
	if !ok {
		return
	}
	mr.HasConflicts = hasConflicts
	if hasConflicts {
		mr.DetailedMergeStatus = "conflict"
	} else {
		mr.DetailedMergeStatus = "mergeable"
	}
	mr.UpdatedAt = time.Now().UTC()
}

// SetMRQueueOnMerge toggles merge-train / merge-when-pipeline-succeeds behavior for an MR.
func (f *FakeGitLab) SetMRQueueOnMerge(projectPath string, iid int, queued bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	if mr, ok := st.mrs[iid]; ok {
		mr.QueueOnMerge = queued
	}
}

// CompleteQueuedMerge transitions a queued MR to merged state.
func (f *FakeGitLab) CompleteQueuedMerge(projectPath string, iid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.ensureProjectLocked(projectPath)
	if mr, ok := st.mrs[iid]; ok {
		now := time.Now().UTC()
		mr.State = "merged"
		mr.MergeWhenPipelineSucceeds = false
		mr.AutoMergeEnabled = false
		mr.MergeCommitSHA = "merged-train-" + mr.SHA
		mr.MergedAt = &now
		mr.UpdatedAt = now
	}
}

// MRSnapshot returns a copy of the stored MR state.
func (f *FakeGitLab) MRSnapshot(projectPath string, iid int) (GLMR, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := strings.Trim(strings.TrimSpace(projectPath), "/")
	st, ok := f.projects[clean]
	if !ok {
		return GLMR{}, false
	}
	mr, ok := st.mrs[iid]
	if !ok {
		return GLMR{}, false
	}
	return *cloneGLMR(mr), true
}

// DefaultCFLevel4Jobs returns a passing job list covering all SHIP-HATS CF_LEVEL 1-4
// security categories, SonarQube, Oobee A11y, and unit tests.
func DefaultCFLevel4Jobs() []GLJob {
	return []GLJob{
		{ID: 101, Name: "semgrep-sast", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/101"},
		{ID: 102, Name: "kics-iac-sast", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/102"},
		{ID: 103, Name: "gemnasium-dependency_scanning", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/103"},
		{ID: 104, Name: "secret_detection", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/104"},
		{ID: 105, Name: "dast_api", Stage: "dast", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/105"},
		{ID: 106, Name: "sonarqube", Stage: "quality", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/106"},
		{ID: 107, Name: "cosign", Stage: "package", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/107"},
		{ID: 108, Name: "cyclonedx", Stage: "package", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/108"},
		{ID: 109, Name: "slsa-provenance", Stage: "package", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/109"},
		{ID: 110, Name: "oobee", Stage: "a11y", Status: "success", AllowFailure: true, WebURL: "https://gitlab.sgts.gov/jobs/110"},
		{ID: 111, Name: "go-unit-test", Stage: "test", Status: "success", WebURL: "https://gitlab.sgts.gov/jobs/111"},
	}
}

func (f *FakeGitLab) serveHTTP(w http.ResponseWriter, r *http.Request) {
	escaped := r.URL.EscapedPath()

	f.mu.Lock()
	f.requestCount++
	f.escapedPaths = append(f.escapedPaths, escaped)
	expectedToken := f.expectedToken
	if strings.Contains(strings.ToLower(escaped), "%252f") {
		f.doubleEscapedPaths = append(f.doubleEscapedPaths, escaped)
		f.mu.Unlock()
		writeFakeJSONError(w, http.StatusBadRequest, "double-escaped project path %252F rejected")
		return
	}
	f.mu.Unlock()

	if expectedToken != "" && r.Header.Get("PRIVATE-TOKEN") != expectedToken {
		writeFakeJSONError(w, http.StatusUnauthorized, "401 Unauthorized")
		return
	}

	if errRule := f.popHTTPError(escaped); errRule != nil {
		writeFakeJSONError(w, errRule.statusCode, errRule.message)
		return
	}

	const apiPrefix = "/api/v4/projects/"
	if !strings.HasPrefix(escaped, apiPrefix) {
		writeFakeJSONError(w, http.StatusNotFound, "404 Not Found")
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	var matchedProject *glProjectState
	var rest string
	for _, st := range f.projects {
		projPrefix := apiPrefix + st.escapedPath
		if escaped == projPrefix || strings.HasPrefix(escaped, projPrefix+"/") {
			matchedProject = st
			rest = strings.TrimPrefix(escaped, projPrefix)
			break
		}
	}
	if matchedProject == nil {
		writeFakeJSONError(w, http.StatusNotFound, fmt.Sprintf("project path not matched: %s", escaped))
		return
	}

	switch {
	case r.Method == http.MethodGet && rest == "/merge_requests":
		f.handleListMRsLocked(w, r, matchedProject)
	case strings.HasPrefix(rest, "/merge_requests/"):
		f.handleMRRoutesLocked(w, r, matchedProject, strings.TrimPrefix(rest, "/merge_requests/"))
	case strings.HasPrefix(rest, "/pipelines/"):
		f.handlePipelineRoutesLocked(w, r, matchedProject, strings.TrimPrefix(rest, "/pipelines/"))
	default:
		writeFakeJSONError(w, http.StatusNotFound, "endpoint not implemented")
	}
}

func (f *FakeGitLab) popHTTPError(path string) *transientHTTPError {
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

func (f *FakeGitLab) handleListMRsLocked(w http.ResponseWriter, r *http.Request, st *glProjectState) {
	stateFilter := r.URL.Query().Get("state")
	iids := make([]int, 0, len(st.mrs))
	for iid := range st.mrs {
		iids = append(iids, iid)
	}
	sort.Ints(iids)

	var matched []*GLMR
	for _, iid := range iids {
		mr := st.mrs[iid]
		if stateFilter == "" || strings.EqualFold(mr.State, stateFilter) {
			matched = append(matched, mr)
		}
	}
	if matched == nil {
		matched = []*GLMR{}
	}

	if f.pageSize > 0 && len(matched) > f.pageSize {
		page := parsePositiveQueryInt(r, "page", 1)
		start := (page - 1) * f.pageSize
		if start >= len(matched) {
			writeFakeJSON(w, http.StatusOK, []*GLMR{})
			return
		}
		end := min(start+f.pageSize, len(matched))
		if end < len(matched) {
			w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
		}
		writeFakeJSON(w, http.StatusOK, matched[start:end])
		return
	}

	writeFakeJSON(w, http.StatusOK, matched)
}

func (f *FakeGitLab) handleMRRoutesLocked(w http.ResponseWriter, r *http.Request, st *glProjectState, tail string) {
	parts := strings.Split(tail, "/")
	iid, err := strconv.Atoi(parts[0])
	if err != nil {
		writeFakeJSONError(w, http.StatusNotFound, "invalid merge request iid")
		return
	}
	mr, ok := st.mrs[iid]
	if !ok {
		writeFakeJSONError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}

	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		writeFakeJSON(w, http.StatusOK, mr)

	case len(parts) == 1 && r.Method == http.MethodPut:
		var body struct {
			TargetBranch string `json:"target_branch"`
		}
		if !decodeFakeJSON(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.TargetBranch) != "" {
			mr.TargetBranch = strings.TrimSpace(body.TargetBranch)
			mr.UpdatedAt = time.Now().UTC()
		}
		writeFakeJSON(w, http.StatusOK, mr)

	case len(parts) == 2 && parts[1] == "approvals" && r.Method == http.MethodGet:
		ap, exists := st.approvals[iid]
		if !exists {
			ap = GLApprovals{}
		}
		writeFakeJSON(w, http.StatusOK, ap)

	case len(parts) == 2 && parts[1] == "pipelines" && r.Method == http.MethodGet:
		pipes := st.mrPipelines[iid]
		if pipes == nil {
			pipes = []GLPipeline{}
		}
		writeFakeJSON(w, http.StatusOK, pipes)

	case len(parts) == 2 && parts[1] == "discussions" && r.Method == http.MethodGet:
		discs := st.discussions[iid]
		if discs == nil {
			discs = []*GLDiscussion{}
		}
		writeFakeJSON(w, http.StatusOK, discs)

	case len(parts) == 2 && parts[1] == "notes" && r.Method == http.MethodPost:
		var body struct {
			Body string `json:"body"`
		}
		if !decodeFakeJSON(w, r, &body) {
			return
		}
		st.comments[iid] = append(st.comments[iid], body.Body)
		writeFakeJSON(w, http.StatusCreated, map[string]any{
			"id":   len(st.comments[iid]),
			"body": body.Body,
		})

	case len(parts) == 3 && parts[1] == "discussions" && r.Method == http.MethodPut:
		discID := unescapeSegment(parts[2])
		var body struct {
			Resolved bool `json:"resolved"`
		}
		if !decodeFakeJSON(w, r, &body) {
			return
		}
		for _, d := range st.discussions[iid] {
			if d.ID == discID {
				for i := range d.Notes {
					if d.Notes[i].Resolvable {
						d.Notes[i].Resolved = body.Resolved
					}
				}
				writeFakeJSON(w, http.StatusOK, d)
				return
			}
		}
		writeFakeJSONError(w, http.StatusNotFound, "discussion not found")

	case len(parts) == 4 && parts[1] == "discussions" && parts[3] == "notes" && r.Method == http.MethodPost:
		discID := unescapeSegment(parts[2])
		var body struct {
			Body string `json:"body"`
		}
		if !decodeFakeJSON(w, r, &body) {
			return
		}
		for _, d := range st.discussions[iid] {
			if d.ID == discID {
				note := GLNote{
					ID:         900 + len(d.Notes) + 1,
					Body:       body.Body,
					Author:     GLUser{ID: 1, Username: "alice", Name: "Alice"},
					Resolvable: true,
					Resolved:   false,
				}
				d.Notes = append(d.Notes, note)
				writeFakeJSON(w, http.StatusCreated, note)
				return
			}
		}
		writeFakeJSONError(w, http.StatusNotFound, "discussion not found")

	case len(parts) == 2 && parts[1] == "merge" && r.Method == http.MethodPut:
		var body map[string]any
		if !decodeFakeJSON(w, r, &body) {
			return
		}
		f.lastMergeReq = body
		if strings.EqualFold(mr.State, "closed") || strings.EqualFold(mr.State, "merged") {
			writeFakeJSONError(w, http.StatusMethodNotAllowed, "merge request cannot be merged in current state")
			return
		}
		if sha, ok := body["sha"].(string); ok && sha != "" && sha != mr.SHA {
			writeFakeJSONError(w, http.StatusConflict, "SHA does not match HEAD of source branch")
			return
		}
		if mr.QueueOnMerge {
			mr.MergeWhenPipelineSucceeds = true
			mr.AutoMergeEnabled = true
			mr.UpdatedAt = time.Now().UTC()
			writeFakeJSON(w, http.StatusAccepted, mr)
			return
		}
		now := time.Now().UTC()
		mr.State = "merged"
		mr.MergeCommitSHA = "merged-" + mr.SHA
		if squash, _ := body["squash"].(bool); squash {
			mr.SquashCommitSHA = "squashed-" + mr.SHA
		}
		mr.MergedAt = &now
		mr.UpdatedAt = now
		writeFakeJSON(w, http.StatusOK, mr)

	default:
		writeFakeJSONError(w, http.StatusNotFound, "endpoint not implemented")
	}
}

func (f *FakeGitLab) handlePipelineRoutesLocked(w http.ResponseWriter, r *http.Request, st *glProjectState, tail string) {
	parts := strings.Split(tail, "/")
	if len(parts) != 2 || parts[1] != "jobs" || r.Method != http.MethodGet {
		writeFakeJSONError(w, http.StatusNotFound, "endpoint not implemented")
		return
	}
	pid, err := strconv.Atoi(parts[0])
	if err != nil {
		writeFakeJSONError(w, http.StatusNotFound, "invalid pipeline id")
		return
	}
	jobs := st.pipelineJobs[pid]
	if jobs == nil {
		jobs = []GLJob{}
	}
	if f.pageSize > 0 && len(jobs) > f.pageSize {
		page := parsePositiveQueryInt(r, "page", 1)
		start := (page - 1) * f.pageSize
		if start >= len(jobs) {
			writeFakeJSON(w, http.StatusOK, []GLJob{})
			return
		}
		end := min(start+f.pageSize, len(jobs))
		if end < len(jobs) {
			w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
		}
		writeFakeJSON(w, http.StatusOK, jobs[start:end])
		return
	}
	writeFakeJSON(w, http.StatusOK, jobs)
}

func unescapeSegment(raw string) string {
	val, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}
	return val
}

func cloneGLMR(mr *GLMR) *GLMR {
	cp := *mr
	if mr.HeadPipeline != nil {
		p := *mr.HeadPipeline
		cp.HeadPipeline = &p
	}
	if mr.MergedAt != nil {
		t := *mr.MergedAt
		cp.MergedAt = &t
	}
	return &cp
}

func cloneGLDiscussion(d *GLDiscussion) *GLDiscussion {
	cp := *d
	if d.Notes != nil {
		cp.Notes = make([]GLNote, len(d.Notes))
		for i, n := range d.Notes {
			cp.Notes[i] = n
			if n.Position != nil {
				pos := *n.Position
				cp.Notes[i].Position = &pos
			}
		}
	}
	return &cp
}
