package gitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	maxResponseBytes  = 10 << 20
	maxErrorBodyBytes = 4096
	maxPaginationPage = 100
	listConcurrency   = 4
)

// Adapter implements domain.ForgeAdapter against the GitLab REST API v4.
type Adapter struct {
	host    string
	baseURL string
	token   string
	client  *http.Client
}

var _ domain.ForgeAdapter = (*Adapter)(nil)

// Kind returns domain.ForgeGitLab.
func (a *Adapter) Kind() domain.ForgeKind {
	return domain.ForgeGitLab
}

// Host returns the normalized GitLab host.
func (a *Adapter) Host() string {
	return a.host
}

// GetChangeRequest fetches MR details, approvals (with SoD filtering), pipeline jobs, and discussions.
func (a *Adapter) GetChangeRequest(ctx context.Context, repo domain.RepoRef, number int) (domain.ChangeRequest, error) {
	if err := a.validateRepo(repo); err != nil {
		return domain.ChangeRequest{}, err
	}
	if number <= 0 {
		return domain.ChangeRequest{}, errors.New("merge request iid must be positive")
	}

	var mr gitlabMergeRequest
	mrURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d", number), nil)
	if _, err := a.doJSON(ctx, http.MethodGet, mrURL, nil, &mr); err != nil {
		return domain.ChangeRequest{}, err
	}

	var ap gitlabApprovals
	approvalsURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/approvals", number), nil)
	if _, err := a.doJSON(ctx, http.MethodGet, approvalsURL, nil, &ap); err != nil {
		return domain.ChangeRequest{}, err
	}

	approvals := buildApprovalState(mr.Author.Username, ap)

	pipelineID := 0
	if mr.HeadPipeline != nil && mr.HeadPipeline.ID > 0 {
		pipelineID = mr.HeadPipeline.ID
	} else {
		var err error
		pipelineID, err = a.latestMRPipelineID(ctx, repo, number)
		if err != nil {
			return domain.ChangeRequest{}, err
		}
	}

	var checks []domain.PipelineCheck
	if pipelineID > 0 {
		var err error
		checks, err = a.listPipelineChecks(ctx, repo, pipelineID)
		if err != nil {
			return domain.ChangeRequest{}, err
		}
	}

	threads, err := a.listDiscussionThreads(ctx, repo, number)
	if err != nil {
		return domain.ChangeRequest{}, err
	}

	cr := mapChangeRequest(mr)
	cr.Approvals = approvals
	cr.ReviewDecision = mapReviewDecision(mr.DetailedMergeStatus, ap.Approved, approvals)
	cr.Checks = checks
	cr.Threads = threads
	return cr, nil
}

// ListOpenChangeRequests lists open MRs across paginated results and infers stacked ParentNumber.
func (a *Adapter) ListOpenChangeRequests(ctx context.Context, repo domain.RepoRef) ([]domain.ChangeRequest, error) {
	if err := a.validateRepo(repo); err != nil {
		return nil, err
	}

	var rawMRs []gitlabMergeRequest
	page := 1
	for {
		if page > maxPaginationPage {
			return nil, fmt.Errorf("merge requests pagination exceeded %d pages", maxPaginationPage)
		}
		q := url.Values{}
		q.Set("state", "opened")
		q.Set("per_page", "100")
		if page > 1 {
			q.Set("page", strconv.Itoa(page))
		}

		reqURL := a.projectURL(repo, "/merge_requests", q)
		var pageItems []gitlabMergeRequest
		hdr, err := a.doJSON(ctx, http.MethodGet, reqURL, nil, &pageItems)
		if err != nil {
			return nil, err
		}
		rawMRs = append(rawMRs, pageItems...)

		nextPage, ok := parseNextPage(hdr, page)
		if !ok {
			break
		}
		page = nextPage
	}

	if len(rawMRs) == 0 {
		return []domain.ChangeRequest{}, nil
	}

	crs := make([]domain.ChangeRequest, len(rawMRs))
	workerCount := min(listConcurrency, len(rawMRs))
	jobs := make(chan int, len(rawMRs))
	for i := range rawMRs {
		jobs <- i
	}
	close(jobs)

	hydrateCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		firstErr error
		errOnce  sync.Once
	)
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if hydrateCtx.Err() != nil {
					return
				}
				cr, fetchErr := a.GetChangeRequest(hydrateCtx, repo, rawMRs[idx].IID)
				if fetchErr != nil {
					errOnce.Do(func() {
						firstErr = fetchErr
						cancel()
					})
					return
				}
				crs[idx] = cr
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}

	byHeadBranch := make(map[string]int, len(crs))
	for i := range crs {
		if crs[i].HeadBranch != "" {
			if _, exists := byHeadBranch[crs[i].HeadBranch]; !exists {
				byHeadBranch[crs[i].HeadBranch] = crs[i].Number
			}
		}
	}

	for i := range crs {
		if crs[i].BaseBranch == "" {
			continue
		}
		if parentNum, ok := byHeadBranch[crs[i].BaseBranch]; ok && parentNum != crs[i].Number {
			p := parentNum
			crs[i].ParentNumber = &p
		}
	}

	return crs, nil
}

// PostComment posts a top-level note on a merge request.
func (a *Adapter) PostComment(ctx context.Context, repo domain.RepoRef, number int, body string) error {
	if err := a.validateRepo(repo); err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("merge request iid must be positive")
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("comment body is required")
	}

	reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/notes", number), nil)
	payload := struct {
		Body string `json:"body"`
	}{Body: body}
	_, err := a.doJSON(ctx, http.MethodPost, reqURL, payload, nil)
	return err
}

// ReplyToThread appends a note to an existing merge request discussion.
func (a *Adapter) ReplyToThread(ctx context.Context, repo domain.RepoRef, number int, threadID string, body string) error {
	if err := a.validateRepo(repo); err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("merge request iid must be positive")
	}
	if strings.TrimSpace(threadID) == "" {
		return errors.New("discussion id is required")
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("reply body is required")
	}

	reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/discussions/%s/notes", number, url.PathEscape(threadID)), nil)
	payload := struct {
		Body string `json:"body"`
	}{Body: body}
	_, err := a.doJSON(ctx, http.MethodPost, reqURL, payload, nil)
	return err
}

// ResolveThread marks a merge request discussion resolved.
func (a *Adapter) ResolveThread(ctx context.Context, repo domain.RepoRef, number int, threadID string) error {
	if err := a.validateRepo(repo); err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("merge request iid must be positive")
	}
	if strings.TrimSpace(threadID) == "" {
		return errors.New("discussion id is required")
	}

	reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/discussions/%s", number, url.PathEscape(threadID)), nil)
	payload := struct {
		Resolved bool `json:"resolved"`
	}{Resolved: true}
	_, err := a.doJSON(ctx, http.MethodPut, reqURL, payload, nil)
	return err
}

// MergeChangeRequest merges or queues an MR via PUT /merge and reports immediate vs queued result.
func (a *Adapter) MergeChangeRequest(ctx context.Context, repo domain.RepoRef, number int, opts domain.MergeOptions) (domain.MergeResult, error) {
	if err := a.validateRepo(repo); err != nil {
		return domain.MergeResult{}, err
	}
	if number <= 0 {
		return domain.MergeResult{}, errors.New("merge request iid must be positive")
	}

	squash := opts.Method == "" || opts.Method == domain.MergeMethodSquash
	payload := struct {
		SHA                 string `json:"sha,omitempty"`
		Squash              bool   `json:"squash"`
		SquashCommitMessage string `json:"squash_commit_message,omitempty"`
		MergeCommitMessage  string `json:"merge_commit_message,omitempty"`
	}{
		SHA:    strings.TrimSpace(opts.ExpectedSHA),
		Squash: squash,
	}
	if title := strings.TrimSpace(opts.CommitTitle); title != "" {
		if squash {
			payload.SquashCommitMessage = title
		} else {
			payload.MergeCommitMessage = title
		}
	}

	reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/merge", number), nil)
	statusCode, rawBody, _, err := a.doRequest(ctx, http.MethodPut, reqURL, payload)
	if err != nil {
		return domain.MergeResult{}, err
	}

	var mr gitlabMergeRequest
	if len(bytes.TrimSpace(rawBody)) > 0 {
		if err := json.Unmarshal(rawBody, &mr); err != nil {
			return domain.MergeResult{}, fmt.Errorf("decode merge response: %w", err)
		}
	}

	if strings.EqualFold(strings.TrimSpace(mr.State), "merged") {
		mergeSHA := firstNonEmpty(mr.MergeCommitSHA, mr.SquashCommitSHA, mr.SHA)
		return domain.MergeResult{
			Merged:   true,
			MergeSHA: mergeSHA,
			MergedAt: mr.MergedAt,
		}, nil
	}
	if strings.EqualFold(strings.TrimSpace(mr.State), "closed") {
		return domain.MergeResult{}, fmt.Errorf("merge request %d is closed", number)
	}

	if mr.MergeWhenPipelineSucceeds || mr.AutoMergeEnabled || statusCode == http.StatusAccepted || statusCode == http.StatusOK {
		return domain.MergeResult{Queued: true}, nil
	}

	return domain.MergeResult{}, fmt.Errorf("unexpected merge state %q with status %d", mr.State, statusCode)
}

// RetargetBase updates an MR's target branch.
func (a *Adapter) RetargetBase(ctx context.Context, repo domain.RepoRef, number int, newBase string) error {
	if err := a.validateRepo(repo); err != nil {
		return err
	}
	if number <= 0 {
		return errors.New("merge request iid must be positive")
	}
	trimmedBase := strings.TrimSpace(newBase)
	if trimmedBase == "" {
		return errors.New("new base branch is required")
	}

	reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d", number), nil)
	payload := struct {
		TargetBranch string `json:"target_branch"`
	}{TargetBranch: trimmedBase}
	_, err := a.doJSON(ctx, http.MethodPut, reqURL, payload, nil)
	return err
}

func (a *Adapter) validateRepo(repo domain.RepoRef) error {
	if err := repo.Validate(); err != nil {
		return err
	}
	if repo.Forge != domain.ForgeGitLab {
		return fmt.Errorf("forge mismatch: expected %q, got %q", domain.ForgeGitLab, repo.Forge)
	}
	if !strings.EqualFold(strings.TrimSpace(repo.Host), a.host) {
		return fmt.Errorf("host mismatch: adapter configured for %q, got %q", a.host, repo.Host)
	}
	return nil
}

// projectURL formats the raw URL directly instead of assigning to url.URL.Path,
// avoiding Go's url.URL.String() re-escaping %2F into %252F.
func (a *Adapter) projectURL(repo domain.RepoRef, suffix string, query url.Values) string {
	raw := a.baseURL + "/projects/" + url.PathEscape(repo.FullName()) + suffix
	if len(query) > 0 {
		raw += "?" + query.Encode()
	}
	return raw
}

func (a *Adapter) latestMRPipelineID(ctx context.Context, repo domain.RepoRef, iid int) (int, error) {
	q := url.Values{}
	q.Set("per_page", "100")
	reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/pipelines", iid), q)

	var pipelines []gitlabPipelineRef
	if _, err := a.doJSON(ctx, http.MethodGet, reqURL, nil, &pipelines); err != nil {
		return 0, err
	}
	bestID := 0
	for _, p := range pipelines {
		if p.ID > bestID {
			bestID = p.ID
		}
	}
	return bestID, nil
}

func (a *Adapter) listPipelineChecks(ctx context.Context, repo domain.RepoRef, pipelineID int) ([]domain.PipelineCheck, error) {
	var checks []domain.PipelineCheck
	page := 1
	for {
		if page > maxPaginationPage {
			return nil, fmt.Errorf("pipeline jobs pagination exceeded %d pages", maxPaginationPage)
		}
		q := url.Values{}
		q.Set("per_page", "100")
		if page > 1 {
			q.Set("page", strconv.Itoa(page))
		}

		reqURL := a.projectURL(repo, fmt.Sprintf("/pipelines/%d/jobs", pipelineID), q)
		var jobs []gitlabJob
		hdr, err := a.doJSON(ctx, http.MethodGet, reqURL, nil, &jobs)
		if err != nil {
			return nil, err
		}

		for _, job := range jobs {
			checks = append(checks, domain.PipelineCheck{
				Name:       job.Name,
				Category:   ClassifyCheck(job.Name),
				Conclusion: MapJobStatus(job.Status),
				Required:   !job.AllowFailure,
				URL:        job.WebURL,
			})
		}

		nextPage, ok := parseNextPage(hdr, page)
		if !ok {
			break
		}
		page = nextPage
	}
	return checks, nil
}

func (a *Adapter) listDiscussionThreads(ctx context.Context, repo domain.RepoRef, iid int) ([]domain.ReviewThread, error) {
	var threads []domain.ReviewThread
	page := 1
	for {
		if page > maxPaginationPage {
			return nil, fmt.Errorf("discussions pagination exceeded %d pages", maxPaginationPage)
		}
		q := url.Values{}
		q.Set("per_page", "100")
		if page > 1 {
			q.Set("page", strconv.Itoa(page))
		}

		reqURL := a.projectURL(repo, fmt.Sprintf("/merge_requests/%d/discussions", iid), q)
		var discussions []gitlabDiscussion
		hdr, err := a.doJSON(ctx, http.MethodGet, reqURL, nil, &discussions)
		if err != nil {
			return nil, err
		}

		for _, d := range discussions {
			if th, ok := mapDiscussion(d); ok {
				threads = append(threads, th)
			}
		}

		nextPage, ok := parseNextPage(hdr, page)
		if !ok {
			break
		}
		page = nextPage
	}
	return threads, nil
}

func (a *Adapter) doJSON(ctx context.Context, method, rawURL string, reqBody, dst any) (http.Header, error) {
	_, raw, hdr, err := a.doRequest(ctx, method, rawURL, reqBody)
	if err != nil {
		return nil, err
	}
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return nil, fmt.Errorf("decode gitlab response: %w", err)
		}
	}
	return hdr, nil
}

func (a *Adapter) doRequest(ctx context.Context, method, rawURL string, reqBody any) (int, []byte, http.Header, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("encode request body: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, nil, a.sanitizeError(fmt.Errorf("create request: %w", err))
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("PRIVATE-TOKEN", a.token)
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, nil, a.sanitizeError(fmt.Errorf("gitlab %s request failed: %w", method, err))
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	raw, readErr := io.ReadAll(limited)
	if readErr != nil {
		return 0, nil, nil, a.sanitizeError(fmt.Errorf("read gitlab response: %w", readErr))
	}
	if len(raw) > maxResponseBytes {
		return 0, nil, nil, fmt.Errorf("gitlab response exceeded %d byte limit", maxResponseBytes)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		snippet := raw
		if len(snippet) > maxErrorBodyBytes {
			snippet = snippet[:maxErrorBodyBytes]
		}
		msg := strings.TrimSpace(string(snippet))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return resp.StatusCode, nil, resp.Header, a.sanitizeError(fmt.Errorf("gitlab %s %s returned status %d: %s", method, req.URL.Path, resp.StatusCode, msg))
	}

	return resp.StatusCode, raw, resp.Header, nil
}

func (a *Adapter) sanitizeError(err error) error {
	if err == nil || a.token == "" {
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, a.token) {
		return errors.New(strings.ReplaceAll(msg, a.token, "[REDACTED]"))
	}
	return err
}

func parseNextPage(hdr http.Header, currentPage int) (int, bool) {
	if hdr == nil {
		return 0, false
	}
	next := strings.TrimSpace(hdr.Get("X-Next-Page"))
	if next == "" {
		return 0, false
	}
	nextPage, err := strconv.Atoi(next)
	if err != nil || nextPage <= currentPage {
		return 0, false
	}
	return nextPage, true
}

func mapChangeRequest(mr gitlabMergeRequest) domain.ChangeRequest {
	var headSHA string
	if mr.DiffRefs != nil {
		headSHA = mr.DiffRefs.HeadSHA
	}
	var pipelineSHA string
	if mr.HeadPipeline != nil {
		pipelineSHA = mr.HeadPipeline.SHA
	}

	cr := domain.ChangeRequest{
		Number:       mr.IID,
		Title:        mr.Title,
		URL:          mr.WebURL,
		Author:       mr.Author.Username,
		BaseBranch:   mr.TargetBranch,
		HeadBranch:   mr.SourceBranch,
		HeadSHA:      firstNonEmpty(mr.SHA, headSHA, pipelineSHA),
		State:        mapCRState(mr.State),
		IsDraft:      mr.Draft || mr.WorkInProgress,
		Mergeability: mapMergeability(mr),
		MergedAt:     mr.MergedAt,
		UpdatedAt:    mr.UpdatedAt,
	}
	if strings.EqualFold(strings.TrimSpace(mr.DetailedMergeStatus), "requested_changes") {
		cr.ReviewDecision = domain.ReviewChangesRequested
	} else {
		cr.ReviewDecision = domain.ReviewNone
	}
	return cr
}

func mapCRState(state string) domain.CRState {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "merged":
		return domain.CRMerged
	case "closed":
		return domain.CRClosed
	default:
		return domain.CROpen
	}
}

func mapMergeability(mr gitlabMergeRequest) domain.Mergeability {
	status := strings.ToLower(strings.TrimSpace(mr.DetailedMergeStatus))
	if mr.HasConflicts || status == "conflict" {
		return domain.Conflicting
	}
	if status == "" {
		status = strings.ToLower(strings.TrimSpace(mr.MergeStatus))
	}
	switch status {
	case "checking", "unchecked", "cannot_be_merged_recheck":
		return domain.MergeabilityUnknown
	default:
		return domain.Mergeable
	}
}

func buildApprovalState(mrAuthor string, ap gitlabApprovals) domain.ApprovalState {
	author := strings.TrimSpace(mrAuthor)
	seen := make(map[string]bool, len(ap.ApprovedBy))
	var validApprovers []string
	blockedBySoD := false

	for _, entry := range ap.ApprovedBy {
		username := strings.TrimSpace(entry.Username)
		if entry.User != nil && strings.TrimSpace(entry.User.Username) != "" {
			username = strings.TrimSpace(entry.User.Username)
		}
		if username == "" {
			continue
		}
		if author != "" && strings.EqualFold(username, author) {
			blockedBySoD = true
			continue
		}
		key := strings.ToLower(username)
		if !seen[key] {
			seen[key] = true
			validApprovers = append(validApprovers, username)
		}
	}

	return domain.ApprovalState{
		RequiredCount: ap.ApprovalsRequired,
		ApprovedBy:    validApprovers,
		BlockedBySoD:  blockedBySoD,
	}
}

func mapReviewDecision(detailedStatus string, approved bool, approvals domain.ApprovalState) domain.ReviewDecision {
	if strings.EqualFold(strings.TrimSpace(detailedStatus), "requested_changes") {
		return domain.ReviewChangesRequested
	}
	if strings.EqualFold(strings.TrimSpace(detailedStatus), "not_approved") {
		return domain.ReviewRequired
	}
	if approved && !approvals.BlockedBySoD && len(approvals.ApprovedBy) >= approvals.RequiredCount {
		return domain.ReviewApproved
	}
	if approvals.RequiredCount > 0 || approvals.BlockedBySoD {
		return domain.ReviewRequired
	}
	return domain.ReviewNone
}

func mapDiscussion(d gitlabDiscussion) (domain.ReviewThread, bool) {
	var root *gitlabNote
	allResolved := true
	hasResolvable := false

	for i := range d.Notes {
		note := &d.Notes[i]
		if !note.Resolvable {
			continue
		}
		if !hasResolvable {
			root = note
			hasResolvable = true
		}
		if !note.Resolved {
			allResolved = false
		}
	}
	if !hasResolvable || root == nil {
		return domain.ReviewThread{}, false
	}

	th := domain.ReviewThread{
		ID:       d.ID,
		Author:   root.Author.Username,
		IsBot:    isBotAuthor(root.Author),
		Resolved: allResolved,
		Body:     root.Body,
	}
	if root.Position != nil {
		th.Path = firstNonEmpty(root.Position.NewPath, root.Position.OldPath)
		if root.Position.NewLine != nil && *root.Position.NewLine > 0 {
			th.Line = *root.Position.NewLine
		} else if root.Position.OldLine != nil && *root.Position.OldLine > 0 {
			th.Line = *root.Position.OldLine
		}
	}
	return th, true
}

func isBotAuthor(u gitlabUser) bool {
	if u.Bot {
		return true
	}
	username := strings.ToLower(strings.TrimSpace(u.Username))
	if strings.HasSuffix(username, "[bot]") {
		return true
	}
	return hasBotServicePrefix(username, "project_") || hasBotServicePrefix(username, "group_")
}

func hasBotServicePrefix(username, prefix string) bool {
	if !strings.HasPrefix(username, prefix) {
		return false
	}
	rest := strings.TrimPrefix(username, prefix)
	return strings.HasSuffix(rest, "_bot") || strings.Contains(rest, "_bot_")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type gitlabUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Bot      bool   `json:"bot"`
}

type gitlabPipelineRef struct {
	ID     int    `json:"id"`
	SHA    string `json:"sha"`
	Status string `json:"status"`
	WebURL string `json:"web_url"`
}

type gitlabDiffRefs struct {
	BaseSHA  string `json:"base_sha"`
	HeadSHA  string `json:"head_sha"`
	StartSHA string `json:"start_sha"`
}

type gitlabMergeRequest struct {
	IID                       int                `json:"iid"`
	Title                     string             `json:"title"`
	WebURL                    string             `json:"web_url"`
	State                     string             `json:"state"`
	Draft                     bool               `json:"draft"`
	WorkInProgress            bool               `json:"work_in_progress"`
	SourceBranch              string             `json:"source_branch"`
	TargetBranch              string             `json:"target_branch"`
	SHA                       string             `json:"sha"`
	MergeCommitSHA            string             `json:"merge_commit_sha"`
	SquashCommitSHA           string             `json:"squash_commit_sha"`
	Author                    gitlabUser         `json:"author"`
	HeadPipeline              *gitlabPipelineRef `json:"head_pipeline"`
	DiffRefs                  *gitlabDiffRefs    `json:"diff_refs"`
	HasConflicts              bool               `json:"has_conflicts"`
	DetailedMergeStatus       string             `json:"detailed_merge_status"`
	MergeStatus               string             `json:"merge_status"`
	MergeWhenPipelineSucceeds bool               `json:"merge_when_pipeline_succeeds"`
	AutoMergeEnabled          bool               `json:"auto_merge_enabled"`
	MergedAt                  *time.Time         `json:"merged_at"`
	UpdatedAt                 time.Time          `json:"updated_at"`
}

type gitlabApprovalUserEntry struct {
	User     *gitlabUser `json:"user"`
	Username string      `json:"username"`
}

type gitlabApprovals struct {
	ApprovalsRequired int                       `json:"approvals_required"`
	ApprovalsLeft     int                       `json:"approvals_left"`
	Approved          bool                      `json:"approved"`
	ApprovedBy        []gitlabApprovalUserEntry `json:"approved_by"`
}

type gitlabJob struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	Stage        string `json:"stage"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allow_failure"`
	WebURL       string `json:"web_url"`
}

type gitlabPosition struct {
	NewPath string `json:"new_path"`
	OldPath string `json:"old_path"`
	NewLine *int   `json:"new_line"`
	OldLine *int   `json:"old_line"`
}

type gitlabNote struct {
	ID         int             `json:"id"`
	Body       string          `json:"body"`
	Author     gitlabUser      `json:"author"`
	System     bool            `json:"system"`
	Resolvable bool            `json:"resolvable"`
	Resolved   bool            `json:"resolved"`
	Position   *gitlabPosition `json:"position"`
}

type gitlabDiscussion struct {
	ID    string       `json:"id"`
	Notes []gitlabNote `json:"notes"`
}
