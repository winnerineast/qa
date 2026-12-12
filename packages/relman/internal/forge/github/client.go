package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	maxResponseBytes  = 10 << 20
	maxPaginationPage = 100
	listConcurrency   = 4
)

var _ domain.ForgeAdapter = (*Adapter)(nil)

// Kind returns the forge identifier for GitHub / GHES.
func (a *Adapter) Kind() domain.ForgeKind {
	return domain.ForgeGitHub
}

// Host returns the normalized GitHub / GHES hostname bound to this adapter.
func (a *Adapter) Host() string {
	return a.host
}

// GetChangeRequest fetches a single pull request with checks, reviews, and review threads.
func (a *Adapter) GetChangeRequest(ctx context.Context, repo domain.RepoRef, number int) (domain.ChangeRequest, error) {
	owner, name, err := a.validateRepoAndNumber(repo, number)
	if err != nil {
		return domain.ChangeRequest{}, err
	}

	prPath := fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(name), number)
	var pr ghPullRequest
	if _, err := a.doREST(ctx, http.MethodGet, a.baseURL+prPath, nil, &pr); err != nil {
		return domain.ChangeRequest{}, err
	}

	var checks []domain.PipelineCheck
	if strings.TrimSpace(pr.Head.SHA) != "" {
		checkRuns, err := a.listCheckRuns(ctx, owner, name, pr.Head.SHA)
		if err != nil {
			return domain.ChangeRequest{}, err
		}
		checks = append(checks, checkRuns...)

		statuses, err := a.listCommitStatuses(ctx, owner, name, pr.Head.SHA)
		if err != nil {
			return domain.ChangeRequest{}, err
		}
		checks = append(checks, statuses...)
	}

	reviews, err := a.listReviews(ctx, owner, name, number)
	if err != nil {
		return domain.ChangeRequest{}, err
	}

	threads, err := a.listReviewThreads(ctx, owner, name, number)
	if err != nil {
		return domain.ChangeRequest{}, err
	}

	approvals, decision := evaluateReviews(pr.User.Login, reviews)
	if strings.EqualFold(strings.TrimSpace(pr.MergeableState), "blocked") &&
		decision != domain.ReviewChangesRequested &&
		!hasRequiredBlockingOrPendingCheck(checks) {
		decision = domain.ReviewRequired
	}

	return domain.ChangeRequest{
		Number:         pr.Number,
		Title:          pr.Title,
		URL:            pr.HTMLURL,
		Author:         pr.User.Login,
		BaseBranch:     pr.Base.Ref,
		HeadBranch:     pr.Head.Ref,
		HeadSHA:        pr.Head.SHA,
		State:          mapPRState(pr),
		IsDraft:        pr.Draft,
		Mergeability:   mapMergeability(pr),
		ReviewDecision: decision,
		Approvals:      approvals,
		Checks:         checks,
		Threads:        threads,
		MergedAt:       pr.MergedAt,
		UpdatedAt:      pr.UpdatedAt,
	}, nil
}

// ListOpenChangeRequests lists open pull requests, enriches each, and infers stack ParentNumber.
func (a *Adapter) ListOpenChangeRequests(ctx context.Context, repo domain.RepoRef) ([]domain.ChangeRequest, error) {
	owner, name, err := a.validateRepo(repo)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls?state=open&per_page=100", a.baseURL, url.PathEscape(owner), url.PathEscape(name))
	prs, err := fetchPaginated[ghPullRequest](ctx, a, endpoint)
	if err != nil {
		return nil, err
	}

	if len(prs) == 0 {
		return []domain.ChangeRequest{}, nil
	}

	results := make([]domain.ChangeRequest, len(prs))
	headToNumber := make(map[string]int, len(prs))
	for _, pr := range prs {
		if isSameRepoHead(pr) && pr.Head.Ref != "" {
			headToNumber[pr.Head.Ref] = pr.Number
		}
	}

	workerCount := min(listConcurrency, len(prs))
	jobs := make(chan int, len(prs))
	for i := range prs {
		jobs <- i
	}
	close(jobs)

	ctx, cancel := context.WithCancel(ctx)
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
				if ctx.Err() != nil {
					return
				}
				cr, fetchErr := a.GetChangeRequest(ctx, repo, prs[idx].Number)
				if fetchErr != nil {
					errOnce.Do(func() {
						firstErr = fetchErr
						cancel()
					})
					return
				}
				results[idx] = cr
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}

	for i := range results {
		if parentNum, ok := headToNumber[results[i].BaseBranch]; ok && parentNum != results[i].Number {
			p := parentNum
			results[i].ParentNumber = &p
		}
	}

	return results, nil
}

// PostComment posts an issue/PR conversation comment on the change request.
func (a *Adapter) PostComment(ctx context.Context, repo domain.RepoRef, number int, body string) error {
	owner, name, err := a.validateRepoAndNumber(repo, number)
	if err != nil {
		return err
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("comment body is required")
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", a.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	payload := struct {
		Body string `json:"body"`
	}{Body: body}
	_, err = a.doREST(ctx, http.MethodPost, endpoint, payload, nil)
	return err
}

// ReplyToThread posts a reply to an existing GraphQL pull request review thread.
func (a *Adapter) ReplyToThread(ctx context.Context, repo domain.RepoRef, number int, threadID string, body string) error {
	if _, _, err := a.validateRepoAndNumber(repo, number); err != nil {
		return err
	}
	if strings.TrimSpace(threadID) == "" {
		return errors.New("threadID is required")
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("reply body is required")
	}

	const mutation = `mutation($threadId: ID!, $body: String!) {
  addPullRequestReviewThreadReply(input: {pullRequestReviewThreadId: $threadId, body: $body}) {
    comment {
      id
    }
  }
}`
	vars := map[string]any{
		"threadId": threadID,
		"body":     body,
	}
	var resp struct {
		AddPullRequestReviewThreadReply *struct {
			Comment *struct {
				ID string `json:"id"`
			} `json:"comment"`
		} `json:"addPullRequestReviewThreadReply"`
	}
	return a.doGraphQL(ctx, mutation, vars, &resp)
}

// ResolveThread marks a GraphQL pull request review thread resolved.
func (a *Adapter) ResolveThread(ctx context.Context, repo domain.RepoRef, number int, threadID string) error {
	if _, _, err := a.validateRepoAndNumber(repo, number); err != nil {
		return err
	}
	if strings.TrimSpace(threadID) == "" {
		return errors.New("threadID is required")
	}

	const mutation = `mutation($threadId: ID!) {
  resolveReviewThread(input: {threadId: $threadId}) {
    thread {
      id
      isResolved
    }
  }
}`
	vars := map[string]any{
		"threadId": threadID,
	}
	var resp struct {
		ResolveReviewThread *struct {
			Thread *struct {
				ID         string `json:"id"`
				IsResolved bool   `json:"isResolved"`
			} `json:"thread"`
		} `json:"resolveReviewThread"`
	}
	if err := a.doGraphQL(ctx, mutation, vars, &resp); err != nil {
		return err
	}
	if resp.ResolveReviewThread != nil && resp.ResolveReviewThread.Thread != nil && !resp.ResolveReviewThread.Thread.IsResolved {
		return fmt.Errorf("thread %q was not marked resolved by GitHub", threadID)
	}
	return nil
}

// MergeChangeRequest merges a pull request using GitHub's REST merge endpoint.
func (a *Adapter) MergeChangeRequest(ctx context.Context, repo domain.RepoRef, number int, opts domain.MergeOptions) (domain.MergeResult, error) {
	owner, name, err := a.validateRepoAndNumber(repo, number)
	if err != nil {
		return domain.MergeResult{}, err
	}

	method := opts.Method
	if method == "" {
		method = domain.MergeMethodSquash
	}
	switch method {
	case domain.MergeMethodSquash, domain.MergeMethodMerge, domain.MergeMethodRebase:
	default:
		return domain.MergeResult{}, fmt.Errorf("unsupported merge method %q", method)
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/merge", a.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	payload := struct {
		MergeMethod string `json:"merge_method"`
		SHA         string `json:"sha,omitempty"`
		CommitTitle string `json:"commit_title,omitempty"`
	}{
		MergeMethod: string(method),
		SHA:         strings.TrimSpace(opts.ExpectedSHA),
		CommitTitle: strings.TrimSpace(opts.CommitTitle),
	}

	var out struct {
		SHA     string `json:"sha"`
		Merged  bool   `json:"merged"`
		Queued  bool   `json:"queued"`
		Message string `json:"message"`
	}
	status, err := a.doREST(ctx, http.MethodPut, endpoint, payload, &out)
	if err != nil {
		return domain.MergeResult{}, err
	}

	if status == http.StatusAccepted || (out.Queued && !out.Merged) {
		return domain.MergeResult{Queued: true}, nil
	}
	if !out.Merged {
		msg := strings.TrimSpace(out.Message)
		if msg == "" {
			msg = "pull request was not merged"
		}
		return domain.MergeResult{}, errors.New(a.sanitizeText(msg))
	}

	now := time.Now().UTC()
	return domain.MergeResult{
		Merged:   true,
		MergeSHA: out.SHA,
		MergedAt: &now,
	}, nil
}

// RetargetBase updates the base branch of an open pull request.
func (a *Adapter) RetargetBase(ctx context.Context, repo domain.RepoRef, number int, newBase string) error {
	owner, name, err := a.validateRepoAndNumber(repo, number)
	if err != nil {
		return err
	}
	trimmedBase := strings.TrimSpace(newBase)
	if trimmedBase == "" {
		return errors.New("newBase branch is required")
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", a.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	payload := struct {
		Base string `json:"base"`
	}{Base: trimmedBase}
	_, err = a.doREST(ctx, http.MethodPatch, endpoint, payload, nil)
	return err
}

func (a *Adapter) validateRepo(repo domain.RepoRef) (string, string, error) {
	if err := repo.Validate(); err != nil {
		return "", "", err
	}
	if repo.Forge != domain.ForgeGitHub {
		return "", "", fmt.Errorf("forge mismatch: adapter supports %q, got %q", domain.ForgeGitHub, repo.Forge)
	}
	if !strings.EqualFold(strings.TrimSpace(repo.Host), a.host) {
		return "", "", fmt.Errorf("host mismatch (IM8 SD-8): adapter bound to %q, got %q", a.host, repo.Host)
	}

	owner := strings.Trim(strings.TrimSpace(repo.Namespace), "/")
	name := strings.Trim(strings.TrimSpace(repo.Name), "/")
	if owner == "" || name == "" || strings.Contains(owner, "/") || strings.Contains(name, "/") || owner == ".." || name == ".." {
		return "", "", fmt.Errorf("invalid GitHub repository %q/%q", repo.Namespace, repo.Name)
	}
	return owner, name, nil
}

func (a *Adapter) validateRepoAndNumber(repo domain.RepoRef, number int) (string, string, error) {
	owner, name, err := a.validateRepo(repo)
	if err != nil {
		return "", "", err
	}
	if number <= 0 {
		return "", "", fmt.Errorf("change request number must be positive, got %d", number)
	}
	return owner, name, nil
}

func (a *Adapter) listCheckRuns(ctx context.Context, owner, name, sha string) ([]domain.PipelineCheck, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/commits/%s/check-runs?per_page=100", a.baseURL, url.PathEscape(owner), url.PathEscape(name), url.PathEscape(sha))
	seen := make(map[string]bool)
	var out []domain.PipelineCheck

	for page := 0; endpoint != ""; page++ {
		if page >= maxPaginationPage {
			return nil, fmt.Errorf("check-runs pagination exceeded %d pages", maxPaginationPage)
		}
		if seen[endpoint] {
			return nil, errors.New("detected pagination loop in check-runs response")
		}
		seen[endpoint] = true

		var resp ghCheckRunsResponse
		hdr, err := a.doRESTWithHeaders(ctx, http.MethodGet, endpoint, nil, &resp)
		if err != nil {
			return nil, err
		}
		for _, run := range resp.CheckRuns {
			checkURL := strings.TrimSpace(run.HTMLURL)
			if checkURL == "" {
				checkURL = strings.TrimSpace(run.DetailsURL)
			}
			cat := ClassifyCheck(run.Name)
			out = append(out, domain.PipelineCheck{
				Name:       run.Name,
				Category:   cat,
				Conclusion: NormalizeCheckConclusion(run.Status, run.Conclusion),
				Required:   cat != domain.CategoryReviewAutomation,
				URL:        checkURL,
			})
		}

		next, err := a.nextPageURL(hdr.Get("Link"), endpoint)
		if err != nil {
			return nil, err
		}
		endpoint = next
	}
	return out, nil
}

func (a *Adapter) listCommitStatuses(ctx context.Context, owner, name, sha string) ([]domain.PipelineCheck, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/commits/%s/status", a.baseURL, url.PathEscape(owner), url.PathEscape(name), url.PathEscape(sha))
	var resp ghCombinedStatus
	if _, err := a.doREST(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Statuses) == 0 {
		return nil, nil
	}
	out := make([]domain.PipelineCheck, 0, len(resp.Statuses))
	for _, st := range resp.Statuses {
		cat := ClassifyCheck(st.Context)
		out = append(out, domain.PipelineCheck{
			Name:       st.Context,
			Category:   cat,
			Conclusion: NormalizeCheckConclusion("", st.State),
			Required:   cat != domain.CategoryReviewAutomation,
			URL:        strings.TrimSpace(st.TargetURL),
		})
	}
	return out, nil
}

func (a *Adapter) listReviews(ctx context.Context, owner, name string, number int) ([]ghReview, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews?per_page=100", a.baseURL, url.PathEscape(owner), url.PathEscape(name), number)
	return fetchPaginated[ghReview](ctx, a, endpoint)
}

func (a *Adapter) listReviewThreads(ctx context.Context, owner, name string, number int) ([]domain.ReviewThread, error) {
	const query = `query($owner: String!, $repo: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $after) {
        pageInfo {
          hasNextPage
          endCursor
        }
        nodes {
          id
          isResolved
          comments(first: 10) {
            nodes {
              author {
                __typename
                login
              }
              body
              path
              line
              originalLine
            }
          }
        }
      }
    }
  }
}`

	var out []domain.ReviewThread
	var cursor *string
	seenCursors := make(map[string]bool)

	for page := 0; page < maxPaginationPage; page++ {
		vars := map[string]any{
			"owner":  owner,
			"repo":   name,
			"number": number,
			"after":  cursor,
		}
		var data struct {
			Repository *struct {
				PullRequest *struct {
					ReviewThreads struct {
						PageInfo struct {
							HasNextPage bool   `json:"hasNextPage"`
							EndCursor   string `json:"endCursor"`
						} `json:"pageInfo"`
						Nodes []ghGraphQLThread `json:"nodes"`
					} `json:"reviewThreads"`
				} `json:"pullRequest"`
			} `json:"repository"`
		}
		if err := a.doGraphQL(ctx, query, vars, &data); err != nil {
			return nil, err
		}
		if data.Repository == nil || data.Repository.PullRequest == nil {
			return nil, fmt.Errorf("pull request %s/%s#%d not found in GraphQL response", owner, name, number)
		}

		rt := data.Repository.PullRequest.ReviewThreads
		for _, node := range rt.Nodes {
			thread := domain.ReviewThread{
				ID:       node.ID,
				Resolved: node.IsResolved,
			}
			if len(node.Comments.Nodes) > 0 {
				c := node.Comments.Nodes[0]
				thread.Body = c.Body
				thread.Path = c.Path
				if c.Line != nil && *c.Line > 0 {
					thread.Line = *c.Line
				} else if c.OriginalLine != nil && *c.OriginalLine > 0 {
					thread.Line = *c.OriginalLine
				}
				if c.Author != nil {
					thread.Author = c.Author.Login
					thread.IsBot = strings.EqualFold(c.Author.TypeName, "Bot") ||
						strings.HasSuffix(strings.ToLower(c.Author.Login), "[bot]")
				}
			}
			out = append(out, thread)
		}

		if !rt.PageInfo.HasNextPage || rt.PageInfo.EndCursor == "" {
			break
		}
		if seenCursors[rt.PageInfo.EndCursor] {
			return nil, errors.New("detected pagination loop in GraphQL reviewThreads response")
		}
		seenCursors[rt.PageInfo.EndCursor] = true
		next := rt.PageInfo.EndCursor
		cursor = &next
	}

	return out, nil
}

func fetchPaginated[T any](ctx context.Context, a *Adapter, endpoint string) ([]T, error) {
	seen := make(map[string]bool)
	var all []T

	for page := 0; endpoint != ""; page++ {
		if page >= maxPaginationPage {
			return nil, fmt.Errorf("pagination exceeded %d pages", maxPaginationPage)
		}
		if seen[endpoint] {
			return nil, errors.New("detected pagination loop in GitHub Link header")
		}
		seen[endpoint] = true

		var items []T
		hdr, err := a.doRESTWithHeaders(ctx, http.MethodGet, endpoint, nil, &items)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)

		next, err := a.nextPageURL(hdr.Get("Link"), endpoint)
		if err != nil {
			return nil, err
		}
		endpoint = next
	}

	return all, nil
}

func (a *Adapter) nextPageURL(linkHeader, currentEndpoint string) (string, error) {
	if strings.TrimSpace(linkHeader) == "" {
		return "", nil
	}

	rawNext := extractRelNext(linkHeader)
	if rawNext == "" {
		return "", nil
	}

	curURL, err := url.Parse(currentEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse current endpoint: %w", err)
	}
	baseURL, err := url.Parse(a.baseURL)
	if err != nil {
		return "", fmt.Errorf("parse base URL: %w", err)
	}
	nextURL, err := curURL.Parse(rawNext)
	if err != nil {
		return "", fmt.Errorf("parse pagination next URL: %w", err)
	}
	if !strings.EqualFold(nextURL.Scheme, baseURL.Scheme) || !strings.EqualFold(nextURL.Host, baseURL.Host) {
		return "", fmt.Errorf("refusing cross-origin pagination target host %q", nextURL.Host)
	}
	return nextURL.String(), nil
}

func extractRelNext(linkHeader string) string {
	rest := linkHeader
	for len(rest) > 0 {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			break
		}
		end := strings.IndexByte(rest[start+1:], '>')
		if end < 0 {
			break
		}
		target := strings.TrimSpace(rest[start+1 : start+1+end])
		after := rest[start+1+end+1:]

		nextSeg := strings.IndexByte(after, '<')
		params := after
		if nextSeg >= 0 {
			params = after[:nextSeg]
			rest = after[nextSeg:]
		} else {
			rest = ""
		}

		for _, part := range strings.Split(params, ";") {
			key, rawVal, ok := strings.Cut(part, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "rel") {
				continue
			}
			val := strings.Trim(strings.TrimSpace(rawVal), `"'`)
			for _, relToken := range strings.Fields(val) {
				if strings.EqualFold(relToken, "next") {
					return target
				}
			}
		}
	}
	return ""
}

func (a *Adapter) doREST(ctx context.Context, method, endpoint string, reqBody any, out any) (int, error) {
	hdr, status, err := a.doHTTP(ctx, method, endpoint, reqBody, out)
	_ = hdr
	return status, err
}

func (a *Adapter) doRESTWithHeaders(ctx context.Context, method, endpoint string, reqBody any, out any) (http.Header, error) {
	hdr, _, err := a.doHTTP(ctx, method, endpoint, reqBody, out)
	return hdr, err
}

func (a *Adapter) doGraphQL(ctx context.Context, query string, variables map[string]any, dataOut any) error {
	payload := struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables,omitempty"`
	}{
		Query:     query,
		Variables: variables,
	}

	var raw struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if _, _, err := a.doHTTP(ctx, http.MethodPost, a.graphQLURL, payload, &raw); err != nil {
		return err
	}

	if len(raw.Errors) > 0 {
		msgs := make([]string, 0, len(raw.Errors))
		for _, e := range raw.Errors {
			if m := strings.TrimSpace(e.Message); m != "" {
				msgs = append(msgs, a.sanitizeText(m))
			}
		}
		if len(msgs) == 0 {
			return errors.New("github GraphQL request failed with unspecified error")
		}
		return fmt.Errorf("github GraphQL error: %s", strings.Join(msgs, "; "))
	}

	if dataOut != nil && len(raw.Data) > 0 && string(bytes.TrimSpace(raw.Data)) != "null" {
		if err := json.Unmarshal(raw.Data, dataOut); err != nil {
			return fmt.Errorf("decode github GraphQL data: %w", err)
		}
	}
	return nil
}

func (a *Adapter) doHTTP(ctx context.Context, method, endpoint string, reqBody any, out any) (http.Header, int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return nil, 0, fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("construct %s request: %w", method, err)
	}

	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "ReleaseManager/0.1")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("github %s %s: %s", method, safeURLPath(endpoint), a.sanitizeText(err.Error()))
	}
	defer resp.Body.Close()

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return resp.Header, resp.StatusCode, fmt.Errorf("read github response from %s: %s", safeURLPath(endpoint), a.sanitizeText(readErr.Error()))
	}
	if len(bodyBytes) > maxResponseBytes {
		return resp.Header, resp.StatusCode, fmt.Errorf("github response from %s exceeded %d byte limit", safeURLPath(endpoint), maxResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.Header, resp.StatusCode, a.formatAPIError(method, endpoint, resp.StatusCode, bodyBytes)
	}

	if out != nil && len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, out); err != nil {
			return resp.Header, resp.StatusCode, fmt.Errorf("decode github response from %s: %w", safeURLPath(endpoint), err)
		}
	}
	return resp.Header, resp.StatusCode, nil
}

func (a *Adapter) formatAPIError(method, endpoint string, status int, body []byte) error {
	var apiErr struct {
		Message string `json:"message"`
	}
	detail := ""
	if err := json.Unmarshal(body, &apiErr); err == nil && strings.TrimSpace(apiErr.Message) != "" {
		detail = strings.TrimSpace(apiErr.Message)
	} else {
		detail = strings.TrimSpace(string(body))
	}
	if len(detail) > 256 {
		detail = detail[:256] + "..."
	}
	detail = a.sanitizeText(detail)

	authHint := ""
	if a.token == "" && (status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound) {
		authHint = " (no auth token configured)"
	}
	if detail != "" {
		return fmt.Errorf("github %s %s returned status %d%s: %s", method, safeURLPath(endpoint), status, authHint, detail)
	}
	return fmt.Errorf("github %s %s returned status %d%s", method, safeURLPath(endpoint), status, authHint)
}

func (a *Adapter) sanitizeText(s string) string {
	if a.token != "" {
		s = strings.ReplaceAll(s, a.token, "[REDACTED]")
	}
	return s
}

func safeURLPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "<endpoint>"
	}
	return u.Path
}

func hasRequiredBlockingOrPendingCheck(checks []domain.PipelineCheck) bool {
	for _, chk := range checks {
		switch chk.Conclusion {
		case domain.CheckFailure, domain.CheckCancelled:
			if chk.Required {
				return true
			}
		case domain.CheckPending:
			if chk.Required || chk.Category == domain.CategoryReviewAutomation {
				return true
			}
		}
	}
	return false
}

func mapPRState(pr ghPullRequest) domain.CRState {
	if pr.Merged || pr.MergedAt != nil {
		return domain.CRMerged
	}
	if strings.EqualFold(pr.State, "closed") {
		return domain.CRClosed
	}
	return domain.CROpen
}

func mapMergeability(pr ghPullRequest) domain.Mergeability {
	if (pr.Mergeable != nil && !*pr.Mergeable) || strings.EqualFold(pr.MergeableState, "dirty") {
		return domain.Conflicting
	}
	if pr.Mergeable != nil && *pr.Mergeable {
		return domain.Mergeable
	}
	return domain.MergeabilityUnknown
}

func isSameRepoHead(pr ghPullRequest) bool {
	if pr.Head.Repo == nil || pr.Base.Repo == nil {
		return true
	}
	if pr.Head.Repo.FullName == "" || pr.Base.Repo.FullName == "" {
		return true
	}
	return strings.EqualFold(pr.Head.Repo.FullName, pr.Base.Repo.FullName)
}

func evaluateReviews(prAuthor string, reviews []ghReview) (domain.ApprovalState, domain.ReviewDecision) {
	type reviewerEntry struct {
		login string
		state string
	}

	latestByUser := make(map[string]reviewerEntry)
	for _, r := range reviews {
		login := strings.TrimSpace(r.User.Login)
		if login == "" {
			continue
		}
		state := strings.ToUpper(strings.TrimSpace(r.State))
		switch state {
		case "APPROVED", "CHANGES_REQUESTED", "DISMISSED":
			latestByUser[strings.ToLower(login)] = reviewerEntry{
				login: login,
				state: state,
			}
		}
	}

	var state domain.ApprovalState
	var hasChangesRequested bool

	for _, entry := range latestByUser {
		isAuthor := prAuthor != "" && strings.EqualFold(entry.login, prAuthor)
		switch entry.state {
		case "CHANGES_REQUESTED":
			hasChangesRequested = true
		case "APPROVED":
			if isAuthor {
				state.BlockedBySoD = true
			} else {
				state.ApprovedBy = append(state.ApprovedBy, entry.login)
			}
		}
	}
	slices.Sort(state.ApprovedBy)

	var decision domain.ReviewDecision
	switch {
	case hasChangesRequested:
		decision = domain.ReviewChangesRequested
	case !state.BlockedBySoD && len(state.ApprovedBy) > 0 && len(state.ApprovedBy) >= state.RequiredCount:
		decision = domain.ReviewApproved
	case state.RequiredCount > 0 || state.BlockedBySoD:
		decision = domain.ReviewRequired
	default:
		decision = domain.ReviewNone
	}

	return state, decision
}

type ghUser struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

type ghRepoInfo struct {
	FullName string `json:"full_name"`
}

type ghBranch struct {
	Ref  string      `json:"ref"`
	SHA  string      `json:"sha"`
	Repo *ghRepoInfo `json:"repo"`
}

type ghPullRequest struct {
	Number         int        `json:"number"`
	Title          string     `json:"title"`
	HTMLURL        string     `json:"html_url"`
	State          string     `json:"state"`
	Draft          bool       `json:"draft"`
	Merged         bool       `json:"merged"`
	MergedAt       *time.Time `json:"merged_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	Mergeable      *bool      `json:"mergeable"`
	MergeableState string     `json:"mergeable_state"`
	User           ghUser     `json:"user"`
	Head           ghBranch   `json:"head"`
	Base           ghBranch   `json:"base"`
}

type ghCheckRunsResponse struct {
	TotalCount int          `json:"total_count"`
	CheckRuns  []ghCheckRun `json:"check_runs"`
}

type ghCheckRun struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	HTMLURL    string `json:"html_url"`
	DetailsURL string `json:"details_url"`
}

type ghCombinedStatus struct {
	State    string           `json:"state"`
	Statuses []ghCommitStatus `json:"statuses"`
}

type ghCommitStatus struct {
	Context     string `json:"context"`
	State       string `json:"state"`
	Description string `json:"description"`
	TargetURL   string `json:"target_url"`
}

type ghReview struct {
	ID          int64     `json:"id"`
	User        ghUser    `json:"user"`
	State       string    `json:"state"`
	SubmittedAt time.Time `json:"submitted_at"`
}

type ghGraphQLThread struct {
	ID         string `json:"id"`
	IsResolved bool   `json:"isResolved"`
	Comments   struct {
		Nodes []ghGraphQLComment `json:"nodes"`
	} `json:"comments"`
}

type ghGraphQLComment struct {
	Author       *ghGraphQLAuthor `json:"author"`
	Body         string           `json:"body"`
	Path         string           `json:"path"`
	Line         *int             `json:"line"`
	OriginalLine *int             `json:"originalLine"`
}

type ghGraphQLAuthor struct {
	TypeName string `json:"__typename"`
	Login    string `json:"login"`
}
