package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	defaultDecisionLimit = 20
	maxDecisionLimit     = 100
)

func (s *Server) registerTools() {
	boolPtr := func(b bool) *bool { return &b }

	s.tools = []toolEntry{
		{
			def: ToolDefinition{
				Name:        "relman_status",
				Description: "Return current global Andon state, stored and effective trust mode, ProdPolicyLock state, and recent decision count.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"targetBranch": map[string]any{
							"type":        "string",
							"description": "Optional target branch used to evaluate effective trust mode under ProdPolicyLock.",
						},
						"env": map[string]any{
							"type":        "string",
							"enum":        []string{"dev", "sit", "uat", "staging", "prod"},
							"description": "Optional environment tier override.",
						},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "ReleaseManager Status",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleStatus,
		},
		{
			def: ToolDefinition{
				Name:        "relman_evaluate_cr",
				Description: "Fetch a single change request, match its verification verdict, and return a compact policy evaluation decision.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo", "number"},
					"properties": mergeSchemas(
						map[string]any{
							"repo": repoSchema(),
							"number": map[string]any{
								"type":        "integer",
								"minimum":     1,
								"description": "Pull request or merge request number.",
							},
						},
						policyOverrideProperties(),
					),
				},
				Annotations: &ToolAnnotations{
					Title:        "Evaluate Change Request",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleEvaluateCR,
		},
		{
			def: ToolDefinition{
				Name:        "relman_evaluate_stack",
				Description: "Evaluate a stack of change requests against policy gates, Andon state, and verification verdicts.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo"},
					"properties": mergeSchemas(
						map[string]any{
							"repo": repoSchema(),
							"numbers": map[string]any{
								"type":        "array",
								"items":       map[string]any{"type": "integer", "minimum": 1},
								"description": "Optional CR numbers in stack order; defaults to all open CRs in the repository.",
							},
						},
						policyOverrideProperties(),
					),
				},
				Annotations: &ToolAnnotations{
					Title:        "Evaluate Change Request Stack",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleEvaluateStack,
		},
		{
			def: ToolDefinition{
				Name:        "relman_record_verdict",
				Description: "Validate and store an independent verification verdict, enforcing Segregation of Duties.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo", "crNumber", "headSha", "patchId", "level", "verifierActor", "authorActor", "summary"},
					"properties": map[string]any{
						"repo": repoSchema(),
						"crNumber": map[string]any{
							"type":    "integer",
							"minimum": 1,
						},
						"headSha": map[string]any{
							"type": "string",
						},
						"patchId": map[string]any{
							"type": "string",
						},
						"level": map[string]any{
							"type": "string",
							"enum": []string{
								string(domain.VerifyLiveUI),
								string(domain.VerifyUnitTest),
								string(domain.VerifyBenchmarkVetted),
								string(domain.VerifyOobee),
								string(domain.VerifyFormalChecked),
								string(domain.VerifyTypeCheckOnly),
								string(domain.VerifyBlocked),
								string(domain.VerifyFailed),
							},
						},
						"verifierActor": map[string]any{
							"type": "string",
						},
						"verifierModel": map[string]any{
							"type": "string",
						},
						"authorActor": map[string]any{
							"type": "string",
						},
						"summary": map[string]any{
							"type": "string",
						},
						"evidencePaths": map[string]any{
							"type":  "array",
							"items": map[string]any{"type": "string"},
						},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Record Verification Verdict",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleRecordVerdict,
		},
		{
			def: ToolDefinition{
				Name:        "relman_andon_raise",
				Description: "Raise the global Andon stop-the-line block and record the audit decision.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"reason", "raisedBy"},
					"properties": map[string]any{
						"reason":   map[string]any{"type": "string"},
						"raisedBy": map[string]any{"type": "string"},
						"agentId":  map[string]any{"type": "string"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Raise Global Andon Cord",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleAndonRaise,
		},
		{
			def: ToolDefinition{
				Name:        "relman_andon_clear",
				Description: "Clear the global Andon block and record the audit decision.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"actor"},
					"properties": map[string]any{
						"actor":  map[string]any{"type": "string"},
						"reason": map[string]any{"type": "string"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Clear Global Andon Cord",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleAndonClear,
		},
		{
			def: ToolDefinition{
				Name:        "relman_set_trust_mode",
				Description: "Update the stored trust mode and report effective autonomy under ProdPolicyLock.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"mode", "actor", "reason"},
					"properties": map[string]any{
						"mode": map[string]any{
							"type": "string",
							"enum": []string{string(domain.TrustManual), string(domain.TrustSupervised), string(domain.TrustAuto)},
						},
						"actor":        map[string]any{"type": "string"},
						"reason":       map[string]any{"type": "string"},
						"targetBranch": map[string]any{"type": "string"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Set Trust Mode",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleSetTrustMode,
		},
		{
			def: ToolDefinition{
				Name:        "relman_record_countersign",
				Description: "Validate and record an anti-gate-loosening countersignature, enforcing Segregation of Duties.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo", "crNumber", "gateName", "justification", "verifierProof", "requestedBy", "countersignedBy"},
					"properties": map[string]any{
						"repo": repoSchema(),
						"crNumber": map[string]any{
							"type":    "integer",
							"minimum": 1,
						},
						"gateName":        map[string]any{"type": "string"},
						"justification":   map[string]any{"type": "string"},
						"verifierProof":   map[string]any{"type": "string"},
						"requestedBy":     map[string]any{"type": "string"},
						"countersignedBy": map[string]any{"type": "string"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Record Gate Countersign",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleRecordCountersign,
		},
		{
			def: ToolDefinition{
				Name:        "relman_list_decisions",
				Description: "List recent append-only audit decision rows (default 20, capped at 100).",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"limit": map[string]any{
							"type":        "integer",
							"minimum":     1,
							"maximum":     maxDecisionLimit,
							"description": "Maximum number of decision rows to return (default 20, max 100).",
						},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "List Audit Decisions",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleListDecisions,
		},
	}
	s.tools = append(s.tools, s.v2Tools()...)
	s.tools = append(s.tools, s.formalReviewTools()...)
	s.tools = append(s.tools, s.evolveTools()...)

	s.toolIndex = make(map[string]toolEntry, len(s.tools))
	for _, entry := range s.tools {
		s.toolIndex[entry.def.Name] = entry
	}
}

func repoSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"forge", "host", "namespace", "name"},
		"properties": map[string]any{
			"forge":     map[string]any{"type": "string", "enum": []string{string(domain.ForgeGitHub), string(domain.ForgeGitLab)}},
			"host":      map[string]any{"type": "string"},
			"namespace": map[string]any{"type": "string"},
			"name":      map[string]any{"type": "string"},
		},
	}
}

func policyOverrideProperties() map[string]any {
	return map[string]any{
		"env": map[string]any{
			"type": "string",
			"enum": []string{"dev", "sit", "uat", "staging", "prod"},
		},
		"requiredCfLevel": map[string]any{
			"type":    "integer",
			"minimum": 0,
			"maximum": 4,
		},
		"allowDraft": map[string]any{
			"type": "boolean",
		},
		"requireIndependentVerifier": map[string]any{
			"type": "boolean",
		},
	}
}

func mergeSchemas(parts ...map[string]any) map[string]any {
	out := make(map[string]any)
	for _, part := range parts {
		for k, v := range part {
			out[k] = v
		}
	}
	return out
}

func decodeArgs(raw json.RawMessage, dst any) error {
	if !hasJSONBody(raw) {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (s *Server) requireStore() (domain.Store, error) {
	if s.deps.Store == nil {
		return nil, errors.New("store dependency is not configured")
	}
	return s.deps.Store, nil
}

func (s *Server) requireForge(repo domain.RepoRef) (domain.ForgeAdapter, error) {
	if err := repo.Validate(); err != nil {
		return nil, err
	}
	if s.deps.ResolveForge == nil {
		return nil, errors.New("forge resolver is not configured")
	}
	adapter, err := s.deps.ResolveForge(repo)
	if err != nil {
		return nil, err
	}
	if adapter == nil {
		return nil, fmt.Errorf("no forge adapter resolved for %s/%s", repo.Forge, repo.FullName())
	}
	return adapter, nil
}

func (s *Server) requirePolicy() (PolicyEvaluator, error) {
	if s.deps.Policy == nil {
		return nil, errors.New("policy evaluator is not configured")
	}
	return s.deps.Policy, nil
}

func (s *Server) effectiveStoredTrustMode(ctx context.Context, store domain.Store) (domain.TrustMode, error) {
	mode, err := store.GetTrustMode(ctx)
	if err != nil {
		return "", err
	}
	if mode.Valid() {
		return mode, nil
	}
	if s.deps.DefaultPolicy.Mode.Valid() {
		return s.deps.DefaultPolicy.Mode, nil
	}
	return domain.TrustSupervised, nil
}

type policyOverrides struct {
	Env                        *domain.EnvTier `json:"env"`
	RequiredCFLevel            *domain.CFLevel `json:"requiredCfLevel"`
	AllowDraft                 *bool           `json:"allowDraft"`
	RequireIndependentVerifier *bool           `json:"requireIndependentVerifier"`
}

func (s *Server) buildPolicyConfig(ctx context.Context, store domain.Store, ov policyOverrides) (domain.PolicyConfig, error) {
	cfg := s.deps.DefaultPolicy
	mode, err := s.effectiveStoredTrustMode(ctx, store)
	if err != nil {
		return domain.PolicyConfig{}, err
	}
	cfg.Mode = mode

	if ov.Env != nil {
		if !ov.Env.Valid() {
			return domain.PolicyConfig{}, fmt.Errorf("invalid env %q", *ov.Env)
		}
		if s.deps.DefaultPolicy.ProdPolicyLock && s.deps.DefaultPolicy.Env == domain.EnvProd && *ov.Env != domain.EnvProd {
			return domain.PolicyConfig{}, errors.New("cannot downgrade prod env under ProdPolicyLock")
		}
		cfg.Env = *ov.Env
	}
	if ov.RequiredCFLevel != nil {
		if !ov.RequiredCFLevel.Valid() {
			return domain.PolicyConfig{}, fmt.Errorf("invalid requiredCfLevel %d", *ov.RequiredCFLevel)
		}
		if *ov.RequiredCFLevel < s.deps.DefaultPolicy.RequiredCFLevel {
			return domain.PolicyConfig{}, fmt.Errorf("cannot lower requiredCfLevel below server minimum %d", s.deps.DefaultPolicy.RequiredCFLevel)
		}
		cfg.RequiredCFLevel = *ov.RequiredCFLevel
	}
	if ov.AllowDraft != nil {
		if *ov.AllowDraft && cfg.ProdPolicyLock && cfg.Env == domain.EnvProd {
			return domain.PolicyConfig{}, errors.New("cannot allow draft CRs in prod under ProdPolicyLock")
		}
		cfg.AllowDraft = *ov.AllowDraft
	} else if cfg.ProdPolicyLock && cfg.Env == domain.EnvProd {
		cfg.AllowDraft = false
	}
	if ov.RequireIndependentVerifier != nil {
		if !*ov.RequireIndependentVerifier && s.deps.DefaultPolicy.RequireIndependentVerifier {
			return domain.PolicyConfig{}, errors.New("cannot disable requireIndependentVerifier when enforced by server policy")
		}
		cfg.RequireIndependentVerifier = *ov.RequireIndependentVerifier
	}
	return cfg, nil
}

func (s *Server) resolveVerdictForCR(ctx context.Context, store domain.Store, repo domain.RepoRef, cr domain.ChangeRequest) (*domain.VerificationVerdict, error) {
	latest, err := store.LatestVerdict(ctx, repo, cr.Number)
	if err != nil {
		return nil, err
	}
	if verdictMatchesCR(latest, cr) {
		return latest, nil
	}
	if cr.PatchID != "" {
		byPatch, err := store.VerdictByPatchID(ctx, repo, cr.PatchID)
		if err != nil {
			return nil, err
		}
		if byPatch != nil && (byPatch.CRNumber == 0 || byPatch.CRNumber == cr.Number) && verdictMatchesCR(byPatch, cr) {
			return byPatch, nil
		}
	}
	return nil, nil
}

func verdictMatchesCR(v *domain.VerificationVerdict, cr domain.ChangeRequest) bool {
	if v == nil {
		return false
	}
	if crAuthor := strings.TrimSpace(cr.Author); crAuthor != "" && strings.EqualFold(strings.TrimSpace(v.VerifierActor), crAuthor) {
		return false
	}
	if cr.PatchID != "" && v.PatchID != "" && strings.EqualFold(strings.TrimSpace(v.PatchID), strings.TrimSpace(cr.PatchID)) {
		return true
	}
	if cr.HeadSHA != "" && v.HeadSHA != "" && strings.EqualFold(strings.TrimSpace(v.HeadSHA), strings.TrimSpace(cr.HeadSHA)) {
		return true
	}
	return false
}

type CheckSummary struct {
	Total     int `json:"total"`
	Success   int `json:"success"`
	Failure   int `json:"failure"`
	Pending   int `json:"pending"`
	Cancelled int `json:"cancelled"`
	Skipped   int `json:"skipped"`
	Neutral   int `json:"neutral"`
}

func summarizeChecks(checks []domain.PipelineCheck) CheckSummary {
	summary := CheckSummary{Total: len(checks)}
	for _, chk := range checks {
		switch chk.Conclusion {
		case domain.CheckSuccess:
			summary.Success++
		case domain.CheckFailure:
			summary.Failure++
		case domain.CheckPending:
			summary.Pending++
		case domain.CheckCancelled:
			summary.Cancelled++
		case domain.CheckSkipped:
			summary.Skipped++
		case domain.CheckNeutral:
			summary.Neutral++
		}
	}
	return summary
}

func countUnresolvedThreads(threads []domain.ReviewThread) int {
	count := 0
	for _, th := range threads {
		if !th.Resolved {
			count++
		}
	}
	return count
}

func (s *Server) dashboardURL(fragment string) string {
	if s.deps.DashboardBaseURL == "" {
		return ""
	}
	if fragment == "" {
		return s.deps.DashboardBaseURL + "/"
	}
	return s.deps.DashboardBaseURL + "/#" + fragment
}

func (s *Server) dashboardRepoURL(repo domain.RepoRef) string {
	if s.deps.DashboardBaseURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/?forge=%s&repo=%s",
		s.deps.DashboardBaseURL,
		url.QueryEscape(string(repo.Forge)),
		url.QueryEscape(repo.FullName()),
	)
}

func (s *Server) dashboardCRURL(repo domain.RepoRef, crNumber int, fragment string) string {
	if s.deps.DashboardBaseURL == "" {
		return ""
	}
	base := fmt.Sprintf("%s/?forge=%s&repo=%s&cr=%s",
		s.deps.DashboardBaseURL,
		url.QueryEscape(string(repo.Forge)),
		url.QueryEscape(repo.FullName()),
		strconv.Itoa(crNumber),
	)
	if fragment != "" {
		return base + "#" + fragment
	}
	return base
}

type statusInput struct {
	TargetBranch string         `json:"targetBranch"`
	Env          domain.EnvTier `json:"env"`
}

type statusOutput struct {
	Andon               domain.AndonState `json:"andon"`
	TrustMode           domain.TrustMode  `json:"trustMode"`
	EffectiveTrust      domain.TrustMode  `json:"effectiveTrust"`
	TargetBranch        string            `json:"targetBranch,omitempty"`
	Env                 domain.EnvTier    `json:"env,omitempty"`
	ProdPolicyLock      bool              `json:"prodPolicyLock"`
	RecentDecisionCount int               `json:"recentDecisionCount"`
	DashboardURL        string            `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleStatus(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in statusInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.Env != "" && !in.Env.Valid() {
		return nil, fmt.Errorf("invalid env %q", in.Env)
	}

	andon, err := store.GetAndon(ctx)
	if err != nil {
		return nil, err
	}
	mode, err := s.effectiveStoredTrustMode(ctx, store)
	if err != nil {
		return nil, err
	}
	cfg := s.deps.DefaultPolicy
	cfg.Mode = mode
	if in.Env != "" {
		if s.deps.DefaultPolicy.ProdPolicyLock && s.deps.DefaultPolicy.Env == domain.EnvProd && in.Env != domain.EnvProd {
			return nil, errors.New("cannot downgrade prod env under ProdPolicyLock")
		}
		cfg.Env = in.Env
	}
	effective := cfg.EffectiveTrustMode(in.TargetBranch)

	decisions, err := store.ListDecisions(ctx, maxDecisionLimit)
	if err != nil {
		return nil, err
	}

	return statusOutput{
		Andon:               andon,
		TrustMode:           mode,
		EffectiveTrust:      effective,
		TargetBranch:        strings.TrimSpace(in.TargetBranch),
		Env:                 cfg.Env,
		ProdPolicyLock:      cfg.ProdPolicyLock,
		RecentDecisionCount: len(decisions),
		DashboardURL:        s.dashboardURL(""),
	}, nil
}

type evaluateCRInput struct {
	Repo   domain.RepoRef `json:"repo"`
	Number int            `json:"number"`
	policyOverrides
}

type compactCRSummary struct {
	Number         int                   `json:"number"`
	Title          string                `json:"title"`
	URL            string                `json:"url,omitempty"`
	Author         string                `json:"author"`
	BaseBranch     string                `json:"baseBranch"`
	HeadBranch     string                `json:"headBranch"`
	HeadSHA        string                `json:"headSha"`
	PatchID        string                `json:"patchId,omitempty"`
	State          domain.CRState        `json:"state"`
	IsDraft        bool                  `json:"isDraft"`
	Mergeability   domain.Mergeability   `json:"mergeability"`
	ReviewDecision domain.ReviewDecision `json:"reviewDecision"`
	ParentNumber   *int                  `json:"parentNumber,omitempty"`
}

type compactVerdictSummary struct {
	ID            string                   `json:"id"`
	Level         domain.VerificationLevel `json:"level"`
	VerifierActor string                   `json:"verifierActor"`
	VerifierModel string                   `json:"verifierModel,omitempty"`
	HeadSHA       string                   `json:"headSha"`
	PatchID       string                   `json:"patchId"`
	CreatedAt     time.Time                `json:"createdAt"`
}

type evaluateCROutput struct {
	Repo                  string                 `json:"repo"`
	CR                    compactCRSummary       `json:"cr"`
	Status                domain.VerdictStatus   `json:"status"`
	ExitCode              int                    `json:"exitCode"`
	EffectiveTrust        domain.TrustMode       `json:"effectiveTrust"`
	Blocker               *domain.MergeBlocker   `json:"blocker,omitempty"`
	VerifiedRunIDs        []int                  `json:"verifiedRunIds,omitempty"`
	CeilingCRNumber       *int                   `json:"ceilingCrNumber,omitempty"`
	PendingCRNumber       *int                   `json:"pendingCrNumber,omitempty"`
	Checks                CheckSummary           `json:"checks"`
	UnresolvedThreadCount int                    `json:"unresolvedThreadCount"`
	Verdict               *compactVerdictSummary `json:"verdict,omitempty"`
	DashboardURL          string                 `json:"dashboardUrl,omitempty"`
}

func summarizeCR(cr domain.ChangeRequest) compactCRSummary {
	return compactCRSummary{
		Number:         cr.Number,
		Title:          cr.Title,
		URL:            cr.URL,
		Author:         cr.Author,
		BaseBranch:     cr.BaseBranch,
		HeadBranch:     cr.HeadBranch,
		HeadSHA:        cr.HeadSHA,
		PatchID:        cr.PatchID,
		State:          cr.State,
		IsDraft:        cr.IsDraft,
		Mergeability:   cr.Mergeability,
		ReviewDecision: cr.ReviewDecision,
		ParentNumber:   cr.ParentNumber,
	}
}

func summarizeVerdict(v *domain.VerificationVerdict) *compactVerdictSummary {
	if v == nil {
		return nil
	}
	return &compactVerdictSummary{
		ID:            v.ID,
		Level:         v.Level,
		VerifierActor: v.VerifierActor,
		VerifierModel: v.VerifierModel,
		HeadSHA:       v.HeadSHA,
		PatchID:       v.PatchID,
		CreatedAt:     v.CreatedAt,
	}
}

func (s *Server) handleEvaluateCR(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	policy, err := s.requirePolicy()
	if err != nil {
		return nil, err
	}
	var in evaluateCRInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.Number <= 0 {
		return nil, errors.New("number must be positive")
	}
	forge, err := s.requireForge(in.Repo)
	if err != nil {
		return nil, err
	}
	cfg, err := s.buildPolicyConfig(ctx, store, in.policyOverrides)
	if err != nil {
		return nil, err
	}
	cr, err := forge.GetChangeRequest(ctx, in.Repo, in.Number)
	if err != nil {
		return nil, err
	}
	verdict, err := s.resolveVerdictForCR(ctx, store, in.Repo, cr)
	if err != nil {
		return nil, err
	}
	andon, err := store.GetAndon(ctx)
	if err != nil {
		return nil, err
	}

	decision := policy.EvaluateStack([]domain.StackEntry{{CR: cr, Verdict: verdict}}, cfg, andon)

	return evaluateCROutput{
		Repo:                  in.Repo.FullName(),
		CR:                    summarizeCR(cr),
		Status:                decision.Status,
		ExitCode:              decision.ExitCode,
		EffectiveTrust:        decision.EffectiveTrust,
		Blocker:               decision.Blocker,
		VerifiedRunIDs:        decision.VerifiedRunIDs,
		CeilingCRNumber:       decision.CeilingCRNumber,
		PendingCRNumber:       decision.PendingCRNumber,
		Checks:                summarizeChecks(cr.Checks),
		UnresolvedThreadCount: countUnresolvedThreads(cr.Threads),
		Verdict:               summarizeVerdict(verdict),
		DashboardURL:          s.dashboardCRURL(in.Repo, cr.Number, ""),
	}, nil
}

type evaluateStackInput struct {
	Repo    domain.RepoRef `json:"repo"`
	Numbers []int          `json:"numbers"`
	policyOverrides
}

type stackEntrySummary struct {
	Number                int                       `json:"number"`
	Title                 string                    `json:"title"`
	BaseBranch            string                    `json:"baseBranch"`
	HeadBranch            string                    `json:"headBranch"`
	HeadSHA               string                    `json:"headSha"`
	State                 domain.CRState            `json:"state"`
	IsDraft               bool                      `json:"isDraft"`
	Mergeability          domain.Mergeability       `json:"mergeability"`
	ReviewDecision        domain.ReviewDecision     `json:"reviewDecision"`
	ParentNumber          *int                      `json:"parentNumber,omitempty"`
	Checks                CheckSummary              `json:"checks"`
	UnresolvedThreadCount int                       `json:"unresolvedThreadCount"`
	VerdictLevel          *domain.VerificationLevel `json:"verdictLevel,omitempty"`
}

type evaluateStackOutput struct {
	Repo            string                `json:"repo"`
	CRCount         int                   `json:"crCount"`
	Status          domain.VerdictStatus  `json:"status"`
	ExitCode        int                   `json:"exitCode"`
	EffectiveTrust  domain.TrustMode      `json:"effectiveTrust"`
	Blocker         *domain.MergeBlocker  `json:"blocker,omitempty"`
	VerifiedRunIDs  []int                 `json:"verifiedRunIds,omitempty"`
	CeilingCRNumber *int                  `json:"ceilingCrNumber,omitempty"`
	PendingCRNumber *int                  `json:"pendingCrNumber,omitempty"`
	Entries         []stackEntrySummary   `json:"entries"`
	DashboardURL    string                `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleEvaluateStack(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	policy, err := s.requirePolicy()
	if err != nil {
		return nil, err
	}
	var in evaluateStackInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	forge, err := s.requireForge(in.Repo)
	if err != nil {
		return nil, err
	}
	cfg, err := s.buildPolicyConfig(ctx, store, in.policyOverrides)
	if err != nil {
		return nil, err
	}

	var crs []domain.ChangeRequest
	if len(in.Numbers) > 0 {
		seen := make(map[int]bool, len(in.Numbers))
		crs = make([]domain.ChangeRequest, 0, len(in.Numbers))
		for _, num := range in.Numbers {
			if num <= 0 {
				return nil, fmt.Errorf("invalid CR number %d: must be positive", num)
			}
			if seen[num] {
				continue
			}
			seen[num] = true
			cr, err := forge.GetChangeRequest(ctx, in.Repo, num)
			if err != nil {
				return nil, err
			}
			crs = append(crs, cr)
		}
	} else {
		listed, err := forge.ListOpenChangeRequests(ctx, in.Repo)
		if err != nil {
			return nil, err
		}
		crs = orderStackCRs(listed)
	}

	entries := make([]domain.StackEntry, len(crs))
	summaries := make([]stackEntrySummary, len(crs))
	for i, cr := range crs {
		verdict, err := s.resolveVerdictForCR(ctx, store, in.Repo, cr)
		if err != nil {
			return nil, err
		}
		entries[i] = domain.StackEntry{CR: cr, Verdict: verdict}
		var lvl *domain.VerificationLevel
		if verdict != nil {
			v := verdict.Level
			lvl = &v
		}
		summaries[i] = stackEntrySummary{
			Number:                cr.Number,
			Title:                 cr.Title,
			BaseBranch:            cr.BaseBranch,
			HeadBranch:            cr.HeadBranch,
			HeadSHA:               cr.HeadSHA,
			State:                 cr.State,
			IsDraft:               cr.IsDraft,
			Mergeability:          cr.Mergeability,
			ReviewDecision:        cr.ReviewDecision,
			ParentNumber:          cr.ParentNumber,
			Checks:                summarizeChecks(cr.Checks),
			UnresolvedThreadCount: countUnresolvedThreads(cr.Threads),
			VerdictLevel:          lvl,
		}
	}

	andon, err := store.GetAndon(ctx)
	if err != nil {
		return nil, err
	}
	decision := policy.EvaluateStack(entries, cfg, andon)

	return evaluateStackOutput{
		Repo:            in.Repo.FullName(),
		CRCount:         len(entries),
		Status:          decision.Status,
		ExitCode:        decision.ExitCode,
		EffectiveTrust:  decision.EffectiveTrust,
		Blocker:         decision.Blocker,
		VerifiedRunIDs:  decision.VerifiedRunIDs,
		CeilingCRNumber: decision.CeilingCRNumber,
		PendingCRNumber: decision.PendingCRNumber,
		Entries:         summaries,
		DashboardURL:    s.dashboardRepoURL(in.Repo),
	}, nil
}

func orderStackCRs(crs []domain.ChangeRequest) []domain.ChangeRequest {
	ordered := make([]domain.ChangeRequest, len(crs))
	copy(ordered, crs)

	byNum := make(map[int]domain.ChangeRequest, len(ordered))
	for _, cr := range ordered {
		byNum[cr.Number] = cr
	}

	depthOf := func(num int) int {
		depth := 0
		seen := map[int]bool{num: true}
		cur, ok := byNum[num]
		for ok && cur.ParentNumber != nil {
			parent := *cur.ParentNumber
			if seen[parent] {
				break
			}
			seen[parent] = true
			depth++
			cur, ok = byNum[parent]
		}
		return depth
	}

	depths := make(map[int]int, len(ordered))
	for _, cr := range ordered {
		depths[cr.Number] = depthOf(cr.Number)
	}

	sort.SliceStable(ordered, func(i, j int) bool {
		di, dj := depths[ordered[i].Number], depths[ordered[j].Number]
		if di != dj {
			return di < dj
		}
		return ordered[i].Number < ordered[j].Number
	})
	return ordered
}

type recordVerdictInput struct {
	Repo          domain.RepoRef           `json:"repo"`
	CRNumber      int                      `json:"crNumber"`
	HeadSHA       string                   `json:"headSha"`
	PatchID       string                   `json:"patchId"`
	Level         domain.VerificationLevel `json:"level"`
	VerifierActor string                   `json:"verifierActor"`
	VerifierModel string                   `json:"verifierModel"`
	AuthorActor   string                   `json:"authorActor"`
	Summary       string                   `json:"summary"`
	EvidencePaths []string                 `json:"evidencePaths"`
}

type recordVerdictOutput struct {
	ID            string                   `json:"id"`
	Repo          string                   `json:"repo"`
	CRNumber      int                      `json:"crNumber"`
	HeadSHA       string                   `json:"headSha"`
	PatchID       string                   `json:"patchId"`
	Level         domain.VerificationLevel `json:"level"`
	VerifierActor string                   `json:"verifierActor"`
	VerifierModel string                   `json:"verifierModel,omitempty"`
	AuthorActor   string                   `json:"authorActor,omitempty"`
	Summary       string                   `json:"summary"`
	EvidenceCount int                      `json:"evidenceCount"`
	CreatedAt     time.Time                `json:"createdAt"`
	DashboardURL  string                   `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleRecordVerdict(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in recordVerdictInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	verdict := domain.VerificationVerdict{
		ID:            fmt.Sprintf("verdict-%d-%d", in.CRNumber, now.UnixNano()),
		Repo:          in.Repo,
		CRNumber:      in.CRNumber,
		HeadSHA:       strings.TrimSpace(in.HeadSHA),
		PatchID:       strings.TrimSpace(in.PatchID),
		Level:         in.Level,
		VerifierActor: strings.TrimSpace(in.VerifierActor),
		VerifierModel: strings.TrimSpace(in.VerifierModel),
		AuthorActor:   strings.TrimSpace(in.AuthorActor),
		Summary:       strings.TrimSpace(in.Summary),
		EvidencePaths: in.EvidencePaths,
		CreatedAt:     now,
	}
	if err := verdict.Validate(); err != nil {
		return nil, err
	}
	if err := store.SaveVerdict(ctx, verdict); err != nil {
		return nil, err
	}

	why := verdict.Summary
	if why == "" {
		why = "verification verdict recorded"
	}
	evidence := fmt.Sprintf("cr=%d sha=%s patch=%s verifier=%s", verdict.CRNumber, verdict.HeadSHA, verdict.PatchID, verdict.VerifierActor)
	if len(verdict.EvidencePaths) > 0 {
		evidence = strings.Join(verdict.EvidencePaths, ",")
	}
	if err := store.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: now,
		Phase:     "verify",
		Decision:  fmt.Sprintf("record_verdict:%s", verdict.Level),
		Why:       why,
		Evidence:  evidence,
		Result:    string(verdict.Level),
	}); err != nil {
		return nil, err
	}

	return recordVerdictOutput{
		ID:            verdict.ID,
		Repo:          verdict.Repo.FullName(),
		CRNumber:      verdict.CRNumber,
		HeadSHA:       verdict.HeadSHA,
		PatchID:       verdict.PatchID,
		Level:         verdict.Level,
		VerifierActor: verdict.VerifierActor,
		VerifierModel: verdict.VerifierModel,
		AuthorActor:   verdict.AuthorActor,
		Summary:       verdict.Summary,
		EvidenceCount: len(verdict.EvidencePaths),
		CreatedAt:     verdict.CreatedAt,
		DashboardURL:  s.dashboardCRURL(verdict.Repo, verdict.CRNumber, "verdicts"),
	}, nil
}

type andonRaiseInput struct {
	Reason   string `json:"reason"`
	RaisedBy string `json:"raisedBy"`
	AgentID  string `json:"agentId"`
}

type andonOutput struct {
	domain.AndonState
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleAndonRaise(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in andonRaiseInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return nil, errors.New("reason is required")
	}
	raisedBy := strings.TrimSpace(in.RaisedBy)
	if raisedBy == "" {
		return nil, errors.New("raisedBy is required")
	}

	now := time.Now().UTC()
	state := domain.AndonState{
		Active:   true,
		Reason:   reason,
		RaisedBy: raisedBy,
		AgentID:  strings.TrimSpace(in.AgentID),
		RaisedAt: &now,
	}
	if err := store.RaiseAndon(ctx, state); err != nil {
		return nil, err
	}
	if err := store.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: now,
		Phase:     "andon",
		Decision:  "andon_raise",
		Why:       state.Reason,
		Evidence:  fmt.Sprintf("raisedBy=%s agentId=%s", state.RaisedBy, state.AgentID),
		Result:    "active",
	}); err != nil {
		return nil, err
	}

	return andonOutput{
		AndonState:   state,
		DashboardURL: s.dashboardURL("andon"),
	}, nil
}

type andonClearInput struct {
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
}

func (s *Server) handleAndonClear(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in andonClearInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		return nil, errors.New("actor is required")
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "andon cleared"
	}

	now := time.Now().UTC()
	if err := store.ClearAndon(ctx, actor, now); err != nil {
		return nil, err
	}
	state, err := store.GetAndon(ctx)
	if err != nil {
		return nil, err
	}
	if err := store.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: now,
		Phase:     "andon",
		Decision:  "andon_clear",
		Why:       reason,
		Evidence:  fmt.Sprintf("clearedBy=%s", actor),
		Result:    "cleared",
	}); err != nil {
		return nil, err
	}

	return andonOutput{
		AndonState:   state,
		DashboardURL: s.dashboardURL("andon"),
	}, nil
}

type setTrustModeInput struct {
	Mode         domain.TrustMode `json:"mode"`
	Actor        string           `json:"actor"`
	Reason       string           `json:"reason"`
	TargetBranch string           `json:"targetBranch"`
}

type setTrustModeOutput struct {
	TrustMode      domain.TrustMode `json:"trustMode"`
	EffectiveTrust domain.TrustMode `json:"effectiveTrust"`
	ProdPolicyLock bool             `json:"prodPolicyLock"`
	TargetBranch   string           `json:"targetBranch,omitempty"`
	Actor          string           `json:"actor"`
	Reason         string           `json:"reason"`
	DashboardURL   string           `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleSetTrustMode(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in setTrustModeInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if !in.Mode.Valid() {
		return nil, fmt.Errorf("invalid trust mode %q", in.Mode)
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		return nil, errors.New("actor is required")
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return nil, errors.New("reason is required")
	}

	if err := store.SetTrustMode(ctx, in.Mode, actor, reason); err != nil {
		return nil, err
	}

	cfg := s.deps.DefaultPolicy
	cfg.Mode = in.Mode
	branch := strings.TrimSpace(in.TargetBranch)
	effective := cfg.EffectiveTrustMode(branch)

	if err := store.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: time.Now().UTC(),
		Phase:     "governance",
		Decision:  fmt.Sprintf("set_trust_mode:%s", in.Mode),
		Why:       reason,
		Evidence:  fmt.Sprintf("actor=%s targetBranch=%s effective=%s", actor, branch, effective),
		Result:    string(effective),
	}); err != nil {
		return nil, err
	}

	return setTrustModeOutput{
		TrustMode:      in.Mode,
		EffectiveTrust: effective,
		ProdPolicyLock: cfg.ProdPolicyLock,
		TargetBranch:   branch,
		Actor:          actor,
		Reason:         reason,
		DashboardURL:   s.dashboardURL("trust"),
	}, nil
}

type recordCountersignInput struct {
	Repo            domain.RepoRef `json:"repo"`
	CRNumber        int            `json:"crNumber"`
	GateName        string         `json:"gateName"`
	Justification   string         `json:"justification"`
	VerifierProof   string         `json:"verifierProof"`
	RequestedBy     string         `json:"requestedBy"`
	CountersignedBy string         `json:"countersignedBy"`
}

type recordCountersignOutput struct {
	ID              string    `json:"id"`
	Repo            string    `json:"repo"`
	CRNumber        int       `json:"crNumber"`
	GateName        string    `json:"gateName"`
	Justification   string    `json:"justification"`
	VerifierProof   string    `json:"verifierProof"`
	RequestedBy     string    `json:"requestedBy"`
	CountersignedBy string    `json:"countersignedBy"`
	CreatedAt       time.Time `json:"createdAt"`
	DashboardURL    string    `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleRecordCountersign(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in recordCountersignInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	rec := domain.CountersignRecord{
		ID:              fmt.Sprintf("cs-%d-%d", in.CRNumber, now.UnixNano()),
		Repo:            in.Repo,
		CRNumber:        in.CRNumber,
		GateName:        strings.TrimSpace(in.GateName),
		Justification:   strings.TrimSpace(in.Justification),
		VerifierProof:   strings.TrimSpace(in.VerifierProof),
		RequestedBy:     strings.TrimSpace(in.RequestedBy),
		CountersignedBy: strings.TrimSpace(in.CountersignedBy),
		CreatedAt:       now,
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	if err := store.RecordCountersign(ctx, rec); err != nil {
		return nil, err
	}
	if err := store.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: now,
		Phase:     "governance",
		Decision:  fmt.Sprintf("countersign:%s", rec.GateName),
		Why:       rec.Justification,
		Evidence:  fmt.Sprintf("cr=%d proof=%s req=%s cs=%s", rec.CRNumber, rec.VerifierProof, rec.RequestedBy, rec.CountersignedBy),
		Result:    "approved",
	}); err != nil {
		return nil, err
	}

	return recordCountersignOutput{
		ID:              rec.ID,
		Repo:            rec.Repo.FullName(),
		CRNumber:        rec.CRNumber,
		GateName:        rec.GateName,
		Justification:   rec.Justification,
		VerifierProof:   rec.VerifierProof,
		RequestedBy:     rec.RequestedBy,
		CountersignedBy: rec.CountersignedBy,
		CreatedAt:       rec.CreatedAt,
		DashboardURL:    s.dashboardCRURL(rec.Repo, rec.CRNumber, "countersigns"),
	}, nil
}

type listDecisionsInput struct {
	Limit *int `json:"limit"`
}

type listDecisionsOutput struct {
	Count        int                  `json:"count"`
	Limit        int                  `json:"limit"`
	Decisions    []domain.DecisionRow `json:"decisions"`
	DashboardURL string               `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleListDecisions(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in listDecisionsInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}

	limit := defaultDecisionLimit
	if in.Limit != nil {
		if *in.Limit < 0 {
			return nil, errors.New("limit must be non-negative")
		}
		if *in.Limit > 0 {
			limit = *in.Limit
		}
	}
	if limit > maxDecisionLimit {
		limit = maxDecisionLimit
	}

	rows, err := store.ListDecisions(ctx, limit)
	if err != nil {
		return nil, err
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []domain.DecisionRow{}
	}

	return listDecisionsOutput{
		Count:        len(rows),
		Limit:        limit,
		Decisions:    rows,
		DashboardURL: s.dashboardURL("decisions"),
	}, nil
}
