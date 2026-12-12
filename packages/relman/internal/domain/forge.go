package domain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ForgeKind string

const (
	ForgeGitHub ForgeKind = "github"
	ForgeGitLab ForgeKind = "gitlab"
)

func (k ForgeKind) Valid() bool {
	return k == ForgeGitHub || k == ForgeGitLab
}

type EnvTier string

const (
	EnvDev     EnvTier = "dev"
	EnvSIT     EnvTier = "sit"
	EnvUAT     EnvTier = "uat"
	EnvStaging EnvTier = "staging"
	EnvProd    EnvTier = "prod"
)

func (e EnvTier) Valid() bool {
	switch e {
	case EnvDev, EnvSIT, EnvUAT, EnvStaging, EnvProd:
		return true
	default:
		return false
	}
}

type RepoRef struct {
	Forge     ForgeKind `json:"forge"`
	Host      string    `json:"host"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
}

func (r RepoRef) FullName() string {
	return strings.Trim(r.Namespace, "/") + "/" + strings.Trim(r.Name, "/")
}

func (r RepoRef) Validate() error {
	if !r.Forge.Valid() {
		return fmt.Errorf("invalid forge kind %q", r.Forge)
	}
	if strings.TrimSpace(r.Host) == "" {
		return errors.New("repo host is required")
	}
	if strings.TrimSpace(r.Namespace) == "" {
		return errors.New("repo namespace is required")
	}
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("repo name is required")
	}
	return nil
}

type CRState string

const (
	CROpen   CRState = "open"
	CRMerged CRState = "merged"
	CRClosed CRState = "closed"
)

type Mergeability string

const (
	Mergeable           Mergeability = "mergeable"
	Conflicting         Mergeability = "conflicting"
	MergeabilityUnknown Mergeability = "unknown"
)

type ReviewDecision string

const (
	ReviewApproved         ReviewDecision = "approved"
	ReviewChangesRequested ReviewDecision = "changes_requested"
	ReviewRequired         ReviewDecision = "review_required"
	ReviewNone             ReviewDecision = "none"
)

type CheckConclusion string

const (
	CheckSuccess   CheckConclusion = "success"
	CheckFailure   CheckConclusion = "failure"
	CheckPending   CheckConclusion = "pending"
	CheckNeutral   CheckConclusion = "neutral"
	CheckCancelled CheckConclusion = "cancelled"
	CheckSkipped   CheckConclusion = "skipped"
)

type CheckCategory string

const (
	CategoryCI               CheckCategory = "ci"
	CategorySAST             CheckCategory = "sast"
	CategoryIaCSAST          CheckCategory = "iac_sast"
	CategorySCA              CheckCategory = "sca"
	CategorySecretDetection  CheckCategory = "secret_detection"
	CategoryDAST             CheckCategory = "dast"
	CategorySonarQube        CheckCategory = "sonarqube"
	CategorySigning          CheckCategory = "signing"
	CategorySBOMSLSA         CheckCategory = "sbom_slsa"
	CategoryOobeeA11y        CheckCategory = "oobee_a11y"
	CategoryReviewAutomation CheckCategory = "review_automation"
	CategoryOther            CheckCategory = "other"
)

type PipelineCheck struct {
	Name       string          `json:"name"`
	Category   CheckCategory   `json:"category"`
	Conclusion CheckConclusion `json:"conclusion"`
	Required   bool            `json:"required"`
	URL        string          `json:"url,omitempty"`
}

type ReviewThread struct {
	ID       string `json:"id"`
	Author   string `json:"author"`
	IsBot    bool   `json:"isBot"`
	Resolved bool   `json:"resolved"`
	Body     string `json:"body"`
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
}

type ApprovalState struct {
	RequiredCount int      `json:"requiredCount"`
	ApprovedBy    []string `json:"approvedBy,omitempty"`
	BlockedBySoD  bool     `json:"blockedBySoD"`
}

type ChangeRequest struct {
	Number         int             `json:"number"`
	Title          string          `json:"title"`
	URL            string          `json:"url"`
	Author         string          `json:"author"`
	BaseBranch     string          `json:"baseBranch"`
	HeadBranch     string          `json:"headBranch"`
	HeadSHA        string          `json:"headSha"`
	PatchID        string          `json:"patchId,omitempty"`
	State          CRState         `json:"state"`
	IsDraft        bool            `json:"isDraft"`
	Mergeability   Mergeability    `json:"mergeability"`
	ReviewDecision ReviewDecision  `json:"reviewDecision"`
	Approvals      ApprovalState   `json:"approvals"`
	Checks         []PipelineCheck `json:"checks,omitempty"`
	Threads        []ReviewThread  `json:"threads,omitempty"`
	ParentNumber   *int            `json:"parentNumber,omitempty"`
	MergedAt       *time.Time      `json:"mergedAt,omitempty"`
	UpdatedAt      time.Time       `json:"updatedAt"`
}

type MergeMethod string

const (
	MergeMethodSquash MergeMethod = "squash"
	MergeMethodMerge  MergeMethod = "merge"
	MergeMethodRebase MergeMethod = "rebase"
)

type MergeOptions struct {
	Method      MergeMethod `json:"method"`
	ExpectedSHA string      `json:"expectedSha"`
	CommitTitle string      `json:"commitTitle,omitempty"`
}

type MergeResult struct {
	Merged   bool       `json:"merged"`
	Queued   bool       `json:"queued"`
	MergeSHA string     `json:"mergeSha,omitempty"`
	MergedAt *time.Time `json:"mergedAt,omitempty"`
}

type ForgeAdapter interface {
	Kind() ForgeKind
	Host() string
	GetChangeRequest(ctx context.Context, repo RepoRef, number int) (ChangeRequest, error)
	ListOpenChangeRequests(ctx context.Context, repo RepoRef) ([]ChangeRequest, error)
	PostComment(ctx context.Context, repo RepoRef, number int, body string) error
	ReplyToThread(ctx context.Context, repo RepoRef, number int, threadID string, body string) error
	ResolveThread(ctx context.Context, repo RepoRef, number int, threadID string) error
	MergeChangeRequest(ctx context.Context, repo RepoRef, number int, opts MergeOptions) (MergeResult, error)
	RetargetBase(ctx context.Context, repo RepoRef, number int, newBase string) error
}
