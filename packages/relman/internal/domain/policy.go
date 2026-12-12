package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type TrustMode string

const (
	TrustManual     TrustMode = "manual"
	TrustSupervised TrustMode = "supervised"
	TrustAuto       TrustMode = "auto"
)

func (m TrustMode) Valid() bool {
	return m == TrustManual || m == TrustSupervised || m == TrustAuto
}

type CFLevel int

const (
	CFLevelNone CFLevel = 0
	CFLevel1    CFLevel = 1
	CFLevel2    CFLevel = 2
	CFLevel3    CFLevel = 3
	CFLevel4    CFLevel = 4
)

func (l CFLevel) Valid() bool {
	return l >= CFLevelNone && l <= CFLevel4
}

func (l CFLevel) RequiredCategories() []CheckCategory {
	if l <= CFLevelNone {
		return nil
	}
	req := []CheckCategory{
		CategorySAST,
		CategoryIaCSAST,
		CategorySCA,
		CategorySecretDetection,
	}
	if l >= CFLevel2 {
		req = append(req, CategoryDAST)
	}
	if l >= CFLevel3 {
		req = append(req, CategorySigning)
	}
	if l >= CFLevel4 {
		req = append(req, CategorySBOMSLSA)
	}
	return req
}

type BlockerKind string

const (
	BlockerMergeConflicts  BlockerKind = "merge_conflicts"
	BlockerReviewThreads   BlockerKind = "review_threads"
	BlockerFailingChecks   BlockerKind = "failing_checks"
	BlockerCFComplianceGap BlockerKind = "cf_compliance_gap"
	BlockerMergeGate       BlockerKind = "merge_gate"
	BlockerAndonActive     BlockerKind = "andon_active"
	BlockerStatusQuery     BlockerKind = "status_query"
)

func (b BlockerKind) ExitCode() int {
	switch b {
	case BlockerMergeConflicts:
		return 2
	case BlockerReviewThreads:
		return 3
	case BlockerFailingChecks, BlockerCFComplianceGap:
		return 4
	case BlockerMergeGate:
		return 6
	case BlockerStatusQuery:
		return 7
	case BlockerAndonActive:
		return 8
	default:
		return 1
	}
}

type VerdictStatus string

const (
	StatusReady    VerdictStatus = "READY"
	StatusComplete VerdictStatus = "COMPLETE"
	StatusWaiting  VerdictStatus = "WAITING"
	StatusBlocker  VerdictStatus = "BLOCKER"
	StatusTimeout  VerdictStatus = "TIMEOUT"
)

type MergeBlocker struct {
	Kind     BlockerKind `json:"kind"`
	CRNumber int         `json:"crNumber,omitempty"`
	Summary  string      `json:"summary"`
	Detail   string      `json:"detail,omitempty"`
}

type VerificationLevel string

const (
	VerifyLiveUI          VerificationLevel = "live-ui-verified"
	VerifyUnitTest        VerificationLevel = "unit-test-verified"
	VerifyBenchmarkVetted VerificationLevel = "benchmark-vetted"
	VerifyOobee           VerificationLevel = "oobee-verified"
	VerifyFormalChecked   VerificationLevel = "formal-checked"
	VerifyTypeCheckOnly   VerificationLevel = "type-check-only"
	VerifyBlocked         VerificationLevel = "verifier-blocked"
	VerifyFailed          VerificationLevel = "verifier-failed"
)

func (v VerificationLevel) Valid() bool {
	switch v {
	case VerifyLiveUI, VerifyUnitTest, VerifyBenchmarkVetted, VerifyOobee, VerifyFormalChecked,
		VerifyTypeCheckOnly, VerifyBlocked, VerifyFailed:
		return true
	default:
		return false
	}
}

func (v VerificationLevel) BlocksMerge() bool {
	return v != VerifyLiveUI &&
		v != VerifyUnitTest &&
		v != VerifyBenchmarkVetted &&
		v != VerifyOobee &&
		v != VerifyFormalChecked
}

type VerificationVerdict struct {
	ID            string            `json:"id"`
	Repo          RepoRef           `json:"repo"`
	CRNumber      int               `json:"crNumber"`
	HeadSHA       string            `json:"headSha"`
	PatchID       string            `json:"patchId"`
	Level         VerificationLevel `json:"level"`
	VerifierActor string            `json:"verifierActor"`
	VerifierModel string            `json:"verifierModel,omitempty"`
	AuthorActor   string            `json:"authorActor"`
	Summary       string            `json:"summary"`
	EvidencePaths []string          `json:"evidencePaths,omitempty"`
	CreatedAt     time.Time         `json:"createdAt"`
}

func (v VerificationVerdict) Validate() error {
	if err := v.Repo.Validate(); err != nil {
		return err
	}
	if v.CRNumber <= 0 {
		return errors.New("crNumber must be positive")
	}
	if strings.TrimSpace(v.HeadSHA) == "" {
		return errors.New("headSha is required")
	}
	if strings.TrimSpace(v.PatchID) == "" {
		return errors.New("patchId is required")
	}
	if !v.Level.Valid() {
		return fmt.Errorf("invalid verification level %q", v.Level)
	}
	verifier := strings.TrimSpace(v.VerifierActor)
	if verifier == "" {
		return errors.New("verifierActor is required")
	}
	author := strings.TrimSpace(v.AuthorActor)
	if author == "" {
		return errors.New("authorActor is required")
	}
	if strings.EqualFold(verifier, author) {
		return fmt.Errorf("segregation of duties violation: verifier %q cannot match author %q", verifier, author)
	}
	return nil
}

type StackEntry struct {
	CR      ChangeRequest        `json:"cr"`
	Verdict *VerificationVerdict `json:"verdict,omitempty"`
}

type PolicyConfig struct {
	Mode                       TrustMode `json:"mode"`
	RequiredCFLevel            CFLevel   `json:"requiredCfLevel"`
	Env                        EnvTier   `json:"env"`
	ProtectedBranches          []string  `json:"protectedBranches,omitempty"`
	ProdPolicyLock             bool      `json:"prodPolicyLock"`
	RequireIndependentVerifier bool      `json:"requireIndependentVerifier"`
	AllowDraft                 bool      `json:"allowDraft"`
	MaxQueryFailures           int       `json:"maxQueryFailures"`
}

func (c PolicyConfig) EffectiveTrustMode(targetBranch string) TrustMode {
	mode := c.Mode
	if !mode.Valid() {
		mode = TrustSupervised
	}
	if !c.ProdPolicyLock || mode != TrustAuto {
		return mode
	}
	if c.Env == EnvProd || IsProtectedBranch(targetBranch, c.ProtectedBranches) {
		return TrustSupervised
	}
	return mode
}

// IsProtectedBranch reports whether branch is a protected release/trunk branch.
func IsProtectedBranch(branch string, configured []string) bool {
	b := strings.ToLower(strings.TrimSpace(branch))
	if b == "main" || b == "master" || b == "prod" || b == "production" || strings.HasPrefix(b, "release/") {
		return true
	}
	for _, p := range configured {
		if strings.EqualFold(strings.TrimSpace(p), b) {
			return true
		}
	}
	return false
}

type StackDecision struct {
	Status          VerdictStatus `json:"status"`
	ExitCode        int           `json:"exitCode"`
	EffectiveTrust  TrustMode     `json:"effectiveTrust"`
	Blocker         *MergeBlocker `json:"blocker,omitempty"`
	VerifiedRunIDs  []int         `json:"verifiedRunIds,omitempty"`
	CeilingCRNumber *int          `json:"ceilingCrNumber,omitempty"`
	PendingCRNumber *int          `json:"pendingCrNumber,omitempty"`
}
