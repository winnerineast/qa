package domain

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// InterlockMode controls runtime completion interlock enforcement severity.
type InterlockMode string

const (
	InterlockModeSoft   InterlockMode = "soft"
	InterlockModeStrict InterlockMode = "strict"
)

// Valid reports whether the interlock mode is recognized.
func (m InterlockMode) Valid() bool {
	return m == InterlockModeSoft || m == InterlockModeStrict
}

// InterlockScope controls whether interlock activates per-repo or globally.
type InterlockScope string

const (
	InterlockScopeRepo   InterlockScope = "repo"
	InterlockScopeGlobal InterlockScope = "global"
)

// Valid reports whether the interlock scope is recognized.
func (s InterlockScope) Valid() bool {
	return s == InterlockScopeRepo || s == InterlockScopeGlobal
}

// BenchSplit identifies isolated benchmark partitions to prevent overfitting.
type BenchSplit string

const (
	BenchSplitEvolve  BenchSplit = "evolve"
	BenchSplitHeldOut BenchSplit = "held_out"
)

// Valid reports whether the benchmark split is recognized.
func (b BenchSplit) Valid() bool {
	return b == BenchSplitEvolve || b == BenchSplitHeldOut
}

// SIMTargetSurface identifies which outer harness surface an edit modified.
type SIMTargetSurface string

const (
	SurfaceSkill  SIMTargetSurface = "skill"
	SurfaceLens   SIMTargetSurface = "lens"
	SurfaceProse  SIMTargetSurface = "prose"
	SurfaceHook   SIMTargetSurface = "hook"
	SurfacePolicy SIMTargetSurface = "policy"
)

// Valid reports whether the SIM target surface is recognized.
func (s SIMTargetSurface) Valid() bool {
	switch s {
	case SurfaceSkill, SurfaceLens, SurfaceProse, SurfaceHook, SurfacePolicy:
		return true
	default:
		return false
	}
}

// SIMOutcome captures the observed promotion result of an improvement attempt.
type SIMOutcome string

const (
	SIMOutcomePromoted   SIMOutcome = "promoted"
	SIMOutcomeRejected   SIMOutcome = "rejected"
	SIMOutcomeSuperseded SIMOutcome = "superseded"
	SIMOutcomeObserved   SIMOutcome = "observed"
)

// Valid reports whether the SIM outcome is recognized.
func (o SIMOutcome) Valid() bool {
	switch o {
	case SIMOutcomePromoted, SIMOutcomeRejected, SIMOutcomeSuperseded, SIMOutcomeObserved:
		return true
	default:
		return false
	}
}

// RejectionFailureMode classifies why a candidate harness edit was rejected.
type RejectionFailureMode string

const (
	RejectRegression       RejectionFailureMode = "regression"
	RejectOverTrigger      RejectionFailureMode = "over_trigger"
	RejectLeakage          RejectionFailureMode = "leakage"
	RejectCostBloat        RejectionFailureMode = "cost_bloat"
	RejectKernelTouch      RejectionFailureMode = "kernel_touch"
	RejectSharedAssumption RejectionFailureMode = "shared_assumption"
)

// Valid reports whether the rejection failure mode is recognized.
func (m RejectionFailureMode) Valid() bool {
	switch m {
	case RejectRegression, RejectOverTrigger, RejectLeakage,
		RejectCostBloat, RejectKernelTouch, RejectSharedAssumption:
		return true
	default:
		return false
	}
}

var immutableKernelPrefixes = []string{
	"internal/domain/",
	"internal/policy/",
	"internal/formal/",
	"internal/ship/",
}

var immutableKernelExact = []string{
	"internal/review/evidence_gate.go",
	"internal/review/allowlist.go",
	"testagent.arch.toml",
}

// ImmutableKernelGlobs returns the protected repository path patterns that
// harness self-improvement proposals are never allowed to modify.
func ImmutableKernelGlobs() []string {
	return []string{
		"internal/domain/**",
		"internal/policy/**",
		"internal/formal/**",
		"internal/ship/**",
		"internal/review/evidence_gate.go",
		"internal/review/allowlist.go",
		"testagent.arch.toml",
	}
}

// IsImmutableKernelPath reports whether rawPath touches any protected deterministic
// kernel path or escapes via path traversal (fail-closed on empty/unsafe paths).
func IsImmutableKernelPath(rawPath string) bool {
	norm := strings.TrimSpace(strings.ReplaceAll(rawPath, "\\", "/"))
	if len(norm) >= 2 && norm[1] == ':' && isASCIIAlpha(norm[0]) {
		norm = norm[2:]
	}
	norm = strings.TrimLeft(norm, "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	if norm == "" {
		return true
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return true
	}
	lower := strings.ToLower(cleaned)
	for _, prefix := range immutableKernelPrefixes {
		bareDir := strings.TrimSuffix(prefix, "/")
		if lower == bareDir || strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, exact := range immutableKernelExact {
		if lower == exact {
			return true
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// InterlockConfig configures Loop 1 runtime completion interlock hooks.
type InterlockConfig struct {
	Mode         InterlockMode  `json:"mode"`
	Scope        InterlockScope `json:"scope"`
	MaxBlocks    int            `json:"maxBlocks"`
	ContractFile string         `json:"contractFile,omitempty"`
}

// Normalized returns a copy with default soft/repo/maxBlocks=2 applied.
func (c InterlockConfig) Normalized() InterlockConfig {
	out := c
	if out.Mode == "" {
		out.Mode = InterlockModeSoft
	}
	if out.Scope == "" {
		out.Scope = InterlockScopeRepo
	}
	if out.Mode == InterlockModeSoft && out.MaxBlocks <= 0 {
		out.MaxBlocks = 2
	}
	if strings.TrimSpace(out.ContractFile) == "" {
		out.ContractFile = ".relman/turn_contract.json"
	}
	return out
}

// Validate checks interlock configuration invariants.
func (c InterlockConfig) Validate() error {
	norm := c.Normalized()
	if !norm.Mode.Valid() {
		return fmt.Errorf("invalid interlock mode %q", norm.Mode)
	}
	if !norm.Scope.Valid() {
		return fmt.Errorf("invalid interlock scope %q", norm.Scope)
	}
	if norm.MaxBlocks < 0 {
		return fmt.Errorf("interlock maxBlocks must be non-negative, got %d", norm.MaxBlocks)
	}
	return nil
}

// InterlockContract captures Turn-0 pre-execution verification commitments.
type InterlockContract struct {
	TaskID         string    `json:"taskId"`
	RequiredChecks []string  `json:"requiredChecks,omitempty"`
	RequiredFiles  []string  `json:"requiredFiles,omitempty"`
	MaxSoftBlocks  int       `json:"maxSoftBlocks,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

// SIMCluster groups recurring mistake classes and tracks cross-model drift.
type SIMCluster struct {
	ClusterID      string    `json:"clusterId"`
	MistakeClass   string    `json:"mistakeClass"`
	RiskSurface    string    `json:"riskSurface,omitempty"`
	Signature      string    `json:"signature"`
	Occurrences    int       `json:"occurrences"`
	ModelDriftFlag bool      `json:"modelDriftFlag"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// SIMAttempt records predicted vs observed outcome and provenance for a harness edit.
type SIMAttempt struct {
	AttemptID       string           `json:"attemptId"`
	ClusterID       string           `json:"clusterId"`
	TargetSurface   SIMTargetSurface `json:"targetSurface"`
	PatchHash       string           `json:"patchHash"`
	Rationale       string           `json:"rationale"`
	PredictedEffect string           `json:"predictedEffect"`
	ObservedEffect  string           `json:"observedEffect,omitempty"`
	DeltaTP         int              `json:"deltaTp"`
	DeltaFP         int              `json:"deltaFp"`
	DeltaFN         int              `json:"deltaFn"`
	DeltaCostBytes  int              `json:"deltaCostBytes"`
	ModelRequested  string           `json:"modelRequested,omitempty"`
	ModelServed     string           `json:"modelServed,omitempty"`
	HostRuntime     string           `json:"hostRuntime,omitempty"`
	IffCondition    string           `json:"iffCondition,omitempty"`
	Outcome         SIMOutcome       `json:"outcome"`
	CreatedAt       time.Time        `json:"createdAt"`
}

// Validate enforces required SIMAttempt fields and enum values.
func (a SIMAttempt) Validate() error {
	if strings.TrimSpace(a.AttemptID) == "" {
		return errors.New("attemptId is required")
	}
	if strings.TrimSpace(a.ClusterID) == "" {
		return errors.New("clusterId is required")
	}
	if !a.TargetSurface.Valid() {
		return fmt.Errorf("invalid targetSurface %q", a.TargetSurface)
	}
	if strings.TrimSpace(a.Rationale) == "" {
		return errors.New("rationale is required")
	}
	if strings.TrimSpace(a.PredictedEffect) == "" {
		return errors.New("predictedEffect is required")
	}
	if !a.Outcome.Valid() {
		return fmt.Errorf("invalid outcome %q", a.Outcome)
	}
	return nil
}

// RejectionEntry records a deduplicated falsified proposal to prevent repeat mistakes.
type RejectionEntry struct {
	Fingerprint     string               `json:"fingerprint"`
	ClusterID       string               `json:"clusterId"`
	TargetSurface   SIMTargetSurface     `json:"targetSurface"`
	ProposalSummary string               `json:"proposalSummary"`
	FailureMode     RejectionFailureMode `json:"failureMode"`
	EvidenceRef     string               `json:"evidenceRef,omitempty"`
	IffCondition    string               `json:"iffCondition,omitempty"`
	CreatedAt       time.Time            `json:"createdAt"`
}

// Validate checks RejectionEntry invariants.
func (r RejectionEntry) Validate() error {
	if strings.TrimSpace(r.Fingerprint) == "" {
		return errors.New("fingerprint is required")
	}
	if strings.TrimSpace(r.ClusterID) == "" {
		return errors.New("clusterId is required")
	}
	if !r.TargetSurface.Valid() {
		return fmt.Errorf("invalid targetSurface %q", r.TargetSurface)
	}
	if strings.TrimSpace(r.ProposalSummary) == "" {
		return errors.New("proposalSummary is required")
	}
	if !r.FailureMode.Valid() {
		return fmt.Errorf("invalid failureMode %q", r.FailureMode)
	}
	return nil
}

// SIMQueryFilter bounds queries against stored SIM attempts.
type SIMQueryFilter struct {
	ClusterID     string           `json:"clusterId,omitempty"`
	MistakeClass  string           `json:"mistakeClass,omitempty"`
	TargetSurface SIMTargetSurface `json:"targetSurface,omitempty"`
	ModelServed   string           `json:"modelServed,omitempty"`
	Outcome       SIMOutcome       `json:"outcome,omitempty"`
	Limit         int              `json:"limit,omitempty"`
}

// PairedRegretItem captures per-case baseline vs candidate comparison metrics.
type PairedRegretItem struct {
	CaseID      string  `json:"caseId"`
	Kind        string  `json:"kind"`
	Split       string  `json:"split"`
	ObeyPrev    float64 `json:"obeyPrev"`
	ObeyCand    float64 `json:"obeyCand"`
	DeltaHurt   float64 `json:"deltaHurt"`
	DeltaGap    float64 `json:"deltaGap"`
	Priority    float64 `json:"priority"`
	Pinned      bool    `json:"pinned"`
	HurtDetails string  `json:"hurtDetails,omitempty"`
}

// PairedRegretReport aggregates directional regret and gap scores for one split.
type PairedRegretReport struct {
	Split       string             `json:"split"`
	TotalCases  int                `json:"totalCases"`
	PinnedCount int                `json:"pinnedCount"`
	Regressed   int                `json:"regressed"`
	MeanPrev    float64            `json:"meanPrev"`
	MeanCand    float64            `json:"meanCand"`
	DeltaScore  float64            `json:"deltaScore"`
	MeanHurt    float64            `json:"meanHurt"`
	MeanGap     float64            `json:"meanGap"`
	Items       []PairedRegretItem `json:"items,omitempty"`
}

// SoftHurtVerdict records the combined Soft-HURT and RRSI regularization decision.
type SoftHurtVerdict struct {
	Decision          string             `json:"decision"`
	KernelSafe        bool               `json:"kernelSafe"`
	LeakageFree       bool               `json:"leakageFree"`
	CostWithinBudget  bool               `json:"costWithinBudget"`
	DeltaAlwaysOnCost int                `json:"deltaAlwaysOnCost"`
	AllowedCostBudget int                `json:"allowedCostBudget"`
	EvolveReport      PairedRegretReport `json:"evolveReport"`
	HeldOutReport     PairedRegretReport `json:"heldOutReport"`
	NarrowingHints    []string           `json:"narrowingHints,omitempty"`
	RejectionReason   string             `json:"rejectionReason,omitempty"`
	EvaluatedAt       time.Time          `json:"evaluatedAt"`
}

// ReplayLayerObs stores sanitized per-layer execution metrics without code or secrets.
type ReplayLayerObs struct {
	Layer       ReviewLayer `json:"layer"`
	Findings    int         `json:"findings"`
	Dropped     int         `json:"dropped"`
	FixedCount  int         `json:"fixedCount,omitempty"`
	Dismissed   int         `json:"dismissed,omitempty"`
	DurationMs  int64       `json:"durationMs"`
	PromptBytes int         `json:"promptBytes,omitempty"`
}

// ReplayTrace records a sanitized review trajectory for Dream-RSI offline replay.
type ReplayTrace struct {
	TraceID      string           `json:"traceId"`
	DiffBytes    int              `json:"diffBytes"`
	ChangedFiles int              `json:"changedFiles"`
	RiskSurfaces []string         `json:"riskSurfaces,omitempty"`
	LayerObs     []ReplayLayerObs `json:"layerObs"`
	TotalMS      int64            `json:"totalMs"`
	RecordedAt   time.Time        `json:"recordedAt"`
}

// ReplayPolicy defines tunable review scheduler parameters evaluated off-policy.
type ReplayPolicy struct {
	Name              string  `json:"name"`
	PromptBudgetBytes int     `json:"promptBudgetBytes"`
	BudgetRho         float64 `json:"budgetRho"`
	MaxParallelLayers int     `json:"maxParallelLayers"`
	EnableInterrogate bool    `json:"enableInterrogate"`
}

// ReplayEvaluation summarizes off-policy time-split Pareto comparison results.
type ReplayEvaluation struct {
	PolicyName      string    `json:"policyName"`
	TrainScore      float64   `json:"trainScore"`
	ValScore        float64   `json:"valScore"`
	BaselineTrain   float64   `json:"baselineTrain"`
	BaselineVal     float64   `json:"baselineVal"`
	Recall          float64   `json:"recall"`
	FalsePosRate    float64   `json:"falsePosRate"`
	AvgCostNorm     float64   `json:"avgCostNorm"`
	SeqRoundsPerCall float64  `json:"seqRoundsPerCall"`
	RecommendAdopt  bool      `json:"recommendAdopt"`
	Reason          string    `json:"reason,omitempty"`
	EvaluatedAt     time.Time `json:"evaluatedAt"`
}

// SIMStore persists Loop 2 causal memory, rejection ledger, and Loop 4 replay traces.
type SIMStore interface {
	UpsertSIMCluster(ctx context.Context, c SIMCluster) error
	RecordSIMAttempt(ctx context.Context, a SIMAttempt) error
	ListSIMAttempts(ctx context.Context, filter SIMQueryFilter) ([]SIMAttempt, error)
	ListSIMClusters(ctx context.Context, limit int) ([]SIMCluster, error)
	RecordRejection(ctx context.Context, r RejectionEntry) error
	FindRejection(ctx context.Context, fingerprint string) (*RejectionEntry, error)
	ListRejections(ctx context.Context, clusterID string, limit int) ([]RejectionEntry, error)
	RecordReplayTrace(ctx context.Context, t ReplayTrace) error
	ListReplayTraces(ctx context.Context, limit int) ([]ReplayTrace, error)
}
