package domain

import "time"

// ReviewLayer identifies one of the 7 source code review layers (v0.2).
type ReviewLayer string

const (
	LayerDeslop         ReviewLayer = "deslop"
	LayerCommentSicko   ReviewLayer = "comment-sicko"
	LayerInterrogate    ReviewLayer = "interrogate"
	LayerBlastRadius    ReviewLayer = "blast-radius"
	LayerStructuredAxis ReviewLayer = "structured-review"
	LayerBotTriage      ReviewLayer = "bot-triage"
	LayerAuditTrail     ReviewLayer = "audit-trail"
)

// LayerVerdict is the unblended outcome of an individual review or validation layer.
type LayerVerdict string

const (
	LayerPass      LayerVerdict = "PASS"
	LayerPassNotes LayerVerdict = "PASS+NOTES"
	LayerFail      LayerVerdict = "FAIL"
	LayerSkipped   LayerVerdict = "SKIPPED"
)

const (
	EvidenceTierProven       = "proven"
	EvidenceTierCorroborated = "corroborated"
	EvidenceTierDropped      = "dropped"
)

// ReviewFinding captures a concrete, evidence-backed finding produced by a review layer.
type ReviewFinding struct {
	ID           string      `json:"id"`
	Layer        ReviewLayer `json:"layer"`
	Key          string      `json:"key,omitempty"`
	Axis         string      `json:"axis,omitempty"`
	Severity     string      `json:"severity"`
	File         string      `json:"file,omitempty"`
	Line         int         `json:"line,omitempty"`
	Summary      string      `json:"summary"`
	Evidence     string      `json:"evidence,omitempty"`
	FailurePath  string      `json:"failurePath,omitempty"`
	EvidenceTier string      `json:"evidenceTier,omitempty"`
	ReproCommand string      `json:"reproCommand,omitempty"`
	ReproOutput  string      `json:"reproOutput,omitempty"`
	Proven       bool        `json:"proven"`
	Confidence   int         `json:"confidence,omitempty"`
	Options      []string    `json:"options,omitempty"`
	Picture      string      `json:"picture,omitempty"`
}

// ReviewLayerResult stores the unblended result of a single source code review layer.
type ReviewLayerResult struct {
	Layer        ReviewLayer     `json:"layer"`
	Verdict      LayerVerdict    `json:"verdict"`
	Findings     []ReviewFinding `json:"findings,omitempty"`
	DroppedCount int             `json:"droppedCount"`
	AllowedCount int             `json:"allowedCount,omitempty"`
	ModelsUsed   []string        `json:"modelsUsed,omitempty"`
	Summary      string          `json:"summary"`
	DurationMs   int64           `json:"durationMs"`
}

// ReviewMatrix aggregates all 7 unblended source code review layers (v0.2).
type ReviewMatrix struct {
	ID                string              `json:"id"`
	Target            string              `json:"target"`
	HeadSHA           string              `json:"headSha,omitempty"`
	OverallVerdict    LayerVerdict        `json:"overallVerdict"`
	Layers            []ReviewLayerResult `json:"layers"`
	SurvivingTotal    int                 `json:"survivingTotal"`
	DroppedTotal      int                 `json:"droppedTotal"`
	AllowedTotal      int                 `json:"allowedTotal,omitempty"`
	FixedAllowedTotal int                 `json:"fixedAllowedTotal,omitempty"`
	Attention         []string            `json:"attention,omitempty"`
	GeneratedAt       time.Time           `json:"generatedAt"`
}

// ValidationProbeResult captures a single multi-way application validation check (v0.3).
type ValidationProbeResult struct {
	Name          string         `json:"name"`
	Kind          string         `json:"kind"`
	Verdict       LayerVerdict   `json:"verdict"`
	Summary       string         `json:"summary"`
	Detail        string         `json:"detail,omitempty"`
	EvidencePaths []string       `json:"evidencePaths,omitempty"`
	Metrics       map[string]any `json:"metrics,omitempty"`
}

// ValidationReport aggregates multi-way application validation proofs (v0.3).
type ValidationReport struct {
	ID             string                  `json:"id"`
	TargetURL      string                  `json:"targetUrl,omitempty"`
	OverallLevel   VerificationLevel       `json:"overallLevel"`
	OverallVerdict LayerVerdict            `json:"overallVerdict"`
	Probes         []ValidationProbeResult `json:"probes"`
	GeneratedAt    time.Time               `json:"generatedAt"`
}

// ShipAction captures a single bottom-up merge or retarget operation (v1.0).
type ShipAction struct {
	CRNumber      int       `json:"crNumber"`
	Action        string    `json:"action"`
	ExpectedSHA   string    `json:"expectedSha,omitempty"`
	MergeSHA      string    `json:"mergeSha,omitempty"`
	RetargetedCR  int       `json:"retargetedCr,omitempty"`
	NewBaseBranch string    `json:"newBaseBranch,omitempty"`
	Status        string    `json:"status"`
	Detail        string    `json:"detail,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// ShipReport summarizes a contiguous verified stack shipping execution (v1.0).
type ShipReport struct {
	Repo           RepoRef       `json:"repo"`
	DryRun         bool          `json:"dryRun"`
	EffectiveTrust TrustMode     `json:"effectiveTrust"`
	Decision       StackDecision `json:"decision"`
	Actions        []ShipAction  `json:"actions,omitempty"`
	MergedCRs      []int         `json:"mergedCrs,omitempty"`
	StoppedAtCR    *int          `json:"stoppedAtCr,omitempty"`
	StopReason     string        `json:"stopReason,omitempty"`
	GeneratedAt    time.Time     `json:"generatedAt"`
}

// KetchupPendingDecision captures a pending human sign-off item for /ketchup briefings (v1.0).
type KetchupPendingDecision struct {
	CRNumber       int      `json:"crNumber"`
	Title          string   `json:"title"`
	Recommendation string   `json:"recommendation"`
	Evidence       []string `json:"evidence"`
	ExplicitRisk   string   `json:"explicitRisk"`
}

// KetchupBriefing represents a visuals-first human sign-off briefing (v1.0).
type KetchupBriefing struct {
	Repo             RepoRef                  `json:"repo"`
	GeneratedAt      time.Time                `json:"generatedAt"`
	ExecutiveSummary string                   `json:"executiveSummary"`
	EffectiveTrust   TrustMode                `json:"effectiveTrust"`
	StackStatus      VerdictStatus            `json:"stackStatus"`
	VerifiedRunIDs   []int                    `json:"verifiedRunIds,omitempty"`
	CeilingCRNumber  *int                     `json:"ceilingCrNumber,omitempty"`
	PendingDecisions []KetchupPendingDecision `json:"pendingDecisions,omitempty"`
	ProofLinks       []string                 `json:"proofLinks,omitempty"`
	MermaidFlow      string                   `json:"mermaidFlow,omitempty"`
	Markdown         string                   `json:"markdown"`
}

// BundleManifest indexes files and SHA-256 digests in a tamper-evident CAB/IM8 audit bundle (v1.0).
type BundleManifest struct {
	CreatedAt   time.Time         `json:"createdAt"`
	Repo        RepoRef           `json:"repo"`
	FileDigests map[string]string `json:"fileDigests"`
}

// FormalCheckReport captures explicit-state model checking and statechart results (v2.0).
type FormalCheckReport struct {
	MachineName        string       `json:"machineName"`
	SyncCommitSHA      string       `json:"syncCommitSha,omitempty"`
	StatesExplored     int          `json:"statesExplored"`
	TransitionsChecked int          `json:"transitionsChecked"`
	InvariantsChecked  []string     `json:"invariantsChecked"`
	Verdict            LayerVerdict `json:"verdict"`
	FalsifiabilityOK   bool         `json:"falsifiabilityOk"`
	Counterexample     []string     `json:"counterexample,omitempty"`
	ViolatedInvariant  string       `json:"violatedInvariant,omitempty"`
	MermaidDiagram     string       `json:"mermaidDiagram"`
	TLASpec            string       `json:"tlaSpec,omitempty"`
	GeneratedAt        time.Time    `json:"generatedAt"`
}

// HotFrame summarizes a hot call stack or memory retainer frame from SQLite trace analysis (v2.0).
type HotFrame struct {
	Symbol     string  `json:"symbol"`
	Samples    int64   `json:"samples"`
	Percent    float64 `json:"percent"`
	BytesAlloc int64   `json:"bytesAlloc,omitempty"`
}

// ForensicsReport summarizes SQLite-backed CPU, heap, and latency forensics (v2.0).
type ForensicsReport struct {
	TotalSamples  int64      `json:"totalSamples"`
	HotFrames     []HotFrame `json:"hotFrames"`
	P50Ms         float64    `json:"p50Ms"`
	P95Ms         float64    `json:"p95Ms"`
	P99Ms         float64    `json:"p99Ms"`
	HeapGrowthKB  int64      `json:"heapGrowthKb"`
	Summary       string     `json:"summary"`
	GeneratedAt   time.Time  `json:"generatedAt"`
}

// RuleEnforcementRow maps a recurring mistake class to structural enforcement (/correct, v2.0).
type RuleEnforcementRow struct {
	MistakeClass    string `json:"mistakeClass"`
	Occurrences     int    `json:"occurrences"`
	PyramidLevel    string `json:"pyramidLevel"`
	EnforcementType string `json:"enforcementType"`
	TargetFile      string `json:"targetFile"`
	Status          string `json:"status"`
	GeneratedCheck  string `json:"generatedCheck,omitempty"`
}

// EvalReport summarizes blinded A/B evaluation across anonymized agent candidates (/eval, v2.0).
type EvalReport struct {
	TaskName       string             `json:"taskName"`
	Winner         string             `json:"winner"`
	Scores         map[string]float64 `json:"scores"`
	LeakageFree    bool               `json:"leakageFree"`
	TranscriptPass bool               `json:"transcriptPass"`
	Notes          []string           `json:"notes,omitempty"`
	GeneratedAt    time.Time          `json:"generatedAt"`
}
