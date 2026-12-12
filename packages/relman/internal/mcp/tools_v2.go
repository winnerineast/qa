package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/sgts"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/ship"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

func (s *Server) v2Tools() []toolEntry {
	boolPtr := func(b bool) *bool { return &b }

	return []toolEntry{
		{
			def: ToolDefinition{
				Name:        "relman_run_review",
				Description: "Run the 7-layer source code review orchestrator over submitted diff, repository path, threads, or audit trail and return a compact ReviewMatrix.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"target":         map[string]any{"type": "string", "description": "Target label such as repo or PR reference."},
						"headSha":        map[string]any{"type": "string"},
						"rawDiff":        map[string]any{"type": "string", "description": "Unified diff text to review."},
						"diff":           map[string]any{"type": "string", "description": "Alias for rawDiff."},
						"repoDir":        map[string]any{"type": "string", "description": "Repository root directory to scan."},
						"repoRoot":       map[string]any{"type": "string", "description": "Alias for repoDir."},
						"repoPaths":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"excludeDirs":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional extra directory names or relative paths to skip when scanning repoDir."},
						"runLinters":     map[string]any{"type": "boolean", "description": "Run local static linters (go vet, ruff, mypy, eslint, tsc, semgrep) inside repoDir."},
						"linters":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional subset of external static linters to invoke."},
						"includeSkipped": map[string]any{"type": "boolean"},
						"requireTests":   map[string]any{"type": "boolean"},
						"layers": map[string]any{
							"type": "array",
							"items": map[string]any{
								"type": "string",
								"enum": []string{
									string(domain.LayerDeslop),
									string(domain.LayerCommentSicko),
									string(domain.LayerInterrogate),
									string(domain.LayerBlastRadius),
									string(domain.LayerStructuredAxis),
									string(domain.LayerBotTriage),
									string(domain.LayerAuditTrail),
								},
							},
							"description": "Optional subset of review layers; defaults to all 7 layers.",
						},
						"threads":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"decisions":     map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"tsvRaw":        map[string]any{"type": "string"},
						"verdicts":      map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"requiredGates": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Run 7-Layer Source Review",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleRunReview,
		},
		{
			def: ToolDefinition{
				Name:        "relman_validate_app",
				Description: "Execute multi-way application validation probes (HTTP compliance, Oobee accessibility, 7-question benchmark vetting, and PNG visual parity) and return a ValidationReport.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":                 map[string]any{"type": "string"},
						"targetUrl":          map[string]any{"type": "string", "description": "Base HTTP/HTTPS URL for compliance probes."},
						"httpProbes":         map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"oobeeJson":          map[string]any{"description": "Oobee/Purple A11y JSON report as object or JSON string."},
						"maxModerate":        map[string]any{"type": "integer", "minimum": 0},
						"benchmark":          map[string]any{"type": "object", "description": "7-question BenchmarkSubmission payload."},
						"benchmarks":         map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"baselinePath":       map[string]any{"type": "string"},
						"candidatePath":      map[string]any{"type": "string"},
						"diffOutPath":        map[string]any{"type": "string"},
						"baselineSha256":     map[string]any{"type": "string"},
						"tolerance":          map[string]any{"type": "integer", "minimum": 0, "maximum": 255},
						"visualChecks":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"featureMapMarkdown": map[string]any{"type": "string", "description": "Behavior Feature Map Markdown for live route probes and drift audit."},
						"driftRepoDir":       map[string]any{"type": "string", "description": "Optional repository root directory to reconcile Feature Map routes and selectors against."},
						"gitopsJson":         map[string]any{"description": "Optional CStack/ArgoCD GitOpsPromotionStatus JSON object or string."},
						"stackopsJson":       map[string]any{"description": "Optional StackOps GoldenSignals JSON object or string."},
						"proofReceipt":       map[string]any{"description": "Optional signed contracts/proof-receipt.v1 JSON object or string."},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Validate Application Probes",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleValidateApp,
		},
		{
			def: ToolDefinition{
				Name:        "relman_ship_stack",
				Description: "Evaluate and ship a contiguous verified CR stack bottom-up while strictly enforcing ProdPolicyLock and trust boundaries (defaults to live=false dry-run).",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo"},
					"properties": mergeSchemas(
						map[string]any{
							"repo": repoSchema(),
							"numbers": map[string]any{
								"type":  "array",
								"items": map[string]any{"type": "integer", "minimum": 1},
							},
							"ceiling": map[string]any{
								"type":        "integer",
								"minimum":     1,
								"description": "Optional CR number cap limiting the shipped stack prefix.",
							},
							"live": map[string]any{
								"type":        "boolean",
								"description": "Execute live merges only when true, EffectiveTrust is auto, and target is non-prod/unprotected (default false).",
							},
							"mergeMethod": map[string]any{
								"type": "string",
								"enum": []string{string(domain.MergeMethodSquash), string(domain.MergeMethodMerge), string(domain.MergeMethodRebase)},
							},
							"actor": map[string]any{"type": "string"},
						},
						policyOverrideProperties(),
					),
				},
				Annotations: &ToolAnnotations{
					Title:        "Ship Verified Stack",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleShipStack,
		},
		{
			def: ToolDefinition{
				Name:        "relman_ketchup_briefing",
				Description: "Generate a visuals-first /ketchup human sign-off briefing with Mermaid topology, pending decisions, proof links, and explicit risk callouts.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo"},
					"properties": mergeSchemas(
						map[string]any{
							"repo": repoSchema(),
							"numbers": map[string]any{
								"type":  "array",
								"items": map[string]any{"type": "integer", "minimum": 1},
							},
							"additionalProofLinks": map[string]any{
								"type":  "array",
								"items": map[string]any{"type": "string"},
							},
							"includeShipPlan": map[string]any{"type": "boolean"},
						},
						policyOverrideProperties(),
					),
				},
				Annotations: &ToolAnnotations{
					Title:        "Generate /ketchup Briefing",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleKetchupBriefing,
		},
		{
			def: ToolDefinition{
				Name:        "relman_export_bundle",
				Description: "Export a tamper-evident CAB/IM8 audit bundle (decisions.tsv, review matrix, validation proof, /ketchup briefing, SBOM/SLSA receipt, manifest.sha256).",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"repo", "outDir"},
					"properties": map[string]any{
						"repo":             repoSchema(),
						"outDir":           map[string]any{"type": "string"},
						"reviewMatrix":     map[string]any{"type": "object"},
						"validationReport": map[string]any{"type": "object"},
						"gitopsGate":       map[string]any{"type": "object"},
						"stackopsReport":   map[string]any{"type": "object"},
						"ketchupBriefing":  map[string]any{"type": "object"},
						"sbomSlsa":         map[string]any{"type": "object"},
						"decisions":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"verify":           map[string]any{"type": "boolean"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Export CAB/IM8 Audit Bundle",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleExportBundle,
		},
		{
			def: ToolDefinition{
				Name:        "relman_formal_check",
				Description: "Run explicit-state model checking with falsifiability verification for release-stack, andon-retry, or gitops-promotion statecharts.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"machine": map[string]any{
							"type":        "string",
							"enum":        []string{formal.MachineReleaseStack, formal.MachineAndonRetry, formal.MachineGitOpsPromotion},
							"description": "Statechart machine name (defaults to release-stack).",
						},
						"syncCommitSha":        map[string]any{"type": "string"},
						"repoDir":              map[string]any{"type": "string", "description": "Optional repository directory to scan for external TLA+ modules and Lean 4 / Mathlib proofs."},
						"tlcJar":               map[string]any{"type": "string", "description": "Optional path to tla2tools.jar for TLC execution."},
						"checkTla":             map[string]any{"type": "boolean", "description": "Scan and check external TLA+ modules inside repoDir."},
						"checkLean":            map[string]any{"type": "boolean", "description": "Audit and verify Lean 4 / Mathlib proofs inside repoDir."},
						"includeMermaid":       map[string]any{"type": "boolean"},
						"includeTla":           map[string]any{"type": "boolean"},
						"replayCounterexample": map[string]any{"type": "boolean"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Formal Statechart Check",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleFormalCheck,
		},
		{
			def: ToolDefinition{
				Name:        "relman_correct_mine",
				Description: "Mine recurring mistake classes from decisions.tsv rows and review findings (/correct) and return Poteto Pyramid enforcement rows and deletable prose rules.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"limit":                 map[string]any{"type": "integer", "minimum": 0},
						"decisions":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"tsvRaw":                map[string]any{"type": "string"},
						"findings":              map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"existingRules":         map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
						"includeStoreDecisions": map[string]any{"type": "boolean"},
					},
				},
				Annotations: &ToolAnnotations{
					Title:        "Mine Recurring Mistakes (/correct)",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleCorrectMine,
		},
	}
}

type runReviewInput struct {
	Target         string                       `json:"target"`
	HeadSHA        string                       `json:"headSha"`
	RawDiff        string                       `json:"rawDiff"`
	Diff           string                       `json:"diff"`
	RepoDir        string                       `json:"repoDir"`
	RepoRoot       string                       `json:"repoRoot"`
	RepoPaths      []string                     `json:"repoPaths"`
	ExcludeDirs    []string                     `json:"excludeDirs"`
	RunLinters     bool                         `json:"runLinters"`
	Linters        []string                     `json:"linters"`
	Layers         []domain.ReviewLayer         `json:"layers"`
	IncludeSkipped bool                         `json:"includeSkipped"`
	RequireTests   bool                         `json:"requireTests"`
	Threads        []domain.ReviewThread        `json:"threads"`
	Decisions      []domain.DecisionRow         `json:"decisions"`
	TSVRaw         string                       `json:"tsvRaw"`
	Verdicts       []domain.VerificationVerdict `json:"verdicts"`
	RequiredGates  []string                     `json:"requiredGates"`
}

type reviewOutput struct {
	domain.ReviewMatrix
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleRunReview(ctx context.Context, args json.RawMessage) (any, error) {
	var in runReviewInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}

	rawDiff := in.RawDiff
	if strings.TrimSpace(rawDiff) == "" {
		rawDiff = in.Diff
	}
	repoRoot := strings.TrimSpace(in.RepoDir)
	if repoRoot == "" {
		repoRoot = strings.TrimSpace(in.RepoRoot)
	}
	if repoRoot != "" {
		info, err := os.Stat(repoRoot)
		if err != nil {
			return nil, fmt.Errorf("stat repoDir %q: %w", repoRoot, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("repoDir %q is not a directory", repoRoot)
		}
	}

	hasAudit := len(in.Decisions) > 0 || strings.TrimSpace(in.TSVRaw) != "" || len(in.Verdicts) > 0
	if strings.TrimSpace(rawDiff) == "" && repoRoot == "" && len(in.Threads) == 0 && !hasAudit {
		return nil, errors.New("at least one review input (rawDiff, repoDir, threads, decisions, tsvRaw, or verdicts) is required")
	}

	target := strings.TrimSpace(in.Target)
	if target == "" {
		if repoRoot != "" {
			target = repoRoot
		} else {
			target = "submitted-diff"
		}
	}

	matrix, err := review.RunReview(ctx, review.ReviewRequest{
		Target:         target,
		HeadSHA:        strings.TrimSpace(in.HeadSHA),
		Layers:         in.Layers,
		IncludeSkipped: in.IncludeSkipped,
		RawDiff:        rawDiff,
		RepoRoot:       repoRoot,
		RepoPaths:      in.RepoPaths,
		ExcludeDirs:    in.ExcludeDirs,
		RunLinters:     in.RunLinters,
		Linters:        in.Linters,
		Interrogate: review.InterrogateConfig{
			WorkDir:       repoRoot,
			OpenAIConfigs: review.OpenAIConfigsFromEnv(),
		},
		BlastRadius: review.BlastRadiusConfig{
			RepoRoot:    repoRoot,
			ExcludeDirs: in.ExcludeDirs,
			WorkDir:     repoRoot,
		},
		Structured: review.StructuredReviewConfig{
			RequireTests: in.RequireTests,
		},
		BotTriage: review.BotTriageInput{
			Threads: in.Threads,
		},
		AuditTrail: review.AuditTrailInput{
			Decisions:     in.Decisions,
			TSVRaw:        in.TSVRaw,
			Verdicts:      in.Verdicts,
			RequiredGates: in.RequiredGates,
		},
	})
	if err != nil {
		return nil, err
	}

	return reviewOutput{
		ReviewMatrix: matrix,
		DashboardURL: s.dashboardURL("review"),
	}, nil
}

type validateAppInput struct {
	ID                 string                         `json:"id"`
	TargetURL          string                         `json:"targetUrl"`
	HTTPProbes         []validate.HTTPProbeSpec       `json:"httpProbes"`
	OobeeJSON          json.RawMessage                `json:"oobeeJson"`
	MaxModerate        int                            `json:"maxModerate"`
	Benchmark          *validate.BenchmarkSubmission  `json:"benchmark"`
	Benchmarks         []validate.BenchmarkSubmission `json:"benchmarks"`
	BaselinePath       string                         `json:"baselinePath"`
	CandidatePath      string                         `json:"candidatePath"`
	DiffOutPath        string                         `json:"diffOutPath"`
	BaselineSHA256     string                         `json:"baselineSha256"`
	Tolerance          uint8                          `json:"tolerance"`
	VisualChecks       []validate.VisualCheckSpec     `json:"visualChecks"`
	FeatureMapMarkdown string                         `json:"featureMapMarkdown"`
	DriftRepoDir       string                         `json:"driftRepoDir"`
	GitOpsJSON         json.RawMessage                `json:"gitopsJson"`
	StackOpsJSON       json.RawMessage                `json:"stackopsJson"`
	ProofReceipt       json.RawMessage                `json:"proofReceipt"`
}

type validateOutput struct {
	domain.ValidationReport
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleValidateApp(ctx context.Context, args json.RawMessage) (any, error) {
	var in validateAppInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}

	targetURL := strings.TrimSpace(in.TargetURL)
	if len(in.HTTPProbes) > 0 && targetURL == "" {
		return nil, errors.New("targetUrl is required when httpProbes are provided")
	}

	httpProbes := slices.Clone(in.HTTPProbes)
	if targetURL != "" && len(httpProbes) == 0 {
		httpProbes = []validate.HTTPProbeSpec{
			{
				Name:                   "default-root-compliance",
				Kind:                   validate.HTTPProbeSecurityHeaders,
				Path:                   "/",
				RequireSecurityHeaders: true,
				CheckSecretLeak:        true,
			},
		}
	}

	visualChecks := slices.Clone(in.VisualChecks)
	var sealProbe *domain.ValidationProbeResult

	basePath := strings.TrimSpace(in.BaselinePath)
	candPath := strings.TrimSpace(in.CandidatePath)
	if candPath != "" && basePath == "" {
		return nil, errors.New("baselinePath is required when candidatePath is provided")
	}
	if basePath != "" && candPath != "" {
		visualChecks = append(visualChecks, validate.VisualCheckSpec{
			Name:           "visual-parity",
			BaselinePath:   basePath,
			ExpectedSHA256: strings.TrimSpace(in.BaselineSHA256),
			CandidatePath:  candPath,
			DiffOutPath:    strings.TrimSpace(in.DiffOutPath),
			Tolerance:      in.Tolerance,
		})
	} else if basePath != "" {
		sha, err := validate.SealBaseline(basePath)
		if err != nil {
			return nil, err
		}
		if expected := strings.TrimSpace(in.BaselineSHA256); expected != "" {
			if err := validate.VerifyBaseline(basePath, expected); err != nil {
				return nil, err
			}
		}
		sealProbe = &domain.ValidationProbeResult{
			Name:          "visual-baseline-seal",
			Kind:          "visual-parity",
			Verdict:       domain.LayerPass,
			Summary:       fmt.Sprintf("sealed baseline %s (sha256=%s)", basePath, sha),
			EvidencePaths: []string{basePath},
			Metrics: map[string]any{
				"sha256":   sha,
				"verified": strings.TrimSpace(in.BaselineSHA256) != "",
			},
		}
	}

	var oobeeSpec *validate.OobeeCheckSpec
	if hasJSONBody(in.OobeeJSON) {
		rawOobee, err := unwrapJSONPayload(in.OobeeJSON)
		if err != nil {
			return nil, fmt.Errorf("invalid oobeeJson: %w", err)
		}
		if len(bytes.TrimSpace(rawOobee)) > 0 {
			oobeeSpec = &validate.OobeeCheckSpec{
				RawJSON:     rawOobee,
				MaxModerate: in.MaxModerate,
			}
		}
	}

	benchmarks := slices.Clone(in.Benchmarks)
	if in.Benchmark != nil {
		benchmarks = append(benchmarks, *in.Benchmark)
	}

	var recipes []validate.FeatureRecipe
	if strings.TrimSpace(in.FeatureMapMarkdown) != "" {
		parsedFM, fmErr := validate.ParseFeatureMap(in.FeatureMapMarkdown)
		if fmErr != nil {
			return nil, fmt.Errorf("invalid featureMapMarkdown: %w", fmErr)
		}
		recipes = parsedFM
	}

	var driftSpec *validate.DriftAuditSpec
	if dr := strings.TrimSpace(in.DriftRepoDir); dr != "" {
		if len(recipes) == 0 {
			return nil, errors.New("featureMapMarkdown is required when driftRepoDir is provided")
		}
		driftSpec = &validate.DriftAuditSpec{
			Recipes:    recipes,
			RepoSource: dr,
		}
	}

	var extraProbes []domain.ValidationProbeResult
	var proofReport *domain.ValidationReport
	if hasJSONBody(in.ProofReceipt) {
		rawProof, err := unwrapJSONPayload(in.ProofReceipt)
		if err != nil {
			return nil, fmt.Errorf("invalid proofReceipt: %w", err)
		}
		receipt, err := validate.ParseAndVerifyProofReceipt(rawProof)
		if err != nil {
			return nil, fmt.Errorf("verify proofReceipt: %w", err)
		}
		rep := validate.ProofReceiptToValidationReport(receipt)
		proofReport = &rep
		extraProbes = append(extraProbes, rep.Probes...)
	}
	if hasJSONBody(in.GitOpsJSON) {
		rawGitOps, err := unwrapJSONPayload(in.GitOpsJSON)
		if err != nil {
			return nil, fmt.Errorf("invalid gitopsJson: %w", err)
		}
		probe, err := sgts.EvaluateGitOpsProbeJSON(rawGitOps)
		if err != nil {
			return nil, err
		}
		extraProbes = append(extraProbes, probe)
	}
	if hasJSONBody(in.StackOpsJSON) {
		rawStackOps, err := unwrapJSONPayload(in.StackOpsJSON)
		if err != nil {
			return nil, fmt.Errorf("invalid stackopsJson: %w", err)
		}
		probe, err := sgts.EvaluateStackOpsProbeJSON(ctx, rawStackOps)
		if err != nil {
			return nil, err
		}
		extraProbes = append(extraProbes, probe)
	}

	if len(httpProbes) == 0 && len(visualChecks) == 0 && oobeeSpec == nil && len(benchmarks) == 0 &&
		sealProbe == nil && len(recipes) == 0 && driftSpec == nil && len(extraProbes) == 0 {
		return nil, errors.New("at least one validation input (targetUrl, oobeeJson, benchmark, baselinePath, visualChecks, featureMapMarkdown, gitopsJson, or stackopsJson) is required")
	}

	spec := validate.ValidationSpec{
		ID:           strings.TrimSpace(in.ID),
		Target:       validate.AppTarget{BaseURL: targetURL},
		Recipes:      recipes,
		DriftAudit:   driftSpec,
		HTTPProbes:   httpProbes,
		VisualChecks: visualChecks,
		OobeeCheck:   oobeeSpec,
		Benchmarks:   benchmarks,
	}

	var report domain.ValidationReport
	hasOrchestratorWork := len(httpProbes) > 0 || len(visualChecks) > 0 || oobeeSpec != nil || len(benchmarks) > 0 ||
		len(recipes) > 0 || driftSpec != nil
	if hasOrchestratorWork {
		var err error
		report, err = validate.NewOrchestrator().Run(ctx, spec)
		if err != nil {
			return nil, err
		}
	} else if proofReport != nil {
		report = *proofReport
		extraProbes = nil
	} else {
		report = domain.ValidationReport{
			OverallVerdict: domain.LayerSkipped,
			OverallLevel:   domain.VerifyBlocked,
		}
	}
	for _, ep := range extraProbes {
		report.Probes = append(report.Probes, ep)
		if ep.Verdict == domain.LayerFail {
			report.OverallVerdict = domain.LayerFail
			report.OverallLevel = domain.VerifyFailed
		} else if report.OverallVerdict == domain.LayerSkipped {
			report.OverallVerdict = ep.Verdict
			report.OverallLevel = domain.VerifyUnitTest
		}
	}
	if sealProbe != nil {
		report.Probes = append(report.Probes, *sealProbe)
		if report.OverallVerdict == domain.LayerSkipped {
			report.OverallVerdict = domain.LayerPass
			report.OverallLevel = domain.VerifyLiveUI
		}
	}

	return validateOutput{
		ValidationReport: report,
		DashboardURL:     s.dashboardURL("validation"),
	}, nil
}

func unwrapJSONPayload(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return nil, err
		}
		return []byte(str), nil
	}
	return trimmed, nil
}

type shipStackInput struct {
	Repo           domain.RepoRef     `json:"repo"`
	Numbers        []int              `json:"numbers"`
	Ceiling        *int               `json:"ceiling"`
	Live           bool               `json:"live"`
	MergeMethod    domain.MergeMethod `json:"mergeMethod"`
	Actor          string             `json:"actor"`
	ProdPolicyLock *bool              `json:"prodPolicyLock"`
	policyOverrides
}

type shipOutput struct {
	domain.ShipReport
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleShipStack(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in shipStackInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.ProdPolicyLock != nil && !*in.ProdPolicyLock {
		return nil, errors.New("cannot disable ProdPolicyLock")
	}
	if in.Ceiling != nil && *in.Ceiling <= 0 {
		return nil, errors.New("ceiling must be positive")
	}
	if in.MergeMethod != "" &&
		in.MergeMethod != domain.MergeMethodSquash &&
		in.MergeMethod != domain.MergeMethodMerge &&
		in.MergeMethod != domain.MergeMethodRebase {
		return nil, fmt.Errorf("invalid mergeMethod %q: expected squash, merge, or rebase", in.MergeMethod)
	}

	forge, err := s.requireForge(in.Repo)
	if err != nil {
		return nil, err
	}
	cfg, err := s.buildPolicyConfig(ctx, store, in.policyOverrides)
	if err != nil {
		return nil, err
	}
	cfg.ProdPolicyLock = true

	entries, err := s.loadStackEntries(ctx, store, forge, in.Repo, in.Numbers)
	if err != nil {
		return nil, err
	}
	if in.Ceiling != nil {
		entries, err = policy.SliceStackToCeiling(entries, *in.Ceiling)
		if err != nil {
			return nil, err
		}
	}

	andon, err := store.GetAndon(ctx)
	if err != nil {
		return nil, err
	}
	decision := policy.NewEngine().EvaluateStack(entries, cfg, andon)
	executeLive := in.Live && decision.EffectiveTrust == domain.TrustAuto && !isProdTarget(cfg, entries)

	shipper := ship.NewShipper(forge, store)
	report, err := shipper.Ship(ctx, in.Repo, entries, ship.ShipOptions{
		PolicyConfig: cfg,
		Live:         executeLive,
		MergeMethod:  in.MergeMethod,
		Actor:        strings.TrimSpace(in.Actor),
	})
	if err != nil {
		return nil, err
	}

	return shipOutput{
		ShipReport:   report,
		DashboardURL: s.dashboardRepoURL(in.Repo),
	}, nil
}

func isProdTarget(cfg domain.PolicyConfig, entries []domain.StackEntry) bool {
	if cfg.Env == domain.EnvProd {
		return true
	}
	for _, entry := range entries {
		if entry.CR.State == domain.CRMerged {
			continue
		}
		if domain.IsProtectedBranch(entry.CR.BaseBranch, cfg.ProtectedBranches) {
			return true
		}
	}
	return false
}

type ketchupBriefingInput struct {
	Repo                 domain.RepoRef `json:"repo"`
	Numbers              []int          `json:"numbers"`
	AdditionalProofLinks []string       `json:"additionalProofLinks"`
	IncludeShipPlan      *bool          `json:"includeShipPlan"`
	policyOverrides
}

type ketchupOutput struct {
	domain.KetchupBriefing
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleKetchupBriefing(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	policyEval, err := s.requirePolicy()
	if err != nil {
		return nil, err
	}
	var in ketchupBriefingInput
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
	entries, err := s.loadStackEntries(ctx, store, forge, in.Repo, in.Numbers)
	if err != nil {
		return nil, err
	}
	andon, err := store.GetAndon(ctx)
	if err != nil {
		return nil, err
	}

	dec := policyEval.EvaluateStack(entries, cfg, andon)

	var shipPlanPtr *domain.ShipReport
	includeShipPlan := in.IncludeShipPlan == nil || *in.IncludeShipPlan
	if includeShipPlan {
		plan, shipErr := ship.NewShipper(forge, store).Ship(ctx, in.Repo, entries, ship.ShipOptions{
			PolicyConfig: cfg,
			Live:         false,
		})
		if shipErr == nil {
			shipPlanPtr = &plan
		}
	}

	briefing := ship.BuildKetchupBriefing(in.Repo, entries, dec, ship.KetchupOptions{
		PolicyConfig:         cfg,
		DashboardURL:         s.dashboardRepoURL(in.Repo),
		AdditionalProofLinks: in.AdditionalProofLinks,
		ShipReport:           shipPlanPtr,
	})

	return ketchupOutput{
		KetchupBriefing: briefing,
		DashboardURL:    s.dashboardRepoURL(in.Repo),
	}, nil
}

func (s *Server) loadStackEntries(
	ctx context.Context,
	store domain.Store,
	forge domain.ForgeAdapter,
	repo domain.RepoRef,
	numbers []int,
) ([]domain.StackEntry, error) {
	var crs []domain.ChangeRequest
	if len(numbers) > 0 {
		seen := make(map[int]bool, len(numbers))
		crs = make([]domain.ChangeRequest, 0, len(numbers))
		for _, num := range numbers {
			if num <= 0 {
				return nil, fmt.Errorf("invalid CR number %d: must be positive", num)
			}
			if seen[num] {
				continue
			}
			seen[num] = true
			cr, err := forge.GetChangeRequest(ctx, repo, num)
			if err != nil {
				return nil, err
			}
			crs = append(crs, cr)
		}
	} else {
		listed, err := forge.ListOpenChangeRequests(ctx, repo)
		if err != nil {
			return nil, err
		}
		crs = orderStackCRs(listed)
	}

	entries := make([]domain.StackEntry, len(crs))
	for i, cr := range crs {
		verdict, err := s.resolveVerdictForCR(ctx, store, repo, cr)
		if err != nil {
			return nil, err
		}
		entries[i] = domain.StackEntry{CR: cr, Verdict: verdict}
	}
	return entries, nil
}

type exportBundleInput struct {
	Repo             domain.RepoRef           `json:"repo"`
	OutDir           string                   `json:"outDir"`
	ReviewMatrix     *domain.ReviewMatrix     `json:"reviewMatrix"`
	ValidationReport *domain.ValidationReport `json:"validationReport"`
	GitOpsGate       *sgts.GitOpsGateReport   `json:"gitopsGate"`
	StackOpsReport   *sgts.StackOpsReport     `json:"stackopsReport"`
	KetchupBriefing  *domain.KetchupBriefing  `json:"ketchupBriefing"`
	SBOMSLSA         *sgts.SBOMSLSAReceipt    `json:"sbomSlsa"`
	Decisions        []domain.DecisionRow     `json:"decisions"`
	Verify           *bool                    `json:"verify"`
}

type exportBundleOutput struct {
	domain.BundleManifest
	OutDir       string `json:"outDir"`
	Verified     bool   `json:"verified"`
	DashboardURL string `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleExportBundle(ctx context.Context, args json.RawMessage) (any, error) {
	store, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	var in exportBundleInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if err := in.Repo.Validate(); err != nil {
		return nil, err
	}
	outDir := strings.TrimSpace(in.OutDir)
	if outDir == "" {
		return nil, errors.New("outDir is required")
	}

	manifest, err := sgts.ExportAuditBundle(ctx, outDir, sgts.BundleInput{
		Repo:             in.Repo,
		Decisions:        in.Decisions,
		Store:            store,
		ReviewMatrix:     in.ReviewMatrix,
		ValidationReport: in.ValidationReport,
		GitOpsGate:       in.GitOpsGate,
		StackOpsReport:   in.StackOpsReport,
		KetchupBriefing:  in.KetchupBriefing,
		SBOMSLSA:         in.SBOMSLSA,
	})
	if err != nil {
		return nil, err
	}

	verified := false
	if in.Verify == nil || *in.Verify {
		if err := sgts.VerifyAuditBundle(outDir); err != nil {
			return nil, fmt.Errorf("verify exported audit bundle: %w", err)
		}
		verified = true
	}

	return exportBundleOutput{
		BundleManifest: manifest,
		OutDir:         outDir,
		Verified:       verified,
		DashboardURL:   s.dashboardRepoURL(in.Repo),
	}, nil
}

type formalCheckInput struct {
	Machine              string `json:"machine"`
	SyncCommitSHA        string `json:"syncCommitSha"`
	RepoDir              string `json:"repoDir"`
	TLCJar               string `json:"tlcJar"`
	CheckTLA             *bool  `json:"checkTla"`
	CheckLean            *bool  `json:"checkLean"`
	IncludeMermaid       *bool  `json:"includeMermaid"`
	IncludeTLA           *bool  `json:"includeTla"`
	ReplayCounterexample *bool  `json:"replayCounterexample"`
}

type formalCheckOutput struct {
	domain.FormalCheckReport
	Replay       *formal.ReplayResult    `json:"replay,omitempty"`
	TLACheck     *formal.TLACheckResult  `json:"tlaCheck,omitempty"`
	LeanCheck    *formal.LeanCheckResult `json:"leanCheck,omitempty"`
	DashboardURL string                  `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleFormalCheck(ctx context.Context, args json.RawMessage) (any, error) {
	var in formalCheckInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}

	machine := strings.TrimSpace(in.Machine)
	if machine == "" {
		machine = formal.MachineReleaseStack
	}

	syncSHA := strings.TrimSpace(in.SyncCommitSHA)
	report, err := formal.CheckWithFalsifiability(machine, syncSHA)
	if err != nil {
		return nil, err
	}

	var replayPtr *formal.ReplayResult
	if in.ReplayCounterexample != nil && *in.ReplayCounterexample &&
		machine == formal.MachineReleaseStack && len(report.Counterexample) > 0 {
		res, err := formal.ReplayCounterexample(report.Counterexample)
		if err != nil {
			return nil, err
		}
		replayPtr = &res
	}

	var tlaPtr *formal.TLACheckResult
	var leanPtr *formal.LeanCheckResult
	repoDir := strings.TrimSpace(in.RepoDir)
	if repoDir != "" {
		wantTLA := in.CheckTLA == nil || *in.CheckTLA
		wantLean := in.CheckLean == nil || *in.CheckLean
		if wantTLA {
			tlaRes, tlaErr := formal.RunTLACheck(ctx, formal.TLACheckRequest{
				RepoRoot:        repoDir,
				TLCJarPath:      strings.TrimSpace(in.TLCJar),
				ExpectedSyncSHA: syncSHA,
			})
			if tlaErr != nil {
				return nil, tlaErr
			}
			tlaPtr = &tlaRes
		}
		if wantLean {
			leanRes, leanErr := formal.RunLeanCheck(ctx, formal.LeanCheckRequest{
				RepoRoot:        repoDir,
				ExpectedSyncSHA: syncSHA,
			})
			if leanErr != nil {
				return nil, leanErr
			}
			leanPtr = &leanRes
		}
	}

	if in.IncludeMermaid != nil && !*in.IncludeMermaid {
		report.MermaidDiagram = ""
	}
	if in.IncludeTLA != nil && !*in.IncludeTLA {
		report.TLASpec = ""
	}

	return formalCheckOutput{
		FormalCheckReport: report,
		Replay:            replayPtr,
		TLACheck:          tlaPtr,
		LeanCheck:         leanPtr,
		DashboardURL:      s.dashboardURL("formal"),
	}, nil
}

type correctMineInput struct {
	Limit                 *int                        `json:"limit"`
	Decisions             []domain.DecisionRow        `json:"decisions"`
	TSVRaw                string                      `json:"tsvRaw"`
	Findings              []domain.ReviewFinding      `json:"findings"`
	ExistingRules         []domain.RuleEnforcementRow `json:"existingRules"`
	IncludeStoreDecisions *bool                       `json:"includeStoreDecisions"`
}

type correctMineOutput struct {
	DecisionCount       int                         `json:"decisionCount"`
	FindingCount        int                         `json:"findingCount"`
	MistakeClasses      []string                    `json:"mistakeClasses"`
	EnforcementRows     []domain.RuleEnforcementRow `json:"enforcementRows"`
	DeletableProseRules []domain.RuleEnforcementRow `json:"deletableProseRules"`
	DashboardURL        string                      `json:"dashboardUrl,omitempty"`
}

func (s *Server) handleCorrectMine(ctx context.Context, args json.RawMessage) (any, error) {
	var in correctMineInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.Limit != nil && *in.Limit < 0 {
		return nil, errors.New("limit must be non-negative")
	}

	includeStore := in.IncludeStoreDecisions == nil || *in.IncludeStoreDecisions
	hasInline := len(in.Decisions) > 0 || strings.TrimSpace(in.TSVRaw) != "" || len(in.Findings) > 0
	if s.deps.Store == nil && !hasInline {
		return nil, errors.New("store dependency is not configured and no inline decisions or findings were supplied")
	}

	var allDecisions []domain.DecisionRow
	if includeStore && s.deps.Store != nil {
		limit := 0
		if in.Limit != nil {
			limit = *in.Limit
		}
		stored, err := s.deps.Store.ListDecisions(ctx, limit)
		if err != nil {
			return nil, err
		}
		allDecisions = append(allDecisions, stored...)
	}
	if strings.TrimSpace(in.TSVRaw) != "" {
		parsed, err := review.ParseDecisionsTSV(in.TSVRaw)
		if err != nil {
			return nil, err
		}
		allDecisions = append(allDecisions, parsed...)
	}
	allDecisions = append(allDecisions, in.Decisions...)

	mined := evolve.MineMistakeClasses(allDecisions, in.Findings)
	existing := in.ExistingRules
	if existing == nil {
		existing = evolve.MatchingRepoProseRules(mined)
	}
	table := evolve.ReconcileEnforcementTable(existing, mined)
	deletable := evolve.DeletableProseRules(table)

	classes := make([]string, 0, len(mined))
	for _, row := range mined {
		if !slices.Contains(classes, row.MistakeClass) {
			classes = append(classes, row.MistakeClass)
		}
	}
	if table == nil {
		table = []domain.RuleEnforcementRow{}
	}
	if deletable == nil {
		deletable = []domain.RuleEnforcementRow{}
	}

	return correctMineOutput{
		DecisionCount:       len(allDecisions),
		FindingCount:        len(in.Findings),
		MistakeClasses:      classes,
		EnforcementRows:     table,
		DeletableProseRules: deletable,
		DashboardURL:        s.dashboardURL("correct"),
	}, nil
}
