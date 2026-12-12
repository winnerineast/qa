package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func (s *Server) evolveTools() []toolEntry {
	boolPtr := func(b bool) *bool { return &b }
	return []toolEntry{
		{
			def: ToolDefinition{
				Name:        "relman_sim_query",
				Description: "Query Self-Improvement Memory (SIM) clusters, causal attempts, rejection ledger entries, and cross-model drift status.",
				InputSchema: simQuerySchema(),
				Annotations: &ToolAnnotations{
					Title:        "Query SIM Causal Memory",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleSIMQuery,
		},
		{
			def: ToolDefinition{
				Name:        "relman_sim_record",
				Description: "Record a Self-Improvement Memory (SIM) causal attempt or rejection ledger entry to SQLite and Git JSONL mirror.",
				InputSchema: simRecordSchema(),
				Annotations: &ToolAnnotations{
					Title:        "Record SIM Causal Memory",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleSIMRecord,
		},
		{
			def: ToolDefinition{
				Name:        "relman_evolve_gate",
				Description: "Evaluate a candidate harness/skill/lens edit through Kernel Guard, RRSI Leakage Critic, Paired Regret, Soft-HURT, L2 byte budget, and RejectionLedger.",
				InputSchema: evolveGateSchema(),
				Annotations: &ToolAnnotations{
					Title:        "Evaluate Harness Evolution Gate",
					ReadOnlyHint: boolPtr(false),
				},
			},
			handler: s.handleEvolveGate,
		},
		{
			def: ToolDefinition{
				Name:        "relman_dream_replay",
				Description: "Evaluate candidate review scheduler policies off-policy over chronological sanitized replay traces with time-split Pareto optimization.",
				InputSchema: dreamReplaySchema(),
				Annotations: &ToolAnnotations{
					Title:        "Run Dream-RSI Offline Replay",
					ReadOnlyHint: boolPtr(true),
				},
			},
			handler: s.handleDreamReplay,
		},
	}
}

func dreamReplaySchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"baseline", "candidates"},
		"properties": map[string]any{
			"baseline":     map[string]any{"type": "object"},
			"candidates":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"traces":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"config":       map[string]any{"type": "object"},
			"limit":        map[string]any{"type": "integer", "minimum": 0},
			"repoDir":      map[string]any{"type": "string"},
			"simMirrorDir": map[string]any{"type": "string"},
		},
	}
}

type dreamReplayInput struct {
	Baseline     domain.ReplayPolicy     `json:"baseline"`
	Candidates   []domain.ReplayPolicy   `json:"candidates"`
	Traces       []domain.ReplayTrace    `json:"traces"`
	Config       evolve.DreamReplayConfig `json:"config"`
	Limit        int                     `json:"limit"`
	RepoDir      string                  `json:"repoDir"`
	SIMMirrorDir string                  `json:"simMirrorDir"`
}

func evolveGateSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"gateRequest"},
		"properties": map[string]any{
			"clusterId":       map[string]any{"type": "string"},
			"mistakeClass":    map[string]any{"type": "string"},
			"riskSurface":     map[string]any{"type": "string"},
			"targetSurface":   map[string]any{"type": "string", "enum": []string{"skill", "lens", "prose", "hook", "policy"}},
			"proposalSummary": map[string]any{"type": "string"},
			"rationale":       map[string]any{"type": "string"},
			"predictedEffect": map[string]any{"type": "string"},
			"iffCondition":    map[string]any{"type": "string"},
			"modelRequested":  map[string]any{"type": "string"},
			"modelServed":     map[string]any{"type": "string"},
			"hostRuntime":     map[string]any{"type": "string"},
			"recordToSim":     map[string]any{"type": "boolean"},
			"gateConfig":      map[string]any{"type": "object"},
			"gateRequest":     map[string]any{"type": "object"},
			"repoDir":         map[string]any{"type": "string"},
			"simMirrorDir":    map[string]any{"type": "string"},
		},
	}
}

type evolveGateInput struct {
	evolve.HarnessGateRequest
	RepoDir      string `json:"repoDir"`
	SIMMirrorDir string `json:"simMirrorDir"`
}

func simQuerySchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"clusterId":     map[string]any{"type": "string"},
			"mistakeClass":  map[string]any{"type": "string"},
			"targetSurface": map[string]any{"type": "string", "enum": []string{"skill", "lens", "prose", "hook", "policy"}},
			"modelServed":   map[string]any{"type": "string"},
			"outcome":       map[string]any{"type": "string", "enum": []string{"promoted", "rejected", "superseded", "observed"}},
			"limit":         map[string]any{"type": "integer", "minimum": 0},
			"repoDir":       map[string]any{"type": "string"},
			"simMirrorDir":  map[string]any{"type": "string"},
		},
	}
}

func simRecordSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"kind", "targetSurface"},
		"properties": map[string]any{
			"kind":            map[string]any{"type": "string", "enum": []string{"attempt", "rejection"}},
			"clusterId":       map[string]any{"type": "string"},
			"mistakeClass":    map[string]any{"type": "string"},
			"riskSurface":     map[string]any{"type": "string"},
			"attemptId":       map[string]any{"type": "string"},
			"targetSurface":   map[string]any{"type": "string", "enum": []string{"skill", "lens", "prose", "hook", "policy"}},
			"patchHash":       map[string]any{"type": "string"},
			"rationale":       map[string]any{"type": "string"},
			"predictedEffect": map[string]any{"type": "string"},
			"observedEffect":  map[string]any{"type": "string"},
			"deltaTp":         map[string]any{"type": "integer"},
			"deltaFp":         map[string]any{"type": "integer"},
			"deltaFn":         map[string]any{"type": "integer"},
			"deltaCostBytes":  map[string]any{"type": "integer"},
			"modelRequested":  map[string]any{"type": "string"},
			"modelServed":     map[string]any{"type": "string"},
			"hostRuntime":     map[string]any{"type": "string"},
			"iffCondition":    map[string]any{"type": "string"},
			"outcome":         map[string]any{"type": "string", "enum": []string{"promoted", "rejected", "superseded", "observed"}},
			"proposalSummary": map[string]any{"type": "string"},
			"failureMode":     map[string]any{"type": "string", "enum": []string{"regression", "over_trigger", "leakage", "cost_bloat", "kernel_touch", "shared_assumption"}},
			"evidenceRef":     map[string]any{"type": "string"},
			"fingerprint":     map[string]any{"type": "string"},
			"repoDir":         map[string]any{"type": "string"},
			"simMirrorDir":    map[string]any{"type": "string"},
		},
	}
}

type simQueryInput struct {
	ClusterID     string                  `json:"clusterId"`
	MistakeClass  string                  `json:"mistakeClass"`
	TargetSurface domain.SIMTargetSurface `json:"targetSurface"`
	ModelServed   string                  `json:"modelServed"`
	Outcome       domain.SIMOutcome       `json:"outcome"`
	Limit         int                     `json:"limit"`
	RepoDir       string                  `json:"repoDir"`
	SIMMirrorDir  string                  `json:"simMirrorDir"`
}

type simRecordInput struct {
	Kind            string                      `json:"kind"`
	ClusterID       string                      `json:"clusterId"`
	MistakeClass    string                      `json:"mistakeClass"`
	RiskSurface     string                      `json:"riskSurface"`
	AttemptID       string                      `json:"attemptId"`
	TargetSurface   domain.SIMTargetSurface     `json:"targetSurface"`
	PatchHash       string                      `json:"patchHash"`
	Rationale       string                      `json:"rationale"`
	PredictedEffect string                      `json:"predictedEffect"`
	ObservedEffect  string                      `json:"observedEffect"`
	DeltaTP         int                         `json:"deltaTp"`
	DeltaFP         int                         `json:"deltaFp"`
	DeltaFN         int                         `json:"deltaFn"`
	DeltaCostBytes  int                         `json:"deltaCostBytes"`
	ModelRequested  string                      `json:"modelRequested"`
	ModelServed     string                      `json:"modelServed"`
	HostRuntime     string                      `json:"hostRuntime"`
	IffCondition    string                      `json:"iffCondition"`
	Outcome         domain.SIMOutcome           `json:"outcome"`
	ProposalSummary string                      `json:"proposalSummary"`
	FailureMode     domain.RejectionFailureMode `json:"failureMode"`
	EvidenceRef     string                      `json:"evidenceRef"`
	Fingerprint     string                      `json:"fingerprint"`
	RepoDir         string                      `json:"repoDir"`
	SIMMirrorDir    string                      `json:"simMirrorDir"`
}

type simRecordOutput struct {
	Kind      string                 `json:"kind"`
	Cluster   *domain.SIMCluster     `json:"cluster,omitempty"`
	Rejection *domain.RejectionEntry `json:"rejection,omitempty"`
	MirrorDir string                 `json:"mirrorDir,omitempty"`
}

func (s *Server) handleSIMQuery(ctx context.Context, args json.RawMessage) (any, error) {
	var in simQueryInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	simSt := s.simStore()
	if simSt == nil {
		return nil, errors.New("SIM store is not configured")
	}
	mirrorDir, err := resolveSIMMirrorDir(in.RepoDir, in.SIMMirrorDir)
	if err != nil {
		return nil, err
	}
	dual := store.NewDualSIMStore(simSt, mirrorDir)
	if mirrorDir != "" {
		if _, syncErr := dual.SyncFromMirror(ctx); syncErr != nil {
			return nil, syncErr
		}
	}
	svc, err := evolve.NewSIMService(dual)
	if err != nil {
		return nil, err
	}
	return svc.Query(ctx, domain.SIMQueryFilter{
		ClusterID:     in.ClusterID,
		MistakeClass:  in.MistakeClass,
		TargetSurface: in.TargetSurface,
		ModelServed:   in.ModelServed,
		Outcome:       in.Outcome,
		Limit:         in.Limit,
	})
}

func (s *Server) handleSIMRecord(ctx context.Context, args json.RawMessage) (any, error) {
	var in simRecordInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	simSt := s.simStore()
	if simSt == nil {
		return nil, errors.New("SIM store is not configured")
	}
	mirrorDir, err := resolveSIMMirrorDir(in.RepoDir, in.SIMMirrorDir)
	if err != nil {
		return nil, err
	}
	dual := store.NewDualSIMStore(simSt, mirrorDir)
	svc, err := evolve.NewSIMService(dual)
	if err != nil {
		return nil, err
	}

	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	switch kind {
	case "attempt":
		cluster, recErr := svc.RecordAttempt(ctx, in.MistakeClass, in.RiskSurface, domain.SIMAttempt{
			AttemptID:       in.AttemptID,
			ClusterID:       in.ClusterID,
			TargetSurface:   in.TargetSurface,
			PatchHash:       in.PatchHash,
			Rationale:       in.Rationale,
			PredictedEffect: in.PredictedEffect,
			ObservedEffect:  in.ObservedEffect,
			DeltaTP:         in.DeltaTP,
			DeltaFP:         in.DeltaFP,
			DeltaFN:         in.DeltaFN,
			DeltaCostBytes:  in.DeltaCostBytes,
			ModelRequested:  in.ModelRequested,
			ModelServed:     in.ModelServed,
			HostRuntime:     in.HostRuntime,
			IffCondition:    in.IffCondition,
			Outcome:         in.Outcome,
		})
		if recErr != nil {
			return nil, recErr
		}
		return simRecordOutput{Kind: "attempt", Cluster: &cluster, MirrorDir: mirrorDir}, nil
	case "rejection":
		cid := strings.TrimSpace(in.ClusterID)
		if cid == "" && strings.TrimSpace(in.MistakeClass) != "" {
			cid = evolve.ComputeClusterID(in.MistakeClass, in.RiskSurface)
		}
		entry, recErr := svc.RecordRejection(ctx, domain.RejectionEntry{
			Fingerprint:     in.Fingerprint,
			ClusterID:       cid,
			TargetSurface:   in.TargetSurface,
			ProposalSummary: in.ProposalSummary,
			FailureMode:     in.FailureMode,
			EvidenceRef:     in.EvidenceRef,
			IffCondition:    in.IffCondition,
		})
		if recErr != nil {
			return nil, recErr
		}
		return simRecordOutput{Kind: "rejection", Rejection: &entry, MirrorDir: mirrorDir}, nil
	default:
		return nil, errors.New("kind must be 'attempt' or 'rejection'")
	}
}

func (s *Server) handleEvolveGate(ctx context.Context, args json.RawMessage) (any, error) {
	var in evolveGateInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	var simSvc *evolve.SIMService
	if simSt := s.simStore(); simSt != nil {
		mirrorDir, err := resolveSIMMirrorDir(in.RepoDir, in.SIMMirrorDir)
		if err != nil {
			return nil, err
		}
		dual := store.NewDualSIMStore(simSt, mirrorDir)
		if mirrorDir != "" {
			if _, syncErr := dual.SyncFromMirror(ctx); syncErr != nil {
				return nil, syncErr
			}
		}
		svc, err := evolve.NewSIMService(dual)
		if err != nil {
			return nil, err
		}
		simSvc = svc
	}
	return evolve.RunHarnessEvolutionGate(ctx, simSvc, in.HarnessGateRequest)
}

func (s *Server) handleDreamReplay(ctx context.Context, args json.RawMessage) (any, error) {
	var in dreamReplayInput
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	traces := in.Traces
	if len(traces) == 0 {
		simSt := s.simStore()
		if simSt == nil {
			return nil, errors.New("SIM store or inline traces must be provided")
		}
		mirrorDir, err := resolveSIMMirrorDir(in.RepoDir, in.SIMMirrorDir)
		if err != nil {
			return nil, err
		}
		dual := store.NewDualSIMStore(simSt, mirrorDir)
		if mirrorDir != "" {
			if _, syncErr := dual.SyncFromMirror(ctx); syncErr != nil {
				return nil, syncErr
			}
		}
		loaded, err := dual.ListReplayTraces(ctx, in.Limit)
		if err != nil {
			return nil, err
		}
		traces = loaded
	}
	return evolve.EvaluateReplayCandidates(traces, in.Baseline, in.Candidates, in.Config)
}

func resolveSIMMirrorDir(repoDir, explicitMirror string) (string, error) {
	if trimmed := strings.TrimSpace(explicitMirror); trimmed != "" {
		if strings.TrimSpace(repoDir) != "" && !filepath.IsAbs(trimmed) {
			return filepath.Join(repoDir, filepath.FromSlash(trimmed)), nil
		}
		return trimmed, nil
	}
	trimmedRepo := strings.TrimSpace(repoDir)
	if trimmedRepo == "" {
		return "", nil
	}
	cfg, found, err := gitctx.LoadRepoConfig(trimmedRepo)
	if err != nil {
		return "", err
	}
	rel := ".relman/sim"
	if found && strings.TrimSpace(cfg.SIMMirrorDir) != "" {
		rel = strings.TrimSpace(cfg.SIMMirrorDir)
	}
	if filepath.IsAbs(rel) {
		return rel, nil
	}
	return filepath.Join(trimmedRepo, filepath.FromSlash(rel)), nil
}
