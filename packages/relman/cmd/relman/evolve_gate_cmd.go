package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

func runEvolveGate(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("evolve gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	repoDir := fs.String("repo-dir", "", "repository root containing .relman.yaml")
	mirrorDir := fs.String("mirror-dir", "", "override Git-tracked SIM JSONL mirror directory")
	reqPath := fs.String("request", "", "path to JSON HarnessGateRequest payload")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if strings.TrimSpace(*reqPath) == "" {
		fmt.Fprintln(stderr, "--request <json-file> is required")
		return 1
	}
	raw, err := os.ReadFile(*reqPath)
	if err != nil {
		fmt.Fprintf(stderr, "read request %s: %v\n", *reqPath, err)
		return 1
	}
	var req evolve.HarnessGateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		fmt.Fprintf(stderr, "decode request %s: %v\n", *reqPath, err)
		return 1
	}

	st, err := openStoreForCLI(resolveEvolveDataDir(*dataDir, *repoDir), *tsvFlag, global)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer st.Close()

	resolvedMirror, err := resolveCLISIMMirror(*repoDir, *mirrorDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dual := store.NewDualSIMStore(st, resolvedMirror)
	if resolvedMirror != "" {
		if _, syncErr := dual.SyncFromMirror(ctx); syncErr != nil {
			fmt.Fprintln(stderr, syncErr)
			return 1
		}
	}
	svc, err := evolve.NewSIMService(dual)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	out, err := evolve.RunHarnessEvolutionGate(ctx, svc, req)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *jsonOut {
		writeCLIJSON(stdout, out)
	} else {
		fmt.Fprintf(stdout, "Evolve gate verdict: %s (evolve_delta=%.4f mean_hurt=%.4f)\n",
			out.Verdict.Decision, out.Verdict.EvolveReport.DeltaScore, out.Verdict.EvolveReport.MeanHurt)
		if out.KetchupMarkdown != "" {
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, out.KetchupMarkdown)
		}
	}
	if out.Verdict.Decision != evolve.GatePromotePendingKetchup {
		return 2
	}
	return 0
}

func runEvolvePrune(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("evolve prune", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	repoDir := fs.String("repo-dir", "", "repository root containing .relman.yaml")
	mirrorDir := fs.String("mirror-dir", "", "override Git-tracked SIM JSONL mirror directory")
	staleThreshold := fs.Int("stale-threshold", 3, "minimum attempts before flagging zero-hit prose rules")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	st, err := openStoreForCLI(resolveEvolveDataDir(*dataDir, *repoDir), *tsvFlag, global)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer st.Close()

	resolvedMirror, err := resolveCLISIMMirror(*repoDir, *mirrorDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dual := store.NewDualSIMStore(st, resolvedMirror)
	if resolvedMirror != "" {
		if _, syncErr := dual.SyncFromMirror(ctx); syncErr != nil {
			fmt.Fprintln(stderr, syncErr)
			return 1
		}
	}
	decisions, err := st.ListDecisions(ctx, 0)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	attempts, err := dual.ListSIMAttempts(ctx, domain.SIMQueryFilter{})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	mined := evolve.MineMistakeClasses(decisions, nil)
	table := evolve.ReconcileEnforcementTable(evolve.MatchingRepoProseRules(mined), mined)
	recs := evolve.RecommendL1Pruning(table, attempts, *staleThreshold)
	if *jsonOut {
		writeCLIJSON(stdout, recs)
		return 0
	}
	fmt.Fprintf(stdout, "L1 pruning recommendations: %d\n", len(recs))
	for _, r := range recs {
		fmt.Fprintf(stdout, "- [%s] %s (%s): %s\n", r.Status, r.MistakeClass, r.TargetFile, r.Reason)
	}
	return 0
}

type dreamCLIRequest struct {
	Baseline   domain.ReplayPolicy     `json:"baseline"`
	Candidates []domain.ReplayPolicy   `json:"candidates"`
	Traces     []domain.ReplayTrace    `json:"traces,omitempty"`
	Config     evolve.DreamReplayConfig `json:"config,omitempty"`
	Limit      int                     `json:"limit,omitempty"`
}

func runEvolveDream(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("evolve dream", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	repoDir := fs.String("repo-dir", "", "repository root containing .relman.yaml")
	mirrorDir := fs.String("mirror-dir", "", "override Git-tracked SIM JSONL mirror directory")
	reqPath := fs.String("request", "", "path to JSON DreamReplay request payload")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if strings.TrimSpace(*reqPath) == "" {
		fmt.Fprintln(stderr, "--request <json-file> is required")
		return 1
	}
	raw, err := os.ReadFile(*reqPath)
	if err != nil {
		fmt.Fprintf(stderr, "read dream request %s: %v\n", *reqPath, err)
		return 1
	}
	var req dreamCLIRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		fmt.Fprintf(stderr, "decode dream request %s: %v\n", *reqPath, err)
		return 1
	}

	traces := req.Traces
	if len(traces) == 0 {
		st, err := openStoreForCLI(resolveEvolveDataDir(*dataDir, *repoDir), *tsvFlag, global)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer st.Close()
		resolvedMirror, err := resolveCLISIMMirror(*repoDir, *mirrorDir)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		dual := store.NewDualSIMStore(st, resolvedMirror)
		if resolvedMirror != "" {
			if _, syncErr := dual.SyncFromMirror(ctx); syncErr != nil {
				fmt.Fprintln(stderr, syncErr)
				return 1
			}
		}
		loaded, err := dual.ListReplayTraces(ctx, req.Limit)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		traces = loaded
	}

	report, err := evolve.EvaluateReplayCandidates(traces, req.Baseline, req.Candidates, req.Config)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *jsonOut {
		writeCLIJSON(stdout, report)
		return 0
	}
	bestName := "none"
	if report.BestPolicy != nil {
		bestName = report.BestPolicy.PolicyName
	}
	fmt.Fprintf(stdout, "Dream replay complete: total=%d train=%d val=%d best=%s\n",
		report.TotalTraces, report.TrainTraces, report.ValTraces, bestName)
	return 0
}
