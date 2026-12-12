package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

type simCLIFlags struct {
	kind         string
	clusterID    string
	mistakeClass string
	riskSurface  string
	surface      string
	modelServed  string
	outcome      string
	rationale    string
	predicted    string
	observed     string
	deltaTP      int
	deltaFP      int
	deltaFN      int
	deltaCost    int
	iffCond      string
	failMode     string
	summary      string
	evidenceRef  string
	limit        int
	jsonOut      bool
}

func runEvolve(args []string, global globalOpts, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "evolve subcommand requires <sim|gate|prune|dream>")
		return 1
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "sim":
		return runEvolveSIM(args[1:], global, stdout, stderr)
	case "gate":
		return runEvolveGate(args[1:], global, stdout, stderr)
	case "prune":
		return runEvolvePrune(args[1:], global, stdout, stderr)
	case "dream":
		return runEvolveDream(args[1:], global, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown evolve subcommand %q: expected sim, gate, prune, or dream\n", args[0])
		return 1
	}
}

func runEvolveSIM(args []string, global globalOpts, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "evolve sim requires <query|record|sync|export>")
		return 1
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("evolve sim "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	repoDir := fs.String("repo-dir", "", "repository root containing .relman.yaml")
	mirrorDir := fs.String("mirror-dir", "", "override Git-tracked SIM JSONL mirror directory")
	opts := bindSIMFlags(fs)
	if err := fs.Parse(args[1:]); err != nil {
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
	dual := store.NewDualSIMStore(st, resolvedMirror)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch sub {
	case "sync":
		return execSIMSync(ctx, dual, opts.jsonOut, stdout, stderr)
	case "export":
		return execSIMExport(ctx, dual, opts.jsonOut, stdout, stderr)
	case "query":
		return execSIMQuery(ctx, dual, resolvedMirror, opts, stdout, stderr)
	case "record":
		return execSIMRecord(ctx, dual, opts, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown evolve sim action %q: expected query, record, sync, or export\n", sub)
		return 1
	}
}

func bindSIMFlags(fs *flag.FlagSet) *simCLIFlags {
	var o simCLIFlags
	fs.StringVar(&o.clusterID, "cluster", "", "clusterId")
	fs.StringVar(&o.mistakeClass, "mistake-class", "", "mistakeClass")
	fs.StringVar(&o.riskSurface, "risk-surface", "", "riskSurface")
	fs.StringVar(&o.surface, "surface", string(domain.SurfaceLens), "target surface (skill|lens|prose|hook|policy)")
	fs.StringVar(&o.modelServed, "model", "", "served model name")
	fs.StringVar(&o.outcome, "outcome", string(domain.SIMOutcomePromoted), "attempt outcome")
	fs.StringVar(&o.kind, "kind", "attempt", "record kind: attempt or rejection")
	fs.StringVar(&o.rationale, "rationale", "", "causal rationale for attempt")
	fs.StringVar(&o.predicted, "predicted", "", "predicted effect of attempt")
	fs.StringVar(&o.observed, "observed", "", "observed effect of attempt")
	fs.IntVar(&o.deltaTP, "delta-tp", 0, "true positive delta")
	fs.IntVar(&o.deltaFP, "delta-fp", 0, "false positive delta")
	fs.IntVar(&o.deltaFN, "delta-fn", 0, "false negative delta")
	fs.IntVar(&o.deltaCost, "delta-cost", 0, "always-on byte cost delta")
	fs.StringVar(&o.iffCond, "iff", "", "narrowing [iff] condition")
	fs.StringVar(&o.failMode, "failure-mode", string(domain.RejectOverTrigger), "rejection failure mode")
	fs.StringVar(&o.summary, "summary", "", "rejection proposal summary")
	fs.StringVar(&o.evidenceRef, "evidence", "", "rejection evidence reference")
	fs.IntVar(&o.limit, "limit", 50, "maximum records to return")
	fs.BoolVar(&o.jsonOut, "json", false, "emit JSON output")
	return &o
}

func execSIMRecord(ctx context.Context, dual *store.DualSIMStore, opts *simCLIFlags, stdout, stderr io.Writer) int {
	svc, err := evolve.NewSIMService(dual)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if strings.EqualFold(strings.TrimSpace(opts.kind), "rejection") {
		cid := strings.TrimSpace(opts.clusterID)
		if cid == "" && strings.TrimSpace(opts.mistakeClass) != "" {
			cid = evolve.ComputeClusterID(opts.mistakeClass, opts.riskSurface)
		}
		entry, recErr := svc.RecordRejection(ctx, domain.RejectionEntry{
			ClusterID:       cid,
			TargetSurface:   domain.SIMTargetSurface(opts.surface),
			ProposalSummary: opts.summary,
			FailureMode:     domain.RejectionFailureMode(opts.failMode),
			EvidenceRef:     opts.evidenceRef,
			IffCondition:    opts.iffCond,
		})
		if recErr != nil {
			fmt.Fprintln(stderr, recErr)
			return 1
		}
		if opts.jsonOut {
			writeCLIJSON(stdout, entry)
			return 0
		}
		fmt.Fprintf(stdout, "SIM rejection recorded: %s (%s)\n", entry.Fingerprint, entry.FailureMode)
		return 0
	}
	cl, recErr := svc.RecordAttempt(ctx, opts.mistakeClass, opts.riskSurface, domain.SIMAttempt{
		ClusterID:       opts.clusterID,
		TargetSurface:   domain.SIMTargetSurface(opts.surface),
		Rationale:       opts.rationale,
		PredictedEffect: opts.predicted,
		ObservedEffect:  opts.observed,
		DeltaTP:         opts.deltaTP,
		DeltaFP:         opts.deltaFP,
		DeltaFN:         opts.deltaFN,
		DeltaCostBytes:  opts.deltaCost,
		ModelServed:     opts.modelServed,
		IffCondition:    opts.iffCond,
		Outcome:         domain.SIMOutcome(opts.outcome),
	})
	if recErr != nil {
		fmt.Fprintln(stderr, recErr)
		return 1
	}
	if opts.jsonOut {
		writeCLIJSON(stdout, cl)
		return 0
	}
	fmt.Fprintf(stdout, "SIM attempt recorded: cluster=%s occurrences=%d drift=%t\n", cl.ClusterID, cl.Occurrences, cl.ModelDriftFlag)
	return 0
}

func resolveEvolveDataDir(explicit, repoDir string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if strings.TrimSpace(repoDir) != "" {
		return gitctx.DefaultDataDir(repoDir)
	}
	return ""
}

func resolveCLISIMMirror(repoDir, explicitMirror string) (string, error) {
	if trimmed := strings.TrimSpace(explicitMirror); trimmed != "" {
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

func execSIMSync(ctx context.Context, dual *store.DualSIMStore, jsonOut bool, stdout, stderr io.Writer) int {
	stats, err := dual.SyncFromMirror(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if jsonOut {
		writeCLIJSON(stdout, stats)
		return 0
	}
	fmt.Fprintf(stdout, "SIM sync complete: clusters=%d attempts=%d rejections=%d traces=%d\n",
		stats.Clusters, stats.Attempts, stats.Rejections, stats.ReplayTraces)
	return 0
}

func execSIMExport(ctx context.Context, dual *store.DualSIMStore, jsonOut bool, stdout, stderr io.Writer) int {
	stats, err := dual.ExportToMirror(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if jsonOut {
		writeCLIJSON(stdout, stats)
		return 0
	}
	fmt.Fprintf(stdout, "SIM export complete: clusters=%d attempts=%d rejections=%d traces=%d\n",
		stats.Clusters, stats.Attempts, stats.Rejections, stats.ReplayTraces)
	return 0
}

func execSIMQuery(
	ctx context.Context,
	dual *store.DualSIMStore,
	mirrorDir string,
	opts *simCLIFlags,
	stdout, stderr io.Writer,
) int {
	if mirrorDir != "" {
		if _, err := dual.SyncFromMirror(ctx); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	svc, err := evolve.NewSIMService(dual)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	res, err := svc.Query(ctx, domain.SIMQueryFilter{
		ClusterID:     opts.clusterID,
		MistakeClass:  opts.mistakeClass,
		TargetSurface: domain.SIMTargetSurface(opts.surface),
		ModelServed:   opts.modelServed,
		Limit:         opts.limit,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if jsonOut := opts.jsonOut; jsonOut {
		writeCLIJSON(stdout, res)
		return 0
	}
	fmt.Fprintf(stdout, "SIM query: clusters=%d attempts=%d rejections=%d\n",
		len(res.Clusters), len(res.Attempts), len(res.Rejections))
	return 0
}
