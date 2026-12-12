package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/ship"
)

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	visited := make(map[string]bool)
	if fs == nil {
		return visited
	}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	return visited
}

func splitCSVFlags(raw string) []string {
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func mergeUniqueStrings(groups ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, item := range group {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func resolveCLIGitContext(workDir string) gitctx.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return gitctx.Discover(ctx, workDir)
}

func resolveRepoFromFlagsOrGit(
	visited map[string]bool,
	gctx gitctx.Context,
	forgeRaw, hostRaw, repoRaw, baseURL string,
	allowInfer bool,
) (domain.RepoRef, bool, error) {
	inferred := false
	if allowInfer && gctx.Repo != nil {
		if !visited["forge"] && strings.TrimSpace(forgeRaw) == "" {
			forgeRaw = string(gctx.Repo.Forge)
			inferred = true
		}
		if !visited["host"] && strings.TrimSpace(hostRaw) == "" {
			hostRaw = gctx.Repo.Host
			inferred = true
		}
		if !visited["repo"] && strings.TrimSpace(repoRaw) == "" {
			repoRaw = gctx.Repo.FullName()
			inferred = true
		}
	}

	hasCoord := visited["forge"] || visited["host"] || visited["repo"] ||
		strings.TrimSpace(forgeRaw) != "" || strings.TrimSpace(hostRaw) != "" ||
		strings.TrimSpace(repoRaw) != "" || strings.TrimSpace(baseURL) != ""
	if !hasCoord {
		return domain.RepoRef{}, false, fmt.Errorf("forge repository coordinates required (run inside a git repo with origin remote, configure .relman.yaml, or pass --forge/--host/--repo)")
	}
	if strings.TrimSpace(forgeRaw) == "" {
		forgeRaw = string(domain.ForgeGitHub)
	}
	ref, err := parseV2RepoRef(forgeRaw, hostRaw, repoRaw, baseURL)
	if err != nil {
		return domain.RepoRef{}, false, err
	}
	return ref, inferred, nil
}

func applyRepoConfigPolicyDefaults(
	visited map[string]bool,
	cfg gitctx.RepoConfig,
	envStr *string,
	cfLevelInt *int,
	requireVerifier *bool,
) {
	if envStr != nil && !visited["env"] && cfg.Env.Valid() {
		*envStr = string(cfg.Env)
	}
	if cfLevelInt != nil && !visited["cf-level"] && cfg.CFLevel != nil {
		*cfLevelInt = *cfg.CFLevel
	}
	if requireVerifier != nil && !visited["require-verifier"] && cfg.RequireVerifier != nil {
		*requireVerifier = *cfg.RequireVerifier
	}
}

func resolveDataDirForCommand(fs *flag.FlagSet, flagDataDir string, global globalOpts, workDir string) string {
	visited := visitedFlags(fs)
	if visited["data-dir"] || global.dataDirExplicit {
		if strings.TrimSpace(flagDataDir) != "" {
			return flagDataDir
		}
	}
	if strings.TrimSpace(workDir) != "" && workDir != "." && strings.TrimSpace(os.Getenv("RELMAN_DATA_DIR")) == "" {
		return gitctx.DefaultDataDir(workDir)
	}
	if strings.TrimSpace(flagDataDir) != "" {
		return flagDataDir
	}
	return gitctx.DefaultDataDir(workDir)
}

func runCheck(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDirFlag, tsvFlag := registerGlobalFlags(fs, global)
	repoDir := fs.String("repo-dir", ".", "git repository directory to check (defaults to current directory)")
	baseBranch := fs.String("base", "", "base branch override for branch diff comparison")
	staged := fs.Bool("staged", false, "inspect only staged git changes (git diff --cached)")
	allFiles := fs.Bool("all", false, "scan the entire repository instead of local git diffs")
	excludeCSV := fs.String("exclude", "", "comma-separated directory names or relative paths to exclude")
	layersCSV := fs.String("layers", "", "comma-separated review layers to run (defaults to all 7)")
	target := fs.String("target", "", "optional target label override")
	decisionsPath := fs.String("decisions", "", "optional decisions.tsv path for Layer 7 audit-trail")
	auditStore := fs.Bool("audit-store", false, "include stored decisions from relman.db in Layer 7 audit-trail")
	requireTests := fs.Bool("require-tests", false, "require test files in Layer 5 structured review")
	runLinters := fs.Bool("lint", true, "run available local static linters (go vet, ruff, mypy, eslint, tsc, semgrep)")
	lintersCSV := fs.String("linters", "", "comma-separated linter names to run (defaults to auto-detected tools)")
	strict := fs.Bool("strict", false, "exit non-zero when overall review verdict is FAIL")
	strictCorroborated := fs.Bool("strict-corroborated", false, "escalate corroborated non-repro Layer 3 findings to FAIL")
	allowPath := fs.String("allow", "", "path to .relman.allow file suppressing existing debt")
	updateAllowPath := fs.String("update-allow", "", "write current findings to a .relman.allow file and exit 0")
	installMissing := fs.Bool("install-missing", false, "install missing pinned Tier-1 review tools into relman cache before running")
	verbose := fs.Bool("verbose", false, "show passing zero-finding and skipped layers")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	targetDir := strings.TrimSpace(*repoDir)
	if targetDir == "" {
		targetDir = "."
	}
	info, err := os.Stat(targetDir)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(stderr, "invalid --repo-dir %q\n", targetDir)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	gctx := gitctx.Discover(ctx, targetDir)
	excludeDirs := mergeUniqueStrings(gctx.Config.ExcludeDirs, splitCSVFlags(*excludeCSV))
	effectiveDataDir := resolveDataDirForCommand(fs, *dataDirFlag, global, targetDir)

	if *installMissing && *runLinters {
		instCtx, instCancel := context.WithTimeout(context.Background(), 120*time.Second)
		err := ensureMissingTier1Tools(instCtx, targetDir, gctx.Config, []string{"golangci-lint", "ruff"}, stderr)
		instCancel()
		if err != nil {
			fmt.Fprintf(stderr, "install missing review tools: %v\n", err)
			return 1
		}
	}

	var layers []domain.ReviewLayer
	for _, tok := range splitCSVFlags(*layersCSV) {
		layers = append(layers, domain.ReviewLayer(tok))
	}

	var decisions []domain.DecisionRow
	if decPath := strings.TrimSpace(*decisionsPath); decPath != "" {
		data, readErr := os.ReadFile(decPath)
		if readErr != nil {
			fmt.Fprintf(stderr, "read decisions file %q: %v\n", decPath, readErr)
			return 1
		}
		parsed, parseErr := review.ParseDecisionsTSV(string(data))
		if parseErr != nil {
			fmt.Fprintf(stderr, "parse decisions file %q: %v\n", decPath, parseErr)
			return 1
		}
		decisions = parsed
	} else if *auditStore {
		st, stErr := openStoreForCLI(effectiveDataDir, *tsvFlag, global)
		if stErr != nil {
			fmt.Fprintf(stderr, "open store: %v\n", stErr)
			return 1
		}
		defer st.Close()
		stored, listErr := st.ListDecisions(ctx, 0)
		if listErr != nil {
			fmt.Fprintf(stderr, "list stored decisions: %v\n", listErr)
			return 1
		}
		decisions = stored
	}

	targetLabel := strings.TrimSpace(*target)
	if targetLabel == "" {
		if gctx.Repo != nil {
			targetLabel = gctx.Repo.FullName()
		} else if gctx.Branch != "" {
			targetLabel = gctx.Branch
		} else {
			targetLabel = targetDir
		}
	}

	scanRoot := targetDir
	if gctx.IsGitRepo && gctx.RepoRoot != "" {
		scanRoot = gctx.RepoRoot
	}

	var allowList *review.AllowList
	if strings.TrimSpace(*updateAllowPath) == "" {
		resolvedAllow := strings.TrimSpace(*allowPath)
		if resolvedAllow == "" {
			if cfgAllow := strings.TrimSpace(gctx.Config.AllowFile); cfgAllow != "" {
				if filepath.IsAbs(cfgAllow) {
					resolvedAllow = cfgAllow
				} else {
					resolvedAllow = filepath.Join(scanRoot, filepath.FromSlash(cfgAllow))
				}
			}
		}
		if resolvedAllow != "" {
			loaded, allowErr := review.ReadAllowList(resolvedAllow)
			if allowErr != nil {
				fmt.Fprintf(stderr, "read allowlist: %v\n", allowErr)
				return 1
			}
			allowList = loaded
		}
	}

	req := review.ReviewRequest{
		Target:         targetLabel,
		HeadSHA:        gctx.HeadSHA,
		Layers:         layers,
		IncludeSkipped: false,
		ExcludeDirs:    excludeDirs,
		RunLinters:     *runLinters,
		Linters:        splitCSVFlags(*lintersCSV),
		Interrogate: review.InterrogateConfig{
			WorkDir:            scanRoot,
			OpenAIConfigs:      review.OpenAIConfigsFromEnv(),
			StrictCorroborated: *strictCorroborated,
		},
		BlastRadius: review.BlastRadiusConfig{
			RepoRoot:    scanRoot,
			ExcludeDirs: excludeDirs,
			WorkDir:     scanRoot,
		},
		Structured: review.StructuredReviewConfig{
			RequireTests: *requireTests,
		},
		AuditTrail: review.AuditTrailInput{
			Decisions: decisions,
		},
		AllowList: allowList,
	}

	sourceLabel := "full-repo"
	var diffMeta *gitctx.DiffResult
	if *allFiles {
		req.RepoRoot = scanRoot
	} else if gctx.IsGitRepo {
		mode := gitctx.DiffModeAuto
		if *staged {
			mode = gitctx.DiffModeStaged
		}
		diffRes, diffErr := gitctx.CollectLocalDiff(ctx, scanRoot, mode, *baseBranch, excludeDirs)
		if diffErr != nil {
			fmt.Fprintf(stderr, "collect local diff: %v\n", diffErr)
			return 1
		}
		diffMeta = &diffRes
		sourceLabel = diffRes.Source
		if strings.TrimSpace(diffRes.RawDiff) == "" {
			if outAllow := strings.TrimSpace(*updateAllowPath); outAllow != "" {
				al := review.NewAllowListFromFindings(nil)
				if writeErr := al.WriteFile(outAllow); writeErr != nil {
					fmt.Fprintf(stderr, "write allowlist: %v\n", writeErr)
					return 1
				}
				if *jsonOut {
					writeCLIJSON(stdout, map[string]any{"allowFile": outAllow, "entries": 0})
					return 0
				}
				fmt.Fprintf(stdout, "Wrote 0 allowlist entry(s) to %s\n", outAllow)
				return 0
			}
			if *jsonOut {
				writeCLIJSON(stdout, map[string]any{
					"target":         targetLabel,
					"branch":         gctx.Branch,
					"headSha":        gctx.HeadSHA,
					"source":         sourceLabel,
					"overallVerdict": domain.LayerPass,
					"survivingTotal": 0,
					"droppedTotal":   0,
					"skippedFiles":   diffRes.SkippedFiles,
					"summary":        diffRes.EmptyReason,
				})
				return 0
			}
			fmt.Fprintf(stdout, "Check %s (branch: %s | source: %s): CLEAN\n", targetLabel, emptyFallback(gctx.Branch, "detached"), sourceLabel)
			fmt.Fprintf(stdout, "  %s.\n", diffRes.EmptyReason)
			if len(diffRes.SkippedFiles) > 0 {
				fmt.Fprintf(stdout, "  Skipped %d excluded file(s).\n", len(diffRes.SkippedFiles))
			}
			fmt.Fprintln(stdout, `  Tip: run "relman check --all" to scan all tracked files in the repository.`)
			return 0
		}
		req.RawDiff = diffRes.RawDiff
	} else {
		req.RepoRoot = scanRoot
	}

	matrix, err := review.RunReview(ctx, req)
	if err != nil {
		fmt.Fprintf(stderr, "check failed: %v\n", err)
		return 1
	}

	if outAllow := strings.TrimSpace(*updateAllowPath); outAllow != "" {
		al := review.NewAllowListFromMatrix(matrix)
		if writeErr := al.WriteFile(outAllow); writeErr != nil {
			fmt.Fprintf(stderr, "write allowlist: %v\n", writeErr)
			return 1
		}
		if *jsonOut {
			writeCLIJSON(stdout, map[string]any{
				"allowFile": outAllow,
				"entries":   al.Len(),
			})
			return 0
		}
		fmt.Fprintf(stdout, "Wrote %d allowlist entry(s) to %s\n", al.Len(), outAllow)
		return 0
	}

	if *jsonOut {
		if diffMeta != nil {
			writeCLIJSON(stdout, map[string]any{
				"source":       diffMeta.Source,
				"changedFiles": diffMeta.ChangedFiles,
				"skippedFiles": diffMeta.SkippedFiles,
				"matrix":       matrix,
			})
		} else {
			writeCLIJSON(stdout, matrix)
		}
		if *strict && matrix.OverallVerdict == domain.LayerFail {
			return 1
		}
		return 0
	}

	printCompactCheckSummary(stdout, matrix, gctx, sourceLabel, diffMeta, *verbose)
	if *strict && matrix.OverallVerdict == domain.LayerFail {
		return 1
	}
	return 0
}

func printCompactCheckSummary(w io.Writer, matrix domain.ReviewMatrix, gctx gitctx.Context, source string, diffMeta *gitctx.DiffResult, verbose bool) {
	fileCount := 0
	if diffMeta != nil {
		fileCount = len(diffMeta.ChangedFiles)
	}
	extra := ""
	if matrix.AllowedTotal > 0 || matrix.FixedAllowedTotal > 0 {
		extra = fmt.Sprintf(" | allowed=%d", matrix.AllowedTotal)
		if matrix.FixedAllowedTotal > 0 {
			extra += fmt.Sprintf(" | fixedAllowed=%d", matrix.FixedAllowedTotal)
		}
	}
	fmt.Fprintf(w, "Check %s: %s (branch=%s | source=%s | changedFiles=%d | surviving=%d | dropped=%d%s)\n",
		emptyFallback(matrix.Target, "repo"),
		matrix.OverallVerdict,
		emptyFallback(gctx.Branch, "detached"),
		source,
		fileCount,
		matrix.SurvivingTotal,
		matrix.DroppedTotal,
		extra,
	)
	if diffMeta != nil && len(diffMeta.SkippedFiles) > 0 {
		fmt.Fprintf(w, "Excluded files skipped: %d\n", len(diffMeta.SkippedFiles))
	}

	if len(matrix.Attention) > 0 {
		fmt.Fprintln(w, "Attention:")
		for _, item := range matrix.Attention {
			fmt.Fprintf(w, "  ! %s\n", item)
		}
	}

	var cleanLayers []string
	var skippedLayers []string
	for _, lr := range matrix.Layers {
		if lr.Verdict == domain.LayerSkipped {
			if verbose {
				fmt.Fprintf(w, "- [%s] SKIPPED: %s\n", lr.Layer, lr.Summary)
			} else {
				skippedLayers = append(skippedLayers, string(lr.Layer))
			}
			continue
		}
		if len(lr.Findings) == 0 && lr.Verdict == domain.LayerPass && !verbose {
			cleanLayers = append(cleanLayers, string(lr.Layer))
			continue
		}
		hiddenLow := 0
		if lr.Layer == domain.LayerCommentSicko && !verbose {
			lr.Findings, hiddenLow = partitionCommentSickoFindings(lr.Findings)
		}
		fmt.Fprintf(w, "- [%s] %s: %s\n", lr.Layer, lr.Verdict, lr.Summary)
		if hiddenLow > 0 {
			fmt.Fprintf(w, "  ... %d low-severity comment-sicko style hint(s) hidden (pass --verbose or --json for details)\n", hiddenLow)
		}
		for _, f := range lr.Findings {
			loc := ""
			if strings.TrimSpace(f.File) != "" {
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d ", f.File, f.Line)
				} else {
					loc = f.File + " "
				}
			}
			tierBadge := ""
			if strings.TrimSpace(f.EvidenceTier) != "" {
				tierBadge = fmt.Sprintf("[%s] ", strings.ToUpper(strings.TrimSpace(f.EvidenceTier)))
			}
			fmt.Fprintf(w, "  * %s%s[%s] %s\n", loc, tierBadge, emptyFallback(f.Severity, "info"), f.Summary)
			if strings.TrimSpace(f.Picture) != "" {
				for _, line := range strings.Split(strings.TrimRight(f.Picture, "\n"), "\n") {
					fmt.Fprintf(w, "    %s\n", line)
				}
			}
		}
	}
	if len(cleanLayers) > 0 {
		fmt.Fprintf(w, "Clean layers (%d): %s\n", len(cleanLayers), strings.Join(cleanLayers, ", "))
	}
	if len(skippedLayers) > 0 {
		fmt.Fprintf(w, "Skipped layers (%d): %s (pass --verbose for skip reasons)\n", len(skippedLayers), strings.Join(skippedLayers, ", "))
	}
}

func runPR(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDirFlag, tsvFlag := registerGlobalFlags(fs, global)
	crNum := fs.Int("cr", 0, "optional CR/PR number override")
	allPRs := fs.Bool("all", false, "show entire open PR/MR stack instead of scoping to current branch")
	openUI := fs.Bool("ui", false, "start the embedded Web Dashboard for this repository")
	addr := fs.String("addr", "127.0.0.1:8787", "Web UI TCP listen address (used with --ui)")
	withKetchup := fs.Bool("ketchup", false, "also render a visuals-first /ketchup human sign-off briefing")
	forgeStr := fs.String("forge", "", "override forge kind (github or gitlab)")
	host := fs.String("host", "", "override forge hostname")
	repoStr := fs.String("repo", "", "override repository in namespace/name format")
	baseURL := fs.String("base-url", "", "override forge REST API base URL")
	graphQLURL := fs.String("graphql-url", "", "override GitHub GraphQL URL")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
	requireVerifier := fs.Bool("require-verifier", false, "require independent verifier verdict before READY")
	dashboardURL := fs.String("dashboard-url", "", "optional Web Dashboard URL for briefing deep links")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	visited := visitedFlags(fs)
	gctx := resolveCLIGitContext(".")
	applyRepoConfigPolicyDefaults(visited, gctx.Config, envStr, cfLevelInt, requireVerifier)

	if *openUI {
		var uiArgs []string
		effDataDir := resolveDataDirForCommand(fs, *dataDirFlag, global, gctx.WorkDir)
		if effDataDir != "" {
			uiArgs = append(uiArgs, "--data-dir", effDataDir)
		}
		if strings.TrimSpace(*tsvFlag) != "" {
			uiArgs = append(uiArgs, "--tsv", *tsvFlag)
		}
		uiArgs = append(uiArgs, "--addr", *addr, "--env", *envStr, "--cf-level", fmt.Sprintf("%d", *cfLevelInt), fmt.Sprintf("--prod-lock=%t", *prodLock), fmt.Sprintf("--allow-gh-cli=%t", *allowGHCLI))
		if visited["forge"] {
			uiArgs = append(uiArgs, "--forge", *forgeStr)
		}
		if visited["host"] {
			uiArgs = append(uiArgs, "--host", *host)
		}
		if visited["repo"] {
			uiArgs = append(uiArgs, "--repo", *repoStr)
		}
		if visited["base-url"] {
			uiArgs = append(uiArgs, "--base-url", *baseURL)
		}
		if visited["graphql-url"] {
			uiArgs = append(uiArgs, "--graphql-url", *graphQLURL)
		}
		if visited["ca-file"] {
			uiArgs = append(uiArgs, "--ca-file", *caFile)
		}
		return runUI(uiArgs, global, stdout, stderr)
	}

	envTier, err := parseEnvTier(*envStr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cfLevel := domain.CFLevel(*cfLevelInt)
	if !cfLevel.Valid() {
		fmt.Fprintf(stderr, "invalid --cf-level %d: expected 0..4\n", *cfLevelInt)
		return 1
	}

	repoRef, _, err := resolveRepoFromFlagsOrGit(visited, gctx, *forgeStr, *host, *repoStr, *baseURL, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	adapter, err := buildForgeAdapter(repoRef.Forge, repoRef.Host, *baseURL, *graphQLURL, *caFile, *allowGHCLI)
	if err != nil {
		fmt.Fprintf(stderr, "configure forge adapter: %s\n", domain.SanitizeSecretError(err))
		return 1
	}

	effDataDir := resolveDataDirForCommand(fs, *dataDirFlag, global, gctx.WorkDir)
	st, err := openStoreForCLI(effDataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	andon, err := st.GetAndon(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "get andon: %v\n", err)
		return 1
	}
	mode, err := st.GetTrustMode(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "get trust mode: %v\n", err)
		return 1
	}

	cfg := domain.PolicyConfig{
		Mode:                       mode,
		RequiredCFLevel:            cfLevel,
		Env:                        envTier,
		ProdPolicyLock:             *prodLock,
		RequireIndependentVerifier: *requireVerifier,
	}

	var crs []domain.ChangeRequest
	if *crNum > 0 {
		cr, qErr := adapter.GetChangeRequest(ctx, repoRef, *crNum)
		if qErr != nil {
			return emitWatchQueryError(andon, cfg, repoRef, *crNum, qErr, *jsonOut, stdout, stderr)
		}
		crs = []domain.ChangeRequest{cr}
	} else {
		listed, qErr := adapter.ListOpenChangeRequests(ctx, repoRef)
		if qErr != nil {
			return emitWatchQueryError(andon, cfg, repoRef, 0, qErr, *jsonOut, stdout, stderr)
		}
		crs = listed
	}

	if len(crs) == 0 {
		if *jsonOut {
			writeCLIJSON(stdout, map[string]any{
				"repo":    repoRef,
				"branch":  gctx.Branch,
				"status":  domain.StatusReady,
				"entries": []domain.StackEntry{},
				"message": "no open pull/merge requests found",
			})
			return 0
		}
		fmt.Fprintf(stdout, "Repo: %s (%s/%s)\n", repoRef.FullName(), repoRef.Forge, repoRef.Host)
		fmt.Fprintf(stdout, "No open PRs/MRs found (current branch: %s).\n", emptyFallback(gctx.Branch, "detached"))
		return 0
	}

	if *crNum == 0 && !*allPRs && gctx.Branch != "" {
		if subset := filterCRStackForBranch(crs, gctx.Branch); len(subset) > 0 {
			crs = subset
		}
	}

	entries := make([]domain.StackEntry, len(crs))
	for i, cr := range crs {
		v, vErr := resolveVerdictForCR(ctx, st, repoRef, cr)
		if vErr != nil {
			fmt.Fprintf(stderr, "resolve verdict for CR #%d: %v\n", cr.Number, vErr)
			return 1
		}
		entries[i] = domain.StackEntry{CR: cr, Verdict: v}
	}
	if ordered, orderErr := policy.OrderStack(entries); orderErr == nil {
		entries = ordered
	}

	decision := policy.NewEngine().EvaluateStack(entries, cfg, andon)
	var briefing *domain.KetchupBriefing
	if *withKetchup {
		b := ship.BuildKetchupBriefing(repoRef, entries, decision, ship.KetchupOptions{
			DashboardURL: strings.TrimSpace(*dashboardURL),
		})
		briefing = &b
	}

	if *jsonOut {
		payload := map[string]any{
			"repo":            repoRef,
			"branch":          gctx.Branch,
			"status":          decision.Status,
			"exitCode":        decision.ExitCode,
			"effectiveTrust":  decision.EffectiveTrust,
			"prodPolicyLock":  cfg.ProdPolicyLock,
			"blocker":         decision.Blocker,
			"verifiedRunIds":  decision.VerifiedRunIDs,
			"ceilingCrNumber": decision.CeilingCRNumber,
			"pendingCrNumber": decision.PendingCRNumber,
			"entries":         entries,
		}
		if briefing != nil {
			payload["ketchup"] = briefing
		}
		writeCLIJSON(stdout, payload)
		return decision.ExitCode
	}

	fmt.Fprintf(stdout, "Repo: %s (%s/%s | branch=%s)\n", repoRef.FullName(), repoRef.Forge, repoRef.Host, emptyFallback(gctx.Branch, "detached"))
	fmt.Fprintf(stdout, "Decision: %s (exit=%d effectiveTrust=%s)\n", decision.Status, decision.ExitCode, decision.EffectiveTrust)
	if decision.Blocker != nil {
		fmt.Fprintf(stdout, "Blocker: kind=%s cr=#%d summary=%q detail=%q\n",
			decision.Blocker.Kind, decision.Blocker.CRNumber, decision.Blocker.Summary, decision.Blocker.Detail)
	}
	for _, e := range entries {
		verdictText := "none"
		if e.Verdict != nil {
			verdictText = string(e.Verdict.Level)
		}
		fmt.Fprintf(stdout, "  CR #%d [%s -> %s] state=%s mergeable=%s verdict=%s title=%q\n",
			e.CR.Number, e.CR.HeadBranch, e.CR.BaseBranch, e.CR.State, e.CR.Mergeability, verdictText, e.CR.Title)
	}
	if briefing != nil {
		fmt.Fprintln(stdout)
		fmt.Fprint(stdout, briefing.Markdown)
	}
	return decision.ExitCode
}

func runPass(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pass", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDirFlag, tsvFlag := registerGlobalFlags(fs, global)
	crNum := fs.Int("cr", 0, "change request / PR number (inferred from current branch if omitted)")
	levelStr := fs.String("level", string(domain.VerifyUnitTest), "verification level")
	verifier := fs.String("verifier", "relman-independent-verifier", "independent verifier actor identity (must differ from author)")
	author := fs.String("author", "", "CR author actor identity (inferred from CR or git config user.name)")
	headSHA := fs.String("head-sha", "", "head commit SHA (inferred from CR or git HEAD)")
	patchID := fs.String("patch-id", "", "git patch-id (inferred from CR or git patch-id --stable)")
	baseBranch := fs.String("base", "", "base branch override for git patch-id calculation")
	summary := fs.String("summary", "Independent verification passed via relman pass", "verification summary")
	model := fs.String("model", "", "optional verifier model identifier")
	evidenceCSV := fs.String("evidence", "", "comma-separated evidence artifact paths")
	withKetchup := fs.Bool("ketchup", false, "also output a /ketchup briefing after saving the verdict")
	forgeStr := fs.String("forge", "", "override forge kind (github or gitlab)")
	host := fs.String("host", "", "override forge hostname")
	repoStr := fs.String("repo", "", "override repository in namespace/name format")
	baseURL := fs.String("base-url", "", "override forge REST API base URL")
	graphQLURL := fs.String("graphql-url", "", "override GitHub GraphQL URL")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	visited := visitedFlags(fs)
	gctx := resolveCLIGitContext(".")
	applyRepoConfigPolicyDefaults(visited, gctx.Config, envStr, cfLevelInt, nil)

	repoRef, _, err := resolveRepoFromFlagsOrGit(visited, gctx, *forgeStr, *host, *repoStr, *baseURL, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resolvedCR := *crNum
	resolvedSHA := strings.TrimSpace(*headSHA)
	resolvedPatch := strings.TrimSpace(*patchID)
	resolvedAuthor := strings.TrimSpace(*author)

	var matchedCR *domain.ChangeRequest
	var stackCRs []domain.ChangeRequest
	var forgeErr error
	if resolvedCR == 0 || resolvedSHA == "" || resolvedAuthor == "" || *withKetchup {
		adapter, adErr := buildForgeAdapter(repoRef.Forge, repoRef.Host, *baseURL, *graphQLURL, *caFile, *allowGHCLI)
		if adErr != nil {
			forgeErr = adErr
		} else {
			if resolvedCR > 0 {
				cr, getErr := adapter.GetChangeRequest(ctx, repoRef, resolvedCR)
				if getErr != nil {
					forgeErr = getErr
				} else {
					matchedCR = &cr
					stackCRs = []domain.ChangeRequest{cr}
				}
			} else {
				listed, listErr := adapter.ListOpenChangeRequests(ctx, repoRef)
				if listErr != nil {
					forgeErr = listErr
				} else {
					stackCRs = listed
					if crPtr, ok := findCRForBranch(listed, gctx.Branch); ok {
						matchedCR = crPtr
					}
				}
			}
		}
	}

	if matchedCR != nil {
		if resolvedCR == 0 {
			resolvedCR = matchedCR.Number
		}
		if resolvedSHA == "" {
			resolvedSHA = strings.TrimSpace(matchedCR.HeadSHA)
		}
		if resolvedPatch == "" {
			resolvedPatch = strings.TrimSpace(matchedCR.PatchID)
		}
		if resolvedAuthor == "" {
			resolvedAuthor = strings.TrimSpace(matchedCR.Author)
		}
	}

	if resolvedCR <= 0 {
		msg := fmt.Sprintf("could not infer open PR/MR number for branch %q", gctx.Branch)
		if forgeErr != nil {
			msg += fmt.Sprintf(" (%s)", domain.SanitizeSecretError(forgeErr))
		}
		fmt.Fprintf(stderr, "%s; pass --cr <number>\n", msg)
		return 1
	}
	if resolvedSHA == "" {
		resolvedSHA = gctx.HeadSHA
	}
	if resolvedSHA == "" {
		fmt.Fprintln(stderr, "could not infer head commit SHA; pass --head-sha <sha>")
		return 1
	}
	if resolvedPatch == "" && gctx.IsGitRepo {
		if pid, pidErr := gitctx.ComputePatchID(ctx, gctx.RepoRoot, *baseBranch); pidErr == nil {
			resolvedPatch = pid
		}
	}
	if resolvedPatch == "" {
		resolvedPatch = resolvedSHA
	}
	if resolvedAuthor == "" {
		resolvedAuthor = strings.TrimSpace(gctx.AuthorHint)
	}
	if resolvedAuthor == "" {
		fmt.Fprintln(stderr, "could not infer CR author; pass --author <actor>")
		return 1
	}

	now := time.Now().UTC()
	verdict := domain.VerificationVerdict{
		ID:            fmt.Sprintf("verdict-%d-%d", resolvedCR, now.UnixNano()),
		Repo:          repoRef,
		CRNumber:      resolvedCR,
		HeadSHA:       resolvedSHA,
		PatchID:       resolvedPatch,
		Level:         domain.VerificationLevel(strings.TrimSpace(*levelStr)),
		VerifierActor: strings.TrimSpace(*verifier),
		VerifierModel: strings.TrimSpace(*model),
		AuthorActor:   resolvedAuthor,
		Summary:       strings.TrimSpace(*summary),
		EvidencePaths: splitCSVFlags(*evidenceCSV),
		CreatedAt:     now,
	}
	if err := verdict.Validate(); err != nil {
		fmt.Fprintf(stderr, "invalid verdict: %v\n", err)
		return 1
	}

	effDataDir := resolveDataDirForCommand(fs, *dataDirFlag, global, gctx.WorkDir)
	st, err := openStoreForCLI(effDataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	if err := st.SaveVerdict(ctx, verdict); err != nil {
		fmt.Fprintf(stderr, "save verdict: %v\n", err)
		return 1
	}

	ev := fmt.Sprintf("cr=%d sha=%s patch=%s verifier=%s", verdict.CRNumber, verdict.HeadSHA, verdict.PatchID, verdict.VerifierActor)
	if len(verdict.EvidencePaths) > 0 {
		ev = strings.Join(verdict.EvidencePaths, ",")
	}
	if err := st.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: now,
		Phase:     "verify",
		Decision:  fmt.Sprintf("record_verdict:%s", verdict.Level),
		Why:       verdict.Summary,
		Evidence:  ev,
		Result:    string(verdict.Level),
	}); err != nil {
		fmt.Fprintf(stderr, "append decision: %v\n", err)
		return 1
	}

	var briefing *domain.KetchupBriefing
	if *withKetchup {
		envTier, envErr := parseEnvTier(*envStr)
		if envErr != nil {
			envTier = domain.EnvDev
		}
		cfLevel := domain.CFLevel(*cfLevelInt)
		if !cfLevel.Valid() {
			cfLevel = 0
		}
		andon, andonErr := st.GetAndon(ctx)
		if andonErr != nil {
			fmt.Fprintf(stderr, "read andon for ketchup: %v\n", andonErr)
			return 1
		}
		mode, modeErr := st.GetTrustMode(ctx)
		if modeErr != nil {
			fmt.Fprintf(stderr, "read trust mode for ketchup: %v\n", modeErr)
			return 1
		}
		pCfg := domain.PolicyConfig{
			Mode:            mode,
			RequiredCFLevel: cfLevel,
			Env:             envTier,
			ProdPolicyLock:  *prodLock,
		}
		var entries []domain.StackEntry
		for _, cr := range stackCRs {
			v := (*domain.VerificationVerdict)(nil)
			if cr.Number == verdict.CRNumber {
				vCopy := verdict
				v = &vCopy
			} else {
				var vErr error
				v, vErr = resolveVerdictForCR(ctx, st, repoRef, cr)
				if vErr != nil {
					fmt.Fprintf(stderr, "resolve verdict warning for CR #%d: %v\n", cr.Number, vErr)
				}
			}
			entries = append(entries, domain.StackEntry{CR: cr, Verdict: v})
		}
		if len(entries) == 0 {
			vCopy := verdict
			entries = []domain.StackEntry{{
				CR: domain.ChangeRequest{
					Number:     verdict.CRNumber,
					Title:      fmt.Sprintf("CR #%d", verdict.CRNumber),
					Author:     verdict.AuthorActor,
					HeadBranch: gctx.Branch,
					BaseBranch: gctx.DefaultBranch,
					HeadSHA:    verdict.HeadSHA,
					PatchID:    verdict.PatchID,
					State:      domain.CROpen,
				},
				Verdict: &vCopy,
			}}
		}
		if ordered, orderErr := policy.OrderStack(entries); orderErr == nil {
			entries = ordered
		}
		dec := policy.NewEngine().EvaluateStack(entries, pCfg, andon)
		b := ship.BuildKetchupBriefing(repoRef, entries, dec, ship.KetchupOptions{})
		briefing = &b
	}

	if *jsonOut {
		if briefing != nil {
			writeCLIJSON(stdout, map[string]any{
				"verdict": verdict,
				"ketchup": briefing,
			})
			return 0
		}
		writeCLIJSON(stdout, verdict)
		return 0
	}

	fmt.Fprintf(stdout, "Recorded verdict %s for %s#%d (%s by %s; sha=%s patch=%s)\n",
		verdict.ID, repoRef.FullName(), verdict.CRNumber, verdict.Level, verdict.VerifierActor, verdict.HeadSHA, verdict.PatchID)
	if briefing != nil {
		fmt.Fprintln(stdout)
		fmt.Fprint(stdout, briefing.Markdown)
	}
	return 0
}

func filterCRStackForBranch(crs []domain.ChangeRequest, branch string) []domain.ChangeRequest {
	target, ok := findCRForBranch(crs, branch)
	if !ok {
		return nil
	}
	byHead := make(map[string]domain.ChangeRequest, len(crs))
	for _, cr := range crs {
		h := strings.TrimSpace(cr.HeadBranch)
		if h != "" {
			byHead[h] = cr
		}
	}
	var chain []domain.ChangeRequest
	seen := make(map[int]bool)
	cur := *target
	for !seen[cur.Number] {
		seen[cur.Number] = true
		chain = append(chain, cur)
		parent, found := byHead[strings.TrimSpace(cur.BaseBranch)]
		if !found {
			break
		}
		cur = parent
	}
	slices.Reverse(chain)
	return chain
}

func findCRForBranch(crs []domain.ChangeRequest, branch string) (*domain.ChangeRequest, bool) {
	trimmed := strings.TrimSpace(branch)
	if trimmed == "" {
		return nil, false
	}
	for i := range crs {
		if strings.EqualFold(strings.TrimSpace(crs[i].HeadBranch), trimmed) {
			cp := crs[i]
			return &cp, true
		}
	}
	return nil, false
}

func emptyFallback(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func resolveWatchRepoAndPolicy(
	fs *flag.FlagSet,
	dataDirFlag *string,
	global globalOpts,
	forgeStr, host, repoStr, baseURL, envStr *string,
	cfLevelInt *int,
	requireVerifier *bool,
) (domain.RepoRef, string, error) {
	visited := visitedFlags(fs)
	gctx := resolveCLIGitContext(".")
	applyRepoConfigPolicyDefaults(visited, gctx.Config, envStr, cfLevelInt, requireVerifier)
	effDataDir := resolveDataDirForCommand(fs, *dataDirFlag, global, gctx.WorkDir)
	ref, _, err := resolveRepoFromFlagsOrGit(visited, gctx, *forgeStr, *host, *repoStr, *baseURL, true)
	return ref, effDataDir, err
}

func resolveBundleInputsFromGit(repoRef domain.RepoRef) domain.RepoRef {
	if repoRef.Host != "" {
		return repoRef
	}
	return repoRef
}

func ensureParentJSON(val json.RawMessage) bool {
	return len(val) > 0
}

func partitionCommentSickoFindings(findings []domain.ReviewFinding) (shown []domain.ReviewFinding, hiddenLow int) {
	if len(findings) == 0 {
		return nil, 0
	}
	shown = make([]domain.ReviewFinding, 0, len(findings))
	for _, f := range findings {
		if isHighValueCommentSickoFinding(f) {
			shown = append(shown, f)
		} else {
			hiddenLow++
		}
	}
	return shown, hiddenLow
}

func isHighValueCommentSickoFinding(f domain.ReviewFinding) bool {
	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical", "high", "medium":
		return true
	}
	return strings.Contains(strings.ToUpper(f.Summary), "MUST_KILL")
}
