package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forensics"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal/fidelity"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formalreview"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/sgts"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/ship"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

func runReview(args []string, global globalOpts, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	diffPath := fs.String("diff", "", "path to unified diff file (use '-' to read stdin)")
	repoDir := fs.String("repo-dir", "", "repository directory to scan")
	excludeCSV := fs.String("exclude", "", "comma-separated directory names or relative paths to exclude when scanning --repo-dir")
	layersCSV := fs.String("layers", "", "comma-separated review layers to run (defaults to all 7)")
	target := fs.String("target", "", "target label for the review matrix")
	headSHA := fs.String("head-sha", "", "head commit SHA")
	decisionsPath := fs.String("decisions", "", "optional decisions.tsv path for Layer 7 audit-trail")
	auditStore := fs.Bool("audit-store", false, "include stored decisions from relman.db in Layer 7 audit-trail")
	includeSkipped := fs.Bool("include-skipped", false, "include skipped layers in output matrix")
	requireTests := fs.Bool("require-tests", false, "require test files in Layer 5 structured review")
	runLinters := fs.Bool("lint", false, "run available external static linters inside --repo-dir")
	lintersCSV := fs.String("linters", "", "comma-separated linter names (go-vet, golangci-lint, ruff, mypy, bandit, eslint, tsc, semgrep, deslop-please)")
	strict := fs.Bool("strict", false, "exit non-zero when overall review verdict is FAIL")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	var rawDiff string
	if path := strings.TrimSpace(*diffPath); path != "" {
		if path == "-" {
			data, err := io.ReadAll(io.LimitReader(stdin, 8<<20))
			if err != nil {
				fmt.Fprintf(stderr, "read diff from stdin: %v\n", err)
				return 1
			}
			rawDiff = string(data)
		} else {
			data, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintf(stderr, "read diff file %q: %v\n", path, err)
				return 1
			}
			rawDiff = string(data)
		}
	}

	trimmedRepo := strings.TrimSpace(*repoDir)
	if trimmedRepo != "" {
		info, err := os.Stat(trimmedRepo)
		if err != nil || !info.IsDir() {
			fmt.Fprintf(stderr, "invalid --repo-dir %q\n", trimmedRepo)
			return 1
		}
	}

	gctxWorkDir := trimmedRepo
	if gctxWorkDir == "" {
		gctxWorkDir = "."
	}
	gctx := resolveCLIGitContext(gctxWorkDir)
	effDataDir := resolveDataDirForCommand(fs, *dataDir, global, gctxWorkDir)

	var decisions []domain.DecisionRow
	if decPath := strings.TrimSpace(*decisionsPath); decPath != "" {
		data, err := os.ReadFile(decPath)
		if err != nil {
			fmt.Fprintf(stderr, "read decisions file %q: %v\n", decPath, err)
			return 1
		}
		parsed, err := review.ParseDecisionsTSV(string(data))
		if err != nil {
			fmt.Fprintf(stderr, "parse decisions file %q: %v\n", decPath, err)
			return 1
		}
		decisions = parsed
	} else if *auditStore {
		st, err := openStoreForCLI(effDataDir, *tsvFlag, global)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()
		storeCtx, storeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		stored, err := st.ListDecisions(storeCtx, 0)
		storeCancel()
		if err != nil {
			fmt.Fprintf(stderr, "list stored decisions: %v\n", err)
			return 1
		}
		decisions = stored
	}

	if strings.TrimSpace(rawDiff) == "" && trimmedRepo == "" && len(decisions) == 0 {
		fmt.Fprintln(stderr, "review requires --diff, --repo-dir, or --decisions")
		return 1
	}

	excludeDirs := mergeUniqueStrings(gctx.Config.ExcludeDirs, splitCSVFlags(*excludeCSV))

	var layers []domain.ReviewLayer
	for _, tok := range strings.Split(*layersCSV, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			layers = append(layers, domain.ReviewLayer(trimmed))
		}
	}

	targetLabel := strings.TrimSpace(*target)
	if targetLabel == "" {
		if trimmedRepo != "" {
			targetLabel = trimmedRepo
		} else {
			targetLabel = strings.TrimSpace(*diffPath)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	matrix, err := review.RunReview(ctx, review.ReviewRequest{
		Target:         targetLabel,
		HeadSHA:        strings.TrimSpace(*headSHA),
		Layers:         layers,
		IncludeSkipped: *includeSkipped,
		RawDiff:        rawDiff,
		RepoRoot:       trimmedRepo,
		ExcludeDirs:    excludeDirs,
		RunLinters:     *runLinters,
		Linters:        splitCSVFlags(*lintersCSV),
		Interrogate: review.InterrogateConfig{
			WorkDir:       trimmedRepo,
			OpenAIConfigs: review.OpenAIConfigsFromEnv(),
		},
		BlastRadius: review.BlastRadiusConfig{
			RepoRoot:    trimmedRepo,
			ExcludeDirs: excludeDirs,
			WorkDir:     trimmedRepo,
		},
		Structured: review.StructuredReviewConfig{
			RequireTests: *requireTests,
		},
		AuditTrail: review.AuditTrailInput{
			Decisions: decisions,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "review failed: %v\n", err)
		return 1
	}

	if *jsonOut {
		writeCLIJSON(stdout, matrix)
	} else {
		fmt.Fprint(stdout, review.FormatMatrixMarkdown(matrix))
	}

	if *strict && matrix.OverallVerdict == domain.LayerFail {
		return 1
	}
	return 0
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", "", "base HTTP/HTTPS URL for compliance probes")
	oobeeFlag := fs.String("oobee-json", "", "path to Oobee JSON report (or inline JSON object)")
	maxModerate := fs.Int("max-moderate", 0, "maximum allowed moderate Oobee violations")
	benchFlag := fs.String("benchmark-json", "", "path to 7-question BenchmarkSubmission JSON (or inline JSON)")
	baseline := fs.String("baseline", "", "baseline PNG path for visual parity")
	candidate := fs.String("candidate", "", "candidate PNG path for visual parity")
	diffOut := fs.String("diff-out", "", "optional visual diff PNG output path")
	baselineSHA := fs.String("baseline-sha", "", "optional expected SHA-256 hex digest for baseline PNG")
	tolerance := fs.Uint("tolerance", 0, "per-channel RGBA tolerance (0-255)")
	featureMapPath := fs.String("feature-map", "", "path to Behavior Feature Map Markdown file for live UI/route checks")
	driftRepo := fs.String("drift-repo", "", "repository root or file path for anti-rot Feature Map drift audit")
	browserCmd := fs.String("browser-cmd", "", "optional external Playwright/CDP browser driver CLI command")
	gitopsJSON := fs.String("gitops-json", "", "path or inline JSON for CStack/ArgoCD GitOps promotion gate")
	stackopsJSON := fs.String("stackops-json", "", "path or inline JSON for StackOps Golden Signals telemetry")
	proofReceiptFlag := fs.String("proof-receipt", "", "path to signed proof-receipt.v1 JSON file")
	strict := fs.Bool("strict", false, "exit non-zero when overall validation verdict is FAIL")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if *tolerance > 255 {
		fmt.Fprintln(stderr, "--tolerance must be between 0 and 255")
		return 1
	}

	trimmedURL := strings.TrimSpace(*targetURL)
	basePath := strings.TrimSpace(*baseline)
	candPath := strings.TrimSpace(*candidate)
	if candPath != "" && basePath == "" {
		fmt.Fprintln(stderr, "--baseline is required when --candidate is set")
		return 1
	}

	var httpProbes []validate.HTTPProbeSpec
	if trimmedURL != "" {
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

	var oobeeSpec *validate.OobeeCheckSpec
	if strings.TrimSpace(*oobeeFlag) != "" {
		raw, err := readFileOrInlineJSON(*oobeeFlag)
		if err != nil {
			fmt.Fprintf(stderr, "read --oobee-json: %v\n", err)
			return 1
		}
		oobeeSpec = &validate.OobeeCheckSpec{
			RawJSON:     raw,
			MaxModerate: *maxModerate,
		}
	}

	var benchmarks []validate.BenchmarkSubmission
	if strings.TrimSpace(*benchFlag) != "" {
		raw, err := readFileOrInlineJSON(*benchFlag)
		if err != nil {
			fmt.Fprintf(stderr, "read --benchmark-json: %v\n", err)
			return 1
		}
		var sub validate.BenchmarkSubmission
		if err := json.Unmarshal(raw, &sub); err != nil {
			fmt.Fprintf(stderr, "parse --benchmark-json: %v\n", err)
			return 1
		}
		benchmarks = append(benchmarks, sub)
	}

	var visualChecks []validate.VisualCheckSpec
	var sealProbe *domain.ValidationProbeResult
	if basePath != "" && candPath != "" {
		visualChecks = append(visualChecks, validate.VisualCheckSpec{
			Name:           "visual-parity",
			BaselinePath:   basePath,
			ExpectedSHA256: strings.TrimSpace(*baselineSHA),
			CandidatePath:  candPath,
			DiffOutPath:    strings.TrimSpace(*diffOut),
			Tolerance:      uint8(*tolerance),
		})
	} else if basePath != "" {
		sha, err := validate.SealBaseline(basePath)
		if err != nil {
			fmt.Fprintf(stderr, "seal baseline: %v\n", err)
			return 1
		}
		if expected := strings.TrimSpace(*baselineSHA); expected != "" {
			if err := validate.VerifyBaseline(basePath, expected); err != nil {
				fmt.Fprintf(stderr, "verify baseline: %v\n", err)
				return 1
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
				"verified": strings.TrimSpace(*baselineSHA) != "",
			},
		}
	}

	var recipes []validate.FeatureRecipe
	if fmPath := strings.TrimSpace(*featureMapPath); fmPath != "" {
		rawFM, readErr := os.ReadFile(fmPath)
		if readErr != nil {
			fmt.Fprintf(stderr, "read --feature-map %q: %v\n", fmPath, readErr)
			return 1
		}
		parsedFM, fmErr := validate.ParseFeatureMap(string(rawFM))
		if fmErr != nil {
			fmt.Fprintf(stderr, "parse --feature-map %q: %v\n", fmPath, fmErr)
			return 1
		}
		recipes = parsedFM
	}

	var driftSpec *validate.DriftAuditSpec
	if dr := strings.TrimSpace(*driftRepo); dr != "" {
		if len(recipes) == 0 {
			fmt.Fprintln(stderr, "--drift-repo requires --feature-map")
			return 1
		}
		driftSpec = &validate.DriftAuditSpec{
			Recipes:    recipes,
			RepoSource: dr,
		}
	}

	var appDriver validate.AppDriver
	if bc := strings.TrimSpace(*browserCmd); bc != "" {
		argv, parseErr := validate.ParseBrowserCommand(bc)
		if parseErr != nil {
			fmt.Fprintf(stderr, "invalid --browser-cmd: %v\n", parseErr)
			return 1
		}
		drv, drvErr := validate.NewSubprocessAppDriver(argv, strings.TrimSpace(*driftRepo))
		if drvErr != nil {
			fmt.Fprintf(stderr, "configure --browser-cmd: %v\n", drvErr)
			return 1
		}
		appDriver = drv
	}

	var extraProbes []domain.ValidationProbeResult
	if rawFlag := strings.TrimSpace(*gitopsJSON); rawFlag != "" {
		raw, err := readFileOrInlineJSON(rawFlag)
		if err != nil {
			fmt.Fprintf(stderr, "read --gitops-json: %v\n", err)
			return 1
		}
		probe, err := sgts.EvaluateGitOpsProbeJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "evaluate --gitops-json: %v\n", err)
			return 1
		}
		extraProbes = append(extraProbes, probe)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if rawFlag := strings.TrimSpace(*stackopsJSON); rawFlag != "" {
		raw, err := readFileOrInlineJSON(rawFlag)
		if err != nil {
			fmt.Fprintf(stderr, "read --stackops-json: %v\n", err)
			return 1
		}
		probe, err := sgts.EvaluateStackOpsProbeJSON(ctx, raw)
		if err != nil {
			fmt.Fprintf(stderr, "evaluate --stackops-json: %v\n", err)
			return 1
		}
		extraProbes = append(extraProbes, probe)
	}

	var proofReport *domain.ValidationReport
	if prPath := strings.TrimSpace(*proofReceiptFlag); prPath != "" {
		rawProof, err := readFileOrInlineJSON(prPath)
		if err != nil {
			fmt.Fprintf(stderr, "read --proof-receipt: %v\n", err)
			return 1
		}
		receipt, err := validate.ParseAndVerifyProofReceipt(rawProof)
		if err != nil {
			fmt.Fprintf(stderr, "verify --proof-receipt: %v\n", err)
			return 1
		}
		rep := validate.ProofReceiptToValidationReport(receipt)
		proofReport = &rep
		extraProbes = append(extraProbes, rep.Probes...)
	}

	if len(httpProbes) == 0 && oobeeSpec == nil && len(benchmarks) == 0 && len(visualChecks) == 0 && sealProbe == nil &&
		len(recipes) == 0 && driftSpec == nil && len(extraProbes) == 0 {
		fmt.Fprintln(stderr, "validate requires --url, --oobee-json, --benchmark-json, --baseline, --feature-map, --gitops-json, --stackops-json, or --proof-receipt")
		return 1
	}

	var liveRecipes []validate.FeatureRecipe
	if trimmedURL != "" || appDriver != nil || driftSpec == nil {
		liveRecipes = recipes
	}

	var report domain.ValidationReport
	hasOrchestratorWork := len(httpProbes) > 0 || oobeeSpec != nil || len(benchmarks) > 0 || len(visualChecks) > 0 || len(liveRecipes) > 0 || driftSpec != nil
	if hasOrchestratorWork {
		var err error
		report, err = validate.NewOrchestrator().Run(ctx, validate.ValidationSpec{
			Target:       validate.AppTarget{BaseURL: trimmedURL},
			Driver:       appDriver,
			Recipes:      liveRecipes,
			DriftAudit:   driftSpec,
			HTTPProbes:   httpProbes,
			VisualChecks: visualChecks,
			OobeeCheck:   oobeeSpec,
			Benchmarks:   benchmarks,
		})
		if err != nil {
			fmt.Fprintf(stderr, "validate failed: %v\n", err)
			return 1
		}
	} else if proofReport != nil {
		report = *proofReport
		extraProbes = nil
	} else {
		report = domain.ValidationReport{
			OverallVerdict: domain.LayerSkipped,
			OverallLevel:   domain.VerifyBlocked,
			GeneratedAt:    time.Now().UTC(),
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

	if *jsonOut {
		writeCLIJSON(stdout, report)
	} else {
		fmt.Fprintf(stdout, "Validation %s: verdict=%s level=%s probes=%d\n",
			report.ID, report.OverallVerdict, report.OverallLevel, len(report.Probes))
		for _, p := range report.Probes {
			fmt.Fprintf(stdout, "  [%s] %s (%s): %s\n", p.Verdict, p.Name, p.Kind, p.Summary)
		}
	}

	if *strict && report.OverallVerdict == domain.LayerFail {
		return 1
	}
	return 0
}

func runShip(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ship", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	forgeStr := fs.String("forge", "", "forge kind: github or gitlab (defaults to github)")
	host := fs.String("host", "", "forge hostname")
	repoStr := fs.String("repo", "", "repository in namespace/name format")
	baseURL := fs.String("base-url", "", "override forge REST API base URL")
	graphQLURL := fs.String("graphql-url", "", "override GitHub GraphQL URL")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock (cannot be disabled)")
	requireVerifier := fs.Bool("require-verifier", false, "require independent verifier verdict before READY")
	live := fs.Bool("live", false, "execute live bottom-up merges (requires auto trust on non-prod branch)")
	ceiling := fs.Int("ceiling", 0, "optional CR number cap limiting shipped stack prefix")
	methodStr := fs.String("method", string(domain.MergeMethodSquash), "merge method: squash, merge, or rebase")
	actor := fs.String("actor", "relman-shipper", "actor recorded in audit trail")
	checkDrift := fs.Bool("check-drift", false, "run read-only git merge-tree trunk drift check against local repo before merging")
	repoDir := fs.String("repo-dir", ".", "local git repository directory used when --check-drift is enabled")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if !*prodLock {
		fmt.Fprintln(stderr, "cannot disable ProdPolicyLock in ship")
		return 1
	}
	if *ceiling < 0 {
		fmt.Fprintln(stderr, "--ceiling must be positive")
		return 1
	}

	method := domain.MergeMethod(strings.ToLower(strings.TrimSpace(*methodStr)))
	if method != domain.MergeMethodSquash && method != domain.MergeMethodMerge && method != domain.MergeMethodRebase {
		fmt.Fprintf(stderr, "invalid --method %q: expected squash, merge, or rebase\n", *methodStr)
		return 1
	}

	repoRef, effDataDir, err := resolveWatchRepoAndPolicy(fs, dataDir, global, forgeStr, host, repoStr, baseURL, envStr, cfLevelInt, requireVerifier)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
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

	adapter, err := buildForgeAdapter(repoRef.Forge, repoRef.Host, *baseURL, *graphQLURL, *caFile, *allowGHCLI)
	if err != nil {
		fmt.Fprintf(stderr, "configure forge adapter: %s\n", domain.SanitizeSecretError(err))
		return 1
	}

	st, err := openStoreForCLI(effDataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	mode, err := st.GetTrustMode(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "get trust mode: %v\n", err)
		return 1
	}
	andon, err := st.GetAndon(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "get andon: %v\n", err)
		return 1
	}

	cfg := domain.PolicyConfig{
		Mode:                       mode,
		RequiredCFLevel:            cfLevel,
		Env:                        envTier,
		ProdPolicyLock:             true,
		RequireIndependentVerifier: *requireVerifier,
	}

	shipper := ship.NewShipper(adapter, st)
	entries, err := shipper.LoadStack(ctx, repoRef)
	if err != nil {
		fmt.Fprintf(stderr, "load stack: %s\n", domain.SanitizeSecretError(err))
		return 1
	}
	if *ceiling > 0 {
		entries, err = policy.SliceStackToCeiling(entries, *ceiling)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	decision := policy.NewEngine().EvaluateStack(entries, cfg, andon)
	executeLive := *live && decision.EffectiveTrust == domain.TrustAuto && !cliIsProdTarget(cfg, entries)

	var driftChecker ship.TrunkDriftChecker
	if *checkDrift {
		driftChecker = newLocalGitDriftChecker(*repoDir)
	}

	report, err := shipper.Ship(ctx, repoRef, entries, ship.ShipOptions{
		PolicyConfig:      cfg,
		Live:              executeLive,
		MergeMethod:       method,
		Actor:             strings.TrimSpace(*actor),
		TrunkDriftChecker: driftChecker,
	})
	if err != nil {
		if *jsonOut {
			writeCLIJSON(stdout, report)
		}
		fmt.Fprintf(stderr, "ship halted: %s\n", domain.SanitizeSecretError(err))
		return 1
	}

	if *jsonOut {
		writeCLIJSON(stdout, report)
		return 0
	}

	fmt.Fprintf(stdout, "Ship %s: dryRun=%t effectiveTrust=%s status=%s merged=%v\n",
		repoRef.FullName(), report.DryRun, report.EffectiveTrust, report.Decision.Status, report.MergedCRs)
	if report.StopReason != "" {
		fmt.Fprintf(stdout, "Reason: %s\n", report.StopReason)
	}
	for _, act := range report.Actions {
		fmt.Fprintf(stdout, "  CR #%d [%s] %s: %s\n", act.CRNumber, act.Action, act.Status, act.Detail)
	}
	return 0
}

func runKetchup(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ketchup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	forgeStr := fs.String("forge", "", "forge kind: github or gitlab (defaults to github)")
	host := fs.String("host", "", "forge hostname")
	repoStr := fs.String("repo", "", "repository in namespace/name format")
	baseURL := fs.String("base-url", "", "override forge REST API base URL")
	graphQLURL := fs.String("graphql-url", "", "override GitHub GraphQL URL")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
	requireVerifier := fs.Bool("require-verifier", false, "require independent verifier verdict")
	dashboardURL := fs.String("dashboard-url", "", "optional Web Dashboard URL for briefing deep links")
	proofCSV := fs.String("proof-links", "", "comma-separated additional proof artifact paths or URLs")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	repoRef, effDataDir, err := resolveWatchRepoAndPolicy(fs, dataDir, global, forgeStr, host, repoStr, baseURL, envStr, cfLevelInt, requireVerifier)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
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

	adapter, err := buildForgeAdapter(repoRef.Forge, repoRef.Host, *baseURL, *graphQLURL, *caFile, *allowGHCLI)
	if err != nil {
		fmt.Fprintf(stderr, "configure forge adapter: %s\n", domain.SanitizeSecretError(err))
		return 1
	}

	st, err := openStoreForCLI(effDataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mode, err := st.GetTrustMode(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "get trust mode: %v\n", err)
		return 1
	}
	andon, err := st.GetAndon(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "get andon: %v\n", err)
		return 1
	}

	cfg := domain.PolicyConfig{
		Mode:                       mode,
		RequiredCFLevel:            cfLevel,
		Env:                        envTier,
		ProdPolicyLock:             *prodLock,
		RequireIndependentVerifier: *requireVerifier,
	}

	shipper := ship.NewShipper(adapter, st)
	entries, err := shipper.LoadStack(ctx, repoRef)
	if err != nil {
		fmt.Fprintf(stderr, "load stack: %s\n", domain.SanitizeSecretError(err))
		return 1
	}

	dec := policy.NewEngine().EvaluateStack(entries, cfg, andon)
	var shipPlanPtr *domain.ShipReport
	if plan, planErr := shipper.Ship(ctx, repoRef, entries, ship.ShipOptions{
		PolicyConfig: cfg,
		Live:         false,
	}); planErr == nil {
		shipPlanPtr = &plan
	}

	var extraLinks []string
	for _, tok := range strings.Split(*proofCSV, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			extraLinks = append(extraLinks, trimmed)
		}
	}

	briefing := ship.BuildKetchupBriefing(repoRef, entries, dec, ship.KetchupOptions{
		PolicyConfig:         cfg,
		DashboardURL:         strings.TrimSpace(*dashboardURL),
		AdditionalProofLinks: extraLinks,
		ShipReport:           shipPlanPtr,
	})

	if *jsonOut {
		writeCLIJSON(stdout, briefing)
		return 0
	}
	fmt.Fprint(stdout, briefing.Markdown)
	return 0
}

func runBundle(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	outDir := fs.String("out", "", "audit bundle output or target directory")
	verify := fs.Bool("verify", false, "verify an existing audit bundle directory")
	forgeStr := fs.String("forge", "", "forge kind: github or gitlab (defaults to github)")
	host := fs.String("host", "", "forge hostname")
	repoStr := fs.String("repo", "", "repository in namespace/name format (optional)")
	reviewJSON := fs.String("review-json", "", "optional ReviewMatrix JSON file path")
	valJSON := fs.String("validation-json", "", "optional ValidationReport JSON file path")
	ketchupJSON := fs.String("ketchup-json", "", "optional KetchupBriefing JSON file path")
	sbomJSON := fs.String("sbom-json", "", "optional SBOMSLSAReceipt JSON file path")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	targetDir := strings.TrimSpace(*outDir)
	if *verify {
		if targetDir == "" && fs.NArg() > 0 {
			targetDir = strings.TrimSpace(fs.Arg(0))
		}
		if targetDir == "" {
			fmt.Fprintln(stderr, "bundle --verify requires --out <dir> or <bundle-dir>")
			return 1
		}
		if err := sgts.VerifyAuditBundle(targetDir); err != nil {
			if *jsonOut {
				writeCLIJSON(stdout, map[string]any{
					"dir":      targetDir,
					"verified": false,
					"error":    err.Error(),
				})
			}
			fmt.Fprintf(stderr, "bundle verification failed: %v\n", err)
			return 1
		}
		if *jsonOut {
			writeCLIJSON(stdout, map[string]any{
				"dir":      targetDir,
				"verified": true,
			})
			return 0
		}
		fmt.Fprintf(stdout, "Bundle verified: %s\n", targetDir)
		return 0
	}

	if targetDir == "" {
		fmt.Fprintln(stderr, "bundle requires --out <dir>")
		return 1
	}

	repoRef, err := resolveBundleRepoRef(*forgeStr, *host, *repoStr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	revMatrix, err := loadOptionalJSONFile[domain.ReviewMatrix](*reviewJSON)
	if err != nil {
		fmt.Fprintf(stderr, "load --review-json: %v\n", err)
		return 1
	}
	valReport, err := loadOptionalJSONFile[domain.ValidationReport](*valJSON)
	if err != nil {
		fmt.Fprintf(stderr, "load --validation-json: %v\n", err)
		return 1
	}
	ketchupBrief, err := loadOptionalJSONFile[domain.KetchupBriefing](*ketchupJSON)
	if err != nil {
		fmt.Fprintf(stderr, "load --ketchup-json: %v\n", err)
		return 1
	}
	sbomRec, err := loadOptionalJSONFile[sgts.SBOMSLSAReceipt](*sbomJSON)
	if err != nil {
		fmt.Fprintf(stderr, "load --sbom-json: %v\n", err)
		return 1
	}

	st, err := openStoreForCLI(*dataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	manifest, err := sgts.ExportAuditBundle(ctx, targetDir, sgts.BundleInput{
		Repo:             repoRef,
		Store:            st,
		ReviewMatrix:     revMatrix,
		ValidationReport: valReport,
		KetchupBriefing:  ketchupBrief,
		SBOMSLSA:         sbomRec,
	})
	if err != nil {
		fmt.Fprintf(stderr, "export audit bundle: %v\n", err)
		return 1
	}

	if err := sgts.VerifyAuditBundle(targetDir); err != nil {
		fmt.Fprintf(stderr, "verify exported bundle: %v\n", err)
		return 1
	}

	if *jsonOut {
		writeCLIJSON(stdout, manifest)
		return 0
	}
	fmt.Fprintf(stdout, "Exported audit bundle for %s to %s (%d files)\n",
		manifest.Repo.FullName(), targetDir, len(manifest.FileDigests))
	return 0
}

func runFormal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("formal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	machine := fs.String("machine", formal.MachineReleaseStack, "built-in statechart machine: release-stack, andon-retry, gitops-promotion, or empty to skip built-in BFS")
	syncSHA := fs.String("sync-sha", "", "optional repository sync commit SHA (auto-inferred from HEAD when --repo-dir is set)")
	repoDir := fs.String("repo-dir", "", "optional repository directory to scan for external TLA+ modules and Lean 4 proofs")
	tlaFile := fs.String("tla-file", "", "optional explicit TLA+ (.tla) file path to check")
	tlcJar := fs.String("tlc-jar", "", "optional path to tla2tools.jar for external TLC model checking")
	leanDir := fs.String("lean-dir", "", "optional Lean 4 / Mathlib project directory to audit and verify")
	mermaidFlag := fs.Bool("mermaid", false, "output Mermaid stateDiagram-v2 diagram")
	tlaFlag := fs.Bool("tla", false, "output TLA+ specification")
	replayFlag := fs.Bool("replay", false, "replay release-stack counterexample against live policy engine")
	installMissing := fs.Bool("install-missing", false, "install missing pinned Tier-1 formal tools (tla2tools) into relman cache before running")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	rankFlag := fs.Bool("rank", false, "rank candidate Go functions in --repo-dir (default .) for formal review step 1; read-only, no Lean or TLA+ run")
	fidelityAdapter := fs.String("fidelity", "", "run the Go-vs-Lean fidelity check for a built-in adapter ("+strings.Join(fidelity.AdapterNames(), ", ")+"); needs the lean binary for a real verdict")
	leanModel := fs.String("lean-model", "formal/lean/RelmanPolicy.lean", "Lean model file that --fidelity evaluates")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	resolvedSHA := strings.TrimSpace(*syncSHA)
	extRepo := strings.TrimSpace(*repoDir)
	if *rankFlag {
		return runFormalRank(extRepo, *jsonOut, stdout, stderr)
	}
	if strings.TrimSpace(*fidelityAdapter) != "" {
		return runFormalFidelity(strings.TrimSpace(*fidelityAdapter), *leanModel, *jsonOut, stdout, stderr)
	}
	if *installMissing {
		probeDir := extRepo
		if probeDir == "" {
			probeDir = "."
		}
		instCtx, instCancel := context.WithTimeout(context.Background(), 120*time.Second)
		gctx := resolveCLIGitContext(probeDir)
		instErr := ensureMissingTier1Tools(instCtx, probeDir, gctx.Config, []string{"tla2tools"}, stderr)
		instCancel()
		if instErr != nil {
			fmt.Fprintf(stderr, "install missing formal tools: %v\n", instErr)
			return 1
		}
	}
	if resolvedSHA == "" && extRepo != "" {
		gctx := resolveCLIGitContext(extRepo)
		if gctx.HeadSHA != "" {
			resolvedSHA = gctx.HeadSHA
		}
	}

	var report *domain.FormalCheckReport
	if strings.TrimSpace(*machine) != "" {
		rep, err := formal.CheckWithFalsifiability(*machine, resolvedSHA)
		if err != nil {
			fmt.Fprintf(stderr, "formal check failed: %v\n", err)
			return 1
		}
		if *replayFlag && rep.MachineName == formal.MachineReleaseStack && len(rep.Counterexample) > 0 {
			if _, err := formal.ReplayCounterexample(rep.Counterexample); err != nil {
				fmt.Fprintf(stderr, "counterexample replay failed: %v\n", err)
				return 1
			}
		}
		report = &rep
	}

	hasExternal := extRepo != "" || strings.TrimSpace(*tlaFile) != "" || strings.TrimSpace(*leanDir) != ""
	if !hasExternal && report == nil {
		fmt.Fprintln(stderr, "formal requires --machine, --repo-dir, --tla-file, or --lean-dir")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var tlaRes *formal.TLACheckResult
	var leanRes *formal.LeanCheckResult
	if hasExternal {
		if extRepo != "" || strings.TrimSpace(*tlaFile) != "" {
			res, err := formal.RunTLACheck(ctx, formal.TLACheckRequest{
				RepoRoot:        extRepo,
				TLAFile:         strings.TrimSpace(*tlaFile),
				TLCJarPath:      strings.TrimSpace(*tlcJar),
				ExpectedSyncSHA: resolvedSHA,
			})
			if err != nil {
				fmt.Fprintf(stderr, "external TLA+ check failed: %v\n", err)
				return 1
			}
			tlaRes = &res
		}
		if extRepo != "" || strings.TrimSpace(*leanDir) != "" {
			res, err := formal.RunLeanCheck(ctx, formal.LeanCheckRequest{
				RepoRoot:        extRepo,
				LeanDir:         strings.TrimSpace(*leanDir),
				ExpectedSyncSHA: resolvedSHA,
			})
			if err != nil {
				fmt.Fprintf(stderr, "Lean 4 formal check failed: %v\n", err)
				return 1
			}
			leanRes = &res
		}
	}

	if report != nil {
		if explicit["mermaid"] && !*mermaidFlag {
			report.MermaidDiagram = ""
		}
		if explicit["tla"] && !*tlaFlag {
			report.TLASpec = ""
		}
	}

	if *jsonOut {
		if !hasExternal && report != nil {
			writeCLIJSON(stdout, *report)
		} else {
			writeCLIJSON(stdout, map[string]any{
				"statechart": report,
				"tlaCheck":   tlaRes,
				"leanCheck":  leanRes,
			})
		}
	} else if *mermaidFlag || *tlaFlag {
		if report != nil {
			if *mermaidFlag {
				fmt.Fprint(stdout, report.MermaidDiagram)
			}
			if *tlaFlag {
				if *mermaidFlag && !strings.HasSuffix(report.MermaidDiagram, "\n") {
					fmt.Fprintln(stdout)
				}
				fmt.Fprint(stdout, report.TLASpec)
			}
		}
	} else {
		if report != nil {
			fmt.Fprintf(stdout, "Formal check %s: verdict=%s falsifiabilityOk=%t states=%d transitions=%d violatedFault=%s\n",
				report.MachineName, report.Verdict, report.FalsifiabilityOK,
				report.StatesExplored, report.TransitionsChecked, report.ViolatedInvariant)
		}
		if tlaRes != nil && (tlaRes.Verdict != domain.LayerSkipped || len(tlaRes.Modules) > 0 || strings.TrimSpace(*tlaFile) != "") {
			fmt.Fprintf(stdout, "TLA+/TLC external: verdict=%s (%s)\n", tlaRes.Verdict, tlaRes.Summary)
		}
		if leanRes != nil && (leanRes.Verdict != domain.LayerSkipped || leanRes.TheoremsCount > 0 || strings.TrimSpace(*leanDir) != "") {
			fmt.Fprintf(stdout, "Lean 4 audit: verdict=%s level=%s theorems=%d (%s)\n",
				leanRes.Verdict, leanRes.VerificationLevel, leanRes.TheoremsCount, leanRes.Summary)
		}
	}

	if report != nil && (report.Verdict != domain.LayerPass || !report.FalsifiabilityOK) {
		return 1
	}
	if tlaRes != nil && tlaRes.Verdict == domain.LayerFail {
		return 1
	}
	if leanRes != nil && leanRes.Verdict == domain.LayerFail {
		return 1
	}
	return 0
}

func newLocalGitDriftChecker(repoDir string) ship.TrunkDriftChecker {
	root := strings.TrimSpace(repoDir)
	if root == "" {
		root = "."
	}
	return func(ctx context.Context, _ domain.RepoRef, cr domain.ChangeRequest) (bool, error) {
		gctx := gitctx.Discover(ctx, root)
		if !gctx.IsGitRepo || strings.TrimSpace(gctx.RepoRoot) == "" {
			return false, nil
		}
		base := strings.TrimSpace(cr.BaseBranch)
		if base == "" {
			base = gctx.DefaultBranch
		}
		headRef := strings.TrimSpace(cr.HeadSHA)
		if headRef == "" {
			headRef = strings.TrimSpace(cr.HeadBranch)
		}
		if base == "" || headRef == "" {
			return false, nil
		}
		// Check whether refs exist locally before simulating merge-tree.
		if err := exec.CommandContext(ctx, "git", "-C", gctx.RepoRoot, "rev-parse", "--verify", "--quiet", headRef).Run(); err != nil {
			return false, nil
		}
		baseRef := base
		if err := exec.CommandContext(ctx, "git", "-C", gctx.RepoRoot, "rev-parse", "--verify", "--quiet", "origin/"+base).Run(); err == nil {
			baseRef = "origin/" + base
		} else if err := exec.CommandContext(ctx, "git", "-C", gctx.RepoRoot, "rev-parse", "--verify", "--quiet", base).Run(); err != nil {
			return false, nil
		}
		cmd := exec.CommandContext(ctx, "git", "-C", gctx.RepoRoot, "merge-tree", "--write-tree", baseRef, headRef)
		if err := cmd.Run(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
				return true, nil
			}
			return false, err
		}
		return false, nil
	}
}

func runForensics(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("forensics", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tracePath := fs.String("trace-json", "", "path to JSON file containing TraceSample records")
	topN := fs.Int("top", 10, "maximum number of hot frames to report (1-50)")
	dbPath := fs.String("db", ":memory:", "SQLite database path for trace ingestion")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	trimmedTrace := strings.TrimSpace(*tracePath)
	if trimmedTrace == "" {
		fmt.Fprintln(stderr, "forensics requires --trace-json <path>")
		return 1
	}

	raw, err := os.ReadFile(trimmedTrace)
	if err != nil {
		fmt.Fprintf(stderr, "read --trace-json %q: %v\n", trimmedTrace, err)
		return 1
	}
	samples, err := parseTraceSamplesJSON(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse --trace-json: %v\n", err)
		return 1
	}

	analyzer, err := forensics.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open forensics analyzer: %v\n", err)
		return 1
	}
	defer analyzer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := analyzer.Ingest(ctx, samples); err != nil {
		fmt.Fprintf(stderr, "ingest trace samples: %v\n", err)
		return 1
	}
	report, err := analyzer.Analyze(ctx, *topN)
	if err != nil {
		fmt.Fprintf(stderr, "analyze trace samples: %v\n", err)
		return 1
	}

	if *jsonOut {
		writeCLIJSON(stdout, report)
		return 0
	}

	fmt.Fprintf(stdout, "%s\n", report.Summary)
	for _, f := range report.HotFrames {
		fmt.Fprintf(stdout, "  %-36s samples=%d (%.2f%%) alloc=%dB\n", f.Symbol, f.Samples, f.Percent, f.BytesAlloc)
	}
	return 0
}

func runCorrect(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("correct", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	decisionsPath := fs.String("decisions", "", "path to decisions.tsv (defaults to stored decisions)")
	findingsPath := fs.String("findings-json", "", "optional JSON file with []ReviewFinding or ReviewMatrix")
	existingPath := fs.String("existing-json", "", "optional JSON file with []RuleEnforcementRow")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	var decisions []domain.DecisionRow
	if path := strings.TrimSpace(*decisionsPath); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "read --decisions %q: %v\n", path, err)
			return 1
		}
		parsed, err := review.ParseDecisionsTSV(string(data))
		if err != nil {
			fmt.Fprintf(stderr, "parse --decisions %q: %v\n", path, err)
			return 1
		}
		decisions = parsed
	} else {
		st, err := openStoreForCLI(*dataDir, *tsvFlag, global)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		stored, err := st.ListDecisions(ctx, 0)
		if err != nil {
			fmt.Fprintf(stderr, "list stored decisions: %v\n", err)
			return 1
		}
		decisions = stored
	}

	findings, err := loadFindingsInput(*findingsPath)
	if err != nil {
		fmt.Fprintf(stderr, "load --findings-json: %v\n", err)
		return 1
	}

	var existing []domain.RuleEnforcementRow
	hasExplicitExisting := false
	if path := strings.TrimSpace(*existingPath); path != "" {
		hasExplicitExisting = true
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "read --existing-json %q: %v\n", path, err)
			return 1
		}
		if err := json.Unmarshal(raw, &existing); err != nil {
			fmt.Fprintf(stderr, "parse --existing-json: %v\n", err)
			return 1
		}
	}

	mined := evolve.MineMistakeClasses(decisions, findings)
	if !hasExplicitExisting {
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

	if *jsonOut {
		writeCLIJSON(stdout, map[string]any{
			"decisionCount":       len(decisions),
			"findingCount":        len(findings),
			"mistakeClasses":      classes,
			"enforcementRows":     table,
			"deletableProseRules": deletable,
		})
		return 0
	}

	fmt.Fprintf(stdout, "Correct miner: decisions=%d findings=%d recurringClasses=%d enforcementRows=%d deletableProse=%d\n",
		len(decisions), len(findings), len(classes), len(table), len(deletable))
	for _, row := range table {
		fmt.Fprintf(stdout, "  [%s] %s (%dx) -> %s (%s)\n",
			row.Status, row.MistakeClass, row.Occurrences, row.PyramidLevel, row.TargetFile)
	}
	return 0
}

func runEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	benchDir := fs.String("bench", "", "path to dual review_bench corpus directory for benchmark evaluation")
	modeFilter := fs.String("mode", "all", "benchmark mode filter when --bench is set: all, deterministic, or semantic")
	strict := fs.Bool("strict", false, "exit non-zero when --bench verdict is FAIL")
	aPath := fs.String("a", "", "path to Candidate A JSON submission")
	bPath := fs.String("b", "", "path to Candidate B JSON submission")
	rubricPath := fs.String("rubric", "", "path to HiddenRubric JSON file")
	swap := fs.Bool("swap", false, "swap Candidate A and B presentation order")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if trimmedBench := strings.TrimSpace(*benchDir); trimmedBench != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		report, err := evolve.RunReviewBenchmark(ctx, evolve.BenchEvalOptions{
			BenchDir:      trimmedBench,
			ModeFilter:    *modeFilter,
			OpenAIConfigs: review.OpenAIConfigsFromEnv(),
		})
		if err != nil {
			fmt.Fprintf(stderr, "eval bench failed: %v\n", err)
			return 1
		}
		if *jsonOut {
			writeCLIJSON(stdout, report)
		} else {
			fmt.Fprintf(stdout, "Bench %s: verdict=%s ran=%d skipped=%d TP=%d FP=%d FN=%d precision=%.4f recall=%.4f corroboratedRate=%.4f\n",
				report.BenchDir, report.Verdict, report.RanCases, report.SkippedCases,
				report.TP, report.FP, report.FN, report.Precision, report.Recall, report.CorroboratedRate)
		}
		if *strict && report.Verdict == domain.LayerFail {
			return 1
		}
		return 0
	}

	candA, err := loadRequiredJSONFile[evolve.CandidateSubmission](*aPath, "--a")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	candB, err := loadRequiredJSONFile[evolve.CandidateSubmission](*bPath, "--b")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rubric, err := loadRequiredJSONFile[evolve.HiddenRubric](*rubricPath, "--rubric")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	report, err := evolve.EvaluateAB(evolve.EvalConfig{
		Rubric:    *rubric,
		SwapOrder: *swap,
	}, *candA, *candB)
	if err != nil {
		fmt.Fprintf(stderr, "eval failed: %v\n", err)
		return 1
	}

	if *jsonOut {
		writeCLIJSON(stdout, report)
		return 0
	}

	fmt.Fprintf(stdout, "Eval %q: winner=%s leakageFree=%t transcriptPass=%t scores=%v\n",
		report.TaskName, report.Winner, report.LeakageFree, report.TranscriptPass, report.Scores)
	return 0
}

func readFileOrInlineJSON(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty JSON path/payload")
	}
	data, err := os.ReadFile(trimmed)
	if err == nil {
		return data, nil
	}
	if errors.Is(err, os.ErrNotExist) && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) {
		return []byte(trimmed), nil
	}
	return nil, err
}

func loadOptionalJSONFile[T any](path string) (*T, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, nil
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func loadRequiredJSONFile[T any](path, flagName string) (*T, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%s is required", flagName)
	}
	val, err := loadOptionalJSONFile[T](trimmed)
	if err != nil {
		return nil, fmt.Errorf("load %s %q: %w", flagName, trimmed, err)
	}
	return val, nil
}

func parseV2RepoRef(forgeRaw, hostRaw, repoRaw, baseURL string) (domain.RepoRef, error) {
	forge := strings.TrimSpace(forgeRaw)
	if forge == "" {
		combined := strings.ToLower(hostRaw + " " + baseURL)
		if strings.Contains(combined, "gitlab") {
			forge = string(domain.ForgeGitLab)
		} else {
			forge = string(domain.ForgeGitHub)
		}
	}
	return parseRepoRef(forge, hostRaw, repoRaw, baseURL)
}

func resolveBundleRepoRef(forgeRaw, hostRaw, repoRaw string) (domain.RepoRef, error) {
	if strings.TrimSpace(repoRaw) == "" {
		return domain.RepoRef{
			Forge:     domain.ForgeGitHub,
			Host:      "github.ibm.com",
			Namespace: "relman",
			Name:      "workspace",
		}, nil
	}
	return parseV2RepoRef(forgeRaw, hostRaw, repoRaw, "")
}

func cliIsProdTarget(cfg domain.PolicyConfig, entries []domain.StackEntry) bool {
	if cfg.Env == domain.EnvProd {
		return true
	}
	for _, entry := range entries {
		if entry.CR.State == domain.CRMerged {
			continue
		}
		b := strings.ToLower(strings.TrimSpace(entry.CR.BaseBranch))
		if b == "main" || b == "master" || b == "prod" || b == "production" || strings.HasPrefix(b, "release/") {
			return true
		}
		for _, p := range cfg.ProtectedBranches {
			if strings.EqualFold(strings.TrimSpace(p), b) {
				return true
			}
		}
	}
	return false
}

func parseTraceSamplesJSON(raw []byte) ([]forensics.TraceSample, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("trace JSON is empty")
	}
	if strings.HasPrefix(trimmed, "[") {
		var samples []forensics.TraceSample
		if err := json.Unmarshal([]byte(trimmed), &samples); err != nil {
			return nil, err
		}
		return samples, nil
	}
	var env struct {
		Samples []forensics.TraceSample `json:"samples"`
	}
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return nil, err
	}
	return env.Samples, nil
}

func loadFindingsInput(path string) ([]domain.ReviewFinding, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "[") {
		var findings []domain.ReviewFinding
		if err := json.Unmarshal([]byte(text), &findings); err != nil {
			return nil, err
		}
		return findings, nil
	}
	var matrix domain.ReviewMatrix
	if err := json.Unmarshal([]byte(text), &matrix); err != nil {
		return nil, err
	}
	var findings []domain.ReviewFinding
	for _, layer := range matrix.Layers {
		findings = append(findings, layer.Findings...)
	}
	return findings, nil
}

// runFormalRank prints the candidate ranking for formal review step 1. It runs
// no checks and writes no state.
func runFormalRank(repoDir string, jsonOut bool, stdout, stderr io.Writer) int {
	root := strings.TrimSpace(repoDir)
	if root == "" {
		root = "."
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cands, err := formalreview.RankCandidates(ctx, formalreview.RankOptions{RepoDir: root})
	if err != nil {
		fmt.Fprintf(stderr, "rank candidates: %v\n", err)
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cands); err != nil {
			fmt.Fprintf(stderr, "encode candidates: %v\n", err)
			return 1
		}
		return 0
	}
	if len(cands) == 0 {
		fmt.Fprintln(stdout, "No candidate functions found.")
		return 0
	}
	for _, c := range cands {
		fmt.Fprintf(stdout, "%2d. [%3d] %s\n     %s\n", c.Number, c.Score, c.Name, c.Reason)
	}
	return 0
}

// runFormalFidelity runs the Go-vs-Lean differential check for one built-in
// adapter. It reads the Lean model, runs the lean binary when present, and
// prints the verdict with any mismatches. It writes no state.
func runFormalFidelity(name, leanModel string, jsonOut bool, stdout, stderr io.Writer) int {
	adapter, ok := fidelity.AdapterByName(name)
	if !ok {
		fmt.Fprintf(stderr, "unknown fidelity adapter %q; known: %s\n", name, strings.Join(fidelity.AdapterNames(), ", "))
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	rep := fidelity.Run(ctx, adapter, fidelity.LeanCLI{ModelPath: leanModel}, leanModel)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "encode fidelity report: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "Fidelity %s: %s\n%s\n", rep.Adapter, rep.Verdict, rep.Reason)
		shown := 0
		for _, r := range rep.Results {
			if rep.Verdict != fidelity.VerdictMismatch || r.Match {
				continue
			}
			if shown == 0 {
				fmt.Fprintln(stdout, "Mismatches (Go vs Lean):")
			}
			shown++
			fmt.Fprintf(stdout, "  inputs=%v go=%s lean=%s %s\n", r.Inputs, r.GoResult, r.LeanResult, r.Error)
		}
	}
	if rep.Verdict == fidelity.VerdictMismatch {
		return 1
	}
	return 0
}
