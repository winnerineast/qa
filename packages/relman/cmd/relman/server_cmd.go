package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/github"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/forge/gitlab"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/mcp"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/web"
)

func runWatch(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	forgeStr := fs.String("forge", "", "forge kind: github or gitlab")
	host := fs.String("host", "", "forge hostname")
	repoStr := fs.String("repo", "", "repository in namespace/name format")
	crNum := fs.Int("cr", 0, "optional single CR number (defaults to all open CRs)")
	_ = fs.Bool("once", true, "evaluate once and exit with policy exit code")
	baseURL := fs.String("base-url", "", "override forge REST API base URL")
	graphQLURL := fs.String("graphql-url", "", "override GitHub GraphQL URL")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
	requireVerifier := fs.Bool("require-verifier", false, "require independent verifier verdict before READY")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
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
		cr, queryErr := adapter.GetChangeRequest(ctx, repoRef, *crNum)
		if queryErr != nil {
			return emitWatchQueryError(andon, cfg, repoRef, *crNum, queryErr, *jsonOut, stdout, stderr)
		}
		crs = []domain.ChangeRequest{cr}
	} else {
		listed, queryErr := adapter.ListOpenChangeRequests(ctx, repoRef)
		if queryErr != nil {
			return emitWatchQueryError(andon, cfg, repoRef, 0, queryErr, *jsonOut, stdout, stderr)
		}
		crs = listed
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

	if *jsonOut {
		writeCLIJSON(stdout, map[string]any{
			"repo":            repoRef,
			"status":          decision.Status,
			"exitCode":        decision.ExitCode,
			"effectiveTrust":  decision.EffectiveTrust,
			"blocker":         decision.Blocker,
			"verifiedRunIds":  decision.VerifiedRunIDs,
			"ceilingCrNumber": decision.CeilingCRNumber,
			"pendingCrNumber": decision.PendingCRNumber,
			"entries":         entries,
		})
		return decision.ExitCode
	}

	fmt.Fprintf(stdout, "Repo: %s (%s/%s)\n", repoRef.FullName(), repoRef.Forge, repoRef.Host)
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
	return decision.ExitCode
}

func emitWatchQueryError(andon domain.AndonState, cfg domain.PolicyConfig, repo domain.RepoRef, crNumber int, queryErr error, jsonOut bool, stdout, stderr io.Writer) int {
	if andon.Active {
		dec := policy.NewEngine().EvaluateStack(nil, cfg, andon)
		if jsonOut {
			writeCLIJSON(stdout, map[string]any{
				"repo":           repo,
				"status":         dec.Status,
				"exitCode":       dec.ExitCode,
				"effectiveTrust": dec.EffectiveTrust,
				"blocker":        dec.Blocker,
			})
		} else {
			fmt.Fprintf(stderr, "Andon active: %s\n", andon.Reason)
		}
		return dec.ExitCode
	}

	detail := domain.SanitizeSecretError(queryErr)
	exitCode := domain.BlockerStatusQuery.ExitCode()
	blocker := &domain.MergeBlocker{
		Kind:     domain.BlockerStatusQuery,
		CRNumber: crNumber,
		Summary:  "failed to query forge",
		Detail:   detail,
	}
	if jsonOut {
		writeCLIJSON(stdout, map[string]any{
			"repo":           repo,
			"status":         domain.StatusBlocker,
			"exitCode":       exitCode,
			"effectiveTrust": cfg.EffectiveTrustMode("main"),
			"blocker":        blocker,
		})
	} else {
		fmt.Fprintf(stderr, "watch query failed: %s\n", detail)
	}
	return exitCode
}

func resolveVerdictForCR(ctx context.Context, st domain.Store, repo domain.RepoRef, cr domain.ChangeRequest) (*domain.VerificationVerdict, error) {
	isIndependentMatch := func(v *domain.VerificationVerdict) bool {
		if v == nil {
			return false
		}
		if crAuthor := strings.TrimSpace(cr.Author); crAuthor != "" && strings.EqualFold(strings.TrimSpace(v.VerifierActor), crAuthor) {
			return false
		}
		if strings.TrimSpace(cr.HeadSHA) != "" && strings.EqualFold(strings.TrimSpace(v.HeadSHA), strings.TrimSpace(cr.HeadSHA)) {
			return true
		}
		return strings.TrimSpace(cr.PatchID) != "" && strings.EqualFold(strings.TrimSpace(v.PatchID), strings.TrimSpace(cr.PatchID))
	}

	latest, err := st.LatestVerdict(ctx, repo, cr.Number)
	if err != nil {
		return nil, err
	}
	if isIndependentMatch(latest) {
		return latest, nil
	}
	if strings.TrimSpace(cr.PatchID) != "" {
		byPatch, err := st.VerdictByPatchID(ctx, repo, cr.PatchID)
		if err != nil {
			return nil, err
		}
		if byPatch != nil && (byPatch.CRNumber == 0 || byPatch.CRNumber == cr.Number) && isIndependentMatch(byPatch) {
			return byPatch, nil
		}
	}
	return nil, nil
}

func runMCP(args []string, global globalOpts, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runMCPWithContext(ctx, args, global, stdin, stdout, stderr)
}

func runMCPWithContext(ctx context.Context, args []string, global globalOpts, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	transport := fs.String("transport", "stdio", "MCP transport: stdio or http")
	profileStr := fs.String("profile", "standalone", "MCP tool surface profile: standalone (23 tools) or suite (12 gate tools)")
	addr := fs.String("addr", "127.0.0.1:8788", "HTTP listen address when --transport http")
	dashboardURL := fs.String("dashboard-url", "", "optional Web Dashboard base URL for deep links")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	if err := fs.Parse(args); err != nil {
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

	mode := strings.ToLower(strings.TrimSpace(*transport))
	if mode != "stdio" && mode != "http" {
		fmt.Fprintf(stderr, "invalid --transport %q: expected stdio or http\n", *transport)
		return 1
	}
	mcpProfile := strings.ToLower(strings.TrimSpace(*profileStr))
	if mcpProfile != "standalone" && mcpProfile != "suite" {
		fmt.Fprintf(stderr, "invalid --profile %q: expected standalone or suite\n", *profileStr)
		return 1
	}

	st, err := openStoreForCLI(*dataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	resolveForge := func(repo domain.RepoRef) (domain.ForgeAdapter, error) {
		return buildForgeAdapter(repo.Forge, repo.Host, "", "", *caFile, *allowGHCLI)
	}

	srv := mcp.NewServer(mcp.Dependencies{
		Store:        st,
		ResolveForge: resolveForge,
		Policy:       policy.NewEngine(),
		DefaultPolicy: domain.PolicyConfig{
			Mode:            domain.TrustSupervised,
			RequiredCFLevel: cfLevel,
			Env:             envTier,
			ProdPolicyLock:  *prodLock,
		},
		DashboardBaseURL: *dashboardURL,
		ServerVersion:    Version,
		Profile:          mcpProfile,
	})

	if mode == "stdio" {
		if err := srv.ServeStdio(ctx, stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "mcp stdio error: %v\n", err)
			return 1
		}
		return 0
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", srv.HTTPHandler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"status":"ok","version":%q}`, Version)
	})

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Fprintf(stdout, "ReleaseManager MCP listening on http://%s\n", ln.Addr().String())

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		err = <-serveErr
	case err = <-serveErr:
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "mcp http server error: %v\n", err)
		return 1
	}
	return 0
}

func runUI(args []string, global globalOpts, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUIWithContext(ctx, args, global, stdout, stderr)
}

func runUIWithContext(ctx context.Context, args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	addr := fs.String("addr", "127.0.0.1:8787", "TCP listen address")
	forgeStr := fs.String("forge", "", "optional forge kind: github or gitlab")
	host := fs.String("host", "", "optional forge hostname")
	repoStr := fs.String("repo", "", "optional repository in namespace/name format")
	baseURL := fs.String("base-url", "", "override forge REST API base URL")
	graphQLURL := fs.String("graphql-url", "", "override GitHub GraphQL URL")
	caFile := fs.String("ca-file", "", "path to custom TLS CA PEM bundle")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	cfLevelInt := fs.Int("cf-level", 0, "required SHIP-HATS CF_LEVEL (0-4)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
	allowGHCLI := fs.Bool("allow-gh-cli", true, "allow gh auth token fallback on GitHub")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	visited := visitedFlags(fs)
	gctx := resolveCLIGitContext(".")
	applyRepoConfigPolicyDefaults(visited, gctx.Config, envStr, cfLevelInt, nil)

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

	var repoPtr *domain.RepoRef
	var forgeAdapter domain.ForgeAdapter
	explicitRepo := visited["forge"] || visited["host"] || visited["repo"] || visited["base-url"] ||
		strings.TrimSpace(*forgeStr) != "" || strings.TrimSpace(*repoStr) != ""
	if explicitRepo {
		repoRef, err := parseRepoRef(*forgeStr, *host, *repoStr, *baseURL)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		adapter, err := buildForgeAdapter(repoRef.Forge, repoRef.Host, *baseURL, *graphQLURL, *caFile, *allowGHCLI)
		if err != nil {
			fmt.Fprintf(stderr, "configure forge adapter: %s\n", domain.SanitizeSecretError(err))
			return 1
		}
		repoPtr = &repoRef
		forgeAdapter = adapter
	} else if gctx.Repo != nil {
		inferred := *gctx.Repo
		repoPtr = &inferred
		if adapter, adErr := buildForgeAdapter(inferred.Forge, inferred.Host, *baseURL, *graphQLURL, *caFile, *allowGHCLI); adErr == nil {
			forgeAdapter = adapter
		} else {
			fmt.Fprintf(stderr, "note: forge polling disabled (%s); local review remains active\n", domain.SanitizeSecretError(adErr))
		}
	}

	effDataDir := resolveDataDirForCommand(fs, *dataDir, global, gctx.WorkDir)
	st, err := openStoreForCLI(effDataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	defer ln.Close()

	boundURL := "http://" + ln.Addr().String()
	policyCfg := domain.PolicyConfig{
		Mode:            domain.TrustSupervised,
		RequiredCFLevel: cfLevel,
		Env:             envTier,
		ProdPolicyLock:  *prodLock,
	}

	resolveForge := func(repo domain.RepoRef) (domain.ForgeAdapter, error) {
		if forgeAdapter != nil && repoPtr != nil &&
			repo.Forge == repoPtr.Forge && strings.EqualFold(repo.Host, repoPtr.Host) {
			return forgeAdapter, nil
		}
		return buildForgeAdapter(repo.Forge, repo.Host, "", "", *caFile, *allowGHCLI)
	}

	mcpSrv := mcp.NewServer(mcp.Dependencies{
		Store:            st,
		ResolveForge:     resolveForge,
		Policy:           policy.NewEngine(),
		DefaultPolicy:    policyCfg,
		DashboardBaseURL: boundURL,
		ServerVersion:    Version,
	})

	webSrv, err := web.NewServer(web.Config{
		Version:            Version,
		Store:              st,
		Forge:              forgeAdapter,
		Repo:               repoPtr,
		Policy:             policy.NewEngine(),
		PolicyConfig:       policyCfg,
		MCPHandler:         mcpSrv.HTTPHandler(),
		DefaultRepoRoot:    gctx.RepoRoot,
		DefaultExcludeDirs: gctx.Config.ExcludeDirs,
	})
	if err != nil {
		fmt.Fprintf(stderr, "create web server: %v\n", err)
		return 1
	}

	httpSrv := &http.Server{
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Fprintf(stdout, "ReleaseManager UI listening on %s\n", boundURL)

	var refreshWG sync.WaitGroup
	if forgeAdapter != nil && repoPtr != nil {
		refreshWG.Add(1)
		go func() {
			defer refreshWG.Done()
			refreshCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if _, refreshErr := webSrv.Refresh(refreshCtx); refreshErr != nil {
				fmt.Fprintf(stderr, "initial ui refresh warning: %v\n", refreshErr)
			}
		}()
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		err = <-serveErr
	case err = <-serveErr:
	}

	refreshWG.Wait()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "ui server error: %v\n", err)
		return 1
	}
	return 0
}

func buildForgeAdapter(forge domain.ForgeKind, host, baseURL, graphQLURL, caFile string, allowGHCLI bool) (domain.ForgeAdapter, error) {
	switch forge {
	case domain.ForgeGitHub:
		return github.New(github.Config{
			Host:               host,
			BaseURL:            baseURL,
			GraphQLURL:         graphQLURL,
			CAFile:             caFile,
			AllowGHCLIFallback: allowGHCLI,
		})
	case domain.ForgeGitLab:
		return gitlab.New(gitlab.Config{
			Host:    host,
			BaseURL: baseURL,
			CAFile:  caFile,
		})
	default:
		return nil, fmt.Errorf("unsupported forge %q", forge)
	}
}

func hostFromURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("invalid --base-url %q", raw)
	}
	return u.Host, nil
}
