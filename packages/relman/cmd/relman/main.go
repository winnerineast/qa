package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

var Version = "2.1.0-dev"

type globalOpts struct {
	dataDir         string
	dataDirExplicit bool
	tsvPath         string
	tsvExplicit     bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	global, rest, err := parseLeadingGlobalFlags(args, defaultGlobalOpts())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	if len(rest) == 0 {
		printCompactUsage(stderr)
		return 1
	}

	switch rest[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "relman %s\n", Version)
		return 0
	case "help", "--help", "-h":
		if hasAllFlag(rest[1:]) {
			printFullUsage(stdout)
		} else {
			printCompactUsage(stdout)
		}
		return 0
	case "check":
		return runCheck(rest[1:], global, stdout, stderr)
	case "pr":
		return runPR(rest[1:], global, stdout, stderr)
	case "pass":
		return runPass(rest[1:], global, stdout, stderr)
	case "status":
		return runStatus(rest[1:], global, stdout, stderr)
	case "watch":
		return runWatch(rest[1:], global, stdout, stderr)
	case "andon":
		return runAndon(rest[1:], global, stdout, stderr)
	case "trust":
		return runTrust(rest[1:], global, stdout, stderr)
	case "verify":
		return runVerify(rest[1:], global, stdout, stderr)
	case "mcp":
		return runMCP(rest[1:], global, stdin, stdout, stderr)
	case "ui":
		return runUI(rest[1:], global, stdout, stderr)
	case "hook":
		return runHook(rest[1:], global, stdin, stdout, stderr)
	case "install":
		return runInstall(rest[1:], stdout, stderr)
	case "uninstall":
		return runUninstall(rest[1:], stdout, stderr)
	case "doctor":
		return runDoctor(rest[1:], stdout, stderr)
	case "tools":
		return runTools(rest[1:], stdout, stderr)
	case "review":
		return runReview(rest[1:], global, stdin, stdout, stderr)
	case "validate":
		return runValidate(rest[1:], stdout, stderr)
	case "ship":
		return runShip(rest[1:], global, stdout, stderr)
	case "ketchup":
		return runKetchup(rest[1:], global, stdout, stderr)
	case "bundle":
		return runBundle(rest[1:], global, stdout, stderr)
	case "formal":
		return runFormal(rest[1:], stdout, stderr)
	case "forensics":
		return runForensics(rest[1:], stdout, stderr)
	case "correct":
		return runCorrect(rest[1:], global, stdout, stderr)
	case "eval":
		return runEval(rest[1:], stdout, stderr)
	case "evolve":
		return runEvolve(rest[1:], global, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", rest[0])
		printCompactUsage(stderr)
		return 1
	}
}

func hasAllFlag(args []string) bool {
	for _, a := range args {
		if a == "--all" || a == "-all" {
			return true
		}
	}
	return false
}

func defaultDataDir() string {
	return gitctx.DefaultDataDir("")
}

func defaultGlobalOpts() globalOpts {
	return globalOpts{
		dataDir: defaultDataDir(),
	}
}

func parseLeadingGlobalFlags(args []string, base globalOpts) (globalOpts, []string, error) {
	opts := base
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		if a == "--" {
			i++
			break
		}
		switch {
		case a == "--data-dir" || a == "-data-dir":
			if i+1 >= len(args) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.dataDir = args[i+1]
			opts.dataDirExplicit = true
			i += 2
		case strings.HasPrefix(a, "--data-dir="):
			opts.dataDir = strings.TrimPrefix(a, "--data-dir=")
			opts.dataDirExplicit = true
			i++
		case strings.HasPrefix(a, "-data-dir="):
			opts.dataDir = strings.TrimPrefix(a, "-data-dir=")
			opts.dataDirExplicit = true
			i++
		case a == "--tsv" || a == "-tsv":
			if i+1 >= len(args) {
				return opts, nil, fmt.Errorf("flag %s requires a value", a)
			}
			opts.tsvPath = args[i+1]
			opts.tsvExplicit = true
			i += 2
		case strings.HasPrefix(a, "--tsv="):
			opts.tsvPath = strings.TrimPrefix(a, "--tsv=")
			opts.tsvExplicit = true
			i++
		case strings.HasPrefix(a, "-tsv="):
			opts.tsvPath = strings.TrimPrefix(a, "-tsv=")
			opts.tsvExplicit = true
			i++
		default:
			return opts, args[i:], nil
		}
	}
	return opts, args[i:], nil
}

func registerGlobalFlags(fs *flag.FlagSet, opts globalOpts) (dataDir *string, tsv *string) {
	dataDir = fs.String("data-dir", opts.dataDir, "state directory for relman.db and default decisions.tsv")
	tsvInit := ""
	if opts.tsvExplicit {
		tsvInit = opts.tsvPath
	}
	tsv = fs.String("tsv", tsvInit, "append-only decisions.tsv path (defaults to <data-dir>/decisions.tsv)")
	return dataDir, tsv
}

func resolveStorePaths(dataDir, tsvFlag string, opts globalOpts) (dbPath string, tsvPath string) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		dir = defaultDataDir()
	}
	dbPath = filepath.Join(dir, "relman.db")

	tsv := strings.TrimSpace(tsvFlag)
	if tsv == "" && opts.tsvExplicit {
		tsv = strings.TrimSpace(opts.tsvPath)
	}
	if tsv == "" {
		tsv = filepath.Join(dir, "decisions.tsv")
	}
	return dbPath, tsv
}

func openStoreForCLI(dataDir, tsvFlag string, opts globalOpts) (*store.SQLiteStore, error) {
	dbPath, tsvPath := resolveStorePaths(dataDir, tsvFlag, opts)
	return store.Open(dbPath, tsvPath)
}

func runStatus(args []string, global globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, global)
	jsonOut := fs.Bool("json", false, "emit JSON output")
	branch := fs.String("branch", "", "target branch for ProdPolicyLock evaluation")
	envStr := fs.String("env", string(domain.EnvDev), "environment tier (dev, sit, uat, staging, prod)")
	prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock on prod and protected branches")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	envTier, err := parseEnvTier(*envStr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	st, err := openStoreForCLI(*dataDir, *tsvFlag, global)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
	decisions, err := st.ListDecisions(ctx, 20)
	if err != nil {
		fmt.Fprintf(stderr, "list decisions: %v\n", err)
		return 1
	}
	if decisions == nil {
		decisions = []domain.DecisionRow{}
	}

	cfg := domain.PolicyConfig{
		Mode:           mode,
		Env:            envTier,
		ProdPolicyLock: *prodLock,
	}
	effective := cfg.EffectiveTrustMode(*branch)

	if *jsonOut {
		writeCLIJSON(stdout, map[string]any{
			"andon":               andon,
			"trustMode":           mode,
			"effectiveTrust":      effective,
			"prodPolicyLock":      *prodLock,
			"env":                 envTier,
			"targetBranch":        strings.TrimSpace(*branch),
			"recentDecisionCount": len(decisions),
			"decisions":           decisions,
		})
		return 0
	}

	andonLabel := "inactive"
	if andon.Active {
		andonLabel = fmt.Sprintf("ACTIVE (%s, raised by %s)", andon.Reason, andon.RaisedBy)
	}
	fmt.Fprintf(stdout, "Andon: %s\n", andonLabel)
	fmt.Fprintf(stdout, "Trust: stored=%s effective=%s prodPolicyLock=%t env=%s\n", mode, effective, *prodLock, envTier)
	fmt.Fprintf(stdout, "Recent decisions: %d\n", len(decisions))
	return 0
}

func runAndon(args []string, global globalOpts, stdout, stderr io.Writer) int {
	opts, rest, err := parseLeadingGlobalFlags(args, global)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "andon requires subcommand <status|raise|clear>")
		return 1
	}

	action := rest[0]
	switch action {
	case "status":
		fs := flag.NewFlagSet("andon status", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir, tsvFlag := registerGlobalFlags(fs, opts)
		jsonOut := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(rest[1:]); err != nil {
			return 1
		}
		st, err := openStoreForCLI(*dataDir, *tsvFlag, opts)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		andon, err := st.GetAndon(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "get andon: %v\n", err)
			return 1
		}
		if *jsonOut {
			writeCLIJSON(stdout, andon)
			return 0
		}
		if andon.Active {
			fmt.Fprintf(stdout, "Andon: ACTIVE | reason=%q | raisedBy=%s\n", andon.Reason, andon.RaisedBy)
		} else {
			fmt.Fprintln(stdout, "Andon: inactive")
		}
		return 0

	case "raise":
		fs := flag.NewFlagSet("andon raise", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir, tsvFlag := registerGlobalFlags(fs, opts)
		reason := fs.String("reason", "", "reason for raising the global Andon stop")
		by := fs.String("by", "", "actor raising the Andon stop")
		agent := fs.String("agent", "", "optional agent identifier")
		jsonOut := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(rest[1:]); err != nil {
			return 1
		}
		trimmedReason := strings.TrimSpace(*reason)
		trimmedBy := strings.TrimSpace(*by)
		trimmedAgent := strings.TrimSpace(*agent)
		if trimmedReason == "" || trimmedBy == "" {
			fmt.Fprintln(stderr, "andon raise requires --reason and --by")
			return 1
		}

		st, err := openStoreForCLI(*dataDir, *tsvFlag, opts)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		now := time.Now().UTC()
		state := domain.AndonState{
			Active:   true,
			Reason:   trimmedReason,
			RaisedBy: trimmedBy,
			AgentID:  trimmedAgent,
			RaisedAt: &now,
		}
		if err := st.RaiseAndon(ctx, state); err != nil {
			fmt.Fprintf(stderr, "raise andon: %v\n", err)
			return 1
		}
		if err := st.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: now,
			Phase:     "andon",
			Decision:  "andon_raise",
			Why:       trimmedReason,
			Evidence:  fmt.Sprintf("raisedBy=%s agentId=%s", trimmedBy, trimmedAgent),
			Result:    "active",
		}); err != nil {
			fmt.Fprintf(stderr, "append decision: %v\n", err)
			return 1
		}
		if *jsonOut {
			writeCLIJSON(stdout, state)
			return 0
		}
		fmt.Fprintf(stdout, "Andon raised by %s: %s\n", trimmedBy, trimmedReason)
		return 0

	case "clear":
		fs := flag.NewFlagSet("andon clear", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir, tsvFlag := registerGlobalFlags(fs, opts)
		by := fs.String("by", "", "actor clearing the Andon stop")
		reason := fs.String("reason", "andon cleared", "resolution reason")
		jsonOut := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(rest[1:]); err != nil {
			return 1
		}
		trimmedBy := strings.TrimSpace(*by)
		if trimmedBy == "" {
			fmt.Fprintln(stderr, "andon clear requires --by")
			return 1
		}
		trimmedReason := strings.TrimSpace(*reason)
		if trimmedReason == "" {
			trimmedReason = "andon cleared"
		}

		st, err := openStoreForCLI(*dataDir, *tsvFlag, opts)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		now := time.Now().UTC()
		if err := st.ClearAndon(ctx, trimmedBy, now); err != nil {
			fmt.Fprintf(stderr, "clear andon: %v\n", err)
			return 1
		}
		if err := st.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: now,
			Phase:     "andon",
			Decision:  "andon_clear",
			Why:       trimmedReason,
			Evidence:  fmt.Sprintf("clearedBy=%s", trimmedBy),
			Result:    "cleared",
		}); err != nil {
			fmt.Fprintf(stderr, "append decision: %v\n", err)
			return 1
		}
		state, err := st.GetAndon(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "get andon: %v\n", err)
			return 1
		}
		if *jsonOut {
			writeCLIJSON(stdout, state)
			return 0
		}
		fmt.Fprintf(stdout, "Andon cleared by %s: %s\n", trimmedBy, trimmedReason)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown andon subcommand %q: expected status, raise, or clear\n", action)
		return 1
	}
}

func runTrust(args []string, global globalOpts, stdout, stderr io.Writer) int {
	opts, rest, err := parseLeadingGlobalFlags(args, global)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "trust requires subcommand <get|set>")
		return 1
	}

	action := rest[0]
	switch action {
	case "get":
		fs := flag.NewFlagSet("trust get", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir, tsvFlag := registerGlobalFlags(fs, opts)
		branch := fs.String("branch", "", "target branch for ProdPolicyLock evaluation")
		envStr := fs.String("env", string(domain.EnvDev), "environment tier")
		prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
		jsonOut := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(rest[1:]); err != nil {
			return 1
		}
		envTier, err := parseEnvTier(*envStr)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}

		st, err := openStoreForCLI(*dataDir, *tsvFlag, opts)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		mode, err := st.GetTrustMode(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "get trust mode: %v\n", err)
			return 1
		}
		cfg := domain.PolicyConfig{
			Mode:           mode,
			Env:            envTier,
			ProdPolicyLock: *prodLock,
		}
		effective := cfg.EffectiveTrustMode(*branch)
		if *jsonOut {
			writeCLIJSON(stdout, map[string]any{
				"mode":           mode,
				"effectiveTrust": effective,
				"prodPolicyLock": *prodLock,
				"env":            envTier,
				"targetBranch":   strings.TrimSpace(*branch),
			})
			return 0
		}
		fmt.Fprintf(stdout, "Trust: mode=%s effective=%s prodPolicyLock=%t\n", mode, effective, *prodLock)
		return 0

	case "set":
		fs := flag.NewFlagSet("trust set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir, tsvFlag := registerGlobalFlags(fs, opts)
		modeStr := fs.String("mode", "", "trust mode: manual, supervised, or auto")
		by := fs.String("by", "", "actor updating trust mode")
		reason := fs.String("reason", "trust mode updated", "reason for updating trust mode")
		branch := fs.String("branch", "", "target branch for ProdPolicyLock evaluation")
		envStr := fs.String("env", string(domain.EnvDev), "environment tier")
		prodLock := fs.Bool("prod-lock", true, "enforce ProdPolicyLock")
		jsonOut := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(rest[1:]); err != nil {
			return 1
		}

		mode := domain.TrustMode(strings.TrimSpace(*modeStr))
		if !mode.Valid() {
			fmt.Fprintf(stderr, "invalid --mode %q: expected manual, supervised, or auto\n", *modeStr)
			return 1
		}
		actor := strings.TrimSpace(*by)
		if actor == "" {
			fmt.Fprintln(stderr, "trust set requires --by")
			return 1
		}
		envTier, err := parseEnvTier(*envStr)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		trimmedReason := strings.TrimSpace(*reason)
		if trimmedReason == "" {
			trimmedReason = "trust mode updated"
		}

		st, err := openStoreForCLI(*dataDir, *tsvFlag, opts)
		if err != nil {
			fmt.Fprintf(stderr, "open store: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := st.SetTrustMode(ctx, mode, actor, trimmedReason); err != nil {
			fmt.Fprintf(stderr, "set trust mode: %v\n", err)
			return 1
		}

		cfg := domain.PolicyConfig{
			Mode:           mode,
			Env:            envTier,
			ProdPolicyLock: *prodLock,
		}
		effective := cfg.EffectiveTrustMode(*branch)
		if err := st.AppendDecision(ctx, domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "governance",
			Decision:  fmt.Sprintf("set_trust_mode:%s", mode),
			Why:       trimmedReason,
			Evidence:  fmt.Sprintf("actor=%s targetBranch=%s effective=%s", actor, strings.TrimSpace(*branch), effective),
			Result:    string(effective),
		}); err != nil {
			fmt.Fprintf(stderr, "append decision: %v\n", err)
			return 1
		}

		if *jsonOut {
			writeCLIJSON(stdout, map[string]any{
				"mode":           mode,
				"effectiveTrust": effective,
				"prodPolicyLock": *prodLock,
				"env":            envTier,
				"targetBranch":   strings.TrimSpace(*branch),
			})
			return 0
		}
		fmt.Fprintf(stdout, "Trust updated: mode=%s effective=%s prodPolicyLock=%t\n", mode, effective, *prodLock)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown trust subcommand %q: expected get or set\n", action)
		return 1
	}
}

func runVerify(args []string, global globalOpts, stdout, stderr io.Writer) int {
	opts, rest, err := parseLeadingGlobalFlags(args, global)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "verify requires subcommand: record or import-proof")
		return 1
	}
	switch rest[0] {
	case "record":
		return runVerifyRecord(rest[1:], opts, stdout, stderr)
	case "import-proof":
		return runVerifyImportProof(rest[1:], opts, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown verify subcommand %q: expected record or import-proof\n", rest[0])
		return 1
	}
}

func runVerifyRecord(args []string, opts globalOpts, stdout, stderr io.Writer) int {

	fs := flag.NewFlagSet("verify record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, opts)
	forgeStr := fs.String("forge", "", "forge kind: github or gitlab")
	host := fs.String("host", "", "forge hostname")
	repoStr := fs.String("repo", "", "repository in namespace/name format")
	crNum := fs.Int("cr", 0, "change request number")
	headSHA := fs.String("head-sha", "", "head commit SHA")
	patchID := fs.String("patch-id", "", "git patch-id")
	levelStr := fs.String("level", "", "verification level")
	verifier := fs.String("verifier", "", "verifier actor identity")
	author := fs.String("author", "", "CR author actor identity")
	summary := fs.String("summary", "", "verification summary")
	model := fs.String("model", "", "optional verifier model identifier")
	evidenceCSV := fs.String("evidence", "", "comma-separated evidence artifact paths")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	visited := visitedFlags(fs)
	gctx := resolveCLIGitContext(".")

	resolvedAuthor := strings.TrimSpace(*author)
	if resolvedAuthor == "" {
		fmt.Fprintln(stderr, "verify record requires --author")
		return 1
	}

	repoRef, _, err := resolveRepoFromFlagsOrGit(visited, gctx, *forgeStr, *host, *repoStr, "", true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	resolvedSHA := strings.TrimSpace(*headSHA)
	if resolvedSHA == "" && gctx.IsGitRepo {
		resolvedSHA = gctx.HeadSHA
	}

	var evidencePaths []string
	for _, p := range strings.Split(*evidenceCSV, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			evidencePaths = append(evidencePaths, trimmed)
		}
	}

	now := time.Now().UTC()
	verdict := domain.VerificationVerdict{
		ID:            fmt.Sprintf("verdict-%d-%d", *crNum, now.UnixNano()),
		Repo:          repoRef,
		CRNumber:      *crNum,
		HeadSHA:       resolvedSHA,
		PatchID:       strings.TrimSpace(*patchID),
		Level:         domain.VerificationLevel(strings.TrimSpace(*levelStr)),
		VerifierActor: strings.TrimSpace(*verifier),
		VerifierModel: strings.TrimSpace(*model),
		AuthorActor:   resolvedAuthor,
		Summary:       strings.TrimSpace(*summary),
		EvidencePaths: evidencePaths,
		CreatedAt:     now,
	}

	if err := verdict.Validate(); err != nil {
		fmt.Fprintf(stderr, "invalid verdict: %v\n", err)
		return 1
	}

	effDataDir := resolveDataDirForCommand(fs, *dataDir, opts, gctx.WorkDir)
	return persistVerificationVerdict(verdict, repoRef, effDataDir, *tsvFlag, opts, *jsonOut, stdout, stderr, nil)
}

func runVerifyImportProof(args []string, opts globalOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify import-proof", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir, tsvFlag := registerGlobalFlags(fs, opts)
	receiptPath := fs.String("receipt", "", "path to signed proof-receipt.v1 JSON file")
	forgeStr := fs.String("forge", "", "forge kind: github or gitlab")
	host := fs.String("host", "", "forge hostname")
	repoStr := fs.String("repo", "", "repository in namespace/name format")
	crNum := fs.Int("cr", 0, "change request number")
	verifier := fs.String("verifier", "", "verifier actor identity")
	author := fs.String("author", "", "CR author actor identity")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	trimmedPath := strings.TrimSpace(*receiptPath)
	if trimmedPath == "" {
		fmt.Fprintln(stderr, "verify import-proof requires --receipt")
		return 1
	}
	raw, err := os.ReadFile(trimmedPath)
	if err != nil {
		fmt.Fprintf(stderr, "read --receipt %q: %v\n", trimmedPath, err)
		return 1
	}
	receipt, err := validate.ParseAndVerifyProofReceipt(raw)
	if err != nil {
		fmt.Fprintf(stderr, "invalid proof receipt: %v\n", err)
		return 1
	}

	visited := visitedFlags(fs)
	gctx := resolveCLIGitContext(".")
	resolvedAuthor := strings.TrimSpace(*author)
	if resolvedAuthor == "" {
		fmt.Fprintln(stderr, "verify import-proof requires --author")
		return 1
	}
	repoRef, _, err := resolveRepoFromFlagsOrGit(visited, gctx, *forgeStr, *host, *repoStr, "", true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	verdict, err := validate.ProofReceiptToVerdict(receipt, repoRef, *crNum, *verifier, resolvedAuthor)
	if err != nil {
		fmt.Fprintf(stderr, "invalid verdict from proof receipt: %v\n", err)
		return 1
	}
	effDataDir := resolveDataDirForCommand(fs, *dataDir, opts, gctx.WorkDir)
	return persistVerificationVerdict(verdict, repoRef, effDataDir, *tsvFlag, opts, *jsonOut, stdout, stderr, &receipt)
}

func persistVerificationVerdict(
	verdict domain.VerificationVerdict,
	repoRef domain.RepoRef,
	effDataDir, tsvFlag string,
	opts globalOpts,
	jsonOut bool,
	stdout, stderr io.Writer,
	labReceipt *validate.ProofReceipt,
) int {
	st, err := openStoreForCLI(effDataDir, tsvFlag, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := st.SaveVerdict(ctx, verdict); err != nil {
		fmt.Fprintf(stderr, "save verdict: %v\n", err)
		return 1
	}

	why := verdict.Summary
	if why == "" {
		why = "verification verdict recorded"
	}
	ev := fmt.Sprintf("cr=%d sha=%s patch=%s verifier=%s", verdict.CRNumber, verdict.HeadSHA, verdict.PatchID, verdict.VerifierActor)
	if len(verdict.EvidencePaths) > 0 {
		ev = strings.Join(verdict.EvidencePaths, ",")
	}
	if err := st.AppendDecision(ctx, domain.DecisionRow{
		Timestamp: time.Now().UTC(),
		Phase:     "verify",
		Decision:  fmt.Sprintf("record_verdict:%s", verdict.Level),
		Why:       why,
		Evidence:  ev,
		Result:    string(verdict.Level),
	}); err != nil {
		fmt.Fprintf(stderr, "append decision: %v\n", err)
		return 1
	}

	if labReceipt != nil {
		if simSvc, svcErr := evolve.NewSIMService(st); svcErr == nil {
			if _, simErr := evolve.IngestLabReceiptTelemetry(ctx, simSvc, *labReceipt); simErr != nil {
				fmt.Fprintf(stderr, "ingest lab SIM telemetry: %v\n", simErr)
				return 1
			}
		}
	}

	if jsonOut {
		writeCLIJSON(stdout, verdict)
		return 0
	}
	fmt.Fprintf(stdout, "Recorded verdict %s for %s#%d (%s by %s)\n", verdict.ID, repoRef.FullName(), verdict.CRNumber, verdict.Level, verdict.VerifierActor)
	return 0
}

func parseEnvTier(raw string) (domain.EnvTier, error) {
	tier := domain.EnvTier(strings.ToLower(strings.TrimSpace(raw)))
	if !tier.Valid() {
		return "", fmt.Errorf("invalid --env %q: expected dev, sit, uat, staging, or prod", raw)
	}
	return tier, nil
}

func parseRepoRef(forgeRaw, hostRaw, repoRaw, baseURL string) (domain.RepoRef, error) {
	forge := domain.ForgeKind(strings.ToLower(strings.TrimSpace(forgeRaw)))
	if !forge.Valid() {
		return domain.RepoRef{}, fmt.Errorf("invalid --forge %q: expected github or gitlab", forgeRaw)
	}

	trimmedRepo := strings.Trim(strings.TrimSpace(repoRaw), "/")
	idx := strings.LastIndex(trimmedRepo, "/")
	if idx <= 0 || idx >= len(trimmedRepo)-1 {
		return domain.RepoRef{}, fmt.Errorf("invalid --repo %q: expected namespace/name", repoRaw)
	}
	ns := strings.TrimSpace(trimmedRepo[:idx])
	name := strings.TrimSpace(trimmedRepo[idx+1:])

	host := strings.ToLower(strings.TrimSpace(hostRaw))
	if host == "" && strings.TrimSpace(baseURL) != "" {
		extracted, err := hostFromURL(baseURL)
		if err != nil {
			return domain.RepoRef{}, err
		}
		host = strings.ToLower(strings.TrimSpace(extracted))
	}
	if host == "" && forge == domain.ForgeGitHub {
		host = "github.ibm.com"
	}
	if host == "" {
		return domain.RepoRef{}, errors.New("--host is required")
	}

	ref := domain.RepoRef{
		Forge:     forge,
		Host:      host,
		Namespace: ns,
		Name:      name,
	}
	if err := ref.Validate(); err != nil {
		return domain.RepoRef{}, err
	}
	return ref, nil
}

func writeCLIJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func printUsage(w io.Writer) {
	printCompactUsage(w)
}

func printCompactUsage(w io.Writer) {
	fmt.Fprintf(w, "relman - ReleaseManager CLI (v%s)\n\n", strings.TrimPrefix(Version, "v"))
	fmt.Fprintln(w, `Usage:
  relman [global flags] <command> [command flags]

Zero-Parameter Daily Workflow (run directly inside any Git repo):
  check              Review local branch or uncommitted changes across 7 layers
  pr                 Check open PR/MR stack blockers & gates (--ui opens dashboard, --ketchup adds sign-off)
  pass               Record an independent verification verdict (auto-fills PR, SHA, patch-id; enforces SoD)

Console, Plugins & Safety:
  ui                 Start the air-gapped Web Dashboard + HTTP /mcp server (auto-binds repo)
  install            Install Antigravity / Claude Code plugins with resolved binary path & local cache
  andon              Manage the global Andon stop-the-line cord (status, raise, clear)
  status             Show Andon state, trust mode, and recent audit decisions

Run "relman help --all" to view all 27 commands (doctor, tools, uninstall, review, validate, ship, ketchup, bundle, formal, forensics, correct, eval, evolve, watch, mcp, hook, trust, verify).`)
}

func printFullUsage(w io.Writer) {
	fmt.Fprintf(w, "relman - ReleaseManager CLI (v%s)\n\n", strings.TrimPrefix(Version, "v"))
	fmt.Fprintln(w, `Usage:
  relman [global flags] <command> [command flags]

Global flags:
  --data-dir <dir>   State directory for relman.db (defaults to OS local cache per repo, env RELMAN_DATA_DIR)
  --tsv <path>       Audit log TSV path (default "<data-dir>/decisions.tsv")

Daily Commands (zero-parameter Git auto-discovery):
  check              Review local branch or uncommitted diffs across 7 layers (skips .venv*, third_party, etc.)
  pr                 Evaluate current branch PR/MR or stack gates (--ui, --ketchup, --all)
  pass               Auto-fill PR, HeadSHA, and git patch-id to record independent verification (SoD enforced)

Console & Setup:
  ui                 Start the embedded Web Dashboard and SSE server
  install            Install Antigravity or Claude Code host plugins
  uninstall          Safely remove installed relman host plugins using .relman-manifest.json
  doctor             Inspect repo stacks and availability of review and formal verification tools
  tools              Manage pinned Tier-1 review/formal tools (list, install, remove) in local cache
  mcp                Start the MCP server (stdio or HTTP)
  hook               Execute host lifecycle hooks (session-start, pre-tool-use, post-tool-use, pre-stop, contract)
  version            Print relman version
  help               Show compact usage ("help --all" shows all commands)

Governance & Policy:
  status             Show Andon state, trust mode, and recent audit decisions
  watch              Evaluate a CR or open stack deterministically without merging
  andon              Manage the global Andon stop-the-line cord (status, raise, clear)
  trust              Inspect or set the autonomy trust mode (get, set)
  verify record      Record an independent verification verdict (enforces SoD)
  ship               Evaluate and ship a verified CR stack (enforces ProdPolicyLock)
  ketchup            Generate a visuals-first /ketchup human sign-off briefing
  bundle             Export or verify a tamper-evident CAB/IM8 audit bundle

Advanced & Expert Tools:
  review             Run the 7-layer source code review engine over explicit diffs or --repo-dir
  validate           Run multi-way app validation (HTTP, Oobee, benchmark, visual parity)
  formal             Run formal statechart verification with Mermaid and TLA+ export
  forensics          Analyze trace/heap JSON samples via pure-Go SQLite
  correct            Mine recurring mistake classes from decisions.tsv (/correct)
  eval               Run blinded A/B candidate evaluation against a hidden rubric
  evolve             Govern harness evolution workflows (sim, gate, prune, dream)`)
}
