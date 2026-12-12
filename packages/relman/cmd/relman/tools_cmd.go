package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/toolchain"
)

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoDir := fs.String("repo-dir", ".", "repository directory to inspect for required review and formal tools")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gctx := gitctx.Discover(ctx, *repoDir)
	mgr := newToolchainManagerForConfig(gctx.Config, "")
	report := mgr.InspectRepo(*repoDir, nil)

	if *jsonOut {
		writeCLIJSON(stdout, report)
		return 0
	}

	langs := "none"
	if len(report.DetectedLanguages) > 0 {
		langs = strings.Join(report.DetectedLanguages, ", ")
	}
	formalLabel := "none"
	if len(report.DetectedFormal) > 0 {
		formalLabel = strings.Join(report.DetectedFormal, ", ")
	}
	fmt.Fprintf(stdout, "Doctor %s (languages: %s | formal: %s | offline=%t)\n", report.RepoDir, langs, formalLabel, report.Offline)
	fmt.Fprintf(stdout, "Tools cache: %s\n", report.ToolsRoot)
	for _, ts := range report.Tools {
		detail := ts.Path
		if detail == "" {
			detail = ts.Hint
		}
		fmt.Fprintf(stdout, "  - %-14s [tier %d | %-7s] %-9s %s\n", ts.Name, ts.Tier, ts.Category, ts.Status, detail)
	}
	if len(report.MissingInstallable) > 0 {
		fmt.Fprintf(stdout, "Tip: run \"relman tools install %s\" to install missing Tier-1 tools.\n", strings.Join(report.MissingInstallable, " "))
	}
	return 0
}

func runTools(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "tools requires subcommand: list, install, or remove")
		return 1
	}
	switch args[0] {
	case "list":
		return runToolsList(args[1:], stdout, stderr)
	case "install":
		return runToolsInstall(args[1:], stdout, stderr)
	case "remove":
		return runToolsRemove(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown tools subcommand %q: expected list, install, or remove\n", args[0])
		return 1
	}
}

func runToolsList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tools list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 1
	}

	mgr := toolchain.NewDefaultManager()
	installed, err := mgr.List()
	if err != nil {
		fmt.Fprintf(stderr, "list tools: %v\n", err)
		return 1
	}

	type catalogRow struct {
		Name      string               `json:"name"`
		Version   string               `json:"version"`
		Tier      toolchain.ToolTier   `json:"tier"`
		Category  string               `json:"category"`
		Languages []string             `json:"languages"`
		Installed bool                 `json:"installed"`
		Path      string               `json:"path,omitempty"`
	}
	var rows []catalogRow
	for _, name := range toolchain.SortedSpecNames(mgr.Specs) {
		spec := mgr.Specs[name]
		p, ok := mgr.ResolveBinary(name)
		rows = append(rows, catalogRow{
			Name:      spec.Name,
			Version:   spec.Version,
			Tier:      spec.Tier,
			Category:  spec.Category,
			Languages: spec.Languages,
			Installed: ok,
			Path:      p,
		})
	}

	if *jsonOut {
		writeCLIJSON(stdout, map[string]any{
			"toolsRoot": mgr.RootDir,
			"catalog":   rows,
			"installed": installed,
		})
		return 0
	}

	fmt.Fprintf(stdout, "Managed tools cache: %s\n", mgr.RootDir)
	for _, row := range rows {
		state := "not installed"
		if row.Installed {
			state = "installed (" + row.Path + ")"
		}
		fmt.Fprintf(stdout, "  - %-14s v%-8s [tier %d] %s\n", row.Name, row.Version, row.Tier, state)
	}
	return 0
}

func runToolsInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tools install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoDir := fs.String("repo-dir", ".", "repository directory used when target is \"auto\"")
	mirror := fs.String("mirror", "", "enterprise mirror base URL overriding upstream GitHub releases")
	dryRun := fs.Bool("dry-run", false, "preview downloads without writing to disk")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 1
	}

	targets := fs.Args()
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "tools install requires at least one tool name or \"auto\"")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	gctx := gitctx.Discover(ctx, *repoDir)
	mgr := newToolchainManagerForConfig(gctx.Config, *mirror)

	resolvedTargets := resolveToolInstallTargets(mgr, *repoDir, targets)
	var results []toolchain.InstallResult
	for _, name := range resolvedTargets {
		res, err := mgr.Install(ctx, name, *dryRun)
		if err != nil {
			fmt.Fprintf(stderr, "install tool %q: %v\n", name, err)
			return 1
		}
		results = append(results, res)
	}
	if results == nil {
		results = []toolchain.InstallResult{}
	}

	if *jsonOut {
		writeCLIJSON(stdout, map[string]any{
			"toolsRoot": mgr.RootDir,
			"results":   results,
		})
		return 0
	}
	if len(results) == 0 {
		fmt.Fprintln(stdout, "All required Tier-1 tools are already available.")
		return 0
	}
	for _, res := range results {
		switch {
		case res.DryRun:
			fmt.Fprintf(stdout, "[dry-run] %s v%s <- %s -> %s (sha256=%s)\n", res.Name, res.Version, res.SourceURL, res.BinaryPath, res.ExpectedSHA256)
		case res.AlreadyInstalled:
			fmt.Fprintf(stdout, "%s v%s already installed at %s\n", res.Name, res.Version, res.BinaryPath)
		default:
			fmt.Fprintf(stdout, "installed %s v%s -> %s (sha256 verified)\n", res.Name, res.Version, res.BinaryPath)
		}
	}
	return 0
}

func runToolsRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tools remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 1
	}
	targets := fs.Args()
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "tools remove requires a tool name or \"all\"")
		return 1
	}

	mgr := toolchain.NewDefaultManager()
	var removed []string
	for _, name := range targets {
		got, err := mgr.Remove(name)
		if err != nil {
			fmt.Fprintf(stderr, "remove tool %q: %v\n", name, err)
			return 1
		}
		removed = append(removed, got...)
	}
	if removed == nil {
		removed = []string{}
	}
	if *jsonOut {
		writeCLIJSON(stdout, map[string]any{"removed": removed})
		return 0
	}
	fmt.Fprintf(stdout, "Removed managed tool(s): %v\n", removed)
	return 0
}

func resolveToolInstallTargets(mgr *toolchain.Manager, repoDir string, targets []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, t := range targets {
		if strings.EqualFold(strings.TrimSpace(t), "auto") {
			rep := mgr.InspectRepo(repoDir, nil)
			for _, missing := range rep.MissingInstallable {
				if !seen[missing] {
					seen[missing] = true
					out = append(out, missing)
				}
			}
			continue
		}
		name := strings.TrimSpace(t)
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func newToolchainManagerForConfig(cfg gitctx.RepoConfig, explicitMirror string) *toolchain.Manager {
	mirror := strings.TrimSpace(explicitMirror)
	if mirror == "" {
		mirror = strings.TrimSpace(cfg.ToolMirror)
	}
	forceOffline := cfg.Offline != nil && *cfg.Offline
	return toolchain.NewManager("", mirror, forceOffline)
}

func ensureMissingTier1Tools(ctx context.Context, repoDir string, cfg gitctx.RepoConfig, allowed []string, logOut io.Writer) error {
	mgr := newToolchainManagerForConfig(cfg, "")
	rep := mgr.InspectRepo(repoDir, nil)
	allowSet := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		allowSet[a] = true
	}
	for _, name := range rep.MissingInstallable {
		if len(allowSet) > 0 && !allowSet[name] {
			continue
		}
		res, err := mgr.Install(ctx, name, false)
		if err != nil {
			return err
		}
		fmt.Fprintf(logOut, "installed %s v%s -> %s\n", res.Name, res.Version, res.BinaryPath)
	}
	return nil
}

func parseFlagsFlex(fs *flag.FlagSet, args []string) error {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name := strings.TrimLeft(arg, "-")
			hasEq := strings.Contains(name, "=")
			if hasEq {
				name = strings.SplitN(name, "=", 2)[0]
			}
			f := fs.Lookup(name)
			if f == nil {
				return fs.Parse([]string{arg})
			}
			flags = append(flags, arg)
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !hasEq && (!ok || !bf.IsBoolFlag()) {
				if i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		rest = append(rest, arg)
	}
	return fs.Parse(append(flags, rest...))
}
