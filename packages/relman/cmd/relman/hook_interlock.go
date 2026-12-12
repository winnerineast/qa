package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
)

const (
	interlockStateFilename = "interlock_state.json"
	maxRedlineScanBytes    = 128 * 1024
)

type interlockState struct {
	DirtyFiles       []string  `json:"dirtyFiles,omitempty"`
	VerifiedCommands []string  `json:"verifiedCommands,omitempty"`
	SoftBlockCount   int       `json:"softBlockCount"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type hookInterlockOpts struct {
	repoDir      string
	mode         string
	scope        string
	maxBlocks    int
	taskID       string
	checksCSV    string
	filesCSV     string
	contractFile string
}

type hookToolEditItem struct {
	Path string `json:"path"`
}

type hookToolFields struct {
	Path        string             `json:"path"`
	FilePath    string             `json:"file_path"`
	TargetFile  string             `json:"targetFile"`
	Command     string             `json:"command"`
	CommandLine string             `json:"commandLine"`
	Edits       []hookToolEditItem `json:"edits"`
}

type hookToolCallEnvelope struct {
	Name      string         `json:"name"`
	ToolName  string         `json:"toolName"`
	Args      hookToolFields `json:"args"`
	ToolInput hookToolFields `json:"toolInput"`
	Path      string         `json:"path"`
	Command   string         `json:"command"`
	CmdLine   string         `json:"commandLine"`
}

type hookInputEnvelope struct {
	ToolName    string               `json:"tool_name"`
	ToolNameAlt string               `json:"toolName"`
	ToolCall    hookToolCallEnvelope `json:"toolCall"`
	ToolInput   hookToolFields       `json:"tool_input"`
	Args        hookToolFields       `json:"args"`
	ToolFields  hookToolFields
	ExitCode    *int   `json:"exitCode"`
	ExitCodeAlt *int   `json:"exit_code"`
	IsError     bool   `json:"isError"`
	IsErrorAlt  bool   `json:"is_error"`
	Command     string `json:"command"`
	CommandLine string `json:"commandLine"`
	Path        string `json:"path"`
	FilePath    string `json:"file_path"`
}

type hookParsedEvent struct {
	ToolName string
	Paths    []string
	Command  string
	ExitCode int
}

type hookAllowStopAgy struct {
	Decision string `json:"decision"`
}

type hookDenyStopAgy struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type hookStopCC struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type hookPostMsgCC struct {
	SystemMessage string `json:"systemMessage"`
}

func resolveHookRepoDir(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return cwd
}

func resolveInterlockSettings(repoDir string, o hookInterlockOpts) (domain.InterlockConfig, bool, error) {
	cfg := domain.InterlockConfig{}
	found := false
	if strings.TrimSpace(repoDir) != "" {
		repoCfg, ok, err := gitctx.LoadRepoConfig(repoDir)
		if err != nil {
			return domain.InterlockConfig{}, false, err
		}
		found = ok
		if ok {
			cfg.Mode = repoCfg.InterlockMode
			cfg.Scope = repoCfg.InterlockScope
			if repoCfg.InterlockMaxBlocks != nil {
				cfg.MaxBlocks = *repoCfg.InterlockMaxBlocks
			}
		}
	}

	explicitMode := strings.TrimSpace(o.mode) != ""
	if explicitMode {
		cfg.Mode = domain.InterlockMode(strings.ToLower(strings.TrimSpace(o.mode)))
	}
	if strings.TrimSpace(o.scope) != "" {
		cfg.Scope = domain.InterlockScope(strings.ToLower(strings.TrimSpace(o.scope)))
	}
	if o.maxBlocks >= 0 {
		cfg.MaxBlocks = o.maxBlocks
	}
	if strings.TrimSpace(o.contractFile) != "" {
		cfg.ContractFile = strings.TrimSpace(o.contractFile)
	}

	norm := cfg.Normalized()
	if err := norm.Validate(); err != nil {
		return domain.InterlockConfig{}, false, err
	}
	active := found || explicitMode || norm.Scope == domain.InterlockScopeGlobal
	return norm, active, nil
}

func resetInterlockState(dataDir string) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		trimmed = defaultDataDir()
	}
	target := filepath.Join(trimmed, interlockStateFilename)
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
}

func loadInterlockState(dataDir string) interlockState {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		trimmed = defaultDataDir()
	}
	raw, err := os.ReadFile(filepath.Join(trimmed, interlockStateFilename))
	if err != nil {
		return interlockState{}
	}
	var st interlockState
	if err := json.Unmarshal(raw, &st); err != nil {
		return interlockState{}
	}
	return st
}

func saveInterlockState(dataDir string, st interlockState) error {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		trimmed = defaultDataDir()
	}
	if err := os.MkdirAll(trimmed, 0o755); err != nil {
		return err
	}
	st.UpdatedAt = time.Now().UTC()
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(trimmed, interlockStateFilename), raw, 0o600)
}

func handleHookPostToolUse(
	hostKind, dataDir, repoDir string,
	active bool,
	rawStdin []byte,
	stdout io.Writer,
) int {
	if !active {
		fmt.Fprintln(stdout, "{}")
		return 0
	}
	ev, ok := parseHookPostToolEvent(rawStdin)
	if !ok {
		fmt.Fprintln(stdout, "{}")
		return 0
	}

	st := loadInterlockState(dataDir)
	var warnings []string
	changed := false

	if isWriteToolName(ev.ToolName) {
		for _, p := range ev.Paths {
			if !isTrackableSourceFile(p) {
				continue
			}
			norm := normalizeInterlockRelPath(repoDir, p)
			if !slices.Contains(st.DirtyFiles, norm) {
				st.DirtyFiles = append(st.DirtyFiles, norm)
			}
			st.SoftBlockCount = 0
			changed = true
			fullPath := p
			if repoDir != "" && !filepath.IsAbs(p) {
				fullPath = filepath.Join(repoDir, filepath.FromSlash(norm))
			}
			warnings = append(warnings, scanFileInterlockRedlines(fullPath, norm)...)
		}
	}

	if isCommandToolName(ev.ToolName) && ev.ExitCode == 0 && isVerificationCommand(ev.Command) {
		trimmedCmd := strings.TrimSpace(ev.Command)
		if trimmedCmd != "" && !slices.Contains(st.VerifiedCommands, trimmedCmd) {
			st.VerifiedCommands = append(st.VerifiedCommands, trimmedCmd)
		}
		st.DirtyFiles = nil
		st.SoftBlockCount = 0
		changed = true
	}

	if changed {
		if err := saveInterlockState(dataDir, st); err != nil {
			warnings = append(warnings, "state save failed: "+err.Error())
		}
	}
	if len(warnings) > 0 {
		msg := fmt.Sprintf("[relman-interlock] %s", strings.Join(warnings, "; "))
		emitPostToolWarning(hostKind, msg, stdout)
		return 0
	}
	fmt.Fprintln(stdout, "{}")
	return 0
}

func handleHookPreStop(
	hostKind, dataDir, repoDir string,
	cfg domain.InterlockConfig,
	active bool,
	stdout io.Writer,
) int {
	if !active || os.Getenv("RELMAN_INTERLOCK_BYPASS") == "1" {
		emitPreStopAllow(hostKind, stdout)
		return 0
	}

	st := loadInterlockState(dataDir)
	contract := loadInterlockContract(repoDir, cfg.ContractFile)
	reasons := collectInterlockMissingReasons(repoDir, st, contract)
	if len(reasons) == 0 {
		emitPreStopAllow(hostKind, stdout)
		return 0
	}

	if cfg.Mode == domain.InterlockModeSoft {
		limit := cfg.MaxBlocks
		if contract.MaxSoftBlocks > 0 {
			limit = contract.MaxSoftBlocks
		}
		if st.SoftBlockCount >= limit {
			emitPreStopAllow(hostKind, stdout)
			return 0
		}
		st.SoftBlockCount++
		if err := saveInterlockState(dataDir, st); err != nil {
			emitPreStopAllow(hostKind, stdout)
			return 0
		}
		msg := fmt.Sprintf("[relman-interlock soft %d/%d] %s", st.SoftBlockCount, limit, strings.Join(reasons, "; "))
		emitPreStopBlock(hostKind, msg, stdout)
		return 0
	}

	msg := fmt.Sprintf("[relman-interlock strict] %s", strings.Join(reasons, "; "))
	emitPreStopBlock(hostKind, msg, stdout)
	return 0
}

func handleHookContract(
	repoDir string,
	o hookInterlockOpts,
	stdout, stderr io.Writer,
) int {
	if strings.TrimSpace(repoDir) == "" {
		fmt.Fprintln(stderr, "--repo-dir is required for hook contract")
		return 1
	}
	contractRel := strings.TrimSpace(o.contractFile)
	if contractRel == "" {
		contractRel = ".relman/turn_contract.json"
	}
	contract := domain.InterlockContract{
		TaskID:         strings.TrimSpace(o.taskID),
		RequiredChecks: splitCommaItems(o.checksCSV),
		RequiredFiles:  splitCommaItems(o.filesCSV),
		MaxSoftBlocks:  o.maxBlocks,
		CreatedAt:      time.Now().UTC(),
	}
	full := contractRel
	if !filepath.IsAbs(full) {
		full = filepath.Join(repoDir, filepath.FromSlash(contractRel))
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		fmt.Fprintf(stderr, "create contract dir: %v\n", err)
		return 1
	}
	raw, err := json.MarshalIndent(contract, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "encode contract: %v\n", err)
		return 1
	}
	if err := os.WriteFile(full, append(raw, '\n'), 0o644); err != nil {
		fmt.Fprintf(stderr, "write contract: %v\n", err)
		return 1
	}
	writeCLIJSON(stdout, contract)
	return 0
}

func parseHookPostToolEvent(raw []byte) (hookParsedEvent, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return hookParsedEvent{}, false
	}
	var env hookInputEnvelope
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return hookParsedEvent{}, false
	}

	toolName := firstNonEmpty(env.ToolCall.Name, env.ToolCall.ToolName, env.ToolName, env.ToolNameAlt)
	cmd := firstNonEmpty(
		env.ToolCall.Args.CommandLine, env.ToolCall.Args.Command,
		env.ToolCall.ToolInput.CommandLine, env.ToolCall.ToolInput.Command,
		env.ToolCall.CmdLine, env.ToolCall.Command,
		env.ToolInput.Command, env.ToolInput.CommandLine,
		env.Args.CommandLine, env.Args.Command,
		env.CommandLine, env.Command,
	)

	var paths []string
	appendPath := func(p string) {
		if t := strings.TrimSpace(p); t != "" && !slices.Contains(paths, t) {
			paths = append(paths, t)
		}
	}
	for _, p := range []string{
		env.ToolCall.Args.Path, env.ToolCall.Args.FilePath, env.ToolCall.Args.TargetFile,
		env.ToolCall.ToolInput.Path, env.ToolCall.ToolInput.FilePath,
		env.ToolCall.Path,
		env.ToolInput.FilePath, env.ToolInput.Path,
		env.Args.Path, env.Args.FilePath,
		env.Path, env.FilePath,
	} {
		appendPath(p)
	}
	for _, item := range env.ToolCall.Args.Edits {
		appendPath(item.Path)
	}
	for _, item := range env.Args.Edits {
		appendPath(item.Path)
	}

	exitCode := 0
	if env.ExitCode != nil {
		exitCode = *env.ExitCode
	} else if env.ExitCodeAlt != nil {
		exitCode = *env.ExitCodeAlt
	} else if env.IsError || env.IsErrorAlt {
		exitCode = 1
	}

	if toolName == "" {
		if len(paths) > 0 {
			toolName = "edit_file"
		} else if cmd != "" {
			toolName = "run_command"
		}
	}
	return hookParsedEvent{
		ToolName: toolName,
		Paths:    paths,
		Command:  cmd,
		ExitCode: exitCode,
	}, true
}

func collectInterlockMissingReasons(repoDir string, st interlockState, c domain.InterlockContract) []string {
	var reasons []string
	if len(st.DirtyFiles) > 0 {
		reasons = append(reasons, fmt.Sprintf("unverified source edits: %s (run tests/checks before stopping)", strings.Join(st.DirtyFiles, ", ")))
	}
	for _, reqFile := range c.RequiredFiles {
		full := reqFile
		if repoDir != "" && !filepath.IsAbs(reqFile) {
			full = filepath.Join(repoDir, filepath.FromSlash(reqFile))
		}
		if _, err := os.Stat(full); errors.Is(err, os.ErrNotExist) {
			reasons = append(reasons, fmt.Sprintf("missing contract deliverable: %s", reqFile))
		}
	}
	for _, reqCheck := range c.RequiredChecks {
		if !hasVerifiedCommandMatch(st.VerifiedCommands, reqCheck) {
			reasons = append(reasons, fmt.Sprintf("required contract check not verified with exit=0: %s", reqCheck))
		}
	}
	return reasons
}

func loadInterlockContract(repoDir, relFile string) domain.InterlockContract {
	if strings.TrimSpace(relFile) == "" {
		return domain.InterlockContract{}
	}
	full := relFile
	if repoDir != "" && !filepath.IsAbs(relFile) {
		full = filepath.Join(repoDir, filepath.FromSlash(relFile))
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return domain.InterlockContract{}
	}
	var c domain.InterlockContract
	if err := json.Unmarshal(raw, &c); err != nil {
		return domain.InterlockContract{}
	}
	return c
}

func scanFileInterlockRedlines(fullPath, displayPath string) []string {
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil
	}
	if len(raw) > maxRedlineScanBytes {
		raw = raw[:maxRedlineScanBytes]
	}
	markers := []string{"//nolint", "// nolint", "@ts-ignore", "eslint-disable", "# noqa", "HACK:", "FIXME:"}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var hits []string
	for idx, line := range lines {
		marker, matched := firstRedlineMarker(line, markers)
		if !matched {
			continue
		}
		hits = append(hits, fmt.Sprintf("%s:%d contains %s", displayPath, idx+1, marker))
		if len(hits) >= 3 {
			return hits
		}
	}
	return hits
}

func firstRedlineMarker(line string, markers []string) (string, bool) {
	for _, m := range markers {
		if strings.Contains(line, m) {
			return m, true
		}
	}
	return "", false
}

func emitPreStopAllow(hostKind string, stdout io.Writer) {
	if hostKind == "claude-code" {
		fmt.Fprintln(stdout, "{}")
		return
	}
	writeCLIJSON(stdout, hookAllowStopAgy{Decision: "allow"})
}

func emitPreStopBlock(hostKind, msg string, stdout io.Writer) {
	if hostKind == "claude-code" {
		writeCLIJSON(stdout, hookStopCC{Decision: "block", Reason: msg})
		return
	}
	writeCLIJSON(stdout, hookDenyStopAgy{Decision: "deny", Reason: msg})
}

func emitPostToolWarning(hostKind, msg string, stdout io.Writer) {
	if hostKind == "claude-code" {
		writeCLIJSON(stdout, hookPostMsgCC{SystemMessage: msg})
		return
	}
	writeCLIJSON(stdout, hookPostMsgCC{SystemMessage: msg})
}

func isWriteToolName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, tok := range []string{"edit", "write", "apply_edits"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isCommandToolName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, tok := range []string{"run_command", "run_checks", "bash", "shell"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isTrackableSourceFile(p string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(p)))
	switch ext {
	case ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".java":
		return true
	default:
		return false
	}
}

func isVerificationCommand(cmd string) bool {
	lower := strings.ToLower(cmd)
	for _, kw := range []string{
		"go test", "go vet", "pytest", "npm test", "vitest", "jest",
		"cargo test", "relman check", "relman review", "check-english",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasVerifiedCommandMatch(verified []string, want string) bool {
	lowerWant := strings.ToLower(strings.TrimSpace(want))
	if lowerWant == "" {
		return true
	}
	for _, v := range verified {
		if strings.Contains(strings.ToLower(v), lowerWant) {
			return true
		}
	}
	return false
}

func normalizeInterlockRelPath(repoDir, p string) string {
	clean := filepath.Clean(p)
	if repoDir != "" {
		if rel, err := filepath.Rel(repoDir, clean); err == nil && !strings.HasPrefix(rel, "..") {
			clean = rel
		}
	}
	return filepath.ToSlash(clean)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func splitCommaItems(csv string) []string {
	var out []string
	for _, tok := range strings.Split(csv, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
