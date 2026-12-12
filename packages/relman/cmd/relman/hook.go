package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

const maxHookStdinBytes = 1 << 20

func runHook(args []string, global globalOpts, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, rest, err := parseLeadingGlobalFlags(args, global)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "hook subcommand requires <session-start|pre-tool-use|post-tool-use|pre-stop|contract>")
		return 1
	}

	action := rest[0]
	fs := flag.NewFlagSet("hook "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "antigravity", "host runtime: antigravity or claude-code")
	dataDir := fs.String("data-dir", opts.dataDir, "data directory containing relman.db")
	tsvPath := fs.String("tsv", opts.tsvPath, "decisions.tsv path")
	var ilOpts hookInterlockOpts
	fs.StringVar(&ilOpts.repoDir, "repo-dir", "", "repository root for interlock config")
	fs.StringVar(&ilOpts.mode, "mode", "", "interlock mode override (soft or strict)")
	fs.StringVar(&ilOpts.scope, "scope", "", "interlock scope override (repo or global)")
	fs.IntVar(&ilOpts.maxBlocks, "max-blocks", -1, "max soft blocks override")
	fs.StringVar(&ilOpts.taskID, "task-id", "", "Turn-0 contract task ID")
	fs.StringVar(&ilOpts.checksCSV, "check", "", "comma-separated Turn-0 required check commands")
	fs.StringVar(&ilOpts.filesCSV, "file", "", "comma-separated Turn-0 required deliverable files")
	fs.StringVar(&ilOpts.contractFile, "contract-file", "", "Turn-0 contract path override")
	if err := fs.Parse(rest[1:]); err != nil {
		return 1
	}
	opts.dataDir = *dataDir
	opts.tsvPath = *tsvPath

	hostKind := strings.ToLower(strings.TrimSpace(*host))
	if hostKind != "antigravity" && hostKind != "claude-code" {
		fmt.Fprintf(stderr, "invalid --host %q: expected antigravity or claude-code\n", *host)
		return 1
	}

	effRepo := resolveHookRepoDir(ilOpts.repoDir)
	if action == "contract" {
		return handleHookContract(effRepo, ilOpts, stdout, stderr)
	}

	rawStdin, err := io.ReadAll(io.LimitReader(stdin, maxHookStdinBytes))
	if err != nil {
		fmt.Fprintf(stderr, "read hook input: %v\n", err)
		return 1
	}

	andon, err := readAndonIfDBExists(opts.dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "read andon state: %v\n", err)
		return 1
	}

	switch action {
	case "session-start":
		resetInterlockState(opts.dataDir)
		return handleHookSessionStart(hostKind, andon, stdout)
	case "pre-tool-use":
		return handleHookPreToolUse(hostKind, andon, rawStdin, stdout)
	case "post-tool-use":
		_, active, cfgErr := resolveInterlockSettings(effRepo, ilOpts)
		if cfgErr != nil {
			fmt.Fprintln(stdout, "{}")
			return 0
		}
		return handleHookPostToolUse(hostKind, opts.dataDir, effRepo, active, rawStdin, stdout)
	case "pre-stop":
		ilCfg, active, cfgErr := resolveInterlockSettings(effRepo, ilOpts)
		if cfgErr != nil {
			emitPreStopAllow(hostKind, stdout)
			return 0
		}
		return handleHookPreStop(hostKind, opts.dataDir, effRepo, ilCfg, active, stdout)
	default:
		fmt.Fprintf(stderr, "unknown hook action %q: expected session-start, pre-tool-use, post-tool-use, pre-stop, or contract\n", action)
		return 1
	}
}

func readAndonIfDBExists(dataDir string) (domain.AndonState, error) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		dir = defaultDataDir()
	}
	dbPath := filepath.Join(dir, "relman.db")
	info, err := os.Stat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return domain.AndonState{Active: false}, nil
		}
		return domain.AndonState{}, err
	}
	if info.IsDir() {
		return domain.AndonState{}, fmt.Errorf("%s is a directory", dbPath)
	}

	st, err := store.Open(dbPath, "")
	if err != nil {
		return domain.AndonState{}, err
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return st.GetAndon(ctx)
}

func formatAndonStopMessage(andon domain.AndonState) string {
	reason := strings.TrimSpace(andon.Reason)
	if reason == "" {
		reason = "systemic block active"
	}
	if by := strings.TrimSpace(andon.RaisedBy); by != "" {
		return fmt.Sprintf("STOP: ReleaseManager global Andon cord is active: %s (raised by %s)", reason, by)
	}
	return fmt.Sprintf("STOP: ReleaseManager global Andon cord is active: %s", reason)
}

func handleHookSessionStart(hostKind string, andon domain.AndonState, stdout io.Writer) int {
	if !andon.Active {
		fmt.Fprintln(stdout, "{}")
		return 0
	}

	msg := formatAndonStopMessage(andon)
	var payload any
	if hostKind == "claude-code" {
		payload = map[string]string{
			"systemMessage": msg,
		}
	} else {
		payload = map[string]any{
			"injectSteps": []map[string]any{
				{
					"systemMessage": map[string]string{
						"systemMessage": msg,
					},
				},
			},
		}
	}
	writeCLIJSON(stdout, payload)
	return 0
}

func handleHookPreToolUse(hostKind string, andon domain.AndonState, rawStdin []byte, stdout io.Writer) int {
	cmd := extractHookCommand(rawStdin)
	if andon.Active && isMutatingReleaseCommand(cmd) {
		reason := formatAndonStopMessage(andon)
		if hostKind == "claude-code" {
			writeCLIJSON(stdout, map[string]any{
				"hookSpecificOutput": map[string]string{
					"hookEventName":            "PreToolUse",
					"permissionDecision":       "deny",
					"permissionDecisionReason": reason,
				},
			})
			return 0
		}
		writeCLIJSON(stdout, map[string]string{
			"decision": "deny",
			"reason":   reason,
		})
		return 0
	}

	if hostKind == "claude-code" {
		fmt.Fprintln(stdout, "{}")
		return 0
	}
	writeCLIJSON(stdout, map[string]string{
		"decision": "allow",
	})
	return 0
}

func extractHookCommand(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return ""
	}

	if tc, ok := lookupCaseInsensitiveMap(payload, "toolCall"); ok {
		if args, ok := lookupCaseInsensitiveMap(tc, "args"); ok {
			if cmd := lookupCaseInsensitiveString(args, "commandLine", "command"); cmd != "" {
				return cmd
			}
		}
		if cmd := lookupCaseInsensitiveString(tc, "commandLine", "command"); cmd != "" {
			return cmd
		}
	}

	if ti, ok := lookupCaseInsensitiveMap(payload, "tool_input", "toolInput"); ok {
		if cmd := lookupCaseInsensitiveString(ti, "command", "commandLine"); cmd != "" {
			return cmd
		}
	}

	if args, ok := lookupCaseInsensitiveMap(payload, "args"); ok {
		if cmd := lookupCaseInsensitiveString(args, "commandLine", "command"); cmd != "" {
			return cmd
		}
	}

	return lookupCaseInsensitiveString(payload, "commandLine", "command")
}

func lookupCaseInsensitiveMap(m map[string]any, keys ...string) (map[string]any, bool) {
	for _, want := range keys {
		for k, v := range m {
			if strings.EqualFold(k, want) {
				if sub, ok := v.(map[string]any); ok {
					return sub, true
				}
			}
		}
	}
	return nil, false
}

func lookupCaseInsensitiveString(m map[string]any, keys ...string) string {
	for _, want := range keys {
		for k, v := range m {
			if strings.EqualFold(k, want) {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	}
	return ""
}

const maxHookCommandDepth = 5

func isMutatingReleaseCommand(raw string) bool {
	return isMutatingReleaseCommandDepth(raw, 0)
}

func isMutatingReleaseCommandDepth(raw string, depth int) bool {
	if depth > maxHookCommandDepth || strings.TrimSpace(raw) == "" {
		return false
	}

	for _, sub := range extractCommandSubstitutions(raw) {
		if isMutatingReleaseCommandDepth(sub, depth+1) {
			return true
		}
	}

	for _, seg := range splitUnquotedShellSegments(raw) {
		tokens := tokenizeShellWords(seg)
		if segmentIsMutatingRelease(tokens, depth) {
			return true
		}
	}
	return false
}

func extractCommandSubstitutions(s string) []string {
	var subs []string
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle {
			continue
		}
		if ch == '\\' && i+1 < len(s) && (s[i+1] == '$' || s[i+1] == '`' || s[i+1] == '\\' || s[i+1] == '"') {
			i++
			continue
		}
		if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
			start := i + 2
			depth := 1
			innerSingle := false
			innerDouble := false
			j := start
			for j < len(s) && depth > 0 {
				c := s[j]
				if c == '\'' && !innerDouble {
					innerSingle = !innerSingle
				} else if c == '"' && !innerSingle {
					innerDouble = !innerDouble
				} else if !innerSingle && !innerDouble {
					if c == '(' {
						depth++
					} else if c == ')' {
						depth--
					}
				}
				if depth > 0 {
					j++
				}
			}
			if depth == 0 && j > start {
				subs = append(subs, s[start:j])
			}
			i = j
			continue
		}
		if ch == '`' {
			start := i + 1
			j := start
			for j < len(s) && s[j] != '`' {
				j++
			}
			if j < len(s) && j > start {
				subs = append(subs, s[start:j])
			}
			i = j
		}
	}
	return subs
}

func splitUnquotedShellSegments(s string) []string {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false

	flush := func() {
		if seg := strings.TrimSpace(cur.String()); seg != "" {
			segments = append(segments, seg)
		}
		cur.Reset()
	}

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if inDouble && ch == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
			cur.WriteByte(ch)
			i++
			cur.WriteByte(s[i])
			continue
		}
		if !inSingle && !inDouble {
			if (ch == '&' && i+1 < len(s) && s[i+1] == '&') || (ch == '|' && i+1 < len(s) && s[i+1] == '|') {
				flush()
				i++
				continue
			}
			if ch == ';' || ch == '|' || ch == '&' || ch == '\n' || ch == '\r' || ch == '(' || ch == ')' || ch == '{' || ch == '}' {
				flush()
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return segments
}

func tokenizeShellWords(seg string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			inToken = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			inToken = true
			continue
		}
		if inDouble && ch == '\\' && i+1 < len(seg) && (seg[i+1] == '"' || seg[i+1] == '\\') {
			i++
			cur.WriteByte(seg[i])
			inToken = true
			continue
		}
		if !inSingle && !inDouble && (ch == ' ' || ch == '\t') {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

const maxWrapperSteps = 16

func stripCommandWrappers(tokens []string) []string {
	i := 0
	steps := 0
	for i < len(tokens) {
		if steps >= maxWrapperSteps {
			break
		}
		tok := tokens[i]
		lower := strings.ToLower(tok)
		if tok == "&" {
			i++
			continue
		}
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			i++
			continue
		}
		switch lower {
		case "env":
			i++
			restarted := false
			for i < len(tokens) {
				arg := tokens[i]
				if arg == "--" {
					i++
					break
				}
				var payload string
				var remaining []string
				hasSplitPayload := false
				switch {
				case arg == "-S" || arg == "--split-string":
					if i+1 < len(tokens) {
						payload = tokens[i+1]
						remaining = tokens[i+2:]
						hasSplitPayload = true
					}
				case strings.HasPrefix(arg, "--split-string="):
					payload = strings.TrimPrefix(arg, "--split-string=")
					remaining = tokens[i+1:]
					hasSplitPayload = true
				case strings.HasPrefix(arg, "-S") && len(arg) > 2:
					payload = arg[2:]
					remaining = tokens[i+1:]
					hasSplitPayload = true
				}
				if hasSplitPayload {
					nextTokens := tokenizeShellWords(payload)
					combined := make([]string, 0, len(nextTokens)+len(remaining))
					combined = append(combined, nextTokens...)
					combined = append(combined, remaining...)
					tokens = combined
					i = 0
					steps++
					restarted = true
					break
				}
				if arg == "-u" || arg == "-C" || arg == "-a" || arg == "--unset" || arg == "--chdir" || arg == "--argv0" {
					if i+1 < len(tokens) {
						i += 2
					} else {
						i = len(tokens)
					}
					continue
				}
				if strings.HasPrefix(arg, "-") || (strings.Contains(arg, "=") && !strings.HasPrefix(arg, "-")) {
					i++
					continue
				}
				break
			}
			if restarted {
				continue
			}
			steps++
			continue
		case "nohup", "time", "builtin":
			i++
			steps++
			continue
		case "command":
			i++
			for i < len(tokens) {
				arg := tokens[i]
				if arg == "--" {
					i++
					break
				}
				if arg == "-p" {
					i++
					continue
				}
				break
			}
			steps++
			continue
		case "exec":
			i++
			for i < len(tokens) {
				arg := tokens[i]
				if arg == "--" {
					i++
					break
				}
				if isExecArgv0Flag(arg) {
					if i+1 < len(tokens) {
						i += 2
					} else {
						i = len(tokens)
					}
					continue
				}
				if strings.HasPrefix(arg, "-") {
					i++
					continue
				}
				break
			}
			steps++
			continue
		case "xargs":
			i++
			for i < len(tokens) {
				arg := tokens[i]
				if arg == "--" {
					i++
					break
				}
				if isXargsFlagWithArg(arg) {
					if i+1 < len(tokens) {
						i += 2
					} else {
						i = len(tokens)
					}
					continue
				}
				if strings.HasPrefix(arg, "-") {
					i++
					continue
				}
				break
			}
			steps++
			continue
		case "sudo":
			i++
			for i < len(tokens) {
				arg := tokens[i]
				if arg == "--" {
					i++
					break
				}
				if isSudoFlagWithArg(arg) {
					if i+1 < len(tokens) {
						i += 2
					} else {
						i = len(tokens)
					}
					continue
				}
				if strings.HasPrefix(arg, "-") {
					i++
					continue
				}
				break
			}
			steps++
			continue
		}
		break
	}
	if i >= len(tokens) {
		return nil
	}
	return tokens[i:]
}

func segmentIsMutatingRelease(tokens []string, depth int) bool {
	tokens = stripCommandWrappers(tokens)
	if len(tokens) == 0 {
		return false
	}

	bin := strings.ToLower(filepath.Base(tokens[0]))
	bin = strings.TrimSuffix(bin, ".exe")
	rest := tokens[1:]

	switch bin {
	case "sh", "bash", "zsh", "dash", "ksh", "ash":
		for i := 0; i < len(rest); i++ {
			flag := rest[i]
			lower := strings.ToLower(flag)
			if flag == "--" {
				break
			}
			if lower == "-o" || lower == "+o" {
				if i+1 < len(rest) {
					i++
				}
				continue
			}
			if strings.HasPrefix(lower, "--command=") {
				return isMutatingReleaseCommandDepth(flag[len("--command="):], depth+1)
			}
			if isPosixShellCmdFlag(flag) {
				next := i + 1
				if next < len(rest) && rest[next] == "--" {
					next++
				}
				if next < len(rest) {
					return isMutatingReleaseCommandDepth(rest[next], depth+1)
				}
				return false
			}
		}
		return false
	case "cmd":
		for i := 0; i < len(rest); i++ {
			lower := strings.ToLower(rest[i])
			if strings.HasPrefix(lower, "/c") || strings.HasPrefix(lower, "/k") || strings.HasPrefix(lower, "/r") {
				var parts []string
				if tail := strings.TrimSpace(rest[i][2:]); tail != "" {
					parts = append(parts, tail)
				}
				if i+1 < len(rest) {
					parts = append(parts, rest[i+1:]...)
				}
				if len(parts) > 0 {
					return isMutatingReleaseCommandDepth(strings.Join(parts, " "), depth+1)
				}
				return false
			}
		}
		return false
	case "powershell", "pwsh":
		for i := 0; i < len(rest); i++ {
			tok := rest[i]
			lower := strings.ToLower(tok)
			if tok == "--" {
				if i+1 < len(rest) {
					return isMutatingReleaseCommandDepth(strings.Join(rest[i+1:], " "), depth+1)
				}
				return false
			}
			if strings.HasPrefix(lower, "-") || strings.HasPrefix(lower, "/") {
				name := strings.TrimLeft(lower, "-/")
				if name == "" {
					continue
				}
				if isPowerShellCommandFlag(name) {
					if i+1 < len(rest) {
						return isMutatingReleaseCommandDepth(strings.Join(rest[i+1:], " "), depth+1)
					}
					return false
				}
				if isPowerShellEncodedCommandFlag(name) {
					if i+1 < len(rest) {
						if decoded, ok := decodePowerShellEncodedCommand(rest[i+1]); ok {
							return isMutatingReleaseCommandDepth(decoded, depth+1)
						}
					}
					return false
				}
				if strings.HasPrefix("file", name) {
					return false
				}
				if isPowerShellFlagWithArg(bin, name) {
					if i+1 < len(rest) {
						i++
					}
					continue
				}
				continue
			}
			return isMutatingReleaseCommandDepth(strings.Join(rest[i:], " "), depth+1)
		}
		return false
	case "eval", "iex", "invoke-expression":
		if len(rest) == 0 {
			return false
		}
		return isMutatingReleaseCommandDepth(strings.Join(rest, " "), depth+1)
	case "git":
		args := positionalArgs(rest, map[string]bool{
			"-c": true, "--git-dir": true, "--work-tree": true,
			"--namespace": true, "--super-prefix": true, "--config-env": true,
			"--exec-path": true, "--attr-source": true,
		})
		return len(args) >= 1 && (args[0] == "push" || args[0] == "merge")
	case "gh":
		args := positionalArgs(rest, map[string]bool{
			"-r": true, "--repo": true, "--hostname": true,
			"--jq": true, "-q": true, "-t": true, "--template": true,
		})
		return len(args) >= 2 && args[0] == "pr" && args[1] == "merge"
	case "glab":
		args := positionalArgs(rest, map[string]bool{
			"-r": true, "--repo": true, "--hostname": true,
		})
		return len(args) >= 2 && args[0] == "mr" && args[1] == "merge"
	case "relman":
		args := positionalArgs(rest, map[string]bool{
			"--data-dir": true, "-data-dir": true,
			"--tsv": true, "-tsv": true, "--config": true, "-config": true,
		})
		return len(args) >= 1 && args[0] == "ship"
	default:
		return false
	}
}

func isPosixShellCmdFlag(flag string) bool {
	lower := strings.ToLower(flag)
	if lower == "--command" {
		return true
	}
	if !strings.HasPrefix(lower, "-") || strings.HasPrefix(lower, "--") || len(lower) < 2 {
		return false
	}
	return strings.Contains(lower[1:], "c")
}

func isExecArgv0Flag(arg string) bool {
	if arg == "-a" {
		return true
	}
	if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") || len(arg) < 2 || !strings.HasSuffix(arg, "a") {
		return false
	}
	for i := 1; i < len(arg)-1; i++ {
		if arg[i] != 'c' && arg[i] != 'l' {
			return false
		}
	}
	return true
}

func isSudoFlagWithArg(arg string) bool {
	switch arg {
	case "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
		"-C", "--close-from", "-D", "--chdir", "-R", "--chroot",
		"-r", "--role", "-t", "--type", "-T", "--command-timeout",
		"-U", "--other-user", "-a", "--auth-type", "-c", "--login-class":
		return true
	default:
		return false
	}
}

func isXargsFlagWithArg(arg string) bool {
	switch arg {
	case "-a", "-d", "-E", "-I", "-J", "-L", "-n", "-P", "-R", "-s", "-S",
		"--arg-file", "--delimiter", "--max-args",
		"--max-procs", "--max-chars", "--process-slot-var":
		return true
	default:
		return false
	}
}

func isPowerShellCommandFlag(name string) bool {
	return name == "cwa" ||
		(len(name) >= 1 && strings.HasPrefix("command", name)) ||
		(len(name) >= 8 && strings.HasPrefix("commandwithargs", name))
}

func isPowerShellEncodedCommandFlag(name string) bool {
	return name == "ec" || (len(name) >= 1 && strings.HasPrefix("encodedcommand", name))
}

func isPowerShellFlagWithArg(bin, name string) bool {
	if bin == "powershell" && name == "i" {
		return true
	}
	switch name {
	case "ep", "wd", "if", "of", "ea":
		return true
	}
	return (len(name) >= 2 && strings.HasPrefix("executionpolicy", name)) ||
		(len(name) >= 1 && strings.HasPrefix("windowstyle", name)) ||
		(len(name) >= 2 && strings.HasPrefix("workingdirectory", name)) ||
		(len(name) >= 2 && strings.HasPrefix("inputformat", name)) ||
		(len(name) >= 1 && strings.HasPrefix("outputformat", name)) ||
		(len(name) >= 1 && strings.HasPrefix("version", name)) ||
		(len(name) >= 3 && strings.HasPrefix("configurationname", name)) ||
		(len(name) >= 4 && strings.HasPrefix("configurationfile", name)) ||
		(len(name) >= 2 && strings.HasPrefix("settingsfile", name)) ||
		(len(name) >= 2 && strings.HasPrefix("custompipename", name)) ||
		(len(name) >= 2 && strings.HasPrefix("psconsolefile", name)) ||
		(len(name) >= 8 && strings.HasPrefix("encodedarguments", name))
}

func decodePowerShellEncodedCommand(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decodedBytes, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return "", false
		}
	}
	if len(decodedBytes) < 2 || len(decodedBytes)%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, len(decodedBytes)/2)
	for i := range u16 {
		u16[i] = uint16(decodedBytes[2*i]) | uint16(decodedBytes[2*i+1])<<8
	}
	return string(utf16.Decode(u16)), true
}

func positionalArgs(tokens []string, flagsWithArg map[string]bool) []string {
	var out []string
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "" {
			continue
		}
		if tok == "--" {
			for j := i + 1; j < len(tokens); j++ {
				if tokens[j] != "" {
					out = append(out, strings.ToLower(tokens[j]))
				}
			}
			break
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && flagsWithArg[strings.ToLower(tok)] && i+1 < len(tokens) {
				i++
			}
			continue
		}
		out = append(out, strings.ToLower(tok))
	}
	return out
}

const installManifestFile = ".relman-manifest.json"

type installManifest struct {
	Version     string            `json:"version"`
	Host        string            `json:"host"`
	InstalledAt string            `json:"installedAt"`
	Files       map[string]string `json:"files"`
}

func runInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "all", "host plugin to install: antigravity, claude-code, or all")
	source := fs.String("source", "./plugins", "source plugins directory")
	target := fs.String("target", "", "explicit destination directory override")
	binary := fs.String("binary", "", "absolute relman binary path written into MCP and hook configs (defaults to current executable)")
	dataDir := fs.String("data-dir", "", "default RELMAN_DATA_DIR written into MCP and hook configs (defaults to OS local cache dir)")
	dryRun := fs.Bool("dry-run", false, "preview files to copy without modifying disk")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	hosts, ok := resolvePluginHosts(*host)
	if !ok {
		fmt.Fprintf(stderr, "invalid --host %q: expected antigravity, claude-code, or all\n", *host)
		return 1
	}

	homeDir, err := os.UserHomeDir()
	if err != nil && strings.TrimSpace(*target) == "" {
		fmt.Fprintf(stderr, "resolve home directory: %v\n", err)
		return 1
	}

	exePath := resolveInstallExecutable(*binary)
	installDataDir := strings.TrimSpace(*dataDir)
	if installDataDir == "" {
		installDataDir = gitctx.GlobalInstallDataDir()
	}

	for _, h := range hosts {
		srcDir := filepath.Join(*source, h)
		info, err := os.Stat(srcDir)
		if err != nil || !info.IsDir() {
			fmt.Fprintf(stderr, "plugin source directory missing: %s\n", srcDir)
			return 1
		}

		dstDir := defaultPluginTarget(homeDir, *target, h, len(hosts) > 1)
		if err := copyPluginTree(h, srcDir, dstDir, exePath, installDataDir, *dryRun, stdout); err != nil {
			fmt.Fprintf(stderr, "install %s plugin: %v\n", h, err)
			return 1
		}
	}
	return 0
}

func runUninstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "all", "host plugin to uninstall: antigravity, claude-code, or all")
	target := fs.String("target", "", "explicit installed plugin directory override")
	force := fs.Bool("force", false, "remove locally modified plugin files without aborting")
	dryRun := fs.Bool("dry-run", false, "preview files to remove without modifying disk")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	hosts, ok := resolvePluginHosts(*host)
	if !ok {
		fmt.Fprintf(stderr, "invalid --host %q: expected antigravity, claude-code, or all\n", *host)
		return 1
	}

	homeDir, err := os.UserHomeDir()
	if err != nil && strings.TrimSpace(*target) == "" {
		fmt.Fprintf(stderr, "resolve home directory: %v\n", err)
		return 1
	}

	for _, h := range hosts {
		dstDir := defaultPluginTarget(homeDir, *target, h, len(hosts) > 1)
		if err := uninstallPluginTree(dstDir, *force, *dryRun, stdout); err != nil {
			fmt.Fprintf(stderr, "uninstall %s plugin: %v\n", h, err)
			return 1
		}
	}
	return 0
}

func resolvePluginHosts(raw string) ([]string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "antigravity":
		return []string{"antigravity"}, true
	case "claude-code":
		return []string{"claude-code"}, true
	case "all":
		return []string{"antigravity", "claude-code"}, true
	default:
		return nil, false
	}
}

func resolveInstallExecutable(explicit string) string {
	exePath := strings.TrimSpace(explicit)
	if exePath != "" {
		return exePath
	}
	exe, exeErr := os.Executable()
	if exeErr != nil || strings.TrimSpace(exe) == "" {
		return "relman"
	}
	if abs, absErr := filepath.Abs(exe); absErr == nil {
		return abs
	}
	return exe
}

func defaultPluginTarget(homeDir, explicitTarget, host string, multiHost bool) string {
	trimmed := strings.TrimSpace(explicitTarget)
	if trimmed != "" {
		if multiHost {
			return filepath.Join(trimmed, host)
		}
		return trimmed
	}
	if host == "antigravity" {
		return filepath.Join(homeDir, ".gemini", "config", "plugins", "relman")
	}
	return filepath.Join(homeDir, ".claude", "plugins", "relman")
}

func copyPluginTree(host, srcDir, dstDir, exePath, installDataDir string, dryRun bool, stdout io.Writer) error {
	digests := make(map[string]string)
	err := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." || filepath.ToSlash(rel) == installManifestFile {
			return nil
		}
		targetPath := filepath.Join(dstDir, rel)
		if d.IsDir() {
			if dryRun {
				return nil
			}
			return os.MkdirAll(targetPath, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}

		if dryRun {
			fmt.Fprintf(stdout, "[dry-run] copy %s -> %s\n", path, targetPath)
			return nil
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rendered, renderErr := renderPluginAsset(filepath.ToSlash(rel), data, exePath, installDataDir, runtime.GOOS)
		if renderErr != nil {
			return renderErr
		}
		if err := os.WriteFile(targetPath, rendered, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(rendered)
		digests[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		fmt.Fprintf(stdout, "installed %s -> %s\n", path, targetPath)
		return nil
	})
	if err != nil {
		return err
	}

	manifestPath := filepath.Join(dstDir, installManifestFile)
	if dryRun {
		fmt.Fprintf(stdout, "[dry-run] write manifest %s\n", manifestPath)
		return nil
	}
	manifest := installManifest{
		Version:     Version,
		Host:        host,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Files:       digests,
	}
	raw, marshalErr := json.MarshalIndent(manifest, "", "  ")
	if marshalErr != nil {
		return marshalErr
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(manifestPath, raw, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", installManifestFile, err)
	}
	return nil
}

func uninstallPluginTree(dstDir string, force, dryRun bool, stdout io.Writer) error {
	manifestPath := filepath.Join(dstDir, installManifestFile)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("missing %s in %s; refusing to remove unmanaged directory", installManifestFile, dstDir)
		}
		return fmt.Errorf("read %s: %w", manifestPath, err)
	}

	var manifest installManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("parse %s: %w", manifestPath, err)
	}

	relPaths := make([]string, 0, len(manifest.Files))
	for rel := range manifest.Files {
		if err := validateManifestRelPath(rel); err != nil {
			return fmt.Errorf("invalid manifest entry %q: %w", rel, err)
		}
		relPaths = append(relPaths, rel)
	}
	sort.Strings(relPaths)

	modified, checkErr := verifyManagedFilesUnmodified(dstDir, relPaths, manifest.Files)
	if checkErr != nil {
		return checkErr
	}
	if len(modified) > 0 && !force {
		return fmt.Errorf("aborting uninstall: locally modified file(s): %s (re-run with --force to remove)", strings.Join(modified, ", "))
	}

	if dryRun {
		for _, rel := range relPaths {
			fmt.Fprintf(stdout, "[dry-run] remove %s\n", filepath.Join(dstDir, filepath.FromSlash(rel)))
		}
		fmt.Fprintf(stdout, "[dry-run] remove %s\n", manifestPath)
		return nil
	}

	dirSet := make(map[string]bool)
	for _, rel := range relPaths {
		targetPath := filepath.Join(dstDir, filepath.FromSlash(rel))
		if err := os.Remove(targetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", targetPath, err)
		}
		fmt.Fprintf(stdout, "removed %s\n", targetPath)
		for parent := filepath.Dir(filepath.FromSlash(rel)); parent != "." && parent != ""; parent = filepath.Dir(parent) {
			dirSet[parent] = true
		}
	}
	if err := os.Remove(manifestPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", manifestPath, err)
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool {
		return len(dirs[i]) > len(dirs[j])
	})
	for _, relDir := range dirs {
		_ = os.Remove(filepath.Join(dstDir, relDir))
	}
	_ = os.Remove(dstDir)
	return nil
}

func validateManifestRelPath(rel string) error {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return errors.New("empty or dot path")
	}
	slash := filepath.ToSlash(trimmed)
	if strings.HasPrefix(slash, "/") || filepath.IsAbs(trimmed) {
		return errors.New("path must be relative")
	}
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." || seg == "" {
			return errors.New("unsafe relative path segment")
		}
	}
	return nil
}

func verifyManagedFilesUnmodified(dstDir string, relPaths []string, expected map[string]string) ([]string, error) {
	var modified []string
	for _, rel := range relPaths {
		wantBytes, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(expected[rel])))
		if err != nil || len(wantBytes) != sha256.Size {
			return nil, fmt.Errorf("invalid sha256 digest in manifest for %q", rel)
		}
		targetPath := filepath.Join(dstDir, filepath.FromSlash(rel))
		data, err := os.ReadFile(targetPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read managed file %s: %w", targetPath, err)
		}
		actual := sha256.Sum256(data)
		if subtle.ConstantTimeCompare(actual[:], wantBytes) != 1 {
			modified = append(modified, rel)
		}
	}
	return modified, nil
}

func renderPluginAsset(relSlash string, data []byte, exePath, dataDir, goos string) ([]byte, error) {
	switch relSlash {
	case "mcp_config.json", ".mcp.json":
		return renderInstalledMCPConfig(data, exePath, dataDir)
	case "hooks.json", "hooks/hooks.json":
		return renderInstalledHooksJSON(data, exePath, dataDir, goos)
	default:
		return data, nil
	}
}

func renderInstalledMCPConfig(data []byte, exePath, dataDir string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse mcp config: %w", err)
	}
	if servers, ok := doc["mcpServers"].(map[string]any); ok {
		if srv, ok := servers["relman"].(map[string]any); ok {
			srv["command"] = exePath
			if strings.TrimSpace(dataDir) != "" {
				envMap, _ := srv["env"].(map[string]any)
				if envMap == nil {
					envMap = make(map[string]any)
				}
				envMap["RELMAN_DATA_DIR"] = dataDir
				srv["env"] = envMap
			}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func renderInstalledHooksJSON(data []byte, exePath, dataDir, goos string) ([]byte, error) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse hooks config: %w", err)
	}
	rewriteHookCommandTree(doc, exePath, dataDir, goos)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func rewriteHookCommandTree(node any, exePath, dataDir, goos string) {
	switch v := node.(type) {
	case map[string]any:
		if typ, _ := v["type"].(string); typ == "command" {
			if cmd, ok := v["command"].(string); ok {
				trimmed := strings.TrimSpace(cmd)
				if trimmed == "relman" || strings.HasPrefix(trimmed, "relman ") {
					subArgs := strings.TrimSpace(strings.TrimPrefix(trimmed, "relman"))
					v["command"] = formatHookCommand(exePath, dataDir, subArgs, goos)
				}
			}
		}
		for _, child := range v {
			rewriteHookCommandTree(child, exePath, dataDir, goos)
		}
	case []any:
		for _, child := range v {
			rewriteHookCommandTree(child, exePath, dataDir, goos)
		}
	}
}

func formatHookCommand(exePath, dataDir, subArgs, goos string) string {
	parts := []string{quoteShellToken(exePath, goos)}
	if strings.TrimSpace(dataDir) != "" {
		parts = append(parts, "--data-dir", quoteShellToken(dataDir, goos))
	}
	if strings.TrimSpace(subArgs) != "" {
		parts = append(parts, strings.TrimSpace(subArgs))
	}
	return strings.Join(parts, " ")
}

func quoteShellToken(tok, goos string) string {
	if tok == "" {
		return ""
	}
	if strings.EqualFold(goos, "windows") {
		// Claude Code and hook runners invoke commands via Git Bash as well as cmd.exe;
		// forward slashes work in both without bash stripping backslashes as escapes.
		tok = strings.ReplaceAll(tok, `\`, "/")
	}
	if !strings.ContainsAny(tok, " \t\n\r\"'`$&|;<>()") {
		return tok
	}
	if strings.EqualFold(goos, "windows") {
		return `"` + strings.ReplaceAll(tok, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(tok, "'", `'\''`) + "'"
}
