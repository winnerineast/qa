package review

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrUnsafeCommand signals that a repro command violates non-shell sandbox or allowlist rules.
var ErrUnsafeCommand = errors.New("unsafe or disallowed repro command")

// SafeCommandExecutor executes allowlisted reproduction commands directly via argv without invoking a shell.
type SafeCommandExecutor struct {
	Timeout         time.Duration
	AllowedPrefixes [][]string
}

// DefaultAllowedReproPrefixes returns the built-in read/test command prefixes permitted by SafeCommandExecutor.
func DefaultAllowedReproPrefixes() [][]string {
	return [][]string{
		{"go", "test"},
		{"go", "vet"},
		{"go", "build"},
		{"go", "version"},
		{"pytest"},
		{"python", "-m", "pytest"},
		{"python", "-m", "unittest"},
		{"python", "-m", "py_compile"},
		{"python3", "-m", "pytest"},
		{"python3", "-m", "unittest"},
		{"python3", "-m", "py_compile"},
		{"npm", "test"},
		{"npx", "tsc", "--noEmit"},
		{"node", "--test"},
		{"cargo", "test"},
		{"cargo", "check"},
	}
}

// Execute validates command via ParseSafeArgv and ValidateSafeArgv, scrubs secrets from env,
// and executes the process directly without spawning sh -c or cmd /C.
func (e *SafeCommandExecutor) Execute(ctx context.Context, workDir string, command string) ProofExecution {
	if ctx == nil {
		ctx = context.Background()
	}
	argv, err := ParseSafeArgv(command)
	if err != nil {
		return ProofExecution{Proven: false, ExitCode: -1, Output: err.Error(), Err: err}
	}
	if err := ValidateSafeArgv(argv, workDir, e.AllowedPrefixes); err != nil {
		return ProofExecution{Proven: false, ExitCode: -1, Output: err.Error(), Err: err}
	}

	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	cmd.Env = ScrubSecretEnv(os.Environ())

	outBytes, runErr := cmd.CombinedOutput()
	output := strings.TrimSpace(string(outBytes))
	if runCtx.Err() != nil {
		return ProofExecution{Proven: false, Output: output, ExitCode: -1, Err: runCtx.Err()}
	}
	if runErr == nil {
		return ProofExecution{Proven: false, Output: output, ExitCode: 0}
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		return ProofExecution{Proven: false, Output: output, ExitCode: -1, Err: runErr}
	}
	code := exitErr.ExitCode()
	if isMissingBinaryOutput(code, output) {
		return ProofExecution{Proven: false, Output: output, ExitCode: code, Err: runErr}
	}
	return ProofExecution{Proven: true, Output: output, ExitCode: code, Err: runErr}
}

// ParseSafeArgv tokenizes command into direct process arguments while rejecting shell operators and subshells.
func ParseSafeArgv(command string) ([]string, error) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return nil, errors.New("empty repro command")
	}
	if hasForbiddenControlSequence(trimmed) {
		return nil, ErrUnsafeCommand
	}

	var args []string
	var cur strings.Builder
	var quote byte
	hasToken := false

	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if quote == 0 {
			nextIdx, flush, err := scanUnquotedChar(trimmed, i, &cur, &quote, &hasToken)
			if err != nil {
				return nil, err
			}
			i = nextIdx
			if flush && hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		if ch == '\\' && quote == '"' && i+1 < len(trimmed) && (trimmed[i+1] == '"' || trimmed[i+1] == '\\') {
			cur.WriteByte(trimmed[i+1])
			i++
			continue
		}
		if ch == quote {
			quote = 0
			continue
		}
		cur.WriteByte(ch)
	}
	if quote != 0 {
		return nil, ErrUnsafeCommand
	}
	if hasToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, errors.New("empty repro command")
	}
	return args, nil
}

func hasForbiddenControlSequence(s string) bool {
	if strings.ContainsAny(s, "\x00\n\r`") {
		return true
	}
	return strings.Contains(s, "$(") || strings.Contains(s, "${")
}

func scanUnquotedChar(s string, i int, cur *strings.Builder, quote *byte, hasToken *bool) (int, bool, error) {
	ch := s[i]
	if ch == ' ' || ch == '\t' {
		return i, true, nil
	}
	if strings.ContainsRune("|;&><()", rune(ch)) {
		return i, false, ErrUnsafeCommand
	}
	if ch == '"' || ch == '\'' {
		*quote = ch
		*hasToken = true
		return i, false, nil
	}
	*hasToken = true
	cur.WriteByte(ch)
	return i, false, nil
}

// ValidateSafeArgv verifies argv[0] matches allowlist without path separators and blocks traversal outside workDir.
func ValidateSafeArgv(argv []string, workDir string, allowlist [][]string) error {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return ErrUnsafeCommand
	}
	if strings.ContainsAny(argv[0], `/\`) {
		return ErrUnsafeCommand
	}
	prefixes := allowlist
	if len(prefixes) == 0 {
		prefixes = DefaultAllowedReproPrefixes()
	}
	if !matchesAllowedPrefix(argv, prefixes) {
		return ErrUnsafeCommand
	}
	isGoCmd := normalizeExecBinary(argv[0]) == "go"
	for _, arg := range argv[1:] {
		if isGoCmd && isDangerousGoFlag(arg) {
			return ErrUnsafeCommand
		}
		if err := validateArgPathBounds(arg, workDir); err != nil {
			return err
		}
	}
	return nil
}

func matchesAllowedPrefix(argv []string, prefixes [][]string) bool {
	bin := normalizeExecBinary(argv[0])
	for _, prefix := range prefixes {
		if len(prefix) == 0 || len(argv) < len(prefix) {
			continue
		}
		if normalizeExecBinary(prefix[0]) != bin {
			continue
		}
		matched := true
		for i := 1; i < len(prefix); i++ {
			if argv[i] != prefix[i] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func normalizeExecBinary(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.TrimSuffix(lower, ".exe")
}

func isDangerousGoFlag(arg string) bool {
	trimmed := strings.TrimSpace(arg)
	for _, prefix := range []string{"-exec", "--exec", "-toolexec", "--toolexec"} {
		if trimmed == prefix || strings.HasPrefix(trimmed, prefix+"=") {
			return true
		}
	}
	return false
}

func validateArgPathBounds(arg, workDir string) error {
	candidates := []string{arg}
	if eq := strings.IndexByte(arg, '='); eq > 0 && strings.HasPrefix(arg, "-") {
		candidates = append(candidates, arg[eq+1:])
	}
	cleanWorkDir := ""
	if strings.TrimSpace(workDir) != "" {
		if abs, err := filepath.Abs(workDir); err == nil {
			cleanWorkDir = filepath.Clean(abs)
		}
	}
	for _, cand := range candidates {
		if hasParentPathSegment(cand) {
			return ErrUnsafeCommand
		}
		if filepath.IsAbs(cand) {
			if cleanWorkDir == "" || !isSubpathWithin(cleanWorkDir, cand) {
				return ErrUnsafeCommand
			}
		}
	}
	return nil
}

func hasParentPathSegment(val string) bool {
	norm := strings.ReplaceAll(val, `\`, `/`)
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isSubpathWithin(root, target string) bool {
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, filepath.Clean(absTarget))
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ScrubSecretEnv returns a copy of env with credential and token environment variables removed.
func ScrubSecretEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(entry[:eq]))
		if isSecretEnvVarName(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func isSecretEnvVarName(key string) bool {
	switch key {
	case "GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITLAB_TOKEN",
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AZURE_CLIENT_SECRET", "NPM_TOKEN", "PYPI_TOKEN", "DOCKER_PASSWORD",
		"RELMAN_INTERROGATE_API_KEY":
		return true
	}
	if strings.HasPrefix(key, "RELMAN_") &&
		(strings.Contains(key, "TOKEN") || strings.Contains(key, "KEY") || strings.Contains(key, "SECRET") || strings.Contains(key, "PASSWORD")) {
		return true
	}
	for _, suffix := range []string{"_TOKEN", "_API_KEY", "_SECRET", "_SECRET_KEY", "_PASSWORD", "_PRIVATE_KEY", "_PAT"} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}
