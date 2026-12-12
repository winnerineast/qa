package gitctx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
)

const maxUntrackedDiffBytes = 1 << 20

// LocalDiffMode selects how CollectLocalDiff gathers unified diffs from a Git repository.
type LocalDiffMode string

const (
	DiffModeAuto     LocalDiffMode = "auto"
	DiffModeStaged   LocalDiffMode = "staged"
	DiffModeBranch   LocalDiffMode = "branch"
	DiffModeWorktree LocalDiffMode = "worktree"
)

// DiffResult contains filtered unified diff output and collection metadata.
type DiffResult struct {
	RawDiff      string   `json:"rawDiff,omitempty"`
	Source       string   `json:"source"`
	BaseRef      string   `json:"baseRef,omitempty"`
	HeadSHA      string   `json:"headSha,omitempty"`
	ChangedFiles []string `json:"changedFiles,omitempty"`
	SkippedFiles []string `json:"skippedFiles,omitempty"`
	EmptyReason  string   `json:"emptyReason,omitempty"`
}

// CollectLocalDiff gathers local Git unified diffs using auto, staged, branch, or worktree modes
// and filters out files in excluded directories using review.FilterUnifiedDiff.
func CollectLocalDiff(ctx context.Context, repoRoot string, mode LocalDiffMode, baseBranch string, excludeDirs []string) (DiffResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(repoRoot) == "" {
		return DiffResult{}, errors.New("repoRoot is required to collect local diff")
	}
	if mode == "" {
		mode = DiffModeAuto
	}

	dctx := Discover(ctx, repoRoot)
	if !dctx.IsGitRepo {
		return DiffResult{}, fmt.Errorf("%q is not a git repository", repoRoot)
	}
	root := dctx.RepoRoot
	base := strings.TrimSpace(baseBranch)
	if base == "" {
		base = dctx.DefaultBranch
	}
	baseRef := resolveBaseRef(ctx, root, base)

	var raw string
	var source string
	var usedBaseRef string
	var preSkipped []string

	switch mode {
	case DiffModeStaged:
		out, err := runGitDiff(ctx, root, "--cached")
		if err != nil {
			return DiffResult{}, err
		}
		raw = out
		source = "staged"

	case DiffModeBranch:
		if baseRef == "" {
			return DiffResult{
				Source:      "branch",
				HeadSHA:     dctx.HeadSHA,
				EmptyReason: fmt.Sprintf("base branch %q not found", base),
			}, nil
		}
		out, err := runGitDiff(ctx, root, baseRef+"...HEAD")
		if err != nil {
			return DiffResult{}, err
		}
		raw = out
		source = "branch:" + baseRef + "...HEAD"
		usedBaseRef = baseRef

	case DiffModeWorktree:
		out, untrackedSkipped, err := collectWorktreeDiff(ctx, root, dctx.HeadSHA != "", excludeDirs)
		if err != nil {
			return DiffResult{}, err
		}
		raw = out
		preSkipped = untrackedSkipped
		source = "working-tree"

	case DiffModeAuto:
		if dctx.HeadSHA != "" && baseRef != "" && dctx.Branch != "" && dctx.Branch != strings.TrimPrefix(baseRef, "origin/") {
			branchDiff, err := runGitDiff(ctx, root, baseRef+"...HEAD")
			if err == nil && strings.TrimSpace(branchDiff) != "" {
				raw = branchDiff
				source = "branch:" + baseRef + "...HEAD"
				usedBaseRef = baseRef
			}
		}
		if strings.TrimSpace(raw) == "" {
			wtDiff, untrackedSkipped, err := collectWorktreeDiff(ctx, root, dctx.HeadSHA != "", excludeDirs)
			if err != nil {
				return DiffResult{}, err
			}
			raw = wtDiff
			preSkipped = untrackedSkipped
			source = "working-tree"
		}
		if strings.TrimSpace(raw) == "" && dctx.HeadSHA != "" {
			upDiff, upstreamRef, aheadCount, err := collectUpstreamAheadDiff(ctx, root)
			if err != nil {
				return DiffResult{}, err
			}
			if strings.TrimSpace(upDiff) != "" && aheadCount > 0 {
				raw = upDiff
				source = fmt.Sprintf("upstream:%s..HEAD (ahead %d)", upstreamRef, aheadCount)
				usedBaseRef = upstreamRef
			}
		}

	default:
		return DiffResult{}, fmt.Errorf("unsupported local diff mode %q", mode)
	}

	res := DiffResult{
		Source:       source,
		BaseRef:      usedBaseRef,
		HeadSHA:      dctx.HeadSHA,
		SkippedFiles: mergeDiffSkipped(preSkipped, nil),
	}

	if strings.TrimSpace(raw) == "" {
		if len(res.SkippedFiles) > 0 {
			res.EmptyReason = fmt.Sprintf("all %d changed file(s) were skipped by directory exclusion rules", len(res.SkippedFiles))
		} else {
			res.EmptyReason = emptyDiffReason(mode)
		}
		return res, nil
	}

	filtered, skipped, err := review.FilterUnifiedDiff(root, raw, excludeDirs)
	if err != nil {
		return DiffResult{}, err
	}
	res.RawDiff = filtered
	res.SkippedFiles = mergeDiffSkipped(preSkipped, skipped)

	if strings.TrimSpace(filtered) == "" {
		res.EmptyReason = fmt.Sprintf("all %d changed file(s) were skipped by directory exclusion rules", len(res.SkippedFiles))
		return res, nil
	}

	parsed, err := review.ParseUnifiedDiff(filtered)
	if err == nil {
		for _, fd := range parsed {
			if fd.Path != "" {
				res.ChangedFiles = append(res.ChangedFiles, fd.Path)
			}
		}
	}
	return res, nil
}

// ComputePatchID computes the stable git patch-id for the current branch diff or HEAD commit.
func ComputePatchID(ctx context.Context, repoRoot, baseBranch string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dctx := Discover(ctx, repoRoot)
	if !dctx.IsGitRepo || dctx.HeadSHA == "" {
		return "", errors.New("cannot compute patch-id without a committed HEAD in a git repository")
	}

	base := strings.TrimSpace(baseBranch)
	if base == "" {
		base = dctx.DefaultBranch
	}
	baseRef := resolveBaseRef(ctx, dctx.RepoRoot, base)

	var diffRaw string
	if baseRef != "" && dctx.Branch != "" && dctx.Branch != strings.TrimPrefix(baseRef, "origin/") {
		if out, err := runGitDiff(ctx, dctx.RepoRoot, baseRef+"...HEAD"); err == nil {
			diffRaw = out
		}
	}
	if strings.TrimSpace(diffRaw) == "" {
		if out, err := runGit(ctx, dctx.RepoRoot, "show", "--format=", "--no-color", "--no-ext-diff", "HEAD"); err == nil {
			diffRaw = out
		}
	}
	if strings.TrimSpace(diffRaw) == "" {
		return "", errors.New("no commit diff available to compute git patch-id")
	}

	cmd := exec.CommandContext(ctx, "git", "-C", dctx.RepoRoot, "patch-id", "--stable")
	cmd.Stdin = bytes.NewBufferString(diffRaw)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git patch-id --stable: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return "", errors.New("git patch-id --stable produced empty output")
	}
	return fields[0], nil
}

func resolveBaseRef(ctx context.Context, repoRoot, baseBranch string) string {
	trimmed := strings.TrimSpace(baseBranch)
	if trimmed == "" {
		trimmed = "main"
	}
	candidates := []string{
		"refs/remotes/origin/" + trimmed,
		"origin/" + trimmed,
		"refs/heads/" + trimmed,
		trimmed,
	}
	for _, ref := range candidates {
		if _, err := runGit(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref); err == nil {
			return strings.TrimPrefix(strings.TrimPrefix(ref, "refs/remotes/"), "refs/heads/")
		}
	}
	return ""
}

func runGitDiff(ctx context.Context, repoRoot string, extra ...string) (string, error) {
	args := append([]string{"diff", "--no-color", "--no-ext-diff"}, extra...)
	return runGit(ctx, repoRoot, args...)
}

func collectWorktreeDiff(ctx context.Context, repoRoot string, hasHEAD bool, excludeDirs []string) (string, []string, error) {
	var tracked string
	if hasHEAD {
		out, err := runGitDiff(ctx, repoRoot, "HEAD")
		if err != nil {
			return "", nil, err
		}
		tracked = out
	} else {
		staged, err := runGitDiff(ctx, repoRoot, "--cached")
		if err != nil {
			return "", nil, err
		}
		unstaged, err := runGitDiff(ctx, repoRoot)
		if err != nil {
			return "", nil, err
		}
		tracked = joinDiffChunks(staged, unstaged)
	}

	untrackedDiff, skipped, err := collectUntrackedDiff(ctx, repoRoot, excludeDirs)
	if err != nil {
		return "", nil, err
	}
	return joinDiffChunks(tracked, untrackedDiff), skipped, nil
}

func collectUntrackedDiff(ctx context.Context, repoRoot string, excludeDirs []string) (string, []string, error) {
	rawPaths, err := runGitRaw(ctx, repoRoot, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return "", nil, err
	}
	if len(rawPaths) == 0 {
		return "", nil, nil
	}

	parts := bytes.Split(rawPaths, []byte{0})
	paths := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			paths = append(paths, string(p))
		}
	}
	if len(paths) == 0 {
		return "", nil, nil
	}

	kept, skipped, err := review.FilterPaths(repoRoot, paths, excludeDirs)
	if err != nil {
		return "", nil, err
	}

	var b strings.Builder
	for _, rel := range kept {
		absPath := filepath.Join(repoRoot, filepath.FromSlash(rel))
		info, statErr := os.Stat(absPath)
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxUntrackedDiffBytes {
			continue
		}
		data, readErr := os.ReadFile(absPath)
		if readErr != nil || isBinaryData(data) {
			continue
		}
		b.WriteString(formatNewFileUnifiedDiff(rel, data))
	}
	return b.String(), skipped, nil
}

func runGitRaw(ctx context.Context, repoRoot string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoRoot}, args...)...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(errBuf.String()))
	}
	return out.Bytes(), nil
}

func isBinaryData(data []byte) bool {
	probeLen := len(data)
	if probeLen > 8192 {
		probeLen = 8192
	}
	return bytes.IndexByte(data[:probeLen], 0) >= 0
}

func formatNewFileUnifiedDiff(relSlashPath string, data []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", relSlashPath, relSlashPath)
	b.WriteString("new file mode 100644\n")
	b.WriteString("--- /dev/null\n")
	fmt.Fprintf(&b, "+++ b/%s\n", relSlashPath)

	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	if normalized == "" {
		return b.String()
	}
	lines := strings.Split(strings.TrimSuffix(normalized, "\n"), "\n")
	fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(lines))
	for _, line := range lines {
		b.WriteByte('+')
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func joinDiffChunks(chunks ...string) string {
	var b strings.Builder
	for _, c := range chunks {
		trimmed := strings.TrimRight(c, "\r\n")
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	return b.String()
}

func mergeDiffSkipped(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, g := range groups {
		for _, item := range g {
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func emptyDiffReason(mode LocalDiffMode) string {
	switch mode {
	case DiffModeStaged:
		return "no staged changes found (git diff --cached is empty)"
	case DiffModeBranch:
		return "no committed branch diff relative to base branch"
	default:
		return "no local branch commits, staged changes, or unstaged changes found"
	}
}
