package gitctx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/toolchain"
)

// Context describes inferred Git repository coordinates and defaults for the active directory.
type Context struct {
	WorkDir       string          `json:"workDir"`
	RepoRoot      string          `json:"repoRoot,omitempty"`
	IsGitRepo     bool            `json:"isGitRepo"`
	Branch        string          `json:"branch,omitempty"`
	HeadSHA       string          `json:"headSha,omitempty"`
	DefaultBranch string          `json:"defaultBranch,omitempty"`
	RemoteName    string          `json:"remoteName,omitempty"`
	RemoteURL     string          `json:"remoteUrl,omitempty"`
	Repo          *domain.RepoRef `json:"repo,omitempty"`
	RepoSlug      string          `json:"repoSlug"`
	AuthorHint    string          `json:"authorHint,omitempty"`
	Config        RepoConfig      `json:"config,omitempty"`
	ConfigLoaded  bool            `json:"configLoaded"`
}

// Discover inspects dir for Git repository metadata, remote forge coordinates, and .relman.yaml defaults.
func Discover(ctx context.Context, dir string) Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(dir) == "" {
		wd, err := os.Getwd()
		if err == nil {
			dir = wd
		}
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}

	out := Context{WorkDir: dir}
	if strings.TrimSpace(dir) == "" {
		out.RepoSlug = "default"
		return out
	}

	rootRaw, err := runGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil || strings.TrimSpace(rootRaw) == "" {
		out.RepoSlug = slugFromDir(dir)
		return out
	}

	repoRoot := filepath.Clean(strings.TrimSpace(rootRaw))
	if absRoot, absErr := filepath.Abs(repoRoot); absErr == nil {
		repoRoot = absRoot
	}
	out.RepoRoot = repoRoot
	out.IsGitRepo = true

	if cfg, ok, cfgErr := LoadRepoConfig(repoRoot); cfgErr == nil && ok {
		out.Config = cfg
		out.ConfigLoaded = true
	}

	if branch, bErr := runGit(ctx, repoRoot, "rev-parse", "--abbrev-ref", "HEAD"); bErr == nil {
		b := strings.TrimSpace(branch)
		if b != "" && b != "HEAD" {
			out.Branch = b
		}
	}
	if sha, sErr := runGit(ctx, repoRoot, "rev-parse", "HEAD"); sErr == nil {
		out.HeadSHA = strings.TrimSpace(sha)
	}
	if author, aErr := runGit(ctx, repoRoot, "config", "user.name"); aErr == nil {
		out.AuthorHint = strings.TrimSpace(author)
	}

	out.DefaultBranch = detectDefaultBranch(ctx, repoRoot, out.Config.DefaultBranch)
	out.RemoteName, out.RemoteURL = detectRemoteURL(ctx, repoRoot)

	var inferred domain.RepoRef
	var hasInferred bool
	if out.RemoteURL != "" {
		if parsed, pErr := ParseRemoteURL(out.RemoteURL); pErr == nil {
			inferred = parsed
			hasInferred = true
		}
	}

	if applied, ok := mergeRepoConfigRef(inferred, hasInferred, out.Config); ok {
		out.Repo = &applied
	}
	out.RepoSlug = computeRepoSlug(out.Repo, repoRoot, dir)
	return out
}

func mergeRepoConfigRef(base domain.RepoRef, hasBase bool, cfg RepoConfig) (domain.RepoRef, bool) {
	forge := base.Forge
	if cfg.Forge != "" {
		forge = cfg.Forge
	}
	host := base.Host
	if strings.TrimSpace(cfg.Host) != "" {
		host = strings.ToLower(strings.TrimSpace(cfg.Host))
	}
	ns := base.Namespace
	name := base.Name
	if strings.TrimSpace(cfg.Repo) != "" {
		trimmed := strings.Trim(strings.TrimSpace(cfg.Repo), "/")
		if idx := strings.LastIndex(trimmed, "/"); idx > 0 && idx < len(trimmed)-1 {
			ns = strings.TrimSpace(trimmed[:idx])
			name = strings.TrimSpace(trimmed[idx+1:])
		}
	}
	if !hasBase && cfg.Forge == "" && strings.TrimSpace(cfg.Host) == "" && strings.TrimSpace(cfg.Repo) == "" {
		return domain.RepoRef{}, false
	}
	if forge == "" && host != "" {
		forge = inferForgeKind(host, ns)
	}
	if host == "" && forge == domain.ForgeGitHub {
		host = "github.ibm.com"
	}
	cand := domain.RepoRef{
		Forge:     forge,
		Host:      host,
		Namespace: ns,
		Name:      name,
	}
	if err := cand.Validate(); err != nil {
		if hasBase {
			return base, true
		}
		return domain.RepoRef{}, false
	}
	return cand, true
}

// ParseRemoteURL parses an HTTPS, SSH, or SCP-style git remote URL into a domain.RepoRef.
func ParseRemoteURL(rawURL string) (domain.RepoRef, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return domain.RepoRef{}, errors.New("empty git remote URL")
	}

	var host, rawPath string
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return domain.RepoRef{}, fmt.Errorf("invalid remote URL %q", rawURL)
		}
		host = strings.ToLower(strings.TrimSpace(u.Hostname()))
		rawPath = u.Path
	} else {
		// SCP-like form: [user@]host:namespace/name(.git)
		atSplit := trimmed
		if at := strings.LastIndex(atSplit, "@"); at >= 0 {
			atSplit = atSplit[at+1:]
		}
		colon := strings.IndexByte(atSplit, ':')
		if colon <= 0 || colon >= len(atSplit)-1 {
			return domain.RepoRef{}, fmt.Errorf("invalid SCP remote %q", rawURL)
		}
		host = strings.ToLower(strings.TrimSpace(atSplit[:colon]))
		rawPath = atSplit[colon+1:]
	}

	cleanedPath := strings.Trim(strings.TrimSpace(rawPath), "/")
	cleanedPath = strings.TrimSuffix(cleanedPath, ".git")
	cleanedPath = strings.TrimSuffix(cleanedPath, "/")
	idx := strings.LastIndex(cleanedPath, "/")
	if idx <= 0 || idx >= len(cleanedPath)-1 {
		return domain.RepoRef{}, fmt.Errorf("remote URL %q missing namespace/name path", rawURL)
	}
	ns := strings.TrimSpace(cleanedPath[:idx])
	name := strings.TrimSpace(cleanedPath[idx+1:])

	ref := domain.RepoRef{
		Forge:     inferForgeKind(host, ns),
		Host:      host,
		Namespace: ns,
		Name:      name,
	}
	if err := ref.Validate(); err != nil {
		return domain.RepoRef{}, err
	}
	return ref, nil
}

func inferForgeKind(host, namespace string) domain.ForgeKind {
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	if strings.Contains(lowerHost, "gitlab") || strings.Contains(lowerHost, "sgts") || strings.Contains(namespace, "/") {
		return domain.ForgeGitLab
	}
	return domain.ForgeGitHub
}

func detectRemoteURL(ctx context.Context, repoRoot string) (string, string) {
	for _, name := range []string{"origin", "upstream"} {
		if u, err := runGit(ctx, repoRoot, "remote", "get-url", name); err == nil && strings.TrimSpace(u) != "" {
			return name, strings.TrimSpace(u)
		}
	}
	if out, err := runGit(ctx, repoRoot, "remote"); err == nil {
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			name := strings.TrimSpace(line)
			if name == "" {
				continue
			}
			if u, uErr := runGit(ctx, repoRoot, "remote", "get-url", name); uErr == nil && strings.TrimSpace(u) != "" {
				return name, strings.TrimSpace(u)
			}
		}
	}
	return "", ""
}

func detectDefaultBranch(ctx context.Context, repoRoot, override string) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed
	}
	if sym, err := runGit(ctx, repoRoot, "symbolic-ref", "--short", "refs/remotes/origin/HEAD"); err == nil {
		s := strings.TrimSpace(sym)
		s = strings.TrimPrefix(s, "origin/")
		if s != "" {
			return s
		}
	}
	for _, cand := range []struct {
		ref    string
		branch string
	}{
		{"refs/remotes/origin/main", "main"},
		{"refs/remotes/origin/master", "master"},
		{"refs/heads/main", "main"},
		{"refs/heads/master", "master"},
	} {
		if _, err := runGit(ctx, repoRoot, "rev-parse", "--verify", "--quiet", cand.ref); err == nil {
			return cand.branch
		}
	}
	return "main"
}

// DefaultDataDir returns the local per-repository cache directory for relman state,
// avoiding cloud-synced repository folders unless explicitly configured via env or .relman.yaml.
func DefaultDataDir(workDir string) string {
	if env := strings.TrimSpace(os.Getenv("RELMAN_DATA_DIR")); env != "" {
		return env
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	discovered := Discover(ctx, workDir)
	if explicit := strings.TrimSpace(discovered.Config.DataDir); explicit != "" {
		if filepath.IsAbs(explicit) || discovered.RepoRoot == "" {
			return explicit
		}
		return filepath.Join(discovered.RepoRoot, explicit)
	}
	slug := discovered.RepoSlug
	if slug == "" {
		slug = "default"
	}
	return filepath.Join(toolchain.LocalCacheBaseDir(), "relman", slug)
}

// GlobalInstallDataDir returns the OS-local cache directory used by installed host hooks and MCP configs.
func GlobalInstallDataDir() string {
	return filepath.Join(toolchain.LocalCacheBaseDir(), "relman", "default")
}

// LocalCacheBaseDir returns the OS-local cache directory outside cloud-synced folders.
func LocalCacheBaseDir() string {
	return toolchain.LocalCacheBaseDir()
}

func computeRepoSlug(repo *domain.RepoRef, repoRoot, fallbackDir string) string {
	if repo != nil {
		raw := repo.Host + "__" + strings.ReplaceAll(repo.FullName(), "/", "__")
		return sanitizeSlug(raw)
	}
	target := repoRoot
	if strings.TrimSpace(target) == "" {
		target = fallbackDir
	}
	return slugFromDir(target)
}

func slugFromDir(dir string) string {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if cleaned == "" || cleaned == "." {
		return "default"
	}
	base := filepath.Base(cleaned)
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.ToSlash(cleaned))))
	shortHash := hex.EncodeToString(sum[:4])
	s := sanitizeSlug(base)
	if s == "" {
		s = "repo"
	}
	return s + "-" + shortHash
}

func sanitizeSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	fullArgs := make([]string, 0, len(args)+2)
	if strings.TrimSpace(dir) != "" {
		fullArgs = append(fullArgs, "-C", dir)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
