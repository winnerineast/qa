package toolchain

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	toolsManifestFile       = ".relman-tools-manifest.json"
	maxDownloadBytes        = 128 << 20 // 128 MiB cap on external tool archive downloads
	maxExtractedBinaryBytes = 128 << 20
)

var (
	// ErrOfflineMode indicates network downloads are disabled by RELMAN_OFFLINE or repo config.
	ErrOfflineMode = errors.New("tool download blocked in offline mode")
	// ErrChecksumMismatch indicates a downloaded archive did not match its pinned SHA-256 digest.
	ErrChecksumMismatch = errors.New("downloaded tool SHA-256 mismatch")
	// ErrUnknownTool indicates a requested tool name is not in the managed registry.
	ErrUnknownTool = errors.New("unknown managed tool")
	// ErrUnsupportedPlatform indicates the requested tool has no release artifact for the host OS/arch.
	ErrUnsupportedPlatform = errors.New("unsupported platform for tool")
)

// InstalledTool records metadata and SHA-256 digests for a binary managed inside relman cache.
type InstalledTool struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	BinaryRelPath string `json:"binaryRelPath"`
	ArchiveSHA256 string `json:"archiveSha256"`
	BinarySHA256  string `json:"binarySha256"`
	SourceURL     string `json:"sourceUrl"`
	InstalledAt   string `json:"installedAt"`
}

// ToolsManifest indexes every installed tool in the isolated relman cache directory.
type ToolsManifest struct {
	SchemaVersion string                   `json:"schemaVersion"`
	UpdatedAt     string                   `json:"updatedAt"`
	Tools         map[string]InstalledTool `json:"tools"`
}

// InstallResult summarizes a completed or previewed Tier-1 tool installation.
type InstallResult struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	BinaryPath       string `json:"binaryPath"`
	SourceURL        string `json:"sourceUrl"`
	ExpectedSHA256   string `json:"expectedSha256"`
	ActualSHA256     string `json:"actualSha256,omitempty"`
	AlreadyInstalled bool   `json:"alreadyInstalled,omitempty"`
	DryRun           bool   `json:"dryRun,omitempty"`
}

// Manager manages verification, isolated caching, resolution, and removal of Tier-1 tools.
type Manager struct {
	RootDir    string
	MirrorURL  string
	Offline    bool
	HTTPClient *http.Client
	Specs      map[string]ToolSpec
	GOOS       string
	GOARCH     string
}

// LocalCacheBaseDir returns the OS-local cache directory outside cloud-synced folders.
func LocalCacheBaseDir() string {
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return local
		}
		if cache, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cache) != "" {
			return cache
		}
		return filepath.Join(os.TempDir(), "relman-cache")
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return xdg
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".cache")
	}
	if cache, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cache) != "" {
		return cache
	}
	return filepath.Join(os.TempDir(), "relman-cache")
}

// DefaultToolsRoot returns the isolated OS-local cache directory for managed analysis tools.
func DefaultToolsRoot() string {
	if env := strings.TrimSpace(os.Getenv("RELMAN_TOOLS_DIR")); env != "" {
		return env
	}
	return filepath.Join(LocalCacheBaseDir(), "relman", "tools")
}

// NewDefaultManager constructs a Manager bound to the OS local cache and environment defaults.
func NewDefaultManager() *Manager {
	return NewManager("", "", false)
}

// NewManager constructs a Manager with optional rootDir, mirrorURL, and offline overrides.
func NewManager(rootDir, mirrorURL string, forceOffline bool) *Manager {
	root := strings.TrimSpace(rootDir)
	if root == "" {
		root = DefaultToolsRoot()
	}
	mirror := strings.TrimSpace(mirrorURL)
	if mirror == "" {
		mirror = strings.TrimSpace(os.Getenv("RELMAN_TOOL_MIRROR_URL"))
	}
	offline := forceOffline || isOfflineEnv()
	return &Manager{
		RootDir:    root,
		MirrorURL:  strings.TrimRight(mirror, "/"),
		Offline:    offline,
		HTTPClient: &http.Client{Timeout: 120 * time.Second},
		Specs:      BuiltInSpecs(),
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
	}
}

// ResolveManagedTool looks up an installed Tier-1 binary in the default isolated relman cache.
func ResolveManagedTool(name string) (string, bool) {
	return NewDefaultManager().ResolveBinary(name)
}

func isOfflineEnv() bool {
	val := strings.ToLower(strings.TrimSpace(os.Getenv("RELMAN_OFFLINE")))
	return val == "1" || val == "true" || val == "yes"
}

// ResolveBinary returns the verified local path of an installed Tier-1 tool if present and valid.
func (m *Manager) ResolveBinary(name string) (string, bool) {
	manifest, ok, err := m.loadManifest()
	if err != nil || !ok {
		return "", false
	}
	entry, exists := manifest.Tools[strings.TrimSpace(name)]
	if !exists || !isSafeRelPath(entry.BinaryRelPath) {
		return "", false
	}
	full := filepath.Join(m.RootDir, filepath.FromSlash(entry.BinaryRelPath))
	info, statErr := os.Stat(full)
	if statErr != nil || info.IsDir() {
		return "", false
	}
	return full, true
}

// List returns all currently installed managed tools sorted by name.
func (m *Manager) List() ([]InstalledTool, error) {
	manifest, ok, err := m.loadManifest()
	if err != nil || !ok {
		return nil, err
	}
	out := make([]InstalledTool, 0, len(manifest.Tools))
	for _, entry := range manifest.Tools {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// Install downloads, SHA-256 verifies, extracts, and registers a pinned Tier-1 tool in m.RootDir.
func (m *Manager) Install(ctx context.Context, name string, dryRun bool) (InstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	spec, ok := m.Specs[strings.TrimSpace(name)]
	if !ok {
		return InstallResult{}, fmt.Errorf("%w: %q", ErrUnknownTool, name)
	}
	asset, ok := ResolveAssetForPlatform(spec, m.GOOS, m.GOARCH)
	if !ok {
		return InstallResult{}, fmt.Errorf("%w: %s on %s/%s", ErrUnsupportedPlatform, name, m.GOOS, m.GOARCH)
	}

	relBinary := path.Join(spec.Name, spec.Version, asset.BinaryName)
	targetPath := filepath.Join(m.RootDir, filepath.FromSlash(relBinary))
	sourceURL := ResolveAssetURL(spec.Name, spec.Version, asset.URL, m.MirrorURL)

	if existingPath, matches := m.checkExistingBinary(spec, relBinary); matches {
		return InstallResult{
			Name:             spec.Name,
			Version:          spec.Version,
			BinaryPath:       existingPath,
			SourceURL:        sourceURL,
			ExpectedSHA256:   asset.SHA256,
			ActualSHA256:     asset.SHA256,
			AlreadyInstalled: true,
		}, nil
	}

	if dryRun {
		return InstallResult{
			Name:           spec.Name,
			Version:        spec.Version,
			BinaryPath:     targetPath,
			SourceURL:      sourceURL,
			ExpectedSHA256: asset.SHA256,
			DryRun:         true,
		}, nil
	}
	if m.Offline {
		return InstallResult{}, fmt.Errorf("%w: cannot fetch %s from %s", ErrOfflineMode, spec.Name, sourceURL)
	}

	archiveBytes, actualHex, err := m.downloadAndVerify(ctx, sourceURL, asset.SHA256)
	if err != nil {
		return InstallResult{}, err
	}
	binaryBytes, err := extractToolBinary(archiveBytes, asset.Format, asset.BinaryName)
	if err != nil {
		return InstallResult{}, fmt.Errorf("extract %s (%s): %w", spec.Name, asset.Format, err)
	}

	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return InstallResult{}, fmt.Errorf("create tool dir: %w", err)
	}
	mode := os.FileMode(0o755)
	if strings.HasSuffix(strings.ToLower(asset.BinaryName), ".jar") {
		mode = 0o644
	}
	if err := writeToolFileAtomic(targetPath, binaryBytes, mode); err != nil {
		return InstallResult{}, fmt.Errorf("write %s: %w", targetPath, err)
	}

	binSum := sha256.Sum256(binaryBytes)
	binHex := hex.EncodeToString(binSum[:])
	if err := m.recordInstalledTool(InstalledTool{
		Name:          spec.Name,
		Version:       spec.Version,
		BinaryRelPath: relBinary,
		ArchiveSHA256: actualHex,
		BinarySHA256:  binHex,
		SourceURL:     sourceURL,
		InstalledAt:   time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return InstallResult{}, err
	}

	return InstallResult{
		Name:           spec.Name,
		Version:        spec.Version,
		BinaryPath:     targetPath,
		SourceURL:      sourceURL,
		ExpectedSHA256: asset.SHA256,
		ActualSHA256:   actualHex,
	}, nil
}

// Remove deletes one or all managed tool installations from m.RootDir and updates the manifest.
func (m *Manager) Remove(name string) ([]string, error) {
	trimmed := strings.TrimSpace(name)
	manifest, ok, err := m.loadManifest()
	if err != nil {
		return nil, err
	}
	if !ok || len(manifest.Tools) == 0 {
		return nil, nil
	}

	var targets []string
	if trimmed == "all" {
		for k := range manifest.Tools {
			targets = append(targets, k)
		}
		sort.Strings(targets)
	} else if _, exists := manifest.Tools[trimmed]; exists {
		targets = []string{trimmed}
	}

	var removed []string
	for _, k := range targets {
		entry := manifest.Tools[k]
		if isSafeRelPath(entry.BinaryRelPath) {
			binPath := filepath.Join(m.RootDir, filepath.FromSlash(entry.BinaryRelPath))
			_ = os.Remove(binPath)
			_ = os.Remove(filepath.Dir(binPath))
			_ = os.Remove(filepath.Join(m.RootDir, entry.Name))
		}
		delete(manifest.Tools, k)
		removed = append(removed, k)
	}

	if len(manifest.Tools) == 0 {
		_ = os.Remove(filepath.Join(m.RootDir, toolsManifestFile))
		_ = os.Remove(m.RootDir)
		return removed, nil
	}
	manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if saveErr := m.saveManifest(manifest); saveErr != nil {
		return removed, saveErr
	}
	return removed, nil
}

func (m *Manager) checkExistingBinary(spec ToolSpec, relBinary string) (string, bool) {
	manifest, ok, err := m.loadManifest()
	if err != nil || !ok {
		return "", false
	}
	entry, exists := manifest.Tools[spec.Name]
	if !exists || entry.Version != spec.Version || entry.BinaryRelPath != relBinary || !isSafeRelPath(entry.BinaryRelPath) {
		return "", false
	}
	full := filepath.Join(m.RootDir, filepath.FromSlash(entry.BinaryRelPath))
	data, readErr := os.ReadFile(full)
	if readErr != nil {
		return "", false
	}
	sum := sha256.Sum256(data)
	want, decErr := hex.DecodeString(strings.ToLower(strings.TrimSpace(entry.BinarySHA256)))
	if decErr != nil || len(want) != sha256.Size {
		return "", false
	}
	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return "", false
	}
	return full, true
}

func (m *Manager) downloadAndVerify(ctx context.Context, rawURL, expectedHex string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("create request %s: %w", rawURL, err)
	}
	client := m.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("download %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("download %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", rawURL, err)
	}
	if int64(len(data)) > maxDownloadBytes {
		return nil, "", fmt.Errorf("download %s exceeded %d bytes", rawURL, maxDownloadBytes)
	}

	wantBytes, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(expectedHex)))
	if err != nil || len(wantBytes) != sha256.Size {
		return nil, "", fmt.Errorf("invalid pinned checksum %q", expectedHex)
	}
	actual := sha256.Sum256(data)
	actualHex := hex.EncodeToString(actual[:])
	if subtle.ConstantTimeCompare(actual[:], wantBytes) != 1 {
		return nil, "", fmt.Errorf("%w: got %s want %s", ErrChecksumMismatch, actualHex, expectedHex)
	}
	return data, actualHex, nil
}

func extractToolBinary(archiveBytes []byte, format ArchiveFormat, binaryName string) ([]byte, error) {
	switch format {
	case FormatRaw:
		return archiveBytes, nil
	case FormatZip:
		return extractFromZip(archiveBytes, binaryName)
	case FormatTarGz:
		return extractFromTarGz(archiveBytes, binaryName)
	default:
		return nil, fmt.Errorf("unsupported archive format %q", format)
	}
}

func extractFromZip(raw []byte, wantName string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() {
			continue
		}
		if !isSafeArchiveEntry(f.Name, wantName) {
			continue
		}
		rc, openErr := f.Open()
		if openErr != nil {
			return nil, openErr
		}
		out, readErr := io.ReadAll(io.LimitReader(rc, maxExtractedBinaryBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if int64(len(out)) > maxExtractedBinaryBytes {
			return nil, fmt.Errorf("extracted %s exceeds size limit", wantName)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s not found in zip archive", wantName)
}

func extractFromTarGz(raw []byte, wantName string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return nil, nextErr
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if !isSafeArchiveEntry(hdr.Name, wantName) {
			continue
		}
		out, readErr := io.ReadAll(io.LimitReader(tr, maxExtractedBinaryBytes+1))
		if readErr != nil {
			return nil, readErr
		}
		if int64(len(out)) > maxExtractedBinaryBytes {
			return nil, fmt.Errorf("extracted %s exceeds size limit", wantName)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s not found in tar.gz archive", wantName)
}

func isSafeArchiveEntry(entryName, wantBase string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(entryName), `\`, `/`)
	if norm == "" || strings.HasPrefix(norm, "/") {
		return false
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return false
		}
	}
	return path.Base(norm) == wantBase
}

func writeToolFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".relman-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	success = true
	return nil
}

func (m *Manager) loadManifest() (ToolsManifest, bool, error) {
	p := filepath.Join(m.RootDir, toolsManifestFile)
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ToolsManifest{SchemaVersion: "v1", Tools: map[string]InstalledTool{}}, false, nil
		}
		return ToolsManifest{}, false, fmt.Errorf("read %s: %w", p, err)
	}
	var manifest ToolsManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return ToolsManifest{}, false, fmt.Errorf("decode %s: %w", p, err)
	}
	if manifest.Tools == nil {
		manifest.Tools = make(map[string]InstalledTool)
	}
	return manifest, true, nil
}

func (m *Manager) saveManifest(manifest ToolsManifest) error {
	if err := os.MkdirAll(m.RootDir, 0o755); err != nil {
		return err
	}
	if manifest.SchemaVersion == "" {
		manifest.SchemaVersion = "v1"
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeToolFileAtomic(filepath.Join(m.RootDir, toolsManifestFile), data, 0o644)
}

func (m *Manager) recordInstalledTool(entry InstalledTool) error {
	manifest, _, err := m.loadManifest()
	if err != nil {
		return err
	}
	manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	manifest.Tools[entry.Name] = entry
	return m.saveManifest(manifest)
}

func isSafeRelPath(rel string) bool {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" || trimmed == "." || trimmed == ".." || filepath.IsAbs(trimmed) {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == "" || seg == ".." {
			return false
		}
	}
	return true
}
