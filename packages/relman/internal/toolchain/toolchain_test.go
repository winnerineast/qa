package toolchain

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func buildZipArchive(t *testing.T, fileName string, body []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, err := zw.Create("nested/" + fileName)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := fw.Write(body); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func buildTarGzArchive(t *testing.T, fileName string, body []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name:     "pkg/" + fileName,
		Mode:     0o755,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestManagerInstallZipTarRawMirrorOfflineAndTamper(t *testing.T) {
	ctx := context.Background()
	ruffPayload := []byte("fake-ruff-binary")
	glPayload := []byte("fake-golangci-binary")
	jarPayload := []byte("PK\x03\x04fake-tla-jar")

	zipBytes, zipHex := buildZipArchive(t, "ruff.exe", ruffPayload)
	tgzBytes, tgzHex := buildTarGzArchive(t, "golangci-lint", glPayload)
	jarSum := sha256.Sum256(jarPayload)
	jarHex := hex.EncodeToString(jarSum[:])

	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/ruff/0.9.10/ruff.zip") || r.URL.Path == "/upstream/ruff.zip":
			_, _ = w.Write(zipBytes)
		case strings.HasSuffix(r.URL.Path, "/golangci-lint/1.64.8/gl.tar.gz"):
			_, _ = w.Write(tgzBytes)
		case strings.HasSuffix(r.URL.Path, "/tla2tools/1.8.0/tla2tools.jar"):
			_, _ = w.Write(jarPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	toolsRoot := filepath.Join(t.TempDir(), "tools-cache")
	mgr := &Manager{
		RootDir:    toolsRoot,
		HTTPClient: srv.Client(),
		GOOS:       "windows",
		GOARCH:     "amd64",
		Specs: map[string]ToolSpec{
			"ruff": {
				Name:    "ruff",
				Version: "0.9.10",
				Tier:    Tier1Managed,
				Assets: map[string]PlatformAsset{
					"windows/amd64": {URL: srv.URL + "/upstream/ruff.zip", SHA256: zipHex, Format: FormatZip, BinaryName: "ruff.exe"},
				},
			},
			"golangci-lint": {
				Name:    "golangci-lint",
				Version: "1.64.8",
				Tier:    Tier1Managed,
				Assets: map[string]PlatformAsset{
					"any": {URL: srv.URL + "/mirror-base/gl.tar.gz", SHA256: tgzHex, Format: FormatTarGz, BinaryName: "golangci-lint"},
				},
			},
			"tla2tools": {
				Name:    "tla2tools",
				Version: "1.8.0",
				Tier:    Tier1Managed,
				Assets: map[string]PlatformAsset{
					"any": {URL: srv.URL + "/tla2tools/1.8.0/tla2tools.jar", SHA256: jarHex, Format: FormatRaw, BinaryName: "tla2tools.jar"},
				},
			},
			"tampered": {
				Name:    "tampered",
				Version: "1.0.0",
				Tier:    Tier1Managed,
				Assets: map[string]PlatformAsset{
					"any": {URL: srv.URL + "/upstream/ruff.zip", SHA256: strings.Repeat("0", 64), Format: FormatZip, BinaryName: "ruff.exe"},
				},
			},
		},
	}

	// 1. Dry-run performs zero HTTP requests and leaves disk clean.
	dry, err := mgr.Install(ctx, "ruff", true)
	if err != nil || !dry.DryRun || reqCount.Load() != 0 {
		t.Fatalf("dry-run failed: err=%v res=%+v reqs=%d", err, dry, reqCount.Load())
	}

	// 2. Zip install verifies SHA-256, extracts binary, writes manifest.
	res, err := mgr.Install(ctx, "ruff", false)
	if err != nil {
		t.Fatalf("install ruff: %v", err)
	}
	gotRuff, readErr := os.ReadFile(res.BinaryPath)
	if readErr != nil || !bytes.Equal(gotRuff, ruffPayload) {
		t.Fatalf("unexpected ruff bytes: err=%v got=%q", readErr, gotRuff)
	}
	if resolved, ok := mgr.ResolveBinary("ruff"); !ok || resolved != res.BinaryPath {
		t.Fatalf("ResolveBinary(ruff) = (%q, %v), want %q", resolved, ok, res.BinaryPath)
	}

	// 3. Re-install is idempotent and makes zero extra network calls even offline.
	beforeReqs := reqCount.Load()
	mgr.Offline = true
	idem, err := mgr.Install(ctx, "ruff", false)
	if err != nil || !idem.AlreadyInstalled || reqCount.Load() != beforeReqs {
		t.Fatalf("idempotent re-install failed: err=%v res=%+v reqs=%d", err, idem, reqCount.Load())
	}

	// 4. Offline rejects missing downloads without hitting network.
	if _, err := mgr.Install(ctx, "tla2tools", false); !errors.Is(err, ErrOfflineMode) {
		t.Fatalf("expected ErrOfflineMode, got %v", err)
	}
	if reqCount.Load() != beforeReqs {
		t.Fatalf("offline install made unexpected HTTP request")
	}

	// 5. Mirror URL rewriting works for tar.gz & raw jar installs.
	mgr.Offline = false
	mgr.MirrorURL = srv.URL
	if _, err := mgr.Install(ctx, "golangci-lint", false); err != nil {
		t.Fatalf("install golangci-lint via mirror: %v", err)
	}
	if _, err := mgr.Install(ctx, "tla2tools", false); err != nil {
		t.Fatalf("install tla2tools via mirror: %v", err)
	}

	installed, err := mgr.List()
	if err != nil || len(installed) != 3 {
		t.Fatalf("List() = %+v (err=%v), want 3 tools", installed, err)
	}

	// 6. Checksum mismatch aborts fail-closed leaving zero extracted files.
	mgr.MirrorURL = ""
	if _, err := mgr.Install(ctx, "tampered", false); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	if _, ok := mgr.ResolveBinary("tampered"); ok {
		t.Fatal("tampered binary should not resolve in manifest")
	}

	// 7. Remove("all") removes binaries and manifest cleanly.
	removed, err := mgr.Remove("all")
	if err != nil || len(removed) != 3 {
		t.Fatalf("Remove(all) = (%v, %v), want 3 removed", removed, err)
	}
	if _, statErr := os.Stat(toolsRoot); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected clean empty toolsRoot removal, stat=%v", statErr)
	}
}

func TestInspectRepoDetectsStacksAndManagedTools(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "app.py"), []byte("print('hi')\n"), 0o600); err != nil {
		t.Fatalf("write app.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "spec.tla"), []byte("---- MODULE Spec ----\n====\n"), 0o600); err != nil {
		t.Fatalf("write spec.tla: %v", err)
	}

	toolsRoot := t.TempDir()
	mgr := NewManager(toolsRoot, "", false)
	fakeRuff := filepath.Join(toolsRoot, "ruff", "0.9.10", "ruff.exe")
	if err := os.MkdirAll(filepath.Dir(fakeRuff), 0o755); err != nil {
		t.Fatalf("mkdir fakeRuff: %v", err)
	}
	if err := os.WriteFile(fakeRuff, []byte("exe"), 0o755); err != nil {
		t.Fatalf("write fakeRuff: %v", err)
	}
	if err := mgr.recordInstalledTool(InstalledTool{
		Name:          "ruff",
		Version:       "0.9.10",
		BinaryRelPath: "ruff/0.9.10/ruff.exe",
		BinarySHA256:  strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("recordInstalledTool: %v", err)
	}

	stubLookPath := func(name string) (string, error) {
		if name == "go" || name == "java" {
			return "/usr/bin/" + name, nil
		}
		return "", errors.New("not found")
	}

	report := mgr.InspectRepo(repoDir, stubLookPath)
	if !containsToolStatus(report.Tools, "ruff", "managed") {
		t.Fatalf("expected ruff status=managed, got %+v", report.Tools)
	}
	if !containsToolStatus(report.Tools, "golangci-lint", "missing") {
		t.Fatalf("expected golangci-lint status=missing, got %+v", report.Tools)
	}
	if !containsToolStatus(report.Tools, "tla2tools", "missing") {
		t.Fatalf("expected tla2tools status=missing, got %+v", report.Tools)
	}
	if !containsStringItem(report.MissingInstallable, "golangci-lint") || !containsStringItem(report.MissingInstallable, "tla2tools") {
		t.Fatalf("expected golangci-lint and tla2tools in MissingInstallable, got %v", report.MissingInstallable)
	}
}

func containsToolStatus(tools []DoctorToolStatus, name, status string) bool {
	for _, ts := range tools {
		if ts.Name == name && ts.Status == status {
			return true
		}
	}
	return false
}

func containsStringItem(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func TestDeslopPleaseSpecPlatformInstallabilityAndRustStack(t *testing.T) {
	specs := BuiltInSpecs()
	dp, ok := specs["deslop-please"]
	if !ok {
		t.Fatal("expected deslop-please in BuiltInSpecs")
	}
	if dp.Version != "0.2.0" || dp.Category != "arch" {
		t.Fatalf("unexpected deslop-please spec metadata: %+v", dp)
	}
	if _, ok := ResolveAssetForPlatform(dp, "linux", "amd64"); !ok {
		t.Fatal("expected linux/amd64 asset for deslop-please")
	}
	if _, ok := ResolveAssetForPlatform(dp, "windows", "amd64"); ok {
		t.Fatal("did not expect prebuilt windows/amd64 asset for deslop-please v0.2.0")
	}

	rustDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rustDir, "Cargo.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n"), 0o600); err != nil {
		t.Fatalf("write Cargo.toml: %v", err)
	}
	missLook := func(string) (string, error) { return "", errors.New("not found") }

	winMgr := NewManager(t.TempDir(), "", false)
	winMgr.GOOS = "windows"
	winMgr.GOARCH = "amd64"
	winRep := winMgr.InspectRepo(rustDir, missLook)
	if !containsStringItem(winRep.DetectedLanguages, "rust") {
		t.Fatalf("expected rust detected, got %v", winRep.DetectedLanguages)
	}
	var winDP *DoctorToolStatus
	for i := range winRep.Tools {
		if winRep.Tools[i].Name == "deslop-please" {
			winDP = &winRep.Tools[i]
		}
	}
	if winDP == nil || winDP.Installable || !strings.Contains(winDP.Hint, "cargo install deslop-please") {
		t.Fatalf("expected unsupported-platform cargo hint on windows/amd64, got %+v", winDP)
	}

	linuxMgr := NewManager(t.TempDir(), "", false)
	linuxMgr.GOOS = "linux"
	linuxMgr.GOARCH = "amd64"
	linuxRep := linuxMgr.InspectRepo(rustDir, missLook)
	if !containsStringItem(linuxRep.MissingInstallable, "deslop-please") {
		t.Fatalf("expected deslop-please in MissingInstallable on linux/amd64, got %v", linuxRep.MissingInstallable)
	}
}
