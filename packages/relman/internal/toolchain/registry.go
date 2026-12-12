package toolchain

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// ToolTier classifies how relman acquires and runs external analysis tools.
type ToolTier int

const (
	Tier1Managed ToolTier = 1
	Tier2Project ToolTier = 2
	Tier3System  ToolTier = 3
)

// ArchiveFormat names the packaging format of a downloadable Tier-1 tool artifact.
type ArchiveFormat string

const (
	FormatZip   ArchiveFormat = "zip"
	FormatTarGz ArchiveFormat = "tar.gz"
	FormatRaw   ArchiveFormat = "raw"
)

// PlatformAsset describes a single verified downloadable release artifact for an OS/arch pair.
type PlatformAsset struct {
	URL        string        `json:"url"`
	SHA256     string        `json:"sha256"`
	Format     ArchiveFormat `json:"format"`
	BinaryName string        `json:"binaryName"`
}

// ToolSpec defines a pinned external tool managed by relman.
type ToolSpec struct {
	Name        string                   `json:"name"`
	Version     string                   `json:"version"`
	Tier        ToolTier                 `json:"tier"`
	Category    string                   `json:"category"`
	Languages   []string                 `json:"languages"`
	Description string                   `json:"description"`
	Assets      map[string]PlatformAsset `json:"assets"`
}

// BuiltInSpecs returns the pinned catalog of Tier-1 review and validation tools with verified SHA-256 digests.
func BuiltInSpecs() map[string]ToolSpec {
	return map[string]ToolSpec{
		"golangci-lint": {
			Name:        "golangci-lint",
			Version:     "1.64.8",
			Tier:        Tier1Managed,
			Category:    "lint",
			Languages:   []string{"go"},
			Description: "Go static analysis aggregator (pinned v1.64.8)",
			Assets: map[string]PlatformAsset{
				"windows/amd64": {
					URL:        "https://github.com/golangci/golangci-lint/releases/download/v1.64.8/golangci-lint-1.64.8-windows-amd64.zip",
					SHA256:     "54c2ed3a6b4f2f5da1056fb6e83d6b73b592e06684b65a5999174fabbb251a8f",
					Format:     FormatZip,
					BinaryName: "golangci-lint.exe",
				},
				"windows/arm64": {
					URL:        "https://github.com/golangci/golangci-lint/releases/download/v1.64.8/golangci-lint-1.64.8-windows-arm64.zip",
					SHA256:     "24294bc46bc887691c7a43c66448f1df9203c0a9c15bcb114b6147aa97973505",
					Format:     FormatZip,
					BinaryName: "golangci-lint.exe",
				},
				"linux/amd64": {
					URL:        "https://github.com/golangci/golangci-lint/releases/download/v1.64.8/golangci-lint-1.64.8-linux-amd64.tar.gz",
					SHA256:     "b6270687afb143d019f387c791cd2a6f1cb383be9b3124d241ca11bd3ce2e54e",
					Format:     FormatTarGz,
					BinaryName: "golangci-lint",
				},
				"linux/arm64": {
					URL:        "https://github.com/golangci/golangci-lint/releases/download/v1.64.8/golangci-lint-1.64.8-linux-arm64.tar.gz",
					SHA256:     "a6ab58ebcb1c48572622146cdaec2956f56871038a54ed1149f1386e287789a5",
					Format:     FormatTarGz,
					BinaryName: "golangci-lint",
				},
				"darwin/amd64": {
					URL:        "https://github.com/golangci/golangci-lint/releases/download/v1.64.8/golangci-lint-1.64.8-darwin-amd64.tar.gz",
					SHA256:     "b52aebb8cb51e00bfd5976099083fbe2c43ef556cef9c87e58a8ae656e740444",
					Format:     FormatTarGz,
					BinaryName: "golangci-lint",
				},
				"darwin/arm64": {
					URL:        "https://github.com/golangci/golangci-lint/releases/download/v1.64.8/golangci-lint-1.64.8-darwin-arm64.tar.gz",
					SHA256:     "70543d21e5b02a94079be8aa11267a5b060865583e337fe768d39b5d3e2faf1f",
					Format:     FormatTarGz,
					BinaryName: "golangci-lint",
				},
			},
		},
		"ruff": {
			Name:        "ruff",
			Version:     "0.9.10",
			Tier:        Tier1Managed,
			Category:    "lint",
			Languages:   []string{"python"},
			Description: "Python fast linter & flake8-bandit security checker (pinned v0.9.10)",
			Assets: map[string]PlatformAsset{
				"windows/amd64": {
					URL:        "https://github.com/astral-sh/ruff/releases/download/0.9.10/ruff-x86_64-pc-windows-msvc.zip",
					SHA256:     "f1e75b080ea1c83737d0ada30a1338ba87d7792ce1dadd67daade720b539f8f7",
					Format:     FormatZip,
					BinaryName: "ruff.exe",
				},
				"windows/arm64": {
					URL:        "https://github.com/astral-sh/ruff/releases/download/0.9.10/ruff-aarch64-pc-windows-msvc.zip",
					SHA256:     "3e89dd753090ae81947e8e2ddb88cf0475c931041d92afb95654ade5af54d7f7",
					Format:     FormatZip,
					BinaryName: "ruff.exe",
				},
				"linux/amd64": {
					URL:        "https://github.com/astral-sh/ruff/releases/download/0.9.10/ruff-x86_64-unknown-linux-gnu.tar.gz",
					SHA256:     "1612de28c132b9605da220014177c5c9963f3ed3db203951f22968306f183f97",
					Format:     FormatTarGz,
					BinaryName: "ruff",
				},
				"linux/arm64": {
					URL:        "https://github.com/astral-sh/ruff/releases/download/0.9.10/ruff-aarch64-unknown-linux-gnu.tar.gz",
					SHA256:     "95932bcc42d2692e9bb14055fdd76a7ca6d3750d447ef1b1ef0db074024f92b7",
					Format:     FormatTarGz,
					BinaryName: "ruff",
				},
				"darwin/amd64": {
					URL:        "https://github.com/astral-sh/ruff/releases/download/0.9.10/ruff-x86_64-apple-darwin.tar.gz",
					SHA256:     "1e5080489fdf483e7111bb1575f045ec13da2fdbfc6ac5fd58b5d55cf9cd7668",
					Format:     FormatTarGz,
					BinaryName: "ruff",
				},
				"darwin/arm64": {
					URL:        "https://github.com/astral-sh/ruff/releases/download/0.9.10/ruff-aarch64-apple-darwin.tar.gz",
					SHA256:     "1fccbd53431eaa596f2322494edbdc444f99db651566188fa0a9820c26bbef77",
					Format:     FormatTarGz,
					BinaryName: "ruff",
				},
			},
		},
		"deslop-please": {
			Name:        "deslop-please",
			Version:     "0.2.0",
			Tier:        Tier1Managed,
			Category:    "arch",
			Languages:   []string{"go", "python", "js-ts", "rust"},
			Description: "Ousterhout deep-modules architectural slop linter (pinned v0.2.0)",
			Assets: map[string]PlatformAsset{
				"linux/amd64": {
					URL:        "https://github.com/deterministic-machines/deslop-please/releases/download/v0.2.0/deslop-please-x86_64-unknown-linux-musl-v0.2.0.tar.gz",
					SHA256:     "af80470b3d7cccb7218e066f8d505d72492d00fc1736c5843955badbeef2ac0d",
					Format:     FormatTarGz,
					BinaryName: "deslop-please",
				},
				"linux/arm64": {
					URL:        "https://github.com/deterministic-machines/deslop-please/releases/download/v0.2.0/deslop-please-aarch64-unknown-linux-musl-v0.2.0.tar.gz",
					SHA256:     "f53e7c4233e2b785d884ea876ee79a29236f0e95abc13d0d1dca91a190150362",
					Format:     FormatTarGz,
					BinaryName: "deslop-please",
				},
				"darwin/arm64": {
					URL:        "https://github.com/deterministic-machines/deslop-please/releases/download/v0.2.0/deslop-please-aarch64-apple-darwin-v0.2.0.tar.gz",
					SHA256:     "dfac4b54303f24a4133c0022a7cb4e11b2fc851cb10ed99294d3c27b44d951a8",
					Format:     FormatTarGz,
					BinaryName: "deslop-please",
				},
			},
		},
		"tla2tools": {
			Name:        "tla2tools",
			Version:     "1.8.0",
			Tier:        Tier1Managed,
			Category:    "formal",
			Languages:   []string{"tla"},
			Description: "TLA+ TLC model checker JAR (pinned v1.8.0)",
			Assets: map[string]PlatformAsset{
				"any": {
					URL:        "https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar",
					SHA256:     "fdffef247f563ef6edbfd44958d2a82db79e7564e07cb673262d896353fa6713",
					Format:     FormatRaw,
					BinaryName: "tla2tools.jar",
				},
			},
		},
	}
}

// SortedSpecNames returns all Tier-1 managed tool names in deterministic lexical order.
func SortedSpecNames(specs map[string]ToolSpec) []string {
	out := make([]string, 0, len(specs))
	for name := range specs {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ResolveAssetForPlatform looks up the platform-specific or platform-independent asset for goos/goarch.
func ResolveAssetForPlatform(spec ToolSpec, goos, goarch string) (PlatformAsset, bool) {
	key := strings.ToLower(strings.TrimSpace(goos)) + "/" + strings.ToLower(strings.TrimSpace(goarch))
	if asset, ok := spec.Assets[key]; ok {
		return asset, true
	}
	if asset, ok := spec.Assets["any"]; ok {
		return asset, true
	}
	return PlatformAsset{}, false
}

// ResolveAssetURL rewrites a release download URL onto an enterprise mirror base when configured.
func ResolveAssetURL(tool, version, upstreamURL, mirrorBase string) string {
	trimmedMirror := strings.TrimRight(strings.TrimSpace(mirrorBase), "/")
	if trimmedMirror == "" {
		return upstreamURL
	}
	fileName := path.Base(strings.TrimSpace(upstreamURL))
	return fmt.Sprintf("%s/%s/%s/%s", trimmedMirror, strings.TrimSpace(tool), strings.TrimSpace(version), fileName)
}
