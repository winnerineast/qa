package toolchain

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// DoctorToolStatus summarizes availability and installation tier for one external dependency.
type DoctorToolStatus struct {
	Name        string   `json:"name"`
	Tier        ToolTier `json:"tier"`
	Category    string   `json:"category"`
	Languages   []string `json:"languages,omitempty"`
	Status      string   `json:"status"` // "available", "managed", "missing"
	Installable bool     `json:"installable"`
	Path        string   `json:"path,omitempty"`
	Version     string   `json:"version,omitempty"`
	Hint        string   `json:"hint,omitempty"`
}

// DoctorReport summarizes repository language detection and toolchain readiness.
type DoctorReport struct {
	RepoDir            string             `json:"repoDir"`
	DetectedLanguages  []string           `json:"detectedLanguages,omitempty"`
	DetectedFormal     []string           `json:"detectedFormal,omitempty"`
	Offline            bool               `json:"offline"`
	ToolsRoot          string             `json:"toolsRoot"`
	Tools              []DoctorToolStatus `json:"tools"`
	MissingInstallable []string           `json:"missingInstallable,omitempty"`
}

type repoStackSignals struct {
	hasGo   bool
	hasPy   bool
	hasJSTS bool
	hasRust bool
	hasTLA  bool
	hasLean bool
}

// InspectRepo detects repository stacks and checks Tiers 1-3 review and validation tools.
func (m *Manager) InspectRepo(repoDir string, lookPath func(string) (string, error)) DoctorReport {
	absRoot := strings.TrimSpace(repoDir)
	if absRoot == "" {
		absRoot = "."
	}
	if resolved, err := filepath.Abs(absRoot); err == nil {
		absRoot = resolved
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	signals := detectRepoStack(absRoot)
	var langs []string
	if signals.hasGo {
		langs = append(langs, "go")
	}
	if signals.hasPy {
		langs = append(langs, "python")
	}
	if signals.hasJSTS {
		langs = append(langs, "js-ts")
	}
	if signals.hasRust {
		langs = append(langs, "rust")
	}
	var formalKinds []string
	if signals.hasTLA {
		formalKinds = append(formalKinds, "tla")
	}
	if signals.hasLean {
		formalKinds = append(formalKinds, "lean4")
	}

	report := DoctorReport{
		RepoDir:           absRoot,
		DetectedLanguages: langs,
		DetectedFormal:    formalKinds,
		Offline:           m.Offline,
		ToolsRoot:         m.RootDir,
	}

	if signals.hasGo {
		report.Tools = append(report.Tools,
			m.probeSystemTool("go", Tier3System, "runtime", []string{"go"}, "", lookPath, "Install Go 1.24+ from https://go.dev/dl/"),
			m.probeManagedTool(absRoot, "golangci-lint", lookPath),
		)
	}
	if signals.hasPy {
		report.Tools = append(report.Tools,
			m.probePythonRuntime(absRoot, lookPath),
			m.probeManagedTool(absRoot, "ruff", lookPath),
			m.probeRepoOrSystemTool(absRoot, "mypy", Tier2Project, "lint", []string{"python"}, lookPath, "Install inside repo .venv: pip install mypy"),
		)
	}
	if signals.hasJSTS {
		report.Tools = append(report.Tools,
			m.probeSystemTool("node", Tier3System, "runtime", []string{"js-ts"}, "", lookPath, "Install Node.js LTS"),
			m.probeRepoOrSystemTool(absRoot, "eslint", Tier2Project, "lint", []string{"js-ts"}, lookPath, "Install in repo: npm install --save-dev eslint"),
			m.probeRepoOrSystemTool(absRoot, "tsc", Tier2Project, "lint", []string{"js-ts"}, lookPath, "Install in repo: npm install --save-dev typescript"),
		)
	}
	if signals.hasRust {
		report.Tools = append(report.Tools,
			m.probeSystemTool("cargo", Tier3System, "runtime", []string{"rust"}, "", lookPath, "Install Rust toolchain via https://rustup.rs/"),
		)
	}
	if signals.hasGo || signals.hasPy || signals.hasJSTS || signals.hasRust {
		report.Tools = append(report.Tools, m.probeManagedTool(absRoot, "deslop-please", lookPath))
	}
	if signals.hasTLA {
		report.Tools = append(report.Tools,
			m.probeSystemTool("java", Tier3System, "runtime", []string{"tla"}, "", lookPath, "Install Java 17+ runtime for TLC"),
			m.probeTLATool(absRoot, lookPath),
		)
	}
	if signals.hasLean {
		report.Tools = append(report.Tools,
			m.probeSystemTool("lake", Tier3System, "formal", []string{"lean4"}, "", lookPath, "Install Lean 4 via elan and run `lake build`"),
		)
	}
	if len(report.Tools) == 0 {
		report.Tools = append(report.Tools,
			m.probeManagedTool(absRoot, "golangci-lint", lookPath),
			m.probeManagedTool(absRoot, "ruff", lookPath),
			m.probeTLATool(absRoot, lookPath),
		)
	}

	for _, t := range report.Tools {
		if t.Status == "missing" && t.Installable {
			report.MissingInstallable = append(report.MissingInstallable, t.Name)
		}
	}
	return report
}

func managedToolStatus(name string, spec ToolSpec, status, path string, supported bool) DoctorToolStatus {
	return DoctorToolStatus{
		Name:        name,
		Tier:        Tier1Managed,
		Category:    spec.Category,
		Languages:   spec.Languages,
		Status:      status,
		Installable: supported,
		Path:        path,
		Version:     spec.Version,
	}
}

func (m *Manager) probeManagedTool(absRoot, name string, lookPath func(string) (string, error)) DoctorToolStatus {
	spec := m.Specs[name]
	_, supported := ResolveAssetForPlatform(spec, m.GOOS, m.GOARCH)
	if local := findRepoLocalBin(absRoot, name); local != "" {
		return managedToolStatus(name, spec, "available", local, supported)
	}
	if p, ok := m.ResolveBinary(name); ok {
		return managedToolStatus(name, spec, "managed", p, supported)
	}
	if p, err := lookNonStubPath(lookPath, name); err == nil {
		return managedToolStatus(name, spec, "available", p, supported)
	}
	st := managedToolStatus(name, spec, "missing", "", supported)
	st.Hint = fmt.Sprintf("run `relman tools install %s`", name)
	if !supported {
		st.Hint = fmt.Sprintf("no prebuilt %s binary for %s/%s; install via cargo: cargo install %s", name, m.GOOS, m.GOARCH, name)
	}
	return st
}

func (m *Manager) probeTLATool(absRoot string, lookPath func(string) (string, error)) DoctorToolStatus {
	spec := m.Specs["tla2tools"]
	if p, err := lookNonStubPath(lookPath, "tlc"); err == nil {
		return DoctorToolStatus{
			Name:        "tla2tools",
			Tier:        Tier1Managed,
			Category:    "formal",
			Languages:   []string{"tla"},
			Status:      "available",
			Installable: true,
			Path:        p,
			Version:     spec.Version,
		}
	}
	if p, ok := m.ResolveBinary("tla2tools"); ok {
		return DoctorToolStatus{
			Name:        "tla2tools",
			Tier:        Tier1Managed,
			Category:    "formal",
			Languages:   []string{"tla"},
			Status:      "managed",
			Installable: true,
			Path:        p,
			Version:     spec.Version,
		}
	}
	repoJar := filepath.Join(absRoot, "tools", "tla2tools.jar")
	if info, err := os.Stat(repoJar); err == nil && !info.IsDir() {
		return DoctorToolStatus{
			Name:        "tla2tools",
			Tier:        Tier1Managed,
			Category:    "formal",
			Languages:   []string{"tla"},
			Status:      "available",
			Installable: true,
			Path:        repoJar,
			Version:     spec.Version,
		}
	}
	return DoctorToolStatus{
		Name:        "tla2tools",
		Tier:        Tier1Managed,
		Category:    "formal",
		Languages:   []string{"tla"},
		Status:      "missing",
		Installable: true,
		Version:     spec.Version,
		Hint:        "run `relman tools install tla2tools`",
	}
}

func (m *Manager) probeRepoOrSystemTool(absRoot, name string, tier ToolTier, cat string, langs []string, lookPath func(string) (string, error), hint string) DoctorToolStatus {
	if local := findRepoLocalBin(absRoot, name); local != "" {
		return DoctorToolStatus{
			Name:      name,
			Tier:      tier,
			Category:  cat,
			Languages: langs,
			Status:    "available",
			Path:      local,
		}
	}
	return m.probeSystemTool(name, tier, cat, langs, "", lookPath, hint)
}

func (m *Manager) probePythonRuntime(absRoot string, lookPath func(string) (string, error)) DoctorToolStatus {
	if local := findRepoLocalBin(absRoot, "python"); local != "" {
		return DoctorToolStatus{
			Name:      "python",
			Tier:      Tier3System,
			Category:  "runtime",
			Languages: []string{"python"},
			Status:    "available",
			Path:      local,
		}
	}
	for _, cand := range []string{"python", "python3"} {
		if p, err := lookNonStubPath(lookPath, cand); err == nil {
			return DoctorToolStatus{
				Name:      "python",
				Tier:      Tier3System,
				Category:  "runtime",
				Languages: []string{"python"},
				Status:    "available",
				Path:      p,
			}
		}
	}
	return DoctorToolStatus{
		Name:      "python",
		Tier:      Tier3System,
		Category:  "runtime",
		Languages: []string{"python"},
		Status:    "missing",
		Hint:      "Install Python 3.11+ or create repo .venv",
	}
}

func (m *Manager) probeSystemTool(name string, tier ToolTier, cat string, langs []string, ver string, lookPath func(string) (string, error), hint string) DoctorToolStatus {
	if p, err := lookNonStubPath(lookPath, name); err == nil {
		return DoctorToolStatus{
			Name:      name,
			Tier:      tier,
			Category:  cat,
			Languages: langs,
			Status:    "available",
			Path:      p,
			Version:   ver,
		}
	}
	return DoctorToolStatus{
		Name:      name,
		Tier:      tier,
		Category:  cat,
		Languages: langs,
		Status:    "missing",
		Version:   ver,
		Hint:      hint,
	}
}

func lookNonStubPath(lookPath func(string) (string, error), name string) (string, error) {
	p, err := lookPath(name)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || strings.Contains(strings.ToLower(filepath.ToSlash(trimmed)), "/microsoft/windowsapps/") {
		return "", fmt.Errorf("%s not found", name)
	}
	return trimmed, nil
}

func findRepoLocalBin(absRoot, name string) string {
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{
			filepath.Join(absRoot, ".venv", "Scripts", name+".exe"),
			filepath.Join(absRoot, "venv", "Scripts", name+".exe"),
			filepath.Join(absRoot, "node_modules", ".bin", name+".cmd"),
			filepath.Join(absRoot, "node_modules", ".bin", name+".exe"),
			filepath.Join(absRoot, "node_modules", ".bin", name),
		}
	} else {
		candidates = []string{
			filepath.Join(absRoot, ".venv", "bin", name),
			filepath.Join(absRoot, "venv", "bin", name),
			filepath.Join(absRoot, "node_modules", ".bin", name),
		}
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

func detectRepoStack(absRoot string) repoStackSignals {
	var s repoStackSignals
	if hasRegularFile(filepath.Join(absRoot, "go.mod")) {
		s.hasGo = true
	}
	for _, pyMarker := range []string{"pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile"} {
		if hasRegularFile(filepath.Join(absRoot, pyMarker)) {
			s.hasPy = true
			break
		}
	}
	if hasRegularFile(filepath.Join(absRoot, "package.json")) || hasRegularFile(filepath.Join(absRoot, "tsconfig.json")) {
		s.hasJSTS = true
	}
	if hasRegularFile(filepath.Join(absRoot, "Cargo.toml")) {
		s.hasRust = true
	}
	for _, leanMarker := range []string{"lakefile.toml", "lakefile.lean", filepath.Join("formal", "lean", "lakefile.toml"), filepath.Join("formal", "lean", "lakefile.lean")} {
		if hasRegularFile(filepath.Join(absRoot, leanMarker)) {
			s.hasLean = true
			break
		}
	}
	scanShallowExtensions(absRoot, &s)
	return s
}

func scanShallowExtensions(absRoot string, s *repoStackSignals) {
	_ = filepath.WalkDir(absRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path == absRoot {
				return nil
			}
			low := strings.ToLower(d.Name())
			if low == ".git" || low == "node_modules" || low == "vendor" || low == ".venv" || low == "venv" || low == "bin" || low == "testdata" {
				return filepath.SkipDir
			}
			rel, relErr := filepath.Rel(absRoot, path)
			if relErr == nil && strings.Count(filepath.ToSlash(rel), "/") >= 3 {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(d.Name())) {
		case ".go":
			s.hasGo = true
		case ".py":
			s.hasPy = true
		case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
			s.hasJSTS = true
		case ".rs":
			s.hasRust = true
		case ".tla":
			s.hasTLA = true
		case ".lean":
			s.hasLean = true
		}
		return nil
	})
}

func hasRegularFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}
