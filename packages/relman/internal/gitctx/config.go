package gitctx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// RepoConfig holds optional repository-level defaults loaded from .relman.yaml.
type RepoConfig struct {
	Forge           domain.ForgeKind `json:"forge,omitempty"`
	Host            string           `json:"host,omitempty"`
	Repo            string           `json:"repo,omitempty"`
	DefaultBranch   string           `json:"defaultBranch,omitempty"`
	Env             domain.EnvTier   `json:"env,omitempty"`
	CFLevel         *int             `json:"cfLevel,omitempty"`
	RequireVerifier *bool            `json:"requireVerifier,omitempty"`
	ExcludeDirs     []string         `json:"excludeDirs,omitempty"`
	AllowFile          string                `json:"allowFile,omitempty"`
	DataDir            string                `json:"dataDir,omitempty"`
	ToolMirror         string                `json:"toolMirror,omitempty"`
	Offline            *bool                 `json:"offline,omitempty"`
	InterlockMode      domain.InterlockMode  `json:"interlockMode,omitempty"`
	InterlockScope     domain.InterlockScope `json:"interlockScope,omitempty"`
	InterlockMaxBlocks *int                  `json:"interlockMaxBlocks,omitempty"`
	SIMMirrorDir       string                `json:"simMirrorDir,omitempty"`
	LensesFile         string                `json:"lensesFile,omitempty"`
	SourcePath         string                `json:"sourcePath,omitempty"`
}

// LoadRepoConfig reads optional defaults from <repoRoot>/.relman.yaml (or .relman.yml).
func LoadRepoConfig(repoRoot string) (RepoConfig, bool, error) {
	trimmedRoot := strings.TrimSpace(repoRoot)
	if trimmedRoot == "" {
		return RepoConfig{}, false, nil
	}

	var cfgPath string
	var rawBytes []byte
	for _, name := range []string{".relman.yaml", ".relman.yml"} {
		candidate := filepath.Join(trimmedRoot, name)
		data, err := os.ReadFile(candidate)
		if err == nil {
			cfgPath = candidate
			rawBytes = data
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return RepoConfig{}, false, fmt.Errorf("read %s: %w", candidate, err)
		}
	}
	if cfgPath == "" {
		return RepoConfig{}, false, nil
	}

	cfg, err := parseRepoConfigYAML(string(rawBytes), cfgPath)
	if err != nil {
		return RepoConfig{}, true, err
	}
	return cfg, true, nil
}

func parseRepoConfigYAML(raw, sourcePath string) (RepoConfig, error) {
	cfg := RepoConfig{SourcePath: sourcePath}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var listKey string
	for lineIdx, rawLine := range lines {
		lineNo := lineIdx + 1
		cleaned := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}

		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if listKey != "excludedirs" {
				return RepoConfig{}, fmt.Errorf("%s:%d: unexpected list item outside excludeDirs", sourcePath, lineNo)
			}
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			item = unquoteYAMLScalar(item)
			if item != "" {
				cfg.ExcludeDirs = append(cfg.ExcludeDirs, item)
			}
			continue
		}

		colonIdx := strings.IndexByte(trimmed, ':')
		if colonIdx <= 0 {
			return RepoConfig{}, fmt.Errorf("%s:%d: expected key: value syntax", sourcePath, lineNo)
		}
		rawKey := strings.TrimSpace(trimmed[:colonIdx])
		normKey := normalizeYAMLKey(rawKey)
		valPart := strings.TrimSpace(trimmed[colonIdx+1:])
		listKey = ""

		if valPart == "" {
			listKey = normKey
			continue
		}

		if strings.HasPrefix(valPart, "[") && strings.HasSuffix(valPart, "]") {
			if normKey != "excludedirs" {
				return RepoConfig{}, fmt.Errorf("%s:%d: inline list only supported for excludeDirs", sourcePath, lineNo)
			}
			appendExcludeDirs(&cfg, valPart[1:len(valPart)-1])
			continue
		}

		scalar := unquoteYAMLScalar(valPart)
		if err := assignRepoConfigField(&cfg, normKey, scalar, sourcePath, lineNo); err != nil {
			return RepoConfig{}, err
		}
	}

	return cfg, nil
}

func appendExcludeDirs(cfg *RepoConfig, rawCSV string) {
	inner := strings.TrimSpace(rawCSV)
	if inner == "" {
		return
	}
	for _, elem := range strings.Split(inner, ",") {
		item := unquoteYAMLScalar(strings.TrimSpace(elem))
		if item != "" {
			cfg.ExcludeDirs = append(cfg.ExcludeDirs, item)
		}
	}
}

func assignRepoConfigField(cfg *RepoConfig, normKey, scalar, sourcePath string, lineNo int) error {
	switch normKey {
	case "forge":
		kind := domain.ForgeKind(strings.ToLower(scalar))
		if kind != "" && !kind.Valid() {
			return fmt.Errorf("%s:%d: invalid forge %q (expected github or gitlab)", sourcePath, lineNo, scalar)
		}
		cfg.Forge = kind
	case "host":
		cfg.Host = strings.ToLower(scalar)
	case "repo":
		cfg.Repo = strings.Trim(scalar, "/")
	case "defaultbranch":
		cfg.DefaultBranch = scalar
	case "env":
		tier := domain.EnvTier(strings.ToLower(scalar))
		if tier != "" && !tier.Valid() {
			return fmt.Errorf("%s:%d: invalid env %q", sourcePath, lineNo, scalar)
		}
		cfg.Env = tier
	case "cflevel":
		lvl, err := strconv.Atoi(scalar)
		if err != nil || !domain.CFLevel(lvl).Valid() {
			return fmt.Errorf("%s:%d: invalid cfLevel %q (expected 0..4)", sourcePath, lineNo, scalar)
		}
		cfg.CFLevel = &lvl
	case "requireverifier":
		b, err := strconv.ParseBool(strings.ToLower(scalar))
		if err != nil {
			return fmt.Errorf("%s:%d: invalid requireVerifier %q", sourcePath, lineNo, scalar)
		}
		cfg.RequireVerifier = &b
	case "datadir":
		cfg.DataDir = scalar
	case "allowfile":
		cfg.AllowFile = scalar
	case "toolmirror":
		cfg.ToolMirror = strings.TrimRight(scalar, "/")
	case "offline":
		b, err := strconv.ParseBool(strings.ToLower(scalar))
		if err != nil {
			return fmt.Errorf("%s:%d: invalid offline %q", sourcePath, lineNo, scalar)
		}
		cfg.Offline = &b
	case "interlockmode":
		mode := domain.InterlockMode(strings.ToLower(scalar))
		if mode != "" && !mode.Valid() {
			return fmt.Errorf("%s:%d: invalid interlockMode %q (expected soft or strict)", sourcePath, lineNo, scalar)
		}
		cfg.InterlockMode = mode
	case "interlockscope":
		scope := domain.InterlockScope(strings.ToLower(scalar))
		if scope != "" && !scope.Valid() {
			return fmt.Errorf("%s:%d: invalid interlockScope %q (expected repo or global)", sourcePath, lineNo, scalar)
		}
		cfg.InterlockScope = scope
	case "interlockmaxblocks":
		maxBlocks, err := strconv.Atoi(scalar)
		if err != nil || maxBlocks < 0 {
			return fmt.Errorf("%s:%d: invalid interlockMaxBlocks %q (expected integer >= 0)", sourcePath, lineNo, scalar)
		}
		cfg.InterlockMaxBlocks = &maxBlocks
	case "simmirrordir":
		cfg.SIMMirrorDir = scalar
	case "lensesfile":
		cfg.LensesFile = scalar
	case "excludedirs":
		appendExcludeDirs(cfg, scalar)
	}
	return nil
}

func normalizeYAMLKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "_", "")
	s = strings.ReplaceAll(s, "-", "")
	return s
}

func stripYAMLComment(line string) string {
	var inSingle, inDouble bool
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch ch {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteYAMLScalar(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 {
		if (trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') ||
			(trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'') {
			return strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		}
	}
	return trimmed
}
