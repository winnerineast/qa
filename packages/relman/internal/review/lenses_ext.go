package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
)

var externalLensRegexCache sync.Map

func compileExternalSymbolRegex(pattern string) (*regexp.Regexp, error) {
	if cached, ok := externalLensRegexCache.Load(pattern); ok {
		if re, ok := cached.(*regexp.Regexp); ok {
			return re, nil
		}
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	externalLensRegexCache.Store(pattern, re)
	return re, nil
}

// LensIffCondition scopes when an external additive lens activates.
type LensIffCondition struct {
	Extensions  []string      `json:"extensions,omitempty"`
	PathGlobs   []string      `json:"pathGlobs,omitempty"`
	Surfaces    []RiskSurface `json:"surfaces,omitempty"`
	SymbolRegex string        `json:"symbolRegex,omitempty"`
}

// ExternalLens defines a repository-configured additive checklist with [iff] preconditions.
type ExternalLens struct {
	ID        string           `json:"id"`
	Surface   RiskSurface      `json:"surface"`
	Title     string           `json:"title"`
	Iff       LensIffCondition `json:"iff,omitempty"`
	Checklist []string         `json:"checklist"`
	Enabled   *bool            `json:"enabled,omitempty"`
}

// LoadExternalLenses loads additive lenses from a JSON or YAML file.
// Missing files return nil, nil cleanly.
func LoadExternalLenses(filePath string) ([]ExternalLens, error) {
	trimmedPath := strings.TrimSpace(filePath)
	if trimmedPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(trimmedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read external lenses %s: %w", trimmedPath, err)
	}
	content := strings.TrimSpace(string(raw))
	if content == "" {
		return nil, nil
	}
	if strings.HasPrefix(content, "[") || strings.HasPrefix(content, "{") {
		return decodeJSONExternalLenses(content, trimmedPath)
	}
	return parseYAMLExternalLenses(string(raw), trimmedPath)
}

func decodeJSONExternalLenses(content, sourcePath string) ([]ExternalLens, error) {
	if strings.HasPrefix(content, "[") {
		var lenses []ExternalLens
		if err := json.Unmarshal([]byte(content), &lenses); err != nil {
			return nil, fmt.Errorf("decode %s: %w", sourcePath, err)
		}
		return lenses, validateExternalLenses(lenses, sourcePath)
	}
	var wrapper struct {
		Lenses []ExternalLens `json:"lenses"`
	}
	if err := json.Unmarshal([]byte(content), &wrapper); err != nil {
		return nil, fmt.Errorf("decode %s: %w", sourcePath, err)
	}
	return wrapper.Lenses, validateExternalLenses(wrapper.Lenses, sourcePath)
}

func validateExternalLenses(lenses []ExternalLens, sourcePath string) error {
	for i, l := range lenses {
		if strings.TrimSpace(l.ID) == "" || strings.TrimSpace(l.Title) == "" {
			return fmt.Errorf("%s: lens[%d] requires non-empty id and title", sourcePath, i)
		}
		if len(l.Checklist) == 0 {
			return fmt.Errorf("%s: lens %q requires at least one checklist item", sourcePath, l.ID)
		}
		if strings.TrimSpace(l.Iff.SymbolRegex) != "" {
			if _, err := compileExternalSymbolRegex(l.Iff.SymbolRegex); err != nil {
				return fmt.Errorf("%s: lens %q invalid symbolRegex: %w", sourcePath, l.ID, err)
			}
		}
	}
	return nil
}

type yamlLensParser struct {
	lenses  []ExternalLens
	cur     *ExternalLens
	section string
	subKey  string
}

func (p *yamlLensParser) flush() {
	if p.cur != nil {
		p.lenses = append(p.lenses, *p.cur)
		p.cur = nil
	}
}

func parseYAMLExternalLenses(raw, sourcePath string) ([]ExternalLens, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var p yamlLensParser
	for idx, rawLine := range lines {
		if err := p.processLine(rawLine, sourcePath, idx+1); err != nil {
			return nil, err
		}
	}
	p.flush()
	return p.lenses, validateExternalLenses(p.lenses, sourcePath)
}

func (p *yamlLensParser) processLine(rawLine, sourcePath string, lineNo int) error {
	trimmed := stripYAMLLineComment(rawLine)
	if trimmed == "" || trimmed == "---" || trimmed == "..." || trimmed == "lenses:" {
		return nil
	}
	if strings.HasPrefix(trimmed, "- id:") {
		p.flush()
		p.cur = &ExternalLens{ID: unquoteLensScalar(strings.TrimPrefix(trimmed, "- id:"))}
		p.section = ""
		p.subKey = ""
		return nil
	}
	if p.cur == nil {
		return fmt.Errorf("%s:%d: expected '- id:' lens entry", sourcePath, lineNo)
	}
	if strings.HasPrefix(trimmed, "- ") {
		return p.appendListItem(unquoteLensScalar(strings.TrimPrefix(trimmed, "- ")), sourcePath, lineNo)
	}
	return p.parseKeyValue(trimmed, sourcePath, lineNo)
}

func (p *yamlLensParser) appendListItem(val, sourcePath string, lineNo int) error {
	if val == "" {
		return nil
	}
	if p.section == "checklist" {
		p.cur.Checklist = append(p.cur.Checklist, val)
		return nil
	}
	if p.section != "iff" {
		return fmt.Errorf("%s:%d: unexpected list item outside checklist or iff", sourcePath, lineNo)
	}
	switch p.subKey {
	case "extensions":
		p.cur.Iff.Extensions = append(p.cur.Iff.Extensions, val)
	case "pathglobs":
		p.cur.Iff.PathGlobs = append(p.cur.Iff.PathGlobs, val)
	case "surfaces":
		p.cur.Iff.Surfaces = append(p.cur.Iff.Surfaces, RiskSurface(val))
	default:
		return fmt.Errorf("%s:%d: unexpected iff list under key %q", sourcePath, lineNo, p.subKey)
	}
	return nil
}

func (p *yamlLensParser) parseKeyValue(trimmed, sourcePath string, lineNo int) error {
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return fmt.Errorf("%s:%d: expected key: value", sourcePath, lineNo)
	}
	key := strings.ToLower(strings.TrimSpace(trimmed[:colon]))
	val := strings.TrimSpace(trimmed[colon+1:])
	if val == "" {
		if key == "iff" || key == "checklist" {
			p.section = key
			p.subKey = ""
			return nil
		}
		if p.section == "iff" {
			p.subKey = key
			return nil
		}
		return fmt.Errorf("%s:%d: unexpected empty section %q", sourcePath, lineNo, key)
	}
	if p.section == "iff" && isIffSubKey(key) {
		return p.assignIffKeyValue(key, val, sourcePath, lineNo)
	}
	p.section = ""
	p.subKey = ""
	return p.assignTopKeyValue(key, unquoteLensScalar(val), sourcePath, lineNo)
}

func isIffSubKey(key string) bool {
	return key == "extensions" || key == "pathglobs" || key == "surfaces" || key == "symbolregex"
}

func (p *yamlLensParser) assignTopKeyValue(key, scalar, sourcePath string, lineNo int) error {
	switch key {
	case "surface":
		p.cur.Surface = RiskSurface(strings.ToLower(scalar))
	case "title":
		p.cur.Title = scalar
	case "enabled":
		b := strings.EqualFold(scalar, "true")
		p.cur.Enabled = &b
	default:
		return fmt.Errorf("%s:%d: unknown lens key %q", sourcePath, lineNo, key)
	}
	return nil
}

func (p *yamlLensParser) assignIffKeyValue(key, rawVal, sourcePath string, lineNo int) error {
	if key == "symbolregex" {
		p.cur.Iff.SymbolRegex = unquoteLensScalar(rawVal)
		return nil
	}
	items := parseInlineLensList(rawVal)
	switch key {
	case "extensions":
		p.cur.Iff.Extensions = append(p.cur.Iff.Extensions, items...)
	case "pathglobs":
		p.cur.Iff.PathGlobs = append(p.cur.Iff.PathGlobs, items...)
	case "surfaces":
		for _, item := range items {
			p.cur.Iff.Surfaces = append(p.cur.Iff.Surfaces, RiskSurface(item))
		}
	default:
		return fmt.Errorf("%s:%d: unsupported iff key %q", sourcePath, lineNo, key)
	}
	return nil
}

// EvaluateLensIff evaluates whether all non-empty [iff] preconditions hold for pack.
func EvaluateLensIff(pack ChangeContextPack, cond LensIffCondition) (bool, error) {
	if len(cond.Extensions) > 0 && !matchesAnyDiffExtension(pack.Diffs, cond.Extensions) {
		return false, nil
	}
	if len(cond.PathGlobs) > 0 && !matchesAnyDiffGlob(pack.Diffs, cond.PathGlobs) {
		return false, nil
	}
	if len(cond.Surfaces) > 0 && !matchesAnyRiskSurface(pack.RiskSurfaces, cond.Surfaces) {
		return false, nil
	}
	if trimmed := strings.TrimSpace(cond.SymbolRegex); trimmed != "" {
		re, err := compileExternalSymbolRegex(trimmed)
		if err != nil {
			return false, fmt.Errorf("compile lens symbolRegex: %w", err)
		}
		if !matchesSymbolOrDiff(pack, re) {
			return false, nil
		}
	}
	return true, nil
}

// MatchExternalLenses returns enabled external lenses whose [iff] predicates match pack.
func MatchExternalLenses(pack ChangeContextPack, lenses []ExternalLens) ([]RiskLens, error) {
	var matched []RiskLens
	for _, ext := range lenses {
		if ext.Enabled != nil && !*ext.Enabled {
			continue
		}
		ok, err := EvaluateLensIff(pack, ext.Iff)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		surface := ext.Surface
		if surface == "" {
			surface = RiskSurface("external")
		}
		matched = append(matched, RiskLens{
			Surface:   surface,
			Title:     ext.Title,
			Checklist: append([]string(nil), ext.Checklist...),
		})
	}
	return matched, nil
}

// RenderPromptContextWithExternalLenses renders built-in plus matching external [iff] lenses additively.
func RenderPromptContextWithExternalLenses(
	pack ChangeContextPack,
	external []ExternalLens,
	target, intent string,
	maxBytes int,
) (RenderedPrompt, error) {
	extMatched, err := MatchExternalLenses(pack, external)
	if err != nil {
		return RenderedPrompt{}, err
	}
	budget := resolvePromptBudget(pack, maxBytes)
	lenses := append(MatchRiskLenses(pack.RiskSurfaces), extMatched...)
	sysPrompt := renderSystemPromptWithLenses(lenses)
	userPrompt, sections, truncated := renderBudgetedUserPrompt(pack, target, intent, budget)
	return RenderedPrompt{
		SystemPrompt:     sysPrompt,
		UserPrompt:       userPrompt,
		Truncated:        truncated,
		IncludedSections: sections,
		ByteLen:          len(userPrompt),
	}, nil
}

func resolvePromptBudget(pack ChangeContextPack, maxBytes int) int {
	if maxBytes > 0 {
		return maxBytes
	}
	if pack.PromptBudgetBytes > 0 {
		return pack.PromptBudgetBytes
	}
	return defaultPromptBudgetBytes
}

func matchesAnyDiffExtension(diffs []FileDiff, exts []string) bool {
	for _, fd := range diffs {
		norm := strings.ToLower(strings.TrimSpace(fd.Path))
		for _, ext := range exts {
			want := strings.ToLower(strings.TrimSpace(ext))
			if want != "" && !strings.HasPrefix(want, ".") {
				want = "." + want
			}
			if want != "" && strings.HasSuffix(norm, want) {
				return true
			}
		}
	}
	return false
}

func matchesAnyDiffGlob(diffs []FileDiff, globs []string) bool {
	for _, fd := range diffs {
		normPath := strings.TrimPrefix(strings.ReplaceAll(fd.Path, "\\", "/"), "./")
		for _, g := range globs {
			if matchSimpleGlob(normPath, strings.TrimSpace(g)) {
				return true
			}
		}
	}
	return false
}

func matchSimpleGlob(target, pattern string) bool {
	if pattern == "" {
		return false
	}
	normPat := strings.TrimPrefix(strings.ReplaceAll(pattern, "\\", "/"), "./")
	if strings.HasSuffix(normPat, "/**") {
		prefix := strings.TrimSuffix(normPat, "**")
		return strings.HasPrefix(target, prefix)
	}
	ok, err := path.Match(normPat, target)
	return err == nil && ok
}

func matchesAnyRiskSurface(have []RiskSurface, want []RiskSurface) bool {
	for _, h := range have {
		for _, w := range want {
			if strings.EqualFold(string(h), string(w)) {
				return true
			}
		}
	}
	return false
}

func matchesSymbolOrDiff(pack ChangeContextPack, re *regexp.Regexp) bool {
	for _, sym := range pack.Symbols {
		if re.MatchString(sym.Name) {
			return true
		}
	}
	for _, fd := range pack.Diffs {
		for _, line := range fd.AddedLines {
			if re.MatchString(line.Content) {
				return true
			}
		}
	}
	return false
}

func stripYAMLLineComment(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "#") {
		return ""
	}
	return trimmed
}

func unquoteLensScalar(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func parseInlineLensList(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	if strings.TrimSpace(trimmed) == "" {
		return nil
	}
	var out []string
	for _, tok := range strings.Split(trimmed, ",") {
		if val := unquoteLensScalar(tok); val != "" {
			out = append(out, val)
		}
	}
	return out
}
