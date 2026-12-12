package review

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// AllowEntry identifies one suppressed review finding by layer and stable key.
type AllowEntry struct {
	Layer domain.ReviewLayer `json:"layer"`
	Key   string             `json:"key"`
}

// AllowList holds existing review debt frozen so incremental fixes stay green while regressions fail.
type AllowList struct {
	entries []AllowEntry
}

// NewAllowListFromFindings builds a deduplicated sorted AllowList covering all supplied findings.
func NewAllowListFromFindings(findings []domain.ReviewFinding) *AllowList {
	seen := make(map[AllowEntry]bool, len(findings))
	entries := make([]AllowEntry, 0, len(findings))
	for _, f := range findings {
		key := FindingAllowKey(f)
		if key == "" {
			continue
		}
		entry := AllowEntry{Layer: f.Layer, Key: key}
		if !seen[entry] {
			seen[entry] = true
			entries = append(entries, entry)
		}
	}
	sortAllowEntries(entries)
	return &AllowList{entries: entries}
}

// NewAllowListFromMatrix builds an AllowList covering all surviving findings inside matrix.
func NewAllowListFromMatrix(matrix domain.ReviewMatrix) *AllowList {
	var all []domain.ReviewFinding
	for _, lr := range matrix.Layers {
		all = append(all, lr.Findings...)
	}
	return NewAllowListFromFindings(all)
}

// ParseAllowList parses plain-text "<layer> <key>" allowlist records, skipping blanks and # comments.
func ParseAllowList(raw string) (*AllowList, error) {
	validLayers := make(map[domain.ReviewLayer]bool, 7)
	for _, l := range AllLayers() {
		validLayers[l] = true
	}

	seen := make(map[AllowEntry]bool)
	var entries []AllowEntry
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		sp := strings.IndexAny(trimmed, " \t")
		if sp <= 0 {
			return nil, fmt.Errorf("line %d: invalid allowlist entry %q (expected '<layer> <key>')", lineNo, trimmed)
		}
		layer := domain.ReviewLayer(strings.TrimSpace(trimmed[:sp]))
		if !validLayers[layer] {
			return nil, fmt.Errorf("line %d: unknown review layer %q", lineNo, layer)
		}
		key := strings.TrimSpace(trimmed[sp+1:])
		if key == "" {
			return nil, fmt.Errorf("line %d: empty allowlist key", lineNo)
		}
		entry := AllowEntry{Layer: layer, Key: key}
		if !seen[entry] {
			seen[entry] = true
			entries = append(entries, entry)
		}
	}
	sortAllowEntries(entries)
	return &AllowList{entries: entries}, nil
}

// ReadAllowList loads and parses an allowlist file from path.
func ReadAllowList(path string) (*AllowList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read allowlist %s: %w", path, err)
	}
	al, err := ParseAllowList(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse allowlist %s: %w", path, err)
	}
	return al, nil
}

// Entries returns a copy of all allowlist entries sorted deterministically.
func (a *AllowList) Entries() []AllowEntry {
	if a == nil || len(a.entries) == 0 {
		return nil
	}
	out := make([]AllowEntry, len(a.entries))
	copy(out, a.entries)
	return out
}

// Len returns the number of allowlist entries.
func (a *AllowList) Len() int {
	if a == nil {
		return 0
	}
	return len(a.entries)
}

// FormatText serializes a to canonical sorted plain-text lines.
func (a *AllowList) FormatText() string {
	var b strings.Builder
	b.WriteString("# Existing review debt suppressed by relman --allow.\n")
	b.WriteString("# Fixing an entry never fails CI; new issues not listed here fail.\n")
	if a != nil {
		for _, e := range a.entries {
			fmt.Fprintf(&b, "%s %s\n", e.Layer, e.Key)
		}
	}
	return b.String()
}

// WriteFile writes a to path cleanly, creating parent directories if needed.
func (a *AllowList) WriteFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("allowlist path must not be empty")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create allowlist dir %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, []byte(a.FormatText()), 0o644); err != nil {
		return fmt.Errorf("write allowlist %s: %w", path, err)
	}
	return nil
}

// IsAllowed reports whether f is covered by an entry in a (including subset shrinking for sets/cycles).
func (a *AllowList) IsAllowed(f domain.ReviewFinding) bool {
	if a == nil || len(a.entries) == 0 {
		return false
	}
	key := FindingAllowKey(f)
	if key == "" {
		return false
	}
	for _, entry := range a.entries {
		if allowEntryCovers(entry, f.Layer, key) {
			return true
		}
	}
	return false
}

// FixedCount returns how many entries in checkedLayers no longer cover any finding in findings.
func (a *AllowList) FixedCount(findings []domain.ReviewFinding, checkedLayers map[domain.ReviewLayer]bool) int {
	if a == nil || len(a.entries) == 0 {
		return 0
	}
	keys := make([]string, len(findings))
	for i, f := range findings {
		keys[i] = FindingAllowKey(f)
	}
	fixed := 0
	for _, entry := range a.entries {
		if len(checkedLayers) > 0 && !checkedLayers[entry.Layer] {
			continue
		}
		stillPresent := false
		for i, f := range findings {
			if allowEntryCovers(entry, f.Layer, keys[i]) {
				stillPresent = true
				break
			}
		}
		if !stillPresent {
			fixed++
		}
	}
	return fixed
}

// FindingAllowKey computes a stable line-drift-resilient key for f, honoring explicit f.Key when present.
func FindingAllowKey(f domain.ReviewFinding) string {
	if explicit := strings.TrimSpace(f.Key); explicit != "" {
		return explicit
	}
	file := filepath.ToSlash(strings.TrimSpace(f.File))
	if file == "" {
		file = "-"
	}
	normSummary := normalizeFindingSummary(f.Summary)
	slug := slugifyRule(normSummary)
	rawKey := strings.Join([]string{
		string(f.Layer),
		file,
		normSummary,
		strings.TrimSpace(f.Evidence),
	}, "\x00")
	sum := sha256.Sum256([]byte(rawKey))
	digest := hex.EncodeToString(sum[:])[:8]
	return fmt.Sprintf("%s::%s::%s", file, slug, digest)
}

func allowEntryCovers(entry AllowEntry, layer domain.ReviewLayer, key string) bool {
	if entry.Layer != layer || key == "" {
		return false
	}
	if entry.Key == key {
		return true
	}
	for _, prefix := range []string{"cycle:", "tangle:"} {
		if !strings.HasPrefix(entry.Key, prefix) || !strings.HasPrefix(key, prefix) {
			continue
		}
		allowed := splitCommaMembers(strings.TrimPrefix(entry.Key, prefix))
		actual := splitCommaMembers(strings.TrimPrefix(key, prefix))
		if membersAreSubset(actual, allowed) {
			return true
		}
	}
	return false
}

func membersAreSubset(actual, allowed []string) bool {
	if len(actual) == 0 {
		return false
	}
	allowedSet := make(map[string]bool, len(allowed))
	for _, m := range allowed {
		allowedSet[m] = true
	}
	for _, m := range actual {
		if !allowedSet[m] {
			return false
		}
	}
	return true
}

func splitCommaMembers(raw string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(raw); i++ {
		delta, isSplit := scanCommaRune(raw[i], depth)
		depth += delta
		if !isSplit {
			continue
		}
		if item := strings.TrimSpace(raw[start:i]); item != "" {
			out = append(out, item)
		}
		start = i + 1
	}
	if item := strings.TrimSpace(raw[start:]); item != "" {
		out = append(out, item)
	}
	return out
}

func scanCommaRune(ch byte, depth int) (int, bool) {
	switch ch {
	case '<', '(', '[':
		return 1, false
	case '>', ')', ']':
		if depth > 0 {
			return -1, false
		}
		return 0, false
	case ',':
		return 0, depth == 0
	}
	return 0, false
}

func normalizeFindingSummary(summary string) string {
	s := strings.TrimSpace(summary)
	if strings.HasPrefix(s, "#") {
		if sp := strings.IndexByte(s, ' '); sp > 1 {
			if _, allDigits := parsePositiveDigits(s[1:sp]); allDigits {
				s = strings.TrimSpace(s[sp+1:])
			}
		}
	}
	return s
}

func parsePositiveDigits(raw string) (int, bool) {
	if raw == "" {
		return 0, false
	}
	val := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
		val = val*10 + int(raw[i]-'0')
	}
	return val, true
}

func slugifyRule(s string) string {
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s) && b.Len() < 36; i++ {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.TrimRight(b.String(), "-")
	if res == "" {
		return "finding"
	}
	return res
}

func sortAllowEntries(entries []AllowEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Layer != entries[j].Layer {
			return entries[i].Layer < entries[j].Layer
		}
		return entries[i].Key < entries[j].Key
	})
}
