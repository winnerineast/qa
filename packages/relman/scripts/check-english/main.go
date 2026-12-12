package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type Violation struct {
	File string
	Line int
	Col  int
	Rune rune
}

func (v Violation) String() string {
	return fmt.Sprintf("%s:%d:%d: disallowed non-English rune %U", v.File, v.Line, v.Col, v.Rune)
}

var skippedDirs = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	".cursor":       true,
	".worktrees":    true,
	"bin":           true,
	".relman":       true,
	"vendor":        true,
	"node_modules":  true,
	"third_party":   true,
	"workspaces":    true,
	".venv":         true,
	".venv-tools":   true,
	"venv":          true,
	"__pycache__":   true,
	".tox":          true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".ruff_cache":   true,
	"dist":          true,
	"target":        true,
	".next":         true,
	".nuxt":         true,
}

func shouldSkipDir(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return skippedDirs[lower] || strings.HasPrefix(lower, ".venv") || strings.HasSuffix(lower, ".egg-info")
}

func isDisallowedCJK(r rune) bool {
	switch {
	case r >= 0x4E00 && r <= 0x9FFF:
		return true
	case r >= 0x3400 && r <= 0x4DBF:
		return true
	case r >= 0xF900 && r <= 0xFAFF:
		return true
	case r >= 0x3000 && r <= 0x303F:
		return true
	case r >= 0xFF00 && r <= 0xFFEF:
		return true
	case r >= 0x2E80 && r <= 0x2EFF:
		return true
	case r >= 0x20000 && r <= 0x2A6DF:
		return true
	default:
		return false
	}
}

func scanBytes(relPath string, data []byte) []Violation {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil
	}
	var violations []Violation
	line := 1
	col := 1
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		if r == '\n' {
			line++
			col = 1
			continue
		}
		if isDisallowedCJK(r) {
			violations = append(violations, Violation{
				File: relPath,
				Line: line,
				Col:  col,
				Rune: r,
			})
		}
		col++
	}
	return violations
}

func scanRoot(root string) ([]Violation, error) {
	var all []Violation
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && shouldSkipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "./") {
			rel = strings.TrimPrefix(rel, "./")
		}
		all = append(all, scanBytes(rel, data)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}

func main() {
	root := flag.String("root", ".", "root directory to scan for disallowed non-English characters")
	flag.Parse()

	violations, err := scanRoot(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-english error: %v\n", err)
		os.Exit(2)
	}
	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, v.String())
		}
		fmt.Fprintf(os.Stderr, "FAIL: found %d disallowed non-English character(s)\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("PASS: all scanned repository files contain zero disallowed CJK characters")
}
