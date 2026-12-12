package formalreview

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// This file implements the candidate ranking step of a formal review run
// (design section 9.4). It is deterministic code reading: it parses Go source
// with go/ast, reads git history, and scores each function. It does not call an
// LLM and does not decide anything. A human still approves the final list in
// step 1 (choose).
//
// Score (0 to 100) is the sum of five parts, each capped:
//   - decision shape: number of branches, plus a bool, string, or state-like result
//   - stakes: distinct permission, money, deletion, or release words in the code
//   - ordering or concurrency: goroutines, channels, sync, atomic, time, order words
//   - history: commits to the file whose subject says fix, bug, regress, or revert
//   - churn: total commits that touched the file
//
// Pure I/O, logging, rendering, and network code is excluded, by name prefix or
// because most of its calls go to I/O packages. The git terms are file-level
// proxies. Function-level blame is not used.

// RankOptions configures RankCandidates.
type RankOptions struct {
	RepoDir string
	// Limit is the maximum number of candidates returned. Values <= 0 mean 10.
	Limit int
}

// defaultRankLimit is used when RankOptions.Limit is not set.
const defaultRankLimit = 10

// rankSkipDirs are directory names never scanned.
var rankSkipDirs = map[string]bool{
	".git":         true,
	"vendor":       true,
	"node_modules": true,
	"third_party":  true,
	"testdata":     true,
	"workspaces":   true,
}

// stakeWords are whole words (after splitting identifiers) that mark code
// guarding permissions, money, deletion, release, or irreversible state.
var stakeWords = map[string]bool{
	"auth": true, "authz": true, "permission": true, "allow": true, "deny": true,
	"delete": true, "remove": true, "transfer": true, "pay": true, "payment": true,
	"charge": true, "refund": true, "approve": true, "approval": true, "admin": true,
	"role": true, "owner": true, "lock": true, "release": true, "expire": true,
	"expiry": true, "revoke": true, "token": true, "scope": true, "grant": true,
	"policy": true, "gate": true, "verdict": true,
}

// orderWords are identifier words that suggest the result depends on ordering,
// timing, or races.
var orderWords = map[string]bool{
	"order": true, "sort": true, "sequence": true, "race": true, "timeout": true,
}

// excludedNamePrefixes are the first words of function names that mark
// rendering, logging, I/O, or serialization code.
var excludedNamePrefixes = map[string]bool{
	"render": true, "print": true, "log": true, "write": true, "fetch": true,
	"send": true, "dial": true, "serve": true, "listen": true, "format": true,
	"string": true, "error": true, "marshal": true, "unmarshal": true,
	"encode": true, "decode": true, "dump": true, "emit": true,
}

// ioPackages are selector qualifiers whose calls count as I/O.
var ioPackages = map[string]bool{
	"log": true, "http": true, "net": true, "os": true, "io": true,
	"ioutil": true, "exec": true, "template": true, "bufio": true,
}

// fixSubjectPattern matches commit subjects that look like defect fixes.
var fixSubjectPattern = regexp.MustCompile(`(?i)\b(fix|fixes|fixed|bug|regress|regression|hotfix|revert)\b`)

// rankFuncFeatures holds what the scorer needs about one function.
type rankFuncFeatures struct {
	file        string // slash-separated, relative to the repo root
	name        string // function name, with receiver type when present
	line        int
	branches    int
	calls       int
	ioCalls     int
	stateResult bool
	stakeHits   map[string]bool
	concHits    map[string]bool
	exclude     string // non-empty when the function is excluded
}

// gitFileHistory summarizes commits per file.
type gitFileHistory struct {
	commits map[string]int
	fixes   map[string]int
}

// RankCandidates scores the Go functions under opts.RepoDir and returns the
// highest-scoring ones, numbered from 1 in rank order.
func RankCandidates(ctx context.Context, opts RankOptions) ([]Candidate, error) {
	root := opts.RepoDir
	if root == "" {
		root = "."
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultRankLimit
	}

	features, err := collectRankFeatures(root)
	if err != nil {
		return nil, err
	}
	history, hasGit := readGitFileHistory(ctx, root)

	type scored struct {
		cand Candidate
		file string
		name string
	}
	var rows []scored
	for _, f := range features {
		if f.exclude != "" {
			continue
		}
		score, reason := scoreRankFeatures(f, history, hasGit)
		rows = append(rows, scored{
			cand: Candidate{
				Score:  score,
				Reason: reason,
				Name:   fmt.Sprintf("%s:%s", f.file, f.name),
			},
			file: f.file,
			name: f.name,
		})
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].cand.Score != rows[j].cand.Score {
			return rows[i].cand.Score > rows[j].cand.Score
		}
		if rows[i].file != rows[j].file {
			return rows[i].file < rows[j].file
		}
		return rows[i].name < rows[j].name
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}

	out := make([]Candidate, 0, len(rows))
	for i, r := range rows {
		c := r.cand
		c.Number = i + 1
		out = append(out, c)
	}
	return out, nil
}

// collectRankFeatures parses every non-test, non-generated Go file under root.
func collectRankFeatures(root string) ([]rankFuncFeatures, error) {
	var out []rankFuncFeatures
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && (rankSkipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".venv") ||
				(strings.HasPrefix(d.Name(), ".") && d.Name() != ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		if isGeneratedGo(src) {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		fset := token.NewFileSet()
		file, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			feat := extractRankFeatures(fset, slashRel, fd)
			out = append(out, feat)
		}
		return nil
	})
	return out, err
}

// extractRankFeatures walks one function body and records its features.
func extractRankFeatures(fset *token.FileSet, file string, fd *ast.FuncDecl) rankFuncFeatures {
	name := fd.Name.Name
	if recv := receiverBaseName(fd); recv != "" {
		name = recv + "." + name
	}
	f := rankFuncFeatures{
		file:      file,
		name:      name,
		line:      fset.Position(fd.Pos()).Line,
		stakeHits: map[string]bool{},
		concHits:  map[string]bool{},
	}
	f.stateResult = resultLooksLikeState(fd.Type.Results)

	addWords := func(ident string) {
		for _, w := range splitIdentWords(ident) {
			if stakeWords[w] {
				f.stakeHits[w] = true
			}
			if orderWords[w] {
				f.concHits["order:"+w] = true
			}
		}
	}
	addWords(fd.Name.Name)

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IfStmt:
			f.branches++
		case *ast.CaseClause, *ast.CommClause:
			f.branches++
		case *ast.CallExpr:
			f.calls++
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && isIOCall(sel) {
				f.ioCalls++
			}
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok {
				switch id.Name {
				case "sync":
					f.concHits["sync"] = true
				case "atomic":
					f.concHits["atomic"] = true
				case "time":
					switch node.Sel.Name {
					case "Now", "Since", "After", "Sleep", "Tick", "NewTimer":
						f.concHits["time"] = true
					}
				}
			}
		case *ast.GoStmt:
			f.concHits["goroutine"] = true
		case *ast.SelectStmt:
			f.concHits["select"] = true
		case *ast.SendStmt, *ast.ChanType:
			f.concHits["channel"] = true
		case *ast.Ident:
			addWords(node.Name)
		}
		return true
	})

	f.exclude = excludeReason(f, fd.Name.Name)
	return f
}

// excludeReason explains why a function is not a candidate, or returns "".
func excludeReason(f rankFuncFeatures, bareName string) string {
	words := splitIdentWords(bareName)
	if len(words) > 0 && excludedNamePrefixes[words[0]] {
		return "rendering, logging, I/O, or serialization by name"
	}
	if f.calls > 0 && f.ioCalls*2 >= f.calls {
		return "most calls are I/O"
	}
	if f.branches < 2 {
		return "no decision branches"
	}
	return ""
}

// scoreRankFeatures turns features and git history into a capped score and a
// human-readable reason.
func scoreRankFeatures(f rankFuncFeatures, hist gitFileHistory, hasGit bool) (int, string) {
	var parts []string
	score := 0

	shape := min(f.branches, 8) * 4
	if f.stateResult {
		shape += 10
		parts = append(parts, "state result")
	}
	score += shape
	parts = append(parts, fmt.Sprintf("%d branches", f.branches))

	stakes := sortedKeys(f.stakeHits)
	if len(stakes) > 0 {
		score += min(len(stakes), 4) * 6
		parts = append(parts, "stakes: "+strings.Join(stakes, ", "))
	}

	conc := sortedKeys(f.concHits)
	if len(conc) > 0 {
		score += min(len(conc), 3) * 5
		parts = append(parts, "ordering/concurrency: "+strings.Join(conc, ", "))
	}

	if hasGit {
		fixes := hist.fixes[f.file]
		if fixes > 0 {
			score += min(fixes, 5) * 4
			parts = append(parts, fmt.Sprintf("history: %d fix commits to file", fixes))
		}
		commits := hist.commits[f.file]
		if commits > 0 {
			score += min(commits, 10) * 2
			parts = append(parts, fmt.Sprintf("churn: %d commits to file", commits))
		}
	} else {
		parts = append(parts, "no git history")
	}

	if score > 100 {
		score = 100
	}
	return score, fmt.Sprintf("line %d; %s", f.line, strings.Join(parts, "; "))
}

// readGitFileHistory counts commits and fix commits per file. It reports false
// when git is unavailable or root is not a repository.
func readGitFileHistory(ctx context.Context, root string) (gitFileHistory, bool) {
	hist := gitFileHistory{commits: map[string]int{}, fixes: map[string]int{}}
	if _, err := exec.LookPath("git"); err != nil {
		return hist, false
	}
	cmd := exec.CommandContext(ctx, "git", "-C", root, "log", "--no-merges", "--name-only", "--format=%x1e%s")
	out, err := cmd.Output()
	if err != nil {
		return hist, false
	}
	for _, chunk := range bytes.Split(out, []byte{0x1e}) {
		lines := strings.Split(strings.ReplaceAll(string(chunk), "\r\n", "\n"), "\n")
		if len(lines) == 0 {
			continue
		}
		subject := strings.TrimSpace(lines[0])
		isFix := fixSubjectPattern.MatchString(subject)
		seen := map[string]bool{}
		for _, line := range lines[1:] {
			file := strings.TrimSpace(line)
			if file == "" || seen[file] {
				continue
			}
			seen[file] = true
			hist.commits[file]++
			if isFix {
				hist.fixes[file]++
			}
		}
	}
	return hist, true
}

// receiverBaseName returns the receiver type name of a method, or "".
func receiverBaseName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// resultLooksLikeState reports whether the first result is a bool, a string, or
// a type whose name suggests a decision state.
func resultLooksLikeState(results *ast.FieldList) bool {
	if results == nil || len(results.List) == 0 {
		return false
	}
	name := typeIdentName(results.List[0].Type)
	if name == "bool" || name == "string" {
		return true
	}
	for _, w := range splitIdentWords(name) {
		switch w {
		case "decision", "verdict", "state", "status", "action", "mode":
			return true
		}
	}
	return false
}

// typeIdentName returns the identifier of a simple or qualified type.
func typeIdentName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.StarExpr:
		return typeIdentName(t.X)
	}
	return ""
}

// isIOCall reports whether a selector call goes to an I/O package.
func isIOCall(sel *ast.SelectorExpr) bool {
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if id.Name == "fmt" {
		return strings.HasPrefix(sel.Sel.Name, "Print") || strings.HasPrefix(sel.Sel.Name, "Fprint")
	}
	return ioPackages[id.Name]
}

// splitIdentWords splits an identifier into lower-case words at underscores,
// non-letters, and camel-case boundaries.
func splitIdentWords(s string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && i > 0 && len(cur) > 0 && unicode.IsLower(runes[i-1]) {
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// isGeneratedGo reports whether the file header marks it as generated.
func isGeneratedGo(src []byte) bool {
	head := src
	if len(head) > 512 {
		head = head[:512]
	}
	return bytes.Contains(head, []byte("Code generated")) && bytes.Contains(head, []byte("DO NOT EDIT"))
}

// sortedKeys returns the keys of a set in sorted order.
func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
