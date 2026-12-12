package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	readmeMCPToolRe = regexp.MustCompile("`(relman_[a-z0-9_]+)`")
	readmeCLICmdRe  = regexp.MustCompile("`relman ([a-z][a-z0-9-]*)\\b[^`]*`")
	readmePluginRe  = regexp.MustCompile(`\]\((plugins/[^)#\s]+)\)`)
)

func main() {
	root := flag.String("root", ".", "repository root directory")
	flag.Parse()

	violations, err := checkDocSync(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-doc-sync error: %v\n", err)
		os.Exit(2)
	}
	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, "DOC SYNC VIOLATION:", v)
		}
		fmt.Fprintf(os.Stderr, "FAIL: found %d doc-sync mismatch(es)\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("PASS: registry symbols, plugin manifests, and documentation are in sync")
}

func checkDocSync(root string) ([]string, error) {
	readmeBytes, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		return nil, fmt.Errorf("read README.md: %w", err)
	}
	readmeText := string(readmeBytes)

	var designText string
	if designBytes, dErr := os.ReadFile(filepath.Join(root, "design.md")); dErr == nil {
		designText = string(designBytes)
	}

	mcpTools, err := extractRegisteredMCPTools(filepath.Join(root, "internal", "mcp"))
	if err != nil {
		return nil, err
	}
	cliCmds, fullUsageText, err := extractCLICommands(filepath.Join(root, "cmd", "relman", "main.go"))
	if err != nil {
		return nil, err
	}
	layers, err := extractTypedStringConstants(filepath.Join(root, "internal", "domain"), "ReviewLayer")
	if err != nil {
		return nil, err
	}
	probes, err := extractTypedStringConstants(filepath.Join(root, "internal", "validate"), "HTTPProbeKind")
	if err != nil {
		return nil, err
	}

	var violations []string
	violations = append(violations, verifyMCPDocSync(mcpTools, readmeText)...)
	violations = append(violations, verifyCLIDocSync(cliCmds, fullUsageText, readmeText)...)
	violations = append(violations, verifyLayerAndProbeSync(layers, probes, readmeText, designText)...)
	violations = append(violations, verifyPluginAssetsAndLinks(root, readmeText)...)
	return violations, nil
}

func extractRegisteredMCPTools(mcpDir string) (map[string]bool, error) {
	entries, err := os.ReadDir(mcpDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", mcpDir, err)
	}
	tools := make(map[string]bool)
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, filepath.Join(mcpDir, name), nil, 0)
		if parseErr != nil {
			return nil, fmt.Errorf("parse %s: %w", name, parseErr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || key.Name != "Name" {
				return true
			}
			lit, ok := kv.Value.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, uErr := strconv.Unquote(lit.Value)
			if uErr == nil && strings.HasPrefix(val, "relman_") {
				tools[val] = true
			}
			return true
		})
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("no MCP tool definitions found in %s", mcpDir)
	}
	return tools, nil
}

func extractCLICommands(mainGoPath string) (map[string]bool, string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, mainGoPath, nil, 0)
	if err != nil {
		return nil, "", fmt.Errorf("parse %s: %w", mainGoPath, err)
	}
	cmds := make(map[string]bool)
	var fullUsage strings.Builder

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil || fn.Body == nil {
			continue
		}
		if fn.Name.Name == "run" {
			collectCLIRunCases(fn.Body, cmds)
		} else if fn.Name.Name == "printFullUsage" {
			collectStringLiterals(fn.Body, &fullUsage)
		}
	}
	if len(cmds) == 0 {
		return nil, "", fmt.Errorf("no top-level CLI subcommands found in %s", mainGoPath)
	}
	return cmds, fullUsage.String(), nil
}

func collectCLIRunCases(body *ast.BlockStmt, cmds map[string]bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		for _, stmt := range sw.Body.List {
			cc, ok := stmt.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, expr := range cc.List {
				lit, ok := expr.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err == nil && val != "" && !strings.HasPrefix(val, "-") {
					cmds[val] = true
				}
			}
		}
		return false
	})
}

func collectStringLiterals(body *ast.BlockStmt, out *strings.Builder) {
	ast.Inspect(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if val, err := strconv.Unquote(lit.Value); err == nil {
			out.WriteString(val)
			out.WriteByte('\n')
		}
		return true
	})
}

func extractTypedStringConstants(dir, typeName string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var out []string
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if parseErr != nil {
			return nil, fmt.Errorf("parse %s: %w", name, parseErr)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			out = append(out, collectConstValuesOfType(gen, typeName)...)
		}
	}
	sort.Strings(out)
	return out, nil
}

func collectConstValuesOfType(gen *ast.GenDecl, wantType string) []string {
	var out []string
	for _, spec := range gen.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		ident, ok := vs.Type.(*ast.Ident)
		if !ok || ident.Name != wantType {
			continue
		}
		for _, v := range vs.Values {
			lit, ok := v.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			if val, err := strconv.Unquote(lit.Value); err == nil && val != "" {
				out = append(out, val)
			}
		}
	}
	return out
}

func verifyMCPDocSync(tools map[string]bool, readme string) []string {
	var out []string
	for _, tool := range sortedMapKeys(tools) {
		if !strings.Contains(readme, tool) {
			out = append(out, fmt.Sprintf("registered MCP tool %q is missing from README.md", tool))
		}
	}
	for _, m := range readmeMCPToolRe.FindAllStringSubmatch(readme, -1) {
		if !tools[m[1]] {
			out = append(out, fmt.Sprintf("README.md references unknown MCP tool %q", m[1]))
		}
	}
	return out
}

func verifyCLIDocSync(cmds map[string]bool, fullUsage, readme string) []string {
	var out []string
	for _, cmd := range sortedMapKeys(cmds) {
		if !hasWordToken(readme, cmd) {
			out = append(out, fmt.Sprintf("registered CLI subcommand %q is missing from README.md", cmd))
		}
		if fullUsage != "" && !hasWordToken(fullUsage, cmd) {
			out = append(out, fmt.Sprintf("registered CLI subcommand %q is missing from printFullUsage in cmd/relman/main.go", cmd))
		}
	}
	for _, m := range readmeCLICmdRe.FindAllStringSubmatch(readme, -1) {
		if !cmds[m[1]] {
			out = append(out, fmt.Sprintf("README.md references unknown CLI subcommand `relman %s`", m[1]))
		}
	}
	return out
}

func verifyLayerAndProbeSync(layers, probes []string, readme, design string) []string {
	var out []string
	for _, layer := range layers {
		if !strings.Contains(readme, layer) {
			out = append(out, fmt.Sprintf("registered ReviewLayer %q is missing from README.md", layer))
		}
		if design != "" && !strings.Contains(design, layer) {
			out = append(out, fmt.Sprintf("registered ReviewLayer %q is missing from design.md", layer))
		}
	}
	for _, probe := range probes {
		if !strings.Contains(readme, probe) {
			out = append(out, fmt.Sprintf("registered HTTPProbeKind %q is missing from README.md", probe))
		}
	}
	return out
}

func verifyPluginAssetsAndLinks(root, readme string) []string {
	var out []string

	agyManifestPath := filepath.Join(root, "plugins", "antigravity", "plugin.json")
	if raw, err := os.ReadFile(agyManifestPath); err == nil {
		var mf struct {
			Logo string `json:"logo"`
		}
		if json.Unmarshal(raw, &mf) == nil && strings.TrimSpace(mf.Logo) != "" {
			assetPath := filepath.Join(root, "plugins", "antigravity", filepath.FromSlash(mf.Logo))
			if _, statErr := os.Stat(assetPath); statErr != nil {
				out = append(out, fmt.Sprintf("plugins/antigravity/plugin.json references missing logo %q", mf.Logo))
			}
		}
	}

	agySkills := listSkillDirs(filepath.Join(root, "plugins", "antigravity", "skills"))
	claudeSkills := listSkillDirs(filepath.Join(root, "plugins", "claude-code", "skills"))
	if len(agySkills) > 0 && len(claudeSkills) > 0 && !equalStringSlices(agySkills, claudeSkills) {
		out = append(out, fmt.Sprintf("plugin skill parity mismatch: antigravity=%v vs claude-code=%v", agySkills, claudeSkills))
	}

	for _, m := range readmePluginRe.FindAllStringSubmatch(readme, -1) {
		target := filepath.Join(root, filepath.FromSlash(m[1]))
		if _, err := os.Stat(target); err != nil {
			out = append(out, fmt.Sprintf("README.md links missing plugin path %q", m[1]))
		}
	}
	return out
}

func listSkillDirs(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() {
			out = append(out, entry.Name())
		}
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hasWordToken(text, word string) bool {
	if word == "" || len(text) < len(word) {
		return false
	}
	offset := 0
	for offset <= len(text)-len(word) {
		rel := strings.Index(text[offset:], word)
		if rel < 0 {
			return false
		}
		pos := offset + rel
		end := pos + len(word)
		beforeOK := pos == 0 || !isDocWordByte(text[pos-1])
		afterOK := end == len(text) || !isDocWordByte(text[end])
		if beforeOK && afterOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func isDocWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}
