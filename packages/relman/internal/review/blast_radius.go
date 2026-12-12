package review

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	ConfidenceAsserted         = 1
	ConfidenceCitedFileLine    = 2
	ConfidenceWalkedFailure    = 3
	ConfidenceCodeScriptFailed = 4
	ConfidenceLiveReproduced   = 5
)

// ConfidenceLabel returns the human-readable 5-step confidence ladder description.
func ConfidenceLabel(step int) string {
	switch step {
	case ConfidenceAsserted:
		return "1: Asserted"
	case ConfidenceCitedFileLine:
		return "2: Cited file:line"
	case ConfidenceWalkedFailure:
		return "3: Walked failure path"
	case ConfidenceCodeScriptFailed:
		return "4: Ran real code script that fails loud if wrong"
	case ConfidenceLiveReproduced:
		return "5: Reproduced in running app"
	default:
		return "1: Asserted"
	}
}

// BlastAssumption describes a load-bearing assumption to evaluate along the 5-step confidence ladder.
type BlastAssumption struct {
	Symbol         string `json:"symbol"`
	Assumption     string `json:"assumption"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	FailureWalk    string `json:"failureWalk,omitempty"`
	ReproCommand   string `json:"reproCommand,omitempty"`
	LiveReproduced bool   `json:"liveReproduced,omitempty"`
	LiveOutput     string `json:"liveOutput,omitempty"`
	Severity       string `json:"severity,omitempty"`
}

// BlastRadiusConfig configures Layer 4 non-grep blast radius and contract analysis.
type BlastRadiusConfig struct {
	RawDiff        string
	Diffs          []FileDiff
	RepoRoot       string
	ExcludeDirs    []string
	RepoFiles      []RepoFile
	Assumptions    []BlastAssumption
	VerifyCommand  string
	WorkDir        string
	Executor       CommandExecutor
	LiveReproduced map[string]string
}

type symbolChange struct {
	Name                   string
	Receiver               string
	Kind                   string
	File                   string
	Line                   int
	OldParamCount          int
	NewParamCount          int
	OldVariadic            bool
	NewVariadic            bool
	OldReturnCount         int
	NewReturnCount         int
	OldSignature           string
	NewSignature           string
	RemovedFields          []string
	AddedFields            []string
	AddedMethods           []string
	RemovedMethods         []string
	LoadBearingAssumption  string
	BreakingContractChange bool
}

type goFuncSig struct {
	Name        string
	Receiver    string
	Line        int
	ParamCount  int
	Variadic    bool
	ReturnCount int
	Signature   string
}

type goStructInfo struct {
	Name   string
	Line   int
	Fields []string
}

type goIfaceInfo struct {
	Name    string
	Line    int
	Methods []string
}

var (
	nonGoSigRe = regexp.MustCompile(`^(?:export\s+(?:async\s+)?)?(?:function|def)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
)

// RunBlastRadius executes Layer 4 non-grep AST/contract blast radius analysis
// and assigns each finding its step on the 5-step confidence ladder.
func RunBlastRadius(ctx context.Context, cfg BlastRadiusConfig) (domain.ReviewLayerResult, error) {
	start := time.Now()
	diffs, err := resolveFileDiffs(cfg.Diffs, cfg.RawDiff, "", nil, cfg.ExcludeDirs)
	if err != nil {
		return domain.ReviewLayerResult{}, err
	}

	repoFiles := append([]RepoFile(nil), cfg.RepoFiles...)
	if len(repoFiles) == 0 && strings.TrimSpace(cfg.RepoRoot) != "" {
		loaded, loadErr := loadRepoSnapshotFiles(cfg.RepoRoot, cfg.ExcludeDirs)
		if loadErr != nil {
			return domain.ReviewLayerResult{}, loadErr
		}
		repoFiles = loaded
	}

	changes := extractSymbolChanges(diffs, repoFiles)

	var findings []domain.ReviewFinding
	nextID := 1
	emit := func(sev, file string, line int, conf int, symbol, assumption, evidence, reproCmd, reproOut string, proven bool) {
		summary := fmt.Sprintf("[%s] %s — load-bearing assumption: %s", ConfidenceLabel(conf), symbol, assumption)
		findings = append(findings, domain.ReviewFinding{
			ID:           fmt.Sprintf("BLAST-%03d", nextID),
			Layer:        domain.LayerBlastRadius,
			Axis:         symbol,
			Severity:     sev,
			File:         file,
			Line:         line,
			Summary:      summary,
			Evidence:     strings.TrimSpace(evidence),
			ReproCommand: reproCmd,
			ReproOutput:  reproOut,
			Proven:       proven,
			Confidence:   conf,
		})
		nextID++
	}

	var verifyOutcome *ProofExecution
	if strings.TrimSpace(cfg.VerifyCommand) != "" && cfg.Executor != nil {
		res := cfg.Executor.Execute(ctx, cfg.WorkDir, cfg.VerifyCommand)
		verifyOutcome = &res
	} else if strings.TrimSpace(cfg.VerifyCommand) != "" {
		exec := &OSCommandExecutor{Timeout: 30 * time.Second}
		res := exec.Execute(ctx, cfg.WorkDir, cfg.VerifyCommand)
		verifyOutcome = &res
	}

	for _, ch := range changes {
		callSites := analyzeNonGrepImpact(ch, repoFiles)
		if len(callSites) == 0 && ch.BreakingContractChange && isExportedSymbol(ch.Name) {
			conf := ConfidenceCitedFileLine
			if ch.File == "" || ch.Line == 0 {
				conf = ConfidenceAsserted
			}
			emit("medium", ch.File, ch.Line, conf, ch.Name, ch.LoadBearingAssumption,
				fmt.Sprintf("signature changed (%s -> %s); no local repo callers inspected, external contract at risk", ch.OldSignature, ch.NewSignature),
				"", "", false)
			continue
		}

		for _, site := range callSites {
			conf := site.confidence
			reproCmd := ""
			reproOut := ""
			proven := site.walkedFailure

			if verifyOutcome != nil && verifyOutcome.Proven && site.walkedFailure {
				conf = ConfidenceCodeScriptFailed
				reproCmd = strings.TrimSpace(cfg.VerifyCommand)
				reproOut = truncateOutput(verifyOutcome.Output, 1024)
				proven = true
			}
			if liveOut, ok := cfg.LiveReproduced[ch.Name]; ok {
				conf = ConfidenceLiveReproduced
				reproOut = truncateOutput(liveOut, 1024)
				proven = true
			}

			emit(site.severity, site.file, site.line, conf, ch.Name, ch.LoadBearingAssumption, site.evidence, reproCmd, reproOut, proven)
		}
	}

	for _, assump := range cfg.Assumptions {
		conf, reproOut, proven := evaluateAssumptionLadder(ctx, cfg, assump)
		sev := normalizeSeverity(assump.Severity)
		if assump.Severity == "" {
			if conf >= ConfidenceWalkedFailure {
				sev = "high"
			} else if conf == ConfidenceCitedFileLine {
				sev = "medium"
			} else {
				sev = "low"
			}
		}
		evidence := assump.FailureWalk
		if evidence == "" {
			evidence = assump.Assumption
		}
		emit(sev, assump.File, assump.Line, conf, assump.Symbol, assump.Assumption, evidence, assump.ReproCommand, reproOut, proven)
	}

	verdict := verdictFromFindings(findings, false)
	if verdict == domain.LayerPass && len(findings) > 0 {
		verdict = domain.LayerPassNotes
	}
	summary := fmt.Sprintf("blast-radius analyzed %d symbol change(s) across %d repo file(s): %d impact finding(s)", len(changes), len(repoFiles), len(findings))
	return domain.ReviewLayerResult{
		Layer:      domain.LayerBlastRadius,
		Verdict:    verdict,
		Findings:   findings,
		Summary:    summary,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func evaluateAssumptionLadder(ctx context.Context, cfg BlastRadiusConfig, a BlastAssumption) (int, string, bool) {
	if a.LiveReproduced {
		return ConfidenceLiveReproduced, truncateOutput(a.LiveOutput, 1024), true
	}
	if strings.TrimSpace(a.ReproCommand) != "" {
		executor := cfg.Executor
		if executor == nil {
			executor = &OSCommandExecutor{Timeout: 30 * time.Second}
		}
		res := executor.Execute(ctx, cfg.WorkDir, a.ReproCommand)
		if res.Proven {
			return ConfidenceCodeScriptFailed, truncateOutput(res.Output, 1024), true
		}
	}
	if strings.TrimSpace(a.FailureWalk) != "" {
		return ConfidenceWalkedFailure, "", true
	}
	if strings.TrimSpace(a.File) != "" && a.Line > 0 {
		return ConfidenceCitedFileLine, "", false
	}
	return ConfidenceAsserted, "", false
}

func loadRepoSnapshotFiles(root string, excludeDirs []string) ([]RepoFile, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve repo root: %w", err)
	}
	wf := newWalkFilter(absRoot, excludeDirs)
	var out []RepoFile
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if path != absRoot && wf.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".go" && ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" && ext != ".py" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		out = append(out, RepoFile{
			Path:    relSlash,
			Content: string(data),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load repo files: %w", err)
	}
	return out, nil
}

func extractSymbolChanges(diffs []FileDiff, repoFiles []RepoFile) []symbolChange {
	var changes []symbolChange
	seen := make(map[string]bool)

	for _, rf := range repoFiles {
		if rf.OldContent == "" || rf.Content == "" || !strings.HasSuffix(strings.ToLower(rf.Path), ".go") {
			continue
		}
		for _, ch := range diffGoFileAST(rf.Path, rf.OldContent, rf.Content) {
			key := ch.File + ":" + ch.Kind + ":" + ch.Receiver + "." + ch.Name
			if !seen[key] {
				seen[key] = true
				changes = append(changes, ch)
			}
		}
	}

	for _, fd := range diffs {
		var found []symbolChange
		if strings.HasSuffix(strings.ToLower(fd.Path), ".go") {
			found = diffGoHunks(fd)
		} else {
			found = diffNonGoHunks(fd)
		}
		changes = appendUniqueChanges(changes, seen, found)
	}

	return changes
}

func appendUniqueChanges(dst []symbolChange, seen map[string]bool, incoming []symbolChange) []symbolChange {
	for _, ch := range incoming {
		key := ch.File + ":" + ch.Kind + ":" + ch.Receiver + "." + ch.Name
		if !seen[key] {
			seen[key] = true
			dst = append(dst, ch)
		}
	}
	return dst
}

func diffGoFileAST(path, oldSrc, newSrc string) []symbolChange {
	oldFuncs, oldStructs, oldIfaces := parseGoDecls(oldSrc)
	newFuncs, newStructs, newIfaces := parseGoDecls(newSrc)

	var changes []symbolChange

	for key, oldF := range oldFuncs {
		newF, exists := newFuncs[key]
		if !exists {
			changes = append(changes, symbolChange{
				Name:                   oldF.Name,
				Receiver:               oldF.Receiver,
				Kind:                   "removed_func",
				File:                   path,
				Line:                   oldF.Line,
				OldParamCount:          oldF.ParamCount,
				NewParamCount:          -1,
				OldReturnCount:         oldF.ReturnCount,
				NewReturnCount:         -1,
				OldSignature:           oldF.Signature,
				NewSignature:           "<removed>",
				LoadBearingAssumption:  fmt.Sprintf("callers assume symbol %s still exists", oldF.Name),
				BreakingContractChange: true,
			})
			continue
		}
		if oldF.Signature != newF.Signature {
			assumption := fmt.Sprintf("callers assume signature %s", oldF.Signature)
			if oldF.ParamCount != newF.ParamCount {
				assumption = fmt.Sprintf("callers assume %s accepts %d argument(s) (changed to %d)", newF.Name, oldF.ParamCount, newF.ParamCount)
			} else if oldF.ReturnCount != newF.ReturnCount {
				assumption = fmt.Sprintf("callers assume %s returns %d value(s) (changed to %d)", newF.Name, oldF.ReturnCount, newF.ReturnCount)
			}
			changes = append(changes, symbolChange{
				Name:                   newF.Name,
				Receiver:               newF.Receiver,
				Kind:                   "func",
				File:                   path,
				Line:                   newF.Line,
				OldParamCount:          oldF.ParamCount,
				NewParamCount:          newF.ParamCount,
				OldVariadic:            oldF.Variadic,
				NewVariadic:            newF.Variadic,
				OldReturnCount:         oldF.ReturnCount,
				NewReturnCount:         newF.ReturnCount,
				OldSignature:           oldF.Signature,
				NewSignature:           newF.Signature,
				LoadBearingAssumption:  assumption,
				BreakingContractChange: true,
			})
		}
	}

	for name, oldS := range oldStructs {
		newS, exists := newStructs[name]
		if !exists {
			continue
		}
		removed, added := diffStringSets(oldS.Fields, newS.Fields)
		if len(removed) > 0 || len(added) > 0 {
			changes = append(changes, symbolChange{
				Name:                   name,
				Kind:                   "struct",
				File:                   path,
				Line:                   newS.Line,
				RemovedFields:          removed,
				AddedFields:            added,
				OldSignature:           strings.Join(oldS.Fields, ","),
				NewSignature:           strings.Join(newS.Fields, ","),
				LoadBearingAssumption:  fmt.Sprintf("composite literals and selectors assume struct %s fields [%s]", name, strings.Join(oldS.Fields, ", ")),
				BreakingContractChange: true,
			})
		}
	}

	for name, oldI := range oldIfaces {
		newI, exists := newIfaces[name]
		if !exists {
			continue
		}
		removed, added := diffStringSets(oldI.Methods, newI.Methods)
		if len(removed) > 0 || len(added) > 0 {
			changes = append(changes, symbolChange{
				Name:                   name,
				Kind:                   "interface",
				File:                   path,
				Line:                   newI.Line,
				AddedMethods:           added,
				RemovedMethods:         removed,
				OldSignature:           strings.Join(oldI.Methods, ","),
				NewSignature:           strings.Join(newI.Methods, ","),
				LoadBearingAssumption:  fmt.Sprintf("implementations and callers assume interface %s method set [%s]", name, strings.Join(oldI.Methods, ", ")),
				BreakingContractChange: true,
			})
		}
	}

	return changes
}

func parseGoDecls(src string) (map[string]goFuncSig, map[string]goStructInfo, map[string]goIfaceInfo) {
	funcs := make(map[string]goFuncSig)
	structs := make(map[string]goStructInfo)
	ifaces := make(map[string]goIfaceInfo)

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, 0)
	if err != nil || file == nil {
		return funcs, structs, ifaces
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			recv := receiverTypeName(d.Recv)
			key := recv + "." + d.Name.Name
			pCount, variadic := countFieldList(d.Type.Params)
			rCount, _ := countFieldList(d.Type.Results)
			sig := formatGoFuncSignature(src, fset, d)
			funcs[key] = goFuncSig{
				Name:        d.Name.Name,
				Receiver:    recv,
				Line:        fset.Position(d.Pos()).Line,
				ParamCount:  pCount,
				Variadic:    variadic,
				ReturnCount: rCount,
				Signature:   sig,
			}
		case *ast.GenDecl:
			collectGoGenDecl(fset, d, structs, ifaces)
		}
	}
	return funcs, structs, ifaces
}

func collectGoGenDecl(fset *token.FileSet, d *ast.GenDecl, structs map[string]goStructInfo, ifaces map[string]goIfaceInfo) {
	for _, spec := range d.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		line := fset.Position(ts.Pos()).Line
		if st, ok := ts.Type.(*ast.StructType); ok {
			structs[ts.Name.Name] = goStructInfo{
				Name:   ts.Name.Name,
				Line:   line,
				Fields: extractFieldListNames(st.Fields),
			}
		}
		if iface, ok := ts.Type.(*ast.InterfaceType); ok {
			ifaces[ts.Name.Name] = goIfaceInfo{
				Name:    ts.Name.Name,
				Line:    line,
				Methods: extractFieldListNames(iface.Methods),
			}
		}
	}
}

func diffGoHunks(fd FileDiff) []symbolChange {
	oldFuncs := make(map[string]goFuncSig)
	newFuncs := make(map[string]goFuncSig)

	for _, dl := range fd.RemovedLines {
		if sig, ok := parseSingleGoFuncHeader(dl.Content, dl.LineNum); ok {
			oldFuncs[sig.Receiver+"."+sig.Name] = sig
		}
	}
	for _, dl := range fd.AddedLines {
		if sig, ok := parseSingleGoFuncHeader(dl.Content, dl.LineNum); ok {
			newFuncs[sig.Receiver+"."+sig.Name] = sig
		}
	}

	var changes []symbolChange
	for key, oldF := range oldFuncs {
		newF, exists := newFuncs[key]
		if !exists {
			changes = append(changes, symbolChange{
				Name:                   oldF.Name,
				Receiver:               oldF.Receiver,
				Kind:                   "removed_func",
				File:                   fd.Path,
				Line:                   oldF.Line,
				OldParamCount:          oldF.ParamCount,
				NewParamCount:          -1,
				OldReturnCount:         oldF.ReturnCount,
				NewReturnCount:         -1,
				OldSignature:           oldF.Signature,
				NewSignature:           "<removed>",
				LoadBearingAssumption:  fmt.Sprintf("callers assume symbol %s still exists", oldF.Name),
				BreakingContractChange: true,
			})
			continue
		}
		if oldF.Signature != newF.Signature {
			assumption := fmt.Sprintf("callers assume signature %s", oldF.Signature)
			if oldF.ParamCount != newF.ParamCount {
				assumption = fmt.Sprintf("callers assume %s accepts %d argument(s) (changed to %d)", newF.Name, oldF.ParamCount, newF.ParamCount)
			} else if oldF.ReturnCount != newF.ReturnCount {
				assumption = fmt.Sprintf("callers assume %s returns %d value(s) (changed to %d)", newF.Name, oldF.ReturnCount, newF.ReturnCount)
			}
			changes = append(changes, symbolChange{
				Name:                   newF.Name,
				Receiver:               newF.Receiver,
				Kind:                   "func",
				File:                   fd.Path,
				Line:                   newF.Line,
				OldParamCount:          oldF.ParamCount,
				NewParamCount:          newF.ParamCount,
				OldVariadic:            oldF.Variadic,
				NewVariadic:            newF.Variadic,
				OldReturnCount:         oldF.ReturnCount,
				NewReturnCount:         newF.ReturnCount,
				OldSignature:           oldF.Signature,
				NewSignature:           newF.Signature,
				LoadBearingAssumption:  assumption,
				BreakingContractChange: true,
			})
		}
	}
	return changes
}

func parseSingleGoFuncHeader(line string, lineNum int) (goFuncSig, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "func ") {
		return goFuncSig{}, false
	}
	snippet := trimmed
	if !strings.HasSuffix(snippet, "{") {
		snippet += " {"
	}
	snippet = "package p\n" + snippet + "\n}"
	funcs, _, _ := parseGoDecls(snippet)
	for _, f := range funcs {
		f.Line = lineNum
		return f, true
	}
	return goFuncSig{}, false
}

func diffNonGoHunks(fd FileDiff) []symbolChange {
	oldSigs := make(map[string]int)
	newSigs := make(map[string]int)
	newLines := make(map[string]int)

	for _, dl := range fd.RemovedLines {
		if m := nonGoSigRe.FindStringSubmatch(strings.TrimSpace(dl.Content)); m != nil {
			oldSigs[m[1]] = countCommaArgs(m[2])
		}
	}
	for _, dl := range fd.AddedLines {
		if m := nonGoSigRe.FindStringSubmatch(strings.TrimSpace(dl.Content)); m != nil {
			newSigs[m[1]] = countCommaArgs(m[2])
			newLines[m[1]] = dl.LineNum
		}
	}

	var changes []symbolChange
	for name, oldCount := range oldSigs {
		newCount, exists := newSigs[name]
		if !exists {
			changes = append(changes, symbolChange{
				Name:                   name,
				Kind:                   "removed_func",
				File:                   fd.Path,
				OldParamCount:          oldCount,
				NewParamCount:          -1,
				LoadBearingAssumption:  fmt.Sprintf("callers assume %s remains exported and callable", name),
				BreakingContractChange: true,
			})
			continue
		}
		if oldCount != newCount {
			changes = append(changes, symbolChange{
				Name:                   name,
				Kind:                   "func",
				File:                   fd.Path,
				Line:                   newLines[name],
				OldParamCount:          oldCount,
				NewParamCount:          newCount,
				LoadBearingAssumption:  fmt.Sprintf("callers assume %s accepts %d argument(s) (changed to %d)", name, oldCount, newCount),
				BreakingContractChange: true,
			})
		}
	}
	return changes
}

type callSiteHit struct {
	file          string
	line          int
	severity      string
	confidence    int
	walkedFailure bool
	evidence      string
}

func analyzeNonGrepImpact(ch symbolChange, repoFiles []RepoFile) []callSiteHit {
	var hits []callSiteHit
	for _, rf := range repoFiles {
		src := rf.Content
		if src == "" {
			continue
		}
		if strings.HasSuffix(strings.ToLower(rf.Path), ".go") {
			hits = append(hits, analyzeGoCallSites(ch, rf.Path, src)...)
			continue
		}
		hits = append(hits, analyzeNonGoCallSites(ch, rf.Path, src)...)
	}
	return hits
}

func analyzeGoCallSites(ch symbolChange, path, src string) []callSiteHit {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil || file == nil {
		return nil
	}

	var hits []callSiteHit
	typeMethods := collectTypeMethods(file)

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			hits = append(hits, inspectGoAssign(fset, path, ch, node)...)
		case *ast.CallExpr:
			hits = append(hits, inspectGoCall(fset, path, ch, node)...)
		case *ast.CompositeLit:
			hits = append(hits, inspectGoCompositeLit(fset, path, ch, node)...)
		case *ast.SelectorExpr:
			hits = append(hits, inspectGoSelector(fset, path, ch, node)...)
		}
		return true
	})

	hits = append(hits, checkInterfaceImplementations(path, ch, typeMethods)...)
	return hits
}

func inspectGoAssign(fset *token.FileSet, path string, ch symbolChange, node *ast.AssignStmt) []callSiteHit {
	if ch.Kind != "func" || ch.OldReturnCount == ch.NewReturnCount || ch.NewReturnCount < 0 {
		return nil
	}
	var hits []callSiteHit
	for _, rhs := range node.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || !matchesCallTarget(call, ch) || len(node.Lhs) == ch.NewReturnCount {
			continue
		}
		hits = append(hits, callSiteHit{
			file:          path,
			line:          fset.Position(node.Pos()).Line,
			severity:      "high",
			confidence:    ConfidenceWalkedFailure,
			walkedFailure: true,
			evidence: fmt.Sprintf("AST assignment expects %d return value(s) from %s, but signature now returns %d",
				len(node.Lhs), ch.Name, ch.NewReturnCount),
		})
	}
	return hits
}

func inspectGoCall(fset *token.FileSet, path string, ch symbolChange, node *ast.CallExpr) []callSiteHit {
	if (ch.Kind != "func" && ch.Kind != "removed_func") || !matchesCallTarget(node, ch) {
		return nil
	}
	line := fset.Position(node.Pos()).Line
	if ch.Kind == "removed_func" {
		return []callSiteHit{{
			file:          path,
			line:          line,
			severity:      "high",
			confidence:    ConfidenceWalkedFailure,
			walkedFailure: true,
			evidence:      fmt.Sprintf("AST call site invokes removed symbol %s", ch.Name),
		}}
	}
	argCount := len(node.Args)
	if !ch.NewVariadic && ch.OldParamCount != ch.NewParamCount && argCount != ch.NewParamCount {
		return []callSiteHit{{
			file:          path,
			line:          line,
			severity:      "high",
			confidence:    ConfidenceWalkedFailure,
			walkedFailure: true,
			evidence:      fmt.Sprintf("AST call passes %d arg(s) to %s, which now requires %d", argCount, ch.Name, ch.NewParamCount),
		}}
	}
	if ch.OldSignature != ch.NewSignature {
		return []callSiteHit{{
			file:       path,
			line:       line,
			severity:   "medium",
			confidence: ConfidenceCitedFileLine,
			evidence:   fmt.Sprintf("AST call site targets modified signature %s -> %s", ch.OldSignature, ch.NewSignature),
		}}
	}
	return nil
}

func inspectGoCompositeLit(fset *token.FileSet, path string, ch symbolChange, node *ast.CompositeLit) []callSiteHit {
	if ch.Kind != "struct" || typeExprName(node.Type) != ch.Name || len(node.Elts) == 0 {
		return nil
	}
	line := fset.Position(node.Pos()).Line
	if _, keyed := node.Elts[0].(*ast.KeyValueExpr); !keyed {
		return []callSiteHit{{
			file:          path,
			line:          line,
			severity:      "high",
			confidence:    ConfidenceWalkedFailure,
			walkedFailure: true,
			evidence:      fmt.Sprintf("unkeyed positional struct literal %s{} breaks on field layout change", ch.Name),
		}}
	}
	usedFields := collectCompositeLiteralKeys(node.Elts)
	var hits []callSiteHit
	for _, rf := range ch.RemovedFields {
		if usedFields[rf] {
			hits = append(hits, callSiteHit{
				file:          path,
				line:          line,
				severity:      "high",
				confidence:    ConfidenceWalkedFailure,
				walkedFailure: true,
				evidence:      fmt.Sprintf("composite literal references removed field %s.%s", ch.Name, rf),
			})
		}
	}
	return hits
}

func collectCompositeLiteralKeys(elts []ast.Expr) map[string]bool {
	used := make(map[string]bool)
	for _, elt := range elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if ident, ok := kv.Key.(*ast.Ident); ok {
			used[ident.Name] = true
		}
	}
	return used
}

func inspectGoSelector(fset *token.FileSet, path string, ch symbolChange, node *ast.SelectorExpr) []callSiteHit {
	if ch.Kind != "struct" {
		return nil
	}
	var hits []callSiteHit
	for _, rf := range ch.RemovedFields {
		if node.Sel.Name == rf {
			hits = append(hits, callSiteHit{
				file:          path,
				line:          fset.Position(node.Pos()).Line,
				severity:      "high",
				confidence:    ConfidenceWalkedFailure,
				walkedFailure: true,
				evidence:      fmt.Sprintf("selector accesses removed field %s.%s", ch.Name, rf),
			})
		}
	}
	return hits
}

func checkInterfaceImplementations(path string, ch symbolChange, typeMethods map[string]map[string]bool) []callSiteHit {
	if ch.Kind != "interface" || len(ch.AddedMethods) == 0 {
		return nil
	}
	oldSet := make(map[string]bool)
	for _, m := range strings.Split(ch.OldSignature, ",") {
		if t := strings.TrimSpace(m); t != "" {
			oldSet[t] = true
		}
	}
	if len(oldSet) == 0 {
		return nil
	}
	var hits []callSiteHit
	for typeName, methods := range typeMethods {
		if !implementsAll(methods, oldSet) {
			continue
		}
		for _, added := range ch.AddedMethods {
			if methods[added] {
				continue
			}
			hits = append(hits, callSiteHit{
				file:          path,
				line:          1,
				severity:      "high",
				confidence:    ConfidenceWalkedFailure,
				walkedFailure: true,
				evidence:      fmt.Sprintf("type %s implements prior %s methods but lacks newly required method %s", typeName, ch.Name, added),
			})
		}
	}
	return hits
}

func analyzeNonGoCallSites(ch symbolChange, path, src string) []callSiteHit {
	if ch.Kind != "func" && ch.Kind != "removed_func" {
		return nil
	}
	pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(ch.Name) + `\s*\(([^)]*)\)`)
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var hits []callSiteHit

	for idx, raw := range lines {
		codeOnly := stripStringsAndComments(raw)
		trimmed := strings.TrimSpace(codeOnly)
		if strings.HasPrefix(trimmed, "function ") || strings.HasPrefix(trimmed, "export function ") || strings.HasPrefix(trimmed, "def ") {
			continue
		}
		m := pattern.FindStringSubmatch(codeOnly)
		if m == nil {
			continue
		}
		lineNum := idx + 1
		if ch.Kind == "removed_func" {
			hits = append(hits, callSiteHit{
				file:          path,
				line:          lineNum,
				severity:      "high",
				confidence:    ConfidenceWalkedFailure,
				walkedFailure: true,
				evidence:      fmt.Sprintf("call site invokes removed symbol %s", ch.Name),
			})
			continue
		}
		argCount := countCommaArgs(m[1])
		if ch.OldParamCount != ch.NewParamCount && argCount != ch.NewParamCount {
			hits = append(hits, callSiteHit{
				file:          path,
				line:          lineNum,
				severity:      "high",
				confidence:    ConfidenceWalkedFailure,
				walkedFailure: true,
				evidence:      fmt.Sprintf("call passes %d arg(s) to %s, expected %d", argCount, ch.Name, ch.NewParamCount),
			})
		}
	}
	return hits
}

func collectTypeMethods(file *ast.File) map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil {
			continue
		}
		recv := receiverTypeName(fn.Recv)
		if recv == "" {
			continue
		}
		if out[recv] == nil {
			out[recv] = make(map[string]bool)
		}
		out[recv][fn.Name.Name] = true
	}
	return out
}

func implementsAll(have, need map[string]bool) bool {
	for m := range need {
		if !have[m] {
			return false
		}
	}
	return true
}

func receiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return typeExprName(recv.List[0].Type)
}

func typeExprName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return typeExprName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	default:
		return ""
	}
}

func callTargetName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	default:
		return ""
	}
}

func matchesCallTarget(call *ast.CallExpr, ch symbolChange) bool {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		if ch.Receiver != "" {
			return false
		}
		return fn.Name == ch.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name == ch.Name
	default:
		return false
	}
}

func countFieldList(fl *ast.FieldList) (int, bool) {
	if fl == nil {
		return 0, false
	}
	count := 0
	variadic := false
	for _, f := range fl.List {
		if _, isEllipsis := f.Type.(*ast.Ellipsis); isEllipsis {
			variadic = true
		}
		if len(f.Names) == 0 {
			count++
		} else {
			count += len(f.Names)
		}
	}
	return count, variadic
}

func extractFieldListNames(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

func formatGoFuncSignature(src string, fset *token.FileSet, fn *ast.FuncDecl) string {
	start := fset.Position(fn.Type.Pos()).Offset
	end := fset.Position(fn.Type.End()).Offset
	if start >= 0 && end <= len(src) && start < end {
		return fn.Name.Name + strings.TrimPrefix(src[start:end], "func")
	}
	return fn.Name.Name
}

func diffStringSets(oldItems, newItems []string) (removed, added []string) {
	oldSet := make(map[string]bool, len(oldItems))
	newSet := make(map[string]bool, len(newItems))
	for _, item := range oldItems {
		oldSet[item] = true
	}
	for _, item := range newItems {
		newSet[item] = true
	}
	for _, item := range oldItems {
		if !newSet[item] {
			removed = append(removed, item)
		}
	}
	for _, item := range newItems {
		if !oldSet[item] {
			added = append(added, item)
		}
	}
	return removed, added
}

func countCommaArgs(argText string) int {
	trimmed := strings.TrimSpace(argText)
	if trimmed == "" {
		return 0
	}
	return len(strings.Split(trimmed, ","))
}

func isExportedSymbol(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		return unicode.IsUpper(r)
	}
	return false
}
