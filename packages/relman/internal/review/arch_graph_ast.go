package review

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"sort"
	"strings"
)

func countTextLines(src string) int {
	if src == "" {
		return 0
	}
	trimmed := strings.TrimRight(src, "\n")
	if trimmed == "" {
		return 1
	}
	return strings.Count(trimmed, "\n") + 1
}

func classifyFieldType(expr ast.Expr) (typeName string, empty, scalar, isRef bool) {
	switch t := expr.(type) {
	case *ast.StructType:
		if t.Fields == nil || len(t.Fields.List) == 0 {
			return "struct{}", true, false, false
		}
		return "struct", false, false, false
	case *ast.StarExpr, *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType:
		_, isFixedArray := isSliceOrFixedArray(expr)
		if isFixedArray {
			return "array", false, false, false
		}
		return "ref", false, false, true
	case *ast.Ident:
		return t.Name, false, isScalarIdent(t.Name), false
	case *ast.SelectorExpr:
		if pkg, ok := t.X.(*ast.Ident); ok && pkg.Name == "time" && t.Sel.Name == "Duration" {
			return "time.Duration", false, true, false
		}
		return t.Sel.Name, false, false, false
	}
	return "", false, false, false
}

func isSliceOrFixedArray(expr ast.Expr) (isSlice, isFixed bool) {
	arr, ok := expr.(*ast.ArrayType)
	if !ok {
		return false, false
	}
	if arr.Len == nil {
		return true, false
	}
	return false, true
}

func isScalarIdent(name string) bool {
	switch name {
	case "bool", "string", "byte", "rune", "uintptr",
		"int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64",
		"float32", "float64", "complex64", "complex128":
		return true
	}
	return false
}

func isConventionalInterfaceMethod(fd *ast.FuncDecl) bool {
	name := fd.Name.Name
	switch name {
	case "Error", "String", "GoString", "Len":
		return lenParams(fd) == 0 && lenResults(fd) == 1
	case "Less":
		return lenParams(fd) == 2 && lenResults(fd) == 1
	case "Swap":
		return lenParams(fd) == 2 && lenResults(fd) == 0
	}
	return false
}

func lenParams(fd *ast.FuncDecl) int {
	if fd.Type.Params == nil {
		return 0
	}
	total := 0
	for _, f := range fd.Type.Params.List {
		if len(f.Names) == 0 {
			total++
		} else {
			total += len(f.Names)
		}
	}
	return total
}

func lenResults(fd *ast.FuncDecl) int {
	if fd.Type.Results == nil {
		return 0
	}
	return len(fd.Type.Results.List)
}

func (g *archGraph) resolveTypeExpr(f archFile, expr ast.Expr) int {
	switch t := expr.(type) {
	case *ast.Ident:
		if tid, ok := g.typeByPkgName[f.pkgDir+"::"+t.Name]; ok {
			return tid
		}
	case *ast.StarExpr:
		return g.resolveTypeExpr(f, t.X)
	case *ast.SelectorExpr:
		return g.resolveQualifiedSymbol(f, t, g.typeByPkgName)
	}
	return -1
}

func (g *archGraph) resolveQualifiedSymbol(f archFile, sel *ast.SelectorExpr, table map[string]int) int {
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok {
		return -1
	}
	pkgDir := g.resolveImportPkgDir(f, pkgID.Name)
	if pkgDir == "" {
		return -1
	}
	if id, exists := table[pkgDir+"::"+sel.Sel.Name]; exists {
		return id
	}
	return -1
}

func (g *archGraph) inferExprType(f archFile, expr ast.Expr, env map[string]int) int {
	if tid := g.inferNewStructExpr(f, expr); tid >= 0 {
		return tid
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return -1
	}
	fid := g.resolveAnyCall(f, call.Fun, env)
	if fid < 0 {
		return -1
	}
	fn := g.funcs[fid]
	if fn.decl.Type.Results == nil || len(fn.decl.Type.Results.List) == 0 {
		return -1
	}
	targetFile := f
	for _, af := range g.files {
		if af.relPath == fn.file {
			targetFile = af
			break
		}
	}
	return g.resolveTypeExpr(targetFile, fn.decl.Type.Results.List[0].Type)
}

func (g *archGraph) inferNewStructExpr(f archFile, expr ast.Expr) int {
	switch e := expr.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return g.inferNewStructExpr(f, e.X)
		}
	case *ast.CompositeLit:
		return g.resolveTypeExpr(f, e.Type)
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "new" && len(e.Args) == 1 {
			return g.resolveTypeExpr(f, e.Args[0])
		}
	}
	return -1
}

func (g *archGraph) lookupVarType(f archFile, name string, env map[string]int) (int, bool) {
	if env != nil {
		if tid, ok := env[name]; ok {
			return tid, true
		}
	}
	if tid, ok := g.pkgVars[f.pkgDir+"::"+name]; ok {
		return tid, true
	}
	return -1, false
}

func (g *archGraph) resolveImportPkgDir(f archFile, alias string) string {
	impPath, ok := f.importMap[alias]
	if !ok {
		return ""
	}
	if _, hasFiles := g.pkgFiles[impPath]; hasFiles {
		return impPath
	}
	best := ""
	for pkgDir := range g.pkgFiles {
		if pkgDir == "." {
			continue
		}
		if strings.HasSuffix(impPath, "/"+pkgDir) || impPath == pkgDir {
			if len(pkgDir) > len(best) {
				best = pkgDir
			}
		}
	}
	if best != "" {
		return best
	}
	base := path.Base(impPath)
	for pkgDir := range g.pkgFiles {
		if path.Base(pkgDir) == base {
			return pkgDir
		}
	}
	return ""
}

func extractCalleeKey(pkgDir string, fun ast.Expr) string {
	switch e := fun.(type) {
	case *ast.Ident:
		return pkgDir + "::" + e.Name
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok {
			return pkgDir + "::" + pkg.Name + "." + e.Sel.Name
		}
	}
	return ""
}

func (g *archGraph) resolveMethodCall(f archFile, fun ast.Expr, env map[string]int) int {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return -1
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return -1
	}
	tid, exists := g.lookupVarType(f, id.Name, env)
	if !exists {
		return -1
	}
	thing := g.things[tid]
	if fid, found := g.funcByPkgName[thing.pkgDir+"::"+thing.name+"."+sel.Sel.Name]; found {
		return fid
	}
	return -1
}

func (g *archGraph) resolveAnyCall(f archFile, fun ast.Expr, env map[string]int) int {
	if fid := g.resolveMethodCall(f, fun, env); fid >= 0 {
		return fid
	}
	switch e := fun.(type) {
	case *ast.Ident:
		if fid, ok := g.funcByPkgName[f.pkgDir+"::"+e.Name]; ok {
			return fid
		}
	case *ast.SelectorExpr:
		return g.resolveQualifiedSymbol(f, e, g.funcByPkgName)
	}
	return -1
}

func collectMutatedExprs(body *ast.BlockStmt) (mutNodes, copyNodes map[ast.Node]bool) {
	mutNodes = make(map[ast.Node]bool)
	copyNodes = make(map[ast.Node]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				markLValueTree(lhs, mutNodes)
			}
		case *ast.IncDecStmt:
			markLValueTree(node.X, mutNodes)
		case *ast.SendStmt:
			markLValueTree(node.Chan, mutNodes)
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				markLValueTree(node.X, mutNodes)
			}
		case *ast.IndexExpr:
			_ = node.X
		case *ast.CallExpr:
			markCallMutations(node, mutNodes)
		}
		return true
	})
	return mutNodes, copyNodes
}

func markLValueTree(expr ast.Expr, mut map[ast.Node]bool) {
	for expr != nil {
		mut[expr] = true
		switch e := expr.(type) {
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			expr = nil
		}
	}
}

func markCallMutations(call *ast.CallExpr, mut map[ast.Node]bool) {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if _, isFieldSel := sel.X.(*ast.SelectorExpr); isFieldSel {
			mut[sel.X] = true
		}
		if _, isCallRecv := sel.X.(*ast.CallExpr); isCallRecv {
			mut[sel.X] = true
		}
		if _, isIdentRecv := sel.X.(*ast.Ident); isIdentRecv {
			mut[sel.X] = true
		}
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || len(call.Args) == 0 {
		return
	}
	switch id.Name {
	case "append", "delete", "clear", "copy":
		mut[call.Args[0]] = true
	}
}

func (g *archGraph) computeTangles() {
	n := len(g.things)
	if n == 0 {
		return
	}
	adj := make([][]int, n)
	seenEdge := make(map[int64]bool)
	for _, e := range g.edges {
		if e.fromThing == e.toThing {
			continue
		}
		code := int64(e.fromThing)<<32 | int64(uint32(e.toThing))
		if !seenEdge[code] {
			seenEdge[code] = true
			adj[e.fromThing] = append(adj[e.fromThing], e.toThing)
		}
	}

	sccs := iterativeTarjanSCC(n, adj)
	for _, comp := range sccs {
		if len(comp) < 2 {
			continue
		}
		sort.Ints(comp)
		tIdx := len(g.tangles)
		g.tangles = append(g.tangles, comp)
		for _, tid := range comp {
			g.tangleOf[tid] = tIdx
		}
	}
}

type tarjanFrame struct {
	v       int
	nextIdx int
}

func iterativeTarjanSCC(n int, adj [][]int) [][]int {
	index := make([]int, n)
	low := make([]int, n)
	onStack := make([]bool, n)
	for i := range index {
		index[i] = -1
	}

	curIdx := 0
	var tarjanStack []int
	var callStack []tarjanFrame
	var result [][]int

	for start := 0; start < n; start++ {
		if index[start] != -1 {
			continue
		}
		index[start] = curIdx
		low[start] = curIdx
		curIdx++
		tarjanStack = append(tarjanStack, start)
		onStack[start] = true
		callStack = append(callStack, tarjanFrame{v: start, nextIdx: 0})

		for len(callStack) > 0 {
			stepTarjanFrame(adj, &curIdx, index, low, onStack, &tarjanStack, &callStack, &result)
		}
	}
	return result
}

func stepTarjanFrame(
	adj [][]int,
	curIdx *int,
	index, low []int,
	onStack []bool,
	tarjanStack *[]int,
	callStack *[]tarjanFrame,
	result *[][]int,
) {
	top := &(*callStack)[len(*callStack)-1]
	v := top.v
	if top.nextIdx < len(adj[v]) {
		w := adj[v][top.nextIdx]
		top.nextIdx++
		if index[w] == -1 {
			index[w] = *curIdx
			low[w] = *curIdx
			*curIdx++
			*tarjanStack = append(*tarjanStack, w)
			onStack[w] = true
			*callStack = append(*callStack, tarjanFrame{v: w, nextIdx: 0})
		} else if onStack[w] && index[w] < low[v] {
			low[v] = index[w]
		}
		return
	}

	if low[v] == index[v] {
		*result = append(*result, popSCCComponent(v, onStack, tarjanStack))
	}
	*callStack = (*callStack)[:len(*callStack)-1]
	if len(*callStack) > 0 {
		parent := (*callStack)[len(*callStack)-1].v
		if low[v] < low[parent] {
			low[parent] = low[v]
		}
	}
}

func popSCCComponent(root int, onStack []bool, tarjanStack *[]int) []int {
	var comp []int
	for {
		w := (*tarjanStack)[len(*tarjanStack)-1]
		*tarjanStack = (*tarjanStack)[:len(*tarjanStack)-1]
		onStack[w] = false
		comp = append(comp, w)
		if w == root {
			break
		}
	}
	return comp
}

func fmtFieldKey(owner int, name string) string {
	return fmt.Sprintf("%d:%s", owner, name)
}

func fmtPair(a, b int) string {
	return fmt.Sprintf("%d:%d", a, b)
}
