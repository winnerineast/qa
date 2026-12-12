package review

import (
	"fmt"
	"go/ast"
	"go/token"
)

func (g *archGraph) fileLookup() map[string]archFile {
	m := make(map[string]archFile, len(g.files))
	for _, f := range g.files {
		m[f.relPath] = f
	}
	return m
}

func (g *archGraph) classifyWrappers() {
	fileMap := g.fileLookup()
	for i := range g.funcs {
		fn := &g.funcs[i]
		if fn.decl.Body == nil {
			continue
		}
		stmts := fn.decl.Body.List
		if isNoopBody(stmts) {
			fn.wrapperKind = wrapperNoop
			continue
		}
		if len(stmts) != 1 {
			continue
		}
		if fid, isRef, ok := g.matchFieldGetter(fn, stmts[0]); ok {
			fn.wrapperKind = wrapperGetter
			fn.wrappedField = fid
			fn.wrappedReturnsRef = isRef
			continue
		}
		if fid, ok := g.matchFieldSetter(fn, stmts[0]); ok {
			fn.wrapperKind = wrapperSetter
			fn.wrappedField = fid
			continue
		}
		if targetID, ok := g.matchSimpleForwarder(fileMap[fn.file], fn, stmts[0]); ok {
			fn.wrapperKind = wrapperForwarder
			fn.wrappedTarget = fmt.Sprintf("%d", targetID)
		}
	}
}

func (g *archGraph) matchFieldGetter(fn *archFunc, stmt ast.Stmt) (int, bool, bool) {
	if !fn.takesSelf || fn.recvName == "" {
		return -1, false, false
	}
	ret, ok := stmt.(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return -1, false, false
	}
	expr := ret.Results[0]
	byRef := false
	switch e := expr.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			expr = e.X
			byRef = true
		}
	case *ast.SliceExpr:
		if e.Low == nil && e.High == nil && e.Max == nil {
			expr = e.X
			byRef = true
		}
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return -1, false, false
	}
	base, ok := sel.X.(*ast.Ident)
	if !ok || base.Name != fn.recvName {
		return -1, false, false
	}
	fid, exists := g.fieldsByType[fmtFieldKey(fn.ownerThing, sel.Sel.Name)]
	if !exists {
		return -1, false, false
	}
	return fid, byRef || g.fields[fid].isRefType, true
}

func (g *archGraph) matchFieldSetter(fn *archFunc, stmt ast.Stmt) (int, bool) {
	if !fn.takesSelf || fn.recvName == "" {
		return -1, false
	}
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return -1, false
	}
	sel, ok := assign.Lhs[0].(*ast.SelectorExpr)
	if !ok {
		return -1, false
	}
	base, ok := sel.X.(*ast.Ident)
	if !ok || base.Name != fn.recvName {
		return -1, false
	}
	if _, isIdent := assign.Rhs[0].(*ast.Ident); !isIdent {
		return -1, false
	}
	fid, exists := g.fieldsByType[fmtFieldKey(fn.ownerThing, sel.Sel.Name)]
	return fid, exists
}

func (g *archGraph) matchSimpleForwarder(f archFile, fn *archFunc, stmt ast.Stmt) (int, bool) {
	var call *ast.CallExpr
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		if len(s.Results) == 1 {
			call, _ = s.Results[0].(*ast.CallExpr)
		}
	case *ast.ExprStmt:
		if c, ok := s.X.(*ast.CallExpr); ok {
			call = c
		}
	}
	if call == nil {
		return -1, false
	}
	for _, arg := range call.Args {
		if !isSimplePassArg(arg) {
			return -1, false
		}
	}
	env := make(map[string]int)
	if fn.recvName != "" && fn.ownerThing >= 0 {
		env[fn.recvName] = fn.ownerThing
	}
	tid := g.resolveAnyCall(f, call.Fun, env)
	if tid < 0 || tid == fn.id {
		return -1, false
	}
	return tid, true
}

func isSimplePassArg(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident, *ast.BasicLit:
		return true
	case *ast.SelectorExpr:
		_, ok := e.X.(*ast.Ident)
		return ok
	}
	return false
}

func isNoopBody(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return true
	}
	if len(stmts) != 1 {
		return false
	}
	ret, ok := stmts[0].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	for _, res := range ret.Results {
		if !isTrivialConstant(res) {
			return false
		}
	}
	return true
}

func isTrivialConstant(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return e.Name == "nil" || e.Name == "true" || e.Name == "false"
	case *ast.UnaryExpr:
		return isTrivialConstant(e.X)
	}
	return false
}

func (g *archGraph) analyzeBodies() {
	fileMap := g.fileLookup()
	edgeSeen := make(map[string]bool)
	for i := range g.funcs {
		fn := &g.funcs[i]
		if fn.decl.Body == nil {
			continue
		}
		f := fileMap[fn.file]
		env := g.buildFuncVarEnv(f, fn)
		freshVars := detectFreshLocals(g, f, fn)
		mutNodes, copyNodes := collectMutatedExprs(fn.decl.Body)
		getterVars := g.collectGetterAliases(f, fn, env, mutNodes)
		g.walkFuncBody(f, fn, env, freshVars, mutNodes, copyNodes, getterVars, edgeSeen)
	}
}

func (g *archGraph) buildFuncVarEnv(f archFile, fn *archFunc) map[string]int {
	env := make(map[string]int)
	if fn.decl.Recv != nil && len(fn.decl.Recv.List) > 0 && fn.recvName != "" && fn.ownerThing >= 0 {
		env[fn.recvName] = fn.ownerThing
	}
	if fn.decl.Type.Params != nil {
		for _, p := range fn.decl.Type.Params.List {
			tid := g.resolveTypeExpr(f, p.Type)
			if tid < 0 {
				continue
			}
			for _, name := range p.Names {
				env[name.Name] = tid
			}
		}
	}
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		g.recordLocalDeclType(f, n, env)
		return true
	})
	return env
}

func extractSingleDefine(stmt *ast.AssignStmt) (string, ast.Expr, bool) {
	if stmt.Tok != token.DEFINE || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return "", nil, false
	}
	id, ok := stmt.Lhs[0].(*ast.Ident)
	if !ok {
		return "", nil, false
	}
	return id.Name, stmt.Rhs[0], true
}

func (g *archGraph) recordLocalDeclType(f archFile, n ast.Node, env map[string]int) {
	switch stmt := n.(type) {
	case *ast.AssignStmt:
		if name, rhs, ok := extractSingleDefine(stmt); ok {
			if tid := g.inferExprType(f, rhs, env); tid >= 0 {
				env[name] = tid
			}
		}
	case *ast.ValueSpec:
		tid := g.valueSpecType(f, stmt, env)
		if tid < 0 {
			return
		}
		for _, name := range stmt.Names {
			env[name.Name] = tid
		}
	}
}

func (g *archGraph) valueSpecType(f archFile, vs *ast.ValueSpec, env map[string]int) int {
	if vs.Type != nil {
		return g.resolveTypeExpr(f, vs.Type)
	}
	if len(vs.Values) > 0 {
		return g.inferExprType(f, vs.Values[0], env)
	}
	return -1
}

func detectFreshLocals(g *archGraph, f archFile, fn *archFunc) map[string]int {
	if fn.takesSelf || fn.decl.Type.Results == nil {
		return nil
	}
	retTypes := make(map[int]bool)
	for _, res := range fn.decl.Type.Results.List {
		if tid := g.resolveTypeExpr(f, res.Type); tid >= 0 && g.things[tid].pkgDir == f.pkgDir {
			retTypes[tid] = true
		}
	}
	if len(retTypes) == 0 {
		return nil
	}
	candidates := collectNewCandidates(g, f, fn.decl.Body, retTypes)
	if len(candidates) == 0 {
		return nil
	}
	fresh := make(map[string]int)
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		recordReturnFresh(n, candidates, fresh)
		return true
	})
	return fresh
}

func recordReturnFresh(n ast.Node, candidates, fresh map[string]int) {
	ret, ok := n.(*ast.ReturnStmt)
	if !ok {
		return
	}
	for _, expr := range ret.Results {
		if ue, isAddr := expr.(*ast.UnaryExpr); isAddr && ue.Op == token.AND {
			expr = ue.X
		}
		id, isID := expr.(*ast.Ident)
		if !isID {
			continue
		}
		if tid, ok := candidates[id.Name]; ok {
			fresh[id.Name] = tid
		}
	}
}

func collectNewCandidates(g *archGraph, f archFile, body *ast.BlockStmt, retTypes map[int]bool) map[string]int {
	candidates := make(map[string]int)
	ast.Inspect(body, func(n ast.Node) bool {
		recordNewCandidate(g, f, n, retTypes, candidates)
		return true
	})
	return candidates
}

func recordNewCandidate(g *archGraph, f archFile, n ast.Node, retTypes map[int]bool, candidates map[string]int) {
	switch s := n.(type) {
	case *ast.AssignStmt:
		if name, rhs, ok := extractSingleDefine(s); ok {
			if tid := g.inferNewStructExpr(f, rhs); tid >= 0 && retTypes[tid] {
				candidates[name] = tid
			}
		}
	case *ast.ValueSpec:
		if s.Type == nil {
			return
		}
		tid := g.resolveTypeExpr(f, s.Type)
		if tid < 0 || !retTypes[tid] {
			return
		}
		for _, id := range s.Names {
			candidates[id.Name] = tid
		}
	}
}

func (g *archGraph) collectGetterAliases(f archFile, fn *archFunc, env map[string]int, mutNodes map[ast.Node]bool) map[string]getterOrigin {
	aliases := make(map[string]getterOrigin)
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		lhs, ok := assign.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		target := g.resolveMethodCall(f, call.Fun, env)
		if target < 0 || g.funcs[target].wrapperKind != wrapperGetter || !g.funcs[target].wrappedReturnsRef {
			return true
		}
		aliases[lhs.Name] = getterOrigin{
			fieldID:    g.funcs[target].wrappedField,
			ownerThing: g.funcs[target].ownerThing,
			wrapper:    g.funcs[target].name,
		}
		return true
	})
	if len(aliases) == 0 {
		return nil
	}
	mutated := make(map[string]getterOrigin)
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && mutNodes[id] {
			if orig, exists := aliases[id.Name]; exists {
				mutated[id.Name] = orig
			}
		}
		return true
	})
	return mutated
}

func (g *archGraph) walkFuncBody(
	f archFile,
	fn *archFunc,
	env map[string]int,
	freshVars map[string]int,
	mutNodes, copyNodes map[ast.Node]bool,
	getterVars map[string]getterOrigin,
	edgeSeen map[string]bool,
) {
	seenLine := make(map[string]bool)
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			g.recordCall(f, fn, node, env, mutNodes, edgeSeen)
		case *ast.SelectorExpr:
			g.recordSelectorUse(f, fn, node, env, freshVars, mutNodes, copyNodes, seenLine)
		case *ast.Ident:
			g.recordAliasMutation(fn, node, getterVars, mutNodes, seenLine)
		}
		return true
	})
}

func (g *archGraph) recordAliasMutation(fn *archFunc, id *ast.Ident, getterVars map[string]getterOrigin, mutNodes map[ast.Node]bool, seen map[string]bool) {
	orig, ok := getterVars[id.Name]
	if !ok || !mutNodes[id] {
		return
	}
	line := fn.fset.Position(id.Pos()).Line
	key := fmt.Sprintf("alias:%d:%d", orig.fieldID, line)
	if seen[key] {
		return
	}
	seen[key] = true
	g.fieldUses = append(g.fieldUses, archFieldUse{
		fieldID:         orig.fieldID,
		ownerThing:      orig.ownerThing,
		callerThing:     fn.ownerThing,
		callerName:      fn.fullName,
		callerPkg:       fn.pkgDir,
		callerTakesSelf: fn.takesSelf,
		callerIsWrapper: fn.wrapperKind != wrapperNone,
		file:            fn.file,
		line:            line,
		copies:          false,
		through:         orig.wrapper,
	})
}

func (g *archGraph) recordCall(f archFile, fn *archFunc, call *ast.CallExpr, env map[string]int, mutNodes map[ast.Node]bool, edgeSeen map[string]bool) {
	targetID := g.resolveAnyCall(f, call.Fun, env)
	if targetID < 0 {
		return
	}
	target := g.funcs[targetID]
	line := fn.fset.Position(call.Pos()).Line
	if target.wrapperKind == wrapperGetter || target.wrapperKind == wrapperSetter {
		fid := target.wrappedField
		if fid >= 0 {
			copies := target.wrapperKind == wrapperGetter && (!target.wrappedReturnsRef || !mutNodes[call])
			g.fieldUses = append(g.fieldUses, archFieldUse{
				fieldID:         fid,
				ownerThing:      target.ownerThing,
				callerThing:     fn.ownerThing,
				callerName:      fn.fullName,
				callerPkg:       fn.pkgDir,
				callerTakesSelf: fn.takesSelf,
				callerIsWrapper: fn.wrapperKind != wrapperNone,
				file:            fn.file,
				line:            line,
				copies:          copies,
				through:         target.name,
			})
		}
	}
	resolvedID := g.unwrapForwarder(targetID)
	resolved := g.funcs[resolvedID]
	g.callUses = append(g.callUses, archCallUse{
		targetFuncID: resolvedID,
		callerThing:  fn.ownerThing,
		callerPkg:    fn.pkgDir,
		file:         fn.file,
		line:         line,
	})
	if fn.ownerThing != resolved.ownerThing {
		g.addEdge(fn.ownerThing, resolved.ownerThing, fn.file, line, resolved.fullName, edgeSeen)
		if g.things[fn.ownerThing].kind == "func" && g.things[resolved.ownerThing].kind == "type" {
			set := g.typesKnown[fn.ownerThing]
			if set == nil {
				set = make(map[int]bool)
				g.typesKnown[fn.ownerThing] = set
			}
			set[resolved.ownerThing] = true
		}
	}
}

func (g *archGraph) recordSelectorUse(f archFile, fn *archFunc, sel *ast.SelectorExpr, env map[string]int, freshVars map[string]int, mutNodes, copyNodes map[ast.Node]bool, seen map[string]bool) {
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return
	}
	ownerThing, exists := g.lookupVarType(f, id.Name, env)
	if !exists {
		return
	}
	isFresh := freshVars != nil && freshVars[id.Name] == ownerThing
	fid, ok := g.fieldsByType[fmtFieldKey(ownerThing, sel.Sel.Name)]
	if !ok {
		return
	}
	line := fn.fset.Position(sel.Pos()).Line
	key := fmt.Sprintf("sel:%d:%d", fid, line)
	if seen[key] {
		return
	}
	seen[key] = true
	copies := !mutNodes[sel] || copyNodes[sel]
	g.fieldUses = append(g.fieldUses, archFieldUse{
		fieldID:         fid,
		ownerThing:      ownerThing,
		callerThing:     fn.ownerThing,
		callerName:      fn.fullName,
		callerPkg:       fn.pkgDir,
		callerTakesSelf: fn.takesSelf,
		callerIsWrapper: fn.wrapperKind != wrapperNone,
		file:            fn.file,
		line:            line,
		copies:          copies,
		fresh:           isFresh,
	})
}

func (g *archGraph) addEdge(from, to int, file string, line int, label string, seen map[string]bool) {
	key := fmt.Sprintf("%d->%d:%s:%d", from, to, file, line)
	if seen[key] {
		return
	}
	seen[key] = true
	g.edges = append(g.edges, archEdge{fromThing: from, toThing: to, file: file, line: line, label: label})
}

func (g *archGraph) unwrapForwarder(funcID int) int {
	cur := funcID
	visited := map[int]bool{cur: true}
	for step := 0; step < 8; step++ {
		fn := g.funcs[cur]
		if fn.wrapperKind != wrapperForwarder {
			break
		}
		var next int
		if _, err := fmt.Sscanf(fn.wrappedTarget, "%d", &next); err != nil || next < 0 || next >= len(g.funcs) || visited[next] {
			break
		}
		visited[next] = true
		cur = next
	}
	return cur
}
