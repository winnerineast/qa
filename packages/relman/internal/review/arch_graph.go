package review

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type archWrapperKind int

const (
	wrapperNone archWrapperKind = iota
	wrapperNoop
	wrapperGetter
	wrapperSetter
	wrapperForwarder
)

type archFile struct {
	relPath   string
	pkgDir    string
	pkgName   string
	lines     int
	astFile   *ast.File
	fset      *token.FileSet
	isTest    bool
	importMap map[string]string
}

type archThing struct {
	id       int
	kind     string
	name     string
	fullName string
	pkgDir   string
	file     string
	line     int
}

type archField struct {
	id            int
	ownerThing    int
	name          string
	typeName      string
	holdsNothing  bool
	isPlainScalar bool
	isRefType     bool
}

type archFunc struct {
	id                int
	ownerThing        int
	name              string
	fullName          string
	pkgDir            string
	file              string
	line              int
	takesSelf         bool
	exported          bool
	isInterfaceImpl   bool
	wrapperKind       archWrapperKind
	wrappedField      int
	wrappedReturnsRef bool
	wrappedTarget     string
	recvName          string
	decl              *ast.FuncDecl
	astFile           *ast.File
	fset              *token.FileSet
}

type archFieldUse struct {
	fieldID         int
	ownerThing      int
	callerThing     int
	callerName      string
	callerPkg       string
	callerTakesSelf bool
	callerIsWrapper bool
	file            string
	line            int
	copies          bool
	fresh           bool
	through         string
}

type archCallUse struct {
	targetFuncID int
	callerThing  int
	callerPkg    string
	file         string
	line         int
}

type archEdge struct {
	fromThing int
	toThing   int
	file      string
	line      int
	label     string
}

type archGraph struct {
	files         []archFile
	touchedDirs   map[string]bool
	things        []archThing
	typeByPkgName map[string]int
	funcByPkgName map[string]int
	fields        []archField
	fieldsByType  map[string]int
	funcs         []archFunc
	pkgVars       map[string]int
	pkgFiles      map[string][]string
	fieldUses     []archFieldUse
	callUses      []archCallUse
	edges         []archEdge
	tangles       [][]int
	tangleOf      map[int]int
	typesKnown    map[int]map[int]bool
}

type getterOrigin struct {
	fieldID    int
	ownerThing int
	wrapper    string
}

func buildArchGraph(diffs []FileDiff, repoRoot string, excludeDirs []string) *archGraph {
	g := &archGraph{
		touchedDirs:   make(map[string]bool),
		typeByPkgName: make(map[string]int),
		funcByPkgName: make(map[string]int),
		fieldsByType:  make(map[string]int),
		pkgVars:       make(map[string]int),
		pkgFiles:      make(map[string][]string),
		tangleOf:      make(map[int]int),
		typesKnown:    make(map[int]map[int]bool),
	}

	g.loadFiles(diffs, repoRoot, excludeDirs)
	g.collectTypesAndGlobals()
	g.collectFuncs()
	g.classifyWrappers()
	g.analyzeBodies()
	g.computeTangles()
	return g
}

func (g *archGraph) loadFiles(diffs []FileDiff, repoRoot string, excludeDirs []string) {
	sources := make(map[string]string)
	for _, fd := range diffs {
		slash := strings.TrimPrefix(filepath.ToSlash(fd.Path), "./")
		if slash == "" {
			continue
		}
		dir := path.Dir(slash)
		g.touchedDirs[dir] = true
		if src := extractGoSource(fd, repoRoot); src != "" {
			sources[slash] = src
		}
	}

	if strings.TrimSpace(repoRoot) != "" {
		wf := newWalkFilter(repoRoot, excludeDirs)
		for dir := range g.touchedDirs {
			loadSiblingGoFiles(repoRoot, dir, wf, sources)
		}
	}

	paths := make([]string, 0, len(sources))
	for p := range sources {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, rel := range paths {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		g.parseLoadedGoFile(rel, sources[rel])
	}
}

func (g *archGraph) parseLoadedGoFile(rel, src string) {
	dir := path.Dir(rel)
	lines := countTextLines(src)
	if isTestPath(rel) {
		g.files = append(g.files, archFile{relPath: rel, pkgDir: dir, lines: lines, isTest: true})
		return
	}
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return
	}
	g.files = append(g.files, archFile{
		relPath:   rel,
		pkgDir:    dir,
		pkgName:   af.Name.Name,
		lines:     lines,
		astFile:   af,
		fset:      fset,
		importMap: extractImportMap(af),
	})
	g.pkgFiles[dir] = append(g.pkgFiles[dir], rel)
}

func extractGoSource(fd FileDiff, repoRoot string) string {
	if fd.RawContent != "" {
		return fd.RawContent
	}
	if strings.TrimSpace(repoRoot) != "" {
		full := filepath.Join(repoRoot, filepath.FromSlash(fd.Path))
		if data, err := os.ReadFile(full); err == nil {
			return string(data)
		}
	}
	if len(fd.AllLines) > 0 {
		var b strings.Builder
		for _, ln := range fd.AllLines {
			b.WriteString(ln.Content)
			b.WriteByte('\n')
		}
		return b.String()
	}
	return ""
}

func loadSiblingGoFiles(repoRoot, pkgDir string, wf walkFilter, sources map[string]string) {
	diskDir := repoRoot
	if pkgDir != "." {
		diskDir = filepath.Join(repoRoot, filepath.FromSlash(pkgDir))
	}
	entries, err := os.ReadDir(diskDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		rel := entry.Name()
		if pkgDir != "." {
			rel = pkgDir + "/" + entry.Name()
		}
		if wf.shouldSkipFilePath(rel) {
			continue
		}
		if _, exists := sources[rel]; exists {
			continue
		}
		if data, readErr := os.ReadFile(filepath.Join(diskDir, entry.Name())); readErr == nil {
			sources[rel] = string(data)
		}
	}
}

func extractImportMap(af *ast.File) map[string]string {
	m := make(map[string]string, len(af.Imports))
	for _, imp := range af.Imports {
		raw := strings.Trim(imp.Path.Value, `"`)
		alias := path.Base(raw)
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		m[alias] = raw
	}
	return m
}

func (g *archGraph) addThing(kind, name, pkgDir, file string, line int) int {
	id := len(g.things)
	g.things = append(g.things, archThing{
		id:       id,
		kind:     kind,
		name:     name,
		fullName: qualifyThingName(pkgDir, name),
		pkgDir:   pkgDir,
		file:     file,
		line:     line,
	})
	return id
}

func qualifyThingName(pkgDir, name string) string {
	if pkgDir == "" || pkgDir == "." {
		return name
	}
	return pkgDir + "::" + name
}

func (g *archGraph) collectTypesAndGlobals() {
	for _, f := range g.files {
		if f.astFile != nil {
			g.collectFileTypes(f)
		}
	}
	for _, f := range g.files {
		if f.astFile != nil {
			g.collectFileVars(f)
		}
	}
}

func (g *archGraph) collectFileTypes(f archFile) {
	for _, decl := range f.astFile.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			if ts, isType := spec.(*ast.TypeSpec); isType {
				g.registerTypeSpec(f, ts)
			}
		}
	}
}

func (g *archGraph) collectFileVars(f archFile) {
	for _, decl := range f.astFile.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			if vs, isVal := spec.(*ast.ValueSpec); isVal {
				g.registerGlobalVar(f, vs)
			}
		}
	}
}

func (g *archGraph) registerTypeSpec(f archFile, ts *ast.TypeSpec) {
	line := f.fset.Position(ts.Pos()).Line
	tid := g.addThing("type", ts.Name.Name, f.pkgDir, f.relPath, line)
	g.typeByPkgName[f.pkgDir+"::"+ts.Name.Name] = tid
	st, ok := ts.Type.(*ast.StructType)
	if !ok || st.Fields == nil {
		return
	}
	for _, fld := range st.Fields.List {
		tName, empty, scalar, isRef := classifyFieldType(fld.Type)
		if len(fld.Names) == 0 {
			if name := typeExprName(fld.Type); name != "" {
				g.addField(tid, name, tName, empty, scalar, isRef)
			}
			continue
		}
		for _, ident := range fld.Names {
			g.addField(tid, ident.Name, tName, empty, scalar, isRef)
		}
	}
}

func (g *archGraph) addField(owner int, name, typeName string, empty, scalar, isRef bool) {
	fid := len(g.fields)
	g.fields = append(g.fields, archField{
		id:            fid,
		ownerThing:    owner,
		name:          name,
		typeName:      typeName,
		holdsNothing:  empty,
		isPlainScalar: scalar,
		isRefType:     isRef,
	})
	g.fieldsByType[fmtFieldKey(owner, name)] = fid
}

func (g *archGraph) registerGlobalVar(f archFile, vs *ast.ValueSpec) {
	tid := g.valueSpecType(f, vs, nil)
	if tid < 0 {
		return
	}
	for _, n := range vs.Names {
		g.pkgVars[f.pkgDir+"::"+n.Name] = tid
	}
}

func (g *archGraph) collectFuncs() {
	for _, f := range g.files {
		if f.astFile == nil {
			continue
		}
		for _, decl := range f.astFile.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok {
				g.registerFuncDecl(f, fd)
			}
		}
	}
}

func (g *archGraph) registerFuncDecl(f archFile, fd *ast.FuncDecl) {
	line := f.fset.Position(fd.Pos()).Line
	ownerThing := -1
	takesSelf := false
	recvName := ""
	recvType := ""
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		recvType = receiverTypeName(fd.Recv)
		if tid, exists := g.typeByPkgName[f.pkgDir+"::"+recvType]; exists {
			ownerThing = tid
		}
		if len(fd.Recv.List[0].Names) > 0 {
			recvName = fd.Recv.List[0].Names[0].Name
			takesSelf = true
		}
	}
	fullName := qualifyThingName(f.pkgDir, fd.Name.Name)
	lookupKey := f.pkgDir + "::" + fd.Name.Name
	if recvType != "" {
		fullName = qualifyThingName(f.pkgDir, recvType+"."+fd.Name.Name)
		lookupKey = f.pkgDir + "::" + recvType + "." + fd.Name.Name
	}
	if ownerThing < 0 {
		ownerThing = g.addThing("func", fd.Name.Name, f.pkgDir, f.relPath, line)
	}
	fid := len(g.funcs)
	g.funcs = append(g.funcs, archFunc{
		id:              fid,
		ownerThing:      ownerThing,
		name:            fd.Name.Name,
		fullName:        fullName,
		pkgDir:          f.pkgDir,
		file:            f.relPath,
		line:            line,
		takesSelf:       takesSelf,
		exported:        ast.IsExported(fd.Name.Name),
		isInterfaceImpl: recvType != "" && isConventionalInterfaceMethod(fd),
		wrappedField:    -1,
		recvName:        recvName,
		decl:            fd,
		astFile:         f.astFile,
		fset:            f.fset,
	})
	g.funcByPkgName[lookupKey] = fid
}
