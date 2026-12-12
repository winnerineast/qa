package review

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	archHeldInMind    = 7
	archBreakEven     = 1
	archMaxDirMembers = 15
	archMaxFileLines  = 2000
)

func evaluateArchSlop(diffs []FileDiff, repoRoot string, excludeDirs []string) []domain.ReviewFinding {
	g := buildArchGraph(diffs, repoRoot, excludeDirs)
	var findings []domain.ReviewFinding
	findings = append(findings, checkTangles(g)...)
	findings = append(findings, checkFieldLeaks(g)...)
	findings = append(findings, checkShallowModules(g)...)
	findings = append(findings, checkPhysicalLayout(diffs, repoRoot, excludeDirs)...)
	return findings
}

func checkFieldLeaks(g *archGraph) []domain.ReviewFinding {
	fieldsByOwner := make(map[int][]archField)
	for _, f := range g.fields {
		if !f.holdsNothing {
			fieldsByOwner[f.ownerThing] = append(fieldsByOwner[f.ownerThing], f)
		}
	}

	outside := make(map[int][]archFieldUse)
	working := make(map[int]bool)
	for _, use := range g.fieldUses {
		tangle, hasTangle := g.tangleOf[use.ownerThing]
		callerTangle, callerHasTangle := g.tangleOf[use.callerThing]
		insider := use.callerThing == use.ownerThing ||
			(hasTangle && callerHasTangle && tangle == callerTangle) ||
			use.fresh
		if !insider {
			outside[use.fieldID] = append(outside[use.fieldID], use)
			continue
		}
		if use.callerThing == use.ownerThing && use.callerTakesSelf && !use.callerIsWrapper {
			working[use.ownerThing] = true
		}
	}

	var owners []int
	for owner := range fieldsByOwner {
		owners = append(owners, owner)
	}
	sort.Ints(owners)

	var out []domain.ReviewFinding
	for _, owner := range owners {
		ownerFields := fieldsByOwner[owner]
		if !working[owner] || !hasKeptField(ownerFields, outside) {
			continue
		}
		for _, fld := range ownerFields {
			mutUses := filterNonCopyUses(outside[fld.id])
			if len(mutUses) == 0 {
				continue
			}
			out = append(out, buildFieldLeakFinding(g, owner, fld, ownerFields, outside, mutUses))
		}
	}
	return out
}

func hasKeptField(fields []archField, outside map[int][]archFieldUse) bool {
	for _, fld := range fields {
		if len(filterNonCopyUses(outside[fld.id])) == 0 {
			return true
		}
	}
	return false
}

func filterNonCopyUses(uses []archFieldUse) []archFieldUse {
	var out []archFieldUse
	for _, u := range uses {
		if !u.copies {
			out = append(out, u)
		}
	}
	return out
}

func buildFieldLeakFinding(
	g *archGraph,
	owner int,
	fld archField,
	allFields []archField,
	outside map[int][]archFieldUse,
	uses []archFieldUse,
) domain.ReviewFinding {
	sort.Slice(uses, func(i, j int) bool {
		if uses[i].file != uses[j].file {
			return uses[i].file < uses[j].file
		}
		return uses[i].line < uses[j].line
	})

	var sites []string
	throughSet := make(map[string]bool)
	modCounts := make(map[string]int)
	for _, u := range uses {
		if u.through != "" {
			throughSet[u.through] = true
		}
		pkgLabel := u.callerPkg
		if pkgLabel == "" || pkgLabel == "." {
			pkgLabel = "root"
		}
		modCounts[pkgLabel]++
		if len(sites) < archHeldInMind {
			label := fmt.Sprintf("%s:%d (%s)", u.file, u.line, u.callerName)
			if u.through != "" {
				label += " through `" + u.through + "`"
			}
			sites = append(sites, label)
		}
	}
	kept := keptFieldNames(allFields, fld.id, outside)
	throughNote := ""
	if len(throughSet) > 0 {
		names := sortedBoolKeys(throughSet)
		throughNote = " (through `" + strings.Join(names, "`, `") + "`)"
	}

	typeThing := g.things[owner]
	evParts := []string{strings.Join(sites, "; ")}
	var others []string
	if len(kept) > 0 {
		evParts = append(evParts, "kept fields: "+strings.Join(kept, ", "))
		others = append(others, "kept: "+strings.Join(kept, ", "))
	}
	return domain.ReviewFinding{
		Axis:     AxisStandards,
		Severity: "high",
		Key:      fmt.Sprintf("field-leak:%s.%s", typeThing.fullName, fld.name),
		File:     uses[0].file,
		Line:     uses[0].line,
		Summary:  fmt.Sprintf("field-leak: outsider works on `%s.%s`%s", typeThing.name, fld.name, throughNote),
		Evidence: strings.Join(evParts, " | "),
		Picture:  RenderSpreadPicture(typeThing.fullName, fld.name, sortCountedLabels(modCounts), others),
		Options: []string{
			fmt.Sprintf("A) Move the mutation into a behavior method on `%s` rather than exposing `%s` directly or via getter/setter (Recommended)", typeThing.name, fld.name),
			fmt.Sprintf("B) Return an immutable snapshot or value copy instead of mutable state from `%s`", typeThing.name),
			fmt.Sprintf("C) Split `%s` into a plain data record if it is not meant to maintain invariants", typeThing.name),
		},
	}
}

func keptFieldNames(all []archField, skipID int, outside map[int][]archFieldUse) []string {
	var out []string
	for _, f := range all {
		if f.id != skipID && len(filterNonCopyUses(outside[f.id])) == 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func checkShallowModules(g *archGraph) []domain.ReviewFinding {
	total := make(map[string]int)
	firstLoc := make(map[string]archFunc)
	for _, fn := range g.funcs {
		if !isWorkingArchFunc(fn) {
			continue
		}
		total[fn.pkgDir]++
		if _, ok := firstLoc[fn.pkgDir]; !ok {
			firstLoc[fn.pkgDir] = fn
		}
	}

	shownByPkg := make(map[string]map[int]bool)
	for _, cu := range g.callUses {
		fn := g.funcs[cu.targetFuncID]
		if !isWorkingArchFunc(fn) || cu.callerPkg == fn.pkgDir {
			continue
		}
		if shownByPkg[fn.pkgDir] == nil {
			shownByPkg[fn.pkgDir] = make(map[int]bool)
		}
		shownByPkg[fn.pkgDir][fn.id] = true
	}

	var pkgs []string
	for pkg := range shownByPkg {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)

	var out []domain.ReviewFinding
	for _, pkg := range pkgs {
		shownSet := shownByPkg[pkg]
		tot := total[pkg]
		hidden := tot - len(shownSet)
		if hidden < 0 {
			hidden = 0
		}
		if len(shownSet) <= archHeldInMind || hidden > len(shownSet)*archBreakEven {
			continue
		}
		longNotes, longRows := buildShallowLongNotes(g, pkg, shownSet)
		if len(longNotes) == 0 {
			continue
		}
		rows := append([]BarRow{{Label: "shows", Length: len(shownSet)}, {Label: "hides", Length: hidden}}, longRows...)
		locFn := firstLoc[pkg]
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "medium",
			Key:      "shallow-module:" + pkg,
			File:     locFn.file,
			Line:     1,
			Summary:  fmt.Sprintf("shallow-module: `%s` shows %d of its %d working functions (hidden=%d, wrappers excluded)", pkg, len(shownSet), tot, hidden),
			Evidence: strings.Join(longNotes, " | "),
			Picture:  RenderBarPicture(rows, archHeldInMind),
			Options: []string{
				fmt.Sprintf("A) Combine fine-grained helpers in `%s` behind fewer, deeper operations that hide internal sequencing (Recommended)", pkg),
				fmt.Sprintf("B) Split unrelated cohesive responsibilities in `%s` into smaller dedicated packages instead of padding with wrapper helpers", pkg),
				"C) Record only temporary legacy cases in `.relman.allow` while consolidating entrypoints",
			},
		})
	}
	return out
}

func freeFuncTargets(g *archGraph, owner int, pkg string) []string {
	var known []string
	for tid := range g.typesKnown[owner] {
		if g.things[tid].pkgDir == pkg {
			known = append(known, g.things[tid].name)
		}
	}
	sort.Strings(known)
	return known
}

func isWorkingArchFunc(fn archFunc) bool {
	return fn.wrapperKind == wrapperNone && !fn.isInterfaceImpl
}

func buildShallowLongNotes(g *archGraph, pkg string, shown map[int]bool) ([]string, []BarRow) {
	groups := make(map[string][]string)
	for fid := range shown {
		fn := g.funcs[fid]
		targets := []string{g.things[fn.ownerThing].name}
		if g.things[fn.ownerThing].kind == "func" {
			if known := freeFuncTargets(g, fn.ownerThing, pkg); len(known) > 0 {
				targets = known
			}
		}
		for _, grp := range targets {
			groups[grp] = append(groups[grp], fn.name)
		}
	}

	var listNames []string
	for k := range groups {
		sort.Strings(groups[k])
		listNames = append(listNames, k)
	}
	sort.Strings(listNames)

	var notes []string
	var rows []BarRow
	if len(listNames) > archHeldInMind {
		notes = append(notes, fmt.Sprintf("shows %d things: %s", len(listNames), strings.Join(listNames, ", ")))
		rows = append(rows, BarRow{Label: "things", Length: len(listNames)})
	}
	for _, name := range listNames {
		if len(groups[name]) > archHeldInMind {
			notes = append(notes, fmt.Sprintf("`%s` shows %d functions: %s", name, len(groups[name]), strings.Join(groups[name], ", ")))
			rows = append(rows, BarRow{Label: name, Length: len(groups[name])})
		}
	}
	return notes, rows
}

func checkTangles(g *archGraph) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	for _, comp := range g.tangles {
		memberSet := make(map[int]bool, len(comp))
		modules := make(map[string]bool)
		var names []string
		for _, tid := range comp {
			memberSet[tid] = true
			t := g.things[tid]
			modules[t.pkgDir] = true
			names = append(names, t.fullName)
		}
		sort.Strings(names)

		internalEdges, edgeModules := collectTangleEdges(g, memberSet)
		for m := range edgeModules {
			modules[m] = true
		}
		if len(modules) <= 1 && len(comp) <= archHeldInMind {
			continue
		}

		locFile, locLine, tieSummary := pickCheapestTangleCut(g, internalEdges)
		msg := fmt.Sprintf("tangle: %d things know each other in a circle across %d modules", len(comp), len(modules))
		if len(modules) == 1 {
			modList := sortedBoolKeys(modules)
			msg = fmt.Sprintf("tangle: %d things know each other in a circle, all in `%s`", len(comp), modList[0])
		}
		steps, rest := buildTanglePictureSteps(g, internalEdges)
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "high",
			Key:      "tangle:" + strings.Join(names, ","),
			File:     locFile,
			Line:     locLine,
			Summary:  msg,
			Evidence: fmt.Sprintf("members: %s | cheapest cut: %s", strings.Join(names, ", "), tieSummary),
			Picture:  RenderCirclePicture(steps, rest),
			Options: []string{
				"A) Invert one dependency via an interface at the cheapest cut rather than moving files/methods (Recommended)",
				"B) Extract shared data contracts into a lower dependency layer imported unidirectionally",
				"C) Collapse tightly coupled collaborators into one cohesive type when no boundary is warranted",
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func collectTangleEdges(g *archGraph, members map[int]bool) (map[string][]archEdge, map[string]bool) {
	edges := make(map[string][]archEdge)
	mods := make(map[string]bool)
	for _, e := range g.edges {
		if !members[e.fromThing] || !members[e.toThing] || e.fromThing == e.toThing {
			continue
		}
		key := fmtPair(e.fromThing, e.toThing)
		edges[key] = append(edges[key], e)
		mods[path.Dir(e.file)] = true
	}
	return edges, mods
}

func sortTangleEdgeKeys(grouped map[string][]archEdge) []string {
	keys := make([]string, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		li, lj := len(grouped[keys[i]]), len(grouped[keys[j]])
		if li != lj {
			return li < lj
		}
		return grouped[keys[i]][0].file < grouped[keys[j]][0].file
	})
	return keys
}

func pickCheapestTangleCut(g *archGraph, grouped map[string][]archEdge) (string, int, string) {
	if len(grouped) == 0 {
		return "", 0, "cycle edge"
	}
	keys := sortTangleEdgeKeys(grouped)
	best := grouped[keys[0]][0]
	summary := fmt.Sprintf("%s -> %s (%d site(s))", g.things[best.fromThing].fullName, g.things[best.toThing].fullName, len(grouped[keys[0]]))
	return best.file, best.line, summary
}

func checkPhysicalLayout(diffs []FileDiff, repoRoot string, excludeDirs []string) []domain.ReviewFinding {
	var out []domain.ReviewFinding
	touchedDirs := make(map[string]bool)
	diffMembers := make(map[string]map[string]bool)

	for _, fd := range diffs {
		slash := strings.TrimPrefix(filepath.ToSlash(fd.Path), "./")
		if slash == "" {
			continue
		}
		lines := countDiffFileLines(fd, repoRoot)
		if lines > archMaxFileLines {
			out = append(out, domain.ReviewFinding{
				Axis:     AxisStandards,
				Severity: "medium",
				Key:      "long-file:" + slash,
				File:     slash,
				Line:     1,
				Summary:  fmt.Sprintf("long-file: `%s` has %d lines, more than %d", slash, lines, archMaxFileLines),
				Evidence: fmt.Sprintf("lineCount=%d threshold=%d", lines, archMaxFileLines),
				Picture:  RenderBarPicture([]BarRow{{Label: "lines", Length: lines}}, archMaxFileLines),
			})
		}
		if detectSourceLang(slash) != langUnknown {
			recordDiffDirMembers(slash, touchedDirs, diffMembers)
		}
	}

	var dirs []string
	for d := range touchedDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	for _, dir := range dirs {
		members := resolveDirSourceMembers(dir, repoRoot, excludeDirs, diffMembers[dir])
		if len(members) <= archMaxDirMembers {
			continue
		}
		label := dir + "/"
		if dir == "." {
			label = "./"
		}
		out = append(out, domain.ReviewFinding{
			Axis:     AxisStandards,
			Severity: "medium",
			Key:      "wide-directory:" + label,
			File:     filepath.ToSlash(path.Join(dir, members[0])),
			Line:     1,
			Summary:  fmt.Sprintf("wide-directory: `%s` holds %d source files and directories, more than %d", label, len(members), archMaxDirMembers),
			Evidence: fmt.Sprintf("members (%d): %s", len(members), strings.Join(members, ", ")),
			Picture:  RenderBarPicture([]BarRow{{Label: "holds", Length: len(members)}}, archMaxDirMembers),
		})
	}
	return out
}

func recordDiffDirMembers(slash string, touched map[string]bool, members map[string]map[string]bool) {
	dir := path.Dir(slash)
	touched[dir] = true
	if members[dir] == nil {
		members[dir] = make(map[string]bool)
	}
	members[dir][path.Base(slash)] = true
}

func resolveDirSourceMembers(dir, repoRoot string, excludeDirs []string, fallback map[string]bool) []string {
	if strings.TrimSpace(repoRoot) == "" {
		return sortedBoolKeys(fallback)
	}
	diskDir := repoRoot
	if dir != "." {
		diskDir = filepath.Join(repoRoot, filepath.FromSlash(dir))
	}
	entries, err := os.ReadDir(diskDir)
	if err != nil {
		return sortedBoolKeys(fallback)
	}
	wf := newWalkFilter(repoRoot, excludeDirs)
	var out []string
	for _, entry := range entries {
		name := entry.Name()
		rel := name
		if dir != "." {
			rel = dir + "/" + name
		}
		if entry.IsDir() {
			if !wf.shouldSkipDir(rel, name) {
				out = append(out, name+"/")
			}
			continue
		}
		if !wf.shouldSkipFilePath(rel) && detectSourceLang(name) != langUnknown {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func countDiffFileLines(fd FileDiff, repoRoot string) int {
	if fd.RawContent != "" {
		return countTextLines(fd.RawContent)
	}
	if strings.TrimSpace(repoRoot) != "" {
		full := filepath.Join(repoRoot, filepath.FromSlash(fd.Path))
		if data, err := os.ReadFile(full); err == nil {
			return countTextLines(string(data))
		}
	}
	return len(fd.AllLines)
}

func sortedBoolKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func buildTanglePictureSteps(g *archGraph, grouped map[string][]archEdge) ([]PictureStep, string) {
	if len(grouped) == 0 {
		return nil, ""
	}
	keys := sortTangleEdgeKeys(grouped)
	limit := len(keys)
	rest := ""
	if limit > archHeldInMind {
		rest = fmt.Sprintf("not drawn: %d more ties", limit-archHeldInMind)
		limit = archHeldInMind
	}
	steps := make([]PictureStep, 0, limit)
	for _, k := range keys[:limit] {
		e := grouped[k][0]
		steps = append(steps, PictureStep{
			Member: g.things[e.fromThing].fullName,
			File:   e.file,
			Line:   e.line,
			Uses:   e.label,
		})
	}
	return steps, rest
}
