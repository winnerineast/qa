package review

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestSourceExtensionWhitelistSkipsDocsConfigAndPDF(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"README.md":       "# Heading treated previously as python comment\n\n`main: any` and `console.log('x')` and `TODO: docs`\n",
		"notes.txt":       "TODO: plain text\nexcept Exception: pass\ninterface{}\n",
		"config.json":     "{\"note\": \"TODO: config\", \"example\": \"x: any\"}\n",
		"config.yaml":     "# YAML section header\nkey: value\n",
		"config.yml":      "# YML comment\nkey: value\n",
		"pyproject.toml":  "# TOML comment\nname = \"demo\"\n",
		"manual/guide.pdf": "%PDF-1.4\n# fake comment in pdf\n: any\n\x00binary",
	}
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	diffs, err := ScanRepoFilesWithExcludes(root, nil, nil)
	if err != nil {
		t.Fatalf("ScanRepoFilesWithExcludes failed: %v", err)
	}
	for _, fd := range diffs {
		if strings.HasSuffix(fd.Path, ".pdf") {
			t.Fatalf("expected binary .pdf file to be skipped by ScanRepoFilesWithExcludes, got %+v", fd.Path)
		}
	}

	deslopRes, err := RunDeslop(DeslopConfig{Diffs: diffs})
	if err != nil {
		t.Fatalf("RunDeslop failed: %v", err)
	}
	if len(deslopRes.Findings) != 0 {
		t.Fatalf("expected 0 deslop findings on docs/config/pdf, got %+v", deslopRes.Findings)
	}
	csRes, csErr := RunCommentSicko(CommentSickoConfig{Diffs: diffs})
	if csErr != nil {
		t.Fatalf("RunCommentSicko failed: %v", csErr)
	}
	if len(csRes.Findings) != 0 {
		t.Fatalf("expected 0 comment-sicko findings on docs/config/pdf, got %+v", csRes.Findings)
	}
	for _, fd := range diffs {
		if stdFindings := auditFileStandards(fd); len(stdFindings) != 0 {
			t.Fatalf("expected 0 standards findings on %s, got %+v", fd.Path, stdFindings)
		}
	}
}

func TestPythonDocstringAndLanguageSpecificRules(t *testing.T) {
	pyDocstring := FileDiff{
		Path: "tests/test_ocr_parse_cli.py",
		AllLines: []DiffLine{
			{Kind: DiffAdded, LineNum: 1, Content: `"""CLI tests for scripts/ocr_parse.py.`},
			{Kind: DiffAdded, LineNum: 2, Content: ``},
			{Kind: DiffAdded, LineNum: 3, Content: `Locks in the documented behavior of the catch-all in ` + "`main`" + `: any parse failure`},
			{Kind: DiffAdded, LineNum: 4, Content: `or console.log('noise') mention inside prose must never trigger JS/TS deslop.`},
			{Kind: DiffAdded, LineNum: 5, Content: `"""`},
			{Kind: DiffAdded, LineNum: 6, Content: `def compute_midpoint(total: int) -> int:`},
			{Kind: DiffAdded, LineNum: 7, Content: `    return total // 2`},
		},
	}
	pyDocstring.AddedLines = append([]DiffLine(nil), pyDocstring.AllLines...)

	pyRes, err := RunDeslop(DeslopConfig{Diffs: []FileDiff{pyDocstring}})
	if err != nil {
		t.Fatalf("RunDeslop python docstring failed: %v", err)
	}
	if len(pyRes.Findings) != 0 {
		t.Fatalf("expected 0 deslop findings on Python docstring & floor division, got %+v", pyRes.Findings)
	}
	csPyRes, csPyErr := RunCommentSicko(CommentSickoConfig{Diffs: []FileDiff{pyDocstring}})
	if csPyErr != nil {
		t.Fatalf("RunCommentSicko python docstring failed: %v", csPyErr)
	}
	if len(csPyRes.Findings) != 0 {
		t.Fatalf("expected 0 comment-sicko findings on Python docstring & floor division, got %+v", csPyRes.Findings)
	}

	// Cross-language rule isolation:
	// - `.ts` catches `: any` & `console.log`, NOT `except: pass`
	// - `.go` catches `fmt.Println` & `interface{}`, NOT `: any` (unless Go syntax)
	// - `.py` catches `except Exception: pass`, NOT `: any` / `interface{}` / `console.log`
	mixed := []FileDiff{
		{
			Path: "app.py",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 1, Content: `def run(x: object) -> None:`},
				{Kind: DiffAdded, LineNum: 2, Content: `    print("val: any", interface_name="eth0")`},
				{Kind: DiffAdded, LineNum: 3, Content: `    except Exception: pass`},
			},
		},
		{
			Path: "web.ts",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 1, Content: `export function f(x: any) { console.log(x); }`},
			},
		},
		{
			Path: "srv.go",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 1, Content: `func f(v interface{}) { fmt.Println(v) }`},
			},
		},
	}
	for i := range mixed {
		mixed[i].AllLines = mixed[i].AddedLines
	}

	res, err := RunDeslop(DeslopConfig{Diffs: mixed})
	if err != nil {
		t.Fatalf("RunDeslop mixed failed: %v", err)
	}
	pyCount, tsCount, goCount := 0, 0, 0
	for _, f := range res.Findings {
		switch f.File {
		case "app.py":
			pyCount++
			if !strings.Contains(f.Summary, "swallowed") && !strings.Contains(f.Summary, "empty catch") && !strings.Contains(f.Summary, "ignored error") {
				t.Fatalf("unexpected non-except finding in app.py: %+v", f)
			}
		case "web.ts":
			tsCount++
		case "srv.go":
			goCount++
		}
	}
	if pyCount != 1 || tsCount < 2 || goCount < 2 {
		t.Fatalf("unexpected language-bound counts py=%d ts=%d go=%d; findings=%+v", pyCount, tsCount, goCount, res.Findings)
	}
}

func TestPythonDocstringIndentationNotFlaggedAsDeepNesting(t *testing.T) {
	pySource := strings.Join([]string{
		`def build_docs():`,
		`    """Top-level docstring:`,
		`                        Twenty spaces inside triple double quote.`,
		`    """`,
		`    raw_doc = r"""`,
		`                        Twenty spaces inside raw r-docstring.`,
		`    """`,
		`    fmt_doc = f"""`,
		`                        Twenty spaces inside f-string docstring.`,
		`    """`,
		`    fr_doc = fr"""`,
		`                        Twenty spaces inside fr-string docstring.`,
		`    """`,
		`    single_doc = '''`,
		`                            Twenty-eight spaces inside triple single quote.`,
		`    '''`,
		`    return raw_doc + fmt_doc + fr_doc + single_doc`,
	}, "\n")

	fd := fileDiffFromContent("pkg/guide.py", pySource)
	res, err := RunDeslop(DeslopConfig{Diffs: []FileDiff{fd}})
	if err != nil {
		t.Fatalf("RunDeslop error: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 deslop findings on deeply indented docstrings, got %+v", res.Findings)
	}
	csRes, err := RunCommentSicko(CommentSickoConfig{Diffs: []FileDiff{fd}})
	if err != nil {
		t.Fatalf("RunCommentSicko error: %v", err)
	}
	if len(csRes.Findings) != 0 {
		t.Fatalf("expected 0 comment-sicko findings on deeply indented docstrings, got %+v", csRes.Findings)
	}

	// Real 5-level nested executable Python code must still be flagged.
	deepCode := strings.Join([]string{
		`def deep(a, b, c, d):`,
		`    if a:`,
		`        if b:`,
		`            if c:`,
		`                if d:`,
		`                    return 1`,
	}, "\n")
	deepRes, err := RunDeslop(DeslopConfig{Diffs: []FileDiff{fileDiffFromContent("pkg/deep.py", deepCode)}})
	if err != nil {
		t.Fatalf("RunDeslop deep code error: %v", err)
	}
	if !hasFindingContaining(deepRes.Findings, "deep nesting depth 5") {
		t.Fatalf("expected real 5-level Python code to trigger deep nesting depth 5, got %+v", deepRes.Findings)
	}
}

func TestPartialDiffHunkInsideDocstringWithAndWithoutRepoHydration(t *testing.T) {
	// Case A: RepoRoot exists on disk; unified diff hunk lies entirely inside a long
	// Python docstring with NO opening or closing triple quotes anywhere in the hunk.
	repoDir := t.TempDir()
	fullPy := strings.Join([]string{
		`def run():`,
		`    """Header line`,
		`    Line 3`,
		`    Line 4`,
		`                        Line 5 existing 24-space example`,
		`                        Line 6 newly added 24-space YAML example`,
		`    Line 7`,
		`    """`,
		`    return 1`,
	}, "\n")
	pyPath := filepath.Join(repoDir, "app", "doc_example.py")
	if err := os.MkdirAll(filepath.Dir(pyPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(pyPath, []byte(fullPy), 0o644); err != nil {
		t.Fatalf("write py file: %v", err)
	}

	hunkOnlyDiff := strings.Join([]string{
		"diff --git a/app/doc_example.py b/app/doc_example.py",
		"--- a/app/doc_example.py",
		"+++ b/app/doc_example.py",
		"@@ -4,3 +4,4 @@",
		"     Line 4",
		"                         Line 5 existing 24-space example",
		"+                        Line 6 newly added 24-space YAML example",
		"     Line 7",
	}, "\n")

	mat, err := RunReview(context.Background(), ReviewRequest{
		Target:   "hydrated-hunk",
		RawDiff:  hunkOnlyDiff,
		RepoRoot: repoDir,
	})
	if err != nil {
		t.Fatalf("RunReview error: %v", err)
	}
	for _, lr := range mat.Layers {
		if lr.Layer == domain.LayerDeslop || lr.Layer == domain.LayerCommentSicko {
			if len(lr.Findings) != 0 {
				t.Fatalf("expected 0 findings on hydrated partial docstring hunk in %s, got %+v", lr.Layer, lr.Findings)
			}
		}
	}

	// Case B: Pure RawDiff with NO RepoRoot on disk; hunk starts inside an existing
	// docstring with 20+ space indented lines, closes with """ (even after apostrophe prose),
	// and subsequent real code contains `except Exception: pass` which MUST still be flagged.
	closingHunkDiff := strings.Join([]string{
		"diff --git a/app/only_raw.py b/app/only_raw.py",
		"--- a/app/only_raw.py",
		"+++ b/app/only_raw.py",
		"@@ -10,5 +10,9 @@",
		"     existing docstring text",
		"+                        # looks like nested comment in docstring",
		"+                        twenty_four_space_doc_example: value",
		"+    It won't break.\"\"\"",
		"+    try:",
		"+        risky()",
		"+    except Exception: pass",
	}, "\n")

	rawRes, err := RunDeslop(DeslopConfig{RawDiff: closingHunkDiff})
	if err != nil {
		t.Fatalf("RunDeslop closingHunkDiff error: %v", err)
	}
	if hasFindingContaining(rawRes.Findings, "deep nesting") {
		t.Fatalf("expected 0 deep nesting findings on closing docstring hunk, got %+v", rawRes.Findings)
	}
	if !hasFindingContaining(rawRes.Findings, "empty catch") {
		t.Fatalf("expected real except: pass after closing \"\"\" to be flagged, got %+v", rawRes.Findings)
	}
	csRawRes, err := RunCommentSicko(CommentSickoConfig{RawDiff: closingHunkDiff})
	if err != nil {
		t.Fatalf("RunCommentSicko closingHunkDiff error: %v", err)
	}
	if len(csRawRes.Findings) != 0 {
		t.Fatalf("expected 0 comment-sicko findings inside closing docstring hunk, got %+v", csRawRes.Findings)
	}
}

func TestDetectIndentUnitIgnoresDocstringIndentation(t *testing.T) {
	// A 4-space Python hunk whose docstring contains 6-space and 10-space YAML examples
	// plus an ordinary depth-3 (12-space) code line must keep indentUnit=4 (depth 3 <= 4).
	diffText := strings.Join([]string{
		"diff --git a/pkg/parser.py b/pkg/parser.py",
		"--- a/pkg/parser.py",
		"+++ b/pkg/parser.py",
		"@@ -1,2 +1,11 @@",
		" def parse(items):",
		"+    \"\"\"Example YAML:",
		"+      two_plus_four_spaces: 1",
		"+      nested_6_spaces: true",
		"+          nested_10_spaces: false",
		"+    \"\"\"",
		"+    for item in items:",
		"+        if item:",
		"+            return item",
	}, "\n")

	res, err := RunDeslop(DeslopConfig{RawDiff: diffText})
	if err != nil {
		t.Fatalf("RunDeslop error: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected indentUnit=4 (ignoring docstring spaces) and 0 findings, got %+v", res.Findings)
	}
}

func TestMultilineBlockCommentAndBacktickStringsNotDeepNesting(t *testing.T) {
	tsBlock := fileDiffFromContent("web/helper.ts", strings.Join([]string{
		`/**`,
		`                    JSDoc body without leading asterisks`,
		`                        extra indented example`,
		` */`,
		`export function ok(): number { return 1; }`,
	}, "\n"))

	goRaw := fileDiffFromContent("pkg/sql.go", strings.Join([]string{
		`package pkg`,
		``,
		`func query() string {`,
		"\treturn `",
		`                        SELECT id, name`,
		`                        -- // not a comment`,
		`                        # not a hash comment`,
		`                        FROM items`,
		"\t`",
		`}`,
	}, "\n"))

	tsBacktick := fileDiffFromContent("web/tpl.ts", strings.Join([]string{
		`export const tpl = ` + "`",
		`                        SELECT 1`,
		`                        // not a comment inside template literal`,
		"` + \"ok\";",
	}, "\n"))

	res, err := RunDeslop(DeslopConfig{Diffs: []FileDiff{tsBlock, goRaw, tsBacktick}})
	if err != nil {
		t.Fatalf("RunDeslop multiline comment/backtick error: %v", err)
	}
	if hasFindingContaining(res.Findings, "deep nesting") {
		t.Fatalf("expected 0 deep nesting findings in multiline block comment/backtick strings, got %+v", res.Findings)
	}

	csRes, err := RunCommentSicko(CommentSickoConfig{Diffs: []FileDiff{goRaw, tsBacktick}})
	if err != nil {
		t.Fatalf("RunCommentSicko backtick error: %v", err)
	}
	if len(csRes.Findings) != 0 {
		t.Fatalf("expected 0 comment-sicko findings inside multiline backtick strings, got %+v", csRes.Findings)
	}
}
