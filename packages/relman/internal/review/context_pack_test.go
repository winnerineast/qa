package review

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestBuildChangeContextPackGoPythonTS(t *testing.T) {
	repoDir := t.TempDir()
	files := map[string]string{
		"pkg/billing.go": strings.Join([]string{
			`package pkg`,
			``,
			`// ProcessPayment validates and records a charge.`,
			`func ProcessPayment(amount int) error {`,
			`	if amount <= 0 {`,
			`		return nil`,
			`	}`,
			`	return nil`,
			`}`,
		}, "\n"),
		"pkg/handler.go": strings.Join([]string{
			`package pkg`,
			``,
			`func HandleCheckout() error {`,
			`	return ProcessPayment(100)`,
			`}`,
		}, "\n"),
		"pkg/billing_test.go": `package pkg` + "\n" + `import "testing"` + "\n" + `func TestBilling(t *testing.T) { _ = ProcessPayment(1) }` + "\n",
		".venv/lib/ignored.py": `ProcessPayment(999)` + "\n",
		"services/auth_service.py": strings.Join([]string{
			`def verify_session(token: str) -> bool:`,
			`    if not token:`,
			`        return False`,
			`    return token.startswith("ok")`,
			``,
			`def helper():`,
			`    return True`,
		}, "\n"),
		"services/api.py": strings.Join([]string{
			`from auth_service import verify_session`,
			``,
			`def endpoint(tok: str) -> bool:`,
			`    return verify_session(tok)`,
		}, "\n"),
		"tests/test_auth_service.py": `def test_verify(): assert True` + "\n",
		"web/session.ts": strings.Join([]string{
			`export function checkRole(role: string): boolean {`,
			`    return role === "admin";`,
			`}`,
		}, "\n"),
		"web/page.ts": strings.Join([]string{
			`import { checkRole } from "./session";`,
			`export function render() { return checkRole("user"); }`,
		}, "\n"),
		"web/session.test.ts": `test("role", () => {});` + "\n",
	}
	for rel, body := range files {
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	rawDiff := strings.Join([]string{
		"diff --git a/pkg/billing.go b/pkg/billing.go",
		"--- a/pkg/billing.go",
		"+++ b/pkg/billing.go",
		"@@ -4,3 +4,3 @@",
		"-func ProcessPayment(amount int) error {",
		"+func ProcessPayment(amount int, currency string) error {",
		" \tif amount <= 0 {",
		" \t\treturn nil",
		"diff --git a/services/auth_service.py b/services/auth_service.py",
		"--- a/services/auth_service.py",
		"+++ b/services/auth_service.py",
		"@@ -1,4 +1,4 @@",
		" def verify_session(token: str) -> bool:",
		"     if not token:",
		"-        return True",
		"+        return False",
		"     return token.startswith(\"ok\")",
		"diff --git a/web/session.ts b/web/session.ts",
		"--- a/web/session.ts",
		"+++ b/web/session.ts",
		"@@ -1,3 +1,3 @@",
		" export function checkRole(role: string): boolean {",
		"-    return role === \"user\";",
		"+    return role === \"admin\";",
		" }",
	}, "\n")

	pack, err := BuildChangeContextPack(context.Background(), ContextPackConfig{
		RepoRoot: repoDir,
		RawDiff:  rawDiff,
	})
	if err != nil {
		t.Fatalf("BuildChangeContextPack error: %v", err)
	}
	if pack.PromptBudgetBytes != defaultPromptBudgetBytes {
		t.Fatalf("default PromptBudgetBytes = %d, want %d", pack.PromptBudgetBytes, defaultPromptBudgetBytes)
	}
	if pack.FileLineBounds["pkg/billing.go"] != 9 {
		t.Fatalf("FileLineBounds[pkg/billing.go] = %d, want 9", pack.FileLineBounds["pkg/billing.go"])
	}

	byName := make(map[string]SymbolContext, len(pack.Symbols))
	for _, s := range pack.Symbols {
		byName[s.Name] = s
	}

	goSym, ok := byName["ProcessPayment"]
	if !ok {
		t.Fatalf("missing Go SymbolContext ProcessPayment; got %+v", pack.Symbols)
	}
	if goSym.BreakingDelta == "" || !strings.Contains(goSym.Definition, "func ProcessPayment") {
		t.Fatalf("expected BreakingDelta and Definition on ProcessPayment, got %+v", goSym)
	}
	if len(goSym.Callers) != 1 || goSym.Callers[0].File != "pkg/handler.go" {
		t.Fatalf("expected 1 caller pkg/handler.go (excluding .venv & tests), got %+v", goSym.Callers)
	}
	if !slices.Contains(goSym.RelatedTests, "pkg/billing_test.go") {
		t.Fatalf("expected pkg/billing_test.go in RelatedTests, got %+v", goSym.RelatedTests)
	}

	pySym, ok := byName["verify_session"]
	if !ok {
		t.Fatalf("missing Python SymbolContext verify_session; got %+v", pack.Symbols)
	}
	if len(pySym.Callers) != 1 || pySym.Callers[0].File != "services/api.py" {
		t.Fatalf("expected Python caller services/api.py, got %+v", pySym.Callers)
	}
	if !slices.Contains(pySym.RelatedTests, "tests/test_auth_service.py") {
		t.Fatalf("expected tests/test_auth_service.py in RelatedTests, got %+v", pySym.RelatedTests)
	}

	tsSym, ok := byName["checkRole"]
	if !ok {
		t.Fatalf("missing TS SymbolContext checkRole; got %+v", pack.Symbols)
	}
	if len(tsSym.Callers) != 1 || tsSym.Callers[0].File != "web/page.ts" {
		t.Fatalf("expected TS caller web/page.ts, got %+v", tsSym.Callers)
	}
	if !slices.Contains(tsSym.RelatedTests, "web/session.test.ts") {
		t.Fatalf("expected web/session.test.ts in RelatedTests, got %+v", tsSym.RelatedTests)
	}
	if !slices.Contains(pack.RiskSurfaces, SurfaceAuth) || !slices.Contains(pack.RiskSurfaces, SurfaceAPIContract) {
		t.Fatalf("expected auth and api-contract risk surfaces, got %+v", pack.RiskSurfaces)
	}

	// Verify offline diff-only FileLineBounds without disk RepoRoot.
	offlinePack, err := BuildChangeContextPack(context.Background(), ContextPackConfig{RawDiff: rawDiff})
	if err != nil {
		t.Fatalf("offline BuildChangeContextPack error: %v", err)
	}
	if offlinePack.FileLineBounds["pkg/billing.go"] < 4 {
		t.Fatalf("expected offline FileLineBounds from diff hunk line numbers, got %+v", offlinePack.FileLineBounds)
	}
}

func TestDetectRiskSurfacesAllDomains(t *testing.T) {
	diffs := []FileDiff{
		{
			Path:       "internal/auth/jwt.go",
			AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 10, Content: `func RequireJWT() {}`}},
		},
		{
			Path:       "internal/store/migrate.go",
			AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 20, Content: `db.Exec("DELETE FROM users")`}},
		},
		{
			Path:       "internal/worker/pool.go",
			AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 30, Content: `go processQueue(ch)`}},
		},
		{
			Path:       "api/routes.go",
			AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 40, Content: `http.HandleFunc("/v1/pay", payHandler)`}},
		},
		{
			Path:       ".github/workflows/deploy.yml",
			AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 5, Content: `env: CF_LEVEL: "2"`}},
		},
	}

	got := DetectRiskSurfaces(diffs, nil)
	want := []RiskSurface{
		SurfaceAuth,
		SurfacePersistence,
		SurfaceConcurrency,
		SurfaceAPIContract,
		SurfaceIaCSecurity,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("DetectRiskSurfaces = %v, want %v", got, want)
	}
}

func TestBuildChangeContextPackCapsSymbolsAndSkipsUnconfiguredNeeds(t *testing.T) {
	t.Setenv("RELMAN_INTERROGATE_BASE_URL", "")
	t.Setenv("RELMAN_INTERROGATE_MODEL", "")

	selected := map[domain.ReviewLayer]bool{
		domain.LayerDeslop:         true,
		domain.LayerInterrogate:    true,
		domain.LayerBlastRadius:    true,
		domain.LayerStructuredAxis: true,
	}
	if needsContextPack(selected, ReviewRequest{}) {
		t.Fatal("expected needsContextPack=false when LayerInterrogate has no runners, configs, or candidates")
	}
	if !needsContextPack(selected, ReviewRequest{Interrogate: InterrogateConfig{Candidates: []CandidateFinding{{Summary: "test"}}}}) {
		t.Fatal("expected needsContextPack=true when LayerInterrogate has candidates")
	}

	var src strings.Builder
	src.WriteString("package big\n\n")
	var diffLines []DiffLine
	for i := 1; i <= 100; i++ {
		lineText := fmt.Sprintf("func ExportedOp%03d() int { return %d }", i, i)
		src.WriteString(lineText + "\n")
		diffLines = append(diffLines, DiffLine{Kind: DiffAdded, LineNum: i + 2, Content: lineText})
	}
	pack, err := BuildChangeContextPack(context.Background(), ContextPackConfig{
		Diffs: []FileDiff{{Path: "big/ops.go", RawContent: src.String(), AddedLines: diffLines, AllLines: diffLines}},
		RepoFiles: []RepoFile{
			{Path: "big/ops.go", Content: src.String()},
			{Path: "big/caller.go", Content: "package big\nfunc Run() int { return ExportedOp001() }\n"},
		},
	})
	if err != nil {
		t.Fatalf("BuildChangeContextPack large cap error: %v", err)
	}
	if len(pack.Symbols) != defaultMaxContextSymbols {
		t.Fatalf("expected symbol extraction capped at %d, got %d", defaultMaxContextSymbols, len(pack.Symbols))
	}
	if len(pack.Symbols[0].Callers) == 0 {
		t.Fatalf("expected first capped symbol to retain caller extraction")
	}
}
