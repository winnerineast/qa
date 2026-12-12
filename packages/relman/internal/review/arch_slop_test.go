package review

import (
	"fmt"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestArchSlopFieldLeakAndAntiGamingExemptions(t *testing.T) {
	diffs := []FileDiff{
		fileDiffFromContent("queue/queue.go", strings.Join([]string{
			"package queue",
			"",
			"type Queue struct {",
			"\tlimit int",
			"\titems []string",
			"}",
			"",
			"func NewQueue(limit int) *Queue {",
			"\tq := &Queue{}",
			"\tq.limit = limit",
			"\treturn q",
			"}",
			"",
			"func (q *Queue) Push(v string) {",
			"\tif len(q.items) < q.limit {",
			"\t\tq.items = append(q.items, v)",
			"\t}",
			"}",
			"",
			"func (q *Queue) Items() []string {",
			"\treturn q.items",
			"}",
			"",
			"func (q *Queue) Limit() int {",
			"\treturn q.limit",
			"}",
			"",
			"type PlainDTO struct {",
			"\tLabel string",
			"\tTotal int",
			"}",
		}, "\n")),
		fileDiffFromContent("app/worker.go", strings.Join([]string{
			"package app",
			"",
			"import \"example.com/queue\"",
			"",
			"func RunWorker(q *queue.Queue, dto *queue.PlainDTO) int {",
			"\tq.Items()[0] = \"mutated\"",
			"\tdto.Total++",
			"\treturn q.Limit()",
			"}",
		}, "\n")),
	}

	findings := evaluateArchSlop(diffs, "", nil)
	var leaks []domain.ReviewFinding
	for _, f := range findings {
		if strings.HasPrefix(f.Key, "field-leak:") {
			leaks = append(leaks, f)
		}
	}
	if len(leaks) != 1 {
		t.Fatalf("expected exactly 1 field-leak finding (Queue.items via Items), got %d: %+v", len(leaks), leaks)
	}
	if leaks[0].Key != "field-leak:queue::Queue.items" {
		t.Fatalf("unexpected field-leak key %q", leaks[0].Key)
	}
	if !strings.Contains(leaks[0].Summary, "Items") {
		t.Fatalf("expected getter wrapper name in summary, got %q", leaks[0].Summary)
	}
}

func TestArchSlopShallowModuleIgnoresPaddingWrappers(t *testing.T) {
	diffs := []FileDiff{
		fileDiffFromContent("api/service.go", strings.Join([]string{
			"package api",
			"",
			"func Op1(v string) string { if v == \"\" { return \"1\" }; return v }",
			"func Op2(v string) string { if v == \"\" { return \"2\" }; return v }",
			"func Op3(v string) string { if v == \"\" { return \"3\" }; return v }",
			"func Op4(v string) string { if v == \"\" { return \"4\" }; return v }",
			"func Op5(v string) string { if v == \"\" { return \"5\" }; return v }",
			"func Op6(v string) string { if v == \"\" { return \"6\" }; return v }",
			"func Op7(v string) string { if v == \"\" { return \"7\" }; return v }",
			"func Op8(v string) string { if v == \"\" { return \"8\" }; return v }",
			"",
			"func noop1() {}",
			"func noop2() int { return 0 }",
			"func noop3() string { return \"\" }",
			"func fwd1(v string) string { return Op1(v) }",
			"func fwd2(v string) string { return Op2(v) }",
			"func fwd3(v string) string { return Op3(v) }",
			"func fwd4(v string) string { return Op4(v) }",
			"func fwd5(v string) string { return Op5(v) }",
			"func fwd6(v string) string { return Op6(v) }",
			"func fwd7(v string) string { return Op7(v) }",
		}, "\n")),
		fileDiffFromContent("app/main.go", strings.Join([]string{
			"package app",
			"",
			"import \"example.com/api\"",
			"",
			"func CallAll() string {",
			"\treturn api.Op1(\"a\") + api.Op2(\"a\") + api.Op3(\"a\") + api.Op4(\"a\") + api.Op5(\"a\") + api.Op6(\"a\") + api.Op7(\"a\") + api.Op8(\"a\")",
			"}",
		}, "\n")),
	}

	findings := evaluateArchSlop(diffs, "", nil)
	if !hasFindingContaining(findings, "shallow-module") || !hasFindingContaining(findings, "api") {
		t.Fatalf("expected shallow-module finding even when padded with noop/forwarding wrappers, got %+v", findings)
	}
}

func TestArchSlopTangleAllowSubsetAndPhysicalLayout(t *testing.T) {
	tangleDiffs := []FileDiff{
		fileDiffFromContent("pkga/a.go", strings.Join([]string{
			"package pkga",
			"",
			"import \"example.com/pkgb\"",
			"",
			"func RunA(n int) int {",
			"\tif n <= 0 { return 0 }",
			"\treturn pkgb.RunB(n - 1)",
			"}",
		}, "\n")),
		fileDiffFromContent("pkgb/b.go", strings.Join([]string{
			"package pkgb",
			"",
			"import \"example.com/pkga\"",
			"",
			"func RunB(n int) int {",
			"\tif n <= 0 { return 0 }",
			"\treturn pkga.RunA(n - 1)",
			"}",
		}, "\n")),
	}

	tangles := evaluateArchSlop(tangleDiffs, "", nil)
	var tangleKey string
	for _, f := range tangles {
		if strings.HasPrefix(f.Key, "tangle:") {
			tangleKey = f.Key
		}
	}
	if tangleKey == "" {
		t.Fatalf("expected cross-package tangle finding, got %+v", tangles)
	}
	superset, err := ParseAllowList(fmt.Sprintf("structured-review %s,pkgc::Extra\n", tangleKey))
	if err != nil {
		t.Fatalf("ParseAllowList: %v", err)
	}
	if !superset.IsAllowed(domain.ReviewFinding{Layer: domain.LayerStructuredAxis, Key: tangleKey}) {
		t.Fatalf("expected monotonic allowlist subset match for key %q", tangleKey)
	}

	var longLines []string
	longLines = append(longLines, "package big")
	for i := 0; i < 2005; i++ {
		longLines = append(longLines, fmt.Sprintf("var v%d = %d", i, i))
	}
	var wideDiffs []FileDiff
	wideDiffs = append(wideDiffs, fileDiffFromContent("big/huge.go", strings.Join(longLines, "\n")))
	for i := 0; i < 16; i++ {
		wideDiffs = append(wideDiffs, fileDiffFromContent(fmt.Sprintf("wide/f%02d.go", i), fmt.Sprintf("package wide\nvar x%d = %d\n", i, i)))
	}

	layout := evaluateArchSlop(wideDiffs, "", nil)
	if !hasFindingContaining(layout, "long-file") || !hasFindingContaining(layout, "wide-directory") {
		t.Fatalf("expected both long-file and wide-directory findings, got %+v", layout)
	}
}
