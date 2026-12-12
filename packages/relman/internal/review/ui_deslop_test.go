package review

import (
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestRunDeslopDetectsLLMUI_Smells(t *testing.T) {
	rawDiff := strings.Join([]string{
		"diff --git a/web/HeroPage.tsx b/web/HeroPage.tsx",
		"--- /dev/null",
		"+++ b/web/HeroPage.tsx",
		"@@ -0,0 +1,14 @@",
		"+export function HeroPage() {",
		"+  return (",
		"+    <div className=\"bg-gradient-to-r from-purple-600 to-indigo-500 backdrop-blur-md shadow-purple-500/30\">",
		"+      <span className=\"font-mono\">01 // OVERVIEW - ACTIVE</span>",
		"+      <span className=\"animate-pulse\">LIVE</span>",
		"+      <h1>🚀 Next-Generation AI-Powered Platform</h1>",
		"+      <p>Unleash the power of our 100% browser-local workflow, built with React Hooks.</p>",
		"+      <button type=\"button\">✨ Get Started</button>",
		"+      <div className=\"rounded-xl border-t-4 border-t-purple-500 p-4\">Card</div>",
		"+    </div>",
		"+  );",
		"+}",
		"diff --git a/web/styles.css b/web/styles.css",
		"--- /dev/null",
		"+++ b/web/styles.css",
		"@@ -0,0 +1,5 @@",
		"+.metric-card {",
		"+  border-radius: 12px;",
		"+  border-top: 4px solid #8b5cf6;",
		"+  background: linear-gradient(135deg, #8b5cf6, #6366f1);",
		"+  backdrop-filter: blur(12px);",
		"+}",
	}, "\n")

	res, err := RunDeslop(DeslopConfig{RawDiff: rawDiff})
	if err != nil {
		t.Fatalf("RunDeslop error: %v", err)
	}
	if res.Verdict != domain.LayerFail && len(res.Findings) == 0 {
		t.Fatalf("expected UI slop findings, got %+v", res)
	}

	wantRules := []string{
		"eyebrow-label",
		"context-leakage",
		"decorative-live-badge",
		"emoji-as-icon",
		"purple-glow-slop",
		"card-top-accent-bar",
		"hype-copy",
	}
	for _, want := range wantRules {
		if !hasFindingContaining(res.Findings, want) {
			t.Errorf("expected UI deslop finding containing %q, got: %+v", want, res.Findings)
		}
	}
}

func TestRunDeslopCleanUIAndExclusions(t *testing.T) {
	rawDiff := strings.Join([]string{
		"diff --git a/web/Dashboard.tsx b/web/Dashboard.tsx",
		"--- /dev/null",
		"+++ b/web/Dashboard.tsx",
		"@@ -0,0 +1,11 @@",
		"+export function Dashboard() {",
		"+  const docsUrl = \"https://example.com/docs\";",
		"+  // 01 // OVERVIEW comment only should be ignored",
		"+  return (",
		"+    <main className=\"bg-white text-slate-900\">",
		"+      <h1>Inventory Summary</h1>",
		"+      <a href={docsUrl}>View Documentation</a>",
		"+      <button type=\"button\">Create Item</button>",
		"+    </main>",
		"+  );",
		"+}",
		"diff --git a/web/HeroPage.test.tsx b/web/HeroPage.test.tsx",
		"--- /dev/null",
		"+++ b/web/HeroPage.test.tsx",
		"@@ -0,0 +1,4 @@",
		"+export const sample = () => (",
		"+  <button>🚀 Unleash the power of AI</button>",
		"+);",
		"diff --git a/web/fixtures/mock.html b/web/fixtures/mock.html",
		"--- /dev/null",
		"+++ b/web/fixtures/mock.html",
		"@@ -0,0 +1,3 @@",
		"+<span class=\"animate-pulse\">LIVE</span>",
		"+<p>Built with React Hooks</p>",
		"diff --git a/pkg/handler.go b/pkg/handler.go",
		"--- /dev/null",
		"+++ b/pkg/handler.go",
		"@@ -0,0 +1,4 @@",
		"+package pkg",
		"+func Msg() string {",
		"+	return \"Built with React Hooks\"",
		"+}",
	}, "\n")

	res, err := RunDeslop(DeslopConfig{RawDiff: rawDiff})
	if err != nil {
		t.Fatalf("RunDeslop error: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings on clean UI / excluded paths, got: %+v", res.Findings)
	}
}
