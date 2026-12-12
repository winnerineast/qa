package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndMatchExternalLensesWithIff(t *testing.T) {
	tmp := t.TempDir()
	yamlPath := filepath.Join(tmp, "lenses.yaml")
	yamlContent := `
lenses:
  - id: py-raw-sql
    surface: persistence
    title: Python Raw SQL Guard
    enabled: true
    iff:
      extensions: [".py"]
      pathGlobs: ["app/**"]
      surfaces: ["persistence"]
      symbolRegex: "execute"
    checklist:
      - Always bind SQL parameters instead of f-strings.
  - id: disabled-lens
    surface: auth
    title: Disabled Auth Lens
    enabled: false
    checklist:
      - Should never activate.
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	lenses, err := LoadExternalLenses(yamlPath)
	if err != nil {
		t.Fatalf("LoadExternalLenses(yaml): %v", err)
	}
	if len(lenses) != 2 {
		t.Fatalf("expected 2 loaded lenses, got %d", len(lenses))
	}

	matchingPack := ChangeContextPack{
		Diffs: []FileDiff{{
			Path:       "app/db.py",
			AddedLines: []DiffLine{{LineNum: 4, Content: "cursor.execute(query)"}},
		}},
		RiskSurfaces: []RiskSurface{SurfacePersistence},
	}
	rendered, err := RenderPromptContextWithExternalLenses(matchingPack, lenses, "PR-1", "Harden DB", 8192)
	if err != nil {
		t.Fatalf("RenderPromptContextWithExternalLenses: %v", err)
	}
	if !strings.Contains(rendered.SystemPrompt, "Python Raw SQL Guard") {
		t.Fatalf("expected matching external lens in system prompt:\n%s", rendered.SystemPrompt)
	}
	if strings.Contains(rendered.SystemPrompt, "Disabled Auth Lens") {
		t.Fatalf("disabled lens leaked into system prompt")
	}
	if !strings.Contains(rendered.SystemPrompt, "Persistence & Query Safety Lens") {
		t.Fatalf("built-in persistence lens missing:\n%s", rendered.SystemPrompt)
	}

	goPack := ChangeContextPack{
		Diffs: []FileDiff{{
			Path:       "app/db.go",
			AddedLines: []DiffLine{{LineNum: 4, Content: "db.Exec(query)"}},
		}},
		RiskSurfaces: []RiskSurface{SurfacePersistence},
	}
	matchedGo, err := MatchExternalLenses(goPack, lenses)
	if err != nil {
		t.Fatalf("MatchExternalLenses(goPack): %v", err)
	}
	if len(matchedGo) != 0 {
		t.Fatalf("expected 0 external lenses on .go file with .py [iff], got %+v", matchedGo)
	}

	jsonPath := filepath.Join(tmp, "lenses.json")
	if err := os.WriteFile(jsonPath, []byte(`[{"id":"js-ext","surface":"auth","title":"JS Auth","checklist":["Check CSRF"]}]`), 0o600); err != nil {
		t.Fatalf("write json: %v", err)
	}
	jsonLenses, err := LoadExternalLenses(jsonPath)
	if err != nil || len(jsonLenses) != 1 || jsonLenses[0].Title != "JS Auth" {
		t.Fatalf("LoadExternalLenses(json) = (%+v, %v)", jsonLenses, err)
	}
	missing, err := LoadExternalLenses(filepath.Join(tmp, "missing.yaml"))
	if err != nil || missing != nil {
		t.Fatalf("missing lenses file expected (nil, nil), got (%+v, %v)", missing, err)
	}
}
