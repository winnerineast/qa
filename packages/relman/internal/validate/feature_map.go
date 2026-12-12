// Package validate note (feature_map.go): frozen for standalone Gate-Only compatibility.
// Full-Suite deployments delegate Feature Map execution to the Sovereign Lab and import proof-receipt.v1.
package validate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// FeatureRecipe represents a parsed behavior-level Feature Map entry.
type FeatureRecipe struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	SubFeatures []string `json:"subFeatures,omitempty"`
	Routes      []string `json:"routes,omitempty"`
	Selectors   []string `json:"selectors,omitempty"`
	EntrySteps  []string `json:"entrySteps,omitempty"`
	Steps       []string `json:"steps,omitempty"`
	Gotchas     []string `json:"gotchas,omitempty"`
}

// DriftStatus is the strict tri-state outcome of an anti-rot Feature Map drift audit.
type DriftStatus string

const (
	DriftStatusClean   DriftStatus = "clean"
	DriftStatusChanged DriftStatus = "changed"
	DriftStatusBlocked DriftStatus = "blocked"
)

// RecipeDrift records missing routes or selectors for a single FeatureRecipe.
type RecipeDrift struct {
	RecipeID         string   `json:"recipeId"`
	Title            string   `json:"title"`
	MissingRoutes    []string `json:"missingRoutes,omitempty"`
	MissingSelectors []string `json:"missingSelectors,omitempty"`
}

// DriftAuditResult summarizes anti-rot verification between Feature Map recipes and product source code.
type DriftAuditResult struct {
	Status           DriftStatus                  `json:"status"`
	RecipesChecked   int                          `json:"recipesChecked"`
	MissingRoutes    []string                     `json:"missingRoutes,omitempty"`
	MissingSelectors []string                     `json:"missingSelectors,omitempty"`
	RecipeDrifts     []RecipeDrift                `json:"recipeDrifts,omitempty"`
	Reason           string                       `json:"reason,omitempty"`
	Probe            domain.ValidationProbeResult `json:"probe"`
}

// LifecycleResult captures the end-to-end Launch -> Doctor -> Drive -> Evidence -> Cleanup execution.
type LifecycleResult struct {
	Stages    []string                       `json:"stages"`
	Launch    LaunchResult                   `json:"launch"`
	Doctor    DoctorReport                   `json:"doctor"`
	Drives    []DriveResult                  `json:"drives,omitempty"`
	Evidence  []EvidenceBundle               `json:"evidence,omitempty"`
	Probes    []domain.ValidationProbeResult `json:"probes"`
	CleanedUp bool                           `json:"cleanedUp"`
}

type featureSectionKind int

const (
	sectionNone featureSectionKind = iota
	sectionSubFeatures
	sectionHowToGet
	sectionDrivingIt
	sectionGotchas
)

var (
	numberedListPrefixRe = regexp.MustCompile(`^\d+[.)]\s+`)
	urlWithPathRe        = regexp.MustCompile(`https?://[A-Za-z0-9._~:/\[\]@!$&'()*+,;=%-]+`)
	markdownLinkRe       = regexp.MustCompile(`\[[^\]]+\]\([^)]+\)`)
	backtickSpanRe       = regexp.MustCompile("`([^`]+)`")
	routeTokenRe         = regexp.MustCompile(`(?:^|[\s("'` + "`" + `])(/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)`)
	attrSelectorRe       = regexp.MustCompile(`(?:[A-Za-z][A-Za-z0-9_-]*)?(?:\[(?:[A-Za-z0-9_:-]+[*^$|~]?=(?:"[^"]*"|'[^']*'|[^\]]*)|(?:data|aria)-[A-Za-z0-9_-]+)\])+`)
	idSelectorRe         = regexp.MustCompile(`(?:^|[\s("'` + "`" + `])(#[A-Za-z_][A-Za-z0-9_-]*)`)
	classSelectorRe      = regexp.MustCompile(`^(\.[A-Za-z_][A-Za-z0-9_-]*)$`)
	unbracketedTestIDRe  = regexp.MustCompile(`\b(?:data-testid|data-cy|aria-label)=(?:"[^"]+"|'[^']+')`)
	headingLineRe        = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*$`)
	parenSuffixRe        = regexp.MustCompile(`\s*\([^)]*\)\s*$`)
	classAttrRe          = regexp.MustCompile(`(?:class|className)\s*=\s*["']([^"']+)["']`)
)

// ParseFeatureRecipe parses a single Feature Map Markdown document with an explicit fallback ID.
func ParseFeatureRecipe(id, markdown string) (FeatureRecipe, error) {
	recipes, err := ParseFeatureMap(markdown)
	if err != nil {
		return FeatureRecipe{}, err
	}
	recipe := recipes[0]
	if strings.TrimSpace(id) != "" && (recipe.ID == "" || recipe.ID == slugifyRecipeID(recipe.Title)) {
		recipe.ID = slugifyRecipeID(id)
	}
	return recipe, nil
}

// ParseFeatureMap parses one or more Feature Map recipes from Markdown sections
// (Sub-features, How to get to it, Driving it, Gotchas).
func ParseFeatureMap(markdown string) ([]FeatureRecipe, error) {
	if strings.TrimSpace(markdown) == "" {
		return nil, errors.New("feature map markdown is empty")
	}

	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	var recipes []FeatureRecipe
	var current FeatureRecipe
	section := sectionNone
	hasSections := false
	inFence := false

	flush := func() {
		if !hasSections && strings.TrimSpace(current.Title) == "" {
			return
		}
		if !hasSections {
			return
		}
		if strings.TrimSpace(current.ID) == "" {
			current.ID = slugifyRecipeID(current.Title)
		}
		if current.ID == "" {
			current.ID = fmt.Sprintf("feature-%d", len(recipes)+1)
		}
		current.Routes = dedupeNonEmptyStrings(current.Routes)
		current.Selectors = dedupeNonEmptyStrings(current.Selectors)
		recipes = append(recipes, current)
		current = FeatureRecipe{}
		section = sectionNone
		hasSections = false
	}

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence || trimmed == "" {
			continue
		}

		if m := headingLineRe.FindStringSubmatch(trimmed); len(m) == 3 {
			heading := strings.TrimSpace(m[2])
			if kind, ok := classifyFeatureSection(heading); ok {
				section = kind
				hasSections = true
				continue
			}
			if hasSections {
				flush()
			}
			current.Title = heading
			current.ID = ""
			section = sectionNone
			continue
		}

		if section == sectionNone {
			if idVal, ok := parseIDMetadataLine(trimmed); ok {
				current.ID = slugifyRecipeID(idVal)
			}
			continue
		}

		item := stripListMarker(trimmed)
		if item == "" {
			continue
		}
		switch section {
		case sectionSubFeatures:
			current.SubFeatures = append(current.SubFeatures, item)
			routes, selectors := extractRoutesAndSelectors(item)
			current.Routes = append(current.Routes, routes...)
			current.Selectors = append(current.Selectors, selectors...)
		case sectionHowToGet:
			current.EntrySteps = append(current.EntrySteps, item)
			routes, selectors := extractRoutesAndSelectors(item)
			current.Routes = append(current.Routes, routes...)
			current.Selectors = append(current.Selectors, selectors...)
		case sectionDrivingIt:
			current.Steps = append(current.Steps, item)
			routes, selectors := extractRoutesAndSelectors(item)
			current.Routes = append(current.Routes, routes...)
			current.Selectors = append(current.Selectors, selectors...)
		case sectionGotchas:
			current.Gotchas = append(current.Gotchas, item)
		}
	}
	flush()

	if len(recipes) == 0 {
		return nil, errors.New("no feature map sections found in markdown")
	}
	return recipes, nil
}

// ParseFeatureMapDir loads and parses every .md file inside dir sorted deterministically by filename.
func ParseFeatureMapDir(dir string) ([]FeatureRecipe, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read feature map dir %q: %w", dir, err)
	}
	var mdNames []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			continue
		}
		mdNames = append(mdNames, entry.Name())
	}
	slices.Sort(mdNames)

	var all []FeatureRecipe
	for _, name := range mdNames {
		full := filepath.Join(dir, name)
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("read feature map %q: %w", full, err)
		}
		fallbackID := strings.TrimSuffix(name, filepath.Ext(name))
		parsed, err := ParseFeatureMap(string(raw))
		if err != nil {
			return nil, fmt.Errorf("parse feature map %q: %w", full, err)
		}
		for i := range parsed {
			if len(parsed) == 1 && parsed[i].Title == "" && parsed[i].ID == "feature-1" {
				if slug := slugifyRecipeID(fallbackID); slug != "" {
					parsed[i].ID = slug
				}
			}
			all = append(all, parsed[i])
		}
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("no feature map markdown files found in %q", dir)
	}
	return all, nil
}

func classifyFeatureSection(heading string) (featureSectionKind, bool) {
	norm := strings.ToLower(strings.TrimSpace(heading))
	norm = parenSuffixRe.ReplaceAllString(norm, "")
	norm = strings.TrimSuffix(strings.TrimSpace(norm), ":")
	switch norm {
	case "sub-features", "subfeatures", "sub features":
		return sectionSubFeatures, true
	case "how to get to it", "how to get there", "navigation":
		return sectionHowToGet, true
	case "driving it", "driving":
		return sectionDrivingIt, true
	case "gotchas", "gotcha", "caveats":
		return sectionGotchas, true
	default:
		return sectionNone, false
	}
}

func parseIDMetadataLine(line string) (string, bool) {
	cleaned := stripListMarker(line)
	cleaned = strings.ReplaceAll(cleaned, "**", "")
	cleaned = strings.ReplaceAll(cleaned, "`", "")
	lower := strings.ToLower(cleaned)
	if !strings.HasPrefix(lower, "id:") {
		return "", false
	}
	val := strings.TrimSpace(cleaned[3:])
	return val, val != ""
}

func stripListMarker(line string) string {
	s := strings.TrimSpace(line)
	for _, prefix := range []string{"- ", "* ", "+ "} {
		if strings.HasPrefix(s, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(s, prefix))
		}
	}
	if loc := numberedListPrefixRe.FindStringIndex(s); loc != nil && loc[0] == 0 {
		return strings.TrimSpace(s[loc[1]:])
	}
	return s
}

func extractRoutesAndSelectors(text string) ([]string, []string) {
	var routes, selectors []string

	for _, match := range backtickSpanRe.FindAllStringSubmatch(text, -1) {
		token := strings.TrimSpace(match[1])
		if token == "" {
			continue
		}
		if r, ok := normalizeRouteCandidate(token); ok {
			routes = append(routes, r)
		}
		if classSelectorRe.MatchString(token) && !looksLikeFileExtension(token) {
			selectors = append(selectors, token)
		}
		if unbracketedTestIDRe.MatchString(token) && !strings.HasPrefix(token, "[") {
			selectors = append(selectors, "["+token+"]")
		}
	}

	strippedURLs := urlWithPathRe.ReplaceAllStringFunc(text, func(rawURL string) string {
		trimmed := strings.TrimRight(rawURL, ".,;)]}>\"'`")
		if idx := strings.Index(trimmed, "://"); idx >= 0 {
			rest := trimmed[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				if r, ok := normalizeRouteCandidate(rest[slash:]); ok {
					routes = append(routes, r)
				}
			}
		}
		return " "
	})

	for _, m := range routeTokenRe.FindAllStringSubmatch(strippedURLs, -1) {
		if r, ok := normalizeRouteCandidate(m[1]); ok {
			routes = append(routes, r)
		}
	}

	withoutLinks := markdownLinkRe.ReplaceAllString(text, " ")
	for _, sel := range attrSelectorRe.FindAllString(withoutLinks, -1) {
		sel = strings.TrimSpace(sel)
		if sel != "" && !strings.HasPrefix(sel, "[http") {
			selectors = append(selectors, sel)
		}
	}
	for _, m := range idSelectorRe.FindAllStringSubmatch(text, -1) {
		selectors = append(selectors, m[1])
	}

	return dedupeNonEmptyStrings(routes), dedupeNonEmptyStrings(selectors)
}

func normalizeRouteCandidate(raw string) (string, bool) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimRight(cleaned, ".,;)]}>\"'`")
	if cleaned == "" || !strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	if strings.HasPrefix(cleaned, "//") {
		return "", false
	}
	if strings.ContainsAny(cleaned, " \t\n\r<>") {
		return "", false
	}
	return cleaned, true
}

func looksLikeFileExtension(token string) bool {
	lower := strings.ToLower(token)
	switch lower {
	case ".md", ".go", ".ts", ".tsx", ".js", ".jsx", ".json", ".yaml", ".yml", ".html", ".htm", ".css", ".scss", ".png", ".jpg", ".svg", ".txt", ".tsv":
		return true
	default:
		return false
	}
}

func slugifyRecipeID(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '-' || r == '_' || unicode.IsSpace(r):
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// RunFeatureLifecycle executes Launch -> Doctor -> Drive -> Evidence -> Cleanup via driver.
func RunFeatureLifecycle(ctx context.Context, driver AppDriver, target AppTarget, recipes []FeatureRecipe) (LifecycleResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if driver == nil {
		return LifecycleResult{}, errors.New("app driver is required")
	}
	if len(recipes) == 0 {
		return LifecycleResult{}, errors.New("at least one feature recipe is required")
	}

	var result LifecycleResult
	var cleanupErr error
	cleaned := false
	runCleanup := func() {
		if cleaned {
			return
		}
		cleaned = true
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		cleanupErr = driver.Cleanup(cleanupCtx, target)
		result.Stages = append(result.Stages, "Cleanup")
		result.CleanedUp = cleanupErr == nil
	}

	launchRes, err := driver.Launch(ctx, target)
	result.Stages = append(result.Stages, "Launch")
	result.Launch = launchRes
	if err != nil {
		runCleanup()
		return result, fmt.Errorf("launch target %q: %w", target.Name, err)
	}
	defer runCleanup()

	docRes, err := driver.Doctor(ctx, target)
	result.Stages = append(result.Stages, "Doctor")
	result.Doctor = docRes
	if err != nil || !docRes.Healthy {
		msg := docRes.Summary
		if err != nil {
			msg = err.Error()
		}
		if strings.TrimSpace(msg) == "" {
			msg = "doctor check reported unhealthy target"
		}
		result.Probes = append(result.Probes, domain.ValidationProbeResult{
			Name:    "driver-doctor",
			Kind:    "doctor",
			Verdict: domain.LayerFail,
			Summary: msg,
			Detail:  msg,
		})
		runCleanup()
		if cleanupErr != nil {
			return result, fmt.Errorf("cleanup after unhealthy doctor: %w", cleanupErr)
		}
		return result, nil
	}

	for _, recipe := range recipes {
		driveRes, driveErr := driver.Drive(ctx, target, recipe)
		if !slices.Contains(result.Stages, "Drive") {
			result.Stages = append(result.Stages, "Drive")
		}
		result.Drives = append(result.Drives, driveRes)

		evBundle, evErr := driver.Evidence(ctx, target, recipe, driveRes)
		if !slices.Contains(result.Stages, "Evidence") {
			result.Stages = append(result.Stages, "Evidence")
		}
		result.Evidence = append(result.Evidence, evBundle)

		verdict := domain.LayerPass
		summary := driveRes.Summary
		detail := ""
		if driveErr != nil {
			verdict = domain.LayerFail
			detail = driveErr.Error()
			summary = fmt.Sprintf("drive error for %q: %v", recipe.ID, driveErr)
		} else if !driveRes.Passed {
			verdict = domain.LayerFail
			detail = driveRes.Summary
		}
		if evErr != nil {
			verdict = domain.LayerFail
			if detail != "" {
				detail += "; "
			}
			detail += fmt.Sprintf("evidence error: %v", evErr)
		}

		result.Probes = append(result.Probes, domain.ValidationProbeResult{
			Name:          recipe.ID,
			Kind:          "feature-drive",
			Verdict:       verdict,
			Summary:       summary,
			Detail:        detail,
			EvidencePaths: dedupeNonEmptyStrings(evBundle.Paths),
			Metrics: map[string]any{
				"stepsExecuted":  driveRes.StepsExecuted,
				"routesCount":    len(recipe.Routes),
				"selectorsCount": len(recipe.Selectors),
				"sideEffects":    driveRes.SideEffects,
			},
		})
	}

	runCleanup()
	if cleanupErr != nil {
		return result, fmt.Errorf("cleanup target %q: %w", target.Name, cleanupErr)
	}

	for i := range result.Probes {
		for _, path := range result.Probes[i].EvidencePaths {
			if _, statErr := os.Stat(path); statErr != nil {
				result.Probes[i].Verdict = domain.LayerFail
				result.Probes[i].Detail = fmt.Sprintf("evidence file %q did not survive cleanup: %v", path, statErr)
				result.Probes[i].Summary = result.Probes[i].Detail
			}
		}
	}
	return result, nil
}

// AuditFeatureDrift verifies Feature Map routes and selectors against repoSource without modifying product code.
// It returns strict status "clean", "changed", or "blocked".
func AuditFeatureDrift(recipes []FeatureRecipe, repoSource string) (DriftAuditResult, error) {
	if len(recipes) == 0 {
		return buildBlockedDriftResult(0, "no feature recipes provided"), nil
	}
	if strings.TrimSpace(repoSource) == "" {
		return buildBlockedDriftResult(len(recipes), "empty repo source"), nil
	}

	corpus, blockReason := loadRepoSourceCorpus(repoSource)
	if blockReason != "" {
		return buildBlockedDriftResult(len(recipes), blockReason), nil
	}

	verifiableAnchors := 0
	var missingRoutesAll, missingSelectorsAll []string
	var recipeDrifts []RecipeDrift

	for _, r := range recipes {
		var missingRoutes, missingSelectors []string
		for _, route := range r.Routes {
			verifiableAnchors++
			if !sourceContainsRoute(corpus, route) {
				missingRoutes = append(missingRoutes, route)
				missingRoutesAll = append(missingRoutesAll, route)
			}
		}
		for _, sel := range r.Selectors {
			verifiableAnchors++
			if !sourceContainsSelector(corpus, sel) {
				missingSelectors = append(missingSelectors, sel)
				missingSelectorsAll = append(missingSelectorsAll, sel)
			}
		}
		if len(missingRoutes) > 0 || len(missingSelectors) > 0 {
			recipeDrifts = append(recipeDrifts, RecipeDrift{
				RecipeID:         r.ID,
				Title:            r.Title,
				MissingRoutes:    missingRoutes,
				MissingSelectors: missingSelectors,
			})
		}
	}

	if verifiableAnchors == 0 {
		return buildBlockedDriftResult(len(recipes), "feature recipes contain no verifiable routes or selectors"), nil
	}

	missingRoutesAll = dedupeNonEmptyStrings(missingRoutesAll)
	missingSelectorsAll = dedupeNonEmptyStrings(missingSelectorsAll)

	if len(missingRoutesAll) > 0 || len(missingSelectorsAll) > 0 {
		reason := fmt.Sprintf("feature drift detected: %d missing route(s), %d missing selector(s)",
			len(missingRoutesAll), len(missingSelectorsAll))
		return DriftAuditResult{
			Status:           DriftStatusChanged,
			RecipesChecked:   len(recipes),
			MissingRoutes:    missingRoutesAll,
			MissingSelectors: missingSelectorsAll,
			RecipeDrifts:     recipeDrifts,
			Reason:           reason,
			Probe: domain.ValidationProbeResult{
				Name:    "feature-drift-audit",
				Kind:    "drift-audit",
				Verdict: domain.LayerFail,
				Summary: fmt.Sprintf("changed: %s", reason),
				Detail:  reason,
				Metrics: map[string]any{
					"status":           string(DriftStatusChanged),
					"recipesChecked":   len(recipes),
					"missingRoutes":    missingRoutesAll,
					"missingSelectors": missingSelectorsAll,
				},
			},
		}, nil
	}

	summary := fmt.Sprintf("clean: verified %d recipe(s) (%d route/selector anchors) with zero drift", len(recipes), verifiableAnchors)
	return DriftAuditResult{
		Status:         DriftStatusClean,
		RecipesChecked: len(recipes),
		Reason:         summary,
		Probe: domain.ValidationProbeResult{
			Name:    "feature-drift-audit",
			Kind:    "drift-audit",
			Verdict: domain.LayerPass,
			Summary: summary,
			Metrics: map[string]any{
				"status":         string(DriftStatusClean),
				"recipesChecked": len(recipes),
				"anchorsChecked": verifiableAnchors,
			},
		},
	}, nil
}

func buildBlockedDriftResult(recipesChecked int, reason string) DriftAuditResult {
	return DriftAuditResult{
		Status:         DriftStatusBlocked,
		RecipesChecked: recipesChecked,
		Reason:         reason,
		Probe: domain.ValidationProbeResult{
			Name:    "feature-drift-audit",
			Kind:    "drift-audit",
			Verdict: domain.LayerFail,
			Summary: fmt.Sprintf("blocked: %s", reason),
			Detail:  reason,
			Metrics: map[string]any{
				"status":         string(DriftStatusBlocked),
				"recipesChecked": recipesChecked,
			},
		},
	}
}

func loadRepoSourceCorpus(repoSource string) (string, string) {
	if looksLikeInlineSource(repoSource) {
		return repoSource, ""
	}
	info, err := os.Stat(repoSource)
	if err != nil {
		return "", fmt.Sprintf("cannot inspect repo source %q: %v", repoSource, err)
	}
	if !info.IsDir() {
		data, readErr := os.ReadFile(repoSource)
		if readErr != nil {
			return "", fmt.Sprintf("cannot read repo file %q: %v", repoSource, readErr)
		}
		if len(strings.TrimSpace(string(data))) == 0 {
			return "", fmt.Sprintf("repo file %q is empty", repoSource)
		}
		return string(data), ""
	}

	var b strings.Builder
	filesRead := 0
	walkErr := filepath.WalkDir(repoSource, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != repoSource && isSkippedSourceDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !isProductSourceFile(path) {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		filesRead++
		b.WriteString("\n// FILE: ")
		b.WriteString(path)
		b.WriteByte('\n')
		b.Write(data)
		return nil
	})
	if walkErr != nil {
		return "", fmt.Sprintf("walk repo source %q: %v", repoSource, walkErr)
	}
	if filesRead == 0 {
		return "", fmt.Sprintf("no product source files found under %q", repoSource)
	}
	return b.String(), ""
}

func looksLikeInlineSource(s string) bool {
	return strings.ContainsAny(s, "\n\r<>{};")
}

func isSkippedSourceDir(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(lower, ".venv") || strings.HasSuffix(lower, ".egg-info") {
		return true
	}
	switch lower {
	case ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "workspaces", ".worktrees", "bin", ".relman", ".cursor", ".venv", ".venv-tools", "venv", "__pycache__", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "target", ".next", ".nuxt":
		return true
	default:
		return false
	}
}

func isProductSourceFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go", ".html", ".htm", ".tmpl", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".css", ".scss", ".py", ".rb", ".java", ".rs", ".sql", ".json", ".yaml", ".yml":
		return true
	default:
		return false
	}
}

func sourceContainsRoute(corpus, route string) bool {
	candidates := []string{route}
	if q := strings.IndexByte(route, '?'); q > 0 {
		candidates = append(candidates, route[:q])
	}
	for _, cand := range candidates {
		if containsBoundedRoute(corpus, cand) {
			return true
		}
	}
	return false
}

func containsBoundedRoute(corpus, route string) bool {
	start := 0
	for {
		idx := strings.Index(corpus[start:], route)
		if idx < 0 {
			return false
		}
		pos := start + idx
		afterIdx := pos + len(route)
		leftOK := pos == 0 || !isRouteIdentChar(corpus[pos-1])
		rightOK := afterIdx == len(corpus) || !isRouteIdentChar(corpus[afterIdx])
		if route == "/" {
			leftOK = pos > 0 && isQuoteOrSpace(corpus[pos-1])
			rightOK = afterIdx < len(corpus) && (isQuoteOrSpace(corpus[afterIdx]) || corpus[afterIdx] == '?')
		}
		if leftOK && rightOK {
			return true
		}
		start = pos + len(route)
	}
}

func isRouteIdentChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '_' || ch == '-'
}

func isQuoteOrSpace(ch byte) bool {
	return ch == '"' || ch == '\'' || ch == '`' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
}

func sourceContainsSelector(corpus, sel string) bool {
	if strings.Contains(corpus, sel) {
		return true
	}

	if strings.HasPrefix(sel, "#") && len(sel) > 1 {
		idVal := sel[1:]
		return containsBoundedToken(corpus, "id=\""+idVal+"\"") ||
			containsBoundedToken(corpus, "id='"+idVal+"'") ||
			containsBoundedToken(corpus, sel)
	}

	if strings.HasPrefix(sel, ".") && len(sel) > 1 {
		cls := sel[1:]
		return containsClassToken(corpus, cls)
	}

	if open := strings.IndexByte(sel, '['); open >= 0 && strings.HasSuffix(sel, "]") {
		tag := strings.TrimSpace(sel[:open])
		if tag != "" && !strings.Contains(corpus, tag) {
			return false
		}
		rest := sel[open:]
		for len(rest) > 0 {
			if rest[0] != '[' {
				return false
			}
			closeIdx := strings.IndexByte(rest, ']')
			if closeIdx < 0 {
				return false
			}
			inner := rest[1:closeIdx]
			if !matchAttributeExpr(corpus, inner) {
				return false
			}
			rest = rest[closeIdx+1:]
		}
		return true
	}

	return false
}

func matchAttributeExpr(corpus, inner string) bool {
	if strings.Contains(corpus, inner) {
		return true
	}
	if eq := strings.IndexByte(inner, '='); eq > 0 {
		attr := strings.TrimSpace(strings.TrimRight(inner[:eq], "*^$|~"))
		val := strings.Trim(strings.TrimSpace(inner[eq+1:]), `"'`)
		if strings.Contains(corpus, attr+`="`+val+`"`) || strings.Contains(corpus, attr+`='`+val+`'`) {
			return true
		}
	}
	return false
}

func containsBoundedToken(corpus, token string) bool {
	start := 0
	for {
		idx := strings.Index(corpus[start:], token)
		if idx < 0 {
			return false
		}
		pos := start + idx
		afterIdx := pos + len(token)
		if afterIdx == len(corpus) || !isRouteIdentChar(corpus[afterIdx]) {
			return true
		}
		start = pos + len(token)
	}
}

func containsClassToken(corpus, className string) bool {
	if containsBoundedToken(corpus, "."+className) {
		return true
	}
	for _, m := range classAttrRe.FindAllStringSubmatch(corpus, -1) {
		for _, tok := range strings.Fields(m[1]) {
			if tok == className {
				return true
			}
		}
	}
	return false
}
