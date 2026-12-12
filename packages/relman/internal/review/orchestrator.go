package review

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// AllLayers returns all 7 source code review layers in canonical execution order.
func AllLayers() []domain.ReviewLayer {
	return []domain.ReviewLayer{
		domain.LayerDeslop,
		domain.LayerCommentSicko,
		domain.LayerInterrogate,
		domain.LayerBlastRadius,
		domain.LayerStructuredAxis,
		domain.LayerBotTriage,
		domain.LayerAuditTrail,
	}
}

// ReviewRequest configures a full or subset multi-layer source code review run.
type ReviewRequest struct {
	ID             string
	Target         string
	HeadSHA        string
	Layers         []domain.ReviewLayer
	IncludeSkipped bool
	RawDiff        string
	Diffs          []FileDiff
	RepoRoot       string
	RepoPaths      []string
	ExcludeDirs    []string
	RepoFiles      []RepoFile
	RunLinters     bool
	Linters        []string
	Interrogate    InterrogateConfig
	BlastRadius    BlastRadiusConfig
	Structured     StructuredReviewConfig
	BotTriage      BotTriageInput
	AuditTrail     AuditTrailInput
	AllowList      *AllowList
	Now            func() time.Time
}

// Orchestrator coordinates the 7-layer ReleaseManager source code review engine.
type Orchestrator struct{}

// NewOrchestrator creates a stateless Orchestrator.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{}
}

// RunReview runs the 7-layer review orchestrator using the default Orchestrator.
func RunReview(ctx context.Context, req ReviewRequest) (domain.ReviewMatrix, error) {
	return NewOrchestrator().Run(ctx, req)
}

// Run executes the requested layers (or all 7 if req.Layers is empty) and builds an unblended ReviewMatrix.
func (o *Orchestrator) Run(ctx context.Context, req ReviewRequest) (domain.ReviewMatrix, error) {
	nowFn := req.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	selected, err := resolveSelectedLayers(req.Layers)
	if err != nil {
		return domain.ReviewMatrix{}, err
	}

	sharedDiffs, err := resolveFileDiffs(req.Diffs, req.RawDiff, req.RepoRoot, req.RepoPaths, req.ExcludeDirs)
	if err != nil {
		return domain.ReviewMatrix{}, err
	}
	hydrateRoot := firstNonEmptyPath(req.RepoRoot, req.BlastRadius.RepoRoot, req.Interrogate.WorkDir)
	hydrateDiffRawContents(sharedDiffs, hydrateRoot)

	var packPtr *ChangeContextPack
	if len(sharedDiffs) > 0 && needsContextPack(selected, req) {
		builtPack, packErr := BuildChangeContextPack(ctx, ContextPackConfig{
			RepoRoot:    hydrateRoot,
			Diffs:       sharedDiffs,
			ExcludeDirs: req.ExcludeDirs,
			RepoFiles:   req.RepoFiles,
		})
		if packErr != nil {
			return domain.ReviewMatrix{}, fmt.Errorf("context pack: %w", packErr)
		}
		packPtr = &builtPack
	}

	order := AllLayers()
	if !req.IncludeSkipped && len(req.Layers) > 0 {
		order = deduplicateLayers(req.Layers)
	}

	var results []domain.ReviewLayerResult
	var attention []string
	seenAttention := make(map[string]bool)
	appendAttention := func(msg string) {
		trimmed := strings.TrimSpace(msg)
		if trimmed == "" || seenAttention[trimmed] {
			return
		}
		seenAttention[trimmed] = true
		attention = append(attention, trimmed)
	}

	for _, layer := range order {
		if !selected[layer] {
			results = append(results, domain.ReviewLayerResult{
				Layer:   layer,
				Verdict: domain.LayerSkipped,
				Summary: "skipped (not requested)",
			})
			continue
		}

		res, layerAttention, runErr := o.executeLayer(ctx, layer, req, sharedDiffs, hydrateRoot, packPtr)
		if runErr != nil {
			return domain.ReviewMatrix{}, fmt.Errorf("layer %s: %w", layer, runErr)
		}
		if packPtr != nil && (layer == domain.LayerDeslop || layer == domain.LayerCommentSicko) {
			packPtr.DeterministicFindings = append(packPtr.DeterministicFindings, res.Findings...)
		}
		results = append(results, res)
		for _, item := range layerAttention {
			appendAttention(item)
		}
	}

	allowedTotal := 0
	fixedAllowedTotal := 0
	if req.AllowList != nil {
		var preFilter []domain.ReviewFinding
		for _, lr := range results {
			preFilter = append(preFilter, lr.Findings...)
		}
		fixedAllowedTotal = req.AllowList.FixedCount(preFilter, selected)
		allowedTotal, attention = applyAllowListToResults(results, req.AllowList, attention)
	}

	survivingTotal := 0
	droppedTotal := 0
	for _, lr := range results {
		survivingTotal += len(lr.Findings)
		droppedTotal += lr.DroppedCount
	}

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("rev-%d", now.UnixNano())
	}

	return domain.ReviewMatrix{
		ID:                id,
		Target:            req.Target,
		HeadSHA:           req.HeadSHA,
		OverallVerdict:    computeOverallVerdict(results),
		Layers:            results,
		SurvivingTotal:    survivingTotal,
		DroppedTotal:      droppedTotal,
		AllowedTotal:      allowedTotal,
		FixedAllowedTotal: fixedAllowedTotal,
		Attention:         attention,
		GeneratedAt:       now,
	}, nil
}

func needsContextPack(selected map[domain.ReviewLayer]bool, req ReviewRequest) bool {
	if !selected[domain.LayerInterrogate] || req.Interrogate.ContextPack != nil {
		return false
	}
	return len(req.Interrogate.Runners) > 0 ||
		len(req.Interrogate.OpenAIConfigs) > 0 ||
		len(req.Interrogate.Candidates) > 0 ||
		len(OpenAIConfigsFromEnv()) > 0
}

func (o *Orchestrator) executeLayer(
	ctx context.Context,
	layer domain.ReviewLayer,
	req ReviewRequest,
	sharedDiffs []FileDiff,
	hydrateRoot string,
	pack *ChangeContextPack,
) (domain.ReviewLayerResult, []string, error) {
	switch layer {
	case domain.LayerDeslop:
		lintRoot := strings.TrimSpace(req.RepoRoot)
		if lintRoot == "" {
			lintRoot = strings.TrimSpace(req.BlastRadius.RepoRoot)
		}
		if lintRoot == "" {
			lintRoot = strings.TrimSpace(req.Interrogate.WorkDir)
		}
		res, err := RunDeslop(DeslopConfig{
			Diffs:        sharedDiffs,
			RawDiff:      req.RawDiff,
			RepoRoot:     req.RepoRoot,
			RepoPaths:    req.RepoPaths,
			ExcludeDirs:  req.ExcludeDirs,
			RunLinters:   req.RunLinters,
			Linters:      req.Linters,
			LintRepoRoot: lintRoot,
		})
		return res, nil, err

	case domain.LayerCommentSicko:
		res, err := RunCommentSicko(CommentSickoConfig{
			Diffs:       sharedDiffs,
			RawDiff:     req.RawDiff,
			RepoRoot:    req.RepoRoot,
			RepoPaths:   req.RepoPaths,
			ExcludeDirs: req.ExcludeDirs,
		})
		var attn []string
		for _, f := range res.Findings {
			if f.Axis == "MUST_KILL" {
				attn = append(attn, fmt.Sprintf("[COMMENT-SICKO][MUST_KILL] %s:%d %s", f.File, f.Line, f.Summary))
			}
		}
		return res, attn, err

	case domain.LayerInterrogate:
		cfg := req.Interrogate
		if cfg.Target == "" {
			cfg.Target = req.Target
		}
		if cfg.RawDiff == "" {
			cfg.RawDiff = req.RawDiff
		}
		if len(cfg.Diffs) == 0 {
			cfg.Diffs = sharedDiffs
		}
		if cfg.WorkDir == "" {
			cfg.WorkDir = hydrateRoot
		}
		if cfg.ContextPack == nil && pack != nil {
			cfg.ContextPack = pack
		}
		if len(cfg.Runners) == 0 && len(cfg.OpenAIConfigs) == 0 {
			cfg.OpenAIConfigs = OpenAIConfigsFromEnv()
		}
		res, err := RunInterrogate(ctx, cfg)
		var attn []string
		for _, f := range res.Findings {
			if strings.EqualFold(f.Severity, "high") && f.Proven {
				attn = append(attn, fmt.Sprintf("[INTERROGATE][PROVEN] %s: %s (repro: %s)", f.ID, f.Summary, f.ReproCommand))
			} else if strings.EqualFold(f.Severity, "high") && f.EvidenceTier == domain.EvidenceTierCorroborated {
				attn = append(attn, fmt.Sprintf("[INTERROGATE][CORROBORATED] %s: %s", f.ID, f.Summary))
			}
		}
		return res, attn, err

	case domain.LayerBlastRadius:
		cfg := req.BlastRadius
		if cfg.RawDiff == "" {
			cfg.RawDiff = req.RawDiff
		}
		if len(cfg.Diffs) == 0 {
			cfg.Diffs = sharedDiffs
		}
		if cfg.RepoRoot == "" {
			cfg.RepoRoot = req.RepoRoot
		}
		if len(cfg.ExcludeDirs) == 0 {
			cfg.ExcludeDirs = req.ExcludeDirs
		}
		if len(cfg.RepoFiles) == 0 {
			cfg.RepoFiles = req.RepoFiles
		}
		if cfg.WorkDir == "" {
			cfg.WorkDir = req.RepoRoot
		}
		res, err := RunBlastRadius(ctx, cfg)
		return res, nil, err

	case domain.LayerStructuredAxis:
		cfg := req.Structured
		if cfg.RawDiff == "" {
			cfg.RawDiff = req.RawDiff
		}
		if len(cfg.Diffs) == 0 {
			cfg.Diffs = sharedDiffs
		}
		if cfg.RepoRoot == "" {
			cfg.RepoRoot = req.RepoRoot
		}
		if len(cfg.RepoPaths) == 0 {
			cfg.RepoPaths = req.RepoPaths
		}
		if len(cfg.ExcludeDirs) == 0 {
			cfg.ExcludeDirs = req.ExcludeDirs
		}
		rep, err := RunStructuredReview(cfg)
		return rep.Result, nil, err

	case domain.LayerBotTriage:
		rep := RunBotTriage(req.BotTriage)
		var attn []string
		for _, d := range rep.Decisions {
			if d.Action == TriageAsk {
				attn = append(attn, fmt.Sprintf("[BOT-TRIAGE][ASK] thread %s (%s): %s", d.ThreadID, d.EscalationDomain, d.Reason))
			}
		}
		return rep.Result, attn, nil

	case domain.LayerAuditTrail:
		rep, err := RunAuditTrail(req.AuditTrail)
		return rep.Result, rep.Attention, err

	default:
		return domain.ReviewLayerResult{}, nil, fmt.Errorf("unknown review layer %q", layer)
	}
}

func resolveSelectedLayers(requested []domain.ReviewLayer) (map[domain.ReviewLayer]bool, error) {
	valid := make(map[domain.ReviewLayer]bool, 7)
	for _, l := range AllLayers() {
		valid[l] = true
	}

	if len(requested) == 0 {
		return valid, nil
	}

	selected := make(map[domain.ReviewLayer]bool, len(requested))
	for _, l := range requested {
		if !valid[l] {
			return nil, fmt.Errorf("unsupported review layer %q", l)
		}
		selected[l] = true
	}
	return selected, nil
}

func deduplicateLayers(layers []domain.ReviewLayer) []domain.ReviewLayer {
	seen := make(map[domain.ReviewLayer]bool, len(layers))
	out := make([]domain.ReviewLayer, 0, len(layers))
	for _, l := range layers {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

func computeOverallVerdict(results []domain.ReviewLayerResult) domain.LayerVerdict {
	if len(results) == 0 {
		return domain.LayerSkipped
	}
	hasNotes := false
	hasExecuted := false
	for _, lr := range results {
		switch lr.Verdict {
		case domain.LayerFail:
			return domain.LayerFail
		case domain.LayerPassNotes:
			hasNotes = true
			hasExecuted = true
		case domain.LayerPass:
			hasExecuted = true
		}
	}
	if !hasExecuted {
		return domain.LayerSkipped
	}
	if hasNotes {
		return domain.LayerPassNotes
	}
	return domain.LayerPass
}

// FormatMatrixMarkdown renders an unblended 7-layer ReviewMatrix as a GitHub-Flavored Markdown report.
func FormatMatrixMarkdown(m domain.ReviewMatrix) string {
	var b strings.Builder
	b.WriteString("# Source Code Review Matrix\n\n")
	if strings.TrimSpace(m.Target) != "" {
		fmt.Fprintf(&b, "- **Target:** `%s`\n", m.Target)
	}
	if strings.TrimSpace(m.HeadSHA) != "" {
		fmt.Fprintf(&b, "- **Head SHA:** `%s`\n", m.HeadSHA)
	}
	if strings.TrimSpace(m.ID) != "" {
		fmt.Fprintf(&b, "- **Review ID:** `%s`\n", m.ID)
	}
	fmt.Fprintf(&b, "- **Overall Verdict:** `%s`\n", m.OverallVerdict)
	fmt.Fprintf(&b, "- **Surviving Findings:** %d\n", m.SurvivingTotal)
	fmt.Fprintf(&b, "- **Dropped Unproven:** %d\n", m.DroppedTotal)
	if m.AllowedTotal > 0 || m.FixedAllowedTotal > 0 {
		fmt.Fprintf(&b, "- **Allowlisted Debt:** %d (resolved: %d)\n", m.AllowedTotal, m.FixedAllowedTotal)
	}
	if !m.GeneratedAt.IsZero() {
		fmt.Fprintf(&b, "- **Generated At:** `%s`\n", m.GeneratedAt.UTC().Format(time.RFC3339))
	}

	b.WriteString("\n## Layer Summary\n\n")
	b.WriteString("| Layer | Verdict | Surviving | Dropped | Models | Duration (ms) | Summary |\n")
	b.WriteString("|---|---|---:|---:|---|---:|---|\n")
	for _, lr := range m.Layers {
		models := "-"
		if len(lr.ModelsUsed) > 0 {
			models = strings.Join(lr.ModelsUsed, ", ")
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | %d | %d | %s | %d | %s |\n",
			lr.Layer,
			lr.Verdict,
			len(lr.Findings),
			lr.DroppedCount,
			escapeMarkdownCell(models),
			lr.DurationMs,
			escapeMarkdownCell(lr.Summary),
		)
	}

	b.WriteString("\n## Attention\n\n")
	if len(m.Attention) == 0 {
		b.WriteString("- None\n")
	} else {
		for _, item := range m.Attention {
			fmt.Fprintf(&b, "- %s\n", item)
		}
	}

	if m.SurvivingTotal > 0 {
		b.WriteString("\n## Surviving Findings\n\n")
		for _, lr := range m.Layers {
			formatLayerFindingsMarkdown(&b, lr)
		}
	}

	return strings.TrimRight(b.String(), "\n") + "\n"
}

func formatLayerFindingsMarkdown(b *strings.Builder, lr domain.ReviewLayerResult) {
	if len(lr.Findings) == 0 {
		return
	}
	fmt.Fprintf(b, "### Layer `%s` (%s)\n\n", lr.Layer, lr.Verdict)
	for _, f := range lr.Findings {
		formatSingleFindingMarkdown(b, f)
	}
	b.WriteString("\n")
}

func formatSingleFindingMarkdown(b *strings.Builder, f domain.ReviewFinding) {
	loc := ""
	if f.File != "" && f.Line > 0 {
		loc = fmt.Sprintf(" (`%s:%d`)", f.File, f.Line)
	} else if f.File != "" {
		loc = fmt.Sprintf(" (`%s`)", f.File)
	}
	axis := ""
	if f.Axis != "" {
		axis = fmt.Sprintf(" [axis:%s]", f.Axis)
	}
	conf := ""
	if f.Confidence > 0 {
		conf = fmt.Sprintf(" [confidence:%s]", ConfidenceLabel(f.Confidence))
	}
	tier := ""
	if f.EvidenceTier != "" {
		tier = fmt.Sprintf(" [tier:%s]", strings.ToUpper(f.EvidenceTier))
	}
	fmt.Fprintf(b, "- **%s** (%s)%s%s%s%s: %s\n", f.ID, f.Severity, axis, conf, tier, loc, f.Summary)
	if f.FailurePath != "" {
		fmt.Fprintf(b, "  - Failure Path: `%s`\n", strings.ReplaceAll(f.FailurePath, "\n", " "))
	}
	if f.Evidence != "" {
		fmt.Fprintf(b, "  - Evidence: `%s`\n", strings.ReplaceAll(f.Evidence, "\n", " "))
	}
	if f.ReproCommand != "" {
		fmt.Fprintf(b, "  - Repro: `%s`\n", f.ReproCommand)
	}
	for _, opt := range f.Options {
		fmt.Fprintf(b, "  - Option: %s\n", opt)
	}
	if strings.TrimSpace(f.Picture) != "" {
		b.WriteString("\n  ```text\n")
		for _, ln := range strings.Split(strings.TrimRight(f.Picture, "\n"), "\n") {
			fmt.Fprintf(b, "  %s\n", ln)
		}
		b.WriteString("  ```\n")
	}
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}

func applyAllowListToResults(results []domain.ReviewLayerResult, al *AllowList, prevAttention []string) (int, []string) {
	if al == nil {
		return 0, prevAttention
	}
	allowedTotal := 0
	var suppressedPrefix []string
	for i := range results {
		suppressed, prefixes := filterAllowedLayerResult(&results[i], al)
		allowedTotal += suppressed
		suppressedPrefix = append(suppressedPrefix, prefixes...)
	}
	return allowedTotal, filterAttentionItems(prevAttention, suppressedPrefix)
}

func filterAllowedLayerResult(lr *domain.ReviewLayerResult, al *AllowList) (int, []string) {
	if len(lr.Findings) == 0 {
		return 0, nil
	}
	kept := make([]domain.ReviewFinding, 0, len(lr.Findings))
	var suppressedPrefix []string
	suppressed := 0
	for _, f := range lr.Findings {
		if !al.IsAllowed(f) {
			kept = append(kept, f)
			continue
		}
		suppressed++
		suppressedPrefix = appendSuppressedPrefixes(suppressedPrefix, f)
	}
	if suppressed == 0 {
		return 0, nil
	}
	lr.Findings = kept
	lr.AllowedCount = suppressed
	lr.Summary = fmt.Sprintf("%s (%d allowlisted)", lr.Summary, suppressed)
	v := verdictFromFindings(kept, lr.Layer != domain.LayerBlastRadius)
	if lr.Layer == domain.LayerBlastRadius && v == domain.LayerPass && len(kept) > 0 {
		v = domain.LayerPassNotes
	}
	lr.Verdict = v
	return suppressed, suppressedPrefix
}

func appendSuppressedPrefixes(dst []string, f domain.ReviewFinding) []string {
	if f.File != "" {
		dst = append(dst, fmt.Sprintf("[COMMENT-SICKO][MUST_KILL] %s:%d ", f.File, f.Line))
	}
	if f.ID != "" {
		dst = append(dst,
			fmt.Sprintf("[INTERROGATE][PROVEN] %s:", f.ID),
			fmt.Sprintf("[INTERROGATE][CORROBORATED] %s:", f.ID),
		)
	}
	return dst
}

func filterAttentionItems(prevAttention, suppressedPrefix []string) []string {
	if len(suppressedPrefix) == 0 || len(prevAttention) == 0 {
		return prevAttention
	}
	filtered := make([]string, 0, len(prevAttention))
	for _, item := range prevAttention {
		if !hasAnyPrefix(item, suppressedPrefix) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func hasAnyPrefix(item string, prefixes []string) bool {
	for _, pref := range prefixes {
		if strings.HasPrefix(item, pref) {
			return true
		}
	}
	return false
}
