package ship

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
)

// KetchupOptions customizes /ketchup human sign-off briefing generation.
type KetchupOptions struct {
	PolicyConfig         domain.PolicyConfig
	DashboardURL         string
	AdditionalProofLinks []string
	ShipReport           *domain.ShipReport
	Now                  func() time.Time
}

// BuildKetchupBriefing constructs a visuals-first /ketchup human sign-off briefing
// containing structured metadata, a Mermaid stack topology, pending decisions with
// recommendations, concrete proof links, and explicit risk callouts.
func BuildKetchupBriefing(repo domain.RepoRef, entries []domain.StackEntry, dec domain.StackDecision, opts KetchupOptions) domain.KetchupBriefing {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	generatedAt := nowFn().UTC()

	ordered, orderErr := policy.OrderStack(entries)
	if orderErr != nil {
		ordered = append([]domain.StackEntry(nil), entries...)
	}

	verifiedSet := make(map[int]bool, len(dec.VerifiedRunIDs))
	for _, id := range dec.VerifiedRunIDs {
		verifiedSet[id] = true
	}

	var verifiedCopy []int
	if len(dec.VerifiedRunIDs) > 0 {
		verifiedCopy = append([]int(nil), dec.VerifiedRunIDs...)
	}

	var ceilingCopy *int
	if dec.CeilingCRNumber != nil {
		c := *dec.CeilingCRNumber
		ceilingCopy = &c
	}

	pendingDecisions := buildPendingDecisions(ordered, dec, verifiedSet, opts)
	proofLinks := collectProofLinks(ordered, opts)
	mermaidFlow := buildStackMermaid(ordered, dec, verifiedSet)
	execSummary := buildExecutiveSummary(repo, ordered, dec, opts)
	riskCallouts := buildExplicitRisks(ordered, dec, opts)

	briefing := domain.KetchupBriefing{
		Repo:             repo,
		GeneratedAt:      generatedAt,
		ExecutiveSummary: execSummary,
		EffectiveTrust:   dec.EffectiveTrust,
		StackStatus:      dec.Status,
		VerifiedRunIDs:   verifiedCopy,
		CeilingCRNumber:  ceilingCopy,
		PendingDecisions: pendingDecisions,
		ProofLinks:       proofLinks,
		MermaidFlow:      mermaidFlow,
	}
	briefing.Markdown = renderKetchupMarkdown(briefing, riskCallouts, opts.ShipReport)
	return briefing
}

// FormatBriefingJSON serializes a KetchupBriefing into indented JSON for machine consumers.
func FormatBriefingJSON(b domain.KetchupBriefing) ([]byte, error) {
	return json.MarshalIndent(b, "", "  ")
}

func buildExecutiveSummary(repo domain.RepoRef, ordered []domain.StackEntry, dec domain.StackDecision, opts KetchupOptions) string {
	openCount := 0
	mergedCount := 0
	for _, entry := range ordered {
		if entry.CR.State == domain.CRMerged {
			mergedCount++
		} else {
			openCount++
		}
	}

	var parts []string
	parts = append(parts, fmt.Sprintf(
		"Repository %s stack status is %s under %s trust (%d open, %d merged CRs).",
		repo.FullName(),
		dec.Status,
		effectiveTrustLabel(dec.EffectiveTrust),
		openCount,
		mergedCount,
	))

	if len(dec.VerifiedRunIDs) > 0 {
		parts = append(parts, fmt.Sprintf("Contiguous verified run covers CRs %s.", formatCRList(dec.VerifiedRunIDs)))
	} else if openCount > 0 {
		parts = append(parts, "No contiguous verified prefix is currently eligible for shipping.")
	}

	if dec.CeilingCRNumber != nil {
		parts = append(parts, fmt.Sprintf("Verification ceiling stops before CR #%d.", *dec.CeilingCRNumber))
	}

	if dec.Blocker != nil {
		parts = append(parts, fmt.Sprintf("Primary blocker (%s): %s.", dec.Blocker.Kind, dec.Blocker.Summary))
	} else if dec.PendingCRNumber != nil {
		parts = append(parts, fmt.Sprintf("Waiting on pending checks or mergeability for CR #%d.", *dec.PendingCRNumber))
	} else if dec.Status == domain.StatusReady {
		if dec.EffectiveTrust != domain.TrustAuto {
			parts = append(parts, "Human sign-off is required before executing bottom-up merge.")
		} else if opts.PolicyConfig.ProdPolicyLock {
			parts = append(parts, "Auto-ship is permitted on this non-protected branch unless Andon or trunk drift interrupts.")
		} else {
			parts = append(parts, "Auto-ship is eligible for the contiguous verified prefix.")
		}
	}

	return strings.Join(parts, " ")
}

func effectiveTrustLabel(mode domain.TrustMode) string {
	if mode == "" {
		return string(domain.TrustSupervised)
	}
	return string(mode)
}

func buildPendingDecisions(
	ordered []domain.StackEntry,
	dec domain.StackDecision,
	verifiedSet map[int]bool,
	opts KetchupOptions,
) []domain.KetchupPendingDecision {
	var out []domain.KetchupPendingDecision
	for _, entry := range ordered {
		cr := entry.CR
		if cr.State == domain.CRMerged {
			continue
		}

		isCeiling := dec.CeilingCRNumber != nil && cr.Number == *dec.CeilingCRNumber
		inVerified := verifiedSet[cr.Number]

		recommendation, risk := recommendAndRiskForEntry(entry, dec, inVerified, isCeiling, opts.PolicyConfig)
		evidence := collectEntryEvidence(entry)

		out = append(out, domain.KetchupPendingDecision{
			CRNumber:       cr.Number,
			Title:          cr.Title,
			Recommendation: recommendation,
			Evidence:       evidence,
			ExplicitRisk:   risk,
		})
	}
	return out
}

func recommendAndRiskForEntry(
	entry domain.StackEntry,
	dec domain.StackDecision,
	inVerified bool,
	isCeiling bool,
	cfg domain.PolicyConfig,
) (string, string) {
	cr := entry.CR

	if dec.Blocker != nil && dec.Blocker.Kind == domain.BlockerAndonActive {
		return "Hold all merges until the global Andon incident is cleared.",
			fmt.Sprintf("Global Andon active: %s", nonEmptyOr(dec.Blocker.Detail, dec.Blocker.Summary))
	}
	if cr.Mergeability == domain.Conflicting {
		return fmt.Sprintf("Rebase CR #%d (%s) onto %s and re-verify before merging.", cr.Number, cr.HeadBranch, cr.BaseBranch),
			fmt.Sprintf("Merge conflict between %s and %s blocks safe integration.", cr.HeadBranch, cr.BaseBranch)
	}
	if unresolved := countUnresolved(cr.Threads); unresolved > 0 {
		return fmt.Sprintf("Address and resolve %d open review thread(s) on CR #%d.", unresolved, cr.Number),
			fmt.Sprintf("%d unresolved review thread(s) remain unaddressed.", unresolved)
	}
	if failing := failingRequiredChecks(cr.Checks, cfg.RequiredCFLevel); len(failing) > 0 {
		return fmt.Sprintf("Fix failing required check(s) (%s) before merging CR #%d.", strings.Join(failing, ", "), cr.Number),
			fmt.Sprintf("Required gate check failure: %s.", strings.Join(failing, ", "))
	}
	if dec.Blocker != nil && dec.Blocker.CRNumber == cr.Number {
		return fmt.Sprintf("Resolve policy blocker (%s): %s.", dec.Blocker.Kind, dec.Blocker.Summary),
			nonEmptyOr(dec.Blocker.Detail, dec.Blocker.Summary)
	}
	if cr.State == domain.CRClosed {
		return fmt.Sprintf("Exclude closed CR #%d from the ship stack.", cr.Number),
			"CR is closed and cannot be merged."
	}
	if cr.IsDraft && !cfg.AllowDraft {
		return fmt.Sprintf("Mark CR #%d ready for review before merging.", cr.Number),
			"CR is still in draft state."
	}
	if cr.Approvals.BlockedBySoD {
		return fmt.Sprintf("Obtain an independent human approval on CR #%d.", cr.Number),
			"Segregation of Duties violation: author cannot approve their own change."
	}
	if pending := pendingChecks(cr.Checks); len(pending) > 0 || cr.Mergeability == domain.MergeabilityUnknown {
		return fmt.Sprintf("Wait for pending checks (%s) and mergeability probe on CR #%d.", nonEmptyOr(strings.Join(pending, ", "), "mergeability"), cr.Number),
			"Verification or CI signals are still in flight; merging prematurely risks trunk breakage."
	}
	if isCeiling || !inVerified {
		reason := "No independent verification verdict matches current head SHA / patch-id."
		if entry.Verdict != nil && entry.Verdict.Level.BlocksMerge() {
			reason = fmt.Sprintf("Current verdict level %q blocks merge.", entry.Verdict.Level)
		}
		return fmt.Sprintf("Hold CR #%d at verification ceiling and run independent verification.", cr.Number), reason
	}

	if dec.EffectiveTrust != domain.TrustAuto {
		risk := fmt.Sprintf("Targets branch %s under %s trust mode; human sign-off required before merge.", cr.BaseBranch, effectiveTrustLabel(dec.EffectiveTrust))
		if cfg.ProdPolicyLock && (cfg.Env == domain.EnvProd || domain.IsProtectedBranch(cr.BaseBranch, cfg.ProtectedBranches)) {
			risk = fmt.Sprintf("ProdPolicyLock enforced on %s (env=%s); automated merge is prohibited without human confirmation.", cr.BaseBranch, nonEmptyOr(string(cfg.Env), "unspecified"))
		}
		return fmt.Sprintf("Approve bottom-up merge of CR #%d (%s -> %s).", cr.Number, cr.HeadBranch, cr.BaseBranch), risk
	}

	return fmt.Sprintf("Eligible for automated bottom-up merge into %s.", cr.BaseBranch),
		"Low residual risk: independent verification and required checks passed; monitor post-merge trunk state."
}

func collectEntryEvidence(entry domain.StackEntry) []string {
	cr := entry.CR
	var ev []string
	if strings.TrimSpace(cr.URL) != "" {
		ev = append(ev, fmt.Sprintf("CR #%d URL: %s", cr.Number, strings.TrimSpace(cr.URL)))
	}
	ev = append(ev, fmt.Sprintf("Head SHA: %s (base=%s, head=%s)", nonEmptyOr(cr.HeadSHA, "unknown"), cr.BaseBranch, cr.HeadBranch))

	if len(cr.Checks) > 0 {
		passCount := 0
		failCount := 0
		pendCount := 0
		for _, chk := range cr.Checks {
			switch chk.Conclusion {
			case domain.CheckSuccess:
				passCount++
			case domain.CheckFailure, domain.CheckCancelled:
				failCount++
			case domain.CheckPending:
				pendCount++
			}
		}
		ev = append(ev, fmt.Sprintf("Checks: %d passed, %d failed, %d pending (total %d)", passCount, failCount, pendCount, len(cr.Checks)))
	}

	if entry.Verdict != nil && policy.VerdictMatchesCR(entry.Verdict, cr) {
		v := entry.Verdict
		verifier := v.VerifierActor
		if strings.TrimSpace(v.VerifierModel) != "" {
			verifier = fmt.Sprintf("%s (%s)", verifier, v.VerifierModel)
		}
		ev = append(ev, fmt.Sprintf("Verdict: %s by %s — %s", v.Level, verifier, nonEmptyOr(v.Summary, "verified")))
		for _, p := range v.EvidencePaths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				ev = append(ev, fmt.Sprintf("Proof artifact: %s", trimmed))
			}
		}
	} else {
		ev = append(ev, "Verdict: no matching independent verification verdict")
	}

	return ev
}

func collectProofLinks(ordered []domain.StackEntry, opts KetchupOptions) []string {
	seen := make(map[string]bool)
	var links []string
	add := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		links = append(links, trimmed)
	}

	add(opts.DashboardURL)
	for _, entry := range ordered {
		add(entry.CR.URL)
		for _, chk := range entry.CR.Checks {
			add(chk.URL)
		}
		if entry.Verdict != nil {
			for _, p := range entry.Verdict.EvidencePaths {
				add(p)
			}
		}
	}
	for _, extra := range opts.AdditionalProofLinks {
		add(extra)
	}
	return links
}

func buildStackMermaid(ordered []domain.StackEntry, dec domain.StackDecision, verifiedSet map[int]bool) string {
	var b strings.Builder
	b.WriteString("flowchart TD\n")

	if len(ordered) == 0 {
		b.WriteString("    empty[\"No change requests in stack\"]\n")
		return strings.TrimRight(b.String(), "\n")
	}

	byNumber := make(map[int]domain.StackEntry, len(ordered))
	byHead := make(map[string]int, len(ordered))
	for _, entry := range ordered {
		byNumber[entry.CR.Number] = entry
		if head := strings.TrimSpace(entry.CR.HeadBranch); head != "" {
			byHead[head] = entry.CR.Number
		}
	}

	rootNodes := make(map[string]string)
	rootOrder := make([]string, 0, 2)
	ensureRoot := func(base string) string {
		clean := strings.TrimSpace(base)
		if clean == "" {
			clean = "trunk"
		}
		if id, ok := rootNodes[clean]; ok {
			return id
		}
		id := fmt.Sprintf("base_%d", len(rootNodes)+1)
		rootNodes[clean] = id
		rootOrder = append(rootOrder, clean)
		return id
	}

	var edges []string
	for _, entry := range ordered {
		cr := entry.CR
		parentNum := resolveParentCRNumber(cr, byNumber, byHead)
		if parentNum != 0 {
			edges = append(edges, fmt.Sprintf("    cr_%d --> cr_%d", parentNum, cr.Number))
		} else {
			rootID := ensureRoot(cr.BaseBranch)
			edges = append(edges, fmt.Sprintf("    %s --> cr_%d", rootID, cr.Number))
		}
	}

	for _, baseName := range rootOrder {
		b.WriteString(fmt.Sprintf("    %s[\"Base: %s\"]\n", rootNodes[baseName], sanitizeMermaidLabel(baseName)))
	}

	for _, entry := range ordered {
		cr := entry.CR
		badge := crMermaidBadge(entry, dec, verifiedSet)
		title := truncateLabel(cr.Title, 44)
		label := fmt.Sprintf("CR #%d: %s\\n%s", cr.Number, sanitizeMermaidLabel(title), sanitizeMermaidLabel(badge))
		b.WriteString(fmt.Sprintf("    cr_%d[\"%s\"]\n", cr.Number, label))
	}

	for _, edge := range edges {
		b.WriteString(edge)
		b.WriteByte('\n')
	}

	return strings.TrimRight(b.String(), "\n")
}

func resolveParentCRNumber(cr domain.ChangeRequest, byNumber map[int]domain.StackEntry, byHead map[string]int) int {
	if cr.ParentNumber != nil {
		if _, ok := byNumber[*cr.ParentNumber]; ok && *cr.ParentNumber != cr.Number {
			return *cr.ParentNumber
		}
	}
	if base := strings.TrimSpace(cr.BaseBranch); base != "" {
		if p, ok := byHead[base]; ok && p != cr.Number {
			return p
		}
	}
	return 0
}

func crMermaidBadge(entry domain.StackEntry, dec domain.StackDecision, verifiedSet map[int]bool) string {
	cr := entry.CR
	if cr.State == domain.CRMerged {
		return "MERGED"
	}
	if dec.Blocker != nil && dec.Blocker.CRNumber == cr.Number {
		return fmt.Sprintf("BLOCKED (%s)", dec.Blocker.Kind)
	}
	if dec.PendingCRNumber != nil && *dec.PendingCRNumber == cr.Number {
		return "WAITING"
	}
	if dec.CeilingCRNumber != nil && *dec.CeilingCRNumber == cr.Number {
		return "CEILING (unverified)"
	}
	if verifiedSet[cr.Number] && entry.Verdict != nil {
		return fmt.Sprintf("VERIFIED (%s)", entry.Verdict.Level)
	}
	if entry.Verdict != nil {
		return fmt.Sprintf("UNSHIPPABLE (%s)", entry.Verdict.Level)
	}
	return "UNVERIFIED"
}

func buildExplicitRisks(ordered []domain.StackEntry, dec domain.StackDecision, opts KetchupOptions) []string {
	var risks []string
	if dec.Blocker != nil {
		risks = append(risks, fmt.Sprintf("[%s] %s (%s)", dec.Blocker.Kind, dec.Blocker.Summary, nonEmptyOr(dec.Blocker.Detail, "no extra detail")))
	}
	if dec.CeilingCRNumber != nil {
		risks = append(risks, fmt.Sprintf("Ceiling boundary at CR #%d: this CR and any stacked descendants lack valid independent verification and will NOT be auto-merged.", *dec.CeilingCRNumber))
	}
	if opts.PolicyConfig.ProdPolicyLock && dec.EffectiveTrust != domain.TrustAuto {
		risks = append(risks, fmt.Sprintf("ProdPolicyLock active: effective trust downgraded to %s; human approval required before merge execution.", effectiveTrustLabel(dec.EffectiveTrust)))
	}
	if dec.PendingCRNumber != nil {
		risks = append(risks, fmt.Sprintf("Pending signal on CR #%d: CI checks or forge mergeability have not converged.", *dec.PendingCRNumber))
	}
	if opts.ShipReport != nil && opts.ShipReport.StopReason != "" {
		risks = append(risks, fmt.Sprintf("Shipper execution posture: %s", opts.ShipReport.StopReason))
	}

	for _, entry := range ordered {
		cr := entry.CR
		if cr.State == domain.CRMerged {
			continue
		}
		if cr.Approvals.BlockedBySoD {
			risks = append(risks, fmt.Sprintf("CR #%d SoD alert: author %s cannot self-approve.", cr.Number, nonEmptyOr(cr.Author, "unknown")))
		}
		if cr.Approvals.RequiredCount > 0 && len(cr.Approvals.ApprovedBy) < cr.Approvals.RequiredCount {
			risks = append(risks, fmt.Sprintf("CR #%d approval gap: %d/%d approvals present.", cr.Number, len(cr.Approvals.ApprovedBy), cr.Approvals.RequiredCount))
		}
	}

	if len(risks) == 0 {
		risks = append(risks, "No open policy blockers or unverified ceiling CRs detected; confirm post-merge production monitors after shipping.")
	}
	return dedupeStrings(risks)
}

func renderKetchupMarkdown(b domain.KetchupBriefing, risks []string, shipReport *domain.ShipReport) string {
	var md strings.Builder

	md.WriteString(fmt.Sprintf("# /ketchup Human Sign-Off Briefing: %s\n\n", b.Repo.FullName()))
	md.WriteString(fmt.Sprintf("- **Generated At:** %s\n", b.GeneratedAt.UTC().Format(time.RFC3339)))
	md.WriteString(fmt.Sprintf("- **Stack Status:** `%s`\n", b.StackStatus))
	md.WriteString(fmt.Sprintf("- **Effective Trust Mode:** `%s`\n", effectiveTrustLabel(b.EffectiveTrust)))
	if len(b.VerifiedRunIDs) > 0 {
		md.WriteString(fmt.Sprintf("- **Contiguous Verified Run:** %s\n", formatCRList(b.VerifiedRunIDs)))
	} else {
		md.WriteString("- **Contiguous Verified Run:** none\n")
	}
	if b.CeilingCRNumber != nil {
		md.WriteString(fmt.Sprintf("- **Verification Ceiling:** CR #%d\n", *b.CeilingCRNumber))
	}
	md.WriteByte('\n')

	md.WriteString("## Executive Summary\n\n")
	md.WriteString(b.ExecutiveSummary)
	md.WriteString("\n\n")

	if shipReport != nil && len(shipReport.Actions) > 0 {
		md.WriteString("### Planned / Executed Ship Actions\n\n")
		md.WriteString("| CR | Action | Status | Detail |\n")
		md.WriteString("| --- | --- | --- | --- |\n")
		for _, act := range shipReport.Actions {
			md.WriteString(fmt.Sprintf("| #%d | `%s` | `%s` | %s |\n", act.CRNumber, act.Action, act.Status, sanitizeMarkdownCell(act.Detail)))
		}
		md.WriteByte('\n')
	}

	md.WriteString("## Stack Topology\n\n")
	md.WriteString("```mermaid\n")
	md.WriteString(b.MermaidFlow)
	md.WriteString("\n```\n\n")

	md.WriteString("## Pending Decisions & Agent Recommendations\n\n")
	if len(b.PendingDecisions) == 0 {
		md.WriteString("No open change requests require human action.\n\n")
	} else {
		for _, pd := range b.PendingDecisions {
			md.WriteString(fmt.Sprintf("### CR #%d — %s\n\n", pd.CRNumber, nonEmptyOr(pd.Title, "(untitled)")))
			md.WriteString(fmt.Sprintf("- **Recommendation:** %s\n", pd.Recommendation))
			md.WriteString(fmt.Sprintf("- **Explicit Risk:** %s\n", pd.ExplicitRisk))
			if len(pd.Evidence) > 0 {
				md.WriteString("- **Evidence:**\n")
				for _, ev := range pd.Evidence {
					md.WriteString(fmt.Sprintf("  - %s\n", ev))
				}
			}
			md.WriteByte('\n')
		}
	}

	md.WriteString("## Evidence & Proof Links\n\n")
	if len(b.ProofLinks) == 0 {
		md.WriteString("- No external URLs or proof artifact paths recorded.\n\n")
	} else {
		for _, link := range b.ProofLinks {
			md.WriteString(fmt.Sprintf("- `%s`\n", link))
		}
		md.WriteByte('\n')
	}

	md.WriteString("## Explicit Risk Callouts\n\n")
	for _, r := range risks {
		md.WriteString(fmt.Sprintf("- %s\n", r))
	}

	return md.String()
}

func countUnresolved(threads []domain.ReviewThread) int {
	n := 0
	for _, th := range threads {
		if !th.Resolved {
			n++
		}
	}
	return n
}

func failingRequiredChecks(checks []domain.PipelineCheck, level domain.CFLevel) []string {
	reqSet := make(map[domain.CheckCategory]bool)
	for _, cat := range level.RequiredCategories() {
		reqSet[cat] = true
	}
	var out []string
	for _, chk := range checks {
		if (chk.Conclusion == domain.CheckFailure || chk.Conclusion == domain.CheckCancelled) &&
			(chk.Required || reqSet[chk.Category]) {
			out = append(out, chk.Name)
		}
	}
	sort.Strings(out)
	return out
}

func pendingChecks(checks []domain.PipelineCheck) []string {
	var out []string
	for _, chk := range checks {
		if chk.Conclusion == domain.CheckPending && (chk.Required || chk.Category == domain.CategoryReviewAutomation) {
			out = append(out, chk.Name)
		}
	}
	sort.Strings(out)
	return out
}

func formatCRList(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("#%d", id)
	}
	return strings.Join(parts, ", ")
}

func sanitizeMermaidLabel(s string) string {
	s = strings.ReplaceAll(s, "\"", "'")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "<", "(")
	s = strings.ReplaceAll(s, ">", ")")
	return strings.TrimSpace(s)
}

func sanitizeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "|", "/")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func truncateLabel(s string, max int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= max || max <= 3 {
		return s
	}
	return string(runes[:max-3]) + "..."
}

func nonEmptyOr(val, fallback string) string {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		return trimmed
	}
	return fallback
}

func dedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}
