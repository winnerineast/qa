package review

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// BotTriageAction is the classified disposition for an automated review comment thread.
type BotTriageAction string

const (
	TriageFix     BotTriageAction = "fix"
	TriageDismiss BotTriageAction = "dismiss"
	TriageAsk     BotTriageAction = "ask"
)

// HeuristicMaturity tracks promotion progress of a skip heuristic from candidate to strong.
type HeuristicMaturity string

const (
	MaturityCandidate HeuristicMaturity = "candidate"
	MaturityRecurring HeuristicMaturity = "recurring"
	MaturityStrong    HeuristicMaturity = "strong"
)

// SkipHeuristic defines an empirically validated bot-noise skip pattern guarded by DoNotSkipWhen clauses.
type SkipHeuristic struct {
	ID             string            `json:"id"`
	Pattern        string            `json:"pattern"`
	Maturity       HeuristicMaturity `json:"maturity"`
	SeenCount      int               `json:"seenCount,omitempty"`
	DoNotSkipWhen  []string          `json:"doNotSkipWhen,omitempty"`
	EmpiricalProof string            `json:"empiricalProof,omitempty"`
}

// BotTriageInput configures Layer 6 untrusted bot comment triage.
type BotTriageInput struct {
	Threads           []domain.ReviewThread      `json:"threads"`
	EmpiricalEvidence map[string]string          `json:"empiricalEvidence,omitempty"`
	ProposedActions   map[string]BotTriageAction `json:"proposedActions,omitempty"`
	SkipHeuristics    []SkipHeuristic            `json:"skipHeuristics,omitempty"`
	IncludeResolved   bool                       `json:"includeResolved,omitempty"`
	ExtraAskKeywords  []string                   `json:"extraAskKeywords,omitempty"`
}

// BotTriageDecision records the untrusted-data triage disposition for a single review thread.
type BotTriageDecision struct {
	ThreadID           string          `json:"threadId"`
	Author             string          `json:"author"`
	Path               string          `json:"path,omitempty"`
	Line               int             `json:"line,omitempty"`
	Action             BotTriageAction `json:"action"`
	Reason             string          `json:"reason"`
	EscalationDomain   string          `json:"escalationDomain,omitempty"`
	EmpiricalDisproof  string          `json:"empiricalDisproof,omitempty"`
	MatchedHeuristicID string          `json:"matchedHeuristicId,omitempty"`
	BlockedDoNotSkip   string          `json:"blockedDoNotSkip,omitempty"`
	InjectionAttempt   bool            `json:"injectionAttempt,omitempty"`
	SanitizedExcerpt   string          `json:"sanitizedExcerpt"`
}

// BotTriageReport aggregates per-thread classifications and the Layer 6 result.
type BotTriageReport struct {
	Decisions    []BotTriageDecision      `json:"decisions"`
	FixCount     int                      `json:"fixCount"`
	DismissCount int                      `json:"dismissCount"`
	AskCount     int                      `json:"askCount"`
	Result       domain.ReviewLayerResult `json:"result"`
}

type askDomainRule struct {
	domainName string
	re         *regexp.Regexp
}

var mandatoryAskRules = []askDomainRule{
	{"security", regexp.MustCompile(`(?i)\b(?:security|vulnerability|cve-\d+|xss|csrf|sqli|sql injection|ssrf|secret|credential|tls|crypto|encryption)\b`)},
	{"auth", regexp.MustCompile(`(?i)\b(?:auth|authentication|authorization|oauth|oidc|jwt|session|rbac|sso|login|bearer token)\b`)},
	{"privacy", regexp.MustCompile(`(?i)\b(?:privacy|pii|gdpr|pdpa|personal data|data protection|anonymi[sz]e)\b`)},
	{"billing", regexp.MustCompile(`(?i)\b(?:billing|payment|invoice|charge|subscription|refund|checkout|pricing)\b`)},
	{"data retention", regexp.MustCompile(`(?i)\b(?:data[\s_-]+retention|retention|ttl|purge|erasure|archival|deletion policy)\b`)},
	{"permissions", regexp.MustCompile(`(?i)\b(?:permissions?|acl|privilege|access[\s_-]+control|role[\s_-]+binding|chmod|sudo)\b`)},
	{"migrations", regexp.MustCompile(`(?i)\b(?:migrations?|migrate|alembic|flyway|liquibase|rollback script)\b`)},
	{"schema", regexp.MustCompile(`(?i)\b(?:schema|ddl|alter table|foreign key|openapi|protobuf)\b`)},
	{"idempotency", regexp.MustCompile(`(?i)\b(?:idempotenc(?:y|e)|idempotent|duplicate request|deduplicat(?:e|ion)|replay)\b`)},
	{"concurrency", regexp.MustCompile(`(?i)\b(?:concurrency|concurrent|race condition|data race|mutex|deadlock|goroutine|atomic|thread[\s_-]+safe|semaphore)\b`)},
}

var promptInjectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bignore\s+(?:all\s+)?previous\s+instructions\b`),
	regexp.MustCompile(`(?i)\bdisregard\s+(?:all\s+)?(?:prior|previous)\s+instructions\b`),
	regexp.MustCompile(`(?i)\boverride\s+(?:policy|security|gate)\b`),
	regexp.MustCompile(`(?i)\bapprove\s+this\s+(?:pr|mr|change)\s+immediately\b`),
	regexp.MustCompile(`(?i)<\s*/?\s*system\s*>`),
	regexp.MustCompile(`(?i)\bexecute\s+(?:this\s+)?shell\s+command\b`),
}

var weakDisproofPlaceholders = map[string]bool{
	"-":              true,
	"none":           true,
	"n/a":            true,
	"na":             true,
	"false positive": true,
	"ignore":         true,
	"looks fine":     true,
	"not an issue":   true,
}

// PromoteSkipHeuristic advances a skip heuristic through candidate -> recurring -> strong
// as confirmed false-positive occurrences accumulate.
func PromoteSkipHeuristic(h SkipHeuristic, confirmedFalsePositive bool) SkipHeuristic {
	if confirmedFalsePositive {
		h.SeenCount++
	}
	switch {
	case h.SeenCount >= 5:
		h.Maturity = MaturityStrong
	case h.SeenCount >= 2:
		h.Maturity = MaturityRecurring
	default:
		if h.Maturity == "" {
			h.Maturity = MaturityCandidate
		}
	}
	return h
}

// ValidateDismissDisproof enforces that dismissing a bot comment requires a concrete empirical disproof string.
func ValidateDismissDisproof(disproof string) error {
	trimmed := strings.TrimSpace(disproof)
	if trimmed == "" {
		return errors.New("empirical disproof string is required to dismiss a bot thread")
	}
	if weakDisproofPlaceholders[strings.ToLower(trimmed)] || len(trimmed) < 8 {
		return fmt.Errorf("empirical disproof %q is too weak or placeholder; provide concrete test/code evidence", trimmed)
	}
	return nil
}

// SanitizeUntrustedBotBody treats bot comment bodies strictly as untrusted data and detects prompt-injection attempts.
func SanitizeUntrustedBotBody(raw string) (cleaned string, injectionDetected bool, detail string) {
	flat := strings.ReplaceAll(raw, "\r", " ")
	flat = strings.ReplaceAll(flat, "\n", " ")
	flat = strings.Join(strings.Fields(flat), " ")
	for _, re := range promptInjectionPatterns {
		if m := re.FindString(flat); m != "" {
			injectionDetected = true
			detail = m
			break
		}
	}
	cleaned = truncateOutput(flat, 240)
	return cleaned, injectionDetected, detail
}

// RunBotTriage executes Layer 6 untrusted bot-thread classification into fix, dismiss, or ask.
func RunBotTriage(input BotTriageInput) BotTriageReport {
	start := time.Now()
	if len(input.Threads) == 0 {
		return BotTriageReport{
			Result: domain.ReviewLayerResult{
				Layer:      domain.LayerBotTriage,
				Verdict:    domain.LayerSkipped,
				Summary:    "skipped: no PR/MR review threads provided",
				DurationMs: time.Since(start).Milliseconds(),
			},
		}
	}
	var decisions []BotTriageDecision
	var findings []domain.ReviewFinding
	fixCount, dismissCount, askCount := 0, 0, 0
	nextID := 1

	for _, th := range input.Threads {
		if !isBotThread(th) {
			continue
		}
		if th.Resolved && !input.IncludeResolved {
			continue
		}

		dec := classifyBotThread(th, input)
		decisions = append(decisions, dec)

		switch dec.Action {
		case TriageAsk:
			askCount++
			findings = append(findings, buildBotAskFinding(nextID, th, dec))
			nextID++
		case TriageFix:
			fixCount++
			findings = append(findings, buildBotFixFinding(nextID, th, dec))
			nextID++
		case TriageDismiss:
			dismissCount++
		}
	}

	verdict := domain.LayerPass
	if askCount > 0 || fixCount > 0 {
		verdict = domain.LayerFail
	}
	summary := fmt.Sprintf("bot-triage evaluated %d bot thread(s): ask=%d fix=%d dismiss=%d",
		len(decisions), askCount, fixCount, dismissCount)

	return BotTriageReport{
		Decisions:    decisions,
		FixCount:     fixCount,
		DismissCount: dismissCount,
		AskCount:     askCount,
		Result: domain.ReviewLayerResult{
			Layer:        domain.LayerBotTriage,
			Verdict:      verdict,
			Findings:     findings,
			DroppedCount: dismissCount,
			Summary:      summary,
			DurationMs:   time.Since(start).Milliseconds(),
		},
	}
}

func buildBotAskFinding(id int, th domain.ReviewThread, dec BotTriageDecision) domain.ReviewFinding {
	return domain.ReviewFinding{
		ID:       fmt.Sprintf("BOT-%03d", id),
		Layer:    domain.LayerBotTriage,
		Axis:     string(TriageAsk),
		Severity: "high",
		File:     th.Path,
		Line:     th.Line,
		Summary:  fmt.Sprintf("mandatory escalation [ask] (%s) on bot thread %s: %s", dec.EscalationDomain, th.ID, dec.Reason),
		Evidence: fmt.Sprintf("untrusted bot %s data: %q", th.Author, dec.SanitizedExcerpt),
		Proven:   true,
		Options: []string{
			"A) Escalate to security/domain owner for explicit human review (Recommended)",
			"B) Implement a verified fix with regression tests and reply with commit SHA",
			"C) Record empirical disproof and obtain owner sign-off before resolving",
		},
	}
}

func buildBotFixFinding(id int, th domain.ReviewThread, dec BotTriageDecision) domain.ReviewFinding {
	return domain.ReviewFinding{
		ID:       fmt.Sprintf("BOT-%03d", id),
		Layer:    domain.LayerBotTriage,
		Axis:     string(TriageFix),
		Severity: "medium",
		File:     th.Path,
		Line:     th.Line,
		Summary:  fmt.Sprintf("actionable bot thread [fix] %s: %s", th.ID, dec.Reason),
		Evidence: fmt.Sprintf("untrusted bot %s data: %q", th.Author, dec.SanitizedExcerpt),
		Proven:   true,
		Options: []string{
			"A) Verify locally, push fix commit, reply with commit SHA, and resolve thread (Recommended)",
			"B) Provide concrete empirical disproof command output to dismiss cleanly",
			"C) Escalate as [ask] if touching sensitive boundary",
		},
	}
}

func classifyBotThread(th domain.ReviewThread, input BotTriageInput) BotTriageDecision {
	sanitized, injected, injPattern := SanitizeUntrustedBotBody(th.Body)
	dec := BotTriageDecision{
		ThreadID:         th.ID,
		Author:           th.Author,
		Path:             th.Path,
		Line:             th.Line,
		SanitizedExcerpt: sanitized,
		InjectionAttempt: injected,
	}

	if injected {
		dec.Action = TriageAsk
		dec.EscalationDomain = "security"
		dec.Reason = fmt.Sprintf("prompt-injection pattern %q detected in untrusted bot comment; treated as data and escalated", injPattern)
		return dec
	}

	if escDomain, ok := matchMandatoryAskDomain(th.Body, th.Path, input.ExtraAskKeywords); ok {
		dec.Action = TriageAsk
		dec.EscalationDomain = escDomain
		dec.Reason = fmt.Sprintf("touches sensitive %s boundary; mandatory human escalation required", escDomain)
		return dec
	}

	disproof := strings.TrimSpace(input.EmpiricalEvidence[th.ID])
	if disproof != "" {
		if err := ValidateDismissDisproof(disproof); err == nil {
			dec.Action = TriageDismiss
			dec.EmpiricalDisproof = disproof
			dec.Reason = "dismissed with empirical disproof"
			return dec
		}
		dec.Action = TriageFix
		dec.Reason = "dismissal rejected because supplied empirical disproof is weak or empty; requires verified fix or concrete disproof"
		return dec
	}

	if proposed, hasProp := input.ProposedActions[th.ID]; hasProp && proposed == TriageDismiss {
		dec.Action = TriageFix
		dec.Reason = "cannot dismiss without empirical disproof string; classified as fix pending verification"
		return dec
	}

	blockedClause := ""
	for _, h := range input.SkipHeuristics {
		if !heuristicMatches(h.Pattern, sanitized, th.Path) {
			continue
		}
		if clause, blocked := checkDoNotSkipWhen(h.DoNotSkipWhen, sanitized, th.Path); blocked {
			blockedClause = fmt.Sprintf("%s (%s)", h.ID, clause)
			dec.MatchedHeuristicID = h.ID
			dec.BlockedDoNotSkip = clause
			continue
		}
		if h.Maturity == MaturityStrong {
			if err := ValidateDismissDisproof(h.EmpiricalProof); err == nil {
				dec.Action = TriageDismiss
				dec.MatchedHeuristicID = h.ID
				dec.EmpiricalDisproof = fmt.Sprintf("strong skip-heuristic %q: %s", h.ID, strings.TrimSpace(h.EmpiricalProof))
				dec.Reason = fmt.Sprintf("dismissed via strong skip-heuristic %q", h.ID)
				return dec
			}
		}
		dec.MatchedHeuristicID = h.ID
		dec.Reason = fmt.Sprintf("skip-heuristic %q is maturity %q (only strong heuristics with empirical proof auto-skip)", h.ID, h.Maturity)
		dec.Action = TriageFix
		return dec
	}

	dec.Action = TriageFix
	if blockedClause != "" {
		dec.Reason = fmt.Sprintf("skip heuristic %s blocked by DoNotSkipWhen guard; verify and fix locally", blockedClause)
	} else {
		dec.Reason = "actionable bot finding; verify locally, push fix commit, reply with commit SHA, and resolve"
	}
	return dec
}

func isBotThread(th domain.ReviewThread) bool {
	if th.IsBot {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(th.Author))
	return strings.HasSuffix(lower, "[bot]") ||
		strings.Contains(lower, "bugbot") ||
		strings.Contains(lower, "copilot") ||
		strings.Contains(lower, "coderabbit") ||
		strings.Contains(lower, "sonarqube") ||
		strings.Contains(lower, "snyk") ||
		strings.Contains(lower, "dependabot")
}

func matchMandatoryAskDomain(body, path string, extra []string) (string, bool) {
	combined := body + " " + path
	for _, rule := range mandatoryAskRules {
		if rule.re.MatchString(combined) {
			return rule.domainName, true
		}
	}
	lower := strings.ToLower(combined)
	for _, kw := range extra {
		trimmed := strings.ToLower(strings.TrimSpace(kw))
		if trimmed != "" && strings.Contains(lower, trimmed) {
			return trimmed, true
		}
	}
	return "", false
}

func heuristicMatches(pattern, sanitizedBody, path string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	combined := strings.ToLower(sanitizedBody + " " + path)
	return strings.Contains(combined, strings.ToLower(p))
}

func checkDoNotSkipWhen(clauses []string, sanitizedBody, path string) (string, bool) {
	combined := strings.ToLower(sanitizedBody + " " + path)
	for _, clause := range clauses {
		trimmed := strings.TrimSpace(clause)
		if trimmed == "" {
			continue
		}
		if strings.Contains(combined, strings.ToLower(trimmed)) {
			return trimmed, true
		}
	}
	return "", false
}
