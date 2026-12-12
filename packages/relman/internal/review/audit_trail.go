package review

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// AuditTrailInput configures Layer 7 verification ledger, verdict, and SoD auditing.
type AuditTrailInput struct {
	Decisions     []domain.DecisionRow         `json:"decisions,omitempty"`
	TSVRaw        string                       `json:"tsvRaw,omitempty"`
	Verdicts      []domain.VerificationVerdict `json:"verdicts,omitempty"`
	Events        []domain.Event               `json:"events,omitempty"`
	Countersigns  []domain.CountersignRecord   `json:"countersigns,omitempty"`
	RequiredGates []string                     `json:"requiredGates,omitempty"`
}

// AuditTrailReport captures Layer 7 mandatory attention items and PASS/FAIL verdict.
type AuditTrailReport struct {
	Attention []string                 `json:"attention,omitempty"`
	Result    domain.ReviewLayerResult `json:"result"`
}

var (
	weakEvidenceWords = map[string]bool{
		"":            true,
		"-":           true,
		"'-":          true,
		"none":        true,
		"n/a":         true,
		"na":          true,
		"tbd":         true,
		"todo":        true,
		"unknown":     true,
		"lgtm":        true,
		"looks good":  true,
		"it compiles": true,
		"trust me":    true,
	}

	skippedGateRe = regexp.MustCompile(`(?i)\b(?:gate[-_\s]+skipped|skipped[-_\s]+gate|bypass(?:ed)?|soft[-_\s]*fail|type-check-only|verifier-blocked|verifier-failed|unverified|not[-_\s]+run|disabled[-_\s]+check)\b`)
	bareSkippedRe = regexp.MustCompile(`(?i)(?:^|[\s,;:(])skipped(?:$|[\s,;.)])`)
	zeroSkippedRe = regexp.MustCompile(`(?i)\b(?:0|zero|no|never)\s+skipped\b`)
	waivedGateRe  = regexp.MustCompile(`(?i)\b(?:waived|loosened|relaxed)\b`)
	claimPassRe   = regexp.MustCompile(`(?i)\b(?:pass|passed|verified|unlocked|ready|approved|complete)\b`)
)

// ParseDecisionsTSV parses an append-only decisions.tsv file into DecisionRow records.
func ParseDecisionsTSV(raw string) ([]domain.DecisionRow, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	var rows []domain.DecisionRow

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if idx == 0 && trimmed == domain.TSVHeader {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 6 {
			return nil, fmt.Errorf("decisions.tsv line %d: expected 6 tab-separated columns, got %d", idx+1, len(cols))
		}
		ts, err := parseDecisionTime(strings.TrimSpace(cols[0]))
		if err != nil {
			return nil, fmt.Errorf("decisions.tsv line %d timestamp: %w", idx+1, err)
		}
		rows = append(rows, domain.DecisionRow{
			Timestamp: ts,
			Phase:     cols[1],
			Decision:  cols[2],
			Why:       cols[3],
			Evidence:  cols[4],
			Result:    cols[5],
		})
	}
	return rows, nil
}

func parseDecisionTime(raw string) (time.Time, error) {
	if raw == "" || raw == "-" {
		return time.Time{}, nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts, nil
	}
	return time.Parse(time.RFC3339, raw)
}

// RunAuditTrail executes Layer 7 auditing of decision rows against verdicts, events, and SoD rules.
func RunAuditTrail(input AuditTrailInput) (AuditTrailReport, error) {
	start := time.Now()

	decisions := append([]domain.DecisionRow(nil), input.Decisions...)
	if len(decisions) == 0 && strings.TrimSpace(input.TSVRaw) != "" {
		parsed, err := ParseDecisionsTSV(input.TSVRaw)
		if err != nil {
			return AuditTrailReport{}, err
		}
		decisions = parsed
	}
	if len(decisions) == 0 && len(input.Verdicts) == 0 && len(input.Countersigns) == 0 && len(input.Events) == 0 && len(input.RequiredGates) == 0 {
		return AuditTrailReport{
			Result: domain.ReviewLayerResult{
				Layer:      domain.LayerAuditTrail,
				Verdict:    domain.LayerSkipped,
				Summary:    "skipped: no decisions.tsv rows, verdicts, countersigns, or events provided",
				DurationMs: time.Since(start).Milliseconds(),
			},
		}, nil
	}

	var findings []domain.ReviewFinding
	var attention []string
	nextID := 1

	emit := func(category, severity, summary, evidence, attentionMsg string) {
		findings = append(findings, domain.ReviewFinding{
			ID:       fmt.Sprintf("AUDIT-%03d", nextID),
			Layer:    domain.LayerAuditTrail,
			Axis:     category,
			Severity: severity,
			Summary:  summary,
			Evidence: evidence,
			Proven:   true,
		})
		attention = append(attention, attentionMsg)
		nextID++
	}

	validCountersigns := validCountersignMap(input.Countersigns, emit)
	auditDecisionRows(decisions, validCountersigns, emit)
	auditVerificationVerdicts(input.Verdicts, decisions, emit)
	auditEvents(input.Events, emit)
	auditRequiredGates(input.RequiredGates, decisions, input.Events, emit)

	verdict := domain.LayerPass
	if len(findings) > 0 {
		verdict = domain.LayerFail
	}
	summary := fmt.Sprintf("audit-trail inspected %d decision row(s), %d verdict(s), %d event(s): %d attention item(s)",
		len(decisions), len(input.Verdicts), len(input.Events), len(attention))

	return AuditTrailReport{
		Attention: attention,
		Result: domain.ReviewLayerResult{
			Layer:      domain.LayerAuditTrail,
			Verdict:    verdict,
			Findings:   findings,
			Summary:    summary,
			DurationMs: time.Since(start).Milliseconds(),
		},
	}, nil
}

type auditEmitFn func(category, severity, summary, evidence, attentionMsg string)

func validCountersignMap(records []domain.CountersignRecord, emit auditEmitFn) map[string]bool {
	valid := make(map[string]bool)
	for i, rec := range records {
		if err := rec.Validate(); err != nil {
			emit("sod", "high",
				fmt.Sprintf("countersign record %q violates validation/SoD: %v", rec.ID, err),
				fmt.Sprintf("requestedBy=%q countersignedBy=%q gate=%q", rec.RequestedBy, rec.CountersignedBy, rec.GateName),
				fmt.Sprintf("[AUDIT][SOD-VIOLATION] countersign #%d (%s): %v", i+1, rec.GateName, err))
			continue
		}
		valid[strings.ToLower(strings.TrimSpace(rec.GateName))] = true
	}
	return valid
}

func auditDecisionRows(rows []domain.DecisionRow, validCountersigns map[string]bool, emit auditEmitFn) {
	for i, row := range rows {
		rowNum := i + 1
		ev := strings.TrimSpace(row.Evidence)
		if isWeakEvidence(ev) {
			emit("weak-evidence", "high",
				fmt.Sprintf("decision row %d (%s/%s) has weak or missing evidence %q", rowNum, row.Phase, row.Decision, row.Evidence),
				row.FormatTSV(),
				fmt.Sprintf("[AUDIT][WEAK-EVIDENCE] row %d (%s): evidence=%q", rowNum, row.Phase, row.Evidence))
		}

		res := strings.TrimSpace(row.Result)
		if isWeakEvidence(res) {
			emit("weak-evidence", "high",
				fmt.Sprintf("decision row %d (%s) has empty or placeholder result %q", rowNum, row.Phase, row.Result),
				row.FormatTSV(),
				fmt.Sprintf("[AUDIT][MISSING-RESULT] row %d (%s): result=%q", rowNum, row.Phase, row.Result))
		}

		combined := strings.Join([]string{row.Decision, row.Why, row.Evidence, row.Result}, " ")
		if hasSkippedGateIndicator(combined) {
			emit("skipped-gate", "high",
				fmt.Sprintf("decision row %d (%s) records a skipped or failed verification gate", rowNum, row.Phase),
				row.FormatTSV(),
				fmt.Sprintf("[AUDIT][SKIPPED-GATE] row %d (%s): %s / %s", rowNum, row.Phase, row.Decision, row.Result))
		}

		if waivedGateRe.MatchString(combined) && !hasMatchingCountersign(combined, validCountersigns) {
			emit("unapproved-waiver", "high",
				fmt.Sprintf("decision row %d (%s) indicates a gate waiver/relaxation without valid countersign", rowNum, row.Phase),
				row.FormatTSV(),
				fmt.Sprintf("[AUDIT][UNCOUNTERSIGNED-WAIVER] row %d (%s): %s", rowNum, row.Phase, row.Decision))
		}
	}
}

func auditVerificationVerdicts(verdicts []domain.VerificationVerdict, decisions []domain.DecisionRow, emit auditEmitFn) {
	hasBlockingVerdict := false
	for _, v := range verdicts {
		if strings.EqualFold(strings.TrimSpace(v.VerifierActor), strings.TrimSpace(v.AuthorActor)) &&
			strings.TrimSpace(v.VerifierActor) != "" {
			emit("sod", "high",
				fmt.Sprintf("Segregation of Duties violation on CR #%d: verifier %q equals author %q", v.CRNumber, v.VerifierActor, v.AuthorActor),
				fmt.Sprintf("verdict=%s level=%s headSha=%s", v.ID, v.Level, v.HeadSHA),
				fmt.Sprintf("[AUDIT][SOD-VIOLATION] CR #%d verdict %s: verifier %q == author %q", v.CRNumber, v.ID, v.VerifierActor, v.AuthorActor))
		} else if err := v.Validate(); err != nil {
			emit("invalid-verdict", "high",
				fmt.Sprintf("verification verdict %q on CR #%d failed validation: %v", v.ID, v.CRNumber, err),
				fmt.Sprintf("verifier=%q author=%q level=%s", v.VerifierActor, v.AuthorActor, v.Level),
				fmt.Sprintf("[AUDIT][INVALID-VERDICT] CR #%d verdict %s: %v", v.CRNumber, v.ID, err))
		}

		if v.Level.BlocksMerge() {
			hasBlockingVerdict = true
			emit("skipped-gate", "high",
				fmt.Sprintf("verification verdict %q on CR #%d has non-qualifying level %q", v.ID, v.CRNumber, v.Level),
				fmt.Sprintf("verifier=%s summary=%s", v.VerifierActor, v.Summary),
				fmt.Sprintf("[AUDIT][BLOCKING-VERDICT] CR #%d has level %q (%s)", v.CRNumber, v.Level, v.Summary))
		}

		if strings.TrimSpace(v.Summary) == "" && len(v.EvidencePaths) == 0 {
			emit("weak-evidence", "high",
				fmt.Sprintf("verification verdict %q on CR #%d lacks summary and evidencePaths", v.ID, v.CRNumber),
				fmt.Sprintf("verdict=%s level=%s", v.ID, v.Level),
				fmt.Sprintf("[AUDIT][WEAK-VERDICT-EVIDENCE] CR #%d verdict %s has no proof paths or summary", v.CRNumber, v.ID))
		}
	}

	if hasBlockingVerdict && decisionsClaimCleanPass(decisions) {
		emit("ledger-contradiction", "high",
			"decision log claims passing/unlocked outcome despite blocking verification verdict",
			fmt.Sprintf("decisions=%d verdicts=%d", len(decisions), len(verdicts)),
			"[AUDIT][CONTRADICTION] decision log reports pass/verified while recorded verdict blocks merge")
	}
}

func auditEvents(events []domain.Event, emit auditEmitFn) {
	andonActive := false
	for _, ev := range events {
		lowerType := strings.ToLower(strings.TrimSpace(ev.Type))
		lowerMsg := strings.ToLower(strings.TrimSpace(ev.Message))

		if strings.Contains(lowerType, "andon") {
			if strings.Contains(lowerType, "clear") || strings.Contains(lowerMsg, "cleared") {
				andonActive = false
			} else if strings.Contains(lowerType, "raise") || strings.Contains(lowerType, "active") || strings.Contains(lowerType, "trigger") {
				andonActive = true
			}
		}

		if strings.Contains(lowerType, "sod") || strings.Contains(lowerMsg, "verifier == author") || strings.Contains(lowerMsg, "self-verified") {
			emit("sod", "high",
				fmt.Sprintf("event #%d (%s) indicates Segregation of Duties violation", ev.Sequence, ev.Type),
				ev.Message,
				fmt.Sprintf("[AUDIT][SOD-EVENT] seq %d (%s): %s", ev.Sequence, ev.Type, ev.Message))
		}

		if strings.Contains(lowerType, "skip") || strings.Contains(lowerType, "bypass") ||
			hasSkippedGateIndicator(ev.Message) {
			emit("skipped-gate", "high",
				fmt.Sprintf("event #%d (%s) records a skipped or failing gate", ev.Sequence, ev.Type),
				ev.Message,
				fmt.Sprintf("[AUDIT][GATE-EVENT] seq %d (%s): %s", ev.Sequence, ev.Type, ev.Message))
		}

		if vActor, aActor := extractEventActors(ev); vActor != "" && aActor != "" && strings.EqualFold(vActor, aActor) {
			emit("sod", "high",
				fmt.Sprintf("event #%d payload violates SoD: verifierActor %q matches authorActor %q", ev.Sequence, vActor, aActor),
				ev.Message,
				fmt.Sprintf("[AUDIT][SOD-PAYLOAD] seq %d: verifier %q == author %q", ev.Sequence, vActor, aActor))
		}
	}

	if andonActive {
		emit("andon-active", "high",
			"global Andon stop event raised without a subsequent clear event",
			"unclosed Andon state in event stream",
			"[AUDIT][ANDON-OPEN] global Andon raised in event log and not cleared")
	}
}

func extractEventActors(ev domain.Event) (verifierActor, authorActor string) {
	if ev.Payload == nil {
		return "", ""
	}
	if m, ok := ev.Payload.(map[string]string); ok {
		return strings.TrimSpace(m["verifierActor"]), strings.TrimSpace(m["authorActor"])
	}
	raw, err := json.Marshal(ev.Payload)
	if err != nil {
		return "", ""
	}
	var actors struct {
		VerifierActor string `json:"verifierActor"`
		AuthorActor   string `json:"authorActor"`
	}
	if err := json.Unmarshal(raw, &actors); err != nil {
		return "", ""
	}
	return strings.TrimSpace(actors.VerifierActor), strings.TrimSpace(actors.AuthorActor)
}

func auditRequiredGates(required []string, decisions []domain.DecisionRow, events []domain.Event, emit auditEmitFn) {
	for _, gate := range required {
		trimmed := strings.TrimSpace(gate)
		if trimmed == "" || hasPassingGateRecord(trimmed, decisions, events) {
			continue
		}
		emit("missing-gate", "high",
			fmt.Sprintf("required gate %q has no verified passing record in decision log or events", trimmed),
			fmt.Sprintf("requiredGate=%s", trimmed),
			fmt.Sprintf("[AUDIT][MISSING-GATE] required gate %q unverified or skipped", trimmed))
	}
}

func hasPassingGateRecord(gate string, decisions []domain.DecisionRow, events []domain.Event) bool {
	lowerGate := strings.ToLower(gate)
	for _, row := range decisions {
		rowBlob := strings.ToLower(strings.Join([]string{row.Phase, row.Decision, row.Why, row.Evidence, row.Result}, " "))
		if !strings.Contains(rowBlob, lowerGate) {
			continue
		}
		if hasSkippedGateIndicator(rowBlob) || isWeakEvidence(row.Evidence) {
			continue
		}
		if claimPassRe.MatchString(row.Result) || !strings.Contains(strings.ToLower(row.Result), "fail") {
			return true
		}
	}
	for _, ev := range events {
		evBlob := strings.ToLower(ev.Type + " " + ev.Message)
		if strings.Contains(evBlob, lowerGate) && !hasSkippedGateIndicator(evBlob) && !strings.Contains(evBlob, "fail") {
			return true
		}
	}
	return false
}

func isWeakEvidence(s string) bool {
	trimmed := strings.TrimSpace(s)
	trimmedNoQuote := strings.TrimPrefix(trimmed, "'")
	return weakEvidenceWords[strings.ToLower(trimmed)] || weakEvidenceWords[strings.ToLower(trimmedNoQuote)]
}

func hasSkippedGateIndicator(text string) bool {
	if skippedGateRe.MatchString(text) {
		return true
	}
	if bareSkippedRe.MatchString(text) && !zeroSkippedRe.MatchString(text) {
		return true
	}
	return false
}

func hasMatchingCountersign(text string, valid map[string]bool) bool {
	lower := strings.ToLower(text)
	for gate := range valid {
		if gate != "" && strings.Contains(lower, gate) {
			return true
		}
	}
	return false
}

func decisionsClaimCleanPass(rows []domain.DecisionRow) bool {
	for _, row := range rows {
		blob := strings.Join([]string{row.Decision, row.Why, row.Evidence, row.Result}, " ")
		if hasSkippedGateIndicator(blob) {
			continue
		}
		if claimPassRe.MatchString(row.Result) {
			return true
		}
	}
	return false
}
