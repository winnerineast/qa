package validate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// HTTPProbeKind categorizes live HTTP application compliance checks.
type HTTPProbeKind string

const (
	HTTPProbeHealth          HTTPProbeKind = "http-health"
	HTTPProbeSecurityHeaders HTTPProbeKind = "http-security-headers"
	HTTPProbeRBAC            HTTPProbeKind = "http-rbac"
	HTTPProbeSecretHygiene   HTTPProbeKind = "http-secret-hygiene"
)

// HTTPProbeSpec configures a single live HTTP compliance check against a target web app.
type HTTPProbeSpec struct {
	Name                   string            `json:"name"`
	Kind                   HTTPProbeKind     `json:"kind,omitempty"`
	Method                 string            `json:"method,omitempty"`
	Path                   string            `json:"path"`
	Headers                map[string]string `json:"headers,omitempty"`
	ExpectedStatus         int               `json:"expectedStatus,omitempty"`
	AllowedStatuses        []int             `json:"allowedStatuses,omitempty"`
	RequireSecurityHeaders bool              `json:"requireSecurityHeaders,omitempty"`
	RequiredHeaders        []string          `json:"requiredHeaders,omitempty"`
	RequireUnauthDenied    bool              `json:"requireUnauthDenied,omitempty"`
	CheckSecretLeak        bool              `json:"checkSecretLeak,omitempty"`
	DisableSecretCheck     bool              `json:"disableSecretCheck,omitempty"`
}

const maxProbeBodyBytes = 2 << 20 // 2 MiB

var defaultRequiredSecurityHeaders = []string{
	"Content-Security-Policy",
	"X-Content-Type-Options",
	"X-Frame-Options",
}

type secretPatternRule struct {
	name string
	re   *regexp.Regexp
}

var responseSecretPatterns = []secretPatternRule{
	{
		name: "private-key-pem",
		re:   regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		name: "github-token",
		re:   regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	},
	{
		name: "gitlab-token",
		re:   regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`),
	},
	{
		name: "aws-access-key",
		re:   regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	},
	{
		name: "credential-assignment",
		re:   regexp.MustCompile(`(?i)["']?(?:api[_-]?key|client[_-]?secret|private[_-]?key|secret[_-]?token|db[_-]?password|password)["']?\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{12,}["']`),
	},
}

// ProbeHTTPCompliance executes live HTTP checks covering security headers, healthz/status codes,
// unauthenticated RBAC 401/403 enforcement, and response-body secret-leak hygiene.
func ProbeHTTPCompliance(ctx context.Context, client *http.Client, baseURL string, checks []HTTPProbeSpec) ([]domain.ValidationProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	baseParsed, err := validateHTTPBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if len(checks) == 0 {
		checks = []HTTPProbeSpec{
			{
				Name:                   "default-root-compliance",
				Kind:                   HTTPProbeSecurityHeaders,
				Path:                   "/",
				RequireSecurityHeaders: true,
				CheckSecretLeak:        true,
			},
		}
	}

	results := make([]domain.ValidationProbeResult, 0, len(checks))
	for i, spec := range checks {
		res, err := executeHTTPProbe(ctx, client, baseParsed, spec, i)
		if err != nil {
			return nil, err
		}
		results = append(results, res)
	}
	return results, nil
}

func validateHTTPBaseURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("baseURL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid baseURL %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("baseURL %q must be an http or https URL with host", raw)
	}
	return u, nil
}

func executeHTTPProbe(ctx context.Context, client *http.Client, base *url.URL, spec HTTPProbeSpec, idx int) (domain.ValidationProbeResult, error) {
	endpoint, err := resolveEndpointURL(base, spec.Path)
	if err != nil {
		return domain.ValidationProbeResult{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}

	name := strings.TrimSpace(spec.Name)
	if name == "" {
		pathLabel := spec.Path
		if pathLabel == "" {
			pathLabel = "/"
		}
		name = fmt.Sprintf("http-%d:%s", idx+1, pathLabel)
	}
	kind := string(spec.Kind)
	if kind == "" {
		kind = "http-compliance"
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return domain.ValidationProbeResult{}, fmt.Errorf("build request for %s: %w", endpoint, err)
	}
	isRBAC := spec.Kind == HTTPProbeRBAC || spec.RequireUnauthDenied
	for k, v := range spec.Headers {
		if isRBAC && isAuthHeader(k) {
			continue
		}
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return domain.ValidationProbeResult{
			Name:    name,
			Kind:    kind,
			Verdict: domain.LayerFail,
			Summary: fmt.Sprintf("%s %s request error: %v", method, endpoint, err),
			Detail:  err.Error(),
			Metrics: map[string]any{
				"method": method,
				"url":    endpoint,
			},
		}, nil
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return domain.ValidationProbeResult{}, fmt.Errorf("read response from %s: %w", endpoint, readErr)
	}
	if closeErr != nil {
		return domain.ValidationProbeResult{}, fmt.Errorf("close response from %s: %w", endpoint, closeErr)
	}

	var failures []string
	if statusErr := checkHTTPStatus(resp.StatusCode, spec, isRBAC); statusErr != "" {
		failures = append(failures, statusErr)
	}

	missingHeaders := checkSecurityHeaders(resp.Header, spec)
	if len(missingHeaders) > 0 {
		failures = append(failures, fmt.Sprintf("security header violation(s): %s", strings.Join(missingHeaders, ", ")))
	}

	var leakedRules []string
	if !spec.DisableSecretCheck {
		leakedRules = detectBodySecrets(string(bodyBytes))
		if len(leakedRules) > 0 {
			failures = append(failures, fmt.Sprintf("response body leaked potential secret(s): %s", strings.Join(leakedRules, ", ")))
		}
	}

	verdict := domain.LayerPass
	summary := fmt.Sprintf("%s %s -> HTTP %d passed", method, spec.Path, resp.StatusCode)
	detail := ""
	if len(failures) > 0 {
		verdict = domain.LayerFail
		detail = strings.Join(failures, "; ")
		summary = fmt.Sprintf("%s %s -> HTTP %d failed: %s", method, spec.Path, resp.StatusCode, detail)
	}

	return domain.ValidationProbeResult{
		Name:    name,
		Kind:    kind,
		Verdict: verdict,
		Summary: summary,
		Detail:  detail,
		Metrics: map[string]any{
			"method":              method,
			"url":                 endpoint,
			"statusCode":          resp.StatusCode,
			"bytesRead":           len(bodyBytes),
			"missingHeaders":      missingHeaders,
			"secretLeaksDetected": len(leakedRules),
			"secretLeakRules":     leakedRules,
		},
	}, nil
}

func resolveEndpointURL(base *url.URL, rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return base.String(), nil
	}
	rel, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid probe path %q: %w", rawPath, err)
	}
	if rel.IsAbs() || rel.Host != "" {
		return "", fmt.Errorf("probe path %q must be relative to baseURL", rawPath)
	}
	joined := *base
	basePath := strings.TrimRight(base.Path, "/")
	relPath := rel.Path
	if relPath != "" && !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	if relPath == "" {
		joined.Path = base.Path
	} else {
		joined.Path = basePath + relPath
	}
	joined.RawQuery = rel.RawQuery
	joined.Fragment = ""
	return joined.String(), nil
}

func isAuthHeader(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "authorization", "cookie", "x-api-key":
		return true
	default:
		return false
	}
}

func checkHTTPStatus(code int, spec HTTPProbeSpec, isRBAC bool) string {
	if len(spec.AllowedStatuses) > 0 {
		if !slices.Contains(spec.AllowedStatuses, code) {
			return fmt.Sprintf("HTTP status %d not in allowed %v", code, spec.AllowedStatuses)
		}
		return ""
	}
	if isRBAC {
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			return fmt.Sprintf("RBAC unauthenticated check expected 401 or 403, got HTTP %d", code)
		}
		return ""
	}
	if spec.ExpectedStatus > 0 {
		if code != spec.ExpectedStatus {
			return fmt.Sprintf("expected HTTP %d, got %d", spec.ExpectedStatus, code)
		}
		return ""
	}
	if code < 200 || code >= 300 {
		return fmt.Sprintf("expected 2xx status, got HTTP %d", code)
	}
	return ""
}

func checkSecurityHeaders(headers http.Header, spec HTTPProbeSpec) []string {
	var required []string
	if spec.RequireSecurityHeaders || spec.Kind == HTTPProbeSecurityHeaders {
		required = append(required, defaultRequiredSecurityHeaders...)
	}
	for _, h := range spec.RequiredHeaders {
		trimmed := strings.TrimSpace(h)
		if trimmed != "" && !slices.ContainsFunc(required, func(existing string) bool {
			return strings.EqualFold(existing, trimmed)
		}) {
			required = append(required, trimmed)
		}
	}
	if len(required) == 0 {
		return nil
	}

	var issues []string
	for _, name := range required {
		val := strings.TrimSpace(headers.Get(name))
		if val == "" {
			issues = append(issues, "missing "+name)
			continue
		}
		if strings.EqualFold(name, "X-Content-Type-Options") && !strings.EqualFold(val, "nosniff") {
			issues = append(issues, fmt.Sprintf("X-Content-Type-Options=%q (want nosniff)", val))
		}
		if strings.EqualFold(name, "X-Frame-Options") && strings.EqualFold(val, "ALLOWALL") {
			issues = append(issues, "X-Frame-Options=ALLOWALL is insecure")
		}
	}
	return issues
}

func detectBodySecrets(body string) []string {
	if body == "" {
		return nil
	}
	var matched []string
	for _, rule := range responseSecretPatterns {
		if rule.re.MatchString(body) {
			matched = append(matched, rule.name)
		}
	}
	return matched
}

type oobeeCountBlock struct {
	MustFix   *int `json:"mustFix"`
	Critical  *int `json:"critical"`
	Serious   *int `json:"serious"`
	Moderate  *int `json:"moderate"`
	Minor     *int `json:"minor"`
	GoodToFix *int `json:"goodToFix"`
	Passed    *int `json:"passed"`
}

type oobeeCategoryEntry struct {
	TotalItems *int `json:"totalItems"`
	Count      *int `json:"count"`
}

type oobeeViolationItem struct {
	Impact   string `json:"impact"`
	Severity string `json:"severity"`
	Category string `json:"category"`
}

type oobeeReportEnvelope struct {
	oobeeCountBlock
	URL        string                        `json:"url"`
	ScanURL    string                        `json:"scanUrl"`
	Summary    *oobeeCountBlock              `json:"summary"`
	Counts     *oobeeCountBlock              `json:"counts"`
	Totals     *oobeeCountBlock              `json:"totals"`
	TotalItems *oobeeCountBlock              `json:"totalItems"`
	Categories map[string]oobeeCategoryEntry `json:"categories"`
	Violations []oobeeViolationItem          `json:"violations"`
	Issues     []oobeeViolationItem          `json:"issues"`
}

// EvaluateOobeeReport parses an Oobee/Purple A11y JSON accessibility summary and passes
// as domain.VerifyOobee only when zero critical/mustFix violations remain and moderate <= maxModerate.
func EvaluateOobeeReport(rawJSON []byte, maxModerate int) (domain.ValidationProbeResult, error) {
	if len(strings.TrimSpace(string(rawJSON))) == 0 {
		return domain.ValidationProbeResult{}, errors.New("oobee report JSON is empty")
	}
	var env oobeeReportEnvelope
	if err := json.Unmarshal(rawJSON, &env); err != nil {
		return domain.ValidationProbeResult{}, fmt.Errorf("parse oobee report JSON: %w", err)
	}

	counts, recognized := extractOobeeCounts(env)
	if !recognized {
		return domain.ValidationProbeResult{}, errors.New("oobee report JSON contains no recognized accessibility violation fields")
	}

	var failures []string
	if counts.mustFix > 0 {
		failures = append(failures, fmt.Sprintf("%d mustFix violation(s)", counts.mustFix))
	}
	if counts.critical > 0 {
		failures = append(failures, fmt.Sprintf("%d critical violation(s)", counts.critical))
	}
	if maxModerate >= 0 && counts.moderate > maxModerate {
		failures = append(failures, fmt.Sprintf("%d moderate violation(s) exceeds maxModerate=%d", counts.moderate, maxModerate))
	}

	verdict := domain.LayerPass
	level := domain.VerifyOobee
	summary := fmt.Sprintf("oobee verified: mustFix=%d critical=%d serious=%d moderate=%d minor=%d",
		counts.mustFix, counts.critical, counts.serious, counts.moderate, counts.minor)
	detail := ""

	if len(failures) > 0 {
		verdict = domain.LayerFail
		level = domain.VerifyFailed
		detail = strings.Join(failures, "; ")
		summary = fmt.Sprintf("oobee failed: %s (serious=%d, moderate=%d)", detail, counts.serious, counts.moderate)
	} else if counts.serious > 0 {
		verdict = domain.LayerPassNotes
		detail = fmt.Sprintf("%d serious violation(s) noted with zero critical/mustFix", counts.serious)
		summary = fmt.Sprintf("oobee verified with notes: %s", detail)
	}

	return domain.ValidationProbeResult{
		Name:    "oobee-a11y",
		Kind:    "oobee",
		Verdict: verdict,
		Summary: summary,
		Detail:  detail,
		Metrics: map[string]any{
			"mustFix":           counts.mustFix,
			"critical":          counts.critical,
			"serious":           counts.serious,
			"moderate":          counts.moderate,
			"minor":             counts.minor,
			"goodToFix":         counts.goodToFix,
			"passed":            counts.passed,
			"maxModerate":       maxModerate,
			"verificationLevel": string(level),
		},
	}, nil
}

type normalizedOobeeCounts struct {
	mustFix   int
	critical  int
	serious   int
	moderate  int
	minor     int
	goodToFix int
	passed    int
}

func extractOobeeCounts(env oobeeReportEnvelope) (normalizedOobeeCounts, bool) {
	var out normalizedOobeeCounts
	recognized := false

	var hasMustFix, hasCritical, hasSerious, hasModerate, hasMinor bool

	blocks := []*oobeeCountBlock{&env.oobeeCountBlock, env.Summary, env.Counts, env.Totals, env.TotalItems}
	for _, b := range blocks {
		if b == nil {
			continue
		}
		if b.MustFix != nil {
			out.mustFix = *b.MustFix
			hasMustFix = true
			recognized = true
		}
		if b.Critical != nil {
			out.critical = *b.Critical
			hasCritical = true
			recognized = true
		}
		if b.Serious != nil {
			out.serious = *b.Serious
			hasSerious = true
			recognized = true
		}
		if b.Moderate != nil {
			out.moderate = *b.Moderate
			hasModerate = true
			recognized = true
		}
		if b.Minor != nil {
			out.minor = *b.Minor
			hasMinor = true
			recognized = true
		}
		if b.GoodToFix != nil {
			out.goodToFix = *b.GoodToFix
			recognized = true
		}
		if b.Passed != nil {
			out.passed = *b.Passed
			recognized = true
		}
	}

	for key, cat := range env.Categories {
		val, ok := categoryCount(cat)
		if !ok {
			continue
		}
		recognized = true
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "mustfix":
			out.mustFix = val
			hasMustFix = true
		case "critical":
			out.critical = val
			hasCritical = true
		case "serious":
			out.serious = val
			hasSerious = true
		case "moderate":
			out.moderate = val
			hasModerate = true
		case "minor":
			out.minor = val
			hasMinor = true
		case "goodtofix":
			out.goodToFix = val
		case "passed":
			out.passed = val
		}
	}

	items := append([]oobeeViolationItem{}, env.Violations...)
	items = append(items, env.Issues...)
	if len(items) > 0 {
		recognized = true
		for _, item := range items {
			impact := strings.ToLower(strings.TrimSpace(item.Impact))
			if impact == "" {
				impact = strings.ToLower(strings.TrimSpace(item.Severity))
			}
			cat := strings.ToLower(strings.TrimSpace(item.Category))
			switch impact {
			case "critical":
				if !hasCritical {
					out.critical++
				}
				if !hasMustFix {
					out.mustFix++
				}
			case "serious":
				if !hasSerious {
					out.serious++
				}
			case "moderate":
				if !hasModerate {
					out.moderate++
				}
			case "minor":
				if !hasMinor {
					out.minor++
				}
			}
			if cat == "mustfix" && impact != "critical" && !hasMustFix {
				out.mustFix++
			}
		}
	}

	return out, recognized
}

func categoryCount(cat oobeeCategoryEntry) (int, bool) {
	if cat.TotalItems != nil {
		return *cat.TotalItems, true
	}
	if cat.Count != nil {
		return *cat.Count, true
	}
	return 0, false
}
