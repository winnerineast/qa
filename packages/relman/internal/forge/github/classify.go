package github

import (
	"strings"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type categoryRule struct {
	category   domain.CheckCategory
	tokens     []string
	substrings []string
}

var categoryRules = []categoryRule{
	{
		category:   domain.CategoryIaCSAST,
		tokens:     []string{"iac", "kics", "checkov", "tfsec", "terrascan"},
		substrings: []string{"iac_sast", "iac-sast", "trivy-iac", "trivy_iac"},
	},
	{
		category:   domain.CategorySAST,
		tokens:     []string{"codeql", "semgrep", "fortify", "sast", "gosec", "bandit", "brakeman"},
		substrings: []string{"codeql", "semgrep", "fortify", "static-analysis"},
	},
	{
		category:   domain.CategorySecretDetection,
		tokens:     []string{"gitleaks", "trufflehog", "secret", "secrets"},
		substrings: []string{"secret-scanning", "secret_scanning", "secret-detection", "secret_detection", "gitleaks", "trufflehog", "detect-secrets"},
	},
	{
		category:   domain.CategorySCA,
		tokens:     []string{"dependabot", "snyk", "sca", "nexus", "trivy", "grype", "renovate", "osv", "dependency", "dependencies"},
		substrings: []string{"dependabot", "trivy-fs", "trivy_fs", "nexus-iq"},
	},
	{
		category:   domain.CategoryDAST,
		tokens:     []string{"dast", "zap", "invicti", "netsparker", "burp"},
		substrings: []string{"dast_api", "dast-api", "invicti"},
	},
	{
		category:   domain.CategorySonarQube,
		tokens:     []string{"sonarqube", "sonarcloud", "sonar"},
		substrings: []string{"sonarqube", "sonarcloud", "sonar"},
	},
	{
		category:   domain.CategorySBOMSLSA,
		tokens:     []string{"sbom", "cyclonedx", "slsa", "provenance", "syft"},
		substrings: []string{"cyclonedx", "provenance", "attest"},
	},
	{
		category:   domain.CategorySigning,
		tokens:     []string{"cosign", "sigstore", "signing", "notary", "sign"},
		substrings: []string{"cosign", "sigstore", "signing", "notary"},
	},
	{
		category:   domain.CategoryOobeeA11y,
		tokens:     []string{"oobee", "a11y", "wcag", "accessibility", "axe"},
		substrings: []string{"oobee", "purple-a11y", "purple_a11y"},
	},
	{
		category:   domain.CategoryReviewAutomation,
		tokens:     []string{"bugbot", "coderabbit", "danger"},
		substrings: []string{"bugbot", "copilot-review", "copilot_review", "coderabbit", "review-bot", "review_bot", "review-automation", "review_automation", "danger"},
	},
	{
		category:   domain.CategoryCI,
		tokens:     []string{"ci", "build", "test", "tests", "lint", "unit", "e2e", "actions", "jenkins", "tekton", "check", "checks"},
		substrings: []string{"github-actions", "golangci-lint"},
	},
}

// ClassifyCheck maps a GitHub check run or commit status name to a domain CheckCategory.
func ClassifyCheck(name string) domain.CheckCategory {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return domain.CategoryOther
	}

	tokenSet := make(map[string]bool)
	for _, tok := range tokenizeCheckName(lower) {
		tokenSet[tok] = true
	}

	for _, rule := range categoryRules {
		for _, tok := range rule.tokens {
			if tokenSet[tok] {
				return rule.category
			}
		}
		for _, sub := range rule.substrings {
			if strings.Contains(lower, sub) {
				return rule.category
			}
		}
	}

	return domain.CategoryOther
}

func tokenizeCheckName(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// NormalizeCheckConclusion normalizes GitHub check-run status/conclusion or commit status state.
func NormalizeCheckConclusion(status, conclusion string) domain.CheckConclusion {
	st := strings.ToLower(strings.TrimSpace(status))
	co := strings.ToLower(strings.TrimSpace(conclusion))

	switch st {
	case "queued", "in_progress", "waiting", "pending", "requested":
		return domain.CheckPending
	}

	if st != "" && st != "completed" && co == "" {
		return domain.CheckPending
	}

	switch co {
	case "", "queued", "in_progress", "waiting", "pending", "requested":
		return domain.CheckPending
	case "success":
		return domain.CheckSuccess
	case "failure", "timed_out", "action_required", "error", "startup_failure":
		return domain.CheckFailure
	case "cancelled", "canceled":
		return domain.CheckCancelled
	case "skipped":
		return domain.CheckSkipped
	case "neutral", "stale":
		return domain.CheckNeutral
	default:
		return domain.CheckFailure
	}
}
