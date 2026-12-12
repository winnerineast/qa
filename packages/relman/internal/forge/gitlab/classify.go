package gitlab

import (
	"strings"
	"unicode"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type categoryRule struct {
	category domain.CheckCategory
	phrases  []string
}

var shipHatsRules = []categoryRule{
	{
		// Evaluate IaC SAST before generic SAST so iac_sast/iac-sast never falls into SAST.
		category: domain.CategoryIaCSAST,
		phrases:  []string{"kics", "iac sast", "iacsast", "checkov", "tfsec", "trivy config"},
	},
	{
		category: domain.CategorySAST,
		phrases:  []string{"sast", "semgrep", "fortify", "bandit", "gosec", "brakeman", "codeql", "nodejs scan"},
	},
	{
		category: domain.CategorySCA,
		phrases:  []string{"dependency scanning", "gemnasium", "nexus iq", "snyk", "sca", "trivy fs", "retire", "retirejs"},
	},
	{
		category: domain.CategorySecretDetection,
		phrases:  []string{"secret detection", "gitleaks", "trufflehog"},
	},
	{
		category: domain.CategoryDAST,
		phrases:  []string{"dast", "dast api", "zap", "zaproxy", "invicti"},
	},
	{
		category: domain.CategorySonarQube,
		phrases:  []string{"sonarqube", "sonar", "sonar scanner"},
	},
	{
		category: domain.CategorySigning,
		phrases:  []string{"cosign", "sign", "signing", "signer", "signed", "artifact sign", "notary"},
	},
	{
		category: domain.CategorySBOMSLSA,
		phrases:  []string{"sbom", "sboms", "cyclonedx", "slsa", "provenance", "attest", "attestation", "attestations", "syft"},
	},
	{
		category: domain.CategoryOobeeA11y,
		phrases:  []string{"oobee", "purple a11y", "a11y"},
	},
	{
		category: domain.CategoryReviewAutomation,
		phrases:  []string{"review bot", "bugbot", "danger", "dangerjs", "code review bot"},
	},
}

// ClassifyCheck maps a SHIP-HATS GitLab CI job name to a domain CheckCategory.
func ClassifyCheck(jobName string) domain.CheckCategory {
	tokens := tokenizeJobName(jobName)
	if len(tokens) == 0 {
		return domain.CategoryCI
	}
	padded := " " + strings.Join(tokens, " ") + " "

	for _, rule := range shipHatsRules {
		for _, phrase := range rule.phrases {
			if strings.Contains(padded, " "+phrase+" ") {
				return rule.category
			}
		}
	}
	return domain.CategoryCI
}

// MapJobStatus maps a GitLab CI job status string to a domain CheckConclusion.
func MapJobStatus(status string) domain.CheckConclusion {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "success":
		return domain.CheckSuccess
	case "failed":
		return domain.CheckFailure
	case "running", "pending", "created", "waiting_for_resource", "preparing", "manual":
		return domain.CheckPending
	case "canceled":
		return domain.CheckCancelled
	case "skipped":
		return domain.CheckSkipped
	default:
		return domain.CheckNeutral
	}
}

func tokenizeJobName(name string) []string {
	var b strings.Builder
	b.Grow(len(name))
	lastSpace := true
	for _, r := range strings.ToLower(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastSpace = false
		} else if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	return strings.Fields(b.String())
}
