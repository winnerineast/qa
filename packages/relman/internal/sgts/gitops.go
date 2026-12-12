package sgts

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// Canonical ArgoCD sync and health status values evaluated by the CStack GitOps gate.
const (
	ArgoSyncSynced    = "Synced"
	ArgoSyncOutOfSync = "OutOfSync"
	ArgoSyncUnknown   = "Unknown"

	ArgoHealthHealthy     = "Healthy"
	ArgoHealthDegraded    = "Degraded"
	ArgoHealthProgressing = "Progressing"
	ArgoHealthSuspended   = "Suspended"
	ArgoHealthMissing     = "Missing"
	ArgoHealthUnknown     = "Unknown"
)

// ErrGitOpsGateFailed indicates a CStack/ArgoCD promotion status failed verification.
var ErrGitOpsGateFailed = errors.New("cstack/argocd gitops promotion gate failed")

// GitOpsPromotionStatus captures the observed CStack application CR and ArgoCD deployment state.
type GitOpsPromotionStatus struct {
	AppCRNumber       int    `json:"appCrNumber"`
	AppMerged         bool   `json:"appMerged"`
	ManifestRepo      string `json:"manifestRepo"`
	ManifestCommitSHA string `json:"manifestCommitSha"`
	ArgoSyncStatus    string `json:"argoSyncStatus"`
	ArgoHealthStatus  string `json:"argoHealthStatus"`
	TargetNamespace   string `json:"targetNamespace"`
}

// GitOpsPromotionExpectation defines expected promotion coordinates for the GitOps gate.
type GitOpsPromotionExpectation struct {
	ExpectedCommitSHA    string `json:"expectedCommitSha"`
	ExpectedManifestRepo string `json:"expectedManifestRepo,omitempty"`
	ExpectedNamespace    string `json:"expectedNamespace,omitempty"`
}

// GitOpsGateReport summarizes the CStack and ArgoCD promotion gate evaluation.
type GitOpsGateReport struct {
	Passed            bool                  `json:"passed"`
	Verdict           domain.LayerVerdict   `json:"verdict"`
	Status            GitOpsPromotionStatus `json:"status"`
	ExpectedCommitSHA string                `json:"expectedCommitSha"`
	Failures          []string              `json:"failures,omitempty"`
	Summary           string                `json:"summary"`
	EvaluatedAt       time.Time             `json:"evaluatedAt"`
}

// EvaluateGitOpsPromotion validates CStack application merge status, manifest commit alignment,
// and ArgoCD Synced + Healthy state against the expected promotion target.
func EvaluateGitOpsPromotion(status GitOpsPromotionStatus, exp GitOpsPromotionExpectation) (GitOpsGateReport, error) {
	now := time.Now().UTC()
	var failures []string

	if status.AppCRNumber <= 0 {
		failures = append(failures, "appCrNumber must be positive")
	}
	if !status.AppMerged {
		failures = append(failures, fmt.Sprintf("application CR #%d is not merged", status.AppCRNumber))
	}

	manifestRepo := strings.TrimSpace(status.ManifestRepo)
	if manifestRepo == "" {
		failures = append(failures, "manifestRepo is required")
	} else if expectedRepo := strings.TrimSpace(exp.ExpectedManifestRepo); expectedRepo != "" && !strings.EqualFold(manifestRepo, expectedRepo) {
		failures = append(failures, fmt.Sprintf("manifestRepo %q does not match expected %q", manifestRepo, expectedRepo))
	}

	namespace := strings.TrimSpace(status.TargetNamespace)
	if namespace == "" {
		failures = append(failures, "targetNamespace is required")
	} else if expectedNS := strings.TrimSpace(exp.ExpectedNamespace); expectedNS != "" && namespace != expectedNS {
		failures = append(failures, fmt.Sprintf("targetNamespace %q does not match expected %q", namespace, expectedNS))
	}

	expectedSHA := strings.TrimSpace(exp.ExpectedCommitSHA)
	manifestSHA := strings.TrimSpace(status.ManifestCommitSHA)
	if expectedSHA == "" {
		failures = append(failures, "expected promotion commit SHA is required")
	}
	if manifestSHA == "" {
		failures = append(failures, "manifestCommitSha is required")
	} else if expectedSHA != "" && !strings.EqualFold(manifestSHA, expectedSHA) {
		failures = append(failures, fmt.Sprintf("manifestCommitSha %q does not match expected promotion %q", manifestSHA, expectedSHA))
	}

	syncStatus := strings.TrimSpace(status.ArgoSyncStatus)
	if !strings.EqualFold(syncStatus, ArgoSyncSynced) {
		failures = append(failures, fmt.Sprintf("ArgoCD sync status is %q, expected %q", syncStatus, ArgoSyncSynced))
	}

	healthStatus := strings.TrimSpace(status.ArgoHealthStatus)
	if !strings.EqualFold(healthStatus, ArgoHealthHealthy) {
		failures = append(failures, fmt.Sprintf("ArgoCD health status is %q, expected %q", healthStatus, ArgoHealthHealthy))
	}

	if len(failures) > 0 {
		summary := fmt.Sprintf("GitOps promotion gate failed (%d violation(s)): %s", len(failures), strings.Join(failures, "; "))
		report := GitOpsGateReport{
			Passed:            false,
			Verdict:           domain.LayerFail,
			Status:            status,
			ExpectedCommitSHA: expectedSHA,
			Failures:          failures,
			Summary:           summary,
			EvaluatedAt:       now,
		}
		return report, fmt.Errorf("%w: %s", ErrGitOpsGateFailed, strings.Join(failures, "; "))
	}

	summary := fmt.Sprintf(
		"GitOps promotion verified: CR #%d merged, manifest %s@%s Synced & Healthy in namespace %s",
		status.AppCRNumber,
		manifestRepo,
		manifestSHA,
		namespace,
	)
	return GitOpsGateReport{
		Passed:            true,
		Verdict:           domain.LayerPass,
		Status:            status,
		ExpectedCommitSHA: expectedSHA,
		Summary:           summary,
		EvaluatedAt:       now,
	}, nil
}

// EvaluateGitOpsProbeJSON parses a GitOpsPromotionStatus JSON payload (or {status, expectation}
// envelope) and converts the GitOps gate outcome into a ValidationProbeResult.
func EvaluateGitOpsProbeJSON(rawJSON []byte) (domain.ValidationProbeResult, error) {
	trimmed := strings.TrimSpace(string(rawJSON))
	if trimmed == "" {
		return domain.ValidationProbeResult{}, errors.New("gitops JSON payload is empty")
	}

	var env struct {
		Status      *GitOpsPromotionStatus      `json:"status"`
		Expectation *GitOpsPromotionExpectation `json:"expectation"`
	}
	var status GitOpsPromotionStatus
	var exp GitOpsPromotionExpectation

	if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Status != nil {
		status = *env.Status
		if env.Expectation != nil {
			exp = *env.Expectation
		}
	} else {
		if err := json.Unmarshal([]byte(trimmed), &status); err != nil {
			return domain.ValidationProbeResult{}, fmt.Errorf("parse gitops JSON: %w", err)
		}
	}
	if strings.TrimSpace(exp.ExpectedCommitSHA) == "" {
		exp.ExpectedCommitSHA = strings.TrimSpace(status.ManifestCommitSHA)
	}

	rep, evalErr := EvaluateGitOpsPromotion(status, exp)
	verdict := rep.Verdict
	if evalErr != nil && verdict == "" {
		verdict = domain.LayerFail
	}
	return domain.ValidationProbeResult{
		Name:    "sgts-gitops",
		Kind:    "gitops",
		Verdict: verdict,
		Summary: rep.Summary,
		Detail:  strings.Join(rep.Failures, "; "),
		Metrics: map[string]any{
			"appCrNumber":       rep.Status.AppCRNumber,
			"manifestRepo":      rep.Status.ManifestRepo,
			"manifestCommitSha": rep.Status.ManifestCommitSHA,
			"argoSyncStatus":    rep.Status.ArgoSyncStatus,
			"argoHealthStatus":  rep.Status.ArgoHealthStatus,
		},
	}, nil
}
