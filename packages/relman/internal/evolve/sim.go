package evolve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	minDriftAttemptsPerModel = 2
	driftRateGapThreshold    = 0.25
)

// SIMClusterDrift summarizes cross-model promotion divergence for one problem cluster.
type SIMClusterDrift struct {
	ClusterID  string             `json:"clusterId"`
	Drifted    bool               `json:"drifted"`
	ModelRates map[string]float64 `json:"modelRates,omitempty"`
	Detail     string             `json:"detail,omitempty"`
}

// SIMQueryResult aggregates clusters, causal attempts, rejection ledger rows, and drift alerts.
type SIMQueryResult struct {
	Clusters   []domain.SIMCluster    `json:"clusters"`
	Attempts   []domain.SIMAttempt    `json:"attempts"`
	Rejections []domain.RejectionEntry `json:"rejections"`
	DriftInfo  []SIMClusterDrift      `json:"driftInfo,omitempty"`
}

// BlockedSuggestion pairs a /correct suggestion with the matching falsified entry in RejectionLedger.
type BlockedSuggestion struct {
	Suggestion EvolutionSuggestion   `json:"suggestion"`
	Rejection  domain.RejectionEntry `json:"rejection"`
	ClusterID  string                `json:"clusterId"`
}

// ComputeClusterID produces a canonical lowercase problem cluster identifier.
func ComputeClusterID(mistakeClass, riskSurface string) string {
	cls := sanitizeSlug(strings.TrimSpace(mistakeClass))
	surface := sanitizeSlug(strings.TrimSpace(riskSurface))
	if strings.TrimSpace(riskSurface) == "" || surface == "recurring-defect" {
		return "clu-" + cls
	}
	return "clu-" + cls + "-" + surface
}

// ComputeRejectionFingerprint hashes normalized (clusterID, surface, summary, iff) so
// identical retries are blocked while narrowed [iff] variants receive distinct fingerprints.
func ComputeRejectionFingerprint(
	clusterID string,
	surface domain.SIMTargetSurface,
	proposalSummary string,
	iffCondition string,
) string {
	collapsedSummary := strings.ToLower(strings.Join(strings.Fields(proposalSummary), " "))
	collapsedIff := strings.ToLower(strings.Join(strings.Fields(iffCondition), " "))
	payload := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(clusterID)),
		strings.ToLower(strings.TrimSpace(string(surface))),
		collapsedSummary,
		collapsedIff,
	}, "|")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// DetectCrossModelDrift flags a cluster when >=2 served models each have >=2 terminal
// attempts whose positive success rates differ by >=0.25.
func DetectCrossModelDrift(attempts []domain.SIMAttempt) (bool, map[string]float64, string) {
	type counts struct {
		positive int
		total    int
	}
	byModel := make(map[string]counts)
	for _, a := range attempts {
		model := strings.ToLower(strings.TrimSpace(a.ModelServed))
		if model == "" {
			continue
		}
		if a.Outcome != domain.SIMOutcomePromoted && a.Outcome != domain.SIMOutcomeRejected {
			continue
		}
		c := byModel[model]
		c.total++
		if a.Outcome == domain.SIMOutcomePromoted && a.DeltaFP <= 0 && a.DeltaTP >= 0 {
			c.positive++
		}
		byModel[model] = c
	}

	rates := make(map[string]float64)
	eligibleModels := make([]string, 0, len(byModel))
	for model, c := range byModel {
		if c.total < minDriftAttemptsPerModel {
			continue
		}
		rates[model] = float64(c.positive) / float64(c.total)
		eligibleModels = append(eligibleModels, model)
	}
	if len(eligibleModels) < 2 {
		return false, rates, ""
	}
	sort.Strings(eligibleModels)
	minRate, maxRate := 1.0, 0.0
	minModel, maxModel := "", ""
	for _, model := range eligibleModels {
		r := rates[model]
		if r < minRate || minModel == "" {
			minRate = r
			minModel = model
		}
		if r > maxRate || maxModel == "" {
			maxRate = r
			maxModel = model
		}
	}
	if maxRate-minRate >= driftRateGapThreshold {
		detail := fmt.Sprintf("model %s positive rate %.2f vs %s %.2f", maxModel, maxRate, minModel, minRate)
		return true, rates, detail
	}
	return false, rates, ""
}

// SuggestionTargetSurface maps a /correct EvolutionSuggestion to its canonical SIMTargetSurface.
func SuggestionTargetSurface(s EvolutionSuggestion) domain.SIMTargetSurface {
	if s.PyramidLevel == PyramidProseRule {
		return domain.SurfaceProse
	}
	if strings.Contains(s.ChecklistRule, "RiskLens(") || strings.TrimSpace(s.SuggestedRiskSurface) != "" {
		return domain.SurfaceLens
	}
	return domain.SurfacePolicy
}

// SIMService coordinates Loop 2 causal problem clustering, cross-model drift checks, and rejection lookup.
type SIMService struct {
	store domain.SIMStore
}

// NewSIMService constructs a SIMService backed by domain.SIMStore.
func NewSIMService(st domain.SIMStore) (*SIMService, error) {
	if st == nil {
		return nil, errors.New("sim store is required")
	}
	return &SIMService{store: st}, nil
}

// RecordAttempt stores a causal attempt, updates cluster occurrences, and recomputes model drift.
func (s *SIMService) RecordAttempt(
	ctx context.Context,
	mistakeClass string,
	riskSurface string,
	attempt domain.SIMAttempt,
) (domain.SIMCluster, error) {
	if strings.TrimSpace(attempt.ClusterID) == "" {
		if strings.TrimSpace(mistakeClass) == "" {
			return domain.SIMCluster{}, errors.New("clusterId or mistakeClass is required")
		}
		attempt.ClusterID = ComputeClusterID(mistakeClass, riskSurface)
	}
	if strings.TrimSpace(mistakeClass) == "" {
		mistakeClass = strings.TrimPrefix(attempt.ClusterID, "clu-")
	}
	if attempt.CreatedAt.IsZero() {
		attempt.CreatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(attempt.AttemptID) == "" {
		attempt.AttemptID = buildDeterministicAttemptID(attempt)
	}
	if err := attempt.Validate(); err != nil {
		return domain.SIMCluster{}, err
	}
	if err := s.store.RecordSIMAttempt(ctx, attempt); err != nil {
		return domain.SIMCluster{}, err
	}

	clusterAttempts, err := s.store.ListSIMAttempts(ctx, domain.SIMQueryFilter{ClusterID: attempt.ClusterID})
	if err != nil {
		return domain.SIMCluster{}, err
	}
	drifted, _, _ := DetectCrossModelDrift(clusterAttempts)

	cluster := domain.SIMCluster{
		ClusterID:      attempt.ClusterID,
		MistakeClass:   strings.TrimSpace(mistakeClass),
		RiskSurface:    strings.TrimSpace(riskSurface),
		Signature:      attempt.IffCondition,
		Occurrences:    len(clusterAttempts),
		ModelDriftFlag: drifted,
		UpdatedAt:      time.Now().UTC(),
	}
	if err := s.store.UpsertSIMCluster(ctx, cluster); err != nil {
		return domain.SIMCluster{}, err
	}
	return cluster, nil
}

// RecordRejection normalizes fingerprint/timestamp and persists a RejectionEntry.
func (s *SIMService) RecordRejection(ctx context.Context, entry domain.RejectionEntry) (domain.RejectionEntry, error) {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(entry.Fingerprint) == "" {
		entry.Fingerprint = ComputeRejectionFingerprint(entry.ClusterID, entry.TargetSurface, entry.ProposalSummary, entry.IffCondition)
	}
	if err := entry.Validate(); err != nil {
		return domain.RejectionEntry{}, err
	}
	if err := s.store.RecordRejection(ctx, entry); err != nil {
		return domain.RejectionEntry{}, err
	}
	return entry, nil
}

// CheckDuplicateRejection returns any prior rejection matching the normalized proposal fingerprint.
func (s *SIMService) CheckDuplicateRejection(
	ctx context.Context,
	clusterID string,
	surface domain.SIMTargetSurface,
	proposalSummary string,
	iffCondition string,
) (*domain.RejectionEntry, string, error) {
	fp := ComputeRejectionFingerprint(clusterID, surface, proposalSummary, iffCondition)
	found, err := s.store.FindRejection(ctx, fp)
	if err != nil {
		return nil, fp, err
	}
	return found, fp, nil
}

// Query returns matching clusters, causal attempts, rejections, and cross-model drift summaries.
func (s *SIMService) Query(ctx context.Context, filter domain.SIMQueryFilter) (SIMQueryResult, error) {
	attempts, err := s.store.ListSIMAttempts(ctx, filter)
	if err != nil {
		return SIMQueryResult{}, err
	}
	clusters, err := s.store.ListSIMClusters(ctx, filter.Limit)
	if err != nil {
		return SIMQueryResult{}, err
	}
	if trimmed := strings.TrimSpace(filter.ClusterID); trimmed != "" {
		clusters = filterClustersByID(clusters, trimmed)
	} else if trimmed := strings.TrimSpace(filter.MistakeClass); trimmed != "" {
		clusters = filterClustersByClass(clusters, trimmed)
	}

	rejections, err := s.store.ListRejections(ctx, filter.ClusterID, filter.Limit)
	if err != nil {
		return SIMQueryResult{}, err
	}

	byCluster := make(map[string][]domain.SIMAttempt)
	for _, a := range attempts {
		byCluster[a.ClusterID] = append(byCluster[a.ClusterID], a)
	}
	clusterIDs := make([]string, 0, len(byCluster))
	for cid := range byCluster {
		clusterIDs = append(clusterIDs, cid)
	}
	slices.Sort(clusterIDs)

	var driftInfo []SIMClusterDrift
	for _, cid := range clusterIDs {
		drifted, rates, detail := DetectCrossModelDrift(byCluster[cid])
		if len(rates) == 0 && !drifted {
			continue
		}
		driftInfo = append(driftInfo, SIMClusterDrift{
			ClusterID:  cid,
			Drifted:    drifted,
			ModelRates: rates,
			Detail:     detail,
		})
	}

	return SIMQueryResult{
		Clusters:   nonNilSlice(clusters),
		Attempts:   nonNilSlice(attempts),
		Rejections: nonNilSlice(rejections),
		DriftInfo:  driftInfo,
	}, nil
}

// FilterCorrectSuggestions filters /correct EvolutionSuggestions against the RejectionLedger.
func (s *SIMService) FilterCorrectSuggestions(
	ctx context.Context,
	suggestions []EvolutionSuggestion,
) ([]EvolutionSuggestion, []BlockedSuggestion, error) {
	var kept []EvolutionSuggestion
	var blocked []BlockedSuggestion
	for _, sug := range suggestions {
		cid := ComputeClusterID(sug.MistakeClass, sug.SuggestedRiskSurface)
		surface := SuggestionTargetSurface(sug)
		found, _, err := s.CheckDuplicateRejection(ctx, cid, surface, sug.ChecklistRule, "")
		if err != nil {
			return nil, nil, err
		}
		if found != nil {
			blocked = append(blocked, BlockedSuggestion{
				Suggestion: sug,
				Rejection:  *found,
				ClusterID:  cid,
			})
			continue
		}
		kept = append(kept, sug)
	}
	return kept, blocked, nil
}

func buildDeterministicAttemptID(a domain.SIMAttempt) string {
	fp := ComputeRejectionFingerprint(a.ClusterID, a.TargetSurface, a.Rationale+a.PredictedEffect, a.IffCondition)
	return fmt.Sprintf("att-%s-%d", fp[:12], a.CreatedAt.UnixNano())
}

func filterClustersByID(clusters []domain.SIMCluster, clusterID string) []domain.SIMCluster {
	var out []domain.SIMCluster
	for _, c := range clusters {
		if c.ClusterID == clusterID {
			out = append(out, c)
		}
	}
	return out
}

func filterClustersByClass(clusters []domain.SIMCluster, mistakeClass string) []domain.SIMCluster {
	var out []domain.SIMCluster
	for _, c := range clusters {
		if strings.EqualFold(c.MistakeClass, mistakeClass) {
			out = append(out, c)
		}
	}
	return out
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
