package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

var _ domain.SIMStore = (*SQLiteStore)(nil)

func initSIMSchema(db *sql.DB) error {
	const simSchema = `
CREATE TABLE IF NOT EXISTS sim_problem_clusters (
	cluster_id TEXT PRIMARY KEY,
	mistake_class TEXT NOT NULL,
	risk_surface TEXT NOT NULL DEFAULT '',
	signature TEXT NOT NULL DEFAULT '',
	occurrences INTEGER NOT NULL DEFAULT 1,
	model_drift_flag INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sim_attempts (
	attempt_id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL,
	target_surface TEXT NOT NULL,
	patch_hash TEXT NOT NULL DEFAULT '',
	rationale TEXT NOT NULL,
	predicted_effect TEXT NOT NULL,
	observed_effect TEXT NOT NULL DEFAULT '',
	delta_tp INTEGER NOT NULL DEFAULT 0,
	delta_fp INTEGER NOT NULL DEFAULT 0,
	delta_fn INTEGER NOT NULL DEFAULT 0,
	delta_cost_bytes INTEGER NOT NULL DEFAULT 0,
	model_requested TEXT NOT NULL DEFAULT '',
	model_served TEXT NOT NULL DEFAULT '',
	host_runtime TEXT NOT NULL DEFAULT '',
	iff_condition TEXT NOT NULL DEFAULT '',
	outcome TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sim_attempts_cluster
	ON sim_attempts(cluster_id, created_at DESC);

CREATE TABLE IF NOT EXISTS rejection_ledger (
	fingerprint TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL,
	target_surface TEXT NOT NULL,
	proposal_summary TEXT NOT NULL,
	failure_mode TEXT NOT NULL,
	evidence_ref TEXT NOT NULL DEFAULT '',
	iff_condition TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rejection_cluster
	ON rejection_ledger(cluster_id, created_at DESC);

CREATE TABLE IF NOT EXISTS replay_traces (
	trace_id TEXT PRIMARY KEY,
	diff_bytes INTEGER NOT NULL DEFAULT 0,
	changed_files INTEGER NOT NULL DEFAULT 0,
	risk_surfaces_json TEXT NOT NULL DEFAULT '[]',
	layer_obs_json TEXT NOT NULL DEFAULT '[]',
	total_ms INTEGER NOT NULL DEFAULT 0,
	recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replay_traces_recorded
	ON replay_traces(recorded_at ASC);
`
	if _, err := db.Exec(simSchema); err != nil {
		return fmt.Errorf("initialize sim sqlite schema: %w", err)
	}
	return nil
}

// UpsertSIMCluster inserts or updates a causal problem cluster.
func (s *SQLiteStore) UpsertSIMCluster(ctx context.Context, c domain.SIMCluster) error {
	if strings.TrimSpace(c.ClusterID) == "" || strings.TrimSpace(c.MistakeClass) == "" {
		return errors.New("clusterId and mistakeClass are required")
	}
	ctx = normalizeContext(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO sim_problem_clusters (
	cluster_id, mistake_class, risk_surface, signature,
	occurrences, model_drift_flag, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cluster_id) DO UPDATE SET
	mistake_class = excluded.mistake_class,
	risk_surface = excluded.risk_surface,
	signature = excluded.signature,
	occurrences = excluded.occurrences,
	model_drift_flag = excluded.model_drift_flag,
	updated_at = excluded.updated_at;`

	_, err := s.db.ExecContext(ctx, q,
		c.ClusterID, c.MistakeClass, c.RiskSurface, c.Signature,
		c.Occurrences, boolToInt(c.ModelDriftFlag), formatTime(c.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("upsert sim cluster: %w", err)
	}
	return nil
}

// ListSIMClusters returns stored causal problem clusters sorted by recency.
func (s *SQLiteStore) ListSIMClusters(ctx context.Context, limit int) ([]domain.SIMCluster, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	q := `SELECT cluster_id, mistake_class, risk_surface, signature, occurrences, model_drift_flag, updated_at
FROM sim_problem_clusters ORDER BY updated_at DESC, cluster_id ASC`
	var args []any
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query sim clusters: %w", err)
	}
	defer rows.Close()

	var out []domain.SIMCluster
	for rows.Next() {
		var (
			c     domain.SIMCluster
			drift int
			tsStr string
		)
		if err := rows.Scan(&c.ClusterID, &c.MistakeClass, &c.RiskSurface, &c.Signature, &c.Occurrences, &drift, &tsStr); err != nil {
			return nil, fmt.Errorf("scan sim cluster: %w", err)
		}
		parsed, err := parseTime(tsStr)
		if err != nil {
			return nil, fmt.Errorf("parse cluster updated_at: %w", err)
		}
		c.ModelDriftFlag = drift != 0
		c.UpdatedAt = parsed
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecordSIMAttempt validates and upserts one harness improvement attempt.
func (s *SQLiteStore) RecordSIMAttempt(ctx context.Context, a domain.SIMAttempt) error {
	if err := a.Validate(); err != nil {
		return err
	}
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO sim_attempts (
	attempt_id, cluster_id, target_surface, patch_hash, rationale,
	predicted_effect, observed_effect, delta_tp, delta_fp, delta_fn,
	delta_cost_bytes, model_requested, model_served, host_runtime,
	iff_condition, outcome, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(attempt_id) DO UPDATE SET
	observed_effect = excluded.observed_effect,
	delta_tp = excluded.delta_tp,
	delta_fp = excluded.delta_fp,
	delta_fn = excluded.delta_fn,
	delta_cost_bytes = excluded.delta_cost_bytes,
	outcome = excluded.outcome;`

	_, err := s.db.ExecContext(ctx, q,
		a.AttemptID, a.ClusterID, string(a.TargetSurface), a.PatchHash, a.Rationale,
		a.PredictedEffect, a.ObservedEffect, a.DeltaTP, a.DeltaFP, a.DeltaFN,
		a.DeltaCostBytes, a.ModelRequested, a.ModelServed, a.HostRuntime,
		a.IffCondition, string(a.Outcome), formatTime(a.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("record sim attempt: %w", err)
	}
	return nil
}

// ListSIMAttempts queries historical SIM attempts matching filter criteria.
func (s *SQLiteStore) ListSIMAttempts(ctx context.Context, filter domain.SIMQueryFilter) ([]domain.SIMAttempt, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	query, args := buildSIMAttemptQuery(filter)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query sim attempts: %w", err)
	}
	defer rows.Close()

	var out []domain.SIMAttempt
	for rows.Next() {
		a, scanErr := scanSIMAttempt(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func buildSIMAttemptQuery(filter domain.SIMQueryFilter) (string, []any) {
	var where []string
	var args []any

	if v := strings.TrimSpace(filter.ClusterID); v != "" {
		where = append(where, "a.cluster_id = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.MistakeClass); v != "" {
		where = append(where, "EXISTS (SELECT 1 FROM sim_problem_clusters c WHERE c.cluster_id = a.cluster_id AND LOWER(c.mistake_class) = LOWER(?))")
		args = append(args, v)
	}
	if filter.TargetSurface != "" {
		where = append(where, "a.target_surface = ?")
		args = append(args, string(filter.TargetSurface))
	}
	if v := strings.TrimSpace(filter.ModelServed); v != "" {
		where = append(where, "LOWER(a.model_served) = LOWER(?)")
		args = append(args, v)
	}
	if filter.Outcome != "" {
		where = append(where, "a.outcome = ?")
		args = append(args, string(filter.Outcome))
	}

	q := `SELECT a.attempt_id, a.cluster_id, a.target_surface, a.patch_hash, a.rationale,
a.predicted_effect, a.observed_effect, a.delta_tp, a.delta_fp, a.delta_fn,
a.delta_cost_bytes, a.model_requested, a.model_served, a.host_runtime,
a.iff_condition, a.outcome, a.created_at FROM sim_attempts a`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY a.created_at DESC, a.attempt_id ASC"
	if filter.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, filter.Limit)
	}
	return q, args
}

func scanSIMAttempt(rows *sql.Rows) (domain.SIMAttempt, error) {
	var (
		a         domain.SIMAttempt
		surface   string
		outcome   string
		createdAt string
	)
	err := rows.Scan(
		&a.AttemptID, &a.ClusterID, &surface, &a.PatchHash, &a.Rationale,
		&a.PredictedEffect, &a.ObservedEffect, &a.DeltaTP, &a.DeltaFP, &a.DeltaFN,
		&a.DeltaCostBytes, &a.ModelRequested, &a.ModelServed, &a.HostRuntime,
		&a.IffCondition, &outcome, &createdAt,
	)
	if err != nil {
		return domain.SIMAttempt{}, fmt.Errorf("scan sim attempt: %w", err)
	}
	ts, err := parseTime(createdAt)
	if err != nil {
		return domain.SIMAttempt{}, fmt.Errorf("parse sim attempt created_at: %w", err)
	}
	a.TargetSurface = domain.SIMTargetSurface(surface)
	a.Outcome = domain.SIMOutcome(outcome)
	a.CreatedAt = ts
	return a, nil
}

// RecordRejection persists a deduplicated rejection ledger entry.
func (s *SQLiteStore) RecordRejection(ctx context.Context, r domain.RejectionEntry) error {
	if err := r.Validate(); err != nil {
		return err
	}
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO rejection_ledger (
	fingerprint, cluster_id, target_surface, proposal_summary,
	failure_mode, evidence_ref, iff_condition, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(fingerprint) DO UPDATE SET
	evidence_ref = excluded.evidence_ref,
	failure_mode = excluded.failure_mode;`

	_, err := s.db.ExecContext(ctx, q,
		r.Fingerprint, r.ClusterID, string(r.TargetSurface), r.ProposalSummary,
		string(r.FailureMode), r.EvidenceRef, r.IffCondition, formatTime(r.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("record rejection: %w", err)
	}
	return nil
}

// FindRejection looks up a prior falsified proposal by fingerprint.
func (s *SQLiteStore) FindRejection(ctx context.Context, fingerprint string) (*domain.RejectionEntry, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	const q = `SELECT fingerprint, cluster_id, target_surface, proposal_summary, failure_mode, evidence_ref, iff_condition, created_at
FROM rejection_ledger WHERE fingerprint = ?`
	row := s.db.QueryRowContext(ctx, q, strings.TrimSpace(fingerprint))
	var (
		e         domain.RejectionEntry
		surface   string
		mode      string
		createdAt string
	)
	if err := row.Scan(&e.Fingerprint, &e.ClusterID, &surface, &e.ProposalSummary, &mode, &e.EvidenceRef, &e.IffCondition, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("find rejection: %w", err)
	}
	ts, err := parseTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("parse rejection created_at: %w", err)
	}
	e.TargetSurface = domain.SIMTargetSurface(surface)
	e.FailureMode = domain.RejectionFailureMode(mode)
	e.CreatedAt = ts
	return &e, nil
}

// ListRejections returns recorded rejection ledger entries optionally filtered by clusterID.
func (s *SQLiteStore) ListRejections(ctx context.Context, clusterID string, limit int) ([]domain.RejectionEntry, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	var args []any
	q := `SELECT fingerprint, cluster_id, target_surface, proposal_summary, failure_mode, evidence_ref, iff_condition, created_at FROM rejection_ledger`
	if trimmed := strings.TrimSpace(clusterID); trimmed != "" {
		q += ` WHERE cluster_id = ?`
		args = append(args, trimmed)
	}
	q += ` ORDER BY created_at DESC, fingerprint ASC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query rejections: %w", err)
	}
	defer rows.Close()

	var out []domain.RejectionEntry
	for rows.Next() {
		var (
			e         domain.RejectionEntry
			surface   string
			mode      string
			createdAt string
		)
		if err := rows.Scan(&e.Fingerprint, &e.ClusterID, &surface, &e.ProposalSummary, &mode, &e.EvidenceRef, &e.IffCondition, &createdAt); err != nil {
			return nil, fmt.Errorf("scan rejection: %w", err)
		}
		ts, err := parseTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse rejection created_at: %w", err)
		}
		e.TargetSurface = domain.SIMTargetSurface(surface)
		e.FailureMode = domain.RejectionFailureMode(mode)
		e.CreatedAt = ts
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordReplayTrace persists a sanitized review replay trace for Loop 4 off-policy replay.
func (s *SQLiteStore) RecordReplayTrace(ctx context.Context, t domain.ReplayTrace) error {
	if strings.TrimSpace(t.TraceID) == "" {
		return errors.New("traceId is required")
	}
	ctx = normalizeContext(ctx)
	surfacesJSON, err := json.Marshal(t.RiskSurfaces)
	if err != nil {
		return fmt.Errorf("marshal replay risk surfaces: %w", err)
	}
	obsJSON, err := json.Marshal(t.LayerObs)
	if err != nil {
		return fmt.Errorf("marshal replay layer obs: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO replay_traces (
	trace_id, diff_bytes, changed_files, risk_surfaces_json, layer_obs_json, total_ms, recorded_at
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(trace_id) DO UPDATE SET
	layer_obs_json = excluded.layer_obs_json,
	total_ms = excluded.total_ms;`

	_, err = s.db.ExecContext(ctx, q,
		t.TraceID, t.DiffBytes, t.ChangedFiles, string(surfacesJSON), string(obsJSON), t.TotalMS, formatTime(t.RecordedAt),
	)
	if err != nil {
		return fmt.Errorf("record replay trace: %w", err)
	}
	return nil
}

// ListReplayTraces returns chronological sanitized replay traces (oldest first for time-split replay).
func (s *SQLiteStore) ListReplayTraces(ctx context.Context, limit int) ([]domain.ReplayTrace, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	q := `SELECT trace_id, diff_bytes, changed_files, risk_surfaces_json, layer_obs_json, total_ms, recorded_at
FROM replay_traces ORDER BY recorded_at ASC, trace_id ASC`
	var args []any
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query replay traces: %w", err)
	}
	defer rows.Close()

	var out []domain.ReplayTrace
	for rows.Next() {
		var (
			t           domain.ReplayTrace
			surfacesRaw string
			obsRaw      string
			recordedAt  string
		)
		if err := rows.Scan(&t.TraceID, &t.DiffBytes, &t.ChangedFiles, &surfacesRaw, &obsRaw, &t.TotalMS, &recordedAt); err != nil {
			return nil, fmt.Errorf("scan replay trace: %w", err)
		}
		ts, err := parseTime(recordedAt)
		if err != nil {
			return nil, fmt.Errorf("parse replay trace recorded_at: %w", err)
		}
		if surfacesRaw != "" && surfacesRaw != "null" {
			if err := json.Unmarshal([]byte(surfacesRaw), &t.RiskSurfaces); err != nil {
				return nil, fmt.Errorf("decode replay risk surfaces: %w", err)
			}
		}
		if obsRaw != "" && obsRaw != "null" {
			if err := json.Unmarshal([]byte(obsRaw), &t.LayerObs); err != nil {
				return nil, fmt.Errorf("decode replay layer obs: %w", err)
			}
		}
		t.RecordedAt = ts
		out = append(out, t)
	}
	return out, rows.Err()
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
