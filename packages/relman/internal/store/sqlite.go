package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const timeLayoutUTC = "2006-01-02T15:04:05.000000000Z"

var _ domain.Store = (*SQLiteStore)(nil)

// SQLiteStore implements domain.Store backed by pure-Go SQLite and an optional
// append-only decisions.tsv audit log.
type SQLiteStore struct {
	mu       sync.Mutex
	db       *sql.DB
	tsv      *TSVWriter
	memoryDB bool
}

// Open initializes a SQLiteStore at dbPath and an optional append-only TSV file at tsvPath.
func Open(dbPath, tsvPath string) (*SQLiteStore, error) {
	trimmedDB := strings.TrimSpace(dbPath)
	if trimmedDB == "" {
		return nil, errors.New("dbPath is required")
	}
	trimmedTSV := strings.TrimSpace(tsvPath)

	memDB := isMemoryDB(trimmedDB)
	if !memDB {
		if dir := filepath.Dir(trimmedDB); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create sqlite parent directory: %w", err)
			}
		}
	}
	if trimmedTSV != "" {
		if dir := filepath.Dir(trimmedTSV); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create tsv parent directory: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", trimmedDB)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	cleanup := func(cause error) (*SQLiteStore, error) {
		_ = db.Close()
		return nil, cause
	}

	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		return cleanup(fmt.Errorf("set sqlite busy_timeout: %w", err))
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON;"); err != nil {
		return cleanup(fmt.Errorf("set sqlite foreign_keys: %w", err))
	}
	if !memDB {
		if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
			return cleanup(fmt.Errorf("set sqlite journal_mode: %w", err))
		}
	}

	if err := initSchema(db); err != nil {
		return cleanup(err)
	}

	var tsv *TSVWriter
	if trimmedTSV != "" {
		tsv = NewTSVWriter(trimmedTSV)
	}

	return &SQLiteStore{
		db:       db,
		tsv:      tsv,
		memoryDB: memDB,
	}, nil
}

func isMemoryDB(path string) bool {
	return path == ":memory:" ||
		strings.HasPrefix(path, "file::memory:") ||
		strings.Contains(path, "mode=memory")
}

func initSchema(db *sql.DB) error {
	const schema = `
CREATE TABLE IF NOT EXISTS verdicts (
	id TEXT NOT NULL,
	forge TEXT NOT NULL,
	host TEXT NOT NULL,
	namespace TEXT NOT NULL,
	repo_name TEXT NOT NULL,
	cr_number INTEGER NOT NULL,
	head_sha TEXT NOT NULL,
	patch_id TEXT NOT NULL,
	level TEXT NOT NULL,
	verifier_actor TEXT NOT NULL,
	verifier_model TEXT NOT NULL DEFAULT '',
	author_actor TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	evidence_paths TEXT NOT NULL DEFAULT '[]',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verdicts_repo_cr
	ON verdicts(forge, host, namespace, repo_name, cr_number, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verdicts_repo_patch
	ON verdicts(forge, host, namespace, repo_name, patch_id, created_at DESC);

CREATE TABLE IF NOT EXISTS andon_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	active INTEGER NOT NULL DEFAULT 0,
	reason TEXT NOT NULL DEFAULT '',
	raised_by TEXT NOT NULL DEFAULT '',
	agent_id TEXT NOT NULL DEFAULT '',
	raised_at TEXT NOT NULL DEFAULT '',
	cleared_by TEXT NOT NULL DEFAULT '',
	cleared_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS runtime_config (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_by TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS countersigns (
	id TEXT NOT NULL,
	forge TEXT NOT NULL,
	host TEXT NOT NULL,
	namespace TEXT NOT NULL,
	repo_name TEXT NOT NULL,
	cr_number INTEGER NOT NULL,
	gate_name TEXT NOT NULL,
	justification TEXT NOT NULL,
	verifier_proof TEXT NOT NULL,
	requested_by TEXT NOT NULL,
	countersigned_by TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_countersigns_repo_cr
	ON countersigns(forge, host, namespace, repo_name, cr_number, created_at ASC);

CREATE TABLE IF NOT EXISTS decisions (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	ts TEXT NOT NULL,
	phase TEXT NOT NULL,
	decision TEXT NOT NULL,
	why TEXT NOT NULL,
	evidence TEXT NOT NULL,
	result TEXT NOT NULL
);
`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("initialize sqlite schema: %w", err)
	}
	return initSIMSchema(db)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format(timeLayoutUTC)
}

func parseTime(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// SaveVerdict validates and persists an independent verification verdict.
func (s *SQLiteStore) SaveVerdict(ctx context.Context, v domain.VerificationVerdict) error {
	if err := v.Validate(); err != nil {
		return err
	}
	ctx = normalizeContext(ctx)

	evidenceJSON := "[]"
	if len(v.EvidencePaths) > 0 {
		raw, err := json.Marshal(v.EvidencePaths)
		if err != nil {
			return fmt.Errorf("marshal evidence paths: %w", err)
		}
		evidenceJSON = string(raw)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO verdicts (
	id, forge, host, namespace, repo_name, cr_number,
	head_sha, patch_id, level, verifier_actor, verifier_model,
	author_actor, summary, evidence_paths, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.db.ExecContext(ctx, q,
		v.ID,
		string(v.Repo.Forge),
		strings.ToLower(strings.TrimSpace(v.Repo.Host)),
		v.Repo.Namespace,
		v.Repo.Name,
		v.CRNumber,
		v.HeadSHA,
		v.PatchID,
		string(v.Level),
		v.VerifierActor,
		v.VerifierModel,
		v.AuthorActor,
		v.Summary,
		evidenceJSON,
		formatTime(v.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert verdict: %w", err)
	}
	return nil
}

// LatestVerdict returns the most recent verdict for (repo, crNumber), or (nil, nil) if none exists.
func (s *SQLiteStore) LatestVerdict(ctx context.Context, repo domain.RepoRef, crNumber int) (*domain.VerificationVerdict, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	const q = `
SELECT id, forge, host, namespace, repo_name, cr_number,
	head_sha, patch_id, level, verifier_actor, verifier_model,
	author_actor, summary, evidence_paths, created_at
FROM verdicts
WHERE forge = ? AND LOWER(host) = LOWER(?) AND namespace = ? AND repo_name = ? AND cr_number = ?
ORDER BY created_at DESC, rowid DESC
LIMIT 1`

	row := s.db.QueryRowContext(ctx, q, string(repo.Forge), strings.TrimSpace(repo.Host), repo.Namespace, repo.Name, crNumber)
	return scanVerdict(row)
}

// VerdictByPatchID returns the latest non-blocking (or latest) verdict matching (repo, patchID).
func (s *SQLiteStore) VerdictByPatchID(ctx context.Context, repo domain.RepoRef, patchID string) (*domain.VerificationVerdict, error) {
	trimmed := strings.TrimSpace(patchID)
	if trimmed == "" {
		return nil, nil
	}
	ctx = normalizeContext(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	const q = `
SELECT id, forge, host, namespace, repo_name, cr_number,
	head_sha, patch_id, level, verifier_actor, verifier_model,
	author_actor, summary, evidence_paths, created_at
FROM verdicts
WHERE forge = ? AND LOWER(host) = LOWER(?) AND namespace = ? AND repo_name = ? AND LOWER(patch_id) = LOWER(?)
ORDER BY CASE WHEN level IN ('live-ui-verified', 'unit-test-verified') THEN 0 ELSE 1 END ASC,
	created_at DESC, rowid DESC
LIMIT 1`

	row := s.db.QueryRowContext(ctx, q, string(repo.Forge), strings.TrimSpace(repo.Host), repo.Namespace, repo.Name, trimmed)
	return scanVerdict(row)
}

func scanVerdict(row *sql.Row) (*domain.VerificationVerdict, error) {
	var (
		v            domain.VerificationVerdict
		forge        string
		level        string
		evidenceJSON string
		createdAtStr string
	)
	err := row.Scan(
		&v.ID,
		&forge,
		&v.Repo.Host,
		&v.Repo.Namespace,
		&v.Repo.Name,
		&v.CRNumber,
		&v.HeadSHA,
		&v.PatchID,
		&level,
		&v.VerifierActor,
		&v.VerifierModel,
		&v.AuthorActor,
		&v.Summary,
		&evidenceJSON,
		&createdAtStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan verdict: %w", err)
	}

	v.Repo.Forge = domain.ForgeKind(forge)
	v.Level = domain.VerificationLevel(level)
	if evidenceJSON != "" && evidenceJSON != "[]" {
		if err := json.Unmarshal([]byte(evidenceJSON), &v.EvidencePaths); err != nil {
			return nil, fmt.Errorf("unmarshal evidence paths: %w", err)
		}
	}
	createdAt, err := parseTime(createdAtStr)
	if err != nil {
		return nil, fmt.Errorf("parse verdict created_at: %w", err)
	}
	v.CreatedAt = createdAt
	return &v, nil
}

// GetAndon returns the current global Andon stop-the-line state.
func (s *SQLiteStore) GetAndon(ctx context.Context) (domain.AndonState, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return domain.AndonState{}, errors.New("store is closed")
	}

	const q = `
SELECT active, reason, raised_by, agent_id, raised_at, cleared_by, cleared_at
FROM andon_state
WHERE id = 1`

	var (
		state        domain.AndonState
		activeInt    int
		raisedAtStr  string
		clearedAtStr string
	)
	err := s.db.QueryRowContext(ctx, q).Scan(
		&activeInt,
		&state.Reason,
		&state.RaisedBy,
		&state.AgentID,
		&raisedAtStr,
		&state.ClearedBy,
		&clearedAtStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.AndonState{Active: false}, nil
	}
	if err != nil {
		return domain.AndonState{}, fmt.Errorf("query andon state: %w", err)
	}

	state.Active = activeInt != 0
	if raisedAtStr != "" {
		t, err := parseTime(raisedAtStr)
		if err != nil {
			return domain.AndonState{}, fmt.Errorf("parse andon raised_at: %w", err)
		}
		state.RaisedAt = &t
	}
	if clearedAtStr != "" {
		t, err := parseTime(clearedAtStr)
		if err != nil {
			return domain.AndonState{}, fmt.Errorf("parse andon cleared_at: %w", err)
		}
		state.ClearedAt = &t
	}
	return state, nil
}

// RaiseAndon activates the global Andon cord after validating reason and actor.
func (s *SQLiteStore) RaiseAndon(ctx context.Context, state domain.AndonState) error {
	if strings.TrimSpace(state.Reason) == "" {
		return errors.New("andon reason is required")
	}
	if strings.TrimSpace(state.RaisedBy) == "" {
		return errors.New("andon raisedBy is required")
	}
	ctx = normalizeContext(ctx)

	var raisedAt time.Time
	if state.RaisedAt != nil && !state.RaisedAt.IsZero() {
		raisedAt = state.RaisedAt.UTC()
	} else {
		raisedAt = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO andon_state (id, active, reason, raised_by, agent_id, raised_at, cleared_by, cleared_at)
VALUES (1, 1, ?, ?, ?, ?, '', '')
ON CONFLICT(id) DO UPDATE SET
	active = 1,
	reason = excluded.reason,
	raised_by = excluded.raised_by,
	agent_id = excluded.agent_id,
	raised_at = excluded.raised_at,
	cleared_by = '',
	cleared_at = ''`

	if _, err := s.db.ExecContext(ctx, q,
		state.Reason,
		state.RaisedBy,
		state.AgentID,
		formatTime(raisedAt),
	); err != nil {
		return fmt.Errorf("raise andon: %w", err)
	}
	return nil
}

// ClearAndon deactivates the global Andon cord while recording who cleared it and when.
func (s *SQLiteStore) ClearAndon(ctx context.Context, actor string, at time.Time) error {
	if strings.TrimSpace(actor) == "" {
		return errors.New("clear andon actor is required")
	}
	ctx = normalizeContext(ctx)
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO andon_state (id, active, cleared_by, cleared_at)
VALUES (1, 0, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	active = 0,
	cleared_by = excluded.cleared_by,
	cleared_at = excluded.cleared_at`

	if _, err := s.db.ExecContext(ctx, q, actor, formatTime(at)); err != nil {
		return fmt.Errorf("clear andon: %w", err)
	}
	return nil
}

// GetTrustMode returns the persisted trust mode, defaulting to domain.TrustSupervised.
func (s *SQLiteStore) GetTrustMode(ctx context.Context) (domain.TrustMode, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", errors.New("store is closed")
	}

	const q = `SELECT value FROM runtime_config WHERE key = 'trust_mode'`
	var raw string
	err := s.db.QueryRowContext(ctx, q).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.TrustSupervised, nil
	}
	if err != nil {
		return "", fmt.Errorf("query trust_mode: %w", err)
	}

	mode := domain.TrustMode(raw)
	if !mode.Valid() {
		return domain.TrustSupervised, nil
	}
	return mode, nil
}

// SetTrustMode validates and persists the active trust mode along with actor and reason.
func (s *SQLiteStore) SetTrustMode(ctx context.Context, mode domain.TrustMode, actor string, reason string) error {
	if !mode.Valid() {
		return fmt.Errorf("invalid trust mode %q", mode)
	}
	if strings.TrimSpace(actor) == "" {
		return errors.New("actor is required to set trust mode")
	}
	ctx = normalizeContext(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO runtime_config (key, value, updated_by, reason, updated_at)
VALUES ('trust_mode', ?, ?, ?, ?)
ON CONFLICT(key) DO UPDATE SET
	value = excluded.value,
	updated_by = excluded.updated_by,
	reason = excluded.reason,
	updated_at = excluded.updated_at`

	if _, err := s.db.ExecContext(ctx, q, string(mode), actor, reason, formatTime(time.Now().UTC())); err != nil {
		return fmt.Errorf("set trust_mode: %w", err)
	}
	return nil
}

// RecordCountersign validates (including SoD) and records a gate-relaxation countersign.
func (s *SQLiteStore) RecordCountersign(ctx context.Context, rec domain.CountersignRecord) error {
	if err := rec.Validate(); err != nil {
		return err
	}
	ctx = normalizeContext(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	const q = `
INSERT INTO countersigns (
	id, forge, host, namespace, repo_name, cr_number,
	gate_name, justification, verifier_proof, requested_by, countersigned_by, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if _, err := s.db.ExecContext(ctx, q,
		rec.ID,
		string(rec.Repo.Forge),
		strings.ToLower(strings.TrimSpace(rec.Repo.Host)),
		rec.Repo.Namespace,
		rec.Repo.Name,
		rec.CRNumber,
		rec.GateName,
		rec.Justification,
		rec.VerifierProof,
		rec.RequestedBy,
		rec.CountersignedBy,
		formatTime(rec.CreatedAt),
	); err != nil {
		return fmt.Errorf("insert countersign: %w", err)
	}
	return nil
}

// ListCountersigns lists countersign records for (repo, crNumber).
func (s *SQLiteStore) ListCountersigns(ctx context.Context, repo domain.RepoRef, crNumber int) ([]domain.CountersignRecord, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	const q = `
SELECT id, forge, host, namespace, repo_name, cr_number,
	gate_name, justification, verifier_proof, requested_by, countersigned_by, created_at
FROM countersigns
WHERE forge = ? AND LOWER(host) = LOWER(?) AND namespace = ? AND repo_name = ? AND cr_number = ?
ORDER BY created_at ASC, rowid ASC`

	rows, err := s.db.QueryContext(ctx, q, string(repo.Forge), strings.TrimSpace(repo.Host), repo.Namespace, repo.Name, crNumber)
	if err != nil {
		return nil, fmt.Errorf("query countersigns: %w", err)
	}
	defer rows.Close()

	var out []domain.CountersignRecord
	for rows.Next() {
		var (
			rec          domain.CountersignRecord
			forge        string
			createdAtStr string
		)
		if err := rows.Scan(
			&rec.ID,
			&forge,
			&rec.Repo.Host,
			&rec.Repo.Namespace,
			&rec.Repo.Name,
			&rec.CRNumber,
			&rec.GateName,
			&rec.Justification,
			&rec.VerifierProof,
			&rec.RequestedBy,
			&rec.CountersignedBy,
			&createdAtStr,
		); err != nil {
			return nil, fmt.Errorf("scan countersign: %w", err)
		}
		rec.Repo.Forge = domain.ForgeKind(forge)
		t, err := parseTime(createdAtStr)
		if err != nil {
			return nil, fmt.Errorf("parse countersign created_at: %w", err)
		}
		rec.CreatedAt = t
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate countersigns: %w", err)
	}
	return out, nil
}

// AppendDecision writes an audit row to SQLite and, if configured, the append-only TSV log.
func (s *SQLiteStore) AppendDecision(ctx context.Context, row domain.DecisionRow) error {
	ctx = normalizeContext(ctx)
	if row.Timestamp.IsZero() {
		row.Timestamp = time.Now().UTC()
	} else {
		row.Timestamp = row.Timestamp.UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin decision tx: %w", err)
	}

	const q = `INSERT INTO decisions (ts, phase, decision, why, evidence, result) VALUES (?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, q,
		formatTime(row.Timestamp),
		row.Phase,
		row.Decision,
		row.Why,
		row.Evidence,
		row.Result,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("insert decision: %w", err)
	}

	if s.tsv != nil {
		if err := s.tsv.Append(row); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("append decision tsv: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit decision tx: %w", err)
	}
	return nil
}

// ListDecisions returns up to limit newest-first decision rows (all rows if limit <= 0).
func (s *SQLiteStore) ListDecisions(ctx context.Context, limit int) ([]domain.DecisionRow, error) {
	ctx = normalizeContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	var (
		rows *sql.Rows
		err  error
	)
	if limit > 0 {
		rows, err = s.db.QueryContext(ctx, `SELECT ts, phase, decision, why, evidence, result FROM decisions ORDER BY seq DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT ts, phase, decision, why, evidence, result FROM decisions ORDER BY seq DESC`)
	}
	if err != nil {
		return nil, fmt.Errorf("query decisions: %w", err)
	}
	defer rows.Close()

	var out []domain.DecisionRow
	for rows.Next() {
		var (
			row   domain.DecisionRow
			tsStr string
		)
		if err := rows.Scan(&tsStr, &row.Phase, &row.Decision, &row.Why, &row.Evidence, &row.Result); err != nil {
			return nil, fmt.Errorf("scan decision: %w", err)
		}
		t, err := parseTime(tsStr)
		if err != nil {
			return nil, fmt.Errorf("parse decision ts: %w", err)
		}
		row.Timestamp = t
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate decisions: %w", err)
	}
	return out, nil
}

// Close checkpoints any WAL journal on file-backed databases and closes the SQLite handle.
func (s *SQLiteStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}

	var cpErr error
	if !s.memoryDB {
		_, cpErr = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	}
	closeErr := s.db.Close()
	s.db = nil
	return errors.Join(cpErr, closeErr)
}
