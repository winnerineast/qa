package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	mirrorClustersFile  = "clusters.jsonl"
	mirrorAttemptsFile  = "attempts.jsonl"
	mirrorRejections    = "rejections.jsonl"
	mirrorReplayTraces  = "replay_traces.jsonl"
	maxJSONLLineBytes   = 2 << 20
)

var _ domain.SIMStore = (*DualSIMStore)(nil)

// SIMSyncStats reports record counts synchronized between SQLite and Git-tracked JSONL mirrors.
type SIMSyncStats struct {
	Clusters     int `json:"clusters"`
	Attempts     int `json:"attempts"`
	Rejections   int `json:"rejections"`
	ReplayTraces int `json:"replayTraces"`
}

// DualSIMStore mirrors writes to both SQLite (primary) and Git-tracked JSONL files (mirrorDir).
type DualSIMStore struct {
	primary   domain.SIMStore
	mirrorDir string
	mu        sync.Mutex
}

// NewDualSIMStore binds an operational SQLite SIMStore with an optional JSONL mirror directory.
func NewDualSIMStore(primary domain.SIMStore, mirrorDir string) *DualSIMStore {
	return &DualSIMStore{
		primary:   primary,
		mirrorDir: strings.TrimSpace(mirrorDir),
	}
}

// MirrorDir returns the configured Git-tracked SIM mirror directory.
func (d *DualSIMStore) MirrorDir() string {
	return d.mirrorDir
}

// UpsertSIMCluster redacts secrets, persists to SQLite, and appends to clusters.jsonl.
func (d *DualSIMStore) UpsertSIMCluster(ctx context.Context, c domain.SIMCluster) error {
	c.Signature = redactEnvSecrets(c.Signature)
	if err := d.primary.UpsertSIMCluster(ctx, c); err != nil {
		return err
	}
	return d.appendSerialized(mirrorClustersFile, func() ([]byte, error) { return json.Marshal(c) })
}

// RecordSIMAttempt redacts secrets, persists to SQLite, and appends to attempts.jsonl.
func (d *DualSIMStore) RecordSIMAttempt(ctx context.Context, a domain.SIMAttempt) error {
	a.Rationale = redactEnvSecrets(a.Rationale)
	a.PredictedEffect = redactEnvSecrets(a.PredictedEffect)
	a.ObservedEffect = redactEnvSecrets(a.ObservedEffect)
	if err := d.primary.RecordSIMAttempt(ctx, a); err != nil {
		return err
	}
	return d.appendSerialized(mirrorAttemptsFile, func() ([]byte, error) { return json.Marshal(a) })
}

// ListSIMAttempts delegates reads to the primary SQLite store.
func (d *DualSIMStore) ListSIMAttempts(ctx context.Context, filter domain.SIMQueryFilter) ([]domain.SIMAttempt, error) {
	return d.primary.ListSIMAttempts(ctx, filter)
}

// ListSIMClusters delegates reads to the primary SQLite store.
func (d *DualSIMStore) ListSIMClusters(ctx context.Context, limit int) ([]domain.SIMCluster, error) {
	return d.primary.ListSIMClusters(ctx, limit)
}

// RecordRejection redacts secrets, persists to SQLite, and appends to rejections.jsonl.
func (d *DualSIMStore) RecordRejection(ctx context.Context, r domain.RejectionEntry) error {
	r.ProposalSummary = redactEnvSecrets(r.ProposalSummary)
	r.EvidenceRef = redactEnvSecrets(r.EvidenceRef)
	if err := d.primary.RecordRejection(ctx, r); err != nil {
		return err
	}
	return d.appendSerialized(mirrorRejections, func() ([]byte, error) { return json.Marshal(r) })
}

// FindRejection delegates rejection lookup to the primary SQLite store.
func (d *DualSIMStore) FindRejection(ctx context.Context, fingerprint string) (*domain.RejectionEntry, error) {
	return d.primary.FindRejection(ctx, fingerprint)
}

// ListRejections delegates listing to the primary SQLite store.
func (d *DualSIMStore) ListRejections(ctx context.Context, clusterID string, limit int) ([]domain.RejectionEntry, error) {
	return d.primary.ListRejections(ctx, clusterID, limit)
}

// RecordReplayTrace persists a sanitized trace to SQLite and appends to replay_traces.jsonl.
func (d *DualSIMStore) RecordReplayTrace(ctx context.Context, t domain.ReplayTrace) error {
	if err := d.primary.RecordReplayTrace(ctx, t); err != nil {
		return err
	}
	return d.appendSerialized(mirrorReplayTraces, func() ([]byte, error) { return json.Marshal(t) })
}

// ListReplayTraces delegates listing to the primary SQLite store.
func (d *DualSIMStore) ListReplayTraces(ctx context.Context, limit int) ([]domain.ReplayTrace, error) {
	return d.primary.ListReplayTraces(ctx, limit)
}

// SyncFromMirror imports canonical Git-tracked JSONL records idempotently into primary SQLite.
func (d *DualSIMStore) SyncFromMirror(ctx context.Context) (SIMSyncStats, error) {
	if d.mirrorDir == "" {
		return SIMSyncStats{}, nil
	}
	var stats SIMSyncStats

	clusters, err := readJSONLFile[domain.SIMCluster](filepath.Join(d.mirrorDir, mirrorClustersFile))
	if err != nil {
		return stats, err
	}
	for _, c := range clusters {
		if err := d.primary.UpsertSIMCluster(ctx, c); err != nil {
			return stats, err
		}
		stats.Clusters++
	}

	attempts, err := readJSONLFile[domain.SIMAttempt](filepath.Join(d.mirrorDir, mirrorAttemptsFile))
	if err != nil {
		return stats, err
	}
	for _, a := range attempts {
		if err := d.primary.RecordSIMAttempt(ctx, a); err != nil {
			return stats, err
		}
		stats.Attempts++
	}

	rejections, err := readJSONLFile[domain.RejectionEntry](filepath.Join(d.mirrorDir, mirrorRejections))
	if err != nil {
		return stats, err
	}
	for _, r := range rejections {
		if err := d.primary.RecordRejection(ctx, r); err != nil {
			return stats, err
		}
		stats.Rejections++
	}

	traces, err := readJSONLFile[domain.ReplayTrace](filepath.Join(d.mirrorDir, mirrorReplayTraces))
	if err != nil {
		return stats, err
	}
	for _, t := range traces {
		if err := d.primary.RecordReplayTrace(ctx, t); err != nil {
			return stats, err
		}
		stats.ReplayTraces++
	}
	return stats, nil
}

// ExportToMirror rewrites canonical, deterministically sorted JSONL files from SQLite state.
func (d *DualSIMStore) ExportToMirror(ctx context.Context) (SIMSyncStats, error) {
	if d.mirrorDir == "" {
		return SIMSyncStats{}, errors.New("mirrorDir is required for export")
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	clusters, err := d.primary.ListSIMClusters(ctx, 0)
	if err != nil {
		return SIMSyncStats{}, err
	}
	slices.SortFunc(clusters, func(a, b domain.SIMCluster) int {
		return strings.Compare(a.ClusterID, b.ClusterID)
	})
	if err := writeJSONLFile(filepath.Join(d.mirrorDir, mirrorClustersFile), clusters); err != nil {
		return SIMSyncStats{}, err
	}

	attempts, err := d.primary.ListSIMAttempts(ctx, domain.SIMQueryFilter{})
	if err != nil {
		return SIMSyncStats{}, err
	}
	slices.SortFunc(attempts, func(a, b domain.SIMAttempt) int {
		return strings.Compare(a.AttemptID, b.AttemptID)
	})
	if err := writeJSONLFile(filepath.Join(d.mirrorDir, mirrorAttemptsFile), attempts); err != nil {
		return SIMSyncStats{}, err
	}

	rejections, err := d.primary.ListRejections(ctx, "", 0)
	if err != nil {
		return SIMSyncStats{}, err
	}
	slices.SortFunc(rejections, func(a, b domain.RejectionEntry) int {
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	if err := writeJSONLFile(filepath.Join(d.mirrorDir, mirrorRejections), rejections); err != nil {
		return SIMSyncStats{}, err
	}

	traces, err := d.primary.ListReplayTraces(ctx, 0)
	if err != nil {
		return SIMSyncStats{}, err
	}
	slices.SortFunc(traces, func(a, b domain.ReplayTrace) int {
		return strings.Compare(a.TraceID, b.TraceID)
	})
	if err := writeJSONLFile(filepath.Join(d.mirrorDir, mirrorReplayTraces), traces); err != nil {
		return SIMSyncStats{}, err
	}

	return SIMSyncStats{
		Clusters:     len(clusters),
		Attempts:     len(attempts),
		Rejections:   len(rejections),
		ReplayTraces: len(traces),
	}, nil
}

func (d *DualSIMStore) appendSerialized(filename string, marshal func() ([]byte, error)) error {
	if d.mirrorDir == "" {
		return nil
	}
	raw, err := marshal()
	if err != nil {
		return fmt.Errorf("marshal mirror record %s: %w", filename, err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := os.MkdirAll(d.mirrorDir, 0o755); err != nil {
		return fmt.Errorf("create mirror dir: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(d.mirrorDir, filename), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open mirror file %s: %w", filename, err)
	}
	defer f.Close()

	if _, err := f.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("append mirror record %s: %w", filename, err)
	}
	return nil
}

func readJSONLFile[T any](path string) ([]T, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), maxJSONLLineBytes)

	var out []T
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" {
			continue
		}
		var item T
		if err := json.Unmarshal([]byte(trimmed), &item); err != nil {
			return nil, fmt.Errorf("decode %s:%d: %w", path, lineNo, err)
		}
		out = append(out, item)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return out, nil
}

func writeJSONLFile[T any](path string, items []T) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create mirror parent dir: %w", err)
	}
	var buf bytes.Buffer
	for _, item := range items {
		raw, err := json.Marshal(item)
		if err != nil {
			return fmt.Errorf("marshal %s item: %w", path, err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func redactEnvSecrets(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	out := s
	for _, envKey := range []string{
		"GITHUB_TOKEN",
		"RELMAN_GITHUB_TOKEN",
		"GH_ENTERPRISE_TOKEN",
		"GITLAB_TOKEN",
		"RELMAN_GITLAB_TOKEN",
	} {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			out = strings.ReplaceAll(out, val, "[REDACTED]")
		}
	}
	return out
}
