package forensics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	defaultTopFrames = 10
	maxTopFrames     = 50
)

// TraceSample captures one raw profiler/trace sample ingested into SQLite for forensics querying.
type TraceSample struct {
	TimestampMs int64  `json:"timestampMs"`
	Symbol      string `json:"symbol"`
	DurationUs  int64  `json:"durationUs"`
	AllocBytes  int64  `json:"allocBytes"`
	ThreadID    string `json:"threadId"`
	IsError     bool   `json:"isError"`
}

// ThreadStats summarizes per-thread sample counts and tail duration from SQLite trace storage.
type ThreadStats struct {
	ThreadID   string  `json:"threadId"`
	Samples    int64   `json:"samples"`
	Errors     int64   `json:"errors"`
	MaxMs      float64 `json:"maxMs"`
	BytesAlloc int64   `json:"bytesAlloc"`
}

// Analyzer ingests raw runtime trace samples into pure-Go SQLite and computes bounded
// CPU, heap retainer, and latency percentile reports without blowing up LLM context windows.
type Analyzer struct {
	mu       sync.Mutex
	db       *sql.DB
	memoryDB bool
}

// Open initializes a SQLite trace forensics analyzer at dbPath (defaults to ":memory:" when empty).
func Open(dbPath string) (*Analyzer, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		trimmed = ":memory:"
	}

	memDB := isMemoryDB(trimmed)
	if !memDB {
		if dir := filepath.Dir(trimmed); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create forensics db parent dir: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open forensics sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	cleanup := func(cause error) (*Analyzer, error) {
		_ = db.Close()
		return nil, cause
	}

	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		return cleanup(fmt.Errorf("set busy_timeout: %w", err))
	}
	if !memDB {
		if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
			return cleanup(fmt.Errorf("set journal_mode WAL: %w", err))
		}
	}
	if err := initTraceSchema(db); err != nil {
		return cleanup(err)
	}

	return &Analyzer{
		db:       db,
		memoryDB: memDB,
	}, nil
}

// AnalyzeSamples runs a one-shot in-memory SQLite analysis over raw trace samples and returns
// a compact domain.ForensicsReport bounded to topN hot frames.
func AnalyzeSamples(ctx context.Context, samples []TraceSample, topN int) (domain.ForensicsReport, error) {
	analyzer, err := Open(":memory:")
	if err != nil {
		return domain.ForensicsReport{}, err
	}
	defer func() {
		_ = analyzer.Close()
	}()

	if _, err := analyzer.Ingest(ctx, samples); err != nil {
		return domain.ForensicsReport{}, err
	}
	return analyzer.Analyze(ctx, topN)
}

func isMemoryDB(path string) bool {
	return path == ":memory:" ||
		strings.HasPrefix(path, "file::memory:") ||
		strings.Contains(path, "mode=memory")
}

func initTraceSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS trace_samples (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp_ms INTEGER NOT NULL,
	symbol TEXT NOT NULL,
	duration_us INTEGER NOT NULL,
	alloc_bytes INTEGER NOT NULL,
	thread_id TEXT NOT NULL,
	is_error INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trace_symbol ON trace_samples(symbol);
CREATE INDEX IF NOT EXISTS idx_trace_duration ON trace_samples(duration_us);
CREATE INDEX IF NOT EXISTS idx_trace_ts ON trace_samples(timestamp_ms);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("init trace schema: %w", err)
	}
	return nil
}

func normalizeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func clampTopN(topN int) int {
	if topN <= 0 {
		return defaultTopFrames
	}
	if topN > maxTopFrames {
		return maxTopFrames
	}
	return topN
}

// Ingest validates and inserts a batch of raw TraceSample records in a single SQLite transaction.
func (a *Analyzer) Ingest(ctx context.Context, samples []TraceSample) (int, error) {
	ctx = normalizeCtx(ctx)
	if len(samples) == 0 {
		return 0, nil
	}

	for i, s := range samples {
		if strings.TrimSpace(s.Symbol) == "" {
			return 0, fmt.Errorf("trace sample %d: symbol is required", i)
		}
		if s.DurationUs < 0 {
			return 0, fmt.Errorf("trace sample %d (%s): durationUs must be non-negative", i, s.Symbol)
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return 0, errors.New("forensics analyzer is closed")
	}

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin ingest tx: %w", err)
	}

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO trace_samples (timestamp_ms, symbol, duration_us, alloc_bytes, thread_id, is_error)
		VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("prepare ingest stmt: %w", err)
	}
	defer stmt.Close()

	for _, s := range samples {
		errFlag := 0
		if s.IsError {
			errFlag = 1
		}
		thread := strings.TrimSpace(s.ThreadID)
		if thread == "" {
			thread = "main"
		}
		if _, err := stmt.ExecContext(ctx, s.TimestampMs, strings.TrimSpace(s.Symbol), s.DurationUs, s.AllocBytes, thread, errFlag); err != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("insert trace sample: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit ingest tx: %w", err)
	}
	return len(samples), nil
}

// Analyze executes bounded SQL aggregation queries over ingested traces and returns
// a compact domain.ForensicsReport suitable for LLM consumption without context overflow.
func (a *Analyzer) Analyze(ctx context.Context, topN int) (domain.ForensicsReport, error) {
	ctx = normalizeCtx(ctx)
	limit := clampTopN(topN)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return domain.ForensicsReport{}, errors.New("forensics analyzer is closed")
	}

	var totalSamples, totalAllocBytes, errorCount, distinctSymbols int64
	const totalsQuery = `
		SELECT
			COUNT(*),
			COALESCE(SUM(alloc_bytes), 0),
			COALESCE(SUM(CASE WHEN is_error = 1 THEN 1 ELSE 0 END), 0),
			COUNT(DISTINCT symbol)
		FROM trace_samples`
	if err := a.db.QueryRowContext(ctx, totalsQuery).Scan(&totalSamples, &totalAllocBytes, &errorCount, &distinctSymbols); err != nil {
		return domain.ForensicsReport{}, fmt.Errorf("query trace totals: %w", err)
	}

	if totalSamples == 0 {
		return domain.ForensicsReport{
			TotalSamples: 0,
			HotFrames:    nil,
			Summary:      "no trace samples ingested",
			GeneratedAt:  time.Now().UTC(),
		}, nil
	}

	hotFrames, err := queryHotFramesLocked(ctx, a.db, totalSamples, limit, "samples DESC, total_us DESC, bytes_alloc DESC, symbol ASC")
	if err != nil {
		return domain.ForensicsReport{}, err
	}

	p50Us, p95Us, p99Us, err := queryLatencyPercentilesLocked(ctx, a.db)
	if err != nil {
		return domain.ForensicsReport{}, err
	}

	p50Ms := round3(float64(p50Us) / 1000.0)
	p95Ms := round3(float64(p95Us) / 1000.0)
	p99Ms := round3(float64(p99Us) / 1000.0)
	heapGrowthKB := int64(math.Round(float64(totalAllocBytes) / 1024.0))

	topDesc := "none"
	if len(hotFrames) > 0 {
		topDesc = fmt.Sprintf("%s (%.1f%%)", hotFrames[0].Symbol, hotFrames[0].Percent)
	}
	summary := fmt.Sprintf(
		"analyzed %d samples across %d symbols (errors=%d): top=%s, p50=%.2fms p95=%.2fms p99=%.2fms, heapGrowth=%dKB",
		totalSamples, distinctSymbols, errorCount, topDesc, p50Ms, p95Ms, p99Ms, heapGrowthKB,
	)

	return domain.ForensicsReport{
		TotalSamples: totalSamples,
		HotFrames:    hotFrames,
		P50Ms:        p50Ms,
		P95Ms:        p95Ms,
		P99Ms:        p99Ms,
		HeapGrowthKB: heapGrowthKB,
		Summary:      summary,
		GeneratedAt:  time.Now().UTC(),
	}, nil
}

// HotHeapRetainers queries the top memory-allocating symbols ordered by total allocated bytes.
func (a *Analyzer) HotHeapRetainers(ctx context.Context, topN int) ([]domain.HotFrame, error) {
	ctx = normalizeCtx(ctx)
	limit := clampTopN(topN)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return nil, errors.New("forensics analyzer is closed")
	}

	var totalSamples int64
	if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM trace_samples`).Scan(&totalSamples); err != nil {
		return nil, fmt.Errorf("count trace samples: %w", err)
	}
	if totalSamples == 0 {
		return nil, nil
	}

	return queryHotFramesLocked(ctx, a.db, totalSamples, limit, "bytes_alloc DESC, samples DESC, symbol ASC")
}

// ErrorFrames queries symbols with IsError=true sorted by error frequency.
func (a *Analyzer) ErrorFrames(ctx context.Context, topN int) ([]domain.HotFrame, error) {
	ctx = normalizeCtx(ctx)
	limit := clampTopN(topN)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return nil, errors.New("forensics analyzer is closed")
	}

	var errTotal int64
	if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM trace_samples WHERE is_error = 1`).Scan(&errTotal); err != nil {
		return nil, fmt.Errorf("count error samples: %w", err)
	}
	if errTotal == 0 {
		return nil, nil
	}

	const q = `
		SELECT symbol, COUNT(*) AS samples, COALESCE(SUM(alloc_bytes), 0) AS bytes_alloc
		FROM trace_samples
		WHERE is_error = 1
		GROUP BY symbol
		ORDER BY samples DESC, bytes_alloc DESC, symbol ASC
		LIMIT ?`
	rows, err := a.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("query error frames: %w", err)
	}
	defer rows.Close()

	var frames []domain.HotFrame
	for rows.Next() {
		var f domain.HotFrame
		if err := rows.Scan(&f.Symbol, &f.Samples, &f.BytesAlloc); err != nil {
			return nil, fmt.Errorf("scan error frame: %w", err)
		}
		f.Percent = round2(float64(f.Samples) * 100.0 / float64(errTotal))
		frames = append(frames, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate error frames: %w", err)
	}
	return frames, nil
}

// ThreadBreakdown returns bounded per-thread summary statistics queried directly via SQL.
func (a *Analyzer) ThreadBreakdown(ctx context.Context, topN int) ([]ThreadStats, error) {
	ctx = normalizeCtx(ctx)
	limit := clampTopN(topN)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return nil, errors.New("forensics analyzer is closed")
	}

	const q = `
		SELECT
			thread_id,
			COUNT(*) AS samples,
			COALESCE(SUM(CASE WHEN is_error = 1 THEN 1 ELSE 0 END), 0) AS errors,
			COALESCE(MAX(duration_us), 0) AS max_us,
			COALESCE(SUM(alloc_bytes), 0) AS bytes_alloc
		FROM trace_samples
		GROUP BY thread_id
		ORDER BY samples DESC, max_us DESC, thread_id ASC
		LIMIT ?`
	rows, err := a.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("query thread breakdown: %w", err)
	}
	defer rows.Close()

	var out []ThreadStats
	for rows.Next() {
		var st ThreadStats
		var maxUs int64
		if err := rows.Scan(&st.ThreadID, &st.Samples, &st.Errors, &maxUs, &st.BytesAlloc); err != nil {
			return nil, fmt.Errorf("scan thread stats: %w", err)
		}
		st.MaxMs = round3(float64(maxUs) / 1000.0)
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate thread stats: %w", err)
	}
	return out, nil
}

// Close checkpoints any file-backed WAL journal and closes the underlying SQLite connection.
func (a *Analyzer) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return nil
	}

	var cpErr error
	if !a.memoryDB {
		_, cpErr = a.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	}
	closeErr := a.db.Close()
	a.db = nil
	return errors.Join(cpErr, closeErr)
}

func queryHotFramesLocked(ctx context.Context, db *sql.DB, totalSamples int64, limit int, orderExpr string) ([]domain.HotFrame, error) {
	q := fmt.Sprintf(`
		SELECT
			symbol,
			COUNT(*) AS samples,
			COALESCE(SUM(duration_us), 0) AS total_us,
			COALESCE(SUM(alloc_bytes), 0) AS bytes_alloc
		FROM trace_samples
		GROUP BY symbol
		ORDER BY %s
		LIMIT ?`, orderExpr)

	rows, err := db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("query hot frames: %w", err)
	}
	defer rows.Close()

	frames := make([]domain.HotFrame, 0, limit)
	for rows.Next() {
		var (
			f       domain.HotFrame
			totalUs int64
		)
		if err := rows.Scan(&f.Symbol, &f.Samples, &totalUs, &f.BytesAlloc); err != nil {
			return nil, fmt.Errorf("scan hot frame: %w", err)
		}
		f.Percent = round2(float64(f.Samples) * 100.0 / float64(totalSamples))
		frames = append(frames, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate hot frames: %w", err)
	}
	return frames, nil
}

func queryLatencyPercentilesLocked(ctx context.Context, db *sql.DB) (p50Us, p95Us, p99Us int64, err error) {
	const q = `
		WITH ordered AS (
			SELECT
				duration_us,
				ROW_NUMBER() OVER (ORDER BY duration_us ASC) AS rn,
				COUNT(*) OVER () AS total
			FROM trace_samples
		)
		SELECT
			COALESCE(MAX(CASE WHEN rn = ((total * 50 + 99) / 100) THEN duration_us END), 0) AS p50_us,
			COALESCE(MAX(CASE WHEN rn = ((total * 95 + 99) / 100) THEN duration_us END), 0) AS p95_us,
			COALESCE(MAX(CASE WHEN rn = ((total * 99 + 99) / 100) THEN duration_us END), 0) AS p99_us
		FROM ordered`

	if err := db.QueryRowContext(ctx, q).Scan(&p50Us, &p95Us, &p99Us); err != nil {
		return 0, 0, 0, fmt.Errorf("query latency percentiles: %w", err)
	}
	return p50Us, p95Us, p99Us, nil
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}
