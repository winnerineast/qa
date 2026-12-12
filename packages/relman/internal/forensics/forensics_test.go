package forensics

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeSamplesPercentilesAndHotFrames(t *testing.T) {
	ctx := context.Background()

	// Create 100 samples with durations 100us..10000us (0.1ms..10.0ms) so p50=5.0ms, p95=9.5ms, p99=9.9ms.
	samples := make([]TraceSample, 0, 100)
	for i := 1; i <= 100; i++ {
		sym := "policy.EvaluateStack"
		alloc := int64(1024)
		isErr := false
		thread := "worker-1"
		switch {
		case i <= 50:
			sym = "policy.EvaluateStack"
			alloc = 512
		case i <= 80:
			sym = "forge.GetChangeRequest"
			alloc = 2048
			thread = "worker-2"
		default:
			sym = "store.SaveVerdict"
			alloc = 4096
			thread = "worker-3"
			if i > 95 {
				isErr = true
			}
		}
		samples = append(samples, TraceSample{
			TimestampMs: int64(1700000000000 + i*10),
			Symbol:      sym,
			DurationUs:  int64(i * 100),
			AllocBytes:  alloc,
			ThreadID:    thread,
			IsError:     isErr,
		})
	}

	report, err := AnalyzeSamples(ctx, samples, 10)
	if err != nil {
		t.Fatalf("AnalyzeSamples: %v", err)
	}
	if report.TotalSamples != 100 {
		t.Fatalf("TotalSamples = %d, want 100", report.TotalSamples)
	}
	if len(report.HotFrames) != 3 {
		t.Fatalf("len(HotFrames) = %d, want 3", len(report.HotFrames))
	}
	if report.HotFrames[0].Symbol != "policy.EvaluateStack" || report.HotFrames[0].Samples != 50 || report.HotFrames[0].Percent != 50 {
		t.Fatalf("unexpected top frame: %+v", report.HotFrames[0])
	}
	if report.P50Ms != 5.0 || report.P95Ms != 9.5 || report.P99Ms != 9.9 {
		t.Fatalf("percentiles = (%.3f, %.3f, %.3f), want (5.0, 9.5, 9.9)", report.P50Ms, report.P95Ms, report.P99Ms)
	}

	// Expected total bytes: 50*512 + 30*2048 + 20*4096 = 25600 + 61440 + 81920 = 168960 = 165 KB.
	if report.HeapGrowthKB != 165 {
		t.Fatalf("HeapGrowthKB = %d, want 165", report.HeapGrowthKB)
	}
	if !strings.Contains(report.Summary, "100 samples") || !strings.Contains(report.Summary, "errors=5") {
		t.Fatalf("unexpected summary: %q", report.Summary)
	}
}

func TestAnalyzerBoundedContextAndFileWALCleanup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "trace.db")

	analyzer, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%s): %v", dbPath, err)
	}
	defer func() {
		_ = analyzer.Close()
	}()

	// Ingest 1,200 samples across 80 distinct symbols.
	samples := make([]TraceSample, 0, 1200)
	for i := 0; i < 1200; i++ {
		symIdx := i % 80
		alloc := int64(256)
		if symIdx == 7 {
			alloc = 8192 // heavy memory retainer
		}
		samples = append(samples, TraceSample{
			TimestampMs: int64(1700000000000 + i),
			Symbol:      fmt.Sprintf("pkg.Func%02d", symIdx),
			DurationUs:  int64(200 + (i%20)*150),
			AllocBytes:  alloc,
			ThreadID:    fmt.Sprintf("g-%d", i%4),
			IsError:     symIdx == 12 && i%2 == 0,
		})
	}

	n, err := analyzer.Ingest(ctx, samples)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if n != 1200 {
		t.Fatalf("Ingest count = %d, want 1200", n)
	}

	report, err := analyzer.Analyze(ctx, 5)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if report.TotalSamples != 1200 {
		t.Fatalf("TotalSamples = %d, want 1200", report.TotalSamples)
	}
	if len(report.HotFrames) != 5 {
		t.Fatalf("expected HotFrames capped at 5 to guard context window, got %d", len(report.HotFrames))
	}
	if len(report.Summary) > 300 {
		t.Fatalf("summary too verbose for context guard (%d chars): %q", len(report.Summary), report.Summary)
	}

	retainers, err := analyzer.HotHeapRetainers(ctx, 3)
	if err != nil {
		t.Fatalf("HotHeapRetainers: %v", err)
	}
	if len(retainers) != 3 || retainers[0].Symbol != "pkg.Func07" {
		t.Fatalf("expected pkg.Func07 as top heap retainer, got %+v", retainers)
	}

	errFrames, err := analyzer.ErrorFrames(ctx, 5)
	if err != nil {
		t.Fatalf("ErrorFrames: %v", err)
	}
	if len(errFrames) != 1 || errFrames[0].Symbol != "pkg.Func12" {
		t.Fatalf("expected pkg.Func12 in error frames, got %+v", errFrames)
	}

	threads, err := analyzer.ThreadBreakdown(ctx, 10)
	if err != nil {
		t.Fatalf("ThreadBreakdown: %v", err)
	}
	if len(threads) != 4 {
		t.Fatalf("expected 4 threads, got %d", len(threads))
	}

	// Explicit Close with WAL checkpoint must allow TempDir cleanup on Windows.
	if err := analyzer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := analyzer.Close(); err != nil {
		t.Fatalf("idempotent second Close: %v", err)
	}
}

func TestAnalyzerEmptyAndValidationErrors(t *testing.T) {
	ctx := context.Background()

	emptyReport, err := AnalyzeSamples(ctx, nil, 5)
	if err != nil {
		t.Fatalf("AnalyzeSamples(nil): %v", err)
	}
	if emptyReport.TotalSamples != 0 || emptyReport.Summary == "" {
		t.Fatalf("unexpected empty report: %+v", emptyReport)
	}

	a, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer a.Close()

	if _, err := a.Ingest(ctx, []TraceSample{{Symbol: "", DurationUs: 10}}); err == nil {
		t.Fatal("expected error for empty symbol")
	}
	if _, err := a.Ingest(ctx, []TraceSample{{Symbol: "ok", DurationUs: -1}}); err == nil {
		t.Fatal("expected error for negative durationUs")
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := a.Analyze(ctx, 5); err == nil {
		t.Fatal("expected error analyzing closed analyzer")
	}
}
