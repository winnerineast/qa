package review

import (
	"strings"
	"testing"
)

func TestTimeInTestDetectsRealClocksAcrossLanguages(t *testing.T) {
	diffs := []FileDiff{
		{
			Path: "internal/worker/worker_test.go",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 10, Content: `func TestWorker(t *testing.T) {`},
				{Kind: DiffAdded, LineNum: 11, Content: `	time.Sleep(50 * time.Millisecond)`},
				{Kind: DiffAdded, LineNum: 12, Content: `	_ = time.Now()`},
				{Kind: DiffAdded, LineNum: 13, Content: `	time.Sleep(0) // yield exemption`},
				{Kind: DiffAdded, LineNum: 14, Content: `}`},
				{Kind: DiffAdded, LineNum: 15, Content: `func BenchmarkWorker(b *testing.B) {`},
				{Kind: DiffAdded, LineNum: 16, Content: `	start := time.Now()`},
				{Kind: DiffAdded, LineNum: 17, Content: `	_ = start`},
				{Kind: DiffAdded, LineNum: 18, Content: `}`},
			},
		},
		{
			Path: "tests/test_queue.py",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 4, Content: `def test_async_drain():`},
				{Kind: DiffAdded, LineNum: 5, Content: `    time.sleep(0.2)`},
				{Kind: DiffAdded, LineNum: 6, Content: `    # comment time.sleep(1.0) ignored`},
			},
		},
		{
			Path: "src/queue.test.ts",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 3, Content: `setTimeout(() => done(), 100);`},
				{Kind: DiffAdded, LineNum: 4, Content: `setTimeout(nextTick, 0);`},
			},
		},
		{
			Path: "src/worker.rs",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 20, Content: `#[cfg(test)]`},
				{Kind: DiffAdded, LineNum: 21, Content: `mod tests {`},
				{Kind: DiffAdded, LineNum: 22, Content: `    #[test]`},
				{Kind: DiffAdded, LineNum: 23, Content: `    fn waits_for_worker() { std::thread::sleep(Duration::from_millis(25)); }`},
				{Kind: DiffAdded, LineNum: 24, Content: `}`},
			},
		},
	}

	findings := evaluateTimeInTest(diffs)
	if len(findings) != 5 {
		t.Fatalf("expected 5 findings (Go Sleep+Now, Py sleep, TS setTimeout, Rust thread::sleep), got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if !strings.Contains(f.Summary, "time-in-test") {
			t.Fatalf("unexpected summary %q", f.Summary)
		}
		if f.Line == 13 || f.Line == 16 || f.Line == 6 || f.Line == 4 {
			t.Fatalf("exempt line was falsely flagged: %+v", f)
		}
	}
}

func TestTimeInTestExemptsFakeClocks(t *testing.T) {
	diffs := []FileDiff{
		{
			Path: "internal/worker/synctest_test.go",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 3, Content: `import "testing/synctest"`},
				{Kind: DiffAdded, LineNum: 6, Content: `func TestBubble(t *testing.T) {`},
				{Kind: DiffAdded, LineNum: 7, Content: `	synctest.Test(t, func(t *testing.T) { time.Sleep(100 * time.Millisecond) })`},
				{Kind: DiffAdded, LineNum: 8, Content: `}`},
			},
		},
		{
			Path: "tests/test_frozen.py",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 1, Content: `from freezegun import freeze_time`},
				{Kind: DiffAdded, LineNum: 4, Content: `def test_clock():`},
				{Kind: DiffAdded, LineNum: 5, Content: `    now = datetime.now()`},
			},
		},
		{
			Path: "src/timer.spec.ts",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 2, Content: `vi.useFakeTimers();`},
				{Kind: DiffAdded, LineNum: 3, Content: `setTimeout(cb, 250);`},
			},
		},
		{
			Path: "tests/tokio_paused.rs",
			AddedLines: []DiffLine{
				{Kind: DiffAdded, LineNum: 1, Content: `#[tokio::test(start_paused = true)]`},
				{Kind: DiffAdded, LineNum: 2, Content: `async fn paused_sleep() { tokio::time::sleep(Duration::from_secs(5)).await; }`},
			},
		},
	}

	findings := evaluateTimeInTest(diffs)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings under fake clocks, got %+v", findings)
	}
}
