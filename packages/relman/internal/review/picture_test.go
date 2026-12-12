package review

import (
	"context"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestPictureRenderersAndMarkdownEmbedding(t *testing.T) {
	circle := RenderCirclePicture([]PictureStep{
		{Member: "kinds", File: "src/kinds.go", Line: 10, Uses: "Stream.New uses BACKLOG_MOST"},
		{Member: "socket", File: "src/net/socket.go", Line: 5, Uses: "Listen uses Stream"},
	}, "not drawn: 1 more module")
	wantCircle := strings.Join([]string{
		"┌─▶ kinds",
		"│     ┃ kinds.go:10      Stream.New uses BACKLOG_MOST",
		"│     ▼",
		"│   socket",
		"│     │ net/socket.go:5  Listen uses Stream",
		"└─────┘",
		"not drawn: 1 more module",
	}, "\n")
	if circle != wantCircle {
		t.Fatalf("unexpected circle diagram:\ngot:\n%s\nwant:\n%s", circle, wantCircle)
	}

	spreadSingle := RenderSpreadPicture("q::RunQueue", "items", []CountedLabel{{Count: 1, Label: "q::app"}}, []string{"kept: limit"})
	if !strings.Contains(spreadSingle, "items ◀━━━ 1  q::app") || !strings.Contains(spreadSingle, "kept: limit") {
		t.Fatalf("unexpected single spread diagram:\n%s", spreadSingle)
	}

	spreadMulti := RenderSpreadPicture("q::RunQueue", "items", []CountedLabel{
		{Count: 12, Label: "q::sched"},
		{Count: 3, Label: "q::app"},
	}, nil)
	if !strings.Contains(spreadMulti, "items ◀━┳━ 12  q::sched") || !strings.Contains(spreadMulti, "┗━  3  q::app") {
		t.Fatalf("unexpected multi spread diagram:\n%s", spreadMulti)
	}

	bar := RenderBarPicture([]BarRow{
		{Label: "holds", Length: 42},
	}, 15)
	if !strings.Contains(bar, "│") || !strings.Contains(bar, "⋯ 42") {
		t.Fatalf("expected threshold marker and overflow ellipsis in bar diagram:\n%s", bar)
	}

	calls := RenderClockCallsPicture("worker_test.go", []CountedLabel{
		{Count: 2, Label: "time.Sleep"},
		{Count: 1, Label: "time.Now"},
	})
	if !strings.Contains(calls, "┣━▶ 2  time.Sleep") || !strings.Contains(calls, "┗━▶ 1  time.Now") {
		t.Fatalf("unexpected clock calls diagram:\n%s", calls)
	}

	matrix := domain.ReviewMatrix{
		ID:             "REV-PIC",
		OverallVerdict: domain.LayerFail,
		SurvivingTotal: 1,
		Layers: []domain.ReviewLayerResult{
			{
				Layer:   domain.LayerStructuredAxis,
				Verdict: domain.LayerFail,
				Findings: []domain.ReviewFinding{
					{
						ID:       "SR-001",
						Layer:    domain.LayerStructuredAxis,
						Axis:     AxisStandards,
						Severity: "high",
						File:     "src/kinds.go",
						Line:     10,
						Summary:  "tangle across 2 modules",
						Picture:  circle,
					},
				},
			},
		},
	}
	md := FormatMatrixMarkdown(matrix)
	if !strings.Contains(md, "  ```text\n  ┌─▶ kinds") || !strings.Contains(md, "  └─────┘") {
		t.Fatalf("expected fenced text picture block in markdown:\n%s", md)
	}

	// Ensure end-to-end RunReview populates Picture on real-sleep findings.
	sleepDiff := strings.Join([]string{
		"diff --git a/worker_test.go b/worker_test.go",
		"--- /dev/null",
		"+++ b/worker_test.go",
		"@@ -0,0 +1,5 @@",
		"+package worker",
		"+import \"time\"",
		"+func TestWait(t *testing.T) {",
		"+\ttime.Sleep(20 * time.Millisecond)",
		"+}",
	}, "\n")
	res, err := RunReview(context.Background(), ReviewRequest{
		RawDiff: sleepDiff,
		Layers:  []domain.ReviewLayer{domain.LayerStructuredAxis},
	})
	if err != nil {
		t.Fatalf("RunReview sleepDiff: %v", err)
	}
	if len(res.Layers) == 0 || len(res.Layers[0].Findings) == 0 || res.Layers[0].Findings[0].Picture == "" {
		t.Fatalf("expected Picture populated on time-in-test finding, got %+v", res)
	}
}
