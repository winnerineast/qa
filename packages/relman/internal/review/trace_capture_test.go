package review

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestCaptureReplayTraceSanitizesSourceAndSecrets(t *testing.T) {
	now := time.Now().UTC()
	added := []DiffLine{{LineNum: 10, Content: `const apiKey = "super_secret_raw_token_12345"`}}
	pack := ChangeContextPack{
		Diffs: []FileDiff{{
			Path:       "internal/auth/secret_handler.go",
			AddedLines: added,
		}},
		RiskSurfaces: []RiskSurface{SurfaceAuth},
	}

	deslopFindings := []domain.ReviewFinding{{
		ID:       "D1",
		File:     "internal/auth/secret_handler.go",
		Summary:  "secret literal in code",
		Evidence: "super_secret_raw_token_12345",
	}}
	interrogateFindings := []domain.ReviewFinding{{ID: "I1", Proven: true}}
	matrix := domain.ReviewMatrix{
		ID:          "rev-123",
		GeneratedAt: now,
		Layers: []domain.ReviewLayerResult{
			{
				Layer:        domain.LayerDeslop,
				DurationMs:   14,
				Findings:     deslopFindings,
				DroppedCount: 1,
			},
			{
				Layer:      domain.LayerInterrogate,
				DurationMs: 220,
				Findings:   interrogateFindings,
			},
		},
	}

	trace := CaptureReplayTrace(matrix, pack)
	if trace.TraceID != "tr-rev-123" || trace.ChangedFiles != 1 || trace.DiffBytes <= 0 || trace.TotalMS != 234 {
		t.Fatalf("unexpected ReplayTrace metrics: %+v", trace)
	}
	if len(trace.LayerObs) != 2 || trace.LayerObs[0].Findings != 1 || trace.LayerObs[0].Dropped != 1 {
		t.Fatalf("unexpected LayerObs: %+v", trace.LayerObs)
	}

	raw, err := json.Marshal(trace)
	if err != nil {
		t.Fatalf("marshal trace: %v", err)
	}
	serialized := string(raw)
	for _, forbidden := range []string{"secret_handler.go", "super_secret_raw_token_12345", "apiKey", "secret literal"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("ReplayTrace leaked sensitive string %q in %s", forbidden, serialized)
		}
	}
}
