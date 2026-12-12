package review

import (
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// CaptureReplayTrace extracts a strictly sanitized, source-free ReplayTrace
// containing only counts, risk surface enums, durations, and byte sizes.
func CaptureReplayTrace(matrix domain.ReviewMatrix, pack ChangeContextPack) domain.ReplayTrace {
	diffBytes := 0
	for _, fd := range pack.Diffs {
		for _, ln := range fd.AddedLines {
			diffBytes += len(ln.Content)
		}
		for _, ln := range fd.RemovedLines {
			diffBytes += len(ln.Content)
		}
	}

	surfaces := make([]string, 0, len(pack.RiskSurfaces))
	for _, s := range pack.RiskSurfaces {
		surfaces = append(surfaces, string(s))
	}

	var totalMS int64
	obs := make([]domain.ReplayLayerObs, 0, len(matrix.Layers))
	for _, lr := range matrix.Layers {
		totalMS += lr.DurationMs
		layerObs := domain.ReplayLayerObs{
			Layer:      lr.Layer,
			Findings:   len(lr.Findings),
			Dropped:    lr.DroppedCount,
			DurationMs: lr.DurationMs,
		}
		if lr.Layer == domain.LayerInterrogate {
			layerObs.PromptBytes = diffBytes
		}
		obs = append(obs, layerObs)
	}

	traceID := "tr-" + strings.TrimSpace(matrix.ID)
	if traceID == "tr-" {
		traceID = "tr-review"
	}
	recorded := matrix.GeneratedAt
	if recorded.IsZero() {
		recorded = time.Now().UTC()
	}

	return domain.ReplayTrace{
		TraceID:      traceID,
		DiffBytes:    diffBytes,
		ChangedFiles: len(pack.Diffs),
		RiskSurfaces: surfaces,
		LayerObs:     obs,
		TotalMS:      totalMS,
		RecordedAt:   recorded.UTC(),
	}
}
