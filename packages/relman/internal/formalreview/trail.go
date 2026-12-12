package formalreview

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/store"
)

// Trail is the append-only decision trail. *store.SQLiteStore satisfies it,
// and so does TSVTrail.
type Trail interface {
	AppendDecision(ctx context.Context, row domain.DecisionRow) error
}

// Compile-time check that the SQLite store can serve as the trail.
var _ Trail = (*store.SQLiteStore)(nil)

// TSVTrail writes decision rows to a decisions.tsv file through the existing
// store.TSVWriter.
type TSVTrail struct {
	Writer *store.TSVWriter
}

// AppendDecision appends row to the TSV file.
func (t TSVTrail) AppendDecision(ctx context.Context, row domain.DecisionRow) error {
	_ = ctx
	if t.Writer == nil {
		return errors.New("tsv trail writer is nil")
	}
	return t.Writer.Append(row)
}

// trailRow maps an accepted decision onto the existing six-column trail
// without changing its format:
//   - phase carries "formal-review:<step>";
//   - why carries the reason;
//   - evidence carries the run, the packet hash, the session, and any selection;
//   - result carries the reviewer as declared and the self-declared marker.
func trailRow(rec DecisionRecord) domain.DecisionRow {
	evidence := fmt.Sprintf("run=%s packet_sha256=%s session=%s", rec.RunID, rec.PacketSHA256, rec.Session)
	if len(rec.Selected) > 0 {
		evidence += " selected=" + joinInts(rec.Selected)
	}
	result := fmt.Sprintf("reviewer=%s self_declared=yes", rec.Reviewer)
	if rec.OverrideMismatch {
		result += " override_mismatch=yes"
	}
	return domain.DecisionRow{
		Timestamp: rec.At.UTC(),
		Phase:     "formal-review:" + rec.Step,
		Decision:  rec.Decision,
		Why:       strings.TrimSpace(rec.Reason),
		Evidence:  evidence,
		Result:    result,
	}
}
