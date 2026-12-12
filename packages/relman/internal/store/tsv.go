package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// TSVWriter safely appends decision rows to an append-only TSV file.
type TSVWriter struct {
	mu   sync.Mutex
	path string
}

// NewTSVWriter returns a thread-safe append-only TSVWriter for path.
func NewTSVWriter(path string) *TSVWriter {
	return &TSVWriter{path: strings.TrimSpace(path)}
}

// Append writes a single DecisionRow to the TSV file, prepending domain.TSVHeader
// if the file does not yet exist or is zero bytes.
func (w *TSVWriter) Append(row domain.DecisionRow) (retErr error) {
	if w == nil || w.path == "" {
		return errors.New("tsv path is empty")
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if dir := filepath.Dir(w.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create tsv parent directory: %w", err)
		}
	}

	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open tsv file: %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("close tsv file: %w", cerr)
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat tsv file: %w", err)
	}

	var buf strings.Builder
	if info.Size() == 0 {
		buf.WriteString(domain.TSVHeader)
		buf.WriteByte('\n')
	}
	buf.WriteString(row.FormatTSV())
	buf.WriteByte('\n')

	if _, err := f.WriteString(buf.String()); err != nil {
		return fmt.Errorf("write tsv row: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync tsv file: %w", err)
	}
	return nil
}
