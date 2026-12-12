package ledger

import (
	"errors"
	"sync"
)

// Entry represents an immutable ledger line returned across the boundary.
type Entry struct {
	ID     string
	Amount int64
}

// Ledger encapsulates balance validation, deduplication, and thread-safe posting.
type Ledger struct {
	mu      sync.Mutex
	entries map[string]Entry
	balance int64
}

// New constructs a ready-to-use Ledger instance.
func New() *Ledger {
	return &Ledger{entries: make(map[string]Entry)}
}

// Post validates, deduplicates, and commits a monetary entry atomically.
func (l *Ledger) Post(id string, delta int64) (int64, error) {
	if id == "" {
		return 0, errors.New("entry id required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.entries[id]; ok {
		return l.balance, nil
	}
	next := l.balance + delta
	if next < 0 {
		return l.balance, errors.New("insufficient balance")
	}
	l.entries[id] = Entry{ID: id, Amount: delta}
	l.balance = next
	return l.balance, nil
}
