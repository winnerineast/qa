package service

import "example.com/ledger"

// Counter defines the narrow domain dependency needed by Settlement.
type Counter interface {
	Post(id string, delta int64) (int64, error)
}

// Settle applies a credit followed by a bounded debit through Counter.
func Settle(c Counter, creditID string, credit, debit int64) (int64, error) {
	if _, err := c.Post(creditID+":credit", credit); err != nil {
		return 0, err
	}
	return c.Post(creditID+":debit", -debit)
}

// Compile-time check confirming *ledger.Ledger satisfies Counter.
var _ Counter = (*ledger.Ledger)(nil)
