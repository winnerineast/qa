package service

import (
	"testing"

	"example.com/ledger"
)

func TestSettleBoundedDebit(t *testing.T) {
	l := ledger.New()
	bal, err := Settle(l, "ord-1", 50, 20)
	if err != nil || bal != 30 {
		t.Fatalf("Settle = (%d, %v), want (30, nil)", bal, err)
	}
}
