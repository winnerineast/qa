package ledger

import "testing"

func TestLedgerPostAndInsufficientBalance(t *testing.T) {
	l := New()
	bal, err := l.Post("tx-1", 100)
	if err != nil || bal != 100 {
		t.Fatalf("Post tx-1 = (%d, %v), want (100, nil)", bal, err)
	}
	if _, err := l.Post("tx-2", -200); err == nil {
		t.Fatal("expected insufficient balance error")
	}
}
