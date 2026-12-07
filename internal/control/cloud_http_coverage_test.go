package control

import (
	"context"
	"testing"

	"scanplatform/internal/httpcredit"
)

// A 200 response acknowledges a polling operation, not a grant. Receipts are
// high-water marks, whereas the lease ledger contains cumulative allocations.
func TestPostgresHTTPPermitCoverageAccounting(t *testing.T) {
	f := newCreditFixture(t, 2)
	f.own(ownershipReq(0, "accounting-owner"))
	first := creditReq(0, 1, httpcredit.Request{Count: 4})
	code, grant := f.call(first)
	if code != 200 || !grant.Granted || grant.Credit == nil {
		t.Fatal(code, grant)
	}
	for seq := int64(1); seq <= 20; seq++ {
		req := creditReq(1, seq, httpcredit.Request{Count: 1})
		req.OwnershipVersion = 0 // Legacy admission must also obtain ownership.
		code, pending := f.call(req)
		if code != 200 || pending.Granted || pending.RetryAfterMS < 1 || pending.Credit != nil {
			t.Fatalf("poll created credit: %d %+v", code, pending)
		}
	}
	var receipts, leases, credits int
	if err := f.s.db.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM http_permit_receipts),(SELECT count(*) FROM http_credit_leases),(SELECT sum(grant_count) FROM http_credit_leases)`).Scan(&receipts, &leases, &credits); err != nil || receipts != 1 || leases != 1 || credits != 4 {
		t.Fatal("polls changed grant accounting", receipts, leases, credits, err)
	}
	f.exec(`UPDATE tasks SET attempt_no=2 WHERE id='1'`)
	if code, _ := f.call(creditReq(1, 21, httpcredit.Request{Count: 1})); code != 409 {
		t.Fatal("stale attempt was not fenced", code)
	}
	// Another grant on the same task replaces its receipt, not its old lease.
	if code, next := f.call(creditReq(0, 5, httpcredit.Request{Count: 2})); code != 200 || !next.Granted {
		t.Fatal(code, next)
	}
	if err := f.s.db.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM http_permit_receipts),(SELECT count(*) FROM http_credit_leases),(SELECT sum(grant_count) FROM http_credit_leases)`).Scan(&receipts, &leases, &credits); err != nil || receipts != 1 || leases != 2 || credits != 6 {
		t.Fatal("receipt was treated as cumulative accounting", receipts, leases, credits, err)
	}
	t.Log("pending_200=20 grants=2 receipt_rows=1 ledger_credits=6 stale_409=1")
}
