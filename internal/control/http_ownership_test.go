package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
)

func ownershipReq(i int, epoch string) httpcredit.OwnershipRequest {
	return httpcredit.OwnershipRequest{WorkerID: strconv.Itoa(i), SessionID: "session", AttemptNo: 1, IP: "127.0.0.2", Host: "credit.test", Port: 80, Nonce: "process-" + strconv.Itoa(i), ID: epoch}
}

func (f *creditFixture) ownership(req httpcredit.OwnershipRequest) (int, httpcredit.OwnershipResponse) {
	f.t.Helper()
	raw, _ := json.Marshal(req)
	r := httptest.NewRequest("POST", "/api/tasks/"+req.WorkerID+"/http-ownership", bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer credit-token-"+req.WorkerID)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	var out httpcredit.OwnershipResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		f.t.Fatal(err, w.Body.String())
	}
	return w.Code, out
}

func (f *creditFixture) own(req httpcredit.OwnershipRequest) {
	f.t.Helper()
	if code, out := f.ownership(req); code != 200 || !out.Granted || out.ID != req.ID {
		f.t.Fatalf("ownership acquire: code=%d response=%+v", code, out)
	}
}

func (f *creditFixture) blocked(req httpcredit.OwnershipRequest) {
	f.t.Helper()
	if code, out := f.ownership(req); code != 200 || out.Granted || out.RetryMS < 1 {
		f.t.Fatalf("ownership must stay blocked: code=%d response=%+v", code, out)
	}
}

func (f *creditFixture) closeOwner(req httpcredit.OwnershipRequest) {
	f.t.Helper()
	req.Release, req.Quiescent = true, true
	if code, out := f.ownership(req); code != 200 || !out.Released {
		f.t.Fatalf("quiescent release: code=%d response=%+v", code, out)
	}
}

func TestPostgresHTTPInflightSurvivesRateExpiryAndStopStates(t *testing.T) {
	for _, state := range []string{"active", "suspect", "revoking"} {
		t.Run(state, func(t *testing.T) {
			f := newCreditFixture(t, 2)
			f.exec(`UPDATE workers SET spec='{"http_ownership_version":1}'`)
			a, b := ownershipReq(0, "owner-a"), ownershipReq(1, "owner-b")
			f.own(a)
			rate := creditReq(0, 1, httpcredit.Request{Count: 1})
			rate.OwnershipVersion = 1
			code, credit := f.call(rate)
			if code != 200 || !credit.Granted || credit.Credit.Count != 1 {
				t.Fatal(code, credit)
			}
			// The old counterexample handed B the IP after this short window.
			time.Sleep(time.Until(credit.Credit.Until.Add(150 * time.Millisecond)))
			f.exec(`UPDATE http_credit_leases SET valid_until=now()-interval '1 second'`)
			f.exec(`UPDATE target_quotas SET state=$1,valid_until=now()-interval '1 second' WHERE dimension='http_inflight'`, state)
			tx, err := f.s.db.Begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err = expireQuotas(context.Background(), tx); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.blocked(b)
			if err = f.s.ConfirmWorkerStopped(context.Background(), "0", "another-session", "unrelated stop"); err != nil {
				t.Fatal(err)
			}
			f.blocked(b)
			// Task completion is not a certificate that a resident helper stopped.
			tx, err = f.s.db.Begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err = finishTaskQuota(context.Background(), tx, "0", 1, "0", "session", true, "task IPC complete"); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.blocked(b)
			if err = f.s.ConfirmWorkerStopped(context.Background(), "0", "session", "fixture process killed and waited"); err != nil {
				t.Fatal(err)
			}
			f.own(b)
		})
	}
}

func TestPostgresHTTPInflightFIFOAndCancelledAcquireTombstone(t *testing.T) {
	f := newCreditFixture(t, 3)
	a, b, c := ownershipReq(0, "a"), ownershipReq(1, "b"), ownershipReq(2, "c")
	f.own(a)
	f.blocked(b)
	f.blocked(c)
	f.closeOwner(a)
	f.blocked(c) // The first waiting execution gets the handoff.
	f.own(b)
	f.blocked(c)
	f.closeOwner(b)
	f.own(c)
	f.closeOwner(c)
	// Closing an unacknowledged candidate is linearized with acquire. A delayed
	// POST cannot create an executable epoch after cancellation was confirmed.
	a.ID = "cancelled-before-acquire"
	f.closeOwner(a)
	if code, out := f.ownership(a); code < 400 || out.Granted {
		t.Fatal("cancelled acquire was resurrected", code, out)
	}
	a.ID = "fresh-after-cancel"
	f.own(a)
	late := a
	late.ID = "cancelled-before-acquire"
	if code, out := f.ownership(late); code != 409 || out.Granted {
		t.Fatal("closed candidate reused another live epoch", code, out)
	}
	f.closeOwner(a)
	// Cancelling a pending B request must not erase a newer B scheduling token.
	a.ID = "a-next"
	f.own(a)
	b.ID = "b-cancelled"
	f.blocked(b)
	f.closeOwner(b)
	b.ID = "b-fresh"
	f.blocked(b)
	stale := b
	stale.ID = "b-cancelled"
	f.closeOwner(stale)
	f.closeOwner(a)
	c.ID = "c-fresh"
	f.blocked(c)
	f.own(b)
}

func TestPostgresHTTPInflightFIFOThreeWaiters(t *testing.T) {
	f := newCreditFixture(t, 4)
	a, b, c, d := ownershipReq(0, "a"), ownershipReq(1, "b"), ownershipReq(2, "c"), ownershipReq(3, "d")
	f.own(a)
	f.blocked(b)
	f.blocked(c)
	f.blocked(d)
	f.closeOwner(a)
	f.blocked(d)
	f.blocked(c)
	f.own(b)
	f.closeOwner(b)
	f.blocked(d)
	f.own(c)
	f.closeOwner(c)
	f.own(d)
}

func TestPostgresHTTPInflightFIFORecordsHandoffGapArrivals(t *testing.T) {
	f := newCreditFixture(t, 4)
	a, b, c, d := ownershipReq(0, "a"), ownershipReq(1, "b"), ownershipReq(2, "c"), ownershipReq(3, "d")
	f.own(a)
	f.blocked(b)
	f.closeOwner(a)
	// B is first but has not retried. Later arrivals must queue even though
	// there is currently no occupied owner row.
	f.blocked(c)
	f.blocked(d)
	f.own(b)
	f.closeOwner(b)
	f.blocked(d)
	f.own(c)
	f.closeOwner(c)
	f.own(d)
}

func TestPostgresHTTPInflightLegacyAndExplicitEpochsCannotMix(t *testing.T) {
	f := newCreditFixture(t, 1)
	a := ownershipReq(0, "modern")
	a.Nonce = "fixture-process"
	f.own(a)
	legacy := creditReq(0, 1, httpcredit.Request{Count: 1})
	legacy.OwnershipVersion = 0
	if code, out := f.call(legacy); code != 200 || out.Granted {
		t.Fatal("opaque legacy helper reused a modern native epoch", code, out)
	}
	f.closeOwner(a)
	if code, out := f.call(legacy); code != 200 || !out.Granted {
		t.Fatal("legacy protocol no longer worked after safe release", code, out)
	}
	a.ID = "modern-next"
	f.blocked(a) // Exact same worker/session/nonce still cannot inherit opaque legacy execution.
	a.ID = "legacy-guessed"
	if code, _ := f.ownership(a); code != 400 {
		t.Fatal("client named a controller-reserved legacy epoch", code)
	}
}

func TestPostgresHTTPInflightStatusRequestsProofWithoutReclaim(t *testing.T) {
	f := newCreditFixture(t, 1)
	a := ownershipReq(0, "owner")
	f.own(a)
	for _, state := range []string{"active", "suspect", "revoking"} {
		f.exec(`UPDATE target_quotas SET state=$1 WHERE dimension='http_inflight'`, state)
		raw, _ := json.Marshal(httpcredit.OwnershipStatusRequest{WorkerID: a.WorkerID, SessionID: a.SessionID, Nonce: a.Nonce})
		r := httptest.NewRequest("POST", "/api/http-ownership/status", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer credit-token-0")
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		var out httpcredit.OwnershipStatus
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body.String(), err)
		}
		want := 0
		if state != "active" {
			want = 1
		}
		if len(out.Yield) != want || want == 1 && out.Yield[0] != a.ID {
			t.Fatal("drain request missing", state, out)
		}
		var same bool
		if err := f.s.db.QueryRow(context.Background(), `SELECT state=$1 AND released_at IS NULL FROM target_quotas WHERE dimension='http_inflight'`, state).Scan(&same); err != nil || !same {
			t.Fatal("read-only status reclaimed ownership without proof", state, same, err)
		}
	}
}

func TestPostgresHTTPInflightActualIPAndLateReleaseIsolation(t *testing.T) {
	f := newCreditFixture(t, 2)
	a, b := ownershipReq(0, "first"), ownershipReq(1, "other-agent")
	f.own(a)
	restarted := a
	restarted.ID, restarted.Nonce = "restart", "restarted-process"
	f.blocked(restarted)
	f.closeOwner(restarted)
	f.exec(`UPDATE tasks SET payload='{"endpoints":[{"ip":"127.0.0.2","url":"https://alias.test:8443/"}]}' WHERE id='1'`)
	b.IP, b.Host, b.Port = "::ffff:127.0.0.2", "alias.test", 8443
	f.blocked(b)
	bad := a
	bad.Nonce = "restarted-process"
	bad.Release, bad.Quiescent = true, true
	if code, _ := f.ownership(bad); code != 409 {
		t.Fatal("restart nonce released live owner", code)
	}
	bad = a
	bad.AttemptNo++
	bad.Release, bad.Quiescent = true, true
	if code, _ := f.ownership(bad); code != 409 {
		t.Fatal("wrong attempt released live owner", code)
	}
	f.closeOwner(a)
	f.own(b)
	f.closeOwner(b)
	old := a
	a.ID = "second"
	f.own(a)
	f.closeOwner(old) // Same quota key now has a new epoch; old completion is a no-op.
	b.ID = "other-agent-next"
	f.blocked(b)
	f.exec(`UPDATE tasks SET attempt_no=2 WHERE id='0'`)
	if code, _ := f.ownership(a); code != 409 {
		t.Fatal("expired attempt acquired", code)
	}
	f.closeOwner(a) // Old execution can still close its own old epoch safely.
	f.own(b)
}

func TestPostgresHTTPInflightLegacyCallerNeedsConfirmedStop(t *testing.T) {
	for _, withCredit := range []bool{false, true} {
		t.Run(strconv.FormatBool(withCredit), func(t *testing.T) {
			f := newCreditFixture(t, 2)
			req := creditReq(0, 1, httpcredit.Request{Count: 1})
			req.OwnershipVersion = 0
			if !withCredit {
				req.Credit = nil
			}
			code, out := f.call(req)
			if code != 200 || !out.Granted {
				t.Fatal(code, out)
			}
			until := out.ValidUntil
			if out.Credit != nil {
				until = out.Credit.Until
			}
			time.Sleep(time.Until(until.Add(150 * time.Millisecond)))
			b := ownershipReq(1, "upgraded-agent")
			f.blocked(b)
			if err := f.s.ConfirmWorkerStopped(context.Background(), "0", "session", "old Agent stopped before upgrade"); err != nil {
				t.Fatal(err)
			}
			f.own(b)
		})
	}
}

func TestPostgresHTTPInflightRatePrefetchDoesNotTransferExecution(t *testing.T) {
	f := newCreditFixture(t, 2)
	f.exec(`UPDATE workers SET spec='{"http_ownership_version":1}'`)
	a, b := ownershipReq(0, "a"), ownershipReq(1, "b")
	f.own(a)
	rate := creditReq(1, 1, httpcredit.Request{Count: 1})
	rate.OwnershipVersion = 1
	if code, out := f.call(rate); code != 200 || !out.Granted {
		t.Fatal("independent rate prefetch", code, out)
	}
	f.blocked(b)
	f.closeOwner(a)
	f.own(b)
}

func TestPostgresHTTPInflightUpgradePreservesUnknownLegacyHolders(t *testing.T) {
	f := newCreditFixture(t, 3)
	f.exec(`DELETE FROM http_inflight_upgrade; INSERT INTO http_endpoint_bindings(task_id,host,port,attempt_no,worker_id,session_id,connect_ip) VALUES('0','credit.test',80,1,'0','session','127.0.0.2'),('1','alias.test',8080,1,'1','session','127.0.0.2')`)
	f.exec(httpOwnershipSchema)
	f.exec(httpOwnershipSchema) // Idempotence must not duplicate or clear fences.
	c := ownershipReq(2, "post-upgrade")
	f.blocked(c)
	if err := f.s.ConfirmWorkerStopped(context.Background(), "0", "session", "first legacy holder exited"); err != nil {
		t.Fatal(err)
	}
	f.blocked(c)
	if err := f.s.ConfirmWorkerStopped(context.Background(), "1", "session", "second legacy holder exited"); err != nil {
		t.Fatal(err)
	}
	f.own(c)
	f.exec(httpOwnershipSchema)
	var active int
	if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM target_quotas WHERE dimension='http_inflight' AND state<>'released'`).Scan(&active); err != nil || active != 1 {
		t.Fatal("migration resurrected stopped holders", active, err)
	}
}

func TestHTTPInflightIdentityAndActualAddressGuard(t *testing.T) {
	for _, ip := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "169.254.169.254", "100.100.100.200", "fe80::1%lo", "not-an-ip"} {
		t.Run(ip, func(t *testing.T) {
			req := ownershipReq(0, "guard")
			req.IP = ip
			raw, _ := json.Marshal(req)
			w := httptest.NewRecorder()
			(&Server{}).httpOwnership(w, httptest.NewRequest("POST", "/", bytes.NewReader(raw)))
			if w.Code != 400 {
				t.Fatal("guard reached worker authentication/database", w.Code)
			}
		})
	}
}
