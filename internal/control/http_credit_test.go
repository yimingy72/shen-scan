package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type creditFixture struct {
	s *Server
	h http.Handler
	t *testing.T
}

func newCreditFixture(t *testing.T, n int) *creditFixture {
	t.Helper()
	s, h := newPolicyTestServer(t, "credit")
	s.allowLocal = true
	f := &creditFixture{s, h, t}
	f.exec(`UPDATE worker_pool SET enabled=true; INSERT INTO runs(id,name,targets,modes,status) VALUES('credit-run','credit','[]','{http}','running')`)
	for i := 0; i < n; i++ {
		id := strconv.Itoa(i)
		hash := sha256.Sum256([]byte("credit-token-" + id))
		f.exec(`INSERT INTO workers(id,instance_id,hostname,status,agent_version,session_id,token_hash) VALUES($1,$1,'fixture','running','test','session',$2)`, id, hash[:])
		f.exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,worker_id,session_id,lease_until,rate_until,derived_key,target_key) VALUES($1,'credit-run','http','{"endpoints":[{"ip":"127.0.0.2","url":"http://credit.test/"}]}','leased',1,$1,'session',now()+interval '1 minute',now()+interval '1 minute',$1,'127.0.0.2')`, id)
		f.exec(`INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until) VALUES($1,$1,1,$1,$1,'session','127.0.0.2','web_jobs',1,'active',now()+interval '1 minute')`, id)
	}
	// These tests allocate/settle rate credit without sending target traffic.
	// Execution ownership has its own real-socket regressions and state machine.
	f.exec(`UPDATE workers SET spec='{"http_ownership_version":1}'`)
	return f
}
func (f *creditFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.s.db.Exec(context.Background(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}
func creditReq(i int, seq int64, c httpcredit.Request) httpPermitRequest {
	if c.IssuerNonce == "" {
		c.IssuerNonce = "fixture-process"
	}
	return httpPermitRequest{OwnershipVersion: 1, WorkerID: strconv.Itoa(i), SessionID: "session", AttemptNo: 1, RequestID: strconv.FormatInt(seq, 10), ConnectIP: "127.0.0.2", Host: "credit.test", Port: 80, Credit: &c}
}
func (f *creditFixture) call(req httpPermitRequest) (int, httpPermitResponse) {
	raw, _ := json.Marshal(req)
	r := httptest.NewRequest("POST", "http://control.test/api/tasks/"+req.WorkerID+"/http-permit", bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer credit-token-"+req.WorkerID)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	var out httpPermitResponse
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code >= 500 {
		f.t.Errorf("credit API %d: %s", w.Code, w.Body.String())
	}
	return w.Code, out
}

func TestPostgresHTTPCreditConcurrentAgentsAndLostAck(t *testing.T) {
	f := newCreditFixture(t, 16)
	var mu sync.Mutex
	var grants []httpcredit.Lease
	var winner int
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, out := f.call(creditReq(i, 1, httpcredit.Request{Count: 128}))
			if code != 200 {
				t.Errorf("agent %d code %d", i, code)
				return
			}
			if out.Granted {
				mu.Lock()
				grants = append(grants, *out.Credit)
				winner = i
				mu.Unlock()
			} else if out.RetryAfterMS <= 0 {
				t.Error("missing contention backoff")
			}
		}(i)
	}
	wg.Wait()
	if len(grants) != 1 || grants[0].Count != 128 {
		t.Fatal("same IP credit ownership", grants)
	}
	lease := grants[0]
	restarted := creditReq(winner, 1, httpcredit.Request{Count: 128, IssuerNonce: "new-process"})
	if code, _ := f.call(restarted); code != 409 {
		t.Fatal("restarted process replayed old local credit", code)
	}
	code, replay := f.call(creditReq(winner, 1, httpcredit.Request{Count: 128}))
	if code != 200 || replay.Credit == nil || replay.Credit.ID != lease.ID || replay.Credit.SeqEnd != 128 {
		t.Fatal("lost-ack replay changed reservation", code, replay)
	}
	if code, _ = f.call(creditReq(winner, 2, httpcredit.Request{Count: 128})); code != 409 {
		t.Fatal("sequence overlap accepted", code)
	}
	var rows int
	if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM http_credit_leases`).Scan(&rows); err != nil || rows != 1 {
		t.Fatal(rows, err)
	}
	// Worst-case use: each eleventh admission must still be outside any rolling
	// second, even if first/last slots use opposite edges of their windows.
	for i := 0; i < lease.Count-10; i++ {
		latest := lease.Start.Add(time.Duration(i)*httpcredit.Interval + httpcredit.Window)
		earliest := lease.Start.Add(time.Duration(i+10) * httpcredit.Interval)
		if earliest.Sub(latest) < time.Second {
			t.Fatal("IP overspeed window", i)
		}
	}
	t.Logf("agents=16 credits=%d write_transactions_per_grant=1 bounded_window=%s ttl<=%s", lease.Count, httpcredit.Window, httpcredit.TTL)
}

func TestPostgresSessionCreditSettlementAfterAnchorCompletion(t *testing.T) {
	f := newCreditFixture(t, 1)
	req := creditReq(0, 1, httpcredit.Request{Count: 128, SessionPool: true})
	code, out := f.call(req)
	if code != 200 || out.Credit == nil || !out.Credit.SessionPool {
		t.Fatal(code, out)
	}
	f.exec(`UPDATE tasks SET state='completed',lease_until=NULL,rate_until=NULL;UPDATE target_quotas SET state='released',released_at=now(),stop_evidence='fixture confirmed complete'`)
	close := creditReq(0, 1, httpcredit.Request{SessionPool: true, LeaseID: out.Credit.ID, Consumed: 4})
	if code, out = f.call(close); code != 200 || !out.Settled {
		t.Fatal("shared rate usage could not settle after anchor completion", code, out)
	}
	if code, _ = f.call(req); code != 409 {
		t.Fatal("completed anchor acquired new credit", code)
	}
	var state string
	if err := f.s.db.QueryRow(context.Background(), `SELECT state FROM target_quotas`).Scan(&state); err != nil || state != "released" {
		t.Fatal("settlement changed quota state", state, err)
	}
	f.exec(`UPDATE tasks SET attempt_no=2`)
	if code, _ = f.call(close); code != 409 {
		t.Fatal("late shared settlement crossed attempt fence", code)
	}
}

func TestPostgresLegacyPermitCreditContentionRetryBound(t *testing.T) {
	f := newCreditFixture(t, 2)
	if code, out := f.call(creditReq(0, 1, httpcredit.Request{Count: 128})); code != 200 || !out.Granted {
		t.Fatal(code, out)
	}
	req := creditReq(1, 1, httpcredit.Request{})
	req.Credit = nil
	code, out := f.call(req)
	if code != 200 || out.Granted || out.RetryAfterMS < 1 || out.RetryAfterMS > 5000 {
		t.Fatal("credit contention broke the legacy Agent retry contract", code, out)
	}
}

func TestPostgresPassiveRatePoolPreservesClaimReservation(t *testing.T) {
	f := newCreditFixture(t, 1)
	progress := webevidence.EntryProgress{Segment: 1, ReservedSegment: 1, ReservedRequests: 3, SegmentRequestLimit: 3, MaxRequests: 8, MaxSegments: 4, Deadline: time.Now().Add(time.Minute)}
	payload, _ := json.Marshal(map[string]any{"endpoints": []map[string]any{{"ip": "127.0.0.2", "url": "http://credit.test/"}}, "web_execution_profile": webevidence.FullProfile, "web_scan_options": webevidence.WebScanOptions{Passive: true}, "http_progress": progress})
	f.exec(`UPDATE tasks SET payload=$1 WHERE id='0'`, payload)
	req := creditReq(0, 1, httpcredit.Request{Count: 4, SessionPool: true})
	req.Segment = 1
	code, out := f.call(req)
	if code != 200 || out.Credit == nil || out.Credit.Count != 4 {
		t.Fatal(code, out)
	}
	close := creditReq(0, 1, httpcredit.Request{LeaseID: out.Credit.ID, Consumed: 2, SessionPool: true})
	close.Segment = 1
	if code, out = f.call(close); code != 200 || !out.Settled {
		t.Fatal(code, out)
	}
	var used, reserved int
	if err := f.s.db.QueryRow(context.Background(), `SELECT (payload->'http_progress'->>'requests_used')::int,(payload->'http_progress'->>'reserved_requests')::int FROM tasks WHERE id='0'`).Scan(&used, &reserved); err != nil || used != 0 || reserved != 3 {
		t.Fatal("rate settlement changed the task request reservation", used, reserved, err)
	}
	tx, err := f.s.db.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	next := progress
	next.RequestsUsed = 2
	next.SegmentRequestsUsed = 2
	if err = acceptHTTPProgress(context.Background(), tx, "0", 1, payload, []Observation{{HTTPProgress: &next}}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = f.s.db.QueryRow(context.Background(), `SELECT (payload->'http_progress'->>'requests_used')::int,(payload->'http_progress'->>'segment_requests_used')::int FROM tasks WHERE id='0'`).Scan(&used, &reserved); err != nil || used != 2 || reserved != 2 {
		t.Fatal("authenticated checkpoint lost consumed request counts", used, reserved, err)
	}
}

func TestPostgresHTTPCreditDisconnectAfterCommit(t *testing.T) {
	f := newCreditFixture(t, 1)
	var drop atomic.Bool
	drop.Store(true)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if drop.Swap(false) {
			recorded := httptest.NewRecorder()
			f.h.ServeHTTP(recorded, r)
			if recorded.Code != 200 {
				t.Errorf("commit before disconnect: %d %s", recorded.Code, recorded.Body.String())
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		f.h.ServeHTTP(w, r)
	}))
	defer s.Close()
	req := creditReq(0, 1, httpcredit.Request{Count: 128})
	raw, _ := json.Marshal(req)
	send := func() (*http.Response, error) {
		r, _ := http.NewRequest("POST", s.URL+"/api/tasks/0/http-permit", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer credit-token-0")
		return s.Client().Do(r)
	}
	if response, err := send(); err == nil {
		response.Body.Close()
		t.Fatal("lost acknowledgement was delivered")
	}
	response, err := send()
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var out httpPermitResponse
	if err = json.NewDecoder(response.Body).Decode(&out); err != nil || response.StatusCode != 200 || out.Credit == nil || out.Credit.SeqEnd != 128 {
		t.Fatal("retry after network loss", out, err)
	}
	var count int
	if err = f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM http_credit_leases`).Scan(&count); err != nil || count != 1 {
		t.Fatal("disconnect duplicated a grant", count, err)
	}
}

func TestPostgresHTTPCreditClusterLanes(t *testing.T) {
	f := newCreditFixture(t, 32)
	granted := 0
	for i := 0; i < 32; i++ {
		ip := fmt.Sprintf("127.0.1.%d", i+1)
		f.exec(`UPDATE tasks SET payload=jsonb_set(payload,'{endpoints,0,ip}',to_jsonb($2::text)) WHERE id=$1`, strconv.Itoa(i), ip)
		req := creditReq(i, 1, httpcredit.Request{Count: 128})
		req.ConnectIP = ip
		code, out := f.call(req)
		if code != 200 {
			t.Fatal(code, out)
		}
		if out.Granted {
			granted++
		}
	}
	if granted != httpcredit.ClusterLanes {
		t.Fatal("cluster lane allowance", granted)
	}
}

func TestPostgresCreditLanesDoNotBlockIndependentReservations(t *testing.T) {
	for _, all := range []bool{false, true} {
		t.Run(fmt.Sprint("all_busy_", all), func(t *testing.T) {
			f := newCreditFixture(t, 1)
			ctx := context.Background()
			tx, err := f.s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, `SELECT next_at FROM http_cluster_budget WHERE singleton FOR SHARE`); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SELECT lane FROM http_credit_lanes WHERE lane=0 OR $1 FOR UPDATE`, all); err != nil {
				t.Fatal(err)
			}
			type reply struct {
				code int
				out  httpPermitResponse
			}
			done := make(chan reply, 1)
			go func() { code, out := f.call(creditReq(0, 1, httpcredit.Request{Count: 8})); done <- reply{code, out} }()
			select {
			case r := <-done:
				if r.code != 200 || r.out.Granted == all || all && r.out.RetryAfterMS != 10 {
					t.Fatalf("code=%d response=%+v", r.code, r.out)
				}
			case <-time.After(time.Second):
				t.Fatal("independent credit blocked on the global barrier or a busy lane")
			}
		})
	}
}

func TestPostgresHTTPCreditSettlementFencesAndStop(t *testing.T) {
	f := newCreditFixture(t, 2)
	payload, _ := json.Marshal(map[string]any{"endpoints": []map[string]any{{"ip": "127.0.0.2", "url": "http://credit.test/"}}, "web_execution_profile": webevidence.FullProfile, "http_progress": webevidence.EntryProgress{MaxRequests: 256, MaxSegments: 4, Segment: 1, ReservedSegment: 1, SegmentRequestLimit: 128, Deadline: time.Now().Add(time.Minute)}})
	f.exec(`UPDATE tasks SET payload=$1 WHERE id='0'`, payload)
	req := creditReq(0, 1, httpcredit.Request{Count: 128})
	req.Segment = 1
	code, out := f.call(req)
	if code != 200 || !out.Granted {
		t.Fatal(code, out)
	}
	var next time.Time
	_ = f.s.db.QueryRow(context.Background(), `SELECT next_at FROM http_ip_budgets`).Scan(&next)
	close := req
	close.Credit = &httpcredit.Request{IssuerNonce: "fixture-process", LeaseID: out.Credit.ID, Consumed: 3}
	for i := 0; i < 2; i++ {
		if code, out = f.call(close); code != 200 || !out.Settled {
			t.Fatal("idempotent settlement", code, out)
		}
	}
	var used int
	_ = f.s.db.QueryRow(context.Background(), `SELECT (payload->'http_progress'->>'requests_used')::int FROM tasks WHERE id='0'`).Scan(&used)
	if used != 3 {
		t.Fatal("unused credit not refunded exactly once", used)
	}
	var after time.Time
	_ = f.s.db.QueryRow(context.Background(), `SELECT next_at FROM http_ip_budgets`).Scan(&after)
	if !after.Equal(next) {
		t.Fatal("settlement recycled a rate reservation")
	}
	close.Credit.Consumed = 2
	if code, _ = f.call(close); code != 409 {
		t.Fatal("changed settlement accepted", code)
	}
	if code, contender := f.call(creditReq(1, 1, httpcredit.Request{Count: 128})); code != 200 || contender.Granted {
		t.Fatal("unused credit let another Agent overspeed", code, contender)
	}
	for _, state := range []string{"suspect", "revoking"} {
		f.exec(`UPDATE target_quotas SET state=$1 WHERE task_id='0'`, state)
		if code, _ = f.call(req); code != 409 {
			t.Fatal("frozen quota replay", state, code)
		}
	}
	if err := f.s.ConfirmWorkerStopped(context.Background(), "0", "session", "fixture process exit"); err != nil {
		t.Fatal(err)
	}
	if code, _ = f.call(close); code != 409 {
		t.Fatal("stopped session settlement", code)
	}
	var held int
	_ = f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM target_quotas WHERE state<>'released'`).Scan(&held)
	if held != 1 {
		t.Fatal("stop released another worker allocation", held)
	}
	// A new attempt and worker session cannot inherit a prior receipt or refund.
	f.exec(`UPDATE workers SET session_id='new-session' WHERE id='0';UPDATE tasks SET attempt_no=2,session_id='new-session',lease_until=now()+interval '1 minute',rate_until=now()+interval '1 minute' WHERE id='0'`)
	if code, _ = f.call(close); code != 401 && code != 409 {
		t.Fatal("late old-attempt write", code)
	}
}

func TestPostgresHTTPCreditExpiryAndAuthorizationLimit(t *testing.T) {
	f := newCreditFixture(t, 1)
	f.exec(`UPDATE tasks SET rate_until=clock_timestamp()+interval '350 milliseconds'`)
	code, out := f.call(creditReq(0, 1, httpcredit.Request{Count: 128}))
	if code != 200 || !out.Granted || out.Credit.Count > 3 {
		t.Fatal("authorization clamp", code, out)
	}
	var rate time.Time
	_ = f.s.db.QueryRow(context.Background(), `SELECT rate_until FROM tasks`).Scan(&rate)
	if out.Credit.Until.After(rate) {
		t.Fatal("credit outlived authorization")
	}
	f.exec(`UPDATE http_credit_leases SET valid_until=clock_timestamp()-interval '1 second'`)
	if code, _ = f.call(creditReq(0, 1, httpcredit.Request{IssuerNonce: "fixture-process", LeaseID: out.Credit.ID, Consumed: 0})); code != 409 {
		t.Fatal("expired refund accepted", code)
	}
	var consumed *int
	_ = f.s.db.QueryRow(context.Background(), `SELECT consumed FROM http_credit_leases`).Scan(&consumed)
	if consumed != nil {
		t.Fatal("late write changed expired lease")
	}
}

func TestPostgresHTTPCreditMicroWriteTransactions(t *testing.T) {
	f := newCreditFixture(t, 1)
	f.exec(`CREATE TABLE credit_micro_transactions(id bigint PRIMARY KEY);
 CREATE FUNCTION credit_micro_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_TABLE_NAME='http_ip_budgets' THEN
  IF TG_OP='UPDATE' THEN
   IF NEW.next_at<OLD.next_at THEN RETURN NEW; END IF;
  END IF;
 END IF;
 INSERT INTO credit_micro_transactions VALUES(txid_current()) ON CONFLICT DO NOTHING;
 RETURN NEW; END $$;
 CREATE TRIGGER credit_micro_ip AFTER INSERT OR UPDATE ON http_ip_budgets FOR EACH ROW EXECUTE FUNCTION credit_micro_audit();
 CREATE TRIGGER credit_micro_close AFTER UPDATE OF consumed ON http_credit_leases FOR EACH ROW EXECUTE FUNCTION credit_micro_audit();`)
	// Compare the same 128 logical grants. Clearing the pacing timestamps is
	// exclusively a DB-cost microbenchmark; this is not an end-to-end speed claim.
	ctx := context.WithValue(context.Background(), workerTokenKey{}, sha256.Sum256([]byte("credit-token-0")))
	var elapsed [2]time.Duration
	var transactions [2]int
	for mode := 0; mode < 2; mode++ {
		f.exec(`DELETE FROM http_permit_receipts;DELETE FROM http_credit_leases;UPDATE http_ip_budgets SET next_at='epoch';UPDATE http_cluster_budget SET next_at='epoch';UPDATE http_credit_lanes SET next_at='epoch'`)
		f.exec(`TRUNCATE credit_micro_transactions`)
		start := time.Now()
		if mode == 0 {
			for i := 1; i <= 128; i++ {
				req := creditReq(0, int64(i), httpcredit.Request{})
				req.Credit = nil
				out, code, err := f.s.admitHTTP(ctx, "0", req, int64(i))
				transactions[mode]++
				if err != nil || code != 200 || !out.Granted {
					t.Fatal(out, code, err)
				}
				f.exec(`UPDATE http_ip_budgets SET next_at='epoch';UPDATE http_cluster_budget SET next_at='epoch'`)
			}
		} else {
			req := creditReq(0, 1, httpcredit.Request{Count: 128})
			out, code, err := f.s.admitHTTPCredit(ctx, "0", req, 1)
			transactions[mode]++
			if err != nil || code != 200 || !out.Granted {
				t.Fatal(out, code, err)
			}
			req.Credit = &httpcredit.Request{IssuerNonce: "fixture-process", LeaseID: out.Credit.ID, Consumed: 128}
			_, code, err = f.s.admitHTTPCredit(ctx, "0", req, 1)
			transactions[mode]++
			if err != nil || code != 200 {
				t.Fatal(code, err)
			}
		}
		elapsed[mode] = time.Since(start)
		var observed int
		if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM credit_micro_transactions`).Scan(&observed); err != nil || observed != transactions[mode] {
			t.Fatal("PG transaction IDs disagree with admission count", observed, transactions[mode], err)
		}
	}
	ratio := float64(transactions[0]) / float64(transactions[1])
	if ratio < 50 {
		t.Fatal("transaction reduction", ratio)
	}
	t.Logf("logical_grants=128 legacy_write_tx=%d credit_write_tx=%d reduction=%.1fx legacy_elapsed=%s credit_elapsed=%s (pacing reset writes excluded from tx count; included in elapsed)", transactions[0], transactions[1], ratio, elapsed[0], elapsed[1])
}

func TestHTTPCreditSlotRateEnvelope(t *testing.T) {
	// A deterministic hostile timing model chooses early/late slot edges across
	// repeated leases, including abandonment and stop before a new owner starts.
	var starts []time.Duration
	base := time.Duration(0)
	for agent := 0; agent < 32; agent++ {
		for i := 0; i < 128; i++ {
			at := base + time.Duration(i)*httpcredit.Interval
			if (i+agent)%2 == 0 {
				at += httpcredit.Window - time.Nanosecond
			}
			starts = append(starts, at)
		}
		base += 127*httpcredit.Interval + httpcredit.Window + httpcredit.Interval
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	for i := 10; i < len(starts); i++ {
		if starts[i]-starts[i-10] < time.Second {
			t.Fatal(fmt.Sprintf("11 admissions in one second at %d", i))
		}
	}
}

func TestPostgresHTTPClockSampleAndLead(t *testing.T) {
	f := newCreditFixture(t, 1)
	call := func(path, token string, body []byte) (*httptest.ResponseRecorder, []byte) {
		r := httptest.NewRequest("POST", "http://control.test"+path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w, w.Body.Bytes()
	}
	clockBody := []byte(`{"worker_id":"0","session_id":"session"}`)
	w, raw := call("/api/http-clock", "credit-token-0", clockBody)
	var clock httpcredit.Clock
	if w.Code != 200 || json.Unmarshal(raw, &clock) != nil || clock.Version != httpcredit.ClockVersion || clock.Domain == "" || clock.Server.IsZero() || clock.Domain != f.s.clockDomain {
		t.Fatalf("clock sample: status=%d body=%s", w.Code, raw)
	}
	if w, _ = call("/api/http-clock", "credit-token-0", []byte(`{"worker_id":"0","session_id":"wrong"}`)); w.Code != 401 {
		t.Fatal("clock sample did not authenticate the worker session", w.Code)
	}
	req := creditReq(0, 1, httpcredit.Request{Count: 8})
	rawPermit, _ := json.Marshal(req)
	w, raw = call("/api/tasks/0/http-permit?clock_version=1&lead_ms=250&arrival_version=1", "credit-token-0", rawPermit)
	var out httpPermitResponse
	if w.Code != 200 || json.Unmarshal(raw, &out) != nil || !out.Granted || out.Credit == nil {
		t.Fatalf("lead permit: status=%d body=%s", w.Code, raw)
	}
	if out.Credit.ClockDomain != clock.Domain {
		t.Fatal("permit changed the advertised clock domain", out.Credit.ClockDomain, clock.Domain)
	}
	if out.ServerArrival.IsZero() || out.ServerCompleted.IsZero() || out.ServerArrival.After(out.ServerTime) || out.ServerCompleted.Before(out.ServerTime) {
		t.Fatalf("arrival/completion stamps are missing or out of order: arrival=%s grant=%s completed=%s", out.ServerArrival, out.ServerTime, out.ServerCompleted)
	}
	if lead := out.Credit.Start.Sub(out.ServerTime); lead < 250*time.Millisecond || lead > httpcredit.ClockMaxLead {
		t.Fatal("permit did not apply the bounded future lead", lead)
	}
	// Legacy Agents do not negotiate the extra stamps and must see the old
	// response shape (zero fields) with no extra query.
	w, raw = call("/api/tasks/0/http-permit?clock_version=1&lead_ms=250", "credit-token-0", rawPermit)
	if w.Code != 200 || json.Unmarshal(raw, &out) != nil || !out.ServerArrival.IsZero() || !out.ServerCompleted.IsZero() {
		t.Fatalf("legacy permit saw arrival fields: status=%d body=%s", w.Code, raw)
	}
	for _, query := range []string{"?clock_version=2&lead_ms=1", "?clock_version=1&lead_ms=1001", "?lead_ms=1", "?clock_version=1&lead_ms=1&arrival_version=2"} {
		if w, _ = call("/api/tasks/0/http-permit"+query, "credit-token-0", rawPermit); w.Code != 400 {
			t.Fatal("invalid clock query accepted", query, w.Code)
		}
	}
}
