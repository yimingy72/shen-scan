package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/control"
	"scanplatform/internal/httpcredit"
)

// Real Agent transport + real Control + real PostgreSQL + actual loopback
// arrivals across 128 short-lived HTTP tasks. Claim/completion writes are held
// constant and excluded from the http_permit transaction audit.
func TestPostgresSessionCreditHTTPArrivals(t *testing.T) {
	runSessionCreditHTTPArrivals(t, false)
}

// Deliberately miss an unissued slot after a completed response. This checks
// the additional lease/transaction path without changing any admission window.
func TestPostgresSessionCreditHTTPArrivalsWithExpiredSlot(t *testing.T) {
	runSessionCreditHTTPArrivals(t, true)
}

func runSessionCreditHTTPArrivals(t *testing.T, expireSlot bool) {
	t.Helper()
	dsn := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "agent_credit_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err = admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	t.Setenv("SCAN_ALLOW_PRIVATE_TARGETS", "true")
	t.Setenv("SCAN_ADMIN_USERNAME", "admin")
	t.Setenv("SCAN_ADMIN_PASSWORD", "agent-fixture-admin-pass-123")
	controller, err := control.New(ctx, u.String(), "fixture-join")
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE worker_pool SET enabled=true;INSERT INTO runs(id,name,targets,modes,status) VALUES('pool-run','loopback credit','[]','{http}','running');
 CREATE TABLE permit_write_transactions(id bigint PRIMARY KEY);
 CREATE FUNCTION audit_permit_transaction() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO permit_write_transactions VALUES(txid_current()) ON CONFLICT DO NOTHING;RETURN NEW;END $$;
 CREATE TRIGGER audit_permit AFTER INSERT OR UPDATE ON http_credit_leases FOR EACH ROW EXECUTE FUNCTION audit_permit_transaction();
 CREATE TABLE inflight_write_transactions(id bigint PRIMARY KEY);
 CREATE FUNCTION audit_inflight_transaction() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO inflight_write_transactions VALUES(txid_current()) ON CONFLICT DO NOTHING;RETURN NEW;END $$;
 CREATE TRIGGER audit_inflight AFTER INSERT OR UPDATE ON target_quotas FOR EACH ROW WHEN(NEW.dimension='http_inflight') EXECUTE FUNCTION audit_inflight_transaction();`)
	hash := sha256.Sum256([]byte("fixture-pool-token"))
	exec(`INSERT INTO workers(id,instance_id,hostname,status,agent_version,session_id,token_hash,spec) VALUES('pool-worker','pool-worker','fixture','running','test','pool-session',$1,'{"http_ownership_version":1}')`, hash[:])
	var callbacks atomic.Int32
	handler := controller.Handler()
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/http-permit") {
			callbacks.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	defer central.Close()
	var mu sync.Mutex
	var arrivals []time.Time
	var active, peak atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		w.WriteHeader(204)
	}))
	defer target.Close()
	port := target.Listener.Addr().(*net.TCPAddr).Port
	a, err := New(Config{ControlURL: central.URL, JoinToken: "fixture-join", InstanceID: "pool-worker", Hostname: "fixture", SessionID: "pool-session", AllowPrivateTargets: true})
	if err != nil {
		t.Fatal(err)
	}
	a.workerID = "pool-worker"
	a.client.workerToken = "fixture-pool-token"
	transport := &http.Transport{DialContext: a.safeDialer("127.0.0.1"), DisableKeepAlives: true}
	client := &http.Client{Transport: budgetHTTPTransport{transport: transport, timeout: time.Second}}
	defer transport.CloseIdleConnections()
	// Retain the actual allocator records before exhausted leases leave the
	// pool. next-consumed counts skipped, never-issued slots, not unused tails.
	observed := make(map[string]*localHTTPCredit)
	started := time.Now()
	for i := 0; i < 128; i++ {
		id := strconv.Itoa(i)
		host := fmt.Sprintf("entry%d.test", i)
		rawURL := "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
		payload, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{IP: "127.0.0.1", URL: rawURL}}})
		exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,worker_id,session_id,lease_until,rate_until,derived_key,target_key) VALUES($1,'pool-run','http',$2,'leased',1,'pool-worker','pool-session',now()+interval '1 minute',now()+interval '1 minute',$1,'127.0.0.1')`, id, payload)
		exec(`INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until) VALUES($1,$1,1,'pool-worker','pool-worker','pool-session','127.0.0.1','web_jobs',1,'active',now()+interval '1 minute')`, id)
		taskCtx, stop := context.WithTimeout(a.withHTTPBudget(ctx, Task{ID: id, Type: "http", AttemptNo: 1, Payload: payload, HTTPCreditVersion: 1, HTTPOwnershipVersion: 1}), 2*time.Second)
		r, _ := http.NewRequestWithContext(taskCtx, "GET", rawURL, nil)
		response, err := client.Do(r)
		if err != nil {
			stop()
			t.Fatal("task", id, err)
		}
		if _, err = io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		if err = response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		shard := a.httpCredits.forIP("127.0.0.1")
		shard.lock <- struct{}{}
		local := shard.ips["127.0.0.1"].local
		if local != nil {
			observed[local.lease.ID] = local
		}
		<-shard.lock
		if local == nil {
			t.Fatal("completed request has no observed rate lease")
		}
		settleHTTPBudget(taskCtx)
		stop()
		if response.StatusCode != 204 {
			t.Fatal(response.StatusCode)
		}
		exec(`UPDATE tasks SET state='completed',lease_until=NULL,rate_until=NULL WHERE id=$1`, id)
		exec(`UPDATE target_quotas SET state='released',released_at=now(),stop_evidence='fixture response closed' WHERE task_id=$1 AND dimension<>'http_inflight'`, id)
		if expireSlot && i == 63 && local.next < local.lease.Count {
			nextExpiry := local.sent.Add(local.lease.Start.Sub(local.server) + time.Duration(local.next)*httpcredit.Interval + httpcredit.Window - httpcredit.Safety)
			time.Sleep(max(0, time.Until(nextExpiry.Add(time.Millisecond))))
		}
	}
	a.closeSharedHTTPCredits()
	a.releaseIdleHTTPOwners(ctx, true)
	var ownerWrites int
	if err = db.QueryRow(ctx, `SELECT count(*) FROM inflight_write_transactions`).Scan(&ownerWrites); err != nil || ownerWrites != 2 {
		t.Fatal("ownership was not reused across the burst", ownerWrites, err)
	}
	var transactions int
	if err = db.QueryRow(ctx, `SELECT count(*) FROM permit_write_transactions`).Scan(&transactions); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(ctx, `SELECT id,grant_count,consumed FROM http_credit_leases ORDER BY start_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	leases, consumed, expiredSlots, unusedSlots := 0, 0, 0, 0
	var previous *localHTTPCredit
	for rows.Next() {
		var id string
		var granted int
		var settled *int
		if err = rows.Scan(&id, &granted, &settled); err != nil {
			t.Fatal(err)
		}
		local := observed[id]
		if local == nil || settled == nil || *settled != local.consumed || granted != httpcredit.MaxCount || local.next > granted || local.consumed > local.next {
			t.Fatalf("unobserved/unsettled or inconsistent lease: id=%s granted=%d settled=%v local=%+v", id, granted, settled, local)
		}
		if previous != nil && previous.next != previous.lease.Count {
			t.Fatal("renewed before exhausting the previous lease", previous.lease.ID, previous.next, previous.lease.Count)
		}
		previous = local
		leases++
		consumed += *settled
		expiredSlots += local.next - local.consumed
		unusedSlots += granted - local.next
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// An extra lease is legitimate only when observed allocator losses require
	// it. All retired leases must be exhausted; only the final tail is unused.
	expectedLeases := (128 + expiredSlots + httpcredit.MaxCount - 1) / httpcredit.MaxCount
	if len(arrivals) != 128 || consumed != 128 || peak.Load() != 1 || leases != len(observed) || leases != expectedLeases || unusedSlots >= httpcredit.MaxCount || 128+expiredSlots+unusedSlots != leases*httpcredit.MaxCount || transactions != 2*leases || int(callbacks.Load()) != 2*leases {
		t.Fatalf("session micro arrivals=%d consumed=%d peak=%d leases=%d expected_leases=%d expired_slots=%d unused_slots=%d permit_write_tx=%d permit_callbacks=%d", len(arrivals), consumed, peak.Load(), leases, expectedLeases, expiredSlots, unusedSlots, transactions, callbacks.Load())
	}
	if expireSlot && (expiredSlots < 1 || leases < 2) {
		t.Fatal("forced pause did not exercise slot loss and renewal", expiredSlots, leases)
	}
	for i := 10; i < len(arrivals); i++ {
		if arrivals[i].Sub(arrivals[i-10]) < time.Second {
			t.Fatal("11 actual HTTP arrivals in a rolling second", i)
		}
	}
	t.Logf("short_http_tasks=128 actual_arrivals=%d consumed=%d peak_concurrency=%d leases=%d renewals=%d expired_slots=%d unused_slots=%d permit_callbacks=%d permit_write_tx=%d inflight_write_tx=%d zero_overspeed=true elapsed=%s", len(arrivals), consumed, peak.Load(), leases, leases-1, expiredSlots, unusedSlots, callbacks.Load(), transactions, ownerWrites, time.Since(started))
}
