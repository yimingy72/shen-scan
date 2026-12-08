package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type creditRPCRecorder struct {
	base            http.RoundTripper
	permits, clocks atomic.Int32
	permitMaxMicros atomic.Int64
	clockMaxMicros  atomic.Int64
}

func (r *creditRPCRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	started := time.Now()
	response, err := r.base.RoundTrip(request)
	elapsed := time.Since(started).Microseconds()
	switch {
	case len(request.URL.Path) >= len("/http-permit") && request.URL.Path[len(request.URL.Path)-len("/http-permit"):] == "/http-permit":
		r.permits.Add(1)
		for old := r.permitMaxMicros.Load(); elapsed > old && !r.permitMaxMicros.CompareAndSwap(old, elapsed); old = r.permitMaxMicros.Load() {
		}
	case request.URL.Path == "/api/http-clock":
		r.clocks.Add(1)
		for old := r.clockMaxMicros.Load(); elapsed > old && !r.clockMaxMicros.CompareAndSwap(old, elapsed); old = r.clockMaxMicros.Load() {
		}
	}
	return response, err
}

// A slow credit commit must not consume the whole per-slot delivery window.
// The INSERT trigger sleeps after Control sampled the clock that anchors
// start_at/until, so the grant response arrives hundreds of milliseconds after
// its persisted slots were computed. The independent read-only clock sample
// and a future slot are the only way to keep the 90ms physical window usable
// without widening it or moving persisted reservations.
func TestPostgresHTTPCreditCommitDelayCoverage(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	f.exec(`CREATE FUNCTION delay_credit_insert() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.task_id='commit-http' THEN
   PERFORM pg_sleep(0.350);
  END IF;
  RETURN NEW;
 END $$;
 CREATE TRIGGER delay_credit_insert BEFORE INSERT ON http_credit_leases
 FOR EACH ROW EXECUTE FUNCTION delay_credit_insert()`)
	recorder := &creditRPCRecorder{base: f.b.client.control.Transport}
	f.b.client.control.Transport = recorder
	var wire observedInflight
	var wirePaths []string
	var wireMu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wireMu.Lock()
		wirePaths = append(wirePaths, r.Method+" "+r.URL.Path)
		wireMu.Unlock()
		defer wire.enter()()
		w.Header().Set("Server", "credit-commit-fixture")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><title>committed credit response</title></html>")
	}))
	defer target.Close()
	ep := Endpoint{IP: "127.0.0.1", Port: target.Listener.Addr().(*net.TCPAddr).Port}

	// Exercise cumulative full-profile credit through the real Handler and
	// helper while another Agent waits on the same IP. The trigger delay is the
	// only synthetic part; clock sampling, ledger writes and wire arrivals are
	// real.
	serviceCtx, stopService := context.WithTimeout(coverageServiceTask(f, f.a, "commit-service", ep), 15*time.Second)
	defer stopService()
	f.task(f.b, "commit-http", target.URL)
	payload, _ := json.Marshal(map[string]any{
		"endpoints":             []Endpoint{{IP: ep.IP, URL: target.URL}},
		"web_execution_profile": webevidence.FullProfile,
		"http_progress": webevidence.EntryProgress{Segment: 1, ReservedSegment: 1, ReservedRequests: 8,
			SegmentRequestLimit: 8, MaxRequests: 8, MaxSegments: 1, Deadline: time.Now().Add(time.Minute)},
	})
	f.exec(`UPDATE tasks SET type='http',payload=$2 WHERE id=$1`, "commit-http", payload)
	httpCtx, stopHTTP := context.WithTimeout(f.b.withHTTPBudget(f.ctx, Task{
		ID: "commit-http", Type: "http", AttemptNo: 1, Payload: payload,
		HTTPCreditVersion: 1, HTTPOwnershipVersion: 1, HTTPClockVersion: 1, HTTPArrivalVersion: httpcredit.ClockArrivalVersion,
	}), 12*time.Second)
	defer stopHTTP()
	httpCtx = context.WithValue(httpCtx, httpFullSegmentKey{}, 1)
	defer finishHTTPOwnershipBudget(httpCtx)
	defer settleHTTPBudget(httpCtx)
	base, _ := url.Parse(target.URL)
	input := webevidence.ProbeRequest{ID: "commit-probe", Protocol: webevidence.Protocol,
		URL: target.URL, ConnectIP: ep.IP, CFFSHA256: webevidence.SHA256(nil),
		TimeoutMillis: 500, EntryTimeoutMillis: 10000, MaxRequests: 8}
	admission, token, closeAdmission, err := startWebAdmission(httpCtx, input.ID, ep.IP, base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	input.AdmissionURL, input.AdmissionToken = admission, token
	type reply struct {
		raw []byte
		err error
	}
	helperDone := make(chan reply, 1)
	go func() {
		raw, err := f.b.runWebHelper(httpCtx, binary, input)
		helperDone <- reply{raw, err}
	}()
	// Wait for the helper's outer execution scope. The service may prefetch
	// rate credit but must not transfer ownership or open a concurrent socket.
	deadline := time.Now().Add(2 * time.Second)
	for {
		var owners int
		if err = f.db.QueryRow(f.ctx, `SELECT count(*) FROM target_quotas WHERE task_id='commit-http' AND dimension='http_inflight' AND state='active'`).Scan(&owners); err != nil {
			t.Fatal(err)
		}
		if owners == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper did not acquire execution scope")
		}
		time.Sleep(5 * time.Millisecond)
	}
	serviceDone := make(chan Observation, 1)
	go func() { obs, _ := f.a.fastService(serviceCtx, ep); serviceDone <- obs }()
	helper := <-helperDone
	var result webevidence.ProbeResult
	decodeErr := json.Unmarshal(helper.raw, &result)
	service := <-serviceDone
	var counts string
	f.db.QueryRow(f.ctx, `SELECT COALESCE(string_agg(task_id||':'||n,','),'') FROM (SELECT task_id,count(*)::text n FROM http_credit_leases GROUP BY task_id ORDER BY task_id) x`).Scan(&counts)
	if helper.err != nil || decodeErr != nil || result.Error != "" || result.Response.StatusCode != 200 || result.Response.Error != "" || !result.SocketsClosed {
		t.Fatalf("committed grants produced no complete helper response: helper=%v decode=%v status=%d result_error=%q response_error=%q closed=%v service=%s wire=%d ledger=%s permit_rpcs=%d permit_max=%dms clock_rpcs=%d clock_max=%dms",
			helper.err, decodeErr, result.Response.StatusCode, result.Error, result.Response.Error, result.SocketsClosed, service.Error, wire.requests.Load(), counts,
			recorder.permits.Load(), recorder.permitMaxMicros.Load()/1000, recorder.clocks.Load(), recorder.clockMaxMicros.Load()/1000)
	}
	if service.Error != "" || service.Service != "http" {
		t.Fatalf("service failed after helper physical close: %+v", service)
	}
	if recorder.permits.Load() == 0 || recorder.permitMaxMicros.Load() < 300000 {
		t.Fatalf("fixture did not observe a slow permit RPC: rpcs=%d max=%dus", recorder.permits.Load(), recorder.permitMaxMicros.Load())
	}
	if recorder.clocks.Load() == 0 || recorder.clockMaxMicros.Load() >= int64((httpcredit.Window-httpcredit.Safety)/time.Millisecond)*1000 {
		t.Fatalf("independent clock sample was missing or wider than the window: rpcs=%d max=%dus", recorder.clocks.Load(), recorder.clockMaxMicros.Load())
	}
	t.Logf("helper_requests=%d helper_icons=%d wire_paths=%v ledger=%s", result.Requests, len(result.Icons), wirePaths, counts)
	wire.check(t, 3) // helper page + helper favicon and one native service HEAD
	// Check actual target arrival against the committed slots. No inferred
	// permit/grant count is substituted for wire, and each slot is used once.
	rows, err := f.db.Query(f.ctx, `SELECT task_id,seq_start,grant_count,start_at,valid_until FROM http_credit_leases ORDER BY start_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type slot struct {
		task         string
		seq          int64
		start, until time.Time
	}
	var slots []slot
	var leases, expired int
	for rows.Next() {
		var id string
		var seq int64
		var count int
		var start, until time.Time
		if err := rows.Scan(&id, &seq, &count, &start, &until); err != nil {
			t.Fatal(err)
		}
		leases++
		if until.Before(wire.arrivals[0]) {
			expired++
		}
		for i := 0; i < count; i++ {
			s := start.Add(time.Duration(i) * httpcredit.Interval)
			slots = append(slots, slot{id, seq + int64(i), s, s.Add(httpcredit.Window)})
		}
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	used := make(map[string]bool)
	for i, arrival := range wire.arrivals {
		task := "commit-http"
		if i >= 2 {
			task = "commit-service"
		}
		matched := false
		for _, s := range slots {
			key := fmt.Sprintf("%s:%d", s.task, s.seq)
			if s.task == task && !used[key] && !arrival.Before(s.start) && arrival.Before(s.until) {
				used[key], matched = true, true
				break
			}
		}
		if !matched {
			t.Fatal("target arrival outside a unique committed slot", task, arrival)
		}
	}
	t.Logf("agents=2 commit_wait=350ms leases=%d expired_before_first_wire=%d helper_GET=2 service_HEAD=1 wire_peak=%d closed=true legal_unique_slots=%d permit_rpcs=%d permit_max=%dms clock_rpcs=%d clock_max=%dms",
		leases, expired, wire.peak.Load(), len(used), recorder.permits.Load(), recorder.permitMaxMicros.Load()/1000, recorder.clocks.Load(), recorder.clockMaxMicros.Load()/1000)
}
