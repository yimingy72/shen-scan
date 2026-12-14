package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/control"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type inflightFixture struct {
	t    *testing.T
	db   *pgxpool.Pool
	a, b *Agent
	ctx  context.Context
}

func newInflightFixture(t *testing.T) *inflightFixture {
	t.Helper()
	dsn := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "http_inflight_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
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
	s, err := control.New(ctx, u.String(), "fixture-join")
	if err != nil {
		t.Fatal(err)
	}
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	central := httptest.NewServer(s.Handler())
	f := &inflightFixture{t: t, db: db, ctx: ctx}
	f.exec(`UPDATE worker_pool SET enabled=true; INSERT INTO runs(id,name,targets,modes,status,poc_enabled) VALUES('inflight-run','inflight fixture','[]','{http,poc}','running',true)`)
	for _, id := range []string{"a", "b"} {
		a, err := New(Config{ControlURL: central.URL, JoinToken: "fixture-join", InstanceID: id, Hostname: "fixture", SessionID: "session-" + id, AllowPrivateTargets: true, HTTPXMaxProcesses: 1})
		if err != nil {
			t.Fatal(err)
		}
		token := "fixture-token-" + id
		hash := sha256.Sum256([]byte(token))
		f.exec(`INSERT INTO workers(id,instance_id,hostname,status,agent_version,session_id,token_hash,spec) VALUES($1,$1,'fixture','running','test',$2,$3,'{"http_ownership_version":1}')`, id, a.cfg.SessionID, hash[:])
		a.workerID, a.client.workerToken = id, token
		if id == "a" {
			f.a = a
		} else {
			f.b = a
		}
	}
	t.Cleanup(func() {
		cancel()
		for _, a := range []*Agent{f.a, f.b} {
			a.wg.Wait()
			a.quiesceHTTPHelpers()
			endCtx, endCancel := context.WithTimeout(context.Background(), 3*time.Second)
			a.releaseIdleHTTPOwners(endCtx, true)
			endCancel()
		}
		central.Close()
		db.Close()
		s.Close()
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	return f
}

func (f *inflightFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(f.ctx, query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *inflightFixture) task(a *Agent, id, raw string) context.Context {
	f.t.Helper()
	payload, _ := json.Marshal(map[string]any{"endpoint": Endpoint{IP: "127.0.0.1", URL: raw}})
	f.exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,worker_id,session_id,lease_until,rate_until,derived_key,target_key) VALUES($1,'inflight-run','poc',$2,'leased',1,$3,$4,now()+interval '1 minute',now()+interval '1 minute',$1,'127.0.0.1')`, id, payload, a.workerID, a.cfg.SessionID)
	f.exec(`INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until) VALUES($1,$1,1,$2,$2,$3,'127.0.0.1','web_jobs',1,'active',now()+interval '1 minute')`, id, a.workerID, a.cfg.SessionID)
	ctx := a.withHTTPBudget(f.ctx, Task{ID: id, Type: "poc", AttemptNo: 1, Payload: payload, HTTPCreditVersion: 1, HTTPOwnershipVersion: 1})
	f.t.Cleanup(func() { finishHTTPOwnershipBudget(ctx); settleHTTPBudget(ctx) })
	return ctx
}

func (f *inflightFixture) maintain(a *Agent) { a.wg.Add(1); go a.maintainHTTPOwnership(f.ctx) }

func inflightClient(a *Agent) *http.Client {
	return &http.Client{Transport: budgetHTTPTransport{transport: &http.Transport{DialContext: a.safeDialer("127.0.0.1"), DisableKeepAlives: true}, timeout: 8 * time.Second}}
}

func aliasURL(server *httptest.Server, host string) string {
	return "http://" + net.JoinHostPort(host, strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port)) + "/"
}

func fetchInflight(ctx context.Context, a *Agent, raw string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	resp, err := inflightClient(a).Do(r)
	if err != nil {
		return err
	}
	_, readErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		return readErr
	}
	return closeErr
}

type observedInflight struct {
	active, peak, requests atomic.Int32
	mu                     sync.Mutex
	arrivals               []time.Time
}

func (o *observedInflight) enter() func() {
	n := o.active.Add(1)
	for peak := o.peak.Load(); n > peak && !o.peak.CompareAndSwap(peak, n); peak = o.peak.Load() {
	}
	o.requests.Add(1)
	o.mu.Lock()
	o.arrivals = append(o.arrivals, time.Now())
	o.mu.Unlock()
	return func() { o.active.Add(-1) }
}

func (o *observedInflight) check(t *testing.T, count int32) {
	t.Helper()
	if o.peak.Load() != 1 || o.requests.Load() != count {
		t.Fatalf("wire peak=%d requests=%d expected=%d", o.peak.Load(), o.requests.Load(), count)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := 10; i < len(o.arrivals); i++ {
		if o.arrivals[i].Sub(o.arrivals[i-10]) < time.Second {
			t.Fatal("more than ten wire arrivals per IP per second")
		}
	}
}

func mustStillWait(t *testing.T, done <-chan error, d time.Duration) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("contender finished before quiescence: %v", err)
	case <-time.After(d):
	}
}

func awaitInflight(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ownership handoff starved")
	}
}

func TestPostgresTwoAgentsHTTPInflightDelayedCountOne(t *testing.T) {
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	var wire observedInflight
	started := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := wire.enter()
		defer end()
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-time.After(1600 * time.Millisecond):
			fmt.Fprint(w, "ok")
		case <-r.Context().Done():
		}
	}))
	defer target.Close()
	rawA, rawB := aliasURL(target, "first.test"), aliasURL(target, "second.test")
	ctxA, ctxB := f.task(f.a, "task-a", rawA), f.task(f.b, "task-b", rawB)
	aDone, bDone := make(chan error, 1), make(chan error, 1)
	go func() { aDone <- fetchInflight(ctxA, f.a, rawA) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("A did not start")
	}
	go func() { bDone <- fetchInflight(ctxB, f.b, rawB) }()
	mustStillWait(t, bDone, 350*time.Millisecond)
	if wire.requests.Load() != 1 {
		t.Fatal("B bypassed short rate slot while A was in flight")
	}
	awaitInflight(t, aDone)
	awaitInflight(t, bDone)
	wire.check(t, 2)
	var minCount, maxCount int
	if err := f.db.QueryRow(f.ctx, `SELECT min(grant_count),max(grant_count) FROM http_credit_leases`).Scan(&minCount, &maxCount); err != nil || minCount != 1 || maxCount != 1 {
		t.Fatal("counterexample must use Count=1", minCount, maxCount, err)
	}
	t.Logf("real_agents=2 delay=1.6s credit_count=1 actual_ip_peak=%d wire_requests=%d", wire.peak.Load(), wire.requests.Load())
}

func TestPostgresHTTPInflightAliasesAndSlowUnclosedBody(t *testing.T) {
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	var wire observedInflight
	bodyFinish := make(chan struct{})
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := wire.enter()
		defer end()
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-bodyFinish:
			fmt.Fprint(w, "body")
		case <-r.Context().Done():
		}
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { end := wire.enter(); defer end(); fmt.Fprint(w, "ok") }))
	defer second.Close()
	rawA, rawB := aliasURL(first, "one.test"), aliasURL(second, "two.test")
	ctxA, ctxB := f.task(f.a, "slow-body", rawA), f.task(f.b, "alias-other-port", rawB)
	r, _ := http.NewRequestWithContext(ctxA, "GET", rawA, nil)
	resp, err := inflightClient(f.a).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	done := make(chan error, 1)
	go func() { done <- fetchInflight(ctxB, f.b, rawB) }()
	mustStillWait(t, done, 300*time.Millisecond)
	if wire.requests.Load() != 1 {
		t.Fatal("response headers released ownership")
	}
	close(bodyFinish)
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	// Even EOF is not our close certificate: the consumer still owns Body.
	mustStillWait(t, done, 300*time.Millisecond)
	if err = resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	awaitInflight(t, done)
	wire.check(t, 2)
}

func TestPostgresNativeSameAgentBodyLifetime(t *testing.T) {
	f := newInflightFixture(t)
	f.maintain(f.a)
	var wire observedInflight
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := wire.enter()
		defer end()
		fmt.Fprint(w, "complete")
	}))
	defer server.Close()
	raw := aliasURL(server, "local.test")
	ctxA, ctxB := f.task(f.a, "local-a", raw), f.task(f.a, "local-b", raw)
	r, _ := http.NewRequestWithContext(ctxA, "GET", raw, nil)
	resp, err := inflightClient(f.a).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	done := make(chan error, 1)
	go func() { done <- fetchInflight(ctxB, f.a, raw) }()
	mustStillWait(t, done, 300*time.Millisecond)
	if wire.requests.Load() != 1 {
		t.Fatal("local gate ignored open Body")
	}
	resp.Body.Close()
	awaitInflight(t, done)
	wire.check(t, 2)
}

type lostOwnershipAcknowledgement struct {
	base             http.RoundTripper
	acquire, release atomic.Bool
	releases         atomic.Int32
}

func (l *lostOwnershipAcknowledgement) RoundTrip(r *http.Request) (*http.Response, error) {
	var item httpcredit.OwnershipRequest
	if strings.HasSuffix(r.URL.Path, "/http-ownership") && r.GetBody != nil {
		body, err := r.GetBody()
		if err != nil {
			return nil, err
		}
		json.NewDecoder(body).Decode(&item)
		body.Close()
	}
	resp, err := l.base.RoundTrip(r)
	if err == nil && resp.StatusCode == 200 && item.ID != "" {
		lose := !item.Release && l.acquire.CompareAndSwap(false, true)
		if item.Release {
			l.releases.Add(1)
			lose = l.release.CompareAndSwap(false, true)
		}
		if lose {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return nil, errors.New("injected lost ownership acknowledgement")
		}
	}
	return resp, err
}

func TestPostgresHTTPInflightLostAcquireAndReleaseAcknowledgements(t *testing.T) {
	f := newInflightFixture(t)
	var wire observedInflight
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { end := wire.enter(); defer end(); fmt.Fprint(w, "ok") }))
	defer server.Close()
	raw := aliasURL(server, "lost-ack.test")
	ctxA, ctxB := f.task(f.a, "lost-acquire", raw), f.task(f.b, "next-owner", raw)
	lost := &lostOwnershipAcknowledgement{base: f.a.client.control.Transport}
	f.a.client.control.Transport = lost
	if err := fetchInflight(ctxA, f.a, raw); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatal("acquire fault was not injected", err)
	}
	if wire.requests.Load() != 0 {
		t.Fatal("unacknowledged owner emitted target traffic")
	}
	var held int
	if err := f.db.QueryRow(f.ctx, `SELECT count(*) FROM target_quotas WHERE dimension='http_inflight' AND state='active'`).Scan(&held); err != nil || held != 1 {
		t.Fatal("fault did not commit a real ownership epoch", held, err)
	}
	done := make(chan error, 1)
	go func() { done <- fetchInflight(ctxB, f.b, raw) }()
	mustStillWait(t, done, 300*time.Millisecond)
	f.maintain(f.a)
	f.maintain(f.b)
	awaitInflight(t, done)
	deadline := time.After(3 * time.Second)
	for lost.releases.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("lost release ack was not retried")
		case <-time.After(10 * time.Millisecond):
		}
	}
	wire.check(t, 1)
}

func TestHTTPInflightHelperChild(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "ownership-helper" {
		return
	}
	if os.Getenv("HTTP_OWNERSHIP_TEST_CONTROL_SECRET") != "" {
		os.Exit(9)
	}
	reader := bufio.NewScanner(os.Stdin)
	for reader.Scan() {
		var input webevidence.ProbeRequest
		if json.Unmarshal(reader.Bytes(), &input) != nil {
			os.Exit(2)
		}
		body, _ := json.Marshal(map[string]any{"id": input.ID, "url": input.URL, "wait": true})
		req, _ := http.NewRequest("POST", input.AdmissionURL, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+input.AdmissionToken)
		permit, err := http.DefaultClient.Do(req)
		if err != nil {
			os.Exit(3)
		}
		io.Copy(io.Discard, permit.Body)
		permit.Body.Close()
		if permit.StatusCode != 200 {
			os.Exit(4)
		}
		u, _ := url.Parse(input.URL)
		tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(input.ConnectIP, u.Port()))
		}}
		resp, err := (&http.Client{Transport: tr}).Get(input.URL)
		if err != nil {
			os.Exit(5)
		}
		// Deliberately return IPC with a live body/socket. The parent must stop
		// and wait this process, not treat this reply as request completion.
		_ = resp
		json.NewEncoder(os.Stdout).Encode(webevidence.ProbeResult{Protocol: input.Protocol, ID: input.ID, CFFSHA256: input.CFFSHA256})
	}
	os.Exit(0)
}

func TestPostgresHelperPinsUntilProcessExit(t *testing.T) {
	for _, sameAgent := range []bool{false, true} {
		t.Run(fmt.Sprintf("same_agent_%t", sameAgent), func(t *testing.T) {
			f := newInflightFixture(t)
			var wire observedInflight
			helperClosed := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				end := wire.enter()
				defer end()
				if r.URL.Path == "/helper" {
					w.Header().Set("Content-Length", "9")
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					close(helperClosed)
					return
				}
				fmt.Fprint(w, "ok")
			}))
			defer server.Close()
			defer f.a.quiesceHTTPHelpers()
			raw := aliasURL(server, "helper.test")
			ctxA := f.task(f.a, "helper", raw)
			contender := f.b
			if sameAgent {
				contender = f.a
			}
			ctxB := f.task(contender, "native", raw)
			base, _ := url.Parse(raw)
			admission, token, stop, err := startWebAdmission(ctxA, "helper-item", "127.0.0.1", base, false)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			t.Setenv("HTTP_OWNERSHIP_TEST_CONTROL_SECRET", "must-not-reach-helper")
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			// The fixture executes the existing test binary; no build or helper
			// source mutation is needed, and production process tracking is used.
			binary := filepath.Join(t.TempDir(), "fixture-helper")
			script := "#!/bin/sh\nif [ \"$1\" = \"--capabilities\" ]; then\n echo '{\"request_admission\":\"loopback-v2\",\"stream_protocol\":\"jsonl-item-v1\"}'\n exit 0\nfi\nexec '" + strings.ReplaceAll(exe, "'", "'\\''") + "' -test.run=^TestHTTPInflightHelperChild$ -- ownership-helper\n"
			if err = os.WriteFile(binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			input := webevidence.ProbeRequest{ID: "helper-item", Protocol: webevidence.Protocol, URL: raw + "helper", ConnectIP: "127.0.0.1", AdmissionURL: admission, AdmissionToken: token}
			if _, err = f.a.runWebHelper(ctxA, binary, input); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- fetchInflight(ctxB, contender, raw) }()
			mustStillWait(t, done, 350*time.Millisecond)
			if wire.requests.Load() != 1 {
				t.Fatal("native request overlapped live helper after IPC reply")
			}
			select {
			case <-helperClosed:
				t.Fatal("fixture helper closed before explicit drain")
			default:
			}
			f.maintain(f.a) // Actual kill + Wait is now allowed, before ownership release.
			if !sameAgent {
				f.maintain(f.b)
			}
			awaitInflight(t, done)
			select {
			case <-helperClosed:
			case <-time.After(time.Second):
				t.Fatal("helper socket was not closed")
			}
			wire.check(t, 2)
			f.a.httpHelpers.Lock()
			p := <-f.a.webProbes
			if p.cmd != nil {
				t.Error("ownership handed over before helper process was waited")
			}
			f.a.webProbes <- p
			f.a.httpHelpers.Unlock()
		})
	}
}

func TestPostgresQuiescentHelperReusesOwnerUntilRemoteYield(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	f := newInflightFixture(t)
	var wire observedInflight
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := wire.enter()
		defer end()
		fmt.Fprint(w, `<title>closed socket</title><link rel="icon" href="data:,">`)
	}))
	defer server.Close()
	raw := aliasURL(server, "quiescent.test")
	ctxA := f.task(f.a, "quiescent-helper", raw)
	base, _ := url.Parse(raw)
	admission, token, stop, err := startWebAdmission(ctxA, "closed-item", "127.0.0.1", base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	input := webevidence.ProbeRequest{ID: "closed-item", Protocol: webevidence.Protocol, URL: raw, ConnectIP: "127.0.0.1", AdmissionURL: admission, AdmissionToken: token, CFFSHA256: webevidence.SHA256(nil)}
	if _, err = f.a.runWebHelper(ctxA, binary, input); err != nil {
		t.Fatal(err)
	}
	helperRequests := wire.requests.Load()
	f.a.httpOwners.mu.Lock()
	owner := f.a.httpOwners.ips["127.0.0.1"]
	if owner == nil || owner.pinned || owner.draining || owner.users != 0 {
		t.Fatalf("helper failed quiescence: %+v", owner)
	}
	epoch := owner.id
	f.a.httpOwners.mu.Unlock()
	ctxNative := f.task(f.a, "native-reuse", raw)
	if err := fetchInflight(ctxNative, f.a, raw); err != nil {
		t.Fatal(err)
	}
	f.a.httpOwners.mu.Lock()
	if current := f.a.httpOwners.ips["127.0.0.1"]; current != owner || current.id != epoch || current.draining {
		t.Fatal("same Agent unnecessarily drained/reacquired owner")
	}
	f.a.httpOwners.mu.Unlock()
	p := <-f.a.webProbes
	resident := p.cmd != nil
	f.a.webProbes <- p
	if !resident {
		t.Fatal("quiescent helper was killed")
	}
	ctxB := f.task(f.b, "remote-yield", raw)
	done := make(chan error, 1)
	go func() { done <- fetchInflight(ctxB, f.b, raw) }()
	mustStillWait(t, done, 100*time.Millisecond)
	f.maintain(f.a)
	awaitInflight(t, done)
	wire.check(t, helperRequests+2)
	t.Log("same epoch reused with resident helper; remote contender waited for explicit quiescent release")
}

func TestPostgresExternalServiceProcessHoldsIPUntilWait(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process fixture")
	}
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	var wire observedInflight
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { end := wire.enter(); defer end(); fmt.Fprint(w, "ok") }))
	defer server.Close()
	raw := aliasURL(server, "tool.test")
	ctxA, ctxB := f.task(f.a, "tool", raw), f.task(f.b, "native", raw)
	dir := t.TempDir()
	marker, binary := filepath.Join(dir, "started"), filepath.Join(dir, "tool")
	port := server.Listener.Addr().(*net.TCPAddr).Port
	xml := fmt.Sprintf(`<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="%d"><state state="open"/><service name="unknown" method="table" conf="3"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`, port)
	script := "#!/bin/sh\nprintf started > '" + strings.ReplaceAll(marker, "'", "'\\''") + "'\nsleep 0.7\nprintf '%s' '" + xml + "'\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	toolDone := make(chan error, 1)
	go func() {
		toolDone <- f.a.runNmapBatch(ctxA, binary, []Endpoint{{IP: "127.0.0.1", Host: "tool.test", Port: port}}, 3*time.Second, func(Observation) error { return nil })
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tool process did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	done := make(chan error, 1)
	go func() { done <- fetchInflight(ctxB, f.b, raw) }()
	mustStillWait(t, done, 300*time.Millisecond)
	if wire.requests.Load() != 0 {
		t.Fatal("native request overlapped executing service helper")
	}
	awaitInflight(t, toolDone)
	awaitInflight(t, done)
	wire.check(t, 1)
}

func TestPostgresRunningHelperYieldDoesNotBlockIndependentIP(t *testing.T) {
	f := newInflightFixture(t)
	var wire observedInflight
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		end := wire.enter()
		defer end()
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	raw := aliasURL(server, "yield.test")
	helperCtx := f.task(f.a, "running-helper", raw)
	end, err := f.a.helperHTTPExecutionProof(helperCtx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer end(true)
	nativeCtx := f.task(f.a, "native-after-running-helper", raw)
	native := make(chan error, 1)
	go func() { native <- fetchInflight(nativeCtx, f.a, raw) }()
	mustStillWait(t, native, 50*time.Millisecond)
	f.maintain(f.a)
	// Let the maintenance tick observe the same-IP contender. It must wait for
	// this running item without placing a writer ahead of unrelated readers.
	mustStillWait(t, native, 350*time.Millisecond)
	independent := make(chan error, 1)
	go func() {
		release, err := f.a.helperHTTPExecutionProof(f.ctx, "127.0.0.2")
		if release != nil {
			release(true)
		}
		independent <- err
	}()
	select {
	case err := <-independent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("same-IP yield blocked a different actual IP on the global drain lock")
	}
	if wire.requests.Load() != 0 {
		t.Fatal("native request overlapped running helper")
	}
	end(true)
	awaitInflight(t, native)
	wire.check(t, 1)
}
