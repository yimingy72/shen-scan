package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"scanplatform/internal/control"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

func fetchFixture(t *testing.T, raw string) (*Agent, context.Context, webevidence.ExecutionIdentity, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/tasks/fetch-task/http-ownership" {
			t.Errorf("unexpected Control hot-path call: %s", r.URL.Path)
		}
		var req httpcredit.OwnershipRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(httpcredit.OwnershipResponse{Granted: !req.Release, Released: req.Release, ID: req.ID, FetchVersion: 1, FetchLanes: []int{0, 1}, FetchMaxRequests: 32})
	}))
	t.Cleanup(central.Close)
	a, err := New(Config{ControlURL: central.URL, JoinToken: "fixture", InstanceID: "fetch-instance", Hostname: "fixture", SessionID: "fetch-session", AllowPrivateTargets: true})
	if err != nil {
		t.Fatal(err)
	}
	a.workerID, a.client.workerToken = "fetch-worker", "control-only-token"
	payload, _ := json.Marshal(map[string]any{"http_fetch_profile": webevidence.FetchProfile, "endpoints": []Endpoint{{IP: "127.0.0.1", URL: raw}}, "max_requests": 32})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = a.withHTTPBudget(ctx, Task{ID: "fetch-task", AttemptNo: 1, Type: "http", Payload: payload, HTTPOwnershipVersion: 1})
	identity := webevidence.ExecutionIdentity{TaskID: "fetch-task", AttemptNo: 1, EntryID: "entry", EntryURL: raw}
	return a, ctx, identity, calls
}

func fetchCall(t *testing.T, endpoint webevidence.FetchEndpoint, req webevidence.FetchRequest) webevidence.FetchResponse {
	t.Helper()
	raw, _ := json.Marshal(req)
	r, err := http.NewRequest(http.MethodPost, endpoint.URL, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+endpoint.Token)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out webevidence.FetchResponse
	if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestHTTPFetchPacesReplaysAndCloses(t *testing.T) {
	var mu sync.Mutex
	var starts []time.Time
	var connections atomic.Int32
	closed := make(chan struct{}, 4)
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		fmt.Fprint(w, r.URL.Path)
	}))
	target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	target.Start()
	defer target.Close()
	a, ctx, identity, calls := fetchFixture(t, target.URL)
	base, _ := url.Parse(target.URL)
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeFetch() })
	req := webevidence.FetchRequest{ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1, ConnectIP: "127.0.0.1", Host: base.Host, SNI: base.Hostname(), Method: http.MethodGet, URL: target.URL + "/first"}
	first := fetchCall(t, ep, req)
	if !first.ActualSent || first.Response == nil || string(first.Response.Body) != "/first" {
		t.Fatalf("first fetch: %+v", first)
	}
	replay := fetchCall(t, ep, req)
	if replay.ActualSent || replay.Response == nil || replay.Response.BodySHA256 != first.Response.BodySHA256 {
		t.Fatalf("replay: %+v", replay)
	}
	changed := req
	changed.Headers = http.Header{"X-Changed": []string{"yes"}}
	if got := fetchCall(t, ep, changed); got.StopReason != "fetch_sequence_changed" || got.ActualSent {
		t.Fatalf("changed sequence: %+v", got)
	}
	req.LogicalSeq = 2
	req.URL = target.URL + "/second"
	request, _ := http.NewRequestWithContext(ctx, req.Method, req.URL, nil)
	got, err := ep.Do(request, identity, req.LogicalSeq, req.ConnectIP, req.SNI)
	if err != nil || !got.ActualSent || got.Response == nil {
		t.Fatalf("helper fetch adapter: %+v %v", got, err)
	}
	response, err := got.HTTPResponse(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != "/second" {
		t.Fatalf("helper HTTP response: %q %v", body, err)
	}
	if err = closeFetch(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not close the reused target socket")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(starts) != 2 || starts[1].Sub(starts[0]) < time.Second/10 || connections.Load() != 1 {
		t.Fatalf("starts=%v connections=%d", starts, connections.Load())
	}
	if calls.Load() != 2 {
		t.Fatalf("Control calls=%d, want ownership plus one checkpoint, no per-request credits", calls.Load())
	}
	a.httpOwners.mu.Lock()
	owner := a.httpOwners.ips["127.0.0.1"]
	users := owner.users
	a.httpOwners.mu.Unlock()
	if users != 0 {
		t.Fatalf("closed scope retained %d owner users", users)
	}
}

func TestHTTPFetchFastNoMissBackoff(t *testing.T) {
	for _, fault := range []string{"429", "503", "reset", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			var hits, failures, active, peak atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.URL.Path == "/parallel" {
					n := active.Add(1)
					defer active.Add(-1)
					for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
					}
					time.Sleep(150 * time.Millisecond)
				}
				if r.URL.Path == "/fault" && failures.Add(1) == 1 {
					switch fault {
					case "429":
						w.Header().Set("Retry-After", "1")
						w.WriteHeader(429)
						return
					case "503":
						w.WriteHeader(503)
						return
					case "reset":
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.(*net.TCPConn).SetLinger(0)
						conn.Close()
						return
					case "timeout":
						<-r.Context().Done()
						return
					}
				}
				fmt.Fprint(w, "retained evidence")
			}))
			defer target.Close()
			a, ctx, identity, calls := fetchFixture(t, target.URL)
			b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
			b.fetchRateProfile = webevidence.HTTPRateFast
			base, _ := url.Parse(target.URL)
			ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFetch()
			request := webevidence.FetchRequest{ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1, ConnectIP: "127.0.0.1", Host: base.Host, SNI: base.Hostname(), Method: "GET", URL: target.URL + "/warm"}
			if result := fetchCall(t, ep, request); result.Response == nil {
				t.Fatal(result)
			}
			owner := a.httpOwners.ips["127.0.0.1"]
			if owner.fetchConcurrency(webevidence.HTTPRateFast) != 2 || owner.fetchInterval(webevidence.HTTPRateFast) != 40*time.Millisecond {
				t.Fatal("healthy IP did not accelerate")
			}
			otherIdentity := identity
			otherIdentity.EntryID = "parallel"
			other, closeOther, err := startHTTPFetch(ctx, otherIdentity, "127.0.0.1", base, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer closeOther()
			request.LogicalSeq = 2
			request.URL = target.URL + "/parallel"
			second := request
			second.ExecutionIdentity = otherIdentity
			second.OwnerEpoch = other.OwnerEpoch
			second.LogicalSeq = 1
			var parallel sync.WaitGroup
			for _, call := range []struct {
				ep      webevidence.FetchEndpoint
				request webevidence.FetchRequest
			}{{ep, request}, {other, second}} {
				parallel.Add(1)
				go func() {
					defer parallel.Done()
					if result := fetchCall(t, call.ep, call.request); result.Response == nil {
						t.Error(result)
					}
				}()
			}
			parallel.Wait()
			if peak.Load() != 2 {
				t.Fatalf("healthy actual-IP concurrency=%d", peak.Load())
			}
			if err = closeOther(); err != nil {
				t.Fatal(err)
			}
			// Only the injected fault has a short network deadline; queue/backoff
			// remains outside that deadline, so the original request is retried.
			a.httpFetches.mu.Lock()
			for scope := range a.httpFetches.scopes {
				scope.limit = &webAdmissionLimit{networkTimeout: 40 * time.Millisecond}
			}
			a.httpFetches.mu.Unlock()
			request.LogicalSeq = 3
			request.URL = target.URL + "/fault"
			start := time.Now()
			result := fetchCall(t, ep, request)
			if result.Response == nil || result.Response.StatusCode != 200 || string(result.Response.Body) != "retained evidence" || failures.Load() != 2 || time.Since(start) < time.Second {
				t.Fatalf("request lost/no backoff: %+v attempts=%d elapsed=%v", result, failures.Load(), time.Since(start))
			}
			if !owner.fetchDegraded.Load() || owner.fetchConcurrency(webevidence.HTTPRateFast) != 1 || owner.fetchInterval(webevidence.HTTPRateFast) != 100*time.Millisecond {
				t.Fatal("IP did not stay at safe 10 RPS/1 concurrency")
			}
			if replay := fetchCall(t, ep, request); replay.ActualSent || replay.Response == nil {
				t.Fatal("recovery replay changed evidence", replay)
			}
			if err = closeFetch(); err != nil {
				t.Fatal(err)
			}
			b.fetchMu.Lock()
			counts := b.fetchCounts["127.0.0.1"]
			b.fetchMu.Unlock()
			if counts.ActualSent != 5 || counts.LogicalAttempts != 5 || counts.ReusedRequests == nil || *counts.ReusedRequests != 1 || hits.Load() != 5 || calls.Load() != 3 {
				t.Fatalf("wire/checkpoint accounting %+v hits=%d control=%d", counts, hits.Load(), calls.Load())
			}
		})
	}
}

func TestHTTPFetchGuardAndCancellation(t *testing.T) {
	started := make(chan struct{}, 1)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			started <- struct{}{}
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	_, ctx, identity, _ := fetchFixture(t, target.URL)
	base, _ := url.Parse(target.URL)
	if _, _, err := startHTTPFetch(ctx, identity, "169.254.169.254", base, true, nil); err == nil {
		t.Fatal("metadata peer admitted")
	}
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeFetch() })
	req := webevidence.FetchRequest{ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1, ConnectIP: "127.0.0.1", Host: base.Host, SNI: base.Hostname(), Method: http.MethodGet, URL: target.URL}
	wrong := req
	wrong.ExecutionIdentity.AttemptNo++
	if got := fetchCall(t, ep, wrong); got.StopReason != "fetch_scope_mismatch" {
		t.Fatalf("stale attempt: %+v", got)
	}
	if got := fetchCall(t, ep, req); !got.ActualSent || got.Response == nil || got.Response.TLS == nil {
		t.Fatalf("TLS fetch: %+v", got)
	}
	downgrade := req
	downgrade.LogicalSeq = 2
	downgrade.URL = "http" + target.URL[len("https"):]
	if got := fetchCall(t, ep, downgrade); got.ActualSent || got.StopReason != "fetch_outside_origin" {
		t.Fatalf("HTTPS downgrade: %+v", got)
	}
	req.LogicalSeq = 3
	req.URL = target.URL + "/slow"
	raw, _ := json.Marshal(req)
	r, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+ep.Token)
	done := make(chan struct{})
	go func() {
		defer close(done)
		response, err := http.DefaultClient.Do(r)
		if err == nil {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow request not started")
	}
	if err = closeFetch(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not join canceled request")
	}
}

func TestHTTPFetchPostgresStickyAndStoppedLanes(t *testing.T) {
	f := newInflightFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer target.Close()
	f.exec(`UPDATE workers SET spec=spec||'{"http_fetch_version":1}';UPDATE http_cluster_budget SET fetch_profile='agent-fetch-v1'`)
	makeTask := func(a *Agent, id string) context.Context {
		ctx := f.task(a, id, target.URL)
		b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
		var payload map[string]any
		_ = json.Unmarshal(b.task.Payload, &payload)
		payload["http_fetch_profile"] = webevidence.FetchProfile
		payload["max_requests"] = 8
		b.task.Payload, _ = json.Marshal(payload)
		b.localFetch = true
		b.shared = nil
		b.creditSupported = false
		f.exec(`UPDATE tasks SET payload=$2 WHERE id=$1`, id, b.task.Payload)
		return ctx
	}
	ctxA, ctxB := makeTask(f.a, "fetch-a"), makeTask(f.b, "fetch-b")
	base, _ := url.Parse(target.URL)
	idA := webevidence.ExecutionIdentity{TaskID: "fetch-a", AttemptNo: 1, EntryID: "entry-a"}
	epA, closeA, err := startHTTPFetch(ctxA, idA, "127.0.0.1", base, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := fetchCall(t, epA, webevidence.FetchRequest{ExecutionIdentity: idA, OwnerEpoch: epA.OwnerEpoch, LogicalSeq: 1, ConnectIP: "127.0.0.1", Host: base.Host, SNI: base.Hostname(), Method: "GET", URL: target.URL}); !got.ActualSent {
		t.Fatalf("first Agent: %+v", got)
	}
	idB := webevidence.ExecutionIdentity{TaskID: "fetch-b", AttemptNo: 1, EntryID: "entry-b"}
	if _, closeB, err := startHTTPFetch(ctxB, idB, "127.0.0.1", base, false, nil); err == nil {
		closeB()
		t.Fatal("second Agent acquired occupied actual IP")
	}
	if err = closeA(); err != nil {
		t.Fatal(err)
	}
	var sent int
	if err = f.db.QueryRow(f.ctx, `SELECT actual_sent FROM http_fetch_checkpoints WHERE task_id='fetch-a'`).Scan(&sent); err != nil || sent != 1 {
		t.Fatal("checkpoint", sent, err)
	}
	var held int
	if err = f.db.QueryRow(f.ctx, `SELECT count(*) FROM target_quotas WHERE epoch=$1 AND state='active'`, epA.OwnerEpoch).Scan(&held); err != nil || held != 1 {
		t.Fatal("idle owner was recycled", held, err)
	}
	confirmation, err := control.New(f.ctx, f.db.Config().ConnString(), "fixture-join")
	if err != nil {
		t.Fatal(err)
	}
	defer confirmation.Close()
	if err = confirmation.ConfirmWorkerStopped(f.ctx, "a", f.a.cfg.SessionID, "fixture Agent stopped; all fetch endpoints closed and joined"); err != nil {
		t.Fatal(err)
	}
	f.b.releaseIdleHTTPOwners(f.ctx, true)
	epB, closeB, err := startHTTPFetch(ctxB, idB, "127.0.0.1", base, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeB()
	if epB.OwnerEpoch == epA.OwnerEpoch {
		t.Fatal("ownership epoch reused after confirmed stop")
	}
	if err = f.db.QueryRow(f.ctx, `SELECT count(*) FROM http_credit_lanes WHERE owner_worker='a'`).Scan(&held); err != nil || held != 0 {
		t.Fatal("stopped session retained lanes", held, err)
	}
}

func TestHTTPFetchPostgresClaimFenceAndMicrobatch(t *testing.T) {
	f := newInflightFixture(t)
	var run struct {
		ID string `json:"id"`
	}
	loginReq, err := http.NewRequestWithContext(f.ctx, http.MethodPost, f.a.client.baseURL+"/api/auth/login", strings.NewReader(`{"username":"admin","password":"agent-fixture-admin-pass-123"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	loginResp, err := f.a.client.control.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login status = %d", loginResp.StatusCode)
	}
	var sessionCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "shen_session" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing shen_session cookie from login")
	}
	createBody, _ := json.Marshal(map[string]any{"name": "microbatch fixture", "targets": []string{"127.0.0.2"}, "modes": []string{"port"}})
	createReq, err := http.NewRequestWithContext(f.ctx, http.MethodPost, f.a.client.baseURL+"/api/runs", bytes.NewReader(createBody))
	if err != nil {
		t.Fatal(err)
	}
	createReq.AddCookie(sessionCookie)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	createResp, err := f.a.client.control.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewDecoder(createResp.Body).Decode(&run); err != nil {
		createResp.Body.Close()
		t.Fatal(err)
	}
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create run status = %d", createResp.StatusCode)
	}
	fence, err := f.db.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fence.Rollback(f.ctx)
	if _, err = fence.Exec(f.ctx, `SELECT id FROM runs WHERE id=$1 FOR SHARE`, run.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	defer cancel()
	var claim struct {
		Task *Task `json:"task"`
	}
	_, err = f.a.client.do(ctx, f.a.client.control, http.MethodPost, "/api/tasks/claim", f.a.client.workerToken, map[string]any{"worker_id": "a", "session_id": f.a.cfg.SessionID, "request_id": "claim-with-shared-run-fence", "types": []string{"port"}, "supports_confirmed_stop": true, "supports_port_ranges": true}, &claim)
	if err != nil || claim.Task == nil {
		t.Fatal("claim waited for exclusive run lock", err)
	}
	if err = fence.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	items := make([]Observation, 33)
	for i := range items {
		items[i] = Observation{Kind: "port", IP: "127.0.0.2", Port: 1000 + i, Protocol: "tcp"}
	}
	if err = f.a.client.Batch(f.ctx, "a", f.a.cfg.SessionID, *claim.Task, 0, items); err != nil {
		t.Fatal(err)
	}
	if err = f.a.client.Complete(f.ctx, "a", f.a.cfg.SessionID, *claim.Task, 0); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	if err = f.db.QueryRow(f.ctx, `SELECT array_agg(n ORDER BY n DESC) FROM (SELECT jsonb_array_length(payload->'endpoints') n FROM tasks WHERE run_id=$1 AND type='service') batches`, run.ID).Scan(&sizes); err != nil || fmt.Sprint(sizes) != "[32 1]" {
		t.Fatal("microbatch sizes", sizes, err)
	}
	var logical int
	if err = f.db.QueryRow(f.ctx, `SELECT count(*) FROM tasks t CROSS JOIN LATERAL jsonb_array_elements(t.payload->'endpoints') e JOIN port_positive_receipts r ON r.id=e->>'positive_port_receipt_id' WHERE t.run_id=$1 AND t.type='service' AND e->>'work_key'<>''`, run.ID).Scan(&logical); err != nil || logical != 33 {
		t.Fatal("independent work/receipts", logical, err)
	}
}

func TestHTTPFetchRescheduledSchemeUpgradeKeepsAssignmentOrigin(t *testing.T) {
	var mu sync.Mutex
	var ownershipReqs []httpcredit.OwnershipRequest
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tasks/upgrade-rescheduled/http-ownership" {
			http.Error(w, "unexpected path", 404)
			return
		}
		var req httpcredit.OwnershipRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		ownershipReqs = append(ownershipReqs, req)
		mu.Unlock()
		if !req.Release && (req.Host != "127.0.0.1" || req.Port != 80) {
			http.Error(w, "ownership origin does not match task", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(httpcredit.OwnershipResponse{
			Granted:          !req.Release,
			Released:         req.Release,
			ID:               req.ID,
			TaskID:           "upgrade-rescheduled",
			AttemptNo:        req.AttemptNo,
			FetchVersion:     1,
			FetchLanes:       []int{0, 1},
			FetchMaxRequests: 16,
		})
	}))
	defer central.Close()

	a, err := New(Config{
		ControlURL:          central.URL,
		JoinToken:           "fixture",
		InstanceID:          "fetch-instance",
		Hostname:            "fixture",
		SessionID:           "fetch-session",
		AllowPrivateTargets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.workerID, a.client.workerToken = "fetch-worker", "control-only-token"
	payload, _ := json.Marshal(map[string]any{
		"http_fetch_profile": webevidence.FetchProfile,
		"endpoints":          []Endpoint{{IP: "127.0.0.1", Port: 80}},
		"max_requests":       16,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = a.withHTTPBudget(ctx, Task{
		ID:                   "upgrade-rescheduled",
		AttemptNo:            6,
		Type:                 "http",
		Payload:              payload,
		HTTPOwnershipVersion: 1,
	})

	// Simulate active phase entry URL after http:80 redirected to https://127.0.0.1/ (port 443),
	// rescheduled onto AttemptNo=6, while original task endpoint remains port 80.
	activeBase, _ := url.Parse("https://127.0.0.1/")
	budget := &webEntryBudget{maximum: 8}
	identity := webevidence.ExecutionIdentity{TaskID: "upgrade-rescheduled", AttemptNo: 6, EntryID: "entry-80", EntryURL: "http://127.0.0.1:80/"}
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", activeBase, true, &webAdmissionLimit{entry: budget, maxRequests: 8, permitPort: "80"})
	if err != nil {
		t.Fatalf("startHTTPFetch failed on upgraded origin: %v", err)
	}
	// Verify security guards remain intact: HTTPS lock and metadata IP blocking.
	if resp := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: "127.0.0.1", SNI: "127.0.0.1",
		Method: http.MethodGet, URL: "http://127.0.0.1/downgrade",
	}); resp.StopReason != "fetch_outside_origin" {
		t.Fatalf("expected https->http downgrade blocked, got %+v", resp)
	}
	// Perform one HTTPS request on the upgraded origin (will fail dial on 127.0.0.1:443 or succeed if bound,
	// either way consuming LogicalAttempts=1 so closeFetch() posts a checkpoint to /http-ownership).
	_ = fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: "127.0.0.1", SNI: "127.0.0.1",
		Method: http.MethodGet, URL: "https://127.0.0.1/login",
	})
	if err := closeFetch(); err != nil {
		t.Fatalf("closeFetch checkpoint failed (expected port 80 origin match): %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ownershipReqs) < 2 {
		t.Fatalf("expected acquire + checkpoint /http-ownership calls, got %d", len(ownershipReqs))
	}
	for i, req := range ownershipReqs {
		if req.AttemptNo != 6 || req.Host != "127.0.0.1" || req.Port != 80 {
			t.Fatalf("ownership req[%d] origin/attempt mismatch: %+v", i, req)
		}
	}
}

func TestHTTPFetchAlternateSchemeAllowsFallbackAndIsolatesPorts(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "plain-ok")
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "tls-ok")
	}))
	defer tlsSrv.Close()

	// Configure task payload with both ports on 127.0.0.1 (one plain, one TLS).
	_, plainPortStr, _ := net.SplitHostPort(plain.Listener.Addr().String())
	_, tlsPortStr, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	var plainPort, tlsPort int
	_, _ = fmt.Sscanf(plainPortStr, "%d", &plainPort)
	_, _ = fmt.Sscanf(tlsPortStr, "%d", &tlsPort)

	a, ctx, identity, _ := fetchFixture(t, plain.URL)
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	payload, _ := json.Marshal(map[string]any{
		"http_fetch_profile": webevidence.FetchProfile,
		"endpoints": []Endpoint{
			{IP: "127.0.0.1", Port: plainPort, URL: ""},
			{IP: "127.0.0.1", Port: tlsPort, URL: tlsSrv.URL},
		},
		"max_requests": 16,
	})
	b.task.Payload = payload

	// 1. Unknown scheme on plain port: failed HTTPS probe must NOT lock httpsLocked.
	plainBase, _ := url.Parse(plain.URL + "/")
	epPlain, closePlain, err := startHTTPFetch(ctx, identity, "127.0.0.1", plainBase, true, &webAdmissionLimit{networkTimeout: time.Second, permitPort: plainPortStr})
	if err != nil {
		t.Fatal(err)
	}
	defer closePlain()
	httpsProbe := webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: epPlain.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: plainBase.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: strings.Replace(plain.URL, "http://", "https://", 1) + "/",
	}
	resTLS := fetchCall(t, epPlain, httpsProbe)
	if resTLS.Response != nil || resTLS.StopReason == "" {
		t.Fatalf("expected failed TLS probe on plain port, got %+v", resTLS)
	}
	httpFallback := httpsProbe
	httpFallback.LogicalSeq = 2
	httpFallback.URL = plain.URL + "/"
	resHTTP := fetchCall(t, epPlain, httpFallback)
	if resHTTP.Response == nil || resHTTP.Response.StatusCode != 200 {
		t.Fatalf("HTTP fallback was blocked after failed HTTPS probe: %+v", resHTTP)
	}

	// 2. TLS port on same IP locks HTTPS for its own scope and blocks downgrade.
	tlsBase, _ := url.Parse(tlsSrv.URL + "/")
	tlsIdentity := identity
	tlsIdentity.EntryID = "tls-entry"
	epTLS, closeTLS, err := startHTTPFetch(ctx, tlsIdentity, "127.0.0.1", tlsBase, false, &webAdmissionLimit{networkTimeout: time.Second, permitPort: tlsPortStr})
	if err != nil {
		t.Fatal(err)
	}
	defer closeTLS()
	_ = a
	tlsReq := webevidence.FetchRequest{
		ExecutionIdentity: tlsIdentity, OwnerEpoch: epTLS.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: tlsBase.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: tlsSrv.URL + "/",
	}
	if ok := fetchCall(t, epTLS, tlsReq); ok.Response == nil || ok.Response.StatusCode != 200 {
		t.Fatalf("TLS fetch failed: %+v", ok)
	}
	tlsDowngrade := tlsReq
	tlsDowngrade.LogicalSeq = 2
	tlsDowngrade.URL = strings.Replace(tlsSrv.URL, "https://", "http://", 1) + "/"
	if blocked := fetchCall(t, epTLS, tlsDowngrade); blocked.ActualSent || blocked.StopReason != "fetch_outside_origin" {
		t.Fatalf("HTTPS downgrade was not blocked: %+v", blocked)
	}
}

func TestHTTPFetchDeadPortFastFailAndCircuitBreaker(t *testing.T) {
	var hits atomic.Int32
	blackhole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-r.Context().Done()
	}))
	defer blackhole.Close()

	_, ctx, identity, _ := fetchFixture(t, blackhole.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	base, _ := url.Parse(blackhole.URL + "/")
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, true, &webAdmissionLimit{networkTimeout: 60 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	start := time.Now()
	for seq := int64(1); seq <= 3; seq++ {
		res := fetchCall(t, ep, webevidence.FetchRequest{
			ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: seq,
			ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
			Method: http.MethodGet, URL: fmt.Sprintf("%s/%d", blackhole.URL, seq),
		})
		if res.Response != nil || res.StopReason == "" {
			t.Fatalf("expected dead-port error at seq=%d, got %+v", seq, res)
		}
	}
	if hits.Load() != 6 || time.Since(start) > 2*time.Second {
		t.Fatalf("dead port retry/backoff exceeded lightweight bound: hits=%d elapsed=%v", hits.Load(), time.Since(start))
	}
	tripped := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 4,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: blackhole.URL + "/4",
	})
	if tripped.ActualSent || tripped.StopReason != "fetch_circuit_open" || hits.Load() != 6 {
		t.Fatalf("expected circuit breaker on 4th dead attempt, got %+v hits=%d", tripped, hits.Load())
	}
}

func TestHTTPFetchAlternateSchemeLocksHTTPSAfter503ThenNetworkRetryFailure(t *testing.T) {
	var hits atomic.Int32
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.SetLinger(0)
				}
				_ = conn.Close()
			}
		}
	}))
	defer tlsSrv.Close()

	_, ctx, identity, _ := fetchFixture(t, tlsSrv.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	// Use http:// base with alternate=true so initial httpsLocked=false.
	httpBase, _ := url.Parse(strings.Replace(tlsSrv.URL, "https://", "http://", 1) + "/")
	b.task.Payload, _ = json.Marshal(map[string]any{
		"http_fetch_profile": webevidence.FetchProfile,
		"endpoints":          []Endpoint{{IP: "127.0.0.1", Port: func() int { var p int; fmt.Sscanf(httpBase.Port(), "%d", &p); return p }(), URL: ""}},
		"max_requests":       16,
	})
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", httpBase, true, &webAdmissionLimit{networkTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	// Attempt 1 hits HTTPS 503, then retries fail with network reset (StopReason=fetch_retry_exhausted).
	reqRaw, _ := json.Marshal(webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: httpBase.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: tlsSrv.URL + "/",
	})
	httpReq, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewReader(reqRaw))
	httpReq.Header.Set("Authorization", "Bearer "+ep.Token)
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	var res webevidence.FetchResponse
	if err = json.NewDecoder(resp.Body).Decode(&res); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if res.Response != nil || res.StopReason != "fetch_retry_exhausted" {
		t.Fatalf("expected fetch_retry_exhausted after 503 then resets, got %+v", res)
	}
	// Because HTTPS already produced a real 503 response, HTTP downgrade on the same host:port MUST be blocked.
	downgrade := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 2,
		ConnectIP: "127.0.0.1", Host: httpBase.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: httpBase.String(),
	})
	if downgrade.ActualSent || downgrade.StopReason != "fetch_outside_origin" {
		t.Fatalf("HTTP downgrade escaped lock after HTTPS 503 + retry failures: %+v", downgrade)
	}
}

func TestHTTPFetchFirstTransientResetRetriesAndSucceeds(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					if tcp, ok := conn.(*net.TCPConn); ok {
						_ = tcp.SetLinger(0)
					}
					_ = conn.Close()
				}
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "recovered-on-retry")
	}))
	defer srv.Close()

	_, ctx, identity, _ := fetchFixture(t, srv.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	base, _ := url.Parse(srv.URL + "/")
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{networkTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	res := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: srv.URL + "/",
	})
	if res.Response == nil || res.Response.StatusCode != 200 || string(res.Response.Body) != "recovered-on-retry" || hits.Load() != 2 {
		t.Fatalf("explicit HTTP entry did not recover from first transient reset: hits=%d res=%+v", hits.Load(), res)
	}
}

func TestHTTPFetchRespondedHostDoesNotTripCircuitAfterThreeTimeouts(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/slow") {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	_, ctx, identity, _ := fetchFixture(t, srv.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	base, _ := url.Parse(srv.URL + "/")
	// Use noRetry=true so each /slow path fails immediately after 1 wire timeout instead of 4 retries.
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{networkTimeout: 50 * time.Millisecond, noRetry: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	first := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: srv.URL + "/ok",
	})
	if first.Response == nil || first.Response.StatusCode != 200 {
		t.Fatalf("initial OK failed: %+v", first)
	}
	for seq := int64(2); seq <= 4; seq++ {
		slow := fetchCall(t, ep, webevidence.FetchRequest{
			ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: seq,
			ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
			Method: http.MethodGet, URL: fmt.Sprintf("%s/slow/%d", srv.URL, seq),
		})
		if slow.Response != nil {
			t.Fatalf("expected timeout on slow path %d, got %+v", seq, slow)
		}
	}
	valid := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 5,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: srv.URL + "/valid",
	})
	if valid.Response == nil || valid.Response.StatusCode != 200 || valid.StopReason == "fetch_circuit_open" {
		t.Fatalf("responded host wrongly tripped permanent circuit breaker: %+v", valid)
	}
}

func TestHTTPFetchLargeBrowserSubresourceGzipAndBrotli(t *testing.T) {
	rawJS := bytes.Repeat([]byte("console.log('large-spa-bundle-chunk');\n"), 70000) // ~2.60 MiB > MaxBody (2 MiB)
	if len(rawJS) <= webevidence.MaxBody || len(rawJS) >= webevidence.MaxBrowserResourceBody {
		t.Fatalf("unexpected fixture size: %d", len(rawJS))
	}
	var gzBuf, brBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(rawJS)
	_ = gw.Close()
	bw := brotli.NewWriter(&brBuf)
	_, _ = bw.Write(rawJS)
	_ = bw.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		switch r.URL.Path {
		case "/bundle.gz.js":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzBuf.Bytes())
		case "/bundle.br.js":
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write(brBuf.Bytes())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer target.Close()

	_, ctx, identity, _ := fetchFixture(t, target.URL+"/")
	base, _ := url.Parse(target.URL + "/")
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{maxResponseBody: webevidence.MaxBrowserResourceBody})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	for i, path := range []string{"/bundle.gz.js", "/bundle.br.js"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target.URL+path, nil)
		res, doErr := ep.DoWithResponseLimit(req, identity, int64(i+1), "127.0.0.1", "127.0.0.1", webevidence.MaxBrowserResourceBody)
		if doErr != nil || res.Response == nil || res.Response.Completeness != "full" || res.Response.DecodedBytes != len(rawJS) || res.Response.BodySHA256 != webevidence.SHA256(rawJS) {
			t.Fatalf("large browser bundle %s failed: err=%v res=%+v", path, doErr, res)
		}
	}

	// Ordinary (non-browser-subresource) scope without MaxResponseBody still enforces 2 MiB MaxBody.
	ordinaryIdentity := identity
	ordinaryIdentity.EntryID = "ordinary-entry"
	epOrd, closeOrd, err := startHTTPFetch(ctx, ordinaryIdentity, "127.0.0.1", base, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeOrd()
	reqOrd, _ := http.NewRequestWithContext(ctx, http.MethodGet, target.URL+"/bundle.br.js", nil)
	resOrd, doErr := epOrd.DoWithResponseLimit(reqOrd, ordinaryIdentity, 1, "127.0.0.1", "127.0.0.1", webevidence.MaxBrowserResourceBody)
	if doErr != nil || resOrd.Response == nil || resOrd.Response.Completeness != "partial" || resOrd.Response.DecodedBytes != webevidence.MaxBody {
		t.Fatalf("ordinary scope bypassed 2 MiB limit: err=%v res=%+v", doErr, resOrd)
	}
}

func TestHTTPFetchConcurrentOutOfOrderAndEvictedReplay(t *testing.T) {
	var hits, active, peak atomic.Int32
	gate := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/slow-1" {
			<-gate
		}
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	defer target.Close()

	a, ctx, identity, _ := fetchFixture(t, target.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	b.fetchRequestLimit = 64
	base, _ := url.Parse(target.URL + "/")
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{maxRequests: 64, networkTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	// Warm healthy fast-nomiss concurrency (conc=2).
	warm := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: target.URL + "/warm",
	})
	if warm.Response == nil || warm.Response.StatusCode != 200 {
		t.Fatalf("warm failed: %+v", warm)
	}

	// Send LogicalSeq 2..25 concurrently in reverse order so higher sequences
	// complete before lower sequences, while /slow-1 (seq=2) is held open.
	const total = 24
	results := make([]webevidence.FetchResponse, total)
	var wg sync.WaitGroup
	for i := total - 1; i >= 0; i-- {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			seq := int64(idx + 2)
			path := fmt.Sprintf("/asset-%d.js", seq)
			if seq == 2 {
				path = "/slow-1"
			}
			results[idx] = fetchCall(t, ep, webevidence.FetchRequest{
				ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: seq,
				ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
				Method: http.MethodGet, URL: target.URL + path,
			})
		}(i)
	}
	time.Sleep(250 * time.Millisecond)
	close(gate)
	wg.Wait()

	for idx, res := range results {
		if res.Response == nil || res.Response.StatusCode != 200 || res.StopReason != "" {
			t.Fatalf("seq=%d failed: %+v", idx+2, res)
		}
	}
	if peak.Load() < 2 {
		t.Fatalf("expected single fast-nomiss scope to use conc=2, got peak=%d", peak.Load())
	}

	// Concurrent duplicate LogicalSeq must execute once on the wire and replay idempotently.
	beforeDup := hits.Load()
	var dupWG sync.WaitGroup
	dupRes := make([]webevidence.FetchResponse, 2)
	for i := 0; i < 2; i++ {
		dupWG.Add(1)
		go func(idx int) {
			defer dupWG.Done()
			dupRes[idx] = fetchCall(t, ep, webevidence.FetchRequest{
				ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 26,
				ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
				Method: http.MethodGet, URL: target.URL + "/dup",
			})
		}(i)
	}
	dupWG.Wait()
	if hits.Load()-beforeDup != 1 {
		t.Fatalf("duplicate concurrent seq hit target %d times, want 1", hits.Load()-beforeDup)
	}
	if dupRes[0].ActualSent == dupRes[1].ActualSent {
		t.Fatalf("expected one ActualSent=true and one replay ActualSent=false, got %v %v", dupRes[0].ActualSent, dupRes[1].ActualSent)
	}

	// Replaying an evicted older sequence (seq=1) must still fail closed with fetch_sequence_evicted.
	evicted := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: target.URL + "/warm",
	})
	if evicted.ActualSent || evicted.StopReason != "fetch_sequence_evicted" {
		t.Fatalf("evicted replay was not rejected: %+v", evicted)
	}
	_ = a
}

func TestHTTPFetchQueueWaitDoesNotConsumeWireSlotTimeout(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(180 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "chunk")
	}))
	defer target.Close()

	_, ctx, identity, _ := fetchFixture(t, target.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateSafe // conc=1: strictly serialized on the wire
	base, _ := url.Parse(target.URL + "/")
	// Per-wire attempt timeout is 400ms, while 6 queued requests need ~1.1s total under page ctx.
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{networkTimeout: 400 * time.Millisecond, maxRequests: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	pageCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(pageCtx, http.MethodGet, fmt.Sprintf("%s/chunk-%d.js", target.URL, idx), nil)
			res, doErr := ep.Do(req, identity, int64(idx+1), "127.0.0.1", "127.0.0.1")
			if doErr != nil {
				errs[idx] = doErr
				return
			}
			if res.Response == nil || res.Response.StatusCode != 200 {
				errs[idx] = fmt.Errorf("stop=%s", res.StopReason)
			}
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("queued chunk %d failed: %v", i, e)
		}
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

type peekRejectPlainListener struct {
	net.Listener
	accepted  *atomic.Int32
	plainHits *atomic.Int32
}

func (l *peekRejectPlainListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.accepted.Add(1)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var first [1]byte
		n, readErr := conn.Read(first[:])
		_ = conn.SetReadDeadline(time.Time{})
		if readErr == nil && n == 1 && first[0] != 0x16 {
			l.plainHits.Add(1)
			conn.Close()
			continue
		}
		return &prefixConn{Conn: conn, prefix: first[:n]}, nil
	}
}

func TestHTTPFetchQueuedPlainHTTPBlockedAfterConcurrentHTTPSLock(t *testing.T) {
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted, plainHits atomic.Int32
	tlsStarted := make(chan struct{})
	releaseHTTPS := make(chan struct{})
	var startedOnce sync.Once

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			plainHits.Add(1)
			http.Error(w, "plain http reached handler", http.StatusBadRequest)
			return
		}
		startedOnce.Do(func() { close(tlsStarted) })
		<-releaseHTTPS
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "https-ok")
	}))
	srv.Listener = &peekRejectPlainListener{Listener: rawLn, accepted: &accepted, plainHits: &plainHits}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(rawLn.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	a, ctx, identity, _ := fetchFixture(t, srv.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateSafe // conc=1
	httpBase, _ := url.Parse(strings.Replace(srv.URL, "https://", "http://", 1) + "/")
	b.task.Payload, _ = json.Marshal(map[string]any{
		"http_fetch_profile": webevidence.FetchProfile,
		"endpoints":          []Endpoint{{IP: "127.0.0.1", Port: port, URL: ""}},
		"max_requests":       16,
	})
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", httpBase, true, &webAdmissionLimit{networkTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	var scope *httpFetch
	a.httpFetches.mu.Lock()
	for s := range a.httpFetches.scopes {
		if s.identity == identity {
			scope = s
			break
		}
	}
	a.httpFetches.mu.Unlock()
	if scope == nil {
		t.Fatal("missing httpFetch scope")
	}

	var httpsRes, httpRes webevidence.FetchResponse
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		httpsRes = fetchCall(t, ep, webevidence.FetchRequest{
			ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
			ConnectIP: "127.0.0.1", Host: httpBase.Host, SNI: "127.0.0.1",
			Method: http.MethodGet, URL: srv.URL + "/slow-tls",
		})
	}()

	select {
	case <-tlsStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("https request did not reach server")
	}

	// Queue plain http:// concurrently on the same host:port while https:// holds conc=1.
	wg.Add(1)
	go func() {
		defer wg.Done()
		httpRes = fetchCall(t, ep, webevidence.FetchRequest{
			ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 2,
			ConnectIP: "127.0.0.1", Host: httpBase.Host, SNI: "127.0.0.1",
			Method: http.MethodGet, URL: httpBase.String() + "plain-queued",
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		scope.stateMu.Lock()
		_, queued := scope.inFlight[2]
		scope.stateMu.Unlock()
		if queued {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)

	close(releaseHTTPS)
	wg.Wait()

	if httpsRes.Response == nil || httpsRes.Response.StatusCode != http.StatusOK {
		t.Fatalf("expected https request to succeed with 200, got %+v", httpsRes)
	}
	if httpRes.Response != nil || httpRes.ActualSent || httpRes.StopReason != "https to http downgrade blocked" {
		t.Fatalf("queued http request was not blocked after https lock: %+v", httpRes)
	}
	if plainHits.Load() != 0 || accepted.Load() != 1 {
		t.Fatalf("plain http touched wire after https lock: plainHits=%d accepted=%d", plainHits.Load(), accepted.Load())
	}
}

func TestHTTPFetchConc2PlainDialBlockedAfterConcurrentHTTPSLock(t *testing.T) {
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted, plainHits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			plainHits.Add(1)
			http.Error(w, "plain http reached handler", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "https-ok")
	}))
	srv.Listener = &peekRejectPlainListener{Listener: rawLn, accepted: &accepted, plainHits: &plainHits}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(rawLn.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	a, ctx, identity, _ := fetchFixture(t, srv.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast // conc=2 when healthy
	httpBase, _ := url.Parse(strings.Replace(srv.URL, "https://", "http://", 1) + "/")
	b.task.Payload, _ = json.Marshal(map[string]any{
		"http_fetch_profile": webevidence.FetchProfile,
		"endpoints":          []Endpoint{{IP: "127.0.0.1", Port: port, URL: ""}},
		"max_requests":       16,
	})
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", httpBase, true, &webAdmissionLimit{networkTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	var scope *httpFetch
	a.httpFetches.mu.Lock()
	for s := range a.httpFetches.scopes {
		if s.identity == identity {
			scope = s
			break
		}
	}
	a.httpFetches.mu.Unlock()
	if scope == nil {
		t.Fatal("missing httpFetch scope")
	}
	scope.owner.fetchHealthy.Store(true)
	if scope.owner.fetchConcurrency(webevidence.HTTPRateFast) != 2 {
		t.Fatalf("expected conc=2 on healthy fast-nomiss owner")
	}

	plainDialing := make(chan struct{})
	releasePlainDial := make(chan struct{})
	var dialCalls atomic.Int32
	scope.dialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		if dialCalls.Add(1) == 1 {
			close(plainDialing)
			select {
			case <-releasePlainDial:
			case <-dialCtx.Done():
				return nil, dialCtx.Err()
			}
		}
		return (&net.Dialer{}).DialContext(dialCtx, network, addr)
	}

	var httpRes webevidence.FetchResponse
	httpDone := make(chan struct{})
	go func() {
		defer close(httpDone)
		httpRes = fetchCall(t, ep, webevidence.FetchRequest{
			ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 1,
			ConnectIP: "127.0.0.1", Host: httpBase.Host, SNI: "127.0.0.1",
			Method: http.MethodGet, URL: httpBase.String() + "plain-paused-in-dial",
		})
	}()

	select {
	case <-plainDialing:
	case <-time.After(2 * time.Second):
		t.Fatal("plain http request did not reach borrowConn dial stage")
	}

	// While plain HTTP is paused inside borrowConn dial, concurrent HTTPS succeeds under conc=2 and locks HTTPS.
	httpsRes := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 2,
		ConnectIP: "127.0.0.1", Host: httpBase.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: srv.URL + "/lock-https",
	})
	if httpsRes.Response == nil || httpsRes.Response.StatusCode != http.StatusOK || !scope.isHTTPSLocked() {
		close(releasePlainDial)
		t.Fatalf("concurrent https request failed to lock HTTPS: %+v locked=%v", httpsRes, scope.isHTTPSLocked())
	}

	// Release the paused plain HTTP dial: it must be blocked before req.Write and send 0 wire bytes.
	close(releasePlainDial)
	<-httpDone

	if httpRes.Response != nil || httpRes.ActualSent || httpRes.StopReason != "https to http downgrade blocked" {
		t.Fatalf("dial-paused plain http was not blocked after https lock: %+v", httpRes)
	}
	if plainHits.Load() != 0 {
		t.Fatalf("plain http wrote bytes to wire after https lock: plainHits=%d", plainHits.Load())
	}
}
