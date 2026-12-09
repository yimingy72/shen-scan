package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

func TestActiveExactReplayAndNetworkCircuit(t *testing.T) {
	var hits atomic.Int32
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, r.URL.RequestURI()+r.Header.Get("X-Variant"))
	})
	input.WebScanOptions = &webevidence.WebScanOptions{PassiveMatcherProfile: webevidence.PassiveIRProfile}
	target, _ := url.Parse(input.Active.EntryURL)
	create := func() *activeTransport {
		t.Helper()
		transport, err := newActiveTransport(context.Background(), input, target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { transport.close() })
		return transport
	}
	fetch := func(transport *activeTransport, path, variant string) error {
		r, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL+path, nil)
		r.Header.Set("X-Variant", variant)
		response, err := (&activeUnitTransport{activeTransport: transport, cacheEnabled: true}).RoundTrip(r)
		if err == nil {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
		return err
	}
	first := create()
	for _, request := range [][2]string{{"/one?q=1", "a"}, {"/one?q=1", "a"}, {"/one?q=1", "b"}, {"/one?q=2", "a"}} {
		if err := fetch(first, request[0], request[1]); err != nil {
			t.Fatal(err)
		}
	}
	used, retained := first.snapshot()
	if used != 3 || hits.Load() != 3 || !first.close() {
		t.Fatalf("wire/cache accounting: used=%d hits=%d", used, hits.Load())
	}
	input.Active.Responses = retained
	second := create()
	if err := fetch(second, "/one?q=1", "a"); err != nil {
		t.Fatal(err)
	}
	if used, _ := second.snapshot(); used != 0 || hits.Load() != 3 {
		t.Fatal("exact cross-segment request sent again")
	}
	if err := fetch(second, "/one?q=1", "c"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 4 || !second.close() {
		t.Fatal("different header identity reused a response")
	}

	// An unresponded dead origin trips errTargetUnreachable after 3 distinct failures.
	// Repeat failures at one URL count once; local admission errors break the run.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	input.Active.EntryURL = "http://" + listener.Addr().String()
	input.Active.Host = listener.Addr().String()
	listener.Close()
	target, _ = url.Parse(input.Active.EntryURL)
	input.Response = webevidence.Response{}
	input.Active.Responses = nil
	dead := create()
	for _, path := range []string{"/repeat", "/repeat", "/second"} {
		if err := fetch(dead, path, "a"); err == nil {
			t.Fatal("offline target responded")
		}
	}
	if dead.stopError() != nil || dead.consecutiveNetErrors != 2 {
		t.Fatal("same URL counted twice")
	}
	if err := fetch(dead, "/third", "a"); err == nil || !errors.Is(dead.stopError(), errTargetUnreachable) {
		t.Fatal("three distinct network failures did not trip circuit")
	}
	if networkActiveError(&activeAdmissionError{io.EOF}) || networkActiveError(context.Canceled) {
		t.Fatal("local failure classified as target failure")
	}
	if !networkActiveError(webevidence.FetchError("fetch_retry_exhausted")) || !networkActiveError(webevidence.FetchError("fetch_circuit_open")) {
		t.Fatal("exhausted/circuit fetch error must trip target_unreachable circuit")
	}
	dead.close()

	// Responsive site: once activeTransport observed a real HTTP response, 3 slow/reset
	// paths must NOT trip errTargetUnreachable and stop subsequent active probes.
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/reset") {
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
		fmt.Fprint(w, "live-ok")
	}))
	defer liveSrv.Close()
	liveParsed, _ := url.Parse(liveSrv.URL)
	target = liveParsed
	input.Active.EntryURL = liveSrv.URL
	input.Active.Host = liveParsed.Host
	input.Response = webevidence.Response{URL: liveSrv.URL, StatusCode: 200}
	input.Active.Responses = nil
	live := create()
	if err := fetch(live, "/ok", "a"); err != nil {
		t.Fatalf("initial responsive path failed: %v", err)
	}
	for _, p := range []string{"/reset1", "/reset2", "/reset3"} {
		if err := fetch(live, p, "a"); err == nil {
			t.Fatalf("reset path %s unexpectedly succeeded", p)
		}
	}
	if live.stopError() != nil {
		t.Fatalf("responsive active origin tripped circuit after 3 path resets: %v", live.stopError())
	}
	if err := fetch(live, "/after", "a"); err != nil {
		t.Fatalf("subsequent valid path failed after 3 path resets: %v", err)
	}
	live.close()

	// (a) Entry 200 -> first 3 active paths reset -> 4th valid path still executes.
	input.Response = webevidence.Response{URL: liveSrv.URL, ConnectIP: "127.0.0.1", Host: liveParsed.Host, StatusCode: 200}
	input.Active.Responses = nil
	entrySeeded := create()
	for _, p := range []string{"/reset-entry-1", "/reset-entry-2", "/reset-entry-3"} {
		if err := fetch(entrySeeded, p, "a"); err == nil {
			t.Fatalf("reset path %s unexpectedly succeeded", p)
		}
	}
	if entrySeeded.stopError() != nil {
		t.Fatalf("entry-200 transport tripped circuit on first 3 resets: %v", entrySeeded.stopError())
	}
	if err := fetch(entrySeeded, "/ok-entry-4", "a"); err != nil {
		t.Fatalf("4th valid path failed after entry 200 + 3 resets: %v", err)
	}
	entrySeeded.close()

	// (b) Previous segment 200 (with empty entry Response) -> new segment first 3 paths reset -> 4th path still executes.
	input.Response = webevidence.Response{}
	input.Active.Responses = []webevidence.Response{{URL: liveSrv.URL + "/prev-seg", ConnectIP: "127.0.0.1", Host: liveParsed.Host, StatusCode: 200}}
	prevSegSeeded := create()
	for _, p := range []string{"/reset-seg-1", "/reset-seg-2", "/reset-seg-3"} {
		if err := fetch(prevSegSeeded, p, "a"); err == nil {
			t.Fatalf("reset path %s unexpectedly succeeded", p)
		}
	}
	if prevSegSeeded.stopError() != nil {
		t.Fatalf("prior-segment-200 transport tripped circuit on first 3 resets: %v", prevSegSeeded.stopError())
	}
	if err := fetch(prevSegSeeded, "/ok-seg-4", "a"); err != nil {
		t.Fatalf("4th valid path failed after prior segment 200 + 3 resets: %v", err)
	}
	prevSegSeeded.close()

	for _, test := range []struct {
		status  int
		headers http.Header
		blocked bool
	}{
		{403, http.Header{}, false},
		{429, http.Header{"Retry-After": {"later"}}, false},
		{429, http.Header{"Retry-After": {"15"}}, true},
		{429, http.Header{"Retry-After": {time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)}}, true},
		{200, http.Header{"Cf-Mitigated": {"challenge"}}, true},
	} {
		if explicitActiveBlock(test.status, test.headers) != test.blocked {
			t.Fatalf("WAF classification: %+v", test)
		}
	}
	engine := fixtureEngine(t, `[]`, `[{"id":"one","http":[{"method":"GET","path":["{{BaseURL}}/one"],"matchers":[{"type":"word","words":["never"]}]}]},{"id":"two","http":[{"method":"GET","path":["{{BaseURL}}/two"],"matchers":[{"type":"word","words":["never"]}]}]}]`, `{"fingerprint":[]}`)
	blocked, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(403)
	})
	_, progress, err := executeActive(engine, blocked)
	if err != nil || progress.Complete || progress.StopReason != "target_blocked" || progress.Requests != 1 {
		t.Fatalf("WAF circuit lost explicit partial state: %+v %v", progress, err)
	}
}

func TestActiveRealSimpleRootsOnDynamicTarget(t *testing.T) {
	raw, err := os.ReadFile("third_party/fingers/resources/fingerprinthub_web.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := fb.DecodeRaw("resources/fingerprinthub_web.json.gz", raw)
	if err != nil {
		t.Fatal(err)
	}
	// The real corpus has 3130 strict simple roots: nginx has an extractor and
	// remains active alongside request-changing templates; neo4j's dynamic word
	// matcher also requires Neutron execution. Add three
	// stateless controls to exercise more than 3131 roots in one batch.
	var records []json.RawMessage
	if err = json.Unmarshal(decoded, &records); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		records = append(records, json.RawMessage(fmt.Sprintf(`{"id":"batch-control-%d","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["unknown-dynamic-page"]}]}]}`, i)))
	}
	decoded, _ = json.Marshal(records)
	engine := fixtureEngine(t, `[]`, string(decoded), `{"fingerprint":[]}`)
	var ids []string
	for _, u := range activeUnits(engine) {
		if engine.FingerPrintHub().IsSimpleRootTemplate(u.id) {
			ids = append(ids, u.id)
		}
	}
	if len(ids) != 3132 {
		t.Fatalf("simple templates=%d, want 3132", len(ids))
	}
	for _, seed := range []bool{false, true} {
		t.Run(fmt.Sprint("seed=", seed), func(t *testing.T) {
			var requests atomic.Int64
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Set-Cookie", "sid=abc")
				w.Header().Set("Cache-Control", "private, no-store")
				fmt.Fprint(w, "unknown-dynamic-page")
			})
			input.Active.RemainingRuleIDs = ids
			input.Active.SegmentMaxRequests = 1
			if seed {
				request, err := engine.FingerPrintHub().SimpleRootRequest(context.Background(), ids[0], input.Active.EntryURL)
				if err != nil {
					t.Fatal(err)
				}
				packet, err := httputil.DumpRequest(request, true)
				if err != nil {
					t.Fatal(err)
				}
				input.Active.Responses = []webevidence.Response{{URL: input.Active.EntryURL + "/", Host: input.Active.Host, StatusCode: 200, Completeness: "full", RequestRaw: string(packet), Headers: http.Header{"Set-Cookie": {"sid=abc"}, "Cache-Control": {"private, no-store"}}, Body: []byte("unknown-dynamic-page")}}
			}
			_, out, err := executeActive(engine, input)
			if err != nil {
				t.Fatal(err)
			}
			want := int64(1)
			if seed {
				want = 0
			}
			if !out.Complete || len(out.CompletedRuleIDs) != len(ids) || len(out.RemainingRuleIDs) != 0 || requests.Load() != want || out.Requests != int(want) {
				t.Fatalf("requests=%d complete=%v completed=%d remaining=%d stop=%s", requests.Load(), out.Complete, len(out.CompletedRuleIDs), len(out.RemainingRuleIDs), out.StopReason)
			}
			if !sort.StringsAreSorted(out.CompletedRuleIDs) {
				t.Fatal("completion order is unstable")
			}
		})
	}
}

func TestActiveUnreachableFastFail(t *testing.T) {
	var records []string
	for i := 0; i < 32; i++ {
		records = append(records, fmt.Sprintf(`{"id":"dead-%d","http":[{"method":"GET","path":["{{BaseURL}}/dead/%d"],"matchers":[{"type":"word","words":["never"]}]}]}`, i, i))
	}
	engine := fixtureEngine(t, `[]`, `[`+strings.Join(records, ",")+`]`, `{"fingerprint":[]}`)
	input, _ := activeFixture(t, activeTarget)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	input.Active.EntryURL = "http://" + listener.Addr().String()
	input.Active.Host = listener.Addr().String()
	listener.Close()
	_, out, err := executeActive(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete || out.StopReason != "target_unreachable" || out.Requests < 3 || out.Requests > 6 || len(out.RemainingRuleIDs) != 32 || len(out.CompletedRuleIDs) != 0 {
		t.Fatalf("unreachable result: %+v", out)
	}
}

func TestActiveConcurrentDedupAndAdmissionIdentity(t *testing.T) {
	var hits atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		w.Header().Set("Set-Cookie", "sid=abc")
		w.Header().Set("Cache-Control", "private, no-store")
		fmt.Fprint(w, "shared")
	})
	var mu sync.Mutex
	seen := map[int]string{}
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			URL string `json:"url"`
			Seq int    `json:"request_seq"`
		}
		if json.NewDecoder(r.Body).Decode(&p) != nil {
			t.Error("invalid permit request")
		}
		mu.Lock()
		if old, ok := seen[p.Seq]; ok && old != p.URL {
			t.Errorf("sequence %d mixed %q and %q", p.Seq, old, p.URL)
		}
		seen[p.Seq] = p.URL
		mu.Unlock()
		fmt.Fprint(w, `{"valid_for_ms":1000,"waited_ms":0}`)
	}))
	defer admission.Close()
	input.Active.AdmissionURL = admission.URL
	target, _ := url.Parse(input.Active.EntryURL)
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
			r, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL+fmt.Sprintf("/path/%d", i%3), nil)
			response, e := u.RoundTrip(r)
			if e != nil {
				t.Error(e)
				return
			}
			defer response.Body.Close()
			body, _ := io.ReadAll(response.Body)
			if !bytes.Equal(body, []byte("shared")) {
				t.Errorf("bad shared body: %q", body)
			}
		}(i)
	}
	wg.Wait()
	used, responses := transport.snapshot()
	if hits.Load() != 3 || used != 3 || len(responses) != 3 {
		t.Fatalf("dedup hits=%d used=%d responses=%d", hits.Load(), used, len(responses))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 {
		t.Fatalf("permit sequences: %v", seen)
	}
}

func TestActiveKeepAliveAndSeededPath(t *testing.T) {
	var hits, connections atomic.Int64
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Set-Cookie", "sid=abc")
		fmt.Fprint(w, "shared")
	}))
	target.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
	}
	target.Start()
	defer target.Close()
	input, _ := activeFixture(t, activeTarget)
	input.Active.EntryURL = target.URL
	parsed, _ := url.Parse(target.URL)
	input.Active.Host = parsed.Host
	input.Active.Responses = []webevidence.Response{{URL: target.URL + "/seeded", StatusCode: 200, Completeness: "full", Body: []byte("retained"), RequestRaw: "GET /seeded HTTP/1.1\r\nHost: " + parsed.Host + "\r\nUser-Agent: neutron\r\n\r\n"}}
	transport, err := newActiveTransport(context.Background(), input, parsed)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
	for _, path := range []string{"/seeded", "/one", "/two"} {
		r, _ := http.NewRequest(http.MethodGet, target.URL+path, nil)
		r.Header.Set("User-Agent", "neutron")
		response, err := u.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	if hits.Load() != 2 || connections.Load() != 1 {
		t.Fatalf("hits=%d connections=%d", hits.Load(), connections.Load())
	}
}

func TestActiveRootFailureAndEvidenceBudgetRemainIncomplete(t *testing.T) {
	engine := fixtureEngine(t, `[]`, `[{"id":"root","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["never"]}]}]}]`, `{"fingerprint":[]}`)
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		c, _, e := w.(http.Hijacker).Hijack()
		if e == nil {
			c.Close()
		}
	})
	_, out, err := executeActive(engine, input)
	if err != nil || out.Complete || len(out.CompletedRuleIDs) != 0 || len(out.RemainingRuleIDs) != 1 || out.Rules[0].Status != "failed" {
		t.Fatalf("root network failure completed: %+v %v", out, err)
	}
	target, _ := url.Parse(input.Active.EntryURL)
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	transport.evidenceBytes = webevidence.MaxMessage / 3
	u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
	r, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL, nil)
	if _, err = u.RoundTrip(r); err != errActiveEvidenceBudget {
		t.Fatalf("evidence budget: %v", err)
	}
	if used, _ := transport.snapshot(); used != 0 {
		t.Fatal("spent network budget without evidence capacity")
	}
}

func TestActiveIndependentConcurrencyAndBudget(t *testing.T) {
	var records []string
	for i := 0; i < 12; i++ {
		records = append(records, fmt.Sprintf(`{"id":"parallel-%d","http":[{"method":"GET","path":["{{BaseURL}}/parallel/%d"],"matchers":[{"type":"word","words":["parallel"]}]}]}`, i, i))
	}
	engine := fixtureEngine(t, `[]`, `[`+strings.Join(records, ",")+`]`, `{"fingerprint":[]}`)
	var running, peak atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		n := running.Add(1)
		defer running.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		fmt.Fprint(w, "parallel")
	})
	_, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || out.Requests != 12 || peak.Load() != 1 {
		t.Fatalf("parallel result: peak=%d complete=%v requests=%d err=%v", peak.Load(), out.Complete, out.Requests, err)
	}
	input.Active.SegmentMaxRequests = 3
	_, out, err = executeActive(engine, input)
	if err != nil || out.Complete || out.Requests != 3 || out.StopReason != "request_budget" || len(out.RemainingRuleIDs) != 9 {
		t.Fatalf("concurrent budget result: %+v %v", out, err)
	}
}

func TestActiveAdmissionRefreshUsesSameRequestIdentity(t *testing.T) {
	var hits atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "ok") })
	var waits []bool
	var mu sync.Mutex
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			URL  string `json:"url"`
			Seq  int    `json:"request_seq"`
			Wait bool   `json:"wait"`
		}
		if json.NewDecoder(r.Body).Decode(&p) != nil {
			t.Error("invalid permit payload")
		}
		if p.URL != input.Active.EntryURL+"/refresh" || p.Seq != 1 {
			t.Errorf("permit identity=%+v", p)
		}
		mu.Lock()
		waits = append(waits, p.Wait)
		mu.Unlock()
		fmt.Fprint(w, `{"valid_for_ms":1000,"waited_ms":0}`)
	}))
	defer admission.Close()
	input.Active.AdmissionURL = admission.URL
	target, _ := url.Parse(input.Active.EntryURL)
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	dial := transport.base.DialContext
	transport.base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, e := dial(ctx, network, addr)
		// Use the full allowed delivery window, then expire the received grant
		// during dial setup. Race instrumentation cannot consume a 5ms TTL.
		time.Sleep(1100 * time.Millisecond)
		return c, e
	}
	u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
	r, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL+"/refresh", nil)
	response, err := u.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(waits) != 2 || !waits[0] || waits[1] || hits.Load() != 1 {
		t.Fatalf("waits=%v hits=%d", waits, hits.Load())
	}
}

func TestActiveKeepAliveDoesNotHideAutomaticRetries(t *testing.T) {
	var hits atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			fmt.Fprint(w, "ok")
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	})
	input.Active.MaxRequests = 2
	input.Active.SegmentMaxRequests = 2
	target, _ := url.Parse(input.Active.EntryURL)
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
	for i := 0; i < 2; i++ {
		r, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/%d", input.Active.EntryURL, i), nil)
		response, err := u.RoundTrip(r)
		if i == 0 && err != nil {
			t.Fatal(err)
		}
		if i == 1 && err == nil {
			t.Fatal("EOF request became a successful response")
		}
		if response != nil {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
	}
	if used, _ := transport.snapshot(); used != 2 || hits.Load() != 2 {
		t.Fatalf("hidden retry: used=%d wire=%d", used, hits.Load())
	}
}
