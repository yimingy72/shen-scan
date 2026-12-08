package agent

// Regressions for the local admission 503 observed in the FULL2 cloud run.
//
// The field failure was not a slot that merely expired inside the final 25ms:
// every failing asset had just received a 200 grant, and when the PostgreSQL
// clock sample was slower than the 85ms sample bound the Agent omitted the
// whole /http-permit query. Control therefore returned the legacy response
// without the negotiated arrival/completion stamps, and creditPermit's
// fail-closed check turned that into a terminal /admit 503 even though the
// committed lease was still valid. These tests keep the grant query (and thus
// the stamps) independent from the sample, keep the already-correct renewal
// path for expired/margin slots, and pin terminal rejections so they cannot
// become retry loops.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
)

type edgePermitFixture struct {
	agent    *Agent
	control  *httptest.Server
	permits  atomic.Int32
	clock    atomic.Int32
	arrivals atomic.Int32
	lead     atomic.Value
	// grant builds the permit response. It runs after the request was decoded.
	grant func(call int32, request queryRequest, w http.ResponseWriter)
}

type queryRequest struct {
	Values url.Values
	Credit httpcredit.Request
	Seq    int64
}

func newEdgePermitFixture(t *testing.T, grant func(call int32, request queryRequest, w http.ResponseWriter)) *edgePermitFixture {
	t.Helper()
	f := &edgePermitFixture{agent: newHTTPXTestAgent(t, "unused"), grant: grant}
	f.lead.Store("")
	f.control = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/http-clock":
			f.clock.Add(1)
			http.Error(w, "clock sample unavailable", http.StatusServiceUnavailable)
		case "/api/tasks/edge/http-permit":
			call := f.permits.Add(1)
			var request struct {
				Credit httpcredit.Request `json:"credit"`
				Seq    string             `json:"request_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			if request.Credit.LeaseID != "" {
				json.NewEncoder(w).Encode(map[string]any{"settled": true})
				return
			}
			seq, err := strconv.ParseInt(request.Seq, 10, 64)
			if err != nil {
				t.Error(err)
				return
			}
			f.lead.Store(r.URL.Query().Get("lead_ms"))
			if r.URL.Query().Get("arrival_version") == strconv.Itoa(httpcredit.ClockArrivalVersion) {
				f.arrivals.Add(1)
			}
			f.grant(call, queryRequest{Values: r.URL.Query(), Credit: request.Credit, Seq: seq}, w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.control.Close)
	f.agent.client.baseURL = f.control.URL
	return f
}

func (f *edgePermitFixture) grantLease(w http.ResponseWriter, request queryRequest, start time.Time, stamps bool) {
	now := time.Now().UTC()
	lease := httpcredit.Lease{
		IssuerNonce: request.Credit.IssuerNonce, SessionPool: request.Credit.SessionPool,
		ID:       fmt.Sprintf("edge-lease-%d", request.Seq),
		SeqStart: request.Seq, SeqEnd: request.Seq, Count: 1,
		Start: start, Until: start.Add(httpcredit.Window),
		IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds(),
		ClockDomain: "edge-domain",
	}
	response := map[string]any{"granted": true, "server_time": now, "credit": lease}
	if stamps {
		response["server_arrival"] = now
		response["server_completed"] = now
	}
	json.NewEncoder(w).Encode(response)
}

func (f *edgePermitFixture) taskContext(t *testing.T, task Task) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.agent.withHTTPBudget(context.Background(), task), 5*time.Second)
	t.Cleanup(cancel)
	t.Cleanup(func() { settleHTTPBudget(ctx) })
	return ctx
}

func edgePayload(t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"endpoints":             []Endpoint{{IP: "127.0.0.2", URL: "http://credit.test/"}},
		"web_execution_profile": "full",
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func beginEdgeAdmission(t *testing.T, ctx context.Context) (string, string, func()) {
	t.Helper()
	base, err := url.Parse("http://credit.test/")
	if err != nil {
		t.Fatal(err)
	}
	endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "edge", "127.0.0.2", base, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	return endpoint, token, closeAdmission
}

func postEdgeAdmission(ctx context.Context, endpoint, token string) (int, string, map[string]int64, error) {
	body, err := json.Marshal(map[string]any{"id": "edge", "url": "http://credit.test/", "wait": true})
	if err != nil {
		return 0, "", nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, "", nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, "", nil, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
	var permission map[string]int64
	_ = json.Unmarshal(raw, &permission)
	return response.StatusCode, strings.TrimSpace(string(raw)), permission, nil
}

// Field reproduction: the clock sample fails, so there is no pre-grant anchor.
// The task still negotiated the arrival capability, so the grant request must
// ask for the two stamps; Control only returns them when asked. On the old
// wiring the query was dropped with the sample and the Agent returned
// "negotiated arrival stamps missing" (a terminal /admit 503). The fixed
// wiring negotiates the stamps and then falls back to the legacy slot mapping
// because there is no sample to anchor it.
func TestHTTPCreditArrivalNegotiationSurvivesClockSampleFailure(t *testing.T) {
	var f *edgePermitFixture
	f = newEdgePermitFixture(t, func(_ int32, request queryRequest, w http.ResponseWriter) {
		if got := request.Values.Get("clock_version"); got != strconv.Itoa(httpcredit.ClockVersion) {
			t.Errorf("arrival negotiation omitted the clock version: %q", got)
		}
		stamps := request.Values.Get("arrival_version") == strconv.Itoa(httpcredit.ClockArrivalVersion)
		f.grantLease(w, request, time.Now().UTC().Add(30*time.Millisecond), stamps)
	})
	task := Task{
		ID: "edge", Type: "http", AttemptNo: 1, Payload: edgePayload(t),
		HTTPCreditVersion: 1, HTTPClockVersion: httpcredit.ClockVersion, HTTPArrivalVersion: httpcredit.ClockArrivalVersion,
	}
	ctx := f.taskContext(t, task)
	endpoint, token, closeAdmission := beginEdgeAdmission(t, ctx)
	defer closeAdmission()

	status, body, permission, err := postEdgeAdmission(ctx, endpoint, token)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || permission["valid_for_ms"] <= 0 {
		t.Fatalf("clock-sample failure still terminated before a usable window: status=%d body=%q valid=%d", status, body, permission["valid_for_ms"])
	}
	if f.clock.Load() != 1 {
		t.Fatalf("clock sample was not attempted: %d", f.clock.Load())
	}
	if f.permits.Load() != 1 || f.arrivals.Load() != 1 {
		t.Fatalf("arrival capability was not negotiated independently of the sample: permits=%d arrivals=%d", f.permits.Load(), f.arrivals.Load())
	}
	// Without a usable sample there is no measured lead to add; the grant keeps
	// the legacy server_time-relative timing.
	if got, _ := f.lead.Load().(string); got != "" {
		t.Fatalf("sample-less grant invented a departure lead: %q", got)
	}
	t.Logf("permits=%d arrival_queries=%d clock_samples=%d valid_for_ms=%d", f.permits.Load(), f.arrivals.Load(), f.clock.Load(), permission["valid_for_ms"])
}

// A slot that is already outside its window is burned locally and a new lease
// is requested; the helper receives the fresh window, never the stale grant.
func TestHTTPCreditExpiredSlotRenewsBeforeHelperSeesRejection(t *testing.T) {
	var f *edgePermitFixture
	f = newEdgePermitFixture(t, func(call int32, request queryRequest, w http.ResponseWriter) {
		start := time.Now().UTC().Add(10 * time.Millisecond)
		if call == 1 {
			start = time.Now().UTC().Add(-200 * time.Millisecond) // until 110ms in the past
		}
		f.grantLease(w, request, start, false)
	})
	task := Task{ID: "edge", Type: "http", AttemptNo: 1, Payload: edgePayload(t), HTTPCreditVersion: 1}
	ctx := f.taskContext(t, task)
	endpoint, token, closeAdmission := beginEdgeAdmission(t, ctx)
	defer closeAdmission()

	status, body, permission, err := postEdgeAdmission(ctx, endpoint, token)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || permission["valid_for_ms"] <= 0 {
		t.Fatalf("expired slot became a terminal helper failure: status=%d body=%q valid=%d", status, body, permission["valid_for_ms"])
	}
	if f.permits.Load() != 2 {
		t.Fatalf("expired slot was not renewed exactly once: permits=%d", f.permits.Load())
	}
	t.Logf("permits=%d valid_for_ms=%d", f.permits.Load(), permission["valid_for_ms"])
}

// Control communicates a temporarily exhausted window with 200 +
// retry_after_ms, not a 409. That is the retryable path and must stay retried.
func TestHTTPCreditNoWindowRetryAfterIsRetried(t *testing.T) {
	var f *edgePermitFixture
	f = newEdgePermitFixture(t, func(call int32, request queryRequest, w http.ResponseWriter) {
		if call == 1 {
			json.NewEncoder(w).Encode(map[string]any{"granted": false, "retry_after_ms": 10})
			return
		}
		f.grantLease(w, request, time.Now().UTC().Add(10*time.Millisecond), false)
	})
	task := Task{ID: "edge", Type: "http", AttemptNo: 1, Payload: edgePayload(t), HTTPCreditVersion: 1}
	ctx := f.taskContext(t, task)
	endpoint, token, closeAdmission := beginEdgeAdmission(t, ctx)
	defer closeAdmission()

	status, body, permission, err := postEdgeAdmission(ctx, endpoint, token)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || permission["valid_for_ms"] <= 0 {
		t.Fatalf("retry_after window was not retried: status=%d body=%q", status, body)
	}
	if f.permits.Load() != 2 {
		t.Fatalf("retry_after window was not renewed exactly once: permits=%d", f.permits.Load())
	}
}

// A credit 409 is a permanent rejection for this lease/sequence: budget,
// segment, stale execution and replay reasons do not become true by asking
// again. The helper must see one terminal answer, not a retry loop.
func TestHTTPCreditTerminalConflictIsNotRetried(t *testing.T) {
	f := newEdgePermitFixture(t, func(_ int32, request queryRequest, w http.ResponseWriter) {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"error": "HTTP credit budget exhausted"})
	})
	task := Task{ID: "edge", Type: "http", AttemptNo: 1, Payload: edgePayload(t), HTTPCreditVersion: 1}
	ctx := f.taskContext(t, task)
	endpoint, token, closeAdmission := beginEdgeAdmission(t, ctx)
	defer closeAdmission()

	status, body, _, err := postEdgeAdmission(ctx, endpoint, token)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusServiceUnavailable || body != "admission rejected by control" {
		t.Fatalf("permanent conflict was not surfaced as a bounded terminal reason: status=%d body=%q", status, body)
	}
	if f.permits.Load() != 1 {
		t.Fatalf("permanent conflict was retried: permits=%d", f.permits.Load())
	}
}

// The legacy (<25ms margin) path already burned unusable grants and renewed;
// this keeps that edge covered next to the credit path.
func TestHTTPLegacyPermitMarginRenewsInsteadOfIssuingExpiredWindow(t *testing.T) {
	var permits atomic.Int32
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tasks/edge/http-permit" {
			http.NotFound(w, r)
			return
		}
		if permits.Add(1) == 1 {
			now := time.Now().UTC()
			json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(20 * time.Millisecond)})
			return
		}
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(500 * time.Millisecond)})
	}))
	defer control.Close()
	a := newHTTPXTestAgent(t, "unused")
	a.client.baseURL = control.URL
	task := Task{ID: "edge", Type: "http", AttemptNo: 1, Payload: edgePayload(t)}
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), task), 5*time.Second)
	defer cancel()
	defer settleHTTPBudget(ctx)
	base, _ := url.Parse("http://credit.test/")
	endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "edge", "127.0.0.2", base, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	status, body, permission, err := postEdgeAdmission(ctx, endpoint, token)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || permission["valid_for_ms"] <= 0 {
		t.Fatalf("legacy <25ms margin became terminal: status=%d body=%q", status, body)
	}
	if permits.Load() != 2 {
		t.Fatalf("legacy margin was not renewed exactly once: permits=%d", permits.Load())
	}
}

func TestHTTPAdmissionFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		reason string
	}{
		{"pending", httpadmission.ErrPending, http.StatusTooManyRequests, "pending"},
		{"expired", fmt.Errorf("%w: no usable slot", errCreditExpired), http.StatusServiceUnavailable, "admission window expired"},
		{"budget", fmt.Errorf("HTTP admission: %w", context.DeadlineExceeded), http.StatusServiceUnavailable, "admission budget exhausted"},
		{"canceled", fmt.Errorf("HTTP admission: %w", context.Canceled), http.StatusServiceUnavailable, "admission canceled"},
		{"protocol", fmt.Errorf("%w: stamps", errCreditArrivalStampMissing), http.StatusServiceUnavailable, "admission protocol error"},
		{"control", fmt.Errorf("HTTP credit: %w", &controlAPIError{http.StatusConflict, "control API 409 Conflict: budget"}), http.StatusServiceUnavailable, "admission rejected by control"},
		{"other", errors.New("unexpected"), http.StatusServiceUnavailable, "admission failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, reason := localAdmissionFailureStatus(tc.err)
			if status != tc.status || reason != tc.reason {
				t.Fatalf("got %d %q want %d %q", status, reason, tc.status, tc.reason)
			}
		})
	}
}

func TestHTTPCreditRetryStopsAtCallerDeadline(t *testing.T) {
	var permits atomic.Int32
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"granted": false, "retry_after_ms": 5000})
	}))
	defer control.Close()
	a := newHTTPXTestAgent(t, "unused")
	a.client.baseURL = control.URL
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "deadline", Type: "http", AttemptNo: 1, HTTPCreditVersion: 1}), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("retry did not stop at the caller deadline: %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("bounded retry exceeded the caller deadline: %s", elapsed)
	}
	if permits.Load() != 1 {
		t.Fatalf("deadline caused an extra permit: %d", permits.Load())
	}
}
