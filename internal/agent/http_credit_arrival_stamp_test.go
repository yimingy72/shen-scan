package agent

// Round-5 review regression: an Agent that negotiated ClockArrivalVersion asks
// Control for two extra grant stamps, the request arrival and the post-commit
// completion. Both are part of the negotiated response, so a Control that
// advertised the capability but omits either one is a protocol failure, not a
// clock condition. The committed lease must be burned and the permit refused.
//
// Before this regression, a missing/zero completion stamp left local.clock nil
// and take() mapped the grant with the legacy grant-relative anchor. After a
// backward step between the server_time sample and the response that mapping
// opens before the persisted start (the reviewer's 50ms fixture opened 30ms
// early), so the legacy fallback silently consumed an unverifiable grant. The
// tests below pin the fail-closed behavior at creditPermit wiring, the wire
// (no target request) and the unnegotiated-legacy path.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
)

type arrivalStampMode int

const (
	stampPresent arrivalStampMode = iota
	stampZero
	stampAbsent
)

func (m arrivalStampMode) stamp(now time.Time) (time.Time, bool) {
	switch m {
	case stampPresent:
		return now, true
	case stampZero:
		return time.Time{}, true
	default:
		return time.Time{}, false
	}
}

// arrivalStampFixture is a Control stub that negotiates the clock and arrival
// versions and answers every grant with the selected stamp shapes.
type arrivalStampFixture struct {
	a                       *Agent
	arrival, completed      arrivalStampMode
	permitCalls, settleCall atomic.Int32
}

func newArrivalStampFixture(t *testing.T, arrival, completed arrivalStampMode) *arrivalStampFixture {
	t.Helper()
	f := &arrivalStampFixture{a: newHTTPXTestAgent(t, "unused"), arrival: arrival, completed: completed}
	const domain = "pg-arrival-stamp"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/http-clock":
			json.NewEncoder(w).Encode(httpcredit.Clock{Version: httpcredit.ClockVersion, Domain: domain, Server: time.Now().UTC()})
		case "/api/tasks/stamp/http-permit":
			var req struct {
				Credit httpcredit.Request `json:"credit"`
				Seq    string             `json:"request_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			if req.Credit.LeaseID != "" {
				f.settleCall.Add(1)
				json.NewEncoder(w).Encode(map[string]any{"settled": true})
				return
			}
			f.permitCalls.Add(1)
			seq, _ := strconv.ParseInt(req.Seq, 10, 64)
			now := time.Now().UTC()
			start := now.Add(20 * time.Millisecond)
			lease := httpcredit.Lease{
				IssuerNonce: req.Credit.IssuerNonce, SessionPool: req.Credit.SessionPool, ID: "stamp-lease",
				SeqStart: seq, SeqEnd: seq, Count: 1, Start: start, Until: start.Add(httpcredit.Window),
				IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: domain,
			}
			response := map[string]any{"granted": true, "server_time": now, "credit": lease}
			if stamp, ok := f.arrival.stamp(now); ok {
				response["server_arrival"] = stamp
			}
			if stamp, ok := f.completed.stamp(now); ok {
				response["server_completed"] = stamp
			}
			json.NewEncoder(w).Encode(response)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	f.a.client.baseURL = server.URL
	return f
}

func (f *arrivalStampFixture) taskContext(t *testing.T) (context.Context, *httpTaskBudget) {
	t.Helper()
	// A non-empty execution profile keeps the budget execution-scoped instead
	// of borrowing the session pool, so the test observes creditPermit's own
	// cache directly.
	payload, _ := json.Marshal(map[string]any{
		"endpoints":             []Endpoint{{IP: "127.0.0.2", URL: "http://credit.test/"}},
		"web_execution_profile": "full",
	})
	ctx, cancel := context.WithTimeout(f.a.withHTTPBudget(context.Background(), Task{
		ID: "stamp", Type: "http", AttemptNo: 1, Payload: payload, ServerTime: time.Now(),
		HTTPCreditVersion: 1, HTTPClockVersion: httpcredit.ClockVersion, HTTPArrivalVersion: httpcredit.ClockArrivalVersion,
	}), 5*time.Second)
	t.Cleanup(cancel)
	t.Cleanup(func() { settleHTTPBudget(ctx) })
	budget, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	return ctx, budget
}

// A missing or zero arrival/completion stamp on a capability-bearing grant is
// refused: no slot, no cached credit, no settlement refund (the lease stays
// burned) and no target request. A later attempt must go back to Control for a
// new lease instead of consuming the rejected one.
func TestHTTPCreditArrivalMissingStampFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name              string
		arrival, complete arrivalStampMode
	}{
		{"completion absent", stampPresent, stampAbsent},
		{"completion zero", stampPresent, stampZero},
		{"arrival absent", stampAbsent, stampPresent},
		{"arrival zero", stampZero, stampPresent},
		{"both absent", stampAbsent, stampAbsent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newArrivalStampFixture(t, tc.arrival, tc.complete)
			ctx, budget := f.taskContext(t)
			deadline, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80")
			if err == nil {
				t.Fatalf("grant with %s stamp was consumed into a slot ending in %s", tc.name, time.Until(deadline))
			}
			if !errors.Is(err, errCreditArrivalStampMissing) {
				t.Fatalf("missing stamp failed with the wrong error: %v", err)
			}
			if errors.Is(err, httpadmission.ErrPending) {
				t.Fatal("missing stamp was reported as retryable pending credit")
			}
			if !deadline.IsZero() {
				t.Fatalf("missing stamp returned a usable deadline: %s", deadline)
			}
			t.Logf("fail closed: %v", err)
			if f.settleCall.Load() != 0 {
				t.Fatal("fail-closed grant was settled/refunded; the committed lease must stay burned")
			}
			if f.permitCalls.Load() != 1 {
				t.Fatalf("single permit produced %d grant RPCs", f.permitCalls.Load())
			}
			if len(budget.credits) != 0 {
				t.Fatal("fail-closed grant stayed cached for a later legacy take")
			}
			// A retry must renegotiate with Control, not consume the rejected
			// lease with the legacy or sample mapping.
			if _, retryErr := admitHTTPPermitMode(ctx, "127.0.0.2", "credit.test", "80", false); !errors.Is(retryErr, errCreditArrivalStampMissing) {
				t.Fatalf("retry did not fail closed again: %v", retryErr)
			}
			if f.permitCalls.Load() != 2 {
				t.Fatalf("retry reused the rejected lease instead of requesting a new one: permits=%d", f.permitCalls.Load())
			}
		})
	}
}

// End-to-end wire check: the fail-closed error must abort before the target
// socket. The permit error is terminal, so httpadmission neither retries nor
// dials, and the target sees zero requests.
func TestHTTPCreditArrivalMissingStampSendsNothing(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	f := newArrivalStampFixture(t, stampPresent, stampAbsent)
	port := target.Listener.Addr().(*net.TCPAddr).Port
	rawURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/"
	payload, _ := json.Marshal(map[string]any{
		"endpoints":             []Endpoint{{IP: "127.0.0.1", URL: rawURL}},
		"web_execution_profile": "full",
	})
	ctx, cancel := context.WithTimeout(f.a.withHTTPBudget(context.Background(), Task{
		ID: "stamp", Type: "http", AttemptNo: 1, Payload: payload, ServerTime: time.Now(),
		HTTPCreditVersion: 1, HTTPClockVersion: httpcredit.ClockVersion, HTTPArrivalVersion: httpcredit.ClockArrivalVersion,
	}), 5*time.Second)
	defer cancel()
	defer settleHTTPBudget(ctx)
	transport := &http.Transport{DialContext: f.a.safeDialer("127.0.0.1"), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: budgetHTTPTransport{transport: transport, timeout: time.Second}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if response != nil {
		response.Body.Close()
	}
	if !errors.Is(err, errCreditArrivalStampMissing) {
		t.Fatalf("missing completion stamp reached the wire: err=%v target_hits=%d", err, targetHits.Load())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target received %d requests for a fail-closed grant", targetHits.Load())
	}
	if f.permitCalls.Load() != 1 {
		t.Fatalf("fail-closed permit was retried: permits=%d", f.permitCalls.Load())
	}
}

// A task that did not negotiate ClockArrivalVersion keeps the old semantics:
// no stamp is required, and stamps a misbehaving Control volunteers anyway are
// ignored, because an unnegotiated post-commit stamp was never validated
// against the arrival capability. The pre-grant sample still anchors the slot.
func TestHTTPCreditArrivalUnnegotiatedStampsIgnored(t *testing.T) {
	for _, tc := range []struct {
		name              string
		arrival, complete arrivalStampMode
	}{
		{"legacy no stamps", stampAbsent, stampAbsent},
		{"volunteered stamps", stampPresent, stampPresent},
		{"volunteered arrival", stampPresent, stampAbsent},
		{"volunteered completion", stampAbsent, stampPresent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newArrivalStampFixture(t, tc.arrival, tc.complete)
			payload, _ := json.Marshal(map[string]any{
				"endpoints":             []Endpoint{{IP: "127.0.0.2", URL: "http://credit.test/"}},
				"web_execution_profile": "full",
			})
			ctx, cancel := context.WithTimeout(f.a.withHTTPBudget(context.Background(), Task{
				ID: "stamp", Type: "http", AttemptNo: 1, Payload: payload, ServerTime: time.Now(),
				HTTPCreditVersion: 1, HTTPClockVersion: httpcredit.ClockVersion,
			}), 5*time.Second)
			defer cancel()
			defer settleHTTPBudget(ctx)
			budget, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
			deadline, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80")
			if err != nil || deadline.IsZero() {
				t.Fatalf("legacy path lost its slot: deadline=%s err=%v", deadline, err)
			}
			key := httpPermitKey{ip: "127.0.0.2", host: "credit.test", port: "80"}
			local := budget.credits[key]
			if local == nil || local.clock == nil {
				t.Fatalf("legacy path did not anchor the slot on the clock sample: %+v", local)
			}
			if !local.completed.IsZero() {
				t.Fatalf("unnegotiated completion stamp changed the legacy mapping: %s", local.completed)
			}
		})
	}
}
