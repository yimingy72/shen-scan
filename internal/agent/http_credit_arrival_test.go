package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"scanplatform/internal/httpcredit"
)

type arrivalStep int

const (
	arrivalStepNone arrivalStep = iota
	// The PostgreSQL clock steps back after the independent sample response
	// arrived but before the grant request reaches Control.
	arrivalStepBeforeArrival
	// The clock steps back after Control sampled the request arrival, while it
	// is waiting for a row lock and before it samples the grant server_time.
	arrivalStepAfterArrival
	// The clock steps back after the grant server_time sample, during ledger
	// persistence, and is visible only to the post-commit stamp.
	arrivalStepAfterGrant
)

type arrivalClockResult struct {
	accepted    bool
	hasSlot     bool
	early       time.Duration // slot.notBefore minus the actual local start
	sampleEarly time.Duration // where the sample-only mapping would have opened
}

// arrivalClockCase replays one creditPermit on a virtual clock. Sample times are
// local; PostgreSQL(t) = t-offset after the selected backward step. The
// completion stamp is taken after the simulated ledger commit and response.
func arrivalClockCase(t *testing.T, sampleRTT, pause, arrivalDelay, lockDelay, commitDelay, step time.Duration, phase arrivalStep, lead time.Duration) arrivalClockResult {
	t.Helper()
	var out arrivalClockResult
	synctest.Test(t, func(t *testing.T) {
		base := time.Now()
		sample := &httpClockSample{sent: base, server: base, domain: "same-pg-system-identifier"}
		time.Sleep(sampleRTT)
		sample.received = time.Now()
		time.Sleep(pause)
		grantSent := time.Now()

		var offset time.Duration
		if phase == arrivalStepBeforeArrival {
			offset = step
		}
		time.Sleep(arrivalDelay)
		arrivalLocal := time.Now()
		arrival := arrivalLocal.Add(-offset)
		if phase == arrivalStepAfterArrival {
			offset = step
		}
		time.Sleep(lockDelay)
		grantLocal := time.Now()
		grantServer := grantLocal.Add(-offset)
		if phase == arrivalStepAfterGrant {
			offset = step
		}
		time.Sleep(commitDelay)
		completedLocal := time.Now()
		completed := completedLocal.Add(-offset)
		time.Sleep(time.Millisecond)
		grantReceived := time.Now()

		lease := httpcredit.Lease{
			IssuerNonce: "arrival", ID: "arrival-lease", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: grantServer.Add(lead), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: sample.domain,
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		actualStart := lease.Start.Add(step) // PostgreSQL was stepped back by step.

		out.accepted = validHTTPCreditClockArrival(sample, arrival, grantServer, &lease, grantSent, grantReceived)
		local := &localHTTPCredit{lease: lease, sent: grantSent, received: grantReceived, server: grantServer, completed: completed}
		if out.accepted {
			local.clock = sample
		}
		slot, err := local.take(true)
		if err != nil {
			t.Fatalf("take failed: accepted=%v err=%v", out.accepted, err)
		}
		out.sampleEarly = sample.received.Add(lease.Start.Sub(sample.server)).Sub(actualStart)
		if slot == nil {
			t.Logf("phase=%d step=%s accepted=%v slot=none sample_early=%s", phase, step, out.accepted, out.sampleEarly)
			return
		}
		out.hasSlot = true
		out.early = slot.notBefore.Sub(actualStart)
		if out.early < 0 {
			t.Fatalf("window opens %s before the persisted start: accepted=%v", -out.early, out.accepted)
		}
		if !validHTTPPermitDeadline(slot.validUntil) {
			t.Fatalf("slot is not usable at its own notBefore: %s", slot.validUntil)
		}
		t.Logf("phase=%d step=%s accepted=%v early=%s sample_early=%s width=%s", phase, step, out.accepted, out.early, out.sampleEarly, slot.validUntil.Sub(slot.notBefore))
	})
	return out
}

// This is the reviewer's hidden-latency counterexample after the protocol fix:
// PostgreSQL steps 200ms backwards before the grant arrives, Control's
// pre-lock arrival stamp sees the step, so the sample anchor is rejected and
// the fallback never opens before the persisted start.
func TestHTTPCreditArrivalRejectsStepBeforeArrival(t *testing.T) {
	r := arrivalClockCase(t, time.Millisecond, 400*time.Millisecond, time.Millisecond, 299*time.Millisecond, 20*time.Millisecond, 200*time.Millisecond, arrivalStepBeforeArrival, time.Second)
	if r.accepted {
		t.Fatal("backward step before request arrival was accepted")
	}
}

// The same step happens after the arrival stamp. It is invisible to the
// pre-lock causal check, but the post-commit stamp cancels it in
// start-completed; the sample-only mapping would have opened 49ms early.
func TestHTTPCreditArrivalCompletesHiddenStepAfterArrival(t *testing.T) {
	r := arrivalClockCase(t, time.Millisecond, 400*time.Millisecond, time.Millisecond, 299*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond, arrivalStepAfterArrival, 300*time.Millisecond)
	if !r.accepted || !r.hasSlot {
		t.Fatalf("legitimate completion-mapped slot missing: accepted=%v slot=%v", r.accepted, r.hasSlot)
	}
	if r.sampleEarly >= 0 {
		t.Fatalf("fixture no longer hides an early sample mapping: %s", r.sampleEarly)
	}
}

// A step during ledger persistence is after both causal samples but before the
// completion stamp. The completion mapping still cancels it.
func TestHTTPCreditArrivalCompletesStepDuringCommit(t *testing.T) {
	r := arrivalClockCase(t, time.Millisecond, 400*time.Millisecond, time.Millisecond, 10*time.Millisecond, 300*time.Millisecond, 50*time.Millisecond, arrivalStepAfterGrant, 300*time.Millisecond)
	if !r.accepted || !r.hasSlot {
		t.Fatalf("completion-mapped slot missing: accepted=%v slot=%v", r.accepted, r.hasSlot)
	}
	if r.sampleEarly >= 0 {
		t.Fatalf("fixture no longer hides an early sample mapping: %s", r.sampleEarly)
	}
}

// The visible P1 counterexample still fails closed and falls back to the
// grant-relative mapping, which opens after the persisted start.
func TestHTTPCreditArrivalVisibleP1StillRejected(t *testing.T) {
	r := arrivalClockCase(t, time.Millisecond, 400*time.Millisecond, time.Millisecond, 9*time.Millisecond, 10*time.Millisecond, 200*time.Millisecond, arrivalStepBeforeArrival, time.Second)
	if r.accepted {
		t.Fatal("visible pre-grant backward step was accepted")
	}
}

// A slow grant with no clock step must remain accepted; the completion stamp
// opens the window at the persisted start, not one RPC latency later.
func TestHTTPCreditArrivalLegitimateSlowGrant(t *testing.T) {
	r := arrivalClockCase(t, time.Millisecond, 400*time.Millisecond, time.Millisecond, 299*time.Millisecond, 20*time.Millisecond, 0, arrivalStepNone, time.Second)
	if !r.accepted || !r.hasSlot {
		t.Fatalf("legitimate slow grant was rejected: accepted=%v slot=%v", r.accepted, r.hasSlot)
	}
	if r.early > 5*time.Millisecond {
		t.Fatalf("completion stamp lost the window to grant latency: %s", r.early)
	}
}

// A wide sample RTT must not create an early window, and the arrival stamp
// must still be bounded by the whole measured RPC interval.
func TestHTTPCreditArrivalLargeSampleRTT(t *testing.T) {
	r := arrivalClockCase(t, 84*time.Millisecond, 400*time.Millisecond, time.Millisecond, 9*time.Millisecond, 10*time.Millisecond, 200*time.Millisecond, arrivalStepBeforeArrival, time.Second)
	if r.accepted {
		t.Fatal("step beyond the arrival lower bound was accepted with a wide sample RTT")
	}
}

// A wide sample RTT with no step must remain accepted and must not create an
// early window of its own.
func TestHTTPCreditArrivalLargeSampleRTTNoStep(t *testing.T) {
	r := arrivalClockCase(t, 84*time.Millisecond, 400*time.Millisecond, time.Millisecond, 9*time.Millisecond, 10*time.Millisecond, 0, arrivalStepNone, time.Second)
	if !r.accepted {
		t.Fatal("wide sample rejected a legitimate grant")
	}
}

// End-to-end wiring: a Control that advertises the capability receives
// arrival_version, returns both stamps, and creditPermit waits for the
// completion-mapped window instead of the sample-mapped one that is early after
// a hidden step.
func TestHTTPCreditArrivalWiringThroughCreditPermit(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	var sawArrival, sawGrant atomic.Bool
	var actualStart time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/http-clock":
			json.NewEncoder(w).Encode(httpcredit.Clock{Version: httpcredit.ClockVersion, Domain: "pg-wiring", Server: time.Now().UTC()})
		case "/api/tasks/wiring/http-permit":
			sawArrival.Store(r.URL.Query().Get("arrival_version") == strconv.Itoa(httpcredit.ClockArrivalVersion))
			var req struct {
				Credit httpcredit.Request `json:"credit"`
				Seq    string             `json:"request_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			if req.Credit.LeaseID != "" {
				json.NewEncoder(w).Encode(map[string]any{"settled": true})
				return
			}
			seq, _ := strconv.ParseInt(req.Seq, 10, 64)
			arrival := time.Now().UTC()
			// Simulate a lock wait that hides a 30ms backward step.
			time.Sleep(50 * time.Millisecond)
			const step = 30 * time.Millisecond
			grant := time.Now().UTC().Add(-step)
			start := grant.Add(50 * time.Millisecond)
			time.Sleep(10 * time.Millisecond)
			completed := time.Now().UTC().Add(-step)
			actualStart = start.Add(step)
			lease := httpcredit.Lease{
				IssuerNonce: req.Credit.IssuerNonce, SessionPool: req.Credit.SessionPool, ID: "wiring-lease", SeqStart: seq, SeqEnd: seq, Count: 1,
				Start: start, Until: start.Add(httpcredit.Window), IntervalMS: httpcredit.Interval.Milliseconds(),
				WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: "pg-wiring",
			}
			sawGrant.Store(true)
			json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": grant, "server_arrival": arrival, "server_completed": completed, "credit": lease})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	raw, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{IP: "127.0.0.2", URL: "http://credit.test/"}}})
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{
		ID: "wiring", Type: "http", AttemptNo: 1, Payload: raw, ServerTime: time.Now(),
		HTTPCreditVersion: 1, HTTPClockVersion: 1, HTTPArrivalVersion: httpcredit.ClockArrivalVersion,
	}), 5*time.Second)
	defer cancel()
	defer settleHTTPBudget(ctx)
	deadline, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80")
	if err != nil {
		t.Fatal(err)
	}
	admitted := time.Now()
	if !sawArrival.Load() || !sawGrant.Load() {
		t.Fatal("arrival_version was not negotiated through creditPermit")
	}
	if admitted.Before(actualStart) {
		t.Fatalf("creditPermit admitted %s before the persisted start", actualStart.Sub(admitted))
	}
	if !admitted.Before(deadline) {
		t.Fatal("creditPermit returned an expired completion-mapped deadline")
	}
	t.Logf("wiring=true arrival_version=true admitted_after_start=%s remaining=%s", admitted.Sub(actualStart), deadline.Sub(admitted))
}

// A task that did not negotiate the arrival capability must not send the query
// or require the extra stamps; this is the old-Control compatibility path.
func TestHTTPCreditArrivalLegacyControlCompatibility(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	var sawArrival atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/http-clock" {
			json.NewEncoder(w).Encode(httpcredit.Clock{Version: httpcredit.ClockVersion, Domain: "pg-legacy", Server: time.Now().UTC()})
			return
		}
		sawArrival.Store(r.URL.Query().Has("arrival_version"))
		var req struct {
			Credit httpcredit.Request `json:"credit"`
			Seq    string             `json:"request_id"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Credit.LeaseID != "" {
			json.NewEncoder(w).Encode(map[string]any{"settled": true})
			return
		}
		seq, _ := strconv.ParseInt(req.Seq, 10, 64)
		now := time.Now().UTC()
		lease := httpcredit.Lease{IssuerNonce: req.Credit.IssuerNonce, SessionPool: req.Credit.SessionPool, ID: "legacy-lease", SeqStart: seq, SeqEnd: seq, Count: 1, Start: now.Add(10 * time.Millisecond), Until: now.Add(10*time.Millisecond + httpcredit.Window), IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: "pg-legacy"}
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "credit": lease})
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	raw, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{IP: "127.0.0.2", URL: "http://credit.test/"}}})
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "legacy", Type: "http", AttemptNo: 1, Payload: raw, HTTPCreditVersion: 1, HTTPClockVersion: 1}), 5*time.Second)
	defer cancel()
	defer settleHTTPBudget(ctx)
	if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err != nil {
		t.Fatal(err)
	}
	if sawArrival.Load() {
		t.Fatal("legacy task sent arrival_version without capability negotiation")
	}
}
