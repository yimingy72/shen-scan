package agent

// Round-7 review regression: a grant can carry the negotiated completion stamp
// even when the pre-grant PostgreSQL clock sample failed. The completion stamp
// does not need that sample: it observes every step up to the ledger commit, so
// mapping Start/Until through it cancels a step that happened after the grant
// server_time was sampled. Gating the completion mapping on local.clock != nil
// dropped back to the legacy grant-relative window, which opens earlier by the
// unobserved step. These tests pin the sample-less completion anchor, the
// no-step acceptance, the at/after-Until exhaustion, and the creditPermit
// wiring (sample failure must queue, not open the legacy window).

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
)

// A 50ms backward step lands after the grant server_time sample but before the
// post-commit stamp. The grant response is received one millisecond after that
// stamp. The completion mapping deliberately has no clock sample, so only
// local.completed can anchor the slot. The legacy mapping opens 29ms before the
// persisted Start; the completion mapping opens at Start plus the 1ms response
// transit.
func TestHTTPCreditCompletionAnchorsWithoutClockSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		grantSent := time.Now()
		time.Sleep(2 * time.Millisecond)
		grantServer := time.Now().Round(0)
		const back = 50 * time.Millisecond
		time.Sleep(20 * time.Millisecond)
		// PostgreSQL was stepped 50ms backwards before this stamp was read.
		completed := time.Now().Round(0).Add(-back)
		time.Sleep(time.Millisecond)
		grantReceived := time.Now()

		lease := httpcredit.Lease{
			IssuerNonce: "sample-less", ID: "sample-less-lease", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: grantServer.Add(30 * time.Millisecond), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: "same-pg",
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		// creditPermit construction when sampleHTTPClock fails but A/C are
		// present: completed is set, clock stays nil.
		local := &localHTTPCredit{lease: lease, sent: grantSent, received: grantReceived, server: grantServer, completed: completed}
		slot, err := local.take(true)
		if err != nil || slot == nil {
			t.Fatalf("sample-less completion grant produced no slot: slot=%v err=%v", slot, err)
		}
		// After the step, PostgreSQL(t) = t-back for the slot instants.
		pgNotBefore := slot.notBefore.Add(-back).Sub(lease.Start)
		pgValidUntil := slot.validUntil.Add(-back).Sub(lease.Start)
		legacyNotBefore := grantReceived.Add(lease.Start.Sub(grantServer)).Add(-back).Sub(lease.Start)
		t.Logf("backward_step=%s legacy_pg_not_before=%s completion_pg_not_before=%s completion_pg_valid_until=%s persisted_until=%s width=%s",
			back, legacyNotBefore, pgNotBefore, pgValidUntil, lease.Until.Sub(lease.Start), slot.validUntil.Sub(slot.notBefore))
		if legacyNotBefore >= 0 {
			t.Fatalf("fixture no longer hides the legacy early window: %s", legacyNotBefore)
		}
		if pgNotBefore < 0 {
			t.Fatalf("sample-less completion anchor opened %s before the persisted start", -pgNotBefore)
		}
		if pgNotBefore > 5*time.Millisecond {
			t.Fatalf("completion anchor opened %s after the persisted start, want about the 1ms response transit", pgNotBefore)
		}
		if pgValidUntil > lease.Until.Sub(lease.Start) {
			t.Fatalf("completion-mapped end is %s past the persisted until", pgValidUntil-lease.Until.Sub(lease.Start))
		}
		if !slot.notBefore.Before(slot.validUntil) {
			t.Fatalf("completion-anchored window has no width: %s", slot.validUntil.Sub(slot.notBefore))
		}
	})
}

// Without a step the sample-less completion mapping must still accept the
// grant and stay inside the persisted window.
func TestHTTPCreditCompletionWithoutClockSampleNoStepAccepted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		grantSent := time.Now()
		time.Sleep(2 * time.Millisecond)
		grantServer := time.Now().Round(0)
		time.Sleep(3 * time.Millisecond)
		completed := time.Now().Round(0)
		time.Sleep(time.Millisecond)
		grantReceived := time.Now()

		lease := httpcredit.Lease{
			IssuerNonce: "sample-less", ID: "sample-less-no-step", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: grantServer.Add(30 * time.Millisecond), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: "same-pg",
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		local := &localHTTPCredit{lease: lease, sent: grantSent, received: grantReceived, server: grantServer, completed: completed}
		slot, err := local.take(true)
		if err != nil || slot == nil {
			t.Fatalf("sample-less completion grant without a step was rejected: slot=%v err=%v", slot, err)
		}
		t.Logf("no_step not_before_minus_start=%s valid_until_minus_until=%s",
			slot.notBefore.Sub(lease.Start), slot.validUntil.Sub(lease.Until))
		if slot.notBefore.Before(lease.Start) {
			t.Fatalf("completion anchor opened %s before the persisted start", lease.Start.Sub(slot.notBefore))
		}
		if slot.validUntil.After(lease.Until) {
			t.Fatalf("completion anchor ended %s past the persisted until", slot.validUntil.Sub(lease.Until))
		}
		if !slot.notBefore.Before(slot.validUntil) {
			t.Fatalf("completion-anchored window has no width: %s", slot.validUntil.Sub(slot.notBefore))
		}
	})
}

// The post-commit stamp at or beyond this slot's persisted valid_until means
// the server window is already closed even without a clock sample. The slot is
// charged as exhausted instead of being mapped from Start.
func TestHTTPCreditCompletionWithoutClockSampleAtUntilExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		lease := httpcredit.Lease{
			IssuerNonce: "sample-less", ID: "sample-less-expired", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: now.Add(30 * time.Millisecond), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: "same-pg",
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		for _, completed := range []time.Time{lease.Until, lease.Until.Add(time.Millisecond)} {
			local := &localHTTPCredit{lease: lease, sent: now, received: now, server: now, completed: completed}
			slot, err := local.take(true)
			if err != nil {
				t.Fatalf("take failed for completion %s: %v", completed, err)
			}
			if slot != nil {
				t.Fatalf("completion %s at/after persisted until %s produced a sample-less window", completed, lease.Until)
			}
			if local.next != lease.Count {
				t.Fatalf("completion beyond until did not exhaust the sample-less slot: next=%d", local.next)
			}
		}
	})
}

// Wire-level check of the creditPermit wiring: the clock sample fails, the
// grant carries A/C, and the post-commit stamp was taken 50ms before
// server_time while Start is 20ms before it. The completion anchor must queue
// until PostgreSQL reaches Start (~30ms after the response); the legacy
// grant-relative mapping would have opened 20ms before Start immediately. A
// non-waiting admission therefore reports pending and keeps the slot cached.
func TestHTTPCreditNoSampleCompletionAnchorQueuesBeforeStart(t *testing.T) {
	var f *edgePermitFixture
	f = newEdgePermitFixture(t, func(_ int32, request queryRequest, w http.ResponseWriter) {
		now := time.Now().UTC()
		start := now.Add(-20 * time.Millisecond)
		lease := httpcredit.Lease{
			IssuerNonce: request.Credit.IssuerNonce, SessionPool: request.Credit.SessionPool,
			ID: "sample-less-wire", SeqStart: request.Seq, SeqEnd: request.Seq, Count: 1,
			Start: start, Until: start.Add(httpcredit.Window),
			IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds(),
			ClockDomain: "edge-domain",
		}
		json.NewEncoder(w).Encode(map[string]any{
			"granted":          true,
			"server_time":      now,
			"server_arrival":   now,
			"server_completed": now.Add(-50 * time.Millisecond),
			"credit":           lease,
		})
	})
	task := Task{
		ID: "edge", Type: "http", AttemptNo: 1, Payload: edgePayload(t),
		HTTPCreditVersion: 1, HTTPClockVersion: httpcredit.ClockVersion, HTTPArrivalVersion: httpcredit.ClockArrivalVersion,
	}
	ctx := f.taskContext(t, task)
	budget, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)

	if deadline, err := admitHTTPPermitMode(ctx, "127.0.0.2", "credit.test", "80", false); !errors.Is(err, httpadmission.ErrPending) {
		t.Fatalf("sample-less completion slot was not queued before Start: deadline=%s err=%v", deadline, err)
	}
	key := httpPermitKey{ip: "127.0.0.2", host: "credit.test", port: "80"}
	local := budget.credits[key]
	if local == nil {
		t.Fatal("sample-less completion grant was not cached")
	}
	if local.clock != nil {
		t.Fatalf("fixture unexpectedly retained a clock sample: %+v", local.clock)
	}
	if local.completed.IsZero() {
		t.Fatal("completion stamp was not adopted when the sample failed")
	}
	if local.next != 0 {
		t.Fatalf("queued sample-less slot was consumed: next=%d", local.next)
	}
	started := time.Now()
	deadline, err := admitHTTPPermitMode(ctx, "127.0.0.2", "credit.test", "80", true)
	if err != nil || deadline.IsZero() {
		t.Fatalf("sample-less completion slot never became usable: deadline=%s err=%v", deadline, err)
	}
	if waited := time.Since(started); waited < 20*time.Millisecond {
		t.Fatalf("waiting admission returned after %s, before the completion-mapped Start (~30ms)", waited)
	}
	if f.permits.Load() != 1 || f.arrivals.Load() != 1 || f.clock.Load() != 1 {
		t.Fatalf("sample-less completion path renegotiated or retried: permits=%d arrivals=%d clock_samples=%d", f.permits.Load(), f.arrivals.Load(), f.clock.Load())
	}
	t.Logf("permits=%d arrivals=%d clock_samples=%d waited_to_start=%s valid_for=%s",
		f.permits.Load(), f.arrivals.Load(), f.clock.Load(), time.Since(started), time.Until(deadline))
}
