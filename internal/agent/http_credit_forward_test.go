package agent

// Regression for the round-4 review blocker: a forward PostgreSQL clock step
// between the independent sample and the ledger commit must not move either end
// of the local permit window outside the persisted [start_at, valid_until].
// Virtual time only; the production code is exercised through take().

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
)

type forwardStepPhase int

const (
	forwardStepBeforeArrival forwardStepPhase = iota
	forwardStepAfterArrival
	forwardStepAfterGrant
	forwardStepAfterCompletion
)

type forwardStepResult struct {
	accepted      bool
	hasSlot       bool
	pgNotBefore   time.Duration // slot.notBefore in PostgreSQL time, minus Start
	pgValidUntil  time.Duration // slot.validUntil in PostgreSQL time, minus Start
	pgUntil       time.Duration // persisted Until minus Start
	pgCompleted   time.Duration // completion stamp minus Start
	completedOpen time.Duration // completion-only notBefore, minus Start
	width         time.Duration
}

// forwardStepCase: sample at t=0 with a 1ms RTT, 400ms client pause, 2ms
// request transit, 2ms handler work before the grant sample, q of commit time,
// 1ms response transit. A forward PostgreSQL step of step happens at the
// selected phase (PG(t)=t+step afterwards); lease lead is one second.
func forwardStepCase(t *testing.T, phase forwardStepPhase, step, q time.Duration) forwardStepResult {
	t.Helper()
	var out forwardStepResult
	synctest.Test(t, func(t *testing.T) {
		base := time.Now()
		sample := &httpClockSample{sent: base, server: base.Round(0), domain: "same-pg"}
		time.Sleep(time.Millisecond)
		sample.received = time.Now()
		time.Sleep(400 * time.Millisecond)
		grantSent := time.Now()

		var arrivalOffset, grantOffset, completedOffset time.Duration
		switch phase {
		case forwardStepBeforeArrival:
			arrivalOffset, grantOffset, completedOffset = step, step, step
		case forwardStepAfterArrival:
			grantOffset, completedOffset = step, step
		case forwardStepAfterGrant:
			completedOffset = step
		case forwardStepAfterCompletion:
			// The step happens after the post-commit stamp and before the
			// response arrives. It is unobservable to the agent.
		}

		time.Sleep(2 * time.Millisecond)
		arrival := time.Now().Round(0).Add(arrivalOffset)
		time.Sleep(2 * time.Millisecond)
		grantServer := time.Now().Round(0).Add(grantOffset)
		time.Sleep(q)
		completed := time.Now().Round(0).Add(completedOffset)
		time.Sleep(time.Millisecond)
		grantReceived := time.Now()

		// Every phase places the step before the future slot, so slot instants
		// are on the stepped clock.
		slotStep := step

		lease := httpcredit.Lease{
			IssuerNonce: "forward", ID: "forward-lease", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: grantServer.Add(time.Second), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: sample.domain,
		}
		lease.Until = lease.Start.Add(httpcredit.Window)

		out.accepted = validHTTPCreditClockArrival(sample, arrival, grantServer, &lease, grantSent, grantReceived)
		local := &localHTTPCredit{lease: lease, sent: grantSent, received: grantReceived, server: grantServer, completed: completed}
		if out.accepted {
			local.clock = sample
		}
		slot, err := local.take(true)
		if err != nil {
			t.Fatalf("take failed: accepted=%v err=%v", out.accepted, err)
		}
		out.pgUntil = lease.Until.Sub(lease.Start)
		out.pgCompleted = completed.Sub(lease.Start)
		if slot == nil {
			t.Logf("phase=%d step=%s q=%s accepted=%v slot=none", phase, step, q, out.accepted)
			return
		}
		out.hasSlot = true
		out.width = slot.validUntil.Sub(slot.notBefore)
		out.pgNotBefore = slot.notBefore.Add(slotStep).Sub(lease.Start)
		out.pgValidUntil = slot.validUntil.Add(slotStep).Sub(lease.Start)
		out.completedOpen = grantReceived.Add(lease.Start.Sub(completed)).Add(slotStep).Sub(lease.Start)
		t.Logf("phase=%d step=%s q=%s accepted=%v width=%s pg_completed=%s pg_not_before=%s pg_valid_until=%s pg_until=%s completed_open=%s",
			phase, step, q, out.accepted, out.width, out.pgCompleted, out.pgNotBefore, out.pgValidUntil, out.pgUntil, out.completedOpen)
	})
	return out
}

// A step before or at the completion stamp is cancelled by slot-relative
// completion arithmetic. Both ends stay inside [Start, Until] for the fast and
// slow commit cases that rejected 383371f.
func TestHTTPCreditForwardStepCompletionAnchorsBothEnds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase forwardStepPhase
		step  time.Duration
		q     time.Duration
	}{
		{"before arrival fast commit", forwardStepBeforeArrival, 20 * time.Millisecond, 20 * time.Millisecond},
		{"before arrival slow commit", forwardStepBeforeArrival, 200 * time.Millisecond, 300 * time.Millisecond},
		{"after arrival slow commit", forwardStepAfterArrival, 200 * time.Millisecond, 300 * time.Millisecond},
		{"after grant slow commit", forwardStepAfterGrant, 200 * time.Millisecond, 300 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := forwardStepCase(t, tc.phase, tc.step, tc.q)
			if !r.accepted {
				t.Fatal("forward-step sample was not accepted")
			}
			if !r.hasSlot {
				t.Fatal("completion-anchored window was not produced")
			}
			if r.pgNotBefore < 0 {
				t.Fatalf("window opens %s before the persisted start", -r.pgNotBefore)
			}
			if r.pgNotBefore > r.pgUntil {
				t.Fatalf("window opens %s after the persisted until", r.pgNotBefore-r.pgUntil)
			}
			if r.pgValidUntil > r.pgUntil {
				t.Fatalf("window ends %s past the persisted until", r.pgValidUntil-r.pgUntil)
			}
			if r.width <= 0 {
				t.Fatalf("window has no width: %s", r.width)
			}
		})
	}
}

// A completion stamp at or beyond this slot's persisted valid_until means the
// server window is already closed. The slot must be charged as exhausted, not
// mapped from the older sample's right edge.
func TestHTTPCreditCompletionAtSlotUntilExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := time.Now()
		sample := &httpClockSample{sent: base, server: base.Round(0), domain: "same-pg"}
		time.Sleep(time.Millisecond)
		sample.received = time.Now()
		time.Sleep(time.Millisecond)
		lease := httpcredit.Lease{
			IssuerNonce: "forward", ID: "expired-lease", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: sample.server.Add(time.Second), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: sample.domain,
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		for _, completed := range []time.Time{
			lease.Until,
			lease.Until.Add(time.Millisecond),
			lease.Start.Add(200 * time.Millisecond),
		} {
			local := &localHTTPCredit{lease: lease, sent: base, received: sample.received, server: sample.server, completed: completed, clock: sample}
			slot, err := local.take(true)
			if err != nil {
				t.Fatalf("take failed for completion %s: %v", completed, err)
			}
			if slot != nil {
				t.Fatalf("completion %s at/after persisted until %s produced a window", completed, lease.Until)
			}
			if local.next != lease.Count {
				t.Fatalf("completion beyond until did not exhaust the slot: next=%d", local.next)
			}
		}
	})
}

// A step after the completion stamp is invisible to every server timestamp in
// the grant response; only the local response path follows it. The agent cannot
// distinguish it from no step, so the window can only be late by that step.
// This test pins the safe direction (never early) and records the residual that
// no C-anchored mapping can remove; closing it needs a post-response clock
// sample or server-side enforcement, not a different use of C.
func TestHTTPCreditForwardStepAfterCompletionIsLateResidual(t *testing.T) {
	r := forwardStepCase(t, forwardStepAfterCompletion, 20*time.Millisecond, 20*time.Millisecond)
	if !r.accepted || !r.hasSlot {
		t.Fatalf("fixture did not produce a completion-anchored window: accepted=%v slot=%v", r.accepted, r.hasSlot)
	}
	if r.pgNotBefore < 0 {
		t.Fatalf("post-completion forward step opened %s before Start", -r.pgNotBefore)
	}
	if r.pgValidUntil > r.pgUntil {
		t.Logf("known residual: post-completion %s forward step moves the window end %s past the persisted until (no server stamp observes it)", 20*time.Millisecond, r.pgValidUntil-r.pgUntil)
	}
}

// A completion sampled inside the persisted slot leaves only the unconsumed
// tail. The local start is already in the past, so the window opens at once and
// must not extend past the completion-mapped valid_until.
func TestHTTPCreditCompletionInsideSlotOpensAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := time.Now()
		sample := &httpClockSample{sent: base, server: base.Round(0), domain: "same-pg"}
		time.Sleep(time.Millisecond)
		sample.received = time.Now()
		lease := httpcredit.Lease{
			IssuerNonce: "forward", ID: "inside-lease", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: sample.server.Add(10 * time.Millisecond), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: sample.domain,
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		completed := lease.Start.Add(40 * time.Millisecond)
		local := &localHTTPCredit{lease: lease, sent: base, received: sample.received, server: sample.server, completed: completed, clock: sample}
		slot, err := local.take(true)
		if err != nil || slot == nil {
			t.Fatalf("inside-slot completion produced no slot: %v", err)
		}
		if slot.notBefore.After(time.Now()) {
			t.Fatalf("window waits for a start that already passed: %s", slot.notBefore.Sub(time.Now()))
		}
		if wantMax := sample.received.Add(lease.Until.Sub(completed)).Add(-httpcredit.Safety); slot.validUntil.After(wantMax) {
			t.Fatalf("window end %s exceeds completion-mapped until %s", slot.validUntil, wantMax)
		}
		if !slot.notBefore.Before(slot.validUntil) {
			t.Fatal("inside-slot completion left no width")
		}
	})
}

// A completion before the persisted start is a normal future slot: a
// non-waiting caller is told to wait without consuming the slot.
func TestHTTPCreditCompletionBeforeStartWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := time.Now()
		sample := &httpClockSample{sent: base, server: base.Round(0), domain: "same-pg"}
		time.Sleep(time.Millisecond)
		sample.received = time.Now()
		lease := httpcredit.Lease{
			IssuerNonce: "forward", ID: "wait-lease", SeqStart: 1, SeqEnd: 1, Count: 1,
			Start: sample.server.Add(time.Second), IntervalMS: httpcredit.Interval.Milliseconds(),
			WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: sample.domain,
		}
		lease.Until = lease.Start.Add(httpcredit.Window)
		completed := lease.Start.Add(-100 * time.Millisecond)
		local := &localHTTPCredit{lease: lease, sent: base, received: sample.received, server: sample.server, completed: completed, clock: sample}
		if slot, err := local.take(false); slot != nil || !errors.Is(err, httpadmission.ErrPending) {
			t.Fatalf("non-waiting future slot returned slot=%v err=%v", slot, err)
		}
		if local.next != 0 {
			t.Fatalf("pending future slot was consumed: next=%d", local.next)
		}
		slot, err := local.take(true)
		if err != nil || slot == nil {
			t.Fatalf("waiting future slot missing: %v", err)
		}
		if !slot.notBefore.After(time.Now()) {
			t.Fatalf("future completion opened in the past: %s", slot.notBefore.Sub(time.Now()))
		}
		if slot.validUntil.Sub(slot.notBefore) <= 0 {
			t.Fatalf("waiting slot has no width: %s", slot.validUntil.Sub(slot.notBefore))
		}
	})
}
