package agent

import (
	"testing"
	"testing/synctest"
	"time"

	"scanplatform/internal/httpcredit"
)

func causalClockLease(domain string, server time.Time) httpcredit.Lease {
	lease := httpcredit.Lease{IssuerNonce: "nonce", ID: "causal-lease", SeqStart: 1, SeqEnd: 1, Count: 1, Start: server.Add(10 * time.Millisecond), ClockDomain: domain, IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds()}
	lease.Until = lease.Start.Add(httpcredit.Window)
	return lease
}

// The grant server_time is sampled after the grant request left, and the clock
// sample was received before that. So server-sample >= grantSent-sample.received
// must hold up to the documented drift/safety budget. A PostgreSQL clock step
// backwards inside that local interval is measurable and must fall back to the
// legacy mapping instead of opening the window before the persisted start.
func TestHTTPCreditClockCausalLowerBound(t *testing.T) {
	a := time.Now()
	s := a.Round(0)
	b := a.Add(time.Millisecond)
	g := b.Add(400 * time.Millisecond)
	h := g.Add(20 * time.Millisecond)
	// Spelled out rather than calling httpClockDrift so the test pins the budget.
	tolerance := httpcredit.Safety + time.Duration(int64(h.Sub(a))*int64(httpcredit.ClockDriftPerSecond)/int64(time.Second))
	sample := &httpClockSample{sent: a, received: b, server: s, domain: "pg-fixture"}
	lower := g.Sub(b) - tolerance
	upper := h.Sub(a) + tolerance
	for _, tc := range []struct {
		name           string
		sent, received time.Time
		server         time.Time
		want           bool
	}{
		{"matching clock accepted", g, h, s.Add(g.Sub(b)), true},
		{"slow grant processing accepted", g, h, s.Add(g.Sub(b) + 4*time.Millisecond), true},
		{"backward step exactly at drift floor accepted", g, h, s.Add(lower), true},
		{"backward step one nanosecond past drift floor rejected", g, h, s.Add(lower - time.Nanosecond), false},
		{"sample RTT ceiling accepted", g, h, s.Add(upper), true},
		{"past sample RTT ceiling rejected", g, h, s.Add(upper + time.Nanosecond), false},
		{"grant sent before sample received rejected", b.Add(-time.Millisecond), h, s, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease := causalClockLease(sample.domain, tc.server)
			if got := validHTTPCreditClock(sample, tc.server, &lease, tc.sent, tc.received); got != tc.want {
				t.Fatalf("accepted=%v want=%v lower=%s upper=%s delta=%s", got, tc.want, lower, upper, tc.server.Sub(sample.server))
			}
		})
	}
}

// A persisted lease can be anchored by a stale clock sample when PostgreSQL
// steps backwards between the independent sample and the grant. The grant
// response is otherwise legal (same domain, Start>sample, bounded TTL), so only
// the causal lower bound detects it. Rejection must keep the legacy
// grant-relative mapping, never the window mapped from the stale anchor.
func TestHTTPCreditClockRejectsPreGrantBackwardStep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := time.Now()
		sample := &httpClockSample{sent: base, server: base.Round(0), domain: "same-pg-system-identifier"}
		time.Sleep(time.Millisecond)
		sample.received = time.Now()
		// A GC/scheduling pause between the independent sample and the grant.
		time.Sleep(400 * time.Millisecond)
		grantSent := time.Now()
		// PostgreSQL steps 200ms backwards before this RPC while its cluster
		// identity, and therefore the advertised clock_domain, stay unchanged.
		const backwardStep = 200 * time.Millisecond
		grantServer := grantSent.Round(0).Add(-backwardStep)
		lease := causalClockLease(sample.domain, grantServer)
		// The legal lead reserves the slot one second after the grant sample.
		lease.Start = grantServer.Add(time.Second)
		lease.Until = lease.Start.Add(httpcredit.Window)
		time.Sleep(20 * time.Millisecond)
		grantReceived := time.Now()

		// With the sample trusted, the slot would open 197.708ms before the
		// persisted start on the stepped-back PostgreSQL clock.
		stale := &localHTTPCredit{lease: lease, clock: sample, sent: grantSent, received: grantReceived, server: grantServer}
		staleSlot, err := stale.take(true)
		if err != nil || staleSlot == nil {
			t.Fatalf("counterexample no longer yields a sample-mapped slot: %v", err)
		}
		staleOpen := staleSlot.notBefore.Add(-backwardStep)
		if !staleOpen.Before(lease.Start) {
			t.Fatalf("counterexample no longer opens before the persisted start: %s", staleOpen.Sub(lease.Start))
		}

		// This is the production construction in creditPermit: the sample is
		// only attached when the causal check accepts it.
		local := &localHTTPCredit{lease: lease, sent: grantSent, received: grantReceived, server: grantServer}
		if validHTTPCreditClock(sample, grantServer, &lease, grantSent, grantReceived) {
			local.clock = sample
		}
		t.Logf("clock_rtt=1ms pre_grant_pause=400ms grant_rtt=20ms backward_step=%s causal_min=%s delta=%s accepted=%v stale_open_minus_start=%s",
			backwardStep, grantSent.Sub(sample.received), grantServer.Sub(sample.server), local.clock != nil, staleOpen.Sub(lease.Start))
		if local.clock != nil {
			t.Fatal("contradictory clock sample was accepted")
		}
		slot, err := local.take(true)
		if err != nil || slot == nil {
			t.Fatalf("legacy fallback did not map a slot: %v", err)
		}
		pgAtOpen := slot.notBefore.Add(-backwardStep)
		if pgAtOpen.Before(lease.Start) {
			t.Fatalf("fallback window opens %s before the persisted start", lease.Start.Sub(pgAtOpen))
		}
		time.Sleep(time.Until(slot.notBefore))
		if !validHTTPPermitDeadline(slot.validUntil) {
			t.Fatalf("fallback slot expired before use: %s", slot.validUntil)
		}
		t.Logf("fallback_width=%s pg_at_open_minus_start=%s", slot.validUntil.Sub(slot.notBefore), pgAtOpen.Sub(lease.Start))
	})
}
