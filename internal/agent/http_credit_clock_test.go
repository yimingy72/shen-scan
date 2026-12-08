package agent

import (
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
)

func TestHTTPCreditClockWindowAndSampleRejection(t *testing.T) {
	now := time.Now()
	sample := &httpClockSample{
		sent:     now.Add(-2 * time.Millisecond),
		received: now.Add(-time.Millisecond),
		server:   now.Add(-500 * time.Millisecond),
		domain:   "pg-fixture",
	}
	lease := httpcredit.Lease{ID: "clock", Count: 1, Start: sample.server.Add(10 * time.Millisecond), ClockDomain: sample.domain}
	lease.Until = lease.Start.Add(httpcredit.Window)
	local := &localHTTPCredit{lease: lease, clock: sample, sent: now, received: now, server: now}
	slot, err := local.take(true)
	if err != nil || slot == nil {
		t.Fatal("clock-mapped slot rejected", err)
	}
	rawNotBefore := sample.received.Add(lease.Start.Sub(sample.server))
	if !slot.notBefore.After(rawNotBefore) {
		t.Fatal("clock drift did not tighten the lower bound", slot.notBefore, rawNotBefore)
	}
	rawUntil := sample.sent.Add(lease.Start.Sub(sample.server) + httpcredit.Window - httpcredit.Safety)
	if !slot.validUntil.Before(rawUntil) {
		t.Fatal("clock drift did not tighten the upper bound", slot.validUntil, rawUntil)
	}
	if !slot.notBefore.Before(slot.validUntil) || !validHTTPPermitDeadline(slot.validUntil) {
		t.Fatal("clock-mapped slot has no usable width", slot)
	}

	stale := &localHTTPCredit{lease: lease, clock: &httpClockSample{
		sent:     sample.sent.Add(-httpcredit.ClockMaxAge - time.Second),
		received: sample.received.Add(-httpcredit.ClockMaxAge - time.Second),
		server:   sample.server,
		domain:   sample.domain,
	}, sent: now, received: now, server: now}
	if slot, err = stale.take(true); slot != nil || err != nil {
		t.Fatal("stale clock sample issued a slot", slot, err)
	}
	if stale.next != stale.lease.Count {
		t.Fatal("stale sample did not exhaust the local lease", stale.next)
	}

	lease.ClockDomain = "other-domain"
	if validHTTPCreditClock(sample, sample.server.Add(time.Second), &lease, now, now.Add(time.Second)) {
		t.Fatal("changed clock domain accepted")
	}
	lease.ClockDomain = sample.domain
	if validHTTPCreditClock(sample, sample.server.Add(-10*time.Millisecond), &lease, now, now.Add(time.Second)) {
		t.Fatal("grant before clock sample accepted")
	}
	if validHTTPCreditClock(sample, now.Add(2*time.Second), &lease, now, now.Add(time.Second)) {
		t.Fatal("grant outside the causal interval accepted")
	}
}

func TestHTTPCreditLeadTracksMeasuredGrantRPC(t *testing.T) {
	b := &httpTaskBudget{agent: &Agent{}}
	if lead := b.creditLead(); lead != httpcredit.ClockMaxLead {
		t.Fatal("unmeasured lead must take the bounded maximum", lead)
	}
	b.observeHTTPCreditRPC(350 * time.Millisecond)
	if lead := b.creditLead(); lead < 350*time.Millisecond || lead > httpcredit.ClockMaxLead {
		t.Fatal("slow grant did not raise the bounded lead", lead)
	}
	b.observeHTTPCreditRPC(5 * time.Millisecond)
	if lead := b.creditLead(); lead < 30*time.Millisecond || lead > 100*time.Millisecond {
		t.Fatal("fast grant did not shrink the lead", lead)
	}
	b.observeHTTPCreditRPC(httpcredit.ClockMaxLead * 2)
	if lead := b.creditLead(); lead != httpcredit.ClockMaxLead {
		t.Fatal("lead exceeded the one-second cap", lead)
	}
}
