package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
)

type httpClockSample struct {
	sent, received time.Time
	server         time.Time
	domain         string
}

type localHTTPCredit struct {
	lease                  httpcredit.Lease
	sent, received, server time.Time
	// completed is the PostgreSQL post-commit stamp. It is set only for a grant
	// from a Control that negotiated ClockArrivalVersion, where it is mandatory
	// and anchors future slots even when no clock sample was usable. An
	// unnegotiated stamp is ignored.
	completed      time.Time
	clock          *httpClockSample
	next, consumed int
}

var errCreditExpired = errors.New("HTTP credit expired before use")

// errCreditArrivalStampMissing reports a grant from a Control that negotiated
// ClockArrivalVersion without one of the two stamps that version requires. It
// is a protocol failure, not a clock condition: the committed lease is burned
// (never mapped by the legacy or sample anchors) and the caller must stop.
var errCreditArrivalStampMissing = errors.New("HTTP credit: negotiated arrival stamps missing")

// A conservative drift allowance for the interval between a clock sample and
// the slot it maps. Both ends of the mapped window are tightened.
func httpClockDrift(from, to time.Time) time.Duration {
	if !to.After(from) {
		return 0
	}
	return time.Duration(int64(to.Sub(from)) * int64(httpcredit.ClockDriftPerSecond) / int64(time.Second))
}

// A wall/monotonic discontinuity (including a suspended VM whose monotonic
// clock stopped) fails closed. Fixed wall-clock skew is irrelevant: all local
// deadlines are derived from request send time and server-relative durations.
func validHTTPPermitDeadline(deadline time.Time) bool {
	now := time.Now()
	remaining := deadline.Sub(now)
	wall := deadline.Round(0).Sub(now.Round(0))
	drift := wall - remaining
	return remaining > 0 && wall > 0 && drift >= -httpcredit.Safety && drift <= httpcredit.Safety
}

func (local *localHTTPCredit) take(wait bool) (*httpPermitSlot, error) {
	now := time.Now()
	sent, received, server := local.sent, local.received, local.server
	if local.clock != nil {
		age := now.Sub(local.clock.received)
		if age < 0 || age > httpcredit.ClockMaxAge {
			// The sample can no longer anchor a safe window. Charge the lease as
			// exhausted and let the caller obtain a fresh sample and lease.
			local.next = local.lease.Count
			return nil, nil
		}
		sent, received, server = local.clock.sent, local.clock.received, local.clock.server
	}
	for local.next < local.lease.Count {
		slotStart := local.lease.Start.Add(time.Duration(local.next) * httpcredit.Interval)
		slotUntil := slotStart.Add(httpcredit.Window)
		var notBefore, validUntil time.Time
		if local.completed.IsZero() {
			// No negotiated completion stamp: keep the legacy/sample anchor.
			offset := slotStart.Sub(server)
			notBefore = received.Add(offset)
			validUntil = sent.Add(offset + httpcredit.Window - httpcredit.Safety)
			if local.clock != nil {
				sampleLatest := notBefore
				if now.After(sampleLatest) {
					sampleLatest = now
				}
				sampleDrift := httpClockDrift(local.clock.sent, sampleLatest.Add(httpcredit.Window))
				notBefore = notBefore.Add(sampleDrift)
				validUntil = validUntil.Add(-sampleDrift)
			}
		} else {
			// The post-commit stamp observes every step up to the ledger
			// commit, so it anchors both ends of the slot on its own. A clock
			// sample is optional here: without one the completion mapping is
			// still exact, and dropping back to the legacy grant-relative
			// mapping would let a step after the grant sample open the window
			// before the persisted start. A forward step between the grant
			// sample and the commit cancels in slot-relative arithmetic
			// instead of pushing the deadline past the persisted valid_until.
			// The pre-grant sample remains only as a conservative right-edge
			// cross-check; the completion stamp is never max()-ed with it on
			// the left edge.
			if !local.completed.Before(slotUntil) {
				// The persisted window ended at or before the commit. Neither
				// the sample's older right edge nor a legacy anchor may
				// resurrect it.
				local.next++
				continue
			}
			completedNotBefore := local.received.Add(slotStart.Sub(local.completed))
			completedLatest := completedNotBefore
			if now.After(completedLatest) {
				completedLatest = now
			}
			completedDrift := httpClockDrift(local.received, completedLatest.Add(httpcredit.Window))
			completedUntil := local.received.Add(slotUntil.Sub(local.completed) - httpcredit.Safety - completedDrift)
			notBefore = completedNotBefore.Add(completedDrift)
			validUntil = completedUntil
			if local.clock != nil {
				sampleOffset := slotStart.Sub(local.clock.server)
				sampleNotBefore := local.clock.received.Add(sampleOffset)
				sampleValidUntil := local.clock.sent.Add(sampleOffset + httpcredit.Window - httpcredit.Safety)
				sampleLatest := sampleNotBefore
				if now.After(sampleLatest) {
					sampleLatest = now
				}
				sampleDrift := httpClockDrift(local.clock.sent, sampleLatest.Add(httpcredit.Window))
				if sampleUntil := sampleValidUntil.Add(-sampleDrift); sampleUntil.Before(validUntil) {
					validUntil = sampleUntil
				}
			}
		}
		slot := httpPermitSlot{notBefore, validUntil}
		if !validHTTPPermitDeadline(slot.validUntil) || !slot.notBefore.Before(slot.validUntil) {
			local.next++
			continue
		}
		if !wait && now.Before(slot.notBefore) {
			return nil, httpadmission.ErrPending
		}
		local.next++
		local.consumed++
		return &slot, nil
	}
	return nil, nil
}

// Called under the task budget lock. Only this Agent owns the sequence stream
// and the local helper callbacks. A process restart never restores local credit.
func (b *httpTaskBudget) creditPermit(ctx context.Context, key httpPermitKey, wait bool) (*httpPermitSlot, time.Duration, error) {
	if b.credits == nil {
		b.credits = make(map[httpPermitKey]*localHTTPCredit)
	}
	local := b.credits[key]
	if local != nil {
		if slot, err := local.take(wait); slot != nil || err != nil {
			return slot, 0, err
		}
		// Exact close is idempotent. Expired/lost leases stay charged centrally.
		b.closeCredit(ctx, key, local)
		delete(b.credits, key)
	}
	count := httpcredit.MaxCount
	if b.task.Type == "poc" {
		// Sparse scoped probes must not reserve a whole 14-second rate tail.
		// Grow only after demand, leaving the session HTTP pool unchanged.
		count = 1
		if b.grants.Load() >= 2 {
			count = 8
		}
	}
	if limit, ok := ctx.Value(httpPermitBatchLimitKey{}).(httpPermitBatchLimit); ok {
		count = min(count, max(1, limit.remaining))
		if !limit.multi {
			count = 1
		} else if !b.sessionPool {
			count = min(count, 8)
		}
	}
	b.seq++
	seq := b.seq
	request := b.creditRequest(key, seq, httpcredit.Request{Count: count, SessionPool: b.sessionPool, IssuerNonce: b.agent.creditNonce})
	clock := b.sampleHTTPClock(ctx)
	permitPath := "/api/tasks/" + url.PathEscape(b.task.ID) + "/http-permit"
	// The clock sample chooses the slot anchor; it is not the arrival-stamp
	// negotiation. Whenever this task negotiated the clock/arrival protocol,
	// the grant request must ask for it even when no sample was usable:
	// Control attaches the arrival/completion stamps only to a request that
	// asks, while the Agent requires them on every capability-bearing grant.
	// Tying the query to a successful sample turned a slow sample into a
	// terminal "stamps missing" rejection. The departure lead still comes
	// from this permit RPC's measured latency, so it is only sent when a
	// sample exists; without one the grant keeps the legacy timing.
	if b.clockSupported || b.arrivalSupported {
		query := url.Values{}
		query.Set("clock_version", strconv.Itoa(httpcredit.ClockVersion))
		if clock != nil {
			query.Set("lead_ms", strconv.FormatInt(b.creditLead().Milliseconds(), 10))
		}
		if b.arrivalSupported {
			query.Set("arrival_version", strconv.Itoa(httpcredit.ClockArrivalVersion))
		}
		permitPath += "?" + query.Encode()
	}
	var response struct {
		Granted         bool              `json:"granted"`
		Server          time.Time         `json:"server_time"`
		ServerArrival   time.Time         `json:"server_arrival"`
		ServerCompleted time.Time         `json:"server_completed"`
		Retry           int64             `json:"retry_after_ms"`
		Credit          *httpcredit.Lease `json:"credit"`
	}
	sent, err := b.agent.client.do(ctx, b.agent.client.control, http.MethodPost, permitPath, b.agent.client.workerToken, request, &response)
	received := time.Now()
	if err != nil {
		return nil, 0, fmt.Errorf("HTTP credit: %w", err)
	}
	if !response.Granted {
		if response.Retry < 1 || response.Retry > 5000 {
			return nil, 0, fmt.Errorf("invalid HTTP credit retry")
		}
		return nil, time.Duration(response.Retry) * time.Millisecond, nil
	}
	b.observeHTTPCreditRPC(received.Sub(sent))
	c := response.Credit
	if c == nil || c.IssuerNonce != b.agent.creditNonce || c.SessionPool != b.sessionPool || c.ID == "" || c.Count < 1 || c.Count > count || c.SeqStart != seq || c.SeqEnd != seq+int64(c.Count)-1 || c.IntervalMS != httpcredit.Interval.Milliseconds() || c.WindowMS != httpcredit.Window.Milliseconds() || response.Server.IsZero() || c.Start.IsZero() || !c.Until.Equal(c.Start.Add(time.Duration(c.Count-1)*httpcredit.Interval+httpcredit.Window)) || c.Until.Sub(response.Server) > httpcredit.TTL {
		return nil, 0, fmt.Errorf("invalid HTTP credit lease")
	}
	b.seq = c.SeqEnd
	if !c.SessionPool {
		b.grants.Add(int64(c.Count))
	}
	local = &localHTTPCredit{lease: *c, sent: sent, received: received, server: response.Server}
	if b.arrivalSupported {
		// This Agent negotiated ClockArrivalVersion, so every grant from this
		// Control must carry both stamps. A missing or zero stamp is a protocol
		// failure, not a clock condition: a sample or legacy grant-relative
		// mapping cannot see a step hidden between the two server samples, so a
		// grant without them is burned rather than consumed. The two stamps are
		// reported separately because they close different gaps: arrival bounds
		// a step in pre-lock work, completion bounds a step up to the ledger
		// commit.
		missing := ""
		switch {
		case response.ServerArrival.IsZero() && response.ServerCompleted.IsZero():
			missing = "arrival and completion stamps"
		case response.ServerArrival.IsZero():
			missing = "arrival stamp"
		case response.ServerCompleted.IsZero():
			missing = "completion stamp"
		}
		if missing != "" {
			// Do not cache the lease: a later creditPermit must renegotiate with
			// Control instead of mapping this grant with the legacy anchor. No
			// settlement is sent either, so an unverifiable lease stays charged.
			return nil, 0, fmt.Errorf("%w: Control advertised http_arrival_version=%d but returned no %s", errCreditArrivalStampMissing, httpcredit.ClockArrivalVersion, missing)
		}
		local.completed = response.ServerCompleted
		// Both stamps are present; the sample itself is still optional. The
		// completion stamp anchors both edges on its own, so a missing,
		// too-slow or causally rejected sample keeps the completion mapping
		// instead of falling back to the grant-relative (legacy) one; an
		// accepted sample only tightens the right edge.
		if validHTTPCreditClockArrival(clock, response.ServerArrival, response.Server, c, sent, received) {
			local.clock = clock
		}
	} else if validHTTPCreditClock(clock, response.Server, c, sent, received) {
		// No capability was negotiated: stamps are not part of this protocol
		// version, so even volunteered ones are ignored (see completed above).
		local.clock = clock
	}
	b.credits[key] = local
	if slot, err := local.take(wait); slot != nil || err != nil {
		return slot, 0, err
	}
	return nil, 0, errCreditExpired
}

// sampleHTTPClock reads the authoritative PostgreSQL clock without taking a
// task/run lock. The local send/receive monotonic times bracket the sample and
// make the mapping interval explicit. Any unavailable or too-wide sample falls
// back to the legacy grant-relative mapping rather than pretending zero RTT;
// an Agent that negotiated ClockArrivalVersion still requires both grant
// stamps, so only the sample anchor degrades here.
func (b *httpTaskBudget) sampleHTTPClock(ctx context.Context) *httpClockSample {
	if !b.clockSupported {
		return nil
	}
	request := map[string]any{"worker_id": b.agent.workerID, "session_id": b.agent.cfg.SessionID}
	var response httpcredit.Clock
	sent, err := b.agent.client.do(ctx, b.agent.client.control, http.MethodPost, "/api/http-clock", b.agent.client.workerToken, request, &response)
	received := time.Now()
	if err != nil || response.Version != httpcredit.ClockVersion || response.Domain == "" || response.Server.IsZero() || !received.After(sent) {
		return nil
	}
	if received.Sub(sent) >= httpcredit.Window-httpcredit.Safety {
		return nil
	}
	return &httpClockSample{sent: sent, received: received, server: response.Server, domain: response.Domain}
}

func (b *httpTaskBudget) creditLead() time.Duration {
	lead := time.Duration(b.agent.httpCreditLeadNS.Load())
	if lead <= 0 || lead > httpcredit.ClockMaxLead {
		return httpcredit.ClockMaxLead
	}
	return lead
}

func (b *httpTaskBudget) observeHTTPCreditRPC(rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	margin := max(25*time.Millisecond, rtt/4)
	lead := min(httpcredit.ClockMaxLead, rtt+margin)
	b.agent.httpCreditLeadNS.Store(int64(lead))
}

// The grant server_time and the clock sample must be causally consistent and
// from the same advertised domain. The sample was received before the grant
// was sent, so PostgreSQL must have advanced by at least that local interval;
// the tolerance only absorbs the documented drift and safety budget, never a
// measurable step backwards. An impossible local order, a jump beyond the
// bound or a changed domain falls back to the legacy mapping (which fails
// closed when the RPC is too slow) instead of trusting a stale anchor.
func validHTTPCreditClock(clock *httpClockSample, server time.Time, lease *httpcredit.Lease, sent, received time.Time) bool {
	return validHTTPCreditClockAt(clock, time.Time{}, server, lease, sent, received)
}

// The arrival stamp closes the server pre-sampling gap: it is sampled before
// any grant row lock, so the same causal floor applies to it even when the
// post-lock server_time is delayed by an unbounded lock wait. A Control that
// negotiated ClockArrivalVersion must also return a post-commit stamp;
// creditPermit rejects a grant with either stamp missing before reaching this
// check, so a rejected sample here only decides between the sample and the
// grant-relative mapping, never whether the stamps exist at all.
func validHTTPCreditClockArrival(clock *httpClockSample, arrival, server time.Time, lease *httpcredit.Lease, sent, received time.Time) bool {
	return !arrival.IsZero() && validHTTPCreditClockAt(clock, arrival, server, lease, sent, received)
}

func validHTTPCreditClockAt(clock *httpClockSample, arrival, server time.Time, lease *httpcredit.Lease, sent, received time.Time) bool {
	if clock == nil || lease == nil || clock.domain == "" || lease.ClockDomain != clock.domain || server.IsZero() {
		return false
	}
	if !received.After(sent) || !received.After(clock.received) || sent.Before(clock.received) {
		return false
	}
	if !lease.Start.After(clock.server) {
		return false
	}
	elapsed := received.Sub(clock.sent)
	tolerance := httpcredit.Safety + httpClockDrift(clock.sent, received)
	// The grant request left after the sample response arrived, so the server
	// clock must cover grantSent-sample.received minus the drift budget.
	lower := sent.Sub(clock.received) - tolerance
	delta := server.Sub(clock.server)
	if delta < lower || delta > elapsed+tolerance {
		return false
	}
	if !arrival.IsZero() {
		deltaArrival := arrival.Sub(clock.server)
		if deltaArrival < lower || deltaArrival > elapsed+tolerance {
			return false
		}
		// The post-lock stamp happens after arrival; a larger backward step in
		// between is measurable without assuming any lock duration.
		if server.Before(arrival.Add(-tolerance)) {
			return false
		}
	}
	return true
}

func (b *httpTaskBudget) creditRequest(key httpPermitKey, seq int64, c httpcredit.Request) map[string]any {
	port, _ := strconv.Atoi(key.port)
	req := map[string]any{"worker_id": b.agent.workerID, "session_id": b.agent.cfg.SessionID, "attempt_no": b.task.AttemptNo, "request_id": strconv.FormatInt(seq, 10), "connect_ip": key.ip, "host": key.host, "port": port, "segment": key.segment, "credit": c}
	if b.task.HTTPOwnershipVersion == 1 {
		req["ownership_version"] = 1
	}
	return req
}

func (b *httpTaskBudget) closeCredit(ctx context.Context, key httpPermitKey, local *localHTTPCredit) {
	if !time.Now().Before(local.sent.Add(local.lease.Until.Sub(local.server) - httpcredit.Safety)) {
		return
	}
	request := b.creditRequest(key, local.lease.SeqStart, httpcredit.Request{LeaseID: local.lease.ID, Consumed: local.consumed, SessionPool: local.lease.SessionPool, IssuerNonce: local.lease.IssuerNonce})
	var response struct {
		Settled bool `json:"settled"`
	}
	_, err := b.agent.client.do(ctx, b.agent.client.control, http.MethodPost, "/api/tasks/"+url.PathEscape(b.task.ID)+"/http-permit", b.agent.client.workerToken, request, &response)
	if err == nil && response.Settled && !local.lease.SessionPool {
		b.grants.Add(-int64(local.lease.Count - local.consumed))
	}
}

func settleHTTPBudget(ctx context.Context) {
	b, ok := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if !ok || b.shared != nil {
		return
	}
	// Do not outlive task cancellation or resume helpers to recover credit.
	select {
	case b.lock <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-b.lock }()
	for key, local := range b.credits {
		b.closeCredit(ctx, key, local)
		delete(b.credits, key)
	}
}
