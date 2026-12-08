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
	clock                  *httpClockSample
	next, consumed         int
}

var errCreditExpired = errors.New("HTTP credit expired before use")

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
		offset := local.lease.Start.Sub(server) + time.Duration(local.next)*httpcredit.Interval
		notBefore := received.Add(offset)
		validUntil := sent.Add(offset + httpcredit.Window - httpcredit.Safety)
		if local.clock != nil {
			latest := notBefore
			if now.After(latest) {
				latest = now
			}
			drift := httpClockDrift(local.clock.sent, latest.Add(httpcredit.Window))
			notBefore = notBefore.Add(drift)
			validUntil = validUntil.Add(-drift)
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
	if clock != nil {
		query := url.Values{}
		query.Set("clock_version", strconv.Itoa(httpcredit.ClockVersion))
		query.Set("lead_ms", strconv.FormatInt(b.creditLead().Milliseconds(), 10))
		permitPath += "?" + query.Encode()
	}
	var response struct {
		Granted bool              `json:"granted"`
		Server  time.Time         `json:"server_time"`
		Retry   int64             `json:"retry_after_ms"`
		Credit  *httpcredit.Lease `json:"credit"`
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
	if validHTTPCreditClock(clock, response.Server, c, sent, received) {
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
// back to the legacy grant-relative mapping rather than pretending zero RTT.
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
	delta := server.Sub(clock.server)
	// The grant request left after the sample response arrived, so the server
	// clock must cover grantSent-sample.received minus the drift budget.
	lower := sent.Sub(clock.received) - tolerance
	return delta >= lower && delta <= elapsed+tolerance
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
