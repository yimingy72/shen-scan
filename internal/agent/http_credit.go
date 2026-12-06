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

type localHTTPCredit struct {
	lease                  httpcredit.Lease
	sent, received, server time.Time
	next, consumed         int
}

var errCreditExpired = errors.New("HTTP credit expired before use")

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
	for local.next < local.lease.Count {
		offset := local.lease.Start.Sub(local.server) + time.Duration(local.next)*httpcredit.Interval
		slot := httpPermitSlot{local.received.Add(offset), local.sent.Add(offset + httpcredit.Window - httpcredit.Safety)}
		if !validHTTPPermitDeadline(slot.validUntil) || !slot.notBefore.Before(slot.validUntil) {
			local.next++
			continue
		}
		if !wait && time.Now().Before(slot.notBefore) {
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
	var response struct {
		Granted bool              `json:"granted"`
		Server  time.Time         `json:"server_time"`
		Retry   int64             `json:"retry_after_ms"`
		Credit  *httpcredit.Lease `json:"credit"`
	}
	sent, err := b.agent.client.do(ctx, b.agent.client.control, http.MethodPost, "/api/tasks/"+url.PathEscape(b.task.ID)+"/http-permit", b.agent.client.workerToken, request, &response)
	if err != nil {
		return nil, 0, fmt.Errorf("HTTP credit: %w", err)
	}
	if !response.Granted {
		if response.Retry < 1 || response.Retry > 5000 {
			return nil, 0, fmt.Errorf("invalid HTTP credit retry")
		}
		return nil, time.Duration(response.Retry) * time.Millisecond, nil
	}
	c := response.Credit
	if c == nil || c.IssuerNonce != b.agent.creditNonce || c.SessionPool != b.sessionPool || c.ID == "" || c.Count < 1 || c.Count > count || c.SeqStart != seq || c.SeqEnd != seq+int64(c.Count)-1 || c.IntervalMS != httpcredit.Interval.Milliseconds() || c.WindowMS != httpcredit.Window.Milliseconds() || response.Server.IsZero() || c.Start.IsZero() || !c.Until.Equal(c.Start.Add(time.Duration(c.Count-1)*httpcredit.Interval+httpcredit.Window)) || c.Until.Sub(response.Server) > httpcredit.TTL {
		return nil, 0, fmt.Errorf("invalid HTTP credit lease")
	}
	b.seq = c.SeqEnd
	if !c.SessionPool {
		b.grants.Add(int64(c.Count))
	}
	b.credits[key] = &localHTTPCredit{lease: *c, sent: sent, received: time.Now(), server: response.Server}
	// The next pass allocates locally; never recurse on an unusable remote lease.
	local = b.credits[key]
	if slot, err := local.take(wait); slot != nil || err != nil {
		return slot, 0, err
	}
	return nil, 0, errCreditExpired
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
