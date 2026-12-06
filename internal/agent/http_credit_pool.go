package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"scanplatform/internal/httpcredit"
)

type pooledHTTPCredit struct {
	owner *httpTaskBudget
	key   httpPermitKey
	local *localHTTPCredit
}
type httpSessionCredits struct {
	lock chan struct{}
	ips  map[string]pooledHTTPCredit
}

func newHTTPSessionCredits() *httpSessionCredits {
	return &httpSessionCredits{lock: make(chan struct{}, 1), ips: make(map[string]pooledHTTPCredit)}
}

func plainHTTPTask(task Task) bool {
	var p struct {
		Profile  string          `json:"web_execution_profile"`
		Phase    string          `json:"phase"`
		Progress json.RawMessage `json:"http_progress"`
	}
	return task.Type == "http" && json.Unmarshal(task.Payload, &p) == nil && p.Profile == "" && p.Phase == "" && len(p.Progress) == 0
}

// The pool owns rate slots only. Each consumer must still be an authorized,
// live task execution with its own helper origin/address guard. Tasks with
// Browser/active budgets keep execution-scoped credit. Passive full tasks share
// rate slots while spending only their own pre-reserved claim segment.
func (b *httpTaskBudget) pooledPermit(ctx context.Context, key httpPermitKey, wait bool) (*httpPermitSlot, time.Duration, error) {
	if b.reservation != nil && (key.segment != b.reservation.Segment || b.grants.Load() >= int64(b.reservation.Remaining) || !time.Now().Before(b.reservationDeadline)) {
		return nil, 0, fmt.Errorf("passive segment reservation exhausted or expired")
	}
	if err := b.bindCreditEndpoint(key); err != nil {
		return nil, 0, err
	}
	p := b.shared
	select {
	case p.lock <- struct{}{}:
	case <-ctx.Done():
		return nil, 0, context.Cause(ctx)
	}
	defer func() { <-p.lock }()
	if ctx.Err() != nil {
		return nil, 0, context.Cause(ctx)
	}
	demand := httpcredit.MaxCount
	if b.reservation != nil {
		demand = 4
	}
	if credit, ok := p.ips[key.ip]; ok {
		if slot, err := credit.local.take(wait); slot != nil || err != nil {
			if slot != nil {
				b.grants.Add(1)
			}
			return slot, 0, err
		}
		if b.reservation != nil && credit.local.consumed == credit.local.lease.Count {
			demand = min(httpcredit.MaxCount, credit.local.lease.Count*4)
		}
		credit.owner.closeCredit(ctx, credit.key, credit.local)
		delete(credit.owner.credits, credit.key)
		delete(p.ips, key.ip)
	}
	// Bound memory to the active credit window, even across many completed tasks.
	for ip, credit := range p.ips {
		if !validHTTPPermitDeadline(credit.local.sent.Add(credit.local.lease.Until.Sub(credit.local.server))) {
			delete(credit.owner.credits, credit.key)
			delete(p.ips, ip)
		}
	}
	// Session rate credit is independent of this entry's logical request count.
	// No cumulative budget is reserved/refunded for an ordinary HTTP task.
	leaseCtx := context.WithValue(ctx, httpPermitBatchLimitKey{}, httpPermitBatchLimit{remaining: demand, multi: true})
	slot, retry, err := b.creditPermit(leaseCtx, key, wait)
	if slot != nil {
		b.grants.Add(1)
	}
	if local := b.credits[key]; local != nil {
		p.ips[key.ip] = pooledHTTPCredit{b, key, local}
	}
	return slot, retry, err
}

func (b *httpTaskBudget) bindCreditEndpoint(key httpPermitKey) error {
	boundKey := key
	boundKey.ip = ""
	boundKey.host = strings.TrimSuffix(strings.ToLower(key.host), ".")
	if prior, ok := b.bindings[boundKey]; ok {
		if prior != key.ip {
			return fmt.Errorf("HTTP endpoint connect IP changed within this execution")
		}
		return nil
	}
	var p struct {
		Endpoints []Endpoint `json:"endpoints"`
	}
	if json.Unmarshal(b.task.Payload, &p) != nil {
		return fmt.Errorf("invalid credit task endpoints")
	}
	parsed, err := netip.ParseAddr(key.ip)
	if err != nil || b.agent.policy.validateIP(parsed) != nil {
		return fmt.Errorf("invalid credit connection IP")
	}
	allowed := false
	for _, ep := range p.Endpoints {
		raw, err := endpointURL(ep)
		if err != nil {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || !equalHost(u.Hostname(), key.host) || urlPort(u) != key.port {
			continue
		}
		if ep.IP != "" {
			ip, err := netip.ParseAddr(ep.IP)
			if err != nil || ip.Unmap() != parsed.Unmap() {
				continue
			}
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.Unmap() != parsed.Unmap() {
			continue
		}
		allowed = true
		break
	}
	if !allowed {
		return fmt.Errorf("credit endpoint is outside the current task")
	}
	if b.bindings == nil {
		b.bindings = make(map[httpPermitKey]string)
	}
	b.bindings[boundKey] = key.ip
	return nil
}

func (a *Agent) closeSharedHTTPCredits() {
	if a.httpCredits == nil {
		return
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	p := a.httpCredits
	select {
	case p.lock <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-p.lock }()
	for ip, credit := range p.ips {
		credit.owner.closeCredit(ctx, credit.key, credit.local)
		delete(credit.owner.credits, credit.key)
		delete(p.ips, ip)
	}
}
