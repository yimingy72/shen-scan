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
	shards [32]*httpCreditShard
}
type httpCreditShard struct {
	lock chan struct{}
	ips  map[string]pooledHTTPCredit
}

func newHTTPSessionCredits() *httpSessionCredits {
	p := &httpSessionCredits{}
	for i := range p.shards {
		p.shards[i] = &httpCreditShard{lock: make(chan struct{}, 1), ips: make(map[string]pooledHTTPCredit)}
	}
	return p
}

func (p *httpSessionCredits) forIP(ip string) *httpCreditShard {
	h := uint32(2166136261)
	for i := range ip {
		h = (h ^ uint32(ip[i])) * 16777619
	}
	return p.shards[h%uint32(len(p.shards))]
}

func plainHTTPTask(task Task) bool {
	var p struct {
		Profile  string          `json:"web_execution_profile"`
		Phase    string          `json:"phase"`
		Progress json.RawMessage `json:"http_progress"`
	}
	return (task.Type == "http" || task.Type == "service" && task.HTTPServicePool) && json.Unmarshal(task.Payload, &p) == nil && p.Profile == "" && p.Phase == "" && len(p.Progress) == 0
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
	p := b.shared.forIP(key.ip)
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
	if b.reservation != nil || b.task.Type == "service" {
		demand = 4
	}
	if credit, ok := p.ips[key.ip]; ok {
		if slot, err := credit.local.take(wait); slot != nil || err != nil {
			if slot != nil {
				b.grants.Add(1)
			}
			return slot, 0, err
		}
		if (b.reservation != nil || b.task.Type == "service") && credit.local.consumed == credit.local.lease.Count {
			demand = min(httpcredit.MaxCount, credit.local.lease.Count*4)
		}
		credit.owner.closeCredit(ctx, credit.key, credit.local)
		delete(p.ips, key.ip)
	}
	// Bound memory to the active credit window, even across many completed tasks.
	for ip, credit := range p.ips {
		if !validHTTPPermitDeadline(credit.local.sent.Add(credit.local.lease.Until.Sub(credit.local.server))) {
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
		// The pool owns its metadata copy. Borrowers in different IP shards must
		// never mutate the originating task's map or invert its budget lock.
		owner := &httpTaskBudget{agent: b.agent, task: b.task}
		p.ips[key.ip] = pooledHTTPCredit{owner, key, local}
		delete(b.credits, key)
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
	for _, p := range a.httpCredits.shards {
		select {
		case p.lock <- struct{}{}:
		case <-ctx.Done():
			return
		}
		for ip, credit := range p.ips {
			credit.owner.closeCredit(ctx, credit.key, credit.local)
			delete(p.ips, ip)
		}
		<-p.lock
	}
}

// Settle while the original lease is still valid. Idle short tasks must not
// leave known consumption unreported until Agent shutdown. Only the unissued
// tail is discarded locally; central rate reservations never move backwards.
func (a *Agent) maintainHTTPCredits(ctx context.Context) {
	defer a.wg.Done()
	if a.httpCredits == nil {
		return
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for _, p := range a.httpCredits.shards {
			select {
			case p.lock <- struct{}{}:
			default:
				continue
			}
			for ip, credit := range p.ips {
				until := credit.local.sent.Add(credit.local.lease.Until.Sub(credit.local.server) - httpcredit.Safety)
				if credit.local.next < credit.local.lease.Count && time.Until(until) > 100*time.Millisecond {
					continue
				}
				closeCtx, stop := context.WithDeadline(ctx, until)
				credit.owner.closeCredit(closeCtx, credit.key, credit.local)
				stop()
				delete(p.ips, ip)
			}
			<-p.lock
		}
	}
}
