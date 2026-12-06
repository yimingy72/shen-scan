package httpadmission

import (
	"context"
	"net/netip"
	"sync"
)

// IPGate serializes whole HTTP executions by their fixed, validated peer.
// Callers hold the release until all bodies and sockets have closed. Entries
// include waiters and are removed only after their last reference disappears.
type IPGate struct {
	mu    sync.Mutex
	peers map[netip.Addr]*ipGateEntry
}
type ipGateEntry struct {
	token chan struct{}
	users int
}

func (g *IPGate) Acquire(ctx context.Context, raw string) (func(), error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return nil, err
	}
	ip = ip.Unmap()
	g.mu.Lock()
	if g.peers == nil {
		g.peers = make(map[netip.Addr]*ipGateEntry)
	}
	p := g.peers[ip]
	if p == nil {
		p = &ipGateEntry{token: make(chan struct{}, 1)}
		g.peers[ip] = p
	}
	p.users++
	g.mu.Unlock()
	drop := func() {
		g.mu.Lock()
		p.users--
		if p.users == 0 {
			delete(g.peers, ip)
		}
		g.mu.Unlock()
	}
	select {
	case p.token <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-p.token; drop() }) }, nil
	case <-ctx.Done():
		drop()
		return nil, context.Cause(ctx)
	}
}
