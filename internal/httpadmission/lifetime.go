package httpadmission

import (
	"context"
	"net"
	"net/netip"
	"sync"
)

// Begin owns local/distributed execution until the matching response body and
// all target connections are closed. It runs after final-IP policy validation.
type Begin func(context.Context, string, string, string) (func(), error)

func HasLifetime(ctx context.Context) bool {
	s, _ := ctx.Value(stateKey{}).(*requestState)
	return s != nil && s.managed
}

type processSlot struct {
	gate  chan struct{}
	users int
}

// net/http, context cancellation and Body.Close can all close the same socket.
// Some net.Conn implementations report ErrClosed to a second closer while the
// first close is still draining I/O. All lifetime paths must join that close.
type ownedConnection struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *ownedConnection) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close() })
	return c.err
}

var processHTTPIPs = struct {
	sync.Mutex
	ips map[string]*processSlot
}{ips: make(map[string]*processSlot)}

// Helpers share this package but not Agent memory. Their fixed-IP dialer can
// therefore enforce one local request per IP without new IPC completion calls.
func localProcessRequest(ctx context.Context, ip, _, _ string) (func(), error) {
	parsed, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	ip = parsed.Unmap().String()
	processHTTPIPs.Lock()
	slot := processHTTPIPs.ips[ip]
	if slot == nil {
		slot = &processSlot{gate: make(chan struct{}, 1)}
		processHTTPIPs.ips[ip] = slot
	}
	slot.users++
	processHTTPIPs.Unlock()
	drop := func() {
		processHTTPIPs.Lock()
		slot.users--
		if slot.users == 0 {
			delete(processHTTPIPs.ips, ip)
		}
		processHTTPIPs.Unlock()
	}
	select {
	case slot.gate <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-slot.gate; drop() }) }, nil
	case <-ctx.Done():
		drop()
		return nil, context.Cause(ctx)
	}
}

func (s *requestState) beginLifetime(ip, host, port string) error {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.begin == nil || s.end != nil {
		return nil
	}
	if s.ctx.Err() != nil {
		return context.Cause(s.ctx)
	}
	end, err := s.begin(s.ctx, ip, host, port)
	if err == nil {
		s.end = end
	}
	return err
}

func (s *requestState) trackDial() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.ctx.Err() != nil {
		return context.Cause(s.ctx)
	}
	s.dials.Add(1)
	return nil
}

func (s *requestState) finishDial(conn net.Conn, err error) (net.Conn, error) {
	defer s.dials.Done()
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	s.mu.Lock()
	if s.stopped || s.ctx.Err() != nil {
		s.mu.Unlock()
		conn.Close()
		return nil, context.Cause(s.ctx)
	}
	owned := &ownedConnection{Conn: conn}
	s.connections = append(s.connections, owned)
	s.mu.Unlock()
	context.AfterFunc(s.ctx, func() { owned.Close() })
	return owned, nil
}
