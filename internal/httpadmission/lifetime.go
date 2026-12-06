package httpadmission

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
)

// Begin owns local/distributed execution until the matching response body and
// all target connections are closed. It runs after final-IP policy validation.
type Begin func(context.Context, string, string, string) (func(), error)

func HasLifetime(ctx context.Context) bool {
	s, _ := ctx.Value(stateKey{}).(*requestState)
	return s != nil && s.managed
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

// Preserve TLS evidence when a custom TLS dialer is wrapped for joined Close.
// net/http recognizes only a concrete tls.Conn; the gate copies this state
// onto its response without changing the connection or its lifetime.
func (c *ownedConnection) ConnectionState() tls.ConnectionState {
	if conn, ok := c.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		return conn.ConnectionState()
	}
	return tls.ConnectionState{}
}

var processHTTPIPs IPGate

// Helpers serialize each actual peer independently of Agent memory.
func localProcessRequest(ctx context.Context, ip, _, _ string) (func(), error) {
	return processHTTPIPs.Acquire(ctx, ip)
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
