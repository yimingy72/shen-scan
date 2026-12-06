package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

var errActiveConnectionsOpen = errors.New("active HTTP socket closure could not be proved")

// Every generation rejects new dials before waiting on existing ones. A late
// dial result is closed inside its counted operation, including the TLS phase.
type activeConnections struct {
	mu       sync.Mutex
	closed   bool
	dials    sync.WaitGroup
	dialSlot chan struct{}
	cancels  map[*context.CancelFunc]struct{}
	conns    map[*activeConnection]struct{}
	err      error
	once     sync.Once
}

type activeConnection struct {
	net.Conn
	pool *activeConnections
	once sync.Once
	err  error
}

// A second closer joins the first physical Close, even if the underlying Conn
// would return ErrClosed immediately to that second caller.
func (c *activeConnection) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.pool.mu.Lock()
		c.pool.err = errors.Join(c.pool.err, c.err)
		delete(c.pool.conns, c)
		c.pool.mu.Unlock()
	})
	return c.err
}

func (p *activeConnections) begin(ctx context.Context) (context.Context, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if p.closed {
		return nil, nil, errActiveConnectionsOpen
	}
	ctx, cancel := context.WithCancel(ctx)
	if p.cancels == nil {
		p.cancels = make(map[*context.CancelFunc]struct{})
		p.conns = make(map[*activeConnection]struct{})
		p.dialSlot = make(chan struct{}, 1)
	}
	p.cancels[&cancel] = struct{}{}
	p.dials.Add(1)
	return ctx, func() {
		cancel()
		p.mu.Lock()
		delete(p.cancels, &cancel)
		p.mu.Unlock()
		p.dials.Done()
	}, nil
}

func (p *activeConnections) own(ctx context.Context, raw net.Conn) (*activeConnection, error) {
	c := &activeConnection{Conn: raw, pool: p}
	p.mu.Lock()
	stopped := p.closed || ctx.Err() != nil
	if !stopped {
		p.conns[c] = struct{}{}
	}
	p.mu.Unlock()
	if stopped {
		c.Close()
		return nil, errActiveConnectionsOpen
	}
	return c, nil
}

func (p *activeConnections) close() bool {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		for cancel := range p.cancels {
			(*cancel)()
		}
		conns := make([]*activeConnection, 0, len(p.conns))
		for c := range p.conns {
			conns = append(conns, c)
		}
		p.mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
		p.dials.Wait()
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err == nil && len(p.conns) == 0 && len(p.cancels) == 0
}

// The request context is canceled before this barrier. No future dial using
// that context can increment the counter; the next request still owns no slot.
func (p *activeConnections) waitDials() {
	p.mu.Lock()
	p.mu.Unlock()
	p.dials.Wait()
}

func (t *activeTransport) newConnectionPool() {
	p := &activeConnections{}
	t.connections = p
	t.base = &http.Transport{Proxy: nil, DisableCompression: true, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig: t.tlsConfig.Clone(), ForceAttemptHTTP2: true, TLSHandshakeTimeout: t.timeout, ResponseHeaderTimeout: t.timeout}
	dial := func(ctx context.Context, network, addr string, secure bool) (net.Conn, error) {
		trace := httptrace.ContextClientTrace(ctx)
		bounded, ok := ctx.Value(activeDialContextKey{}).(context.Context)
		if !ok {
			return nil, errors.New("active dial has no request lifetime")
		}
		ctx, finish, err := p.begin(bounded)
		if err != nil {
			return nil, err
		}
		defer finish()
		select {
		case p.dialSlot <- struct{}{}:
			defer func() { <-p.dialSlot }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// net/http decrements MaxConnsPerHost before Conn.Close returns. A new
		// dial must therefore join the preceding physical connection itself.
		p.mu.Lock()
		previous := make([]*activeConnection, 0, len(p.conns))
		for c := range p.conns {
			previous = append(previous, c)
		}
		p.mu.Unlock()
		for _, c := range previous {
			c.Close()
		}
		p.mu.Lock()
		unsafe := p.closed || p.err != nil
		p.mu.Unlock()
		if unsafe || ctx.Err() != nil {
			return nil, errActiveConnectionsOpen
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || !strings.EqualFold(host, t.target.Hostname()) || port != urlPort(t.target) {
			return nil, errors.New("active template left admitted HTTP origin")
		}
		raw, err := t.dial(ctx, network, net.JoinHostPort(t.input.Active.ConnectIP, port))
		if raw == nil {
			if err == nil {
				err = errors.New("active dial returned no connection")
			}
			return nil, err
		}
		conn, ownErr := p.own(ctx, raw)
		if err != nil || ownErr != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, errors.Join(err, ownErr)
		}
		if !secure {
			return conn, nil
		}
		// Keep the concrete tls.Conn so net/http retains TLS evidence and its
		// negotiated HTTP/2 adapter. Its underlying physical Conn has joined Close.
		config := t.base.TLSClientConfig.Clone()
		if config.ServerName == "" {
			config.ServerName = host
		}
		tlsConn := tls.Client(conn, config)
		if trace != nil && trace.TLSHandshakeStart != nil {
			trace.TLSHandshakeStart()
		}
		handshakeCtx, cancel := context.WithCancel(ctx)
		if timeout := t.base.TLSHandshakeTimeout; timeout > 0 {
			cancel()
			handshakeCtx, cancel = context.WithTimeout(ctx, timeout)
		}
		err = tlsConn.HandshakeContext(handshakeCtx)
		cancel()
		if trace != nil && trace.TLSHandshakeDone != nil {
			trace.TLSHandshakeDone(tlsConn.ConnectionState(), err)
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	t.base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(ctx, network, addr, false)
	}
	t.base.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(ctx, network, addr, true)
	}
}

// Called only by the serialized request owner. Idle keepalive connections retain
// the actual-IP lease; an error or final segment close must physically drain it.
func (t *activeTransport) closeConnections() bool {
	closed := t.connections.close()
	t.base.CloseIdleConnections()
	if closed {
		if t.releaseIP != nil {
			t.releaseIP()
			t.releaseIP = nil
		}
	} else {
		t.mu.Lock()
		t.stopErr = errActiveConnectionsOpen
		t.mu.Unlock()
		t.cancel()
	}
	return closed
}

func (t *activeTransport) discardConnections() {
	if t.closeConnections() && t.ctx.Err() == nil {
		t.newConnectionPool()
	}
}

func (t *activeTransport) takeIP(ctx context.Context) error {
	if t.releaseIP != nil {
		return nil
	}
	release, err := acquireActiveIP(ctx, t.input.Active.ConnectIP)
	if err == nil {
		t.releaseIP = release
	}
	return err
}
