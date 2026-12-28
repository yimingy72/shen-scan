package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultTCPMaxConnections = 16
	defaultTCPMaxConnBytes   = int64(1 << 20)
	defaultTCPMaxTotalBytes  = int64(4 << 20)
	defaultTCPDialTimeout    = 10 * time.Second
	defaultTCPIOTimeout      = 15 * time.Second
)

type tcpScopeProxyOptions struct {
	Policy         targetPolicy
	TargetHost     string
	MaxConnections int
	MaxConnBytes   int64
	MaxTotalBytes  int64
	DialTimeout    time.Duration
	IOTimeout      time.Duration
}

type tcpScopeProxy struct {
	ctx        context.Context
	cancelStop func() bool
	listener   net.Listener
	targetIP   netip.Addr
	targetPort int
	proxyPort  int
	budgetFn   func(context.Context, string, int) error
	opts       tcpScopeProxyOptions
	wg         sync.WaitGroup

	mu               sync.Mutex
	closed           bool
	connCount        int
	bytesTransferred int64
	truncated        bool
	firstErr         error
	requestRaw       bytes.Buffer
	responseRaw      bytes.Buffer
	connections      map[net.Conn]struct{}
}

// startTCPScopeProxy binds an ephemeral 127.0.0.1 listener that forwards only to
// a single target-guard-validated IP:Port with connection, rate, byte, and
// timeout bounds. External subprocesses (nuclei) only talk to this loopback port.
func startTCPScopeProxy(
	ctx context.Context,
	targetIP string,
	targetPort int,
	budgetFn func(context.Context, string, int) error,
	opts tcpScopeProxyOptions,
) (*tcpScopeProxy, error) {
	if targetPort < 1 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid TCP target port %d", targetPort)
	}
	target := strings.TrimSpace(targetIP)
	if target == "" {
		target = strings.TrimSpace(opts.TargetHost)
	}
	if target == "" {
		return nil, errors.New("TCP target host or IP is required")
	}
	policy := opts.Policy
	if policy.resolver == nil {
		policy.resolver = net.DefaultResolver
	}
	resolved, err := policy.resolve(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("target guard blocked TCP target %q: %w", target, err)
	}
	pinnedIP := resolved[0].Unmap()
	if err := policy.validateIP(pinnedIP); err != nil {
		return nil, fmt.Errorf("target guard blocked TCP IP %s: %w", pinnedIP, err)
	}
	portStr := strconv.Itoa(targetPort)
	if opts.TargetHost != "" {
		if err := policy.validateEndpoint(ctx, opts.TargetHost, portStr); err != nil {
			return nil, err
		}
	}
	if err := policy.validateEndpoint(ctx, pinnedIP.String(), portStr); err != nil {
		return nil, err
	}
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = defaultTCPMaxConnections
	}
	if opts.MaxConnBytes <= 0 {
		opts.MaxConnBytes = defaultTCPMaxConnBytes
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = defaultTCPMaxTotalBytes
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultTCPDialTimeout
	}
	if opts.IOTimeout <= 0 {
		opts.IOTimeout = defaultTCPIOTimeout
	}
	opts.Policy = policy
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen tcp scope proxy: %w", err)
	}
	_, proxyPortStr, _ := net.SplitHostPort(listener.Addr().String())
	proxyPort, _ := strconv.Atoi(proxyPortStr)
	p := &tcpScopeProxy{
		ctx:         ctx,
		listener:    listener,
		targetIP:    pinnedIP,
		targetPort:  targetPort,
		proxyPort:   proxyPort,
		budgetFn:    budgetFn,
		opts:        opts,
		connections: make(map[net.Conn]struct{}),
	}
	p.cancelStop = context.AfterFunc(ctx, func() {
		_ = p.Close()
	})
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

func (p *tcpScopeProxy) Addr() string {
	return p.listener.Addr().String()
}

func (p *tcpScopeProxy) Port() int {
	return p.proxyPort
}

func (p *tcpScopeProxy) TargetIP() string {
	return p.targetIP.String()
}

func (p *tcpScopeProxy) ConnCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.connCount
}

func (p *tcpScopeProxy) BytesTransferred() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bytesTransferred
}

func (p *tcpScopeProxy) Truncated() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.truncated
}

func (p *tcpScopeProxy) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.firstErr
}

func (p *tcpScopeProxy) Evidence() (string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requestRaw.String(), p.responseRaw.String()
}

func (p *tcpScopeProxy) Close() error {
	if p.cancelStop != nil {
		p.cancelStop()
	}
	p.mu.Lock()
	already := p.closed
	p.closed = true
	conns := make([]net.Conn, 0, len(p.connections))
	for conn := range p.connections {
		conns = append(conns, conn)
	}
	p.mu.Unlock()
	var closeErr error
	if !already && p.listener != nil {
		closeErr = p.listener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	p.wg.Wait()
	return closeErr
}

func (p *tcpScopeProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.setErr(err)
			}
			return
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = clientConn.Close()
			return
		}
		if p.connCount >= p.opts.MaxConnections {
			if p.firstErr == nil {
				p.firstErr = fmt.Errorf("tcp scope proxy connection limit (%d) exceeded", p.opts.MaxConnections)
			}
			p.mu.Unlock()
			_ = clientConn.Close()
			continue
		}
		p.connCount++
		p.connections[clientConn] = struct{}{}
		p.mu.Unlock()

		p.wg.Add(1)
		go p.handleConn(clientConn)
	}
}

func (p *tcpScopeProxy) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.mu.Lock()
	delete(p.connections, c)
	p.mu.Unlock()
	_ = c.Close()
}

func (p *tcpScopeProxy) trackConn(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.connections[c] = struct{}{}
	return true
}

func (p *tcpScopeProxy) setErr(err error) {
	if err == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.firstErr == nil {
		p.firstErr = err
	}
}

func (p *tcpScopeProxy) handleConn(clientConn net.Conn) {
	defer p.wg.Done()
	defer p.untrackConn(clientConn)

	if p.budgetFn != nil {
		if err := p.budgetFn(p.ctx, p.targetIP.String(), p.targetPort); err != nil {
			p.setErr(err)
			return
		}
	}
	if err := p.opts.Policy.validateIP(p.targetIP); err != nil {
		p.setErr(err)
		return
	}
	pinnedAddr := net.JoinHostPort(p.targetIP.String(), strconv.Itoa(p.targetPort))
	dialer := &net.Dialer{
		Timeout: p.opts.DialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, portStr, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || addr.Unmap() != p.targetIP || portStr != strconv.Itoa(p.targetPort) {
				return fmt.Errorf("blocked TCP dial outside pinned endpoint %s", pinnedAddr)
			}
			return p.opts.Policy.validateIP(addr.Unmap())
		},
	}
	upstreamConn, err := dialer.DialContext(p.ctx, "tcp", pinnedAddr)
	if err != nil {
		p.setErr(err)
		return
	}
	if !p.trackConn(upstreamConn) {
		_ = upstreamConn.Close()
		return
	}
	defer p.untrackConn(upstreamConn)

	var connBytes int64
	var bytesMu sync.Mutex
	var relayWG sync.WaitGroup
	relay := func(dst, src net.Conn, isResponse bool) {
		defer relayWG.Done()
		buf := make([]byte, 16*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(p.opts.IOTimeout))
			n, rerr := src.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				limitHit := false
				bytesMu.Lock()
				remainingConn := p.opts.MaxConnBytes - connBytes
				if remainingConn <= 0 {
					limitHit = true
					n = 0
				} else if int64(n) > remainingConn {
					n = int(remainingConn)
					limitHit = true
				}
				connBytes += int64(n)
				bytesMu.Unlock()

				if n > 0 {
					chunk = chunk[:n]
					p.mu.Lock()
					remainingTotal := p.opts.MaxTotalBytes - p.bytesTransferred
					if remainingTotal <= 0 {
						limitHit = true
						n = 0
					} else if int64(n) > remainingTotal {
						n = int(remainingTotal)
						limitHit = true
					}
					if n > 0 {
						chunk = chunk[:n]
						p.bytesTransferred += int64(n)
						if isResponse {
							appendBounded(&p.responseRaw, string(chunk), maxRawResponse)
						} else {
							appendBounded(&p.requestRaw, string(chunk), maxRawRequest)
						}
					}
					if limitHit {
						p.truncated = true
					}
					p.mu.Unlock()
				} else if limitHit {
					p.mu.Lock()
					p.truncated = true
					p.mu.Unlock()
				}

				if n > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(p.opts.IOTimeout))
					if _, werr := dst.Write(chunk); werr != nil {
						return
					}
				}
				if limitHit {
					_ = clientConn.Close()
					_ = upstreamConn.Close()
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}
				return
			}
		}
	}
	relayWG.Add(2)
	go relay(upstreamConn, clientConn, false)
	go relay(clientConn, upstreamConn, true)
	relayWG.Wait()
}
