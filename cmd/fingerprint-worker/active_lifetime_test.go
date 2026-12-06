package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

type activeTestConn struct {
	net.Conn
	close func() error
}

func (c activeTestConn) Close() error { return c.close() }

func activeLifetimeTransport(t *testing.T, raw, ip string) *activeTransport {
	t.Helper()
	input, _ := activeFixture(t, activeTarget)
	input.Active.EntryURL, input.Active.ConnectIP = raw, ip
	target, _ := url.Parse(raw)
	input.Active.Host = target.Host
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { transport.close() })
	return transport
}

func activeLifetimeFetch(ctx context.Context, tr *activeTransport) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, tr.target.String(), nil)
	if err != nil {
		return err
	}
	u := &activeUnitTransport{activeTransport: tr}
	response, err := u.RoundTrip(r)
	if err == nil {
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	return err
}

func activeMustBlock(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("request escaped physical closure barrier: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
}

func TestActiveTLSCancellationJoinsPhysicalCloseBeforeNextIPRequest(t *testing.T) {
	for _, segment := range []bool{false, true} {
		t.Run(fmt.Sprint("segment=", segment), func(t *testing.T) {
			var live, peak atomic.Int32
			enter := func() func() {
				n := live.Add(1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				return func() { live.Add(-1) }
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			hello, peerClosed := make(chan struct{}), make(chan struct{})
			go func() {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				end := enter()
				var first [1]byte
				if _, err := io.ReadFull(c, first[:]); err == nil {
					close(hello)
				}
				io.Copy(io.Discard, c) // Consume ClientHello; never send a TLS reply.
				end()
				close(peerClosed)
			}()
			first := activeLifetimeTransport(t, "https://"+listener.Addr().String()+"/stalled", "127.0.0.1")
			first.timeout = 3 * time.Second
			first.base.TLSHandshakeTimeout = 3 * time.Second
			dial := first.dial
			var physicallyClosed atomic.Bool
			first.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return activeTestConn{Conn: c, close: func() error {
					err := c.Close()
					<-peerClosed // Include the real peer's EOF acknowledgement in Close.
					physicallyClosed.Store(true)
					return err
				}}, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if segment {
				first.ctx, first.cancel = context.WithCancel(first.ctx)
				cancel = first.cancel
			}
			done := make(chan error, 1)
			go func() { done <- activeLifetimeFetch(ctx, first) }()
			select {
			case <-hello:
			case <-time.After(3 * time.Second):
				t.Fatal("TLS ClientHello was not observed")
			}
			started := time.Now()
			cancel()
			select {
			case err := <-done:
				if err == nil || !physicallyClosed.Load() || live.Load() != 0 {
					t.Fatalf("early TLS cancellation return: err=%v closed=%v live=%d", err, physicallyClosed.Load(), live.Load())
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation waited for the longer TLS handshake timeout")
			}
			next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				end := enter()
				defer end()
				fmt.Fprint(w, "next port and alias")
			}))
			defer next.Close()
			u, _ := url.Parse(next.URL)
			u.Host = net.JoinHostPort("next.example.test", u.Port())
			second := activeLifetimeTransport(t, u.String(), "127.0.0.1")
			if err := activeLifetimeFetch(context.Background(), second); err != nil {
				t.Fatal(err)
			}
			if !first.close() || !second.close() || peak.Load() != 1 {
				t.Fatalf("TLS/gate close proof failed: peak=%d", peak.Load())
			}
			t.Logf("TLS timeout=3s cancellation_close_join=%s peak_connections=%d", time.Since(started), peak.Load())
		})
	}
}

func TestActiveLifetimeBarrierKeepsSameIPAndAllowsIndependentIP(t *testing.T) {
	for _, lateDial := range []bool{false, true} {
		t.Run(fmt.Sprint("late_dial=", lateDial), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Connection", "close")
				fmt.Fprint(w, "done")
			}))
			defer server.Close()
			first := activeLifetimeTransport(t, server.URL, "127.0.0.1")
			barrier, entered := make(chan struct{}), make(chan struct{})
			var release sync.Once
			unblock := func() { release.Do(func() { close(barrier) }) }
			defer unblock()
			dial := first.dial
			first.dial = func(_ context.Context, network, addr string) (net.Conn, error) {
				c, err := dial(context.Background(), network, addr)
				if err != nil {
					return nil, err
				}
				if lateDial {
					close(entered)
					<-barrier // Deliberately ignore cancellation until the explicit barrier.
					return c, nil
				}
				return activeTestConn{Conn: c, close: func() error {
					close(entered)
					<-barrier
					return c.Close()
				}}, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- activeLifetimeFetch(ctx, first) }()
			<-entered
			cancel()
			if lateDial {
				activeMustBlock(t, done)
			}
			proof := make(chan bool, 1)
			go func() { proof <- first.close() }()
			select {
			case closed := <-proof:
				t.Fatalf("certificate escaped blocked dial/Close: %v", closed)
			case <-time.After(40 * time.Millisecond):
			}
			second := activeLifetimeTransport(t, server.URL, "127.0.0.1")
			same := make(chan error, 1)
			go func() { same <- activeLifetimeFetch(context.Background(), second) }()
			activeMustBlock(t, same)
			waiting, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer stop()
			if err := activeLifetimeFetch(waiting, activeLifetimeTransport(t, server.URL, "127.0.0.1")); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("same-IP waiter did not cancel cleanly: %v", err)
			}
			independent := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "independent") }))
			ln, err := net.Listen("tcp4", "127.0.0.2:0")
			if err != nil {
				t.Fatal(err)
			}
			independent.Listener = ln
			independent.Start()
			defer independent.Close()
			other := activeLifetimeTransport(t, independent.URL, "127.0.0.2")
			if err := activeLifetimeFetch(context.Background(), other); err != nil || !other.close() {
				t.Fatalf("different IP blocked or lost closure: %v", err)
			}
			unblock()
			<-done
			if !<-proof {
				t.Fatal("released barrier did not yield a closure certificate")
			}
			if err := <-same; err != nil || !second.close() {
				t.Fatalf("same IP did not resume after close join: %v", err)
			}
		})
	}
}

// The production IPC caller passes a real closure proof, including errors that
// executeActivePlan records as partial while its outer error remains nil.
func TestActivePlanClosureProofOnPartialTLS(t *testing.T) {
	input, _ := activeFixture(t, activeTarget)
	input.Active.EntryURL = "https://stalled.example.test:443/"
	input.Active.Host = "stalled.example.test:443"
	engine := fixtureEngine(t, `[]`, `[{"id":"stall","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["never"]}]}]}]`, `{"fingerprint":[]}`)
	input.Active.SegmentDeadline = time.Now().Add(80 * time.Millisecond)
	closed := false
	create := func(ctx context.Context, in webevidence.MatchRequest, u *url.URL) (*activeTransport, error) {
		tr, err := newActiveTransport(ctx, in, u)
		if err != nil {
			return nil, err
		}
		tr.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return tr, nil
	}
	_, out, err := executeActivePlanWithProof(engine, input, nil, &closed, create)
	if err != nil || out.Complete || !closed || out.Requests != 1 {
		t.Fatalf("partial execution proof: out=%+v closed=%v err=%v", out, closed, err)
	}
}

func TestActiveTrackedTLSNegotiationAndKeepAlive(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprint("http2=", h2), func(t *testing.T) {
			var hits, connections atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				want := "http/1.1"
				if h2 {
					want = "h2"
				}
				if r.TLS == nil || r.TLS.ServerName != "scanner.example.test" || r.TLS.NegotiatedProtocol != want {
					t.Errorf("TLS identity/protocol changed: %+v", r.TLS)
				}
				hits.Add(1)
				fmt.Fprint(w, "tracked TLS")
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.EnableHTTP2 = h2
			server.StartTLS()
			defer server.Close()
			tr := activeLifetimeTransport(t, server.URL, "127.0.0.1")
			tr.tlsConfig.ServerName = "scanner.example.test"
			tr.tlsConfig.MinVersion = tls.VersionTLS12
			tr.newConnectionPool()
			for i := 0; i < 2; i++ {
				if err := activeLifetimeFetch(context.Background(), tr); err != nil {
					t.Fatal(err)
				}
			}
			if !tr.close() || hits.Load() != 2 || connections.Load() != 1 {
				t.Fatalf("TLS keepalive/closure lost: hits=%d connections=%d", hits.Load(), connections.Load())
			}
		})
	}
}

func TestActivePoolRedialJoinsPreviousPhysicalClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		fmt.Fprint(w, "fresh connection")
	}))
	defer server.Close()
	tr := activeLifetimeTransport(t, server.URL, "127.0.0.1")
	entered, barrier := make(chan struct{}), make(chan struct{})
	var signal, release sync.Once
	unblock := func() { release.Do(func() { close(barrier) }) }
	defer unblock()
	var dials atomic.Int32
	dial := tr.dial
	tr.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return activeTestConn{Conn: conn, close: func() error {
			signal.Do(func() { close(entered) })
			<-barrier
			return conn.Close()
		}}, nil
	}
	if err := activeLifetimeFetch(context.Background(), tr); err != nil {
		t.Fatal(err)
	}
	<-entered
	next := make(chan error, 1)
	go func() { next <- activeLifetimeFetch(context.Background(), tr) }()
	activeMustBlock(t, next)
	if dials.Load() != 1 {
		t.Fatal("MaxConnsPerHost released a connection before physical Close returned", dials.Load())
	}
	unblock()
	if err := <-next; err != nil || !tr.close() || dials.Load() != 2 {
		t.Fatalf("redial did not resume after physical Close: err=%v dials=%d", err, dials.Load())
	}
}
