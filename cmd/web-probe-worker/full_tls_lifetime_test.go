package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

type watchdogReplayConn struct {
	*tls.Conn
	closes          atomic.Int32
	transportClosed chan struct{}
}

func (c *watchdogReplayConn) Close() error {
	err := c.Conn.Close()
	if c.closes.Add(1) == 2 {
		close(c.transportClosed)
	}
	return err
}

func TestFullTransportCanceledHandshakeWatchdogCannotCloseSuccessfulTLS(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		t.Run(fmt.Sprint("admitted=", wrapped), func(t *testing.T) {
			var requests, tcpDials, watchdogCloses atomic.Int32
			transportClosed := make(chan struct{})
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.TLS.ServerName != "navigation.fixture.test" {
					t.Error("lost TLS identity", r.TLS.ServerName)
				}
				fmt.Fprint(w, "verified")
			}))
			defer target.Close()
			entry, _ := url.Parse(target.URL + "/secure")
			config := &tls.Config{InsecureSkipVerify: true, ServerName: "navigation.fixture.test"}
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				tcpDials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			base := &http.Transport{DisableKeepAlives: true, TLSClientConfig: config, DialContext: dial}
			defer base.CloseIdleConnections()
			base.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				secured := &watchdogReplayConn{Conn: tls.Client(conn, config), transportClosed: transportClosed}
				if err := secured.HandshakeContext(ctx); err != nil {
					secured.Close()
					return nil, err
				}
				// Replay fastdialer's closeAfterTimeout race without sleeps or
				// randomized select scheduling. Hold the watchdog until success
				// cancellation closes BOTH channels, then take its legal timeout
				// arm. The returned TLS connection has a successful handshake.
				timeout, cancelTimeout := context.WithCancel(context.Background())
				handshake, cancelHandshake := context.WithCancel(context.Background())
				resume, closed := make(chan struct{}), make(chan struct{})
				go func() {
					<-resume
					<-handshake.Done()
					<-timeout.Done()
					secured.Close()
					watchdogCloses.Add(1)
					close(closed)
				}()
				cancelHandshake()
				cancelTimeout()
				close(resume)
				<-closed
				return secured, nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
				if watchdogCloses.Load() != 0 {
					// Let the idle readLoop observe the watchdog's physical close
					// before roundTrip records an expected response. This forces
					// the exact readLoopPeekFailLocked failure from Round-2.
					select {
					case <-transportClosed:
					case <-ctx.Done():
					}
				}
			}})
			var transport http.RoundTripper = base
			capture := &fullCapture{ctx: ctx, target: entry, host: entry.Host, timeout: time.Second,
				input: webevidence.ProbeRequest{URL: entry.String(), ConnectIP: "127.0.0.1", MaxRequests: 1}}
			if wrapped {
				transport = capture.wrap(base)
			}
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, entry.String(), nil)
			response, err := (&http.Client{Transport: transport}).Do(request)
			if !wrapped {
				if err == nil || !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "readLoopPeekFailLocked") || watchdogCloses.Load() != 1 || requests.Load() != 0 {
					t.Fatalf("watchdog replay did not close a successful TLS connection before HTTP: %v closes=%d wire=%d", err, watchdogCloses.Load(), requests.Load())
				}
				t.Logf("deterministic inherited watchdog failure: %v", err)
				return
			}
			if err != nil {
				t.Fatal("successful TLS connection closed before HTTP", err)
			}
			response.Body.Close()
			if response.TLS == nil || !response.TLS.HandshakeComplete || response.TLS.ServerName != config.ServerName ||
				watchdogCloses.Load() != 0 || tcpDials.Load() != 1 || requests.Load() != 1 || len(capture.attempts) != 1 {
				t.Fatalf("TLS lifetime or single-attempt identity lost: TLS=%v closes=%d dials=%d wire=%d attempts=%d", response.TLS, watchdogCloses.Load(), tcpDials.Load(), requests.Load(), len(capture.attempts))
			}
		})
	}
}

type handshakeCloseBarrierConn struct {
	net.Conn
	once           sync.Once
	entered, allow chan struct{}
	closed         atomic.Bool
	err            error
}

func (c *handshakeCloseBarrierConn) Close() error {
	c.once.Do(func() {
		close(c.entered)
		<-c.allow
		c.err = c.Conn.Close()
		c.closed.Store(true)
	})
	return c.err
}

func TestFullTLSCancellationJoinsPhysicalClose(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	hello := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var first [1]byte
		if _, err := conn.Read(first[:]); err == nil {
			close(hello)
		}
		// Deliberately never send ServerHello; client cancellation must close.
		var rest [4096]byte
		for {
			if _, err := conn.Read(rest[:]); err != nil {
				return
			}
		}
	}()
	entry, _ := url.Parse("https://" + listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	entered, allow := make(chan struct{}), make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(allow) }) }
	defer unblock()
	var tracked *handshakeCloseBarrierConn
	base := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tracked = &handshakeCloseBarrierConn{Conn: conn, entered: entered, allow: allow}
		return tracked, nil
	}, DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("SDK TLS watchdog must not own this handshake")
	}}
	defer base.CloseIdleConnections()
	capture := &fullCapture{ctx: ctx, target: entry, host: entry.Host, timeout: time.Second,
		input: webevidence.ProbeRequest{URL: entry.String(), ConnectIP: "127.0.0.1", MaxRequests: 1}}
	done := make(chan error, 1)
	go func() {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, entry.String(), nil)
		response, err := (&http.Client{Transport: capture.wrap(base)}).Do(request)
		if response != nil {
			response.Body.Close()
		}
		done <- err
	}()
	select {
	case <-hello:
	case <-ctx.Done():
		t.Fatal("no TLS ClientHello", context.Cause(ctx))
	}
	cancel()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("TLS operation ended before physical Close", err)
	}
	select {
	case err := <-done:
		t.Fatal("TLS cancellation bypassed physical Close barrier", err)
	default:
	}
	unblock()
	if err := <-done; !errors.Is(err, context.Canceled) || tracked == nil || !tracked.closed.Load() {
		t.Fatal("TLS cancellation lost close proof", err)
	}
	<-serverDone
}
