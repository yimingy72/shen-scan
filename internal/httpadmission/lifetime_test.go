package httpadmission

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type closeObservedConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeObservedConn) Close() error { err := c.Conn.Close(); c.closed.Store(true); return err }

func TestOwnershipWaitRenewsCreditBeforeOpeningSocket(t *testing.T) {
	var accepted, wire, permits, begins, ends atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire.Add(1)
		fmt.Fprint(w, "ok")
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	tr := testTransport(server, func(context.Context, string, string, string, bool) (time.Time, error) {
		if permits.Add(1) == 1 {
			return time.Now().Add(20 * time.Millisecond), nil
		}
		if ends.Load() != 1 || accepted.Load() != 0 {
			t.Error("unsent ownership was not released before renewing credit")
		}
		return time.Now().Add(time.Second), nil
	}, time.Second)
	tr.Begin = func(ctx context.Context, _, _, _ string) (func(), error) {
		if begins.Add(1) == 1 {
			select {
			case <-time.After(40 * time.Millisecond):
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		}
		return func() { ends.Add(1) }, nil
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	response, err := (&http.Client{Transport: tr}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if accepted.Load() != 1 || wire.Load() != 1 || permits.Load() != 2 || begins.Load() != 2 || ends.Load() != 2 {
		t.Fatal("ownership wait used expired credit or retained its unsent scope", wire.Load(), permits.Load(), begins.Load(), ends.Load())
	}
}

func TestOwnershipEndsOnlyAfterBodyAndConnectionClose(t *testing.T) {
	finishBody := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-finishBody:
			fmt.Fprint(w, "body")
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	var begins, ends atomic.Int32
	var tracked *closeObservedConn
	tr := testTransport(server, func(context.Context, string, string, string, bool) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}, 3*time.Second)
	tr.Begin = func(context.Context, string, string, string) (func(), error) {
		begins.Add(1)
		return func() {
			if tracked == nil || !tracked.closed.Load() {
				t.Error("ownership released before socket Close")
			}
			ends.Add(1)
		}, nil
	}
	tr.Base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx = RequestContext(ctx)
		host, port, _ := net.SplitHostPort(address)
		ctx, err := BeforeDial(ctx, host, host, port)
		if err != nil {
			return nil, err
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err == nil {
			tracked = &closeObservedConn{Conn: conn}
			conn = tracked
		}
		return AfterDial(ctx, conn, err)
	}
	resp, err := (&http.Client{Transport: tr}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if begins.Load() != 1 || ends.Load() != 0 {
		t.Fatal("headers released ownership", begins.Load(), ends.Load())
	}
	close(finishBody)
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if ends.Load() != 0 {
		t.Fatal("EOF released an unclosed Body")
	}
	resp.Body.Close()
	resp.Body.Close()
	if ends.Load() != 1 {
		t.Fatal("ownership close was not idempotent", ends.Load())
	}
}

func TestCancelledLateDialJoinsBeforeOwnershipRelease(t *testing.T) {
	var wire atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { wire.Add(1) }))
	defer server.Close()
	dialStarted, allowDial := make(chan struct{}), make(chan struct{})
	var ends atomic.Int32
	tr := testTransport(server, func(context.Context, string, string, string, bool) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}, 3*time.Second)
	tr.Begin = func(context.Context, string, string, string) (func(), error) { return func() { ends.Add(1) }, nil }
	tr.Base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx = RequestContext(ctx)
		host, port, _ := net.SplitHostPort(address)
		ctx, err := BeforeDial(ctx, host, host, port)
		if err != nil {
			return nil, err
		}
		close(dialStarted)
		<-allowDial
		// Model an asynchronous OS dial that ignores cancellation until return.
		conn, err := (&net.Dialer{}).DialContext(context.Background(), network, address)
		return AfterDial(ctx, conn, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	done := make(chan error, 1)
	go func() { _, err := (&http.Client{Transport: tr}).Do(r); done <- err }()
	select {
	case <-dialStarted:
	case <-time.After(time.Second):
		t.Fatal("dial not started")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatal("returned before late dial closed", err)
	case <-time.After(40 * time.Millisecond):
	}
	if ends.Load() != 0 {
		t.Fatal("cancel released ownership with a pending dial")
	}
	close(allowDial)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("late dial not joined")
	}
	if ends.Load() != 1 || wire.Load() != 0 {
		t.Fatal("late dial wrote traffic or failed to release", ends.Load(), wire.Load())
	}
}

func TestHelperProcessGateUsesIPAcrossPorts(t *testing.T) {
	var wire atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wire.Add(1); fmt.Fprint(w, "ok") }))
	defer server.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wire.Add(1); fmt.Fprint(w, "ok") }))
	defer other.Close()
	permit := func(context.Context, string, string, string, bool) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}
	client := &http.Client{Transport: testTransport(server, permit, 2*time.Second)}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	done := make(chan error, 1)
	go func() {
		resp, err := client.Get(other.URL)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("helper's local IP gate released before Body.Close", err)
	case <-time.After(100 * time.Millisecond):
	}
	if wire.Load() != 1 {
		t.Fatal("local helper IP aliases overlapped")
	}
	resp.Body.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("local helper IP gate failed to hand off")
	}
	if wire.Load() != 2 {
		t.Fatal("request duplicated", wire.Load())
	}
}

type slowFirstClose struct {
	net.Conn
	first          atomic.Bool
	entered, allow chan struct{}
	closed         atomic.Bool
}

func (c *slowFirstClose) Close() error {
	if !c.first.CompareAndSwap(false, true) {
		return net.ErrClosed
	}
	close(c.entered)
	<-c.allow
	err := c.Conn.Close()
	c.closed.Store(true)
	return err
}

func TestConcurrentCloseWaitsForPhysicalCloseBeforeRelease(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done() }))
	defer server.Close()
	var end atomic.Int32
	var raw *slowFirstClose
	connection := make(chan net.Conn, 1)
	allow := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(allow) }) }
	defer unblock()
	tr := testTransport(server, func(context.Context, string, string, string, bool) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}, 3*time.Second)
	tr.Begin = func(context.Context, string, string, string) (func(), error) {
		return func() {
			if !raw.closed.Load() {
				t.Error("ownership released while physical Close was pending")
			}
			end.Add(1)
		}, nil
	}
	tr.Base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx = RequestContext(ctx)
		host, port, _ := net.SplitHostPort(address)
		ctx, err := BeforeDial(ctx, host, host, port)
		if err != nil {
			return nil, err
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err == nil {
			raw = &slowFirstClose{Conn: conn, entered: make(chan struct{}), allow: allow}
			conn = raw
		}
		conn, err = AfterDial(ctx, conn, err)
		if err == nil {
			connection <- conn
		}
		return conn, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	done := make(chan error, 1)
	go func() { _, err := (&http.Client{Transport: tr}).Do(r); done <- err }()
	var conn net.Conn
	select {
	case conn = <-connection:
	case <-time.After(time.Second):
		t.Fatal("no target dial")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no target request")
	}
	closed := make(chan struct{})
	go func() { conn.Close(); close(closed) }()
	<-raw.entered
	cancel() // Other net/http/AfterFunc closers now race the slow first close.
	select {
	case err := <-done:
		t.Errorf("request ended before physical Close: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	if end.Load() != 0 {
		t.Error("owned lifetime ended before physical close")
	}
	unblock()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("background close did not finish")
	}
	if end.Load() == 0 {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("request did not finish")
		}
	}
	if end.Load() != 1 {
		t.Fatal("ownership end was not exactly once", end.Load())
	}
}
