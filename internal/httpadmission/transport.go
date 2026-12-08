// Package httpadmission gates scanner HTTP writes without holding target sockets
// during quota queueing. It is shared by the Agent and its bounded Web helper.
package httpadmission

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

var ErrPending = errors.New("HTTP permission not immediately available")
var ErrExpired = errors.New("local HTTP permit expired")

func pendingPermit(err error) bool {
	// Older local IPC adapters return this exact error without wrapping a
	// sentinel. Only permission code can reach this check; no target response
	// has been read. Other admission, identity and guard errors stay terminal.
	return errors.Is(err, ErrPending) || errors.Is(err, ErrExpired) || err != nil && err.Error() == ErrExpired.Error()
}

type Permit func(context.Context, string, string, string, bool) (time.Time, error)

type Transport struct {
	Begin          Begin
	Base           *http.Transport
	Permit         Permit
	NetworkTimeout time.Duration
}

type stateKey struct{}
type requestState struct {
	begin          Begin
	managed        bool
	end            func()
	lifeMu         sync.Mutex
	dials          sync.WaitGroup
	connections    []net.Conn
	stopped        bool
	ctx            context.Context
	cancel         context.CancelCauseFunc
	permit         Permit
	timeout        time.Duration
	mu             sync.Mutex
	timer          *time.Timer
	deadline       time.Time
	tlsState       *tls.ConnectionState
	ip, host, port string
	err            error
	retry          bool
}

// RequestContext restores cancellation stripped by net/http's background dial
// context. It excludes this gate's own GotConn trace from permission IPC.
func RequestContext(ctx context.Context) context.Context {
	if state, ok := ctx.Value(stateKey{}).(*requestState); ok {
		return state.ctx
	}
	return ctx
}

// BeforeDial is called by the fixed-IP dialer after policy/resolution, before
// opening a target socket. No target-network timer runs during this wait.
// After a successful return the dialer must call AfterDial exactly once,
// including failed/offline dials, so cancellation can join background dials.
func BeforeDial(ctx context.Context, ip, host, port string) (context.Context, error) {
	state, ok := ctx.Value(stateKey{}).(*requestState)
	if !ok {
		return ctx, nil
	}
	var deadline time.Time
	for {
		if state.ctx.Err() != nil {
			return state.ctx, fmt.Errorf("admission: %w", context.Cause(state.ctx))
		}
		var err error
		deadline, err = state.permit(state.ctx, ip, host, port, true)
		if err == nil && time.Now().Before(deadline) {
			break
		}
		if err != nil && !pendingPermit(err) {
			return state.ctx, fmt.Errorf("admission: %w", err)
		}
		// IPC delivery or scheduling may consume an otherwise valid slot.
		// Burn it and re-enter admission without a target socket or a wider
		// deadline. The original entry/caller cancellation bounds this loop.
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-state.ctx.Done():
			timer.Stop()
			return state.ctx, fmt.Errorf("admission: %w", context.Cause(state.ctx))
		case <-timer.C:
		}
	}
	// Rate credit alone grants no execution rights. Do not occupy an IP while
	// queueing/burning unusable credit: a shorter task on another Agent must be
	// able to acquire it while this request still has no target socket.
	if err := state.beginLifetime(ip, host, port); err != nil {
		return state.ctx, fmt.Errorf("admission: %w", err)
	}
	if !time.Now().Before(deadline) {
		// Ownership queueing can consume the slot. Join/release this unsent
		// lifetime before retrying admission, rather than renew while holding it.
		state.mu.Lock()
		state.err, state.retry = ErrPending, true
		state.mu.Unlock()
		return state.ctx, ErrPending
	}
	state.mu.Lock()
	state.deadline, state.ip, state.host, state.port = deadline, ip, host, port
	if state.timer == nil {
		state.timer = time.AfterFunc(state.timeout, func() { state.cancel(context.DeadlineExceeded) })
	}
	state.mu.Unlock()
	if err := state.trackDial(); err != nil {
		return state.ctx, err
	}
	return state.ctx, nil
}

// AfterDial makes parent cancellation/network expiry close a connected socket,
// including while net/http is still performing TLS in a background dial.
func AfterDial(ctx context.Context, conn net.Conn, err error) (net.Conn, error) {
	if state, ok := ctx.Value(stateKey{}).(*requestState); ok {
		return state.finishDial(conn, err)
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (t Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	if t.Base == nil || t.Permit == nil || !t.Base.DisableKeepAlives {
		return nil, errors.New("HTTP admission requires a fixed dialer and disabled keepalives")
	}
	timeout := t.NetworkTimeout
	if timeout <= 0 || timeout > 8*time.Second {
		timeout = 8 * time.Second
	}
	entryCtx, endEntry := context.WithTimeout(request.Context(), 90*time.Second)
	body := request.Body
	bodyNeedsClose := true
	defer func() {
		if bodyNeedsClose && body != nil {
			body.Close()
		}
	}()
	for entryCtx.Err() == nil {
		ctx, cancel := context.WithCancelCause(entryCtx)
		begin := t.Begin
		if begin == nil {
			begin = localProcessRequest
		}
		state := &requestState{cancel: cancel, permit: t.Permit, timeout: timeout, begin: begin, managed: t.Begin != nil}
		state.ctx = context.WithValue(ctx, stateKey{}, state)
		trace := &httptrace.ClientTrace{GotConn: state.gotConn}
		outbound := request.Clone(httptrace.WithClientTrace(state.ctx, trace))
		outbound.Body = body
		bodyNeedsClose = false
		response, err := t.Base.RoundTrip(outbound)
		state.mu.Lock()
		gateErr, retry := state.err, state.retry
		tlsState := state.tlsState
		state.mu.Unlock()
		if gateErr != nil {
			if response != nil {
				response.Body.Close()
			}
			state.stop()
			if retry && entryCtx.Err() == nil {
				if request.Body != nil && request.Body != http.NoBody {
					if request.GetBody == nil {
						endEntry()
						return nil, errors.New("cannot retry unsent HTTP setup with non-replayable body")
					}
					var bodyErr error
					body, bodyErr = request.GetBody()
					if bodyErr != nil {
						endEntry()
						return nil, bodyErr
					}
					bodyNeedsClose = true
				}
				continue
			}
			endEntry()
			return nil, gateErr
		}
		if err != nil {
			state.stop()
			endEntry()
			return nil, err
		}
		if response.TLS == nil && tlsState != nil {
			response.TLS = tlsState
		}
		response.Body = &responseBody{ReadCloser: response.Body, close: func() { state.stop(); endEntry() }}
		return response, nil
	}
	endEntry()
	return nil, context.Cause(entryCtx)
}

func (state *requestState) gotConn(info httptrace.GotConnInfo) {
	state.mu.Lock()
	if conn, ok := info.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		tlsState := conn.ConnectionState()
		if tlsState.HandshakeComplete {
			state.tlsState = &tlsState
		}
	}
	deadline, ip, host, port := state.deadline, state.ip, state.host, state.port
	state.mu.Unlock()
	remote, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String())
	if err != nil || net.ParseIP(ip) == nil || !net.ParseIP(ip).Equal(net.ParseIP(remote)) {
		state.reject(info.Conn, fmt.Errorf("HTTP connection differs from permitted IP"), false)
		return
	}
	if state.ctx.Err() != nil {
		state.reject(info.Conn, context.Cause(state.ctx), false)
		return
	}
	if !time.Now().Before(deadline) {
		// Slow TLS is supported: obtain a fresh grant, but never queue on this socket.
		quick, stop := context.WithTimeout(state.ctx, 250*time.Millisecond)
		deadline, err = state.permit(quick, ip, host, port, false)
		quickExpired := errors.Is(quick.Err(), context.DeadlineExceeded)
		stop()
		if err != nil {
			unsent := state.ctx.Err() == nil && (pendingPermit(err) || quickExpired)
			state.reject(info.Conn, err, unsent)
			return
		}
	}
	if state.ctx.Err() != nil {
		state.reject(info.Conn, context.Cause(state.ctx), false)
		return
	}
	if !time.Now().Before(deadline) {
		state.reject(info.Conn, ErrPending, true)
	}
}
func (state *requestState) reject(conn net.Conn, err error, retry bool) {
	// GotConn runs before net/http dispatches the request to its writer. Closing
	// first makes retry eligibility independent of cancellation select races.
	conn.Close()
	state.mu.Lock()
	state.err, state.retry = err, retry
	state.mu.Unlock()
	state.cancel(err)
}
func (state *requestState) stop() {
	state.cancel(context.Canceled)
	state.mu.Lock()
	state.stopped = true
	if state.timer != nil {
		state.timer.Stop()
	}
	state.mu.Unlock()
	state.dials.Wait()
	state.lifeMu.Lock()
	defer state.lifeMu.Unlock()
	for _, conn := range state.connections {
		conn.Close()
	}
	if state.end != nil {
		state.end()
		state.end = nil
	}
}

type responseBody struct {
	io.ReadCloser
	close func()
}

func (body *responseBody) Close() error { err := body.ReadCloser.Close(); body.close(); return err }
