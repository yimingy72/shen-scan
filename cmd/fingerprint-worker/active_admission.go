package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"scanplatform/internal/httpadmission"
)

type activeAdmissionError struct{ err error }
type activeDialContextKey struct{}

func (e *activeAdmissionError) Error() string { return e.err.Error() }
func (e *activeAdmissionError) Unwrap() error { return e.err }

// The shared httpadmission.Transport intentionally requires fresh connections.
// This local gate permits pooled connections: wait before acquiring a socket,
// validate the pinned peer and permit at GotConn, and refresh without queueing
// on that socket. An expired/pending grant closes the unsent socket and retries
// outside the pool, with the same immutable URL/sequence for the permit RPC.
func (t *activeTransport) admittedRoundTrip(request *http.Request, seq int) (*http.Response, error) {
	if t.input.Active.FetchEndpoint.URL != "" {
		result, err := t.input.Active.FetchEndpoint.Do(request, t.input.Identity, int64(seq), t.input.Active.ConnectIP, t.tlsConfig.ServerName)
		if err != nil {
			return nil, err
		}
		return result.HTTPResponse(request)
	}
	for request.Context().Err() == nil {
		if err := t.takeIP(request.Context()); err != nil {
			return nil, err
		}
		deadline, err := t.permit(request.Context(), request.URL.String(), seq, true)
		if errors.Is(err, httpadmission.ErrExpired) {
			select {
			case <-request.Context().Done():
				return nil, request.Context().Err()
			case <-time.After(5 * time.Millisecond):
			}
			continue
		}
		if err != nil {
			return nil, &activeAdmissionError{err}
		}
		if !time.Now().Before(deadline) {
			return nil, &activeAdmissionError{errors.New("active HTTP permission expired before connection")}
		}
		ctx, cancel := context.WithTimeout(request.Context(), t.timeout)
		var mu sync.Mutex
		var gateErr error
		retry := false
		connections := 0
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			connections++
			automaticRetry := connections > 1
			mu.Unlock()
			remote, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String())
			if automaticRetry {
				// net/http may replay a GET after EOF on a reused connection.
				// Never hide a second HTTP attempt under one budget/permit: leave
				// this unit incomplete so its next execution reserves a new one.
				err = errors.New("active HTTP retry requires a new admitted execution")
			} else if err != nil || !net.ParseIP(t.input.Active.ConnectIP).Equal(net.ParseIP(remote)) {
				err = fmt.Errorf("HTTP connection differs from permitted IP")
			} else if !time.Now().Before(deadline) {
				quick, stop := context.WithTimeout(ctx, 250*time.Millisecond)
				var fresh time.Time
				fresh, err = t.permit(quick, request.URL.String(), seq, false)
				pending := errors.Is(err, httpadmission.ErrExpired) || errors.Is(err, httpadmission.ErrPending) || errors.Is(quick.Err(), context.DeadlineExceeded)
				stop()
				if err == nil && !time.Now().Before(fresh) {
					err = httpadmission.ErrPending
					pending = true
				}
				if pending {
					mu.Lock()
					retry = true
					mu.Unlock()
				}
			}
			if err != nil {
				info.Conn.Close()
				mu.Lock()
				gateErr = &activeAdmissionError{err}
				mu.Unlock()
				cancel()
			}
		}}
		// net/http detaches background dial cancellation to allow pooling. The
		// fixed dialer restores this request's bounded network context.
		bounded := context.WithValue(ctx, activeDialContextKey{}, ctx)
		outbound := request.Clone(httptrace.WithClientTrace(bounded, trace))
		response, err := t.base.RoundTrip(outbound)
		mu.Lock()
		rejected, again := gateErr, retry
		mu.Unlock()
		if rejected != nil {
			if response != nil {
				response.Body.Close()
			}
			cancel()
			t.discardConnections()
			if !again {
				return nil, rejected
			}
			if request.Body != nil && request.Body != http.NoBody {
				if request.GetBody == nil {
					return nil, &activeAdmissionError{errors.New("cannot retry unsent active request with non-replayable body")}
				}
				request.Body, err = request.GetBody()
				if err != nil {
					return nil, err
				}
			}
			continue
		}
		if err != nil {
			cancel()
			t.discardConnections()
			return nil, err
		}
		response.Body = &activeResponseBody{ReadCloser: response.Body, cancel: cancel, pool: t.connections}
		return response, nil
	}
	return nil, request.Context().Err()
}

type activeResponseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	pool   *activeConnections
}

func (b *activeResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	b.pool.waitDials()
	return err
}
