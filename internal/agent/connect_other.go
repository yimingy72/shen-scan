//go:build !linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func (a *Agent) scanConnect(ctx context.Context, payload portPayload, emit func(Observation) error, attempts, timeouts *atomic.Int64) error {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	type probe struct {
		target string
		port   int
	}
	jobs := make(chan probe)
	opened := make(chan probe, 32)
	var workers sync.WaitGroup
	for i := 0; i < max(1, min(16, a.cfg.EndpointConcurrency)); i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			dialer := net.Dialer{Timeout: 750 * time.Millisecond}
			for p := range jobs {
				attempts.Add(1)
				c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(p.target, strconv.Itoa(p.port)))
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.EADDRNOTAVAIL) {
						stop(&TaskError{Reason: fmt.Sprintf("connect scan resource exhaustion: %v", err), Retryable: true})
						return
					}
					if n, ok := err.(net.Error); ok && n.Timeout() {
						timeouts.Add(1)
					}
					continue
				}
				c.Close()
				select {
				case opened <- p:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	dispatched := make(chan struct{})
	go func() {
		defer close(dispatched)
		defer close(jobs)
		for _, target := range payload.Targets {
			for _, port := range payload.TestPorts {
				select {
				case jobs <- probe{target, port}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	done := make(chan struct{})
	go func() { workers.Wait(); close(opened); close(done) }()
	var reportErr error
	for p := range opened {
		if reportErr == nil {
			reportErr = emit(Observation{Kind: "port", Target: p.target, IP: p.target, Port: p.port, Protocol: "tcp"})
			if reportErr != nil {
				stop(reportErr)
			}
		}
	}
	<-done
	<-dispatched
	if reportErr != nil {
		return reportErr
	}
	return context.Cause(ctx)
}
