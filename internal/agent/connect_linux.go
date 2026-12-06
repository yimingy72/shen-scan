//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync/atomic"
	"time"

	"syscall"
)

type pendingConnect struct {
	target string
	port   int
	epoch  int32
	until  time.Time
}

// The ordinary Dialer creates timers, cancellation state and netpoll bookkeeping
// for every refused port. One bounded epoll set shares those costs while still
// completing actual TCP handshakes and checking SO_ERROR. No raw SYN or inferred
// open-port receipts are used. Guards and explicit port scope ran in the caller.
func (a *Agent) scanConnect(ctx context.Context, payload portPayload, emit func(Observation) error, attempts, timeouts *atomic.Int64) error {
	ep, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	defer syscall.Close(ep)
	width := max(1, min(64, a.cfg.EndpointConcurrency))
	pending := make(map[int]pendingConnect, width)
	defer func() {
		for fd := range pending {
			syscall.Close(fd)
		}
	}()
	events := make([]syscall.EpollEvent, width)
	targetIndex, portIndex := 0, 0
	var epoch int32
	closed := func(fd int) {
		syscall.EpollCtl(ep, syscall.EPOLL_CTL_DEL, fd, nil)
		syscall.Close(fd)
		delete(pending, fd)
	}
	for targetIndex < len(payload.Targets) || len(pending) > 0 {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		for len(pending) < width && targetIndex < len(payload.Targets) {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			target, port := payload.Targets[targetIndex], payload.TestPorts[portIndex]
			portIndex++
			if portIndex == len(payload.TestPorts) {
				portIndex = 0
				targetIndex++
			}
			fd, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
			if e != nil {
				return &TaskError{Reason: fmt.Sprintf("connect scan socket allocation: %v", e), Retryable: true}
			}
			ip, _ := netip.ParseAddr(target)
			attempts.Add(1)
			e = syscall.Connect(fd, &syscall.SockaddrInet4{Addr: ip.As4(), Port: port})
			if e == nil {
				syscall.Close(fd)
				if e = emit(Observation{Kind: "port", Target: target, IP: target, Port: port, Protocol: "tcp"}); e != nil {
					return e
				}
				continue
			}
			if !errors.Is(e, syscall.EINPROGRESS) && !errors.Is(e, syscall.EALREADY) {
				syscall.Close(fd)
				if !connectClosedError(e) {
					return &TaskError{Reason: fmt.Sprintf("connect scan setup: %v", e), Retryable: true}
				}
				continue
			}
			// A fast RST may already be available when Connect returns. Consume
			// that definitive failure before adding a useless epoll watch. Zero
			// is still pending, never evidence of a successful connection.
			status, readErr := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
			if readErr != nil {
				syscall.Close(fd)
				return readErr
			}
			if status != 0 {
				syscall.Close(fd)
				if !connectClosedError(syscall.Errno(status)) {
					return &TaskError{Reason: fmt.Sprintf("connect scan completion: %v", syscall.Errno(status)), Retryable: true}
				}
				continue
			}
			epoch++
			if e = syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, fd, &syscall.EpollEvent{Events: syscall.EPOLLOUT | syscall.EPOLLERR | syscall.EPOLLHUP, Fd: int32(fd), Pad: epoch}); e != nil {
				syscall.Close(fd)
				return e
			}
			pending[fd] = pendingConnect{target, port, epoch, time.Now().Add(750 * time.Millisecond)}
		}
		if len(pending) == 0 {
			continue
		}
		n, e := syscall.EpollWait(ep, events, 10)
		if e != nil && !errors.Is(e, syscall.EINTR) {
			return e
		}
		for i := 0; i < n; i++ {
			ev := events[i]
			fd := int(ev.Fd)
			p, ok := pending[fd]
			if !ok || p.epoch != ev.Pad {
				continue
			}
			status, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
			closed(fd)
			if e != nil {
				return e
			}
			if status == 0 {
				if e = emit(Observation{Kind: "port", Target: p.target, IP: p.target, Port: p.port, Protocol: "tcp"}); e != nil {
					return e
				}
			} else if !connectClosedError(syscall.Errno(status)) {
				return &TaskError{Reason: fmt.Sprintf("connect scan completion: %v", syscall.Errno(status)), Retryable: true}
			}
		}
		now := time.Now()
		for fd, p := range pending {
			if !now.Before(p.until) {
				timeouts.Add(1)
				closed(fd)
			}
		}
		// Other native tasks and the in-process control/listener goroutines must
		// make progress even when every loopback completion is immediately ready.
		runtime.Gosched()
	}
	return nil
}

func connectClosedError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ETIMEDOUT)
}
