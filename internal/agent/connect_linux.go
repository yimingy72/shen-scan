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
	var idle []int
	recycle := func(fd int) {
		if len(idle) < width && scanResetSocket(fd) == nil {
			idle = append(idle, fd)
		} else {
			scanCloseSocket(fd)
		}
	}
	newSocket := func() (int, error) {
		if len(idle) > 0 {
			fd := idle[len(idle)-1]
			idle = idle[:len(idle)-1]
			return fd, nil
		}
		return syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	}
	defer func() {
		for _, fd := range idle {
			scanCloseSocket(fd)
		}
		for fd := range pending {
			scanCloseSocket(fd)
		}
	}()
	events := make([]syscall.EpollEvent, width)
	targetIndex, portIndex := 0, 0
	var epoch int32
	issuedInTurn := 0
	closed := func(fd int, reuse bool) {
		syscall.EpollCtl(ep, syscall.EPOLL_CTL_DEL, fd, nil)
		if reuse {
			recycle(fd)
		} else {
			scanCloseSocket(fd)
		}
		delete(pending, fd)
	}
	for targetIndex < len(payload.Targets) || len(pending) > 0 {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		for len(pending) < width && targetIndex < len(payload.Targets) {
			if issuedInTurn == 32 {
				runtime.Gosched()
				issuedInTurn = 0
			}
			issuedInTurn++
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			target, port := payload.Targets[targetIndex], payload.TestPorts[portIndex]
			portIndex++
			if portIndex == len(payload.TestPorts) {
				portIndex = 0
				targetIndex++
			}
			fd, e := newSocket()
			if e != nil {
				return &TaskError{Reason: fmt.Sprintf("connect scan socket allocation: %v", e), Retryable: true}
			}
			ip, _ := netip.ParseAddr(target)
			attempts.Add(1)
			e = scanConnectSocket(fd, ip.As4(), port)
			if e == nil {
				scanCloseSocket(fd)
				if e = emit(Observation{Kind: "port", Target: target, IP: target, Port: port, Protocol: "tcp"}); e != nil {
					return e
				}
				continue
			}
			if !errors.Is(e, syscall.EINPROGRESS) && !errors.Is(e, syscall.EALREADY) {
				if !connectClosedError(e) {
					scanCloseSocket(fd)
					return &TaskError{Reason: fmt.Sprintf("connect scan setup: %v", e), Retryable: true}
				}
				recycle(fd)
				continue
			}
			// A fast RST may already be available when Connect returns. Consume
			// that definitive failure before adding a useless epoll watch. Zero
			// is still pending, never evidence of a successful connection.
			status, readErr := scanSocketError(fd)
			if readErr != nil {
				scanCloseSocket(fd)
				return readErr
			}
			if status != 0 {
				if !connectClosedError(syscall.Errno(status)) {
					scanCloseSocket(fd)
					return &TaskError{Reason: fmt.Sprintf("connect scan completion: %v", syscall.Errno(status)), Retryable: true}
				}
				recycle(fd)
				continue
			}
			epoch++
			if e = syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, fd, &syscall.EpollEvent{Events: syscall.EPOLLOUT | syscall.EPOLLERR | syscall.EPOLLHUP, Fd: int32(fd), Pad: epoch}); e != nil {
				scanCloseSocket(fd)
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
			status, e := scanSocketError(fd)
			closed(fd, e == nil && status != 0 && connectClosedError(syscall.Errno(status)))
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
				closed(fd, false)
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
