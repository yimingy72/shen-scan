package agent

import (
	"context"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"
)

// Explicit TCP-connect executor. It probes every assigned test port, keeps the
// original timeout, emits real successful handshakes, and claims no SYN pacing
// or pcap coverage. Parallelism is bounded independently of resident helpers.
func (a *Agent) runConnectPorts(ctx context.Context, payload portPayload, emit func(Observation) error) error {
	if !a.policy.allowPrivate || len(payload.TestPorts) == 0 {
		return &TaskError{Reason: "connect test executor requires explicit private-target permission and payload.test_ports", Retryable: false}
	}
	controlIncluded := false
	for _, port := range payload.TestPorts {
		if port < 1 || port > 65535 {
			return &TaskError{Reason: "invalid test port", Retryable: false}
		}
		controlIncluded = controlIncluded || strconv.Itoa(port) == a.policy.controlPort
	}
	for _, target := range payload.Targets {
		ip, err := netip.ParseAddr(target)
		if err != nil || !ip.Is4() {
			return &TaskError{Reason: "connect target must be a pinned IPv4 address", Retryable: false}
		}
		if err = a.policy.validateIP(ip); err != nil {
			return &TaskError{Reason: err.Error(), Retryable: false}
		}
		if controlIncluded {
			if err = a.policy.validateEndpoint(ctx, target, a.policy.controlPort); err != nil {
				return &TaskError{Reason: err.Error(), Retryable: false}
			}
		}
	}
	started := time.Now()
	var attempts, timeouts atomic.Int64
	defer func() {
		a.log.Info("connect sweep finished", "targets", len(payload.Targets), "ports", len(payload.TestPorts), "attempts", attempts.Load(), "timeouts", timeouts.Load(), "seconds", time.Since(started).Seconds())
	}()
	return a.scanConnect(ctx, payload, emit, &attempts, &timeouts)
}
