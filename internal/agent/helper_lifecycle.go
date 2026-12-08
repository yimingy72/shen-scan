package agent

import (
	"context"
	"runtime"
)

const (
	helperMinAvailableMiB = 512
	idleBrowserReclaimMiB = 768
	browserTightMemoryMiB = 1024
)

func (a *Agent) activeBrowserCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := 0
	for _, task := range a.active {
		if task.browser {
			count++
		}
	}
	return count
}

func (a *Agent) isSmallBrowserNode() bool {
	if runtime.NumCPU() <= 2 {
		return true
	}
	if a.resources != nil {
		if total, ok := a.resources.metrics()["mem_total_mib"].(float64); ok && total > 0 && total <= 2560 {
			return true
		}
	}
	return false
}

func (a *Agent) browserColdStarting() bool {
	a.mu.Lock()
	ch := a.browserColdStartCh
	a.mu.Unlock()
	return ch != nil
}

func (a *Agent) beginBrowserColdStart(cold bool) func() {
	if !cold || !a.isSmallBrowserNode() {
		return func() {}
	}
	ch := make(chan struct{})
	a.mu.Lock()
	for a.browserColdStartCh != nil {
		existing := a.browserColdStartCh
		a.mu.Unlock()
		<-existing
		a.mu.Lock()
	}
	a.browserColdStartCh = ch
	a.mu.Unlock()
	return onceRelease(func() {
		a.mu.Lock()
		if a.browserColdStartCh == ch {
			a.browserColdStartCh = nil
		}
		a.mu.Unlock()
		close(ch)
	})
}

func (a *Agent) waitBrowserColdStart(ctx context.Context) error {
	if !a.isSmallBrowserNode() {
		return nil
	}
	for {
		a.mu.Lock()
		ch := a.browserColdStartCh
		a.mu.Unlock()
		if ch == nil {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

// Task reservations exist before the execution goroutine starts any process.
// A PID alone is not readiness: hold new admission through the first successful
// IPC and a memory read started after it. Warm busy helpers remain concurrent.
func (a *Agent) helperStartupPending() bool {
	slots, matcher := 0, false
	a.mu.Lock()
	for _, task := range a.active {
		if task.typeName == "http" && task.webHelper && !task.browser {
			slots += max(1, task.connectionSlots)
			matcher = matcher || !task.fingerprintDisabled
		}
	}
	a.mu.Unlock()
	// The fixed process pool bounds initialization memory regardless of queued
	// tasks. Large nodes can fill it while slow first requests are in flight;
	// small or unknown nodes keep the first-reply and fresh-memory fence.
	metrics := a.resources.metrics()
	if available, ok := metrics["mem_available_mib"].(float64); ok && available >= 2048 {
		return false
	}
	webSlots := min(slots, a.cfg.HTTPXMaxProcesses)
	if a.probeRPCEnabled.Load() {
		webSlots = min(slots, 1)
	}
	return slots > 0 && !a.resources.helpersReady(webSlots, matcher)
}

// Successful IPC leaves SDK caches resident. On small nodes those idle caches
// can stall admission below the memory floor even with no active tasks.
// Reclaim only processes exclusively borrowed here, without waiting for busy
// requests. The existing claim loop retries after completion / at most 200 milliseconds;
// admission still uses the sampler's next actual MemAvailable, never RSS arithmetic.
func (a *Agent) reclaimIdleHelpers() bool {
	a.httpHelpers.RLock()
	defer a.httpHelpers.RUnlock()
	metrics := a.resources.metrics()
	available, known := metrics["mem_available_mib"].(float64)
	if !known || available >= idleBrowserReclaimMiB {
		return false
	}
	reclaimed := 0
	// Chrome's idle runtime is larger than the ordinary warm helpers. Never
	// wait behind an in-flight browser IPC, including direct fixture callers.
	if a.activeBrowserCount() == 0 && a.browser.mu.TryLock() {
		if a.browser.cmd != nil && len(a.browser.pending) == 0 {
			a.browser.stopLocked()
			reclaimed++
		}
		a.browser.mu.Unlock()
	}
	// Yield after Chrome exits so the existing fresh-sample fence can account
	// for its reclaimed RAM before deciding whether warm helpers must exit too.
	// Active HTTP tasks retain ownership between IPC calls.
	if reclaimed == 0 && available < helperMinAvailableMiB && a.activeStageCount("http") == 0 {
		// Hold all borrowed tokens until the pass finishes: recycling a token inside
		// this loop could select the same empty slot repeatedly and miss a warm one.
		idle := make([]*webProbeProcess, 0, cap(a.webProbes))
	collect:
		for i := 0; i < cap(a.webProbes); i++ {
			select {
			case p := <-a.webProbes:
				idle = append(idle, p)
			default:
				break collect
			}
		}
		for _, p := range idle {
			if p.cmd != nil {
				p.stop() // Kill own process group, Wait, remove its private temp dir.
				reclaimed++
			}
		}
		for _, p := range idle {
			a.webProbes <- p // Preserve capacity; the next request lazily starts it.
		}
		if a.probeRPC.mu.TryLock() {
			if a.probeRPC.cmd != nil && len(a.probeRPC.pending) == 0 {
				a.probeRPC.stopLocked()
				reclaimed++
			}
			a.probeRPC.mu.Unlock()
		}
		// The matcher uses this same token for the entire request, including bundle
		// resolution and initialization. Do not touch its disk cache or busy process.
		for _, matcher := range []*fingerprintProcess{&a.fingerprints, &a.activeFingerprints} {
			select {
			case matcher.slot <- struct{}{}:
				if matcher.cmd != nil {
					matcher.stop()
					reclaimed++
				}
				<-matcher.slot
			default:
			}
		}
	}
	if reclaimed > 0 {
		a.idleHelpersReclaimed.Add(int64(reclaimed))
		a.log.Info("reclaimed idle helpers under memory pressure", "processes", reclaimed, "mem_available_mib", available, "browser_min_available_mib", browserMinAvailableMiB)
	}
	return reclaimed > 0
}

// Reclaim idle fingerprint-worker processes before Chrome runs when node
// MemAvailable is tight, so 2 GiB nodes do not hold ~500 MiB of idle caches.
func (a *Agent) reclaimIdleFingerprintsForBrowser() bool {
	if a.resources == nil {
		return false
	}
	metrics := a.resources.metrics()
	available, known := metrics["mem_available_mib"].(float64)
	if !known || available >= browserTightMemoryMiB {
		return false
	}
	a.httpHelpers.RLock()
	defer a.httpHelpers.RUnlock()
	reclaimed := 0
	for _, matcher := range []*fingerprintProcess{&a.fingerprints, &a.activeFingerprints} {
		select {
		case matcher.slot <- struct{}{}:
			if matcher.cmd != nil {
				matcher.stop()
				reclaimed++
			}
			<-matcher.slot
		default:
		}
	}
	if reclaimed > 0 {
		a.idleHelpersReclaimed.Add(int64(reclaimed))
		if a.log != nil {
			a.log.Info("reclaimed idle fingerprint helpers for browser", "processes", reclaimed, "mem_available_mib", available)
		}
	}
	return reclaimed > 0
}
