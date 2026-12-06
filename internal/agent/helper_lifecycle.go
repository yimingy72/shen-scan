package agent

const helperMinAvailableMiB = 512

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
	return slots > 0 && !a.resources.helpersReady(min(slots, a.cfg.HTTPXMaxProcesses), matcher)
}

// Successful IPC leaves SDK caches resident. On small nodes those idle caches
// can stall admission below the memory floor even with no active tasks.
// Reclaim only processes exclusively borrowed here, without waiting for busy
// requests. The existing claim loop retries after completion / at most one second;
// admission still uses the sampler's next actual MemAvailable, never RSS arithmetic.
func (a *Agent) reclaimIdleHelpers() bool {
	a.httpHelpers.RLock()
	defer a.httpHelpers.RUnlock()
	metrics := a.resources.metrics()
	available, known := metrics["mem_available_mib"].(float64)
	if !known || available >= browserMinAvailableMiB {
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
		// The matcher uses this same token for the entire request, including bundle
		// resolution and initialization. Do not touch its disk cache or busy process.
		select {
		case a.fingerprints.slot <- struct{}{}:
			if a.fingerprints.cmd != nil {
				a.fingerprints.stop()
				reclaimed++
			}
			<-a.fingerprints.slot
		default:
		}
	}
	if reclaimed > 0 {
		a.idleHelpersReclaimed.Add(int64(reclaimed))
		a.log.Info("reclaimed idle helpers under memory pressure", "processes", reclaimed, "mem_available_mib", available, "browser_min_available_mib", browserMinAvailableMiB)
	}
	return reclaimed > 0
}
