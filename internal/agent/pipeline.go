package agent

import "sync"

type claimWaitKey struct{}

func onceRelease(release func()) func() {
	var once sync.Once
	return func() { once.Do(release) }
}

// A native task starts no resident Web/browser/matcher process. It retains the
// same CPU, memory, upload, drain and total-task gates while heavy initialization
// is fenced separately. The connect executor is explicit and never raw SYN.
func (a *Agent) canStartReservedWork() bool {
	if a.drainState.Load() != drainNone || a.uploadQueuedBytes.Load() >= maxQueuedResultBytes/2 || a.resources.memoryUnderPressure() {
		return false
	}
	metrics := a.resources.metrics()
	if available, ok := metrics["mem_available_mib"].(float64); ok && available < 256 {
		return false
	}
	return true
}

func (a *Agent) canAdmitNativeWork() bool {
	if !a.canStartReservedWork() {
		return false
	}
	// The explicit connect executor has bounded in-process socket sets and no
	// resident scanner to initialize. Its own sweeps must not stop sibling IPs
	// from entering that bounded I/O lane. Raw scanner startup keeps CPU gating.
	if a.portExecutor == "connect" {
		return true
	}
	metrics := a.resources.metrics()
	if cpu, ok := metrics["cpu_percent"].(float64); ok && cpu >= 90 {
		return false
	}
	return true
}

func (a *Agent) portTaskLimit() int {
	if a.portExecutor != "connect" {
		return 1
	}
	return max(1, min(8, a.cfg.MaxTasks-1))
}

// Queueing a task does not add a helper process. The helper pool and network
// semaphores still bound physical execution; reserve room for service and PoC.
func (a *Agent) httpTaskLimit() int {
	limit := max(a.cfg.HTTPXMaxProcesses, a.fingerprintTaskLimit()-a.cfg.MaxServiceTasks-1)
	if a.isSmallBrowserNode() && (a.activeBrowserCount() > 0 || a.browserColdStarting()) {
		return 1
	}
	return limit
}
