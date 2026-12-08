package main

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/shirou/gopsutil/v4/mem"
	"scanplatform/internal/webevidence"
)

func browserIntOption(name string, fallback, lower, upper int) int {
	v, err := strconv.Atoi(os.Getenv(name))
	if err != nil {
		v = fallback
	}
	return max(lower, min(upper, v))
}

func browserContextLimit() int {
	n := 1
	if memory, err := mem.VirtualMemory(); err == nil {
		n = webevidence.BrowserContexts(float64(memory.Available) / (1 << 20))
	}
	limit := max(1, min(4, n))
	return min(limit, browserIntOption("WEB_BROWSER_CONTEXTS", limit, 1, 4))
}

func browserRSSLimit() uint64 {
	return uint64(browserIntOption("WEB_BROWSER_RSS_MIB", 768, 128, 2048)) << 20
}

func browserMemoryFlags(l *launcher.Launcher) *launcher.Launcher {
	return l.Set("disable-gpu").Set("disable-dev-shm-usage").Set("renderer-process-limit", strconv.Itoa(browserContextLimit())).Set("js-flags", "--max-old-space-size=128")
}

func browserShellMemoryFlags(l *launcher.Launcher) *launcher.Launcher {
	return browserMemoryFlags(l).Set("in-process-gpu").Set("enable-features", "NetworkServiceInProcess2").Set("num-raster-threads", "1").Set("enable-low-end-device-mode")
}

func closeBrowserStartupPages(engine *rod.Browser) error {
	targets, err := (proto.TargetGetTargets{}).Call(engine)
	if err != nil {
		return err
	}
	for _, target := range targets.TargetInfos {
		if target.Type == "page" && (target.URL == "about:blank" || target.URL == "") {
			if _, err := (proto.TargetCloseTarget{TargetID: target.TargetID}).Call(engine); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *browserRuntime) signalLocked() {
	if b.changed != nil {
		close(b.changed)
	}
	b.changed = make(chan struct{})
}

// A lease borrows a process, never a page or context. Contexts are always new;
// cookies, cache, storage, event listeners and permissions cannot cross jobs.
type browserLease struct {
	runtime *browserRuntime
	engine  *rod.Browser
	version string
}

func (b *browserRuntime) acquire(ctx context.Context, backend string) (*browserLease, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, context.Cause(ctx)
		}
		if !b.mu.TryLock() {
			select {
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			case <-time.After(5 * time.Millisecond):
				continue
			}
		}
		if ctx.Err() != nil {
			b.mu.Unlock()
			return nil, context.Cause(ctx)
		}
		b.stopIdleLocked()
		if b.changed == nil {
			b.changed = make(chan struct{})
		}
		if b.engine != nil {
			if b.backend != backend || b.uses >= browserIntOption("WEB_BROWSER_MAX_PAGES", 64, 1, 4096) {
				b.retire = true
			}
			// Recycle from the idle footprint. Live contexts have their own
			// memory-based admission bound and release their renderer processes;
			// their temporary RSS must not permanently retire a healthy pool.
			if b.launcher != nil && b.active == 0 {
				rss, err := browserTreeRSS(b.launcher.PID())
				if err != nil || rss >= browserRSSLimit() {
					b.retire = true
				}
			}
		}
		limit := browserContextLimit()
		// The pinned Obscura adapter has one worker and lacks concurrent CDP
		// context fidelity. Keep this explicit backend serial until measured safe.
		if backend == "obscura" {
			limit = 1
		}
		if b.active == 0 && b.retire {
			b.close()
			b.retire = false
		}
		if !b.retire && b.active < limit {
			if err := b.startBackend(ctx, backend); err != nil {
				b.mu.Unlock()
				return nil, err
			}
			b.active++
			b.uses++
			lease := &browserLease{b, b.engine, b.version}
			b.mu.Unlock()
			return lease, nil
		}
		changed := b.changed
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-changed:
		}
	}
}

func (l *browserLease) release(broken bool) {
	b := l.runtime
	b.mu.Lock()
	defer b.mu.Unlock()
	if broken {
		b.retire = true
	}
	b.active--
	if b.active == 0 && b.retire {
		b.close()
		b.retire = false
	}
	b.signalLocked()
	if b.active == 0 {
		b.scheduleIdleLocked(browserIdleDelay())
	}
}

const browserHealthCheckTimeout = 3 * time.Second

// Cleanup never inherits the expired page deadline. Terminate this page's JS,
// then dispose only its Incognito context without waiting on beforeunload.
func closeBrowserPage(page *rod.Page, isolated *rod.Browser) error {
	if page != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		_ = (proto.RuntimeTerminateExecution{}).Call(page.Context(ctx))
		cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return isolated.Context(ctx).Close()
}

// A page error/timeout is not a process failure. Rebuild only if even a fresh
// browser-level CDP heartbeat fails, and give siblings the generation's cause.
func (l *browserLease) checkHealth() {
	ctx, cancel := context.WithTimeout(context.Background(), browserHealthCheckTimeout)
	defer cancel()
	if _, err := (proto.BrowserGetVersion{}).Call(l.engine.Context(ctx)); err != nil {
		l.abort(errors.New("shared browser engine unresponsive: " + err.Error()))
	}
}

func (l *browserLease) abort(reason error) {
	b := l.runtime
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.engine == l.engine {
		if b.engineCancel != nil {
			b.engineCancel(reason)
		}
		b.retire = true
		b.close()
		b.signalLocked()
	}
}

func (b *browserRuntime) scheduleIdleLocked(delay time.Duration) {
	b.stopIdleLocked()
	generation := b.idleGeneration
	b.idleTimer = time.AfterFunc(delay, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.idleGeneration == generation && b.active == 0 {
			b.close()
		}
	})
}
