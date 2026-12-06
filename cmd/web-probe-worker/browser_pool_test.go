package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

// WebP75 is lossy: retain the fixture's pixel/feature gate with a small,
// explicit quantization tolerance rather than requiring PNG bit equality.
func pixelNear(value uint32, want int) bool {
	difference := int(value>>8) - want
	return difference >= -5 && difference <= 5
}

func TestRenderPoolOwnedLocalIsolationAndTimeout(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("uses existing owned-local renderer harness; production isolation tested separately")
	}
	t.Setenv("WEB_BROWSER_CONTEXTS", "2")
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")
	profile := controlledBrowser.profile
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"valid_for_ms":475}`) }))
	defer allow.Close()
	request := func(i int, spin bool) browserRunInput {
		u := fmt.Sprintf("http://pool.fixture/%d", i)
		body := []byte(`<!doctype html><link rel="icon" href="data:,"><div id="ready">Ready</div>`)
		if spin {
			body = []byte(`<!doctype html><script>while(true){}</script>`)
		}
		return browserRunInput{Request: webevidence.ProbeRequest{URL: u, ConnectIP: "127.0.0.1", MaxRequests: 1, AdmissionURL: allow.URL, AdmissionToken: "pool-fixture", EntryTimeoutMillis: 5000}, Seed: webevidence.Response{URL: u, Completeness: "full", StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body)}, Eval: fmt.Sprintf(`()=>{const before=localStorage.getItem('owner');localStorage.setItem('owner','%d');return {before,cookie:document.cookie}}`, i)}
	}
	var wg sync.WaitGroup
	var peak atomic.Int32
	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-ticker.C:
				controlledBrowser.mu.Lock()
				n := int32(controlledBrowser.active)
				controlledBrowser.mu.Unlock()
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
			}
		}
	}()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out, err := runBrowser(context.Background(), request(i, false))
			if err != nil || len(out.Samples) != 2 {
				t.Error("pooled job failed", i, err)
				return
			}
			var sample struct {
				Before *string
				Cookie string
			}
			if err := json.Unmarshal(out.Samples[0], &sample); err != nil || sample.Before != nil || sample.Cookie != "" {
				t.Error("context storage leaked", i, string(out.Samples[0]))
			}
		}(i)
	}
	wg.Wait()
	stopMonitor()
	<-monitorDone
	if peak.Load() != 2 {
		t.Fatal("context pool was not bounded and concurrent", peak.Load())
	}
	controlledBrowser.mu.Lock()
	active, uses := controlledBrowser.active, controlledBrowser.uses
	controlledBrowser.mu.Unlock()
	if active != 0 || uses != 8 {
		t.Fatal("pool lease accounting", active, uses)
	}
	in := request(99, true)
	in.Request.EntryTimeoutMillis = 750
	started := time.Now()
	_, err := runBrowser(context.Background(), in)
	if err == nil || time.Since(started) > 5*time.Second {
		t.Fatal("infinite JS did not hit bounded process kill", err, time.Since(started))
	}
	assertNoBrowserProfileProcesses(t, profile)
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatal("timed-out browser profile remained")
	}
	// Relaunch is still the existing finite test harness. Production restart
	// cannot skip its root-owned UID/firewall preflight on this non-root host.
	localScreenshotRuntime(t, "chrome")
	if _, err := runBrowser(context.Background(), request(100, false)); err != nil {
		t.Fatal("pool did not recover after process kill", err)
	}
}

func TestRenderPoolOwnedLocalRecycleAndCanceledQueue(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("uses existing owned-local renderer harness")
	}
	t.Setenv("WEB_BROWSER_CONTEXTS", "1")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")
	lease, err := controlledBrowser.acquire(context.Background(), "chrome")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := controlledBrowser.acquire(ctx, "chrome"); err == nil {
		t.Fatal("unbounded or uncancellable context queue")
	}
	lease.release(false)
	for _, reason := range []string{"page-count", "rss"} {
		t.Run(reason, func(t *testing.T) {
			localScreenshotRuntime(t, "chrome")
			profile := controlledBrowser.profile
			if reason == "page-count" {
				t.Setenv("WEB_BROWSER_MAX_PAGES", "1")
				controlledBrowser.uses = 1
			} else {
				t.Setenv("WEB_BROWSER_RSS_MIB", "128")
			}
			// Force the next start to fail through the real production preflight;
			// retiring an old process may never silently keep it or change engine.
			t.Setenv("WEB_BROWSER_EXECUTABLE", filepath.Join(t.TempDir(), "missing-isolation-wrapper"))
			_, err := controlledBrowser.acquire(context.Background(), "chrome")
			if err == nil {
				t.Fatal("recycle bypassed mandatory production preflight")
			}
			assertNoBrowserProfileProcesses(t, profile)
			if _, err := os.Stat(profile); !os.IsNotExist(err) {
				t.Fatal("retired browser profile remained")
			}
		})
	}
}
