package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/shirou/gopsutil/v4/process"
	"scanplatform/internal/webevidence"
)

func TestBrowserPageCancellationPreservesSibling(t *testing.T) {
	if _, err := exec.LookPath("google-chrome"); err != nil {
		t.Skip("owned-local cancellation fixture requires Chrome on PATH")
	}
	t.Setenv("WEB_BROWSER_CONTEXTS", "2")
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	if browserContextLimit() < 2 {
		t.Skip("two contexts require the existing memory admission budget")
	}
	localScreenshotRuntime(t, "chrome")
	engine, pid := controlledBrowser.engine, controlledBrowser.launcher.PID()
	spinning, slow := make(chan struct{}), make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/spin":
			close(spinning)
		case "/slow":
			close(slow)
			time.Sleep(400 * time.Millisecond)
		default:
			t.Errorf("unexpected network request: %s", r.URL.Path)
		}
		fmt.Fprint(w, "ready")
	}))
	defer target.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"valid_for_ms":475}`) }))
	defer allow.Close()
	base := strings.Replace(target.URL, "127.0.0.1", "cancel.fixture", 1)
	input := func(spin bool) browserRunInput {
		script := `fetch('/slow').then(()=>{window.Ready='ready';document.body.style.background='#14962d'})`
		if spin {
			script = `fetch('/spin').then(()=>{while(true){}})`
		}
		body := []byte(`<!doctype html><link rel="icon" href="data:,"><body><div>Ready</div><script>` + script + `</script>`)
		return browserRunInput{Request: webevidence.ProbeRequest{URL: base + "/", ConnectIP: "127.0.0.1", MaxRequests: 2, AdmissionURL: allow.URL, AdmissionToken: "local", EntryTimeoutMillis: 4000}, Seed: webevidence.Response{URL: base + "/", Completeness: "full", StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body)}, Eval: `()=>window.Ready || ''`, Screenshot: !spin}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() { _, err := runBrowser(ctx, input(true)); first <- err }()
	select {
	case <-spinning:
	case <-time.After(3 * time.Second):
		t.Fatal("loop fixture never started")
	}
	second := make(chan browserRunOutput, 1)
	go func() {
		out, err := runBrowser(context.Background(), input(false))
		if err != nil {
			out.Error = err.Error()
		}
		second <- out
	}()
	select {
	case <-slow:
	case <-time.After(3 * time.Second):
		t.Fatal("sibling never entered controlled fetch")
	}
	cancel()
	if err := <-first; err != context.Canceled {
		t.Fatal("page cancellation lost its cause", err)
	}
	out := <-second
	if out.Error != "" || out.Screenshot == nil || out.Screenshot.State != "complete" || string(out.Observation) != `"ready"` || controlledBrowser.engine != engine || controlledBrowser.launcher == nil || controlledBrowser.launcher.PID() != pid || controlledBrowser.retire {
		t.Fatalf("canceled page damaged its sibling/generation: error=%s screenshot=%+v samples=%s", out.Error, out.Screenshot, out.Observation)
	}
}

func TestBusyBrowserLeaseDoesNotApplyIdleRSSRetirement(t *testing.T) {
	t.Setenv("WEB_BROWSER_CONTEXTS", "2")
	if browserContextLimit() < 2 {
		t.Skip("two contexts require the existing memory admission budget")
	}
	// A live lease already owns the runtime. Its transient/unavailable RSS
	// reading must not make a second lease wait for the first one to finish.
	// No CDP method or renderer launch is needed to exercise pool admission.
	b := browserRuntime{engine: rod.New(), launcher: launcher.New(), backend: "chrome", active: 1}
	ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	lease, err := b.acquire(ctx, "chrome")
	if err != nil {
		t.Fatal("idle RSS retirement blocked an independent busy lease", err)
	}
	if b.active != 2 || b.retire {
		t.Fatalf("busy lease accounting: active=%d retired=%v", b.active, b.retire)
	}
	lease.release(false)
	if b.active != 1 {
		t.Fatal("lease released its sibling")
	}
}

// WebP75 is lossy: retain the fixture's pixel/feature gate with a small,
// explicit quantization tolerance rather than requiring PNG bit equality.
func pixelNear(value uint32, want int) bool {
	difference := int(value>>8) - want
	return difference >= -5 && difference <= 5
}

func browserOwnedPIDs(t *testing.T, pid int) []int32 {
	t.Helper()
	root, err := process.NewProcess(int32(pid))
	if err != nil {
		t.Fatal(err)
	}
	pending := []*process.Process{root}
	var ids []int32
	for len(pending) > 0 {
		p := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		ids = append(ids, p.Pid)
		children, _ := p.Children()
		pending = append(pending, children...)
	}
	return ids
}

func assertBrowserPIDsReaped(t *testing.T, ids []int32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		var live []int32
		for _, pid := range ids {
			if exists, _ := process.PidExists(pid); exists {
				live = append(live, pid)
			}
		}
		if len(live) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("owned browser PIDs remain (including zombies): %v", live)
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	spinStarted := make(chan struct{})
	var spinOnce sync.Once
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "shen-scan/3" {
			t.Error("spin fixture bypassed controlled Go transport")
		}
		if r.URL.Path == "/spin-start" {
			spinOnce.Do(func() { close(spinStarted) })
			fmt.Fprint(w, "ok")
			return
		}
		http.NotFound(w, r)
	}))
	defer target.Close()
	base := strings.Replace(target.URL, "127.0.0.1", "pool.fixture", 1)
	request := func(i int, spin bool) browserRunInput {
		u := fmt.Sprintf("%s/%d", base, i)
		body := []byte(`<!doctype html><link rel="icon" href="data:,"><div id="ready">Ready</div>`)
		if spin {
			body = []byte(`<!doctype html><link rel="icon" href="data:,"><script>fetch('/spin-start').then(()=>{while(true){}})</script>`)
		}
		return browserRunInput{Request: webevidence.ProbeRequest{URL: u, ConnectIP: "127.0.0.1", MaxRequests: 1, AdmissionURL: allow.URL, AdmissionToken: "pool-fixture", EntryTimeoutMillis: 5000}, Seed: webevidence.Response{URL: u, Completeness: "full", StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body)}, Eval: fmt.Sprintf(`()=>{const before=localStorage.getItem('owner'),cookie=document.cookie;localStorage.setItem('owner','%d');document.cookie='owner=%d;path=/';return {before,cookie}}`, i, i)}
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
	in.Request.EntryTimeoutMillis = 1500
	started := time.Now()
	done := make(chan error, 1)
	go func() { _, err := runBrowser(context.Background(), in); done <- err }()
	select {
	case <-spinStarted:
	case err := <-done:
		t.Fatal("spin fixture never reached its loop", err)
	case <-time.After(4 * time.Second):
		t.Fatal("spin fixture did not start")
	}
	controlledBrowser.mu.Lock()
	launcher := controlledBrowser.launcher
	if launcher == nil {
		controlledBrowser.mu.Unlock()
		t.Fatal("renderer exited before the spin PID snapshot")
	}
	pid := launcher.PID()
	controlledBrowser.mu.Unlock()
	err := <-done
	if err == nil || time.Since(started) > 6*time.Second {
		t.Fatal("infinite JS did not hit bounded page cancellation", err, time.Since(started))
	}
	if controlledBrowser.launcher == nil || controlledBrowser.launcher.PID() != pid {
		t.Fatal("page timeout killed the reusable engine")
	}
	if _, err := os.Stat(profile); err != nil {
		t.Fatal("page cancellation removed the shared browser profile", err)
	}
	t.Logf("contexts_peak=%d jobs=8 canceled_loop=%s engine_retained=true", peak.Load(), time.Since(started))
	if _, err := runBrowser(context.Background(), request(100, false)); err != nil {
		t.Fatal("pool did not retain a healthy engine after page cancellation", err)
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
			lease, err := controlledBrowser.acquire(context.Background(), "chrome")
			if err != nil {
				t.Fatal(err)
			}
			ids := browserOwnedPIDs(t, controlledBrowser.launcher.PID())
			released := false
			defer func() {
				if !released {
					lease.release(false)
				}
			}()
			if reason == "page-count" {
				t.Setenv("WEB_BROWSER_MAX_PAGES", "1")
				controlledBrowser.uses = 1
			} else {
				t.Setenv("WEB_BROWSER_RSS_MIB", "128")
			}
			queued, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
			defer cancel()
			if _, err := controlledBrowser.acquire(queued, "chrome"); err != context.DeadlineExceeded {
				t.Fatal("retirement did not wait for the active context", err)
			}
			if exists, _ := process.PidExists(int32(controlledBrowser.launcher.PID())); !exists {
				t.Fatal("retirement killed an active lease")
			}
			lease.release(false)
			released = true
			assertBrowserPIDsReaped(t, ids)
			// Force the next start to fail through the real production preflight;
			// retiring an old process may never silently keep it or change engine.
			t.Setenv("WEB_BROWSER_EXECUTABLE", filepath.Join(t.TempDir(), "missing-isolation-wrapper"))
			_, err = controlledBrowser.acquire(context.Background(), "chrome")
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
