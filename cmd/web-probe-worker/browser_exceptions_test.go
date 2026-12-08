package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBrowserScriptExceptionLifecycle(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set OBSCURA_TEST_LAUNCHER for owned local exception fixtures")
	}
	const initialize = `globalThis.ModuleReady='ready';document.body.style.background='rgb(10,210,30)';`
	const throwing = `throw new Error('fixture execution stopped');` + initialize
	var hits, permits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.UserAgent() != "shen-scan/3" {
			t.Errorf("request bypassed controlled transport: %s UA=%q", r.URL.Path, r.UserAgent())
		}
		if strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Content-Type", "text/javascript")
			if r.URL.Path == "/dependency-root.js" {
				fmt.Fprint(w, `import '/throw.js';`+initialize)
			} else {
				fmt.Fprint(w, throwing)
			}
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><link rel="icon" href="data:,"><body style="margin:0">`)
		switch r.URL.Path {
		case "/inline":
			fmt.Fprint(w, `<script>`+throwing+`</script>`)
		case "/classic":
			fmt.Fprint(w, `<script src="/throw.js"></script>`)
		case "/root-module":
			fmt.Fprint(w, `<script type="module" src="/throw.js"></script>`)
		case "/dependency":
			fmt.Fprint(w, `<script type="module" src="/dependency-root.js"></script>`)
		case "/unhandled":
			fmt.Fprint(w, `<script>Promise.resolve().then(()=>{`+throwing+`});</script>`)
		case "/handled":
			fmt.Fprint(w, `<script>Promise.reject(new Error('handled fixture')).catch(()=>{`+initialize+`});</script>`)
		case "/clean":
			fmt.Fprint(w, `<script>`+initialize+`</script>`)
		default:
			t.Errorf("unexpected fixture request: %s", r.URL.Path)
		}
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()
	for _, engine := range []string{"chrome", "obscura"} {
		t.Run(engine, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", engine)
			localScreenshotRuntime(t, engine)
			pid := controlledBrowser.launcher.PID()
			probe := func(t *testing.T, path string, wantRequests int, ready bool) {
				t.Helper()
				beforeHits, beforePermits := hits.Load(), permits.Load()
				input := screenshotInput(target.URL, admission.URL, path)
				input.CFF = []byte(`{"apps":{"ModuleFixture":{"js":{"ModuleReady":"^ready$"}}}}`)
				out, err := probeBrowser(context.Background(), input)
				if err != nil || out.JSDOM == nil || out.Screenshot == nil {
					t.Fatalf("probe failed: error=%v js=%+v", err, out.JSDOM)
				}
				if controlledBrowser.launcher == nil || controlledBrowser.launcher.PID() != pid || (engine == "obscura") != strings.HasPrefix(out.BrowserVersion, "Obscura/") {
					t.Fatal("renderer changed instead of reusing the selected engine")
				}
				actualHits, actualPermits := hits.Load()-beforeHits, permits.Load()-beforePermits
				if out.Requests != wantRequests || actualHits != int64(wantRequests) || actualPermits != int64(wantRequests) {
					t.Fatalf("accounting: HTTP=%d permits=%d Requests=%d want=%d", actualHits, actualPermits, out.Requests, wantRequests)
				}
				t.Logf("path=%s HTTP=%d permits=%d Requests=%d complete=%v js=%s screenshot=%s matches=%d blocked=%+v", path, actualHits, actualPermits, out.Requests, out.Complete, out.JSDOM.State, out.Screenshot.State, len(out.Matches), out.Blocked)
				if ready {
					checkModuleReady(t, out) // JS matcher and rendered DOM pixels
					if out.BlockedCount != 0 || len(out.Blocked) != 0 || out.JSDOM.Error != "" || out.Screenshot.Error != "" {
						t.Fatal("caught rejection or recovered page retained another context's exception")
					}
					return
				}
				if out.Complete || out.JSDOM.State != "partial" || out.Screenshot.State != "complete" || len(out.Matches) != 0 || out.Screenshot.Error != "" {
					t.Fatal("JS initialization coverage and independently captured pixels were conflated")
				}
				hasReason := false
				for _, blocked := range out.Blocked {
					if path == "/inline" || path == "/classic" {
						hasReason = hasReason || (strings.Contains(blocked.Reason, "renderer_script_exception") && strings.Contains(blocked.Reason, "fixture execution stopped"))
					} else {
						hasReason = hasReason || strings.Contains(blocked.Reason, "renderer_script_exception") || strings.Contains(blocked.Reason, "unhandled_promise_rejection") || strings.Contains(blocked.Reason, "script_load_or_execution_failed")
					}
				}
				if !hasReason {
					t.Fatal("missing uncaught script exception diagnostic")
				}
			}
			for _, test := range []struct {
				path     string
				requests int
			}{
				{"/inline", 1}, {"/classic", 2}, {"/root-module", 2}, {"/dependency", 3}, {"/unhandled", 1}, {"/handled", 1},
			} {
				t.Run(strings.TrimPrefix(test.path, "/"), func(t *testing.T) {
					probe(t, test.path, test.requests, test.path == "/handled")
				})
				t.Run(strings.TrimPrefix(test.path, "/")+"-recovery", func(t *testing.T) {
					probe(t, "/clean", 1, true)
				})
			}
		})
	}
}
