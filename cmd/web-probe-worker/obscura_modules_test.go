package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

type moduleFixture struct {
	base, admission        string
	hits, permits, outside atomic.Int32
	slow                   chan struct{}
}

func newModuleFixture(t *testing.T) *moduleFixture {
	t.Helper()
	f := &moduleFixture{slow: make(chan struct{}, 1)}
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.outside.Add(1)
		fmt.Fprint(w, "export const value='escaped';")
	}))
	t.Cleanup(outside.Close)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.UserAgent() != "shen-scan/3" {
			t.Errorf("module HTTP bypassed admission: %s UA=%q", r.URL, r.UserAgent())
		}
		if r.URL.Path == "/page" {
			w.Header().Set("Content-Type", "text/html")
			root := r.URL.Query().Get("src")
			if root == "outside" {
				root = outside.URL + "/root.js"
			}
			fmt.Fprint(w, `<!doctype html><link rel="icon" href="data:,"><body style="margin:0;background:#777">Module pending`)
			if r.URL.Query().Get("dynamic") == "1" {
				raw, _ := json.Marshal(root)
				fmt.Fprintf(w, `<script>import(%s)</script>`, raw)
			} else {
				fmt.Fprintf(w, `<script type="module" src="%s"></script>`, root)
			}
			return
		}
		w.Header().Set("Content-Type", "text/javascript")
		switch r.URL.Path {
		case "/module.js":
			w.Header().Set("Content-Type", "Text/JavaScript; charset=utf-8")
			fmt.Fprint(w, `import {value} from '/dep.js'; window.ModuleReady=value;document.body.textContent='Module ready';document.body.style.background='rgb(10,210,30)';`)
		case "/dep.js":
			fmt.Fprint(w, `export const value='ready';`)
		case "/cross.js":
			fmt.Fprintf(w, `import %q; window.ModuleReady='wrong';`, outside.URL+"/dep.js")
		case "/dep-eof.js":
			fmt.Fprint(w, `import '/eof.js'; window.ModuleReady='wrong';`)
		case "/dep-slow.js":
			fmt.Fprint(w, `import '/slow.js'; window.ModuleReady='wrong';`)
		case "/redirect.js":
			http.Redirect(w, r, "/module.js", http.StatusFound)
		case "/redirect-outside.js":
			http.Redirect(w, r, outside.URL+"/dep.js", http.StatusFound)
		case "/eof.js":
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
		case "/slow.js":
			select {
			case f.slow <- struct{}{}:
			default:
			}
			<-r.Context().Done()
		case "/mime.js":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, `window.ModuleReady='wrong';`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(target.Close)
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.permits.Add(1)
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	t.Cleanup(allow.Close)
	f.base, f.admission = target.URL, allow.URL
	return f
}

func (f *moduleFixture) input(src string, dynamic bool) webevidence.BrowserRequest {
	path := "/page?src=" + url.QueryEscape(src)
	if dynamic {
		path += "&dynamic=1"
	}
	input := screenshotInput(f.base, f.admission, path)
	input.CFF = []byte(`{"apps":{"ModuleFixture":{"js":{"ModuleReady":"^ready$"}}}}`)
	return input
}

func checkModuleReady(t *testing.T, out webevidence.BrowserResult) {
	t.Helper()
	if !out.Complete || out.JSDOM.State != "complete" || out.Screenshot.State != "complete" {
		t.Fatalf("module incomplete: js=%+v shot=%+v error=%s", out.JSDOM, out.Screenshot.WebStage, out.Error)
	}
	found := false
	for _, match := range out.Matches {
		found = found || match.Name == "ModuleFixture"
	}
	if !found {
		t.Fatal("module initialization was not observed by JS/DOM matcher")
	}
	img, err := renderimage.DecodeScreenshot(out.Screenshot)
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(20, 20).RGBA()
	if !pixelNear(r, 10) || !pixelNear(g, 210) || !pixelNear(b, 30) {
		t.Fatal("module's rendered DOM update missing")
	}
}

func TestObscuraModuleGate(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set OBSCURA_TEST_LAUNCHER for owned local modules")
	}
	f := newModuleFixture(t)
	for _, engine := range []string{"chrome", "obscura"} {
		t.Run(engine, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", engine)
			localScreenshotRuntime(t, engine)
			for _, dynamic := range []bool{false, true} {
				for _, test := range []struct {
					name, src                string
					requests, budget         int
					good, chromeOnly, cancel bool
				}{
					{"ready", "/module.js", 3, 32, true, false, false},
					{"root-eof", "/eof.js", 2, 32, false, false, false},
					{"dependency-eof", "/dep-eof.js", 3, 32, false, false, false},
					{"cross-root", "outside", 1, 32, false, false, false},
					{"cross-dependency", "/cross.js", 2, 32, false, false, false},
					{"redirect", "/redirect.js", 2, 32, false, true, false},
					{"redirect-outside", "/redirect-outside.js", 2, 32, false, false, false},
					{"budget", "/module.js", 2, 2, false, false, false},
					{"mime", "/mime.js", 2, 32, false, false, false},
					{"cancel-dependency", "/dep-slow.js", 3, 32, false, false, true},
					{"reuse-after-failure", "/module.js", 3, 32, true, false, false},
				} {
					t.Run(fmt.Sprintf("dynamic=%v/%s", dynamic, test.name), func(t *testing.T) {
						if controlledBrowser.engine == nil {
							localScreenshotRuntime(t, engine)
						}
						before, permits := f.hits.Load(), f.permits.Load()
						input := f.input(test.src, dynamic)
						input.MaxRequests = test.budget
						ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer cancel()
						if test.cancel {
							go func() {
								select {
								case <-f.slow:
									cancel()
								case <-ctx.Done():
								}
							}()
						}
						start := time.Now()
						out, err := probeBrowser(ctx, input)
						if (engine == "obscura") != strings.HasPrefix(out.BrowserVersion, "Obscura/") {
							t.Fatalf("selected renderer changed: %s", out.BrowserVersion)
						}
						expected := test.requests
						good := test.good || (test.chromeOnly && engine == "chrome")
						if test.chromeOnly && engine == "chrome" {
							expected = 4
						}
						if good {
							if err != nil {
								t.Fatal(err)
							}
							checkModuleReady(t, out)
						} else if out.Complete || out.JSDOM.State == "complete" || out.Screenshot.State == "complete" {
							t.Fatalf("failed module silently complete: %+v %+v", out.JSDOM, out.Screenshot.WebStage)
						}
						if test.cancel {
							if err == nil || time.Since(start) > 4*time.Second || controlledBrowser.engine != nil {
								t.Fatalf("module cancellation failed: %v", err)
							}
						}
						time.Sleep(60 * time.Millisecond) // catches a queued dependency fetched after failure/return
						hits, granted := int(f.hits.Load()-before), int(f.permits.Load()-permits)
						if out.Requests != expected || hits != expected || granted != expected || f.outside.Load() != 0 {
							t.Fatalf("module accounting: HTTP=%d permits=%d Requests=%d expected=%d outside=%d", hits, granted, out.Requests, expected, f.outside.Load())
						}
						t.Logf("HTTP=%d permits=%d Requests=%d js=%s screenshot=%s matches=%d elapsed_ms=%.1f error=%v", hits, granted, out.Requests, out.JSDOM.State, out.Screenshot.State, len(out.Matches), float64(time.Since(start))/float64(time.Millisecond), err)
					})
				}
			}
		})
	}
}

// Small measurements on the replacement artifact. Historical shen.1 samples stay
// untouched; these are one cold and two reused samples, not a broad web benchmark.
func TestScreenshotRevisionComparison(t *testing.T) {
	dir := os.Getenv("SCREENSHOT_REVISION_DIR")
	if dir == "" || os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set SCREENSHOT_REVISION_DIR and OBSCURA_TEST_LAUNCHER")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	base, allow := screenshotFixture(t)
	modules := newModuleFixture(t)
	var rows []map[string]any
	for _, engine := range []string{"chrome", "obscura"} {
		t.Run(engine, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", engine)
			for _, path := range []string{"/static", "/css-dynamic", "/css-redirect", "/module", "/dynamic-module"} {
				for i := 0; i < 3; i++ {
					start := time.Now()
					startup := time.Duration(0)
					mode := "reuse"
					if i == 0 {
						closeBrowserRuntime()
						start = time.Now()
						localScreenshotRuntime(t, engine)
						startup = time.Since(start)
						mode = "cold"
					}
					input := screenshotInput(base, allow, path)
					if path == "/module" || path == "/dynamic-module" {
						input = modules.input("/module.js", path == "/dynamic-module")
					}
					captureStart := time.Now()
					out, err := probeBrowser(context.Background(), input)
					elapsed := time.Since(captureStart) + startup
					if err != nil {
						t.Fatal(err)
					}
					if path == "/module" || path == "/dynamic-module" {
						checkModuleReady(t, out)
					} else if path != "/css-redirect" || engine == "chrome" {
						checkFixturePNG(t, path, out)
					} else if out.Screenshot.State != "partial" {
						t.Fatal("resource redirect lost partial state")
					}
					row := map[string]any{"engine": engine, "version": out.BrowserVersion, "path": path, "mode": mode, "iteration": i, "concurrency": 1, "milliseconds": float64(elapsed) / float64(time.Millisecond), "startup_ms": float64(startup) / float64(time.Millisecond), "complete": out.Complete, "requests": out.Requests, "js_state": out.JSDOM.State, "matches": len(out.Matches), "screenshot_state": out.Screenshot.State, "png_sha256": out.Screenshot.SHA256, "png_bytes": len(out.Screenshot.PNG)}
					row["tree_rss_mib"] = -1.0
					if rss, memoryErr := browserTreeRSS(controlledBrowser.launcher.PID()); memoryErr == nil {
						row["tree_rss_mib"] = float64(rss) / (1 << 20)
					}
					rows = append(rows, row)
					t.Logf("%s %s %s %.1fms complete=%v Requests=%d", engine, path, mode, row["milliseconds"], out.Complete, out.Requests)
					if i == 1 {
						if err := os.WriteFile(filepath.Join(dir, engine+"-"+filepath.Base(path)+".png"), out.Screenshot.PNG, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		})
	}
	raw, err := json.MarshalIndent(map[string]any{"production_isolation_tested": false, "samples": rows}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "samples.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
