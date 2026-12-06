package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/shirou/gopsutil/v4/process"
	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

// Explicit opt-in for owned local fixtures only. This does NOT exercise or
// replace the production root/UID/firewall boundary, which remains fail closed.
func localScreenshotRuntime(t *testing.T, backend string) {
	t.Helper()
	closeBrowserRuntime()
	t.Cleanup(closeBrowserRuntime)
	profile, err := os.MkdirTemp("", "shen-browser-test-*")
	if err != nil {
		t.Fatal(err)
	}
	l := launcher.New().UserDataDir(profile).Headless(true).NoSandbox(true).
		Set("js-flags", "--max-old-space-size=128")
	if backend == "obscura" {
		l = l.Bin(os.Getenv("OBSCURA_TEST_LAUNCHER")).NoSandbox(false).
			Set("remote-debugging-address", "127.0.0.1").Set("remote-debugging-port", "19222")
	} else if backend == "headless-shell" {
		bin, err := exec.LookPath("chrome-headless-shell")
		if err != nil {
			t.Fatal(err)
		}
		l = browserShellMemoryFlags(l.Bin(bin))
	} else {
		bin, err := exec.LookPath("google-chrome")
		if err != nil {
			t.Fatal(err)
		}
		l = l.Bin(bin)
		l = browserMemoryFlags(l)
	}
	u, err := l.Launch()
	if err != nil {
		l.Kill()
		l.Cleanup()
		t.Fatal(err)
	}
	client, err := connectBrowserCDP(context.Background(), u)
	if err != nil {
		l.Kill()
		l.Cleanup()
		t.Fatal(err)
	}
	b := rod.New().Client(client).NoDefaultDevice()
	if err := b.Connect(); err != nil {
		l.Kill()
		l.Cleanup()
		t.Fatal(err)
	}
	if backend == "headless-shell" {
		if err := closeBrowserStartupPages(b); err != nil {
			l.Kill()
			l.Cleanup()
			t.Fatal(err)
		}
	}
	controlledBrowser.engine, controlledBrowser.launcher = b, l
	controlledBrowser.profile, controlledBrowser.backend = profile, backend
	version, err := (proto.BrowserGetVersion{}).Call(b)
	if err != nil {
		t.Fatal(err)
	}
	controlledBrowser.version = version.Product
	if backend == "obscura" {
		bin := filepath.Join(filepath.Dir(os.Getenv("OBSCURA_TEST_LAUNCHER")), "obscura")
		raw, err := exec.Command(bin, "--version").Output()
		if err != nil {
			controlledBrowser.version = "unverified local Obscura fixture"
		} else {
			controlledBrowser.version = string(bytes.TrimSpace(raw))
		}
	}
}

func screenshotFixture(t *testing.T) (string, string) {
	t.Helper()
	var logo bytes.Buffer
	picture := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			picture.Set(x, y, color.NRGBA{R: 210, G: 20, B: 30, A: 255})
		}
	}
	if err := png.Encode(&logo, picture); err != nil {
		t.Fatal(err)
	}
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("outside origin received an unadmitted request: %s", r.URL.Path)
	}))
	t.Cleanup(outside.Close)
	const css = `body{margin:0;background:#234567;color:white;font-family:sans-serif}h1{padding:90px 16px 0}img{position:absolute;left:10px;top:10px;width:64px;height:64px}#marker{position:absolute;left:200px;top:200px;width:80px;height:80px;background:#777}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "shen-scan/3" {
			t.Errorf("fixture request bypassed Go admission: %s UA=%q", r.URL.Path, r.UserAgent())
			http.Error(w, "uncontrolled request", 403)
			return
		}
		if os.Getenv("SCREENSHOT_TRACE") != "" {
			t.Logf("fixture HTTP %s %s UA=%q", r.Method, r.URL.Path, r.UserAgent())
		}
		switch r.URL.Path {
		case "/spin-start":
			fmt.Fprint(w, "started")
			return
		case "/redirect":
			http.Redirect(w, r, "/static", http.StatusFound)
			return
		case "/slow":
			<-r.Context().Done()
			return
		case "/failed":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, css)
			return
		case "/case/main.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `@import "nested.css";`+css)
			return
		case "/case/nested.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `#background{position:absolute;left:300px;top:10px;width:64px;height:64px;background-image:url('../background.png')}`)
			return
		case "/case/outside.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprintf(w, `@import %q;`, outside.URL+"/nested.css")
			fmt.Fprint(w, css)
			return
		case "/case/redirect.css":
			http.Redirect(w, r, "/style.css", http.StatusFound)
			return
		case "/case/redirect-outside.css":
			http.Redirect(w, r, outside.URL+"/redirected.css", http.StatusFound)
			return
		case "/logo.png", "/background.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(logo.Bytes())
			return
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch('/data').then(r=>r.json()).then(v=>setTimeout(()=>{window.ShotFixture={version:v.version};document.querySelector('#marker').style.background='rgb(10,210,30)';document.querySelector('h1').textContent='JavaScript finished'},25));`)
			return
		case "/data":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":"5.1"}`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/spin":
			fmt.Fprint(w, `<!doctype html><link rel="icon" href="data:,"><script>fetch('/spin-start').then(()=>{while(true){}})</script>`)
		case "/noise":
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0"><canvas width="1280" height="720"></canvas><script>const c=document.querySelector('canvas'),x=c.getContext('2d'),im=x.createImageData(1280,720);let s=123456789;for(let i=0;i<im.data.length;i+=4){for(let j=0;j<3;j++){s=(Math.imul(s,1664525)+1013904223)>>>0;im.data[i+j]=s>>>24}im.data[i+3]=255}x.putImageData(im,0,0);</script></body></html>`)
		case "/tall":
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;height:60000px;background:#234567">First screen</body></html>`)
		default:
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,">`)
			switch r.URL.Path {
			case "/external-css":
				fmt.Fprint(w, `<link rel="stylesheet" href="/style.css">`)
			case "/css-nested":
				fmt.Fprint(w, `<link rel="stylesheet" href="/case/main.css">`)
			case "/css-import":
				fmt.Fprint(w, `<style>@import '/case/main.css';</style>`)
			case "/css-outside":
				fmt.Fprint(w, `<link rel="stylesheet" href="/case/outside.css">`)
			case "/css-redirect", "/css-redirect-outside":
				fmt.Fprintf(w, `<link rel="stylesheet" href="/case/%s.css">`, r.URL.Path[len("/css-"):])
			case "/css-dynamic", "/css-dynamic-outside", "/css-dynamic-redirect":
				// These links must enter the same gate when inserted after parsing.
			default:
				fmt.Fprint(w, `<style>`+css+`</style>`)
			}
			fmt.Fprint(w, `</head><body><img src="/logo.png"><h1>Screenshot comparison</h1><div id="marker"></div><div id="background"></div>`)
			if r.URL.Path == "/js" {
				fmt.Fprint(w, `<script src="/app.js"></script>`)
			}
			if r.URL.Path == "/css-dynamic" || r.URL.Path == "/css-dynamic-outside" || r.URL.Path == "/css-dynamic-redirect" {
				href := "/case/main.css"
				if r.URL.Path == "/css-dynamic-outside" {
					href = outside.URL + "/dynamic.css"
				}
				if r.URL.Path == "/css-dynamic-redirect" {
					href = "/case/redirect.css"
				}
				fmt.Fprintf(w, `<script>setTimeout(()=>{let s=document.createElement('link');s.rel='stylesheet';s.href=%q;document.head.appendChild(s)},25);</script>`, href)
			}
			fmt.Fprint(w, `</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`) }))
	t.Cleanup(allow.Close)
	return srv.URL, allow.URL
}

func screenshotInput(base, admission, path string) webevidence.BrowserRequest {
	// All fixtures receive the same DOMContentLoaded +400ms sample window, then
	// load + requestIdleCallback(timeout=1s), viewport and request budgets.
	return webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "local", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: base + path, ConnectIP: "127.0.0.1", MaxRequests: 32, AdmissionURL: admission, AdmissionToken: "local", EntryTimeoutMillis: 3000, CFF: []byte(`{"apps":{"JSFixture":{"js":{"ShotFixture.version":"(5\\.1)\\;version:\\1"},"dom":{"#marker":{"exists":""}}}}}`), WebScanOptions: &webevidence.WebScanOptions{Screenshot: true, JSDOM: true}}}
}

func checkFixturePNG(t *testing.T, path string, result webevidence.BrowserResult) {
	t.Helper()
	s := result.Screenshot
	if !result.Complete || s == nil || s.State != "complete" || s.Width != 1280 || s.Height != 720 || len(s.PNG) == 0 || len(s.PNG) > webevidence.MaxScreenshot || s.SHA256 != webevidence.SHA256(s.PNG) {
		t.Fatalf("invalid screenshot path=%s complete=%v error=%s stage=%+v", path, result.Complete, result.Error, s)
	}
	img, err := renderimage.DecodeScreenshot(s)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/tall" && path != "/noise" {
		r, g, b, _ := img.At(20, 20).RGBA()
		if r < 45000 || g > 10000 || b > 12000 {
			t.Errorf("%s missing red image pixel: %d,%d,%d", path, r, g, b)
		}
		r, g, b, _ = img.At(900, 600).RGBA()
		if !pixelNear(r, 35) || !pixelNear(g, 69) || !pixelNear(b, 103) {
			t.Errorf("%s missing CSS background: %d,%d,%d", path, r, g, b)
		}
	}
	if path == "/css-nested" || path == "/css-import" || path == "/css-dynamic" {
		r, g, b, _ := img.At(310, 20).RGBA()
		if r < 45000 || g > 10000 || b > 12000 {
			t.Errorf("%s missing imported CSS background image: %d,%d,%d", path, r, g, b)
		}
	}
	if path == "/js" {
		r, g, b, _ := img.At(210, 210).RGBA()
		if r > 5000 || g < 45000 || b > 12000 {
			t.Errorf("missing async JS green marker: %d,%d,%d", r, g, b)
		}
	}
}

func TestObscuraLocalScreenshot(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set OBSCURA_TEST_LAUNCHER for owned local-fixture compatibility")
	}
	base, allow := screenshotFixture(t)
	for _, backend := range []string{"chrome", "obscura"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", backend)
			localScreenshotRuntime(t, backend)
			for _, path := range []string{"/static", "/js", "/tall", "/noise", "/redirect", "/external-css", "/css-nested", "/css-import", "/css-dynamic", "/css-outside", "/css-dynamic-outside", "/css-redirect", "/css-redirect-outside", "/css-dynamic-redirect"} {
				t.Run(path, func(t *testing.T) {
					result, err := probeBrowser(context.Background(), screenshotInput(base, allow, path))
					if (path == "/noise" && result.Screenshot.State != "complete") || (path == "/redirect" && backend == "obscura") || path == "/css-outside" || path == "/css-dynamic-outside" || path == "/css-redirect-outside" || ((path == "/css-redirect" || path == "/css-dynamic-redirect") && backend == "obscura") {
						if result.Complete || result.Screenshot == nil || result.Screenshot.State == "complete" {
							t.Fatalf("%s silently complete", path)
						}
						if path != "/noise" && path != "/redirect" && result.BlockedCount < 1 {
							t.Fatalf("resource failure was not accounted: %s", path)
						}
						t.Logf("expected incomplete: path=%s error=%v stage=%+v blocked=%d", path, err, result.Screenshot.WebStage, result.BlockedCount)
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					checkFixturePNG(t, path, result)
					expected := 2
					if path == "/redirect" {
						expected = 3
					}
					if path == "/js" {
						expected = 4
					}
					if path == "/tall" || path == "/noise" {
						expected = 1
					}
					if path == "/external-css" {
						expected = 3
					}
					if path == "/css-nested" || path == "/css-import" || path == "/css-dynamic" {
						expected = 5
					}
					if path == "/css-redirect" || path == "/css-dynamic-redirect" {
						expected = 4
					}
					if result.Requests != expected {
						t.Fatalf("unaccounted request: path=%s requests=%d expected=%d", path, result.Requests, expected)
					}
					if os.Getenv("SCREENSHOT_TRACE") != "" {
						for _, a := range result.Attempts {
							t.Logf("accounted HTTP %s", a.URL)
						}
					}
				})
			}
			t.Run("budget", func(t *testing.T) {
				input := screenshotInput(base, allow, "/static")
				input.MaxRequests = 1
				out, _ := probeBrowser(context.Background(), input)
				if out.Complete || out.Requests != 1 || out.BlockedCount < 1 {
					t.Fatalf("request budget ignored: complete=%v requests=%d blocked=%d", out.Complete, out.Requests, out.BlockedCount)
				}
			})
			for _, path := range []string{"/slow", "/spin"} {
				t.Run("cancel-cleanup"+path, func(t *testing.T) {
					if controlledBrowser.engine == nil {
						localScreenshotRuntime(t, backend)
					}
					pid, profile := controlledBrowser.launcher.PID(), controlledBrowser.profile
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					started := time.Now()
					result, err := probeBrowser(ctx, screenshotInput(base, allow, path))
					if err == nil || result.Complete || time.Since(started) > 4*time.Second {
						t.Fatalf("cancellation failed: err=%v elapsed=%s", err, time.Since(started))
					}
					want := 1
					if path == "/spin" {
						want = 2 // Document and JS fetch must both run before cancellation.
					}
					if result.Requests != want {
						t.Fatalf("fixture was not exercised before cancellation: path=%s requests=%d want=%d", path, result.Requests, want)
					}
					if controlledBrowser.engine != nil {
						t.Fatal("canceled renderer retained")
					}
					if _, err := os.Stat(profile); !os.IsNotExist(err) {
						t.Fatal("profile retained")
					}
					if exists, _ := process.PidExists(int32(pid)); exists {
						t.Fatal("renderer PID retained")
					}
				})
			}
		})
	}
}

func TestScreenshotConfigurationFailsClosed(t *testing.T) {
	defer closeBrowserRuntime()
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	for _, value := range []string{"chrome", "obscura", "unknown"} {
		t.Setenv("WEB_SCREENSHOT_ENGINE", value)
		got, err := screenshotBackend(false)
		if err != nil || got != "chrome" {
			t.Fatal("JS-only backend changed")
		}
		if value == "unknown" || (value == "obscura" && os.Geteuid() != 0) {
			output, err := probeBrowser(context.Background(), screenshotInput(target.URL, "http://127.0.0.1:1", "/static"))
			if err == nil || output.Complete || hits.Load() != 0 {
				t.Fatal("invalid/missing runtime did not fail before target HTTP")
			}
			want := "browser-unavailable"
			if value == "unknown" {
				want = "browser-configuration-error"
			}
			if output.StopReason != want {
				t.Fatalf("runtime failure misclassified: %s", output.StopReason)
			}
		}
	}
}

// Opt-in reproducible benchmark, deliberately kept under the shared build lock.
// Reports actual values even for failed pages; no synthetic performance claims.
func TestScreenshotEngineComparison(t *testing.T) {
	if os.Getenv("SCREENSHOT_BENCH_DIR") == "" || os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set SCREENSHOT_BENCH_DIR and OBSCURA_TEST_LAUNCHER")
	}
	base, allow := screenshotFixture(t)
	dir := os.Getenv("SCREENSHOT_BENCH_DIR")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	type sample struct {
		Backend, Version, Path, Mode                    string
		Concurrency, Iteration, Requests, PNGBytes      int
		Milliseconds, StartupMS, TreeRSSMiB, CPUSeconds float64
		Complete, PixelOK                               bool
		State, Error, StopReason, SHA256                string
	}
	records := []sample{}
	measure := func(backend, path, mode string, iteration, concurrency int, startup time.Duration) sample {
		input := screenshotInput(base, allow, path)
		if path == "/slow" {
			input.EntryTimeoutMillis = 1000
		}
		pid := controlledBrowser.launcher.PID()
		cpu := func() float64 {
			p, e := process.NewProcess(int32(pid))
			if e != nil {
				return -1
			}
			pending := []*process.Process{p}
			total := 0.0
			for len(pending) > 0 {
				p = pending[0]
				pending = pending[1:]
				if c, e := p.Times(); e == nil {
					total += c.User + c.System
				}
				children, _ := p.Children()
				pending = append(pending, children...)
			}
			return total
		}
		before := cpu()
		started := time.Now()
		out, err := probeBrowser(context.Background(), input)
		elapsed := time.Since(started)
		row := sample{Backend: backend, Version: out.BrowserVersion, Path: path, Mode: mode, Concurrency: concurrency, Iteration: iteration, Milliseconds: float64(elapsed+startup) / float64(time.Millisecond), StartupMS: float64(startup) / float64(time.Millisecond), Requests: out.Requests, Complete: out.Complete, CPUSeconds: cpu() - before, TreeRSSMiB: -1}
		if rss, e := browserTreeRSS(pid); e == nil {
			row.TreeRSSMiB = float64(rss) / (1 << 20)
		} else {
			row.CPUSeconds = -1
		}
		if err != nil {
			row.Error = err.Error()
		}
		if out.Screenshot != nil {
			row.State, row.StopReason, row.PNGBytes, row.SHA256 = out.Screenshot.State, out.Screenshot.StopReason, len(out.Screenshot.PNG), out.Screenshot.SHA256
			if out.Screenshot.Error != "" {
				row.Error = out.Screenshot.Error
			}
			if row.PNGBytes > 0 {
				img, e := renderimage.DecodeScreenshot(out.Screenshot)
				row.PixelOK = e == nil && img.Bounds().Dx() == 1280 && img.Bounds().Dy() == 720
				if row.PixelOK && row.Complete {
					r, g, b, _ := img.At(20, 20).RGBA()
					row.PixelOK = r > 45000 && g < 10000 && b < 12000
					r, g, b, _ = img.At(900, 600).RGBA()
					row.PixelOK = row.PixelOK && pixelNear(r, 35) && pixelNear(g, 69) && pixelNear(b, 103)
				}
				if row.PixelOK && (path == "/css-nested" || path == "/css-dynamic") {
					r, g, b, _ := img.At(310, 20).RGBA()
					row.PixelOK = r > 45000 && g < 10000 && b < 12000
				}
				if row.PixelOK && path == "/js" {
					r, g, b, _ := img.At(210, 210).RGBA()
					row.PixelOK = r < 5000 && g > 45000 && b < 12000
				}
				if iteration == 0 && concurrency == 1 && mode == "warm" {
					name := backend + "-" + filepath.Base(path) + ".png"
					if e := os.WriteFile(filepath.Join(dir, name), out.Screenshot.PNG, 0600); e != nil {
						t.Error(e)
					}
				}
			}
		}
		expected := 2
		if path == "/js" {
			expected = 4
		}
		if path == "/external-css" {
			expected = 3
		}
		if path == "/css-nested" || path == "/css-dynamic" {
			expected = 5
		}
		if (path == "/static" || path == "/js" || path == "/external-css" || path == "/css-nested" || path == "/css-dynamic") && (!row.Complete || !row.PixelOK || row.Requests != expected) {
			t.Errorf("benchmark incomplete %s %s: %+v", backend, path, row)
		}
		return row
	}
	for index, path := range []string{"/static", "/js", "/external-css", "/css-nested", "/css-dynamic", "/css-redirect", "/redirect", "/slow", "/failed"} {
		backends := []string{"chrome", "obscura"}
		if index%2 != 0 {
			backends[0], backends[1] = backends[1], backends[0]
		}
		for _, backend := range backends {
			t.Setenv("WEB_SCREENSHOT_ENGINE", backend)
			for _, mode := range []string{"cold", "warm"} {
				if mode == "warm" {
					localScreenshotRuntime(t, backend)
					_ = measure(backend, path, "warmup", -1, 1, 0)
				}
				for i := 0; i < 3; i++ {
					startup := time.Duration(0)
					if mode == "cold" || controlledBrowser.engine == nil {
						closeBrowserRuntime()
						start := time.Now()
						localScreenshotRuntime(t, backend)
						startup = time.Since(start)
					}
					label := mode
					if mode == "warm" && startup > 0 {
						label = "warm-restarted"
					}
					row := measure(backend, path, label, i, 1, startup)
					records = append(records, row)
					t.Logf("%s %s %s #%d %.1fms complete=%v png=%d rss=%.1fMiB error=%s", backend, path, mode, i, row.Milliseconds, row.Complete, row.PNGBytes, row.TreeRSSMiB, row.Error)
				}
			}
		}
	}
	for _, backend := range []string{"chrome", "obscura"} {
		t.Setenv("WEB_SCREENSHOT_ENGINE", backend)
		localScreenshotRuntime(t, backend)
		for i := 0; i < 3; i++ {
			var wg sync.WaitGroup
			rows := make(chan sample, 2)
			for n := 0; n < 2; n++ {
				wg.Add(1)
				go func(n int) { defer wg.Done(); rows <- measure(backend, "/static", "warm", i*2+n, 2, 0) }(n)
			}
			wg.Wait()
			close(rows)
			for row := range rows {
				records = append(records, row)
			}
		}
	}
	// Explicit local operator retry cost only. Production never runs this second
	// engine automatically; each failed child remains one accounted attempt.
	for i := 0; i < 3; i++ {
		closeBrowserRuntime()
		started := time.Now()
		t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
		localScreenshotRuntime(t, "obscura")
		first := measure("obscura", "/css-redirect", "retry-first", i, 1, 0)
		t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
		localScreenshotRuntime(t, "chrome")
		last := measure("chrome", "/css-redirect", "manual-retry/cold", i, 1, 0)
		last.Backend = "obscura-then-chrome"
		last.Milliseconds = float64(time.Since(started)) / float64(time.Millisecond)
		last.Requests += first.Requests
		last.CPUSeconds, last.TreeRSSMiB = -1, -1
		if first.Complete || !last.Complete || !last.PixelOK {
			t.Errorf("unexpected explicit retry result: first=%+v last=%+v", first, last)
		}
		records = append(records, last)
	}
	payload := map[string]any{"go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH, "cpu_count": runtime.NumCPU(), "production_isolation_tested": false, "samples": records}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "samples.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestObscuraLocalRequestBoundary(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set OBSCURA_TEST_LAUNCHER for local compatibility")
	}
	var escaped, accepted, permits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { escaped.Add(1) }))
	defer outside.Close()
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accepted.Add(1)
		if r.Host != "virtual.fixture" || r.TLS.ServerName != "sni.fixture" {
			t.Error("fixed Host/SNI changed")
		}
		if r.Method != "GET" || r.URL.Path != "/" {
			t.Errorf("unexpected controlled request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body><div id="marker">Network scope fixture</div><script>fetch(%q).catch(()=>{});fetch('/forbidden',{method:'POST',body:'x'}).catch(()=>{});</script></body></html>`, outside.URL+"/escape")
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()
	for _, backend := range []string{"chrome", "obscura"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", backend)
			localScreenshotRuntime(t, backend)
			input := screenshotInput(target.URL, admission.URL, "/")
			input.Host, input.SNI = "virtual.fixture", "sni.fixture"
			before, granted := accepted.Load(), permits.Load()
			result, err := probeBrowser(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if escaped.Load() != 0 || accepted.Load()-before != 1 || permits.Load()-granted != 1 || result.Requests != 1 || result.Complete || result.BlockedCount < 2 || result.Screenshot.State != "partial" {
				t.Fatalf("request boundary/accounting mismatch: outside=%d accepted=%d permits=%d requests=%d complete=%v blocks=%+v shot=%+v", escaped.Load(), accepted.Load()-before, permits.Load()-granted, result.Requests, result.Complete, result.Blocked, result.Screenshot.WebStage)
			}
			// An exhausted budget stops before another HTTP request; seed is already
			// consumed at the original address, so no silent alternate-engine retry.
			input.MaxRequests = 1
			result, _ = probeBrowser(context.Background(), input)
			if result.Complete || result.Requests > 1 {
				t.Fatal("request limit was bypassed")
			}
		})
	}
}

func TestScreenshotQueuedCancellation(t *testing.T) {
	controlledBrowser.mu.Lock()
	defer controlledBrowser.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	out, err := runBrowser(ctx, browserRunInput{Request: webevidence.ProbeRequest{URL: "http://127.0.0.1:1/", ConnectIP: "127.0.0.1", MaxRequests: 1}, Screenshot: true})
	if err != context.DeadlineExceeded || time.Since(started) > time.Second || len(out.Attempts) != 0 {
		t.Fatalf("queued entry did work or ignored cancellation: %v %+v", err, out)
	}
}

func TestObscuraResourceConcurrency(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set OBSCURA_TEST_LAUNCHER for owned local fixtures")
	}
	var active, peak, hits, permits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.UserAgent() != "shen-scan/3" {
			t.Error("resource bypassed controlled transport")
		}
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><link rel="icon" href="data:,"><div id="marker"></div>`)
			for i := 0; i < 16; i++ {
				fmt.Fprintf(w, `<img src="/image/%d">`, i)
			}
			return
		}
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		select {
		case <-time.After(120 * time.Millisecond):
		case <-r.Context().Done():
		}
		w.Header().Set("Content-Type", "image/png")
		png.Encode(w, image.NewRGBA(image.Rect(0, 0, 1, 1)))
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()
	for _, backend := range []string{"chrome", "obscura"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", backend)
			localScreenshotRuntime(t, backend)
			peak.Store(0)
			before, granted := hits.Load(), permits.Load()
			input := screenshotInput(target.URL, admission.URL, "/")
			input.MaxRequests = 8
			result, err := probeBrowser(context.Background(), input)
			if err != nil || peak.Load() > browserMaxConcurrentResources || peak.Load() < 1 || result.Requests > 8 || result.Complete || result.BlockedCount == 0 || int(hits.Load()-before) != result.Requests || int(permits.Load()-granted) != result.Requests {
				t.Fatalf("resource limits/accounting: peak=%d hits=%d permits=%d requests=%d blocked=%d complete=%v error=%v", peak.Load(), hits.Load()-before, permits.Load()-granted, result.Requests, result.BlockedCount, result.Complete, err)
			}
			t.Logf("peak resources=%d requests=%d blocked=%d", peak.Load(), result.Requests, result.BlockedCount)
		})
	}
}

// Functional wrapper/deny-proxy check, NOT independent kernel isolation proof.
// deploy/obscura/verify-isolation.py uses raw UID sockets without any proxy and
// measures accepts, TLS/UDP delivery and rule counters on a prepared root host.
func TestObscuraProductionProxyBoundary(t *testing.T) {
	if os.Getenv("OBSCURA_PRODUCTION_TEST") != "1" {
		t.Skip("requires explicit OBSCURA_PRODUCTION_TEST=1 and installed root runtime")
	}
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		t.Fatal("production proxy-path verification requires Linux root")
	}
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "unadmitted")
	}))
	defer target.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var b browserRuntime
	defer b.close()
	if err := b.startBackend(ctx, "obscura"); err != nil {
		t.Fatal(err)
	}
	page, err := b.engine.Timeout(time.Second).Page(proto.TargetCreateTarget{})
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately omit Fetch.enable: neither the renderer nor its native HTTP
	// client is permitted to reach even this owned loopback target directly.
	_ = page.Navigate(target.URL)
	_ = page.WaitLoad()
	if hits.Load() != 0 {
		t.Fatal("unadmitted HTTP reached the target through the production proxy/wrapper path")
	}
}

func TestObscuraLocalScreenshotProtocol(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("set OBSCURA_TEST_LAUNCHER for owned local fixtures")
	}
	base, admission := screenshotFixture(t)
	for _, backend := range []string{"chrome", "obscura"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", backend)
			localScreenshotRuntime(t, backend)
			var requests, responses bytes.Buffer
			for i := 0; i < 2; i++ {
				input := screenshotInput(base, admission, "/external-css")
				input.ID = fmt.Sprint(i)
				input.CFF = nil
				input.WebScanOptions.JSDOM = false
				if err := json.NewEncoder(&requests).Encode(input); err != nil {
					t.Fatal(err)
				}
			}
			if err := serveBrowser(&requests, &responses); err != nil {
				t.Fatal(err)
			}
			decoder := json.NewDecoder(&responses)
			for i := 0; i < 2; i++ {
				var result webevidence.BrowserResult
				if err := decoder.Decode(&result); err != nil {
					t.Fatal(err)
				}
				if result.ID != fmt.Sprint(i) || result.Engine != selectedScreenshotEngine() || result.Requests != 3 || result.JSDOM.State != "disabled" {
					t.Fatalf("screenshot-only JSONL contract changed: %+v", result)
				}
				checkFixturePNG(t, "/external-css", result)
			}
			if controlledBrowser.engine != nil {
				t.Fatal("JSONL EOF retained renderer")
			}
		})
	}
}
