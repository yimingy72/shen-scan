package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func TestBrowserResourceReadinessAndBlankSPARetry(t *testing.T) {
	if _, err := exec.LookPath("google-chrome"); err != nil {
		t.Skip("owned-local paint fixture requires Chrome on PATH")
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_CONTEXTS", "1")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/slow.js" || r.Method != "GET" || r.UserAgent() != "shen-scan/3" {
			t.Errorf("unexpected/uncontrolled request: %s %s", r.Method, r.URL.Path)
		}
		time.Sleep(2800 * time.Millisecond)
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, `window.Ready='ready';document.getElementById('root').innerText='Ready';document.body.style.background='#14962d'`)
	}))
	defer target.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"valid_for_ms":475}`) }))
	defer allow.Close()
	base := strings.Replace(target.URL, "127.0.0.1", "paint.fixture", 1)
	for _, tc := range []struct {
		name, script       string
		captures, requests int
	}{
		{"slow-resource", `<script async src="/slow.js"></script>`, 1, 1},
		{"delayed-spa", `<script>setTimeout(()=>{window.Ready='ready';document.getElementById('root').innerText='Ready';document.body.style.background='#14962d'},550)</script>`, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captures := 0
			observeScreenshot = func(_ *rod.Page, _ time.Duration) { captures++ }
			defer func() { observeScreenshot = nil }()
			body := []byte(`<!doctype html><link rel="icon" href="data:,"><body><div id="root"></div>` + tc.script)
			seed := &webevidence.Response{URL: base + "/", Completeness: "full", StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body)}
			cff := []byte(`{"apps":{"ReadyFixture":{"js":{"Ready":"^ready$"}}}}`)
			input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: tc.name, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: seed.URL, ConnectIP: "127.0.0.1", MaxRequests: 2, AdmissionURL: allow.URL, AdmissionToken: "local", EntryTimeoutMillis: 6000, CFF: cff, CFFSHA256: webevidence.SHA256(cff), WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true}}, Seed: seed}
			var accounting webevidence.BrowserAccounting
			before := hits.Load()
			result, err := probeBrowserAccounted(context.Background(), input, &accounting)
			if err != nil || result.Screenshot == nil {
				t.Fatal("capture did not return pixels", err)
			}
			actual := -1
			if accounting.ActualSent != nil {
				actual = *accounting.ActualSent
			}
			if result.Screenshot.State != "complete" || result.JSDOM.State != "complete" || len(result.Matches) != 1 || captures != tc.captures || int(hits.Load()-before) != tc.requests || actual != tc.requests {
				t.Fatalf("readiness/capture/accounting failed: shot=%+v js=%+v matches=%d captures=%d hits=%d actual_sent=%d", result.Screenshot.WebStage, result.JSDOM, len(result.Matches), captures, hits.Load()-before, actual)
			}
			if tc.captures == 2 && result.Screenshot.StopReason != "blank-spa-recaptured" {
				t.Fatal("blank retry lost its diagnostic", result.Screenshot.StopReason)
			}
		})
	}
}

func TestBrowserScreenshotModes(t *testing.T) {
	requireBrowserIntegration(t)
	defer closeBrowserRuntime()
	evidenceDir := os.Getenv("SCREENSHOT_EVIDENCE_DIR")
	if evidenceDir != "" {
		if err := os.MkdirAll(filepath.Join(evidenceDir, "screenshots"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var requests, permits, images, fonts, files atomic.Int32
	var logo bytes.Buffer
	picture := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			picture.SetNRGBA(x, y, color.NRGBA{R: 210, G: 20, B: 30, A: 255})
		}
	}
	if err := png.Encode(&logo, picture); err != nil {
		t.Fatal(err)
	}
	var font []byte
	for _, candidate := range []string{"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"} {
		if raw, err := os.ReadFile(candidate); err == nil {
			font = raw
			break
		}
	}
	if len(font) == 0 {
		t.Fatal("self-hosted font fixture unavailable")
	}
	const document = `<!doctype html><html><head><link rel="icon" href="data:,"><link rel="stylesheet" href="/style.css"></head><body><img id="logo" src="/logo.png"><h1>httpx SDK screenshot fixture</h1><div id="marker">Screenshot and JS/DOM share this page</div><script src="/app.js"></script></body></html>`
	record := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			raw, _ := httputil.DumpRequest(r, true)
			captured := httptest.NewRecorder()
			handler(captured, r)
			captured.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
			captured.Header().Set("Content-Length", fmt.Sprint(captured.Body.Len()))
			response := captured.Result()
			response.Header = captured.Header().Clone()
			response.ContentLength = int64(captured.Body.Len())
			responseRaw, _ := httputil.DumpResponse(response, true)
			response.Body.Close()
			if evidenceDir != "" {
				os.WriteFile(filepath.Join(evidenceDir, fmt.Sprintf("http-%03d.txt", files.Add(1))), append(append(raw, []byte("\n\n--- RESPONSE ---\n")...), responseRaw...), 0600)
			}
			for key, values := range captured.Header() {
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			w.WriteHeader(captured.Code)
			w.Write(captured.Body.Bytes())
		}
	}
	target := httptest.NewTLSServer(record(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != "screenshot.virtual.fixture" || r.TLS.ServerName != "screenshot.sni.fixture" {
			t.Errorf("fixed screenshot identity lost: Host=%q SNI=%q", r.Host, r.TLS.ServerName)
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, document)
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `@font-face{font-family:Fixture;src:url('/font.ttf')}body{margin:0;background:rgb(30,40,50);color:white;font-family:Fixture}#logo{position:absolute;left:10px;top:10px;width:64px;height:64px}h1{padding:100px 20px 0}`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `window.ShotFixture={version:'5.1'};setTimeout(()=>document.querySelector('#marker').dataset.ready='yes',30);`)
		case "/logo.png":
			images.Add(1)
			w.Header().Set("Content-Type", "image/png")
			w.Write(logo.Bytes())
		case "/font.ttf":
			fonts.Add(1)
			w.Header().Set("Content-Type", "font/ttf")
			w.Write(font)
		case "/noise":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><link rel="icon" href="data:,"></head><body style="margin:0"><div id="marker"></div><canvas width="1280" height="720" style="position:fixed;left:0;top:0"></canvas><script>window.ShotFixture={version:'5.1'};const c=document.querySelector('canvas'),x=c.getContext('2d'),im=x.createImageData(1280,720);let s=123456789;for(let i=0;i<im.data.length;i+=4){for(let j=0;j<3;j++){s=(Math.imul(s,1664525)+1013904223)>>>0;im.data[i+j]=s>>>24;}im.data[i+3]=255}x.putImageData(im,0,0);</script></body></html>`)
		case "/tall":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><link rel="icon" href="data:,"></head><body style="margin:0;height:60000px;background:#123456">Only first screen is requested</body></html>`)
		default:
			t.Errorf("unexpected fixture request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer target.Close()
	admission := httptest.NewServer(record(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()
	base := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "screenshot-local", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: strings.Replace(target.URL, "127.0.0.1", "screenshot.logical.fixture", 1) + "/", ConnectIP: "127.0.0.1", Host: "screenshot.virtual.fixture", SNI: "screenshot.sni.fixture", MaxRequests: 32, EntryTimeoutMillis: 10000, AdmissionURL: admission.URL, AdmissionToken: "synthetic-screenshot-permit"}}
	selected := []byte(`{"apps":{"JSOnlyFixture":{"js":{"ShotFixture.version":"(5\\.1)\\;version:\\1"},"dom":{"#marker":{"exists":""}}}}}`)
	closeBrowserRuntime()
	cases := []struct {
		name     string
		js, shot bool
		path     string
		noise    bool
		badRules bool
	}{
		{"both-disabled", false, false, "/", false, false}, {"screenshot-only", false, true, "/", false, false}, {"js-dom-only", true, false, "/", false, false}, {"both-enabled", true, true, "/", false, false}, {"png-byte-limit-keeps-js", true, true, "/noise", true, false}, {"tall-page-first-screen", false, true, "/tall", false, false}, {"bad-js-library-still-screenshot", true, true, "/", false, true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			input := base
			input.ID = test.name
			input.WebScanOptions = &webevidence.WebScanOptions{JSDOM: test.js, Screenshot: test.shot}
			input.CFF = []byte("invalid JSON must never be compiled in screenshot-only mode")
			if test.js && !test.badRules {
				input.CFF = selected
			}
			input.URL = strings.TrimSuffix(base.URL, "/") + test.path
			before, grants, beforeImages, beforeFonts := requests.Load(), permits.Load(), images.Load(), fonts.Load()
			if evidenceDir != "" {
				raw, _ := json.MarshalIndent(input, "", "  ")
				os.WriteFile(filepath.Join(evidenceDir, test.name+"-request.json"), raw, 0600)
			}
			started := time.Now()
			result, err := probeBrowser(context.Background(), input)
			elapsed := time.Since(started)
			if err != nil {
				t.Fatalf("browser mode failed: %v %+v", err, result)
			}
			if evidenceDir != "" {
				metadata := result
				if result.Screenshot != nil {
					shot := *result.Screenshot
					shot.PNG = nil
					metadata.Screenshot = &shot
				}
				raw, _ := json.MarshalIndent(metadata, "", "  ")
				os.WriteFile(filepath.Join(evidenceDir, test.name+".json"), raw, 0600)
			}
			if test.badRules {
				if result.JSDOM.State != "failed" || result.JSDOM.Error == "" || result.Complete {
					t.Fatal("invalid JS library did not keep independent failure")
				}
			}
			if requests.Load()-before != permits.Load()-grants || result.Requests != int(requests.Load()-before) {
				t.Fatalf("HTTP permit mismatch: target=%d permit=%d result=%d", requests.Load()-before, permits.Load()-grants, result.Requests)
			}
			if !test.js && !test.shot {
				if result.Requests != 0 || controlledBrowser.engine != nil || !result.Complete {
					t.Fatal("disabled flags launched browser/work")
				}
				return
			}
			if !test.js {
				if result.JSDOM == nil || result.JSDOM.State != "disabled" || result.TotalRules != 0 || result.PlanSHA256 != "" {
					t.Fatal("screenshot-only compiled Wapp plan")
				}
			}
			if test.js && !test.badRules {
				found := false
				for _, match := range result.Matches {
					if match.Engine != result.Engine {
						t.Fatalf("combined match engine differs: match=%q result=%q", match.Engine, result.Engine)
					}
					if match.Name == "JSOnlyFixture" && match.Version == "5.1" {
						found = true
					}
				}
				if !found {
					t.Fatalf("JS positive lost: %+v", result.Matches)
				}
			}
			if !test.shot {
				if result.Screenshot != nil || images.Load()-beforeImages != 1 || fonts.Load()-beforeFonts != 1 || !result.Complete || result.JSDOM.State != "complete" {
					t.Fatal("JS-only did not load default same-origin image/font callbacks")
				}
				return
			}
			if result.Screenshot == nil {
				t.Fatal("screenshot result omitted")
			}
			if test.noise && result.Screenshot.State != "complete" {
				if result.Screenshot.State != "partial" || len(result.Screenshot.PNG) != 0 || result.JSDOM.State != "complete" || result.Complete {
					t.Fatalf("PNG limit poisoned JS coverage: %+v", result)
				}
			} else {
				if result.Screenshot.State != "complete" || len(result.Screenshot.PNG) == 0 || len(result.Screenshot.PNG) > webevidence.MaxScreenshot || result.Screenshot.Width != 1280 || result.Screenshot.Height != 720 || result.Screenshot.SHA256 != webevidence.SHA256(result.Screenshot.PNG) {
					t.Fatalf("invalid screenshot: %+v", result.Screenshot)
				}
				if test.path == "/" {
					if images.Load()-beforeImages != 1 || fonts.Load()-beforeFonts != 1 || result.Requests != 5 {
						t.Fatalf("screenshot did not fetch image/font once: image=%d font=%d requests=%d", images.Load()-beforeImages, fonts.Load()-beforeFonts, result.Requests)
					}
					decoded, decodeErr := renderimage.DecodeScreenshot(result.Screenshot)
					if decodeErr != nil {
						t.Fatal(decodeErr)
					}
					red, green, blue, _ := decoded.At(20, 20).RGBA()
					if red < 45000 || green > 10000 || blue > 12000 {
						t.Fatalf("screenshot image missing/blank pixel: %d %d %d", red, green, blue)
					}
				}
				if test.js && !test.badRules && result.JSDOM.State != "complete" {
					t.Fatalf("same-page JS/DOM incomplete: %+v", result.JSDOM)
				}
				if evidenceDir != "" {
					os.WriteFile(filepath.Join(evidenceDir, "screenshots", test.name+".png"), result.Screenshot.PNG, 0600)
				}
			}
			t.Logf("mode=%s elapsed=%s HTTP=%d permits=%d JS=%s screenshot=%s PNG=%d dimensions=%dx%d", test.name, elapsed, result.Requests, permits.Load()-grants, result.JSDOM.State, result.Screenshot.State, len(result.Screenshot.PNG), result.Screenshot.Width, result.Screenshot.Height)
			if evidenceDir != "" {
				result.Screenshot.PNG = nil
				raw, _ := json.MarshalIndent(result, "", "  ")
				os.WriteFile(filepath.Join(evidenceDir, test.name+".json"), raw, 0600)
			}
		})
	}
}

func TestFullPassiveDisabledCollectsInfo(t *testing.T) {
	target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.0")
		w.Header().Set("X-Powered-By", "PHP/8.2")
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			w.Write([]byte{0, 0, 1, 0})
			return
		}
		fmt.Fprint(w, `<html><title>Collection only</title><meta name="generator" content="WordPress 6.3">full-marker</html>`)
	})
	input := fullInput(target.URL)
	input.CFF = []byte("invalid JSON must not be compiled when passive is false")
	input.WebScanOptions = &webevidence.WebScanOptions{}
	result, err := probeFull(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var native struct {
		Tech      []string `json:"tech"`
		CPE       []any    `json:"cpe"`
		WordPress any      `json:"wordpress"`
	}
	if json.Unmarshal(result.SDKResult, &native) != nil || len(result.Technologies) != 0 || len(result.CapabilityGaps) != 0 || len(native.Tech) != 0 || len(native.CPE) != 0 || native.WordPress != nil || result.Title != "Collection only" || result.Response.StatusCode != 200 {
		t.Fatalf("passive-disabled result invalid: %+v native=%s", result, string(result.SDKResult))
	}
	input.CFF = []byte(`{"apps":{"FullFixture":{"html":["full-marker"],"js":{"Invisible.version":""}}}}`)
	input.WebScanOptions = &webevidence.WebScanOptions{Passive: true}
	passiveResult, passiveErr := probeFull(context.Background(), input)
	if passiveErr != nil || len(passiveResult.CapabilityGaps) != 0 || len(passiveResult.Technologies) == 0 {
		t.Fatalf("JS-disabled passive run gained browser gap or lost static match: %v %+v", passiveErr, passiveResult)
	}

}

func TestBrowserResourceGatePrioritizesCriticalResources(t *testing.T) {
	gate := newBrowserResourceGate(8, 6)
	ctx := context.Background()

	// Saturate low-priority slots (6 of 8): 2 express slots remain for Critical.
	for i := 0; i < 6; i++ {
		if !gate.acquire(ctx, browserPriorityLow) {
			t.Fatalf("low slot %d failed", i)
		}
	}
	blockedLow := make(chan bool, 1)
	go func() {
		blockedLow <- gate.acquire(ctx, browserPriorityLow)
	}()
	select {
	case <-blockedLow:
		t.Fatal("7th low-priority resource bypassed lowLimit=6")
	case <-time.After(30 * time.Millisecond):
	}

	// Critical Script/Stylesheet must immediately enter the 2 reserved express slots.
	for i := 0; i < 2; i++ {
		if !gate.acquire(ctx, browserPriorityCritical) {
			t.Fatalf("critical express slot %d starved by low-priority queue", i)
		}
	}
	// Queue another Critical and another Low; Critical must wake before Low when a slot frees.
	criticalFirst := make(chan string, 2)
	go func() {
		if gate.acquire(ctx, browserPriorityCritical) {
			criticalFirst <- "critical"
		}
	}()
	time.Sleep(20 * time.Millisecond)
	gate.release(browserPriorityCritical)
	if got := <-criticalFirst; got != "critical" {
		t.Fatalf("got %q, want critical", got)
	}
	gate.release(browserPriorityCritical)
	gate.release(browserPriorityCritical)
	for i := 0; i < 6; i++ {
		gate.release(browserPriorityLow)
	}
	if !<-blockedLow {
		t.Fatal("blocked low-priority resource did not resume")
	}
	gate.release(browserPriorityLow)
}

func startLocalFetchBridge(t *testing.T, targetURL string, conc int, perRequestDelay time.Duration) (webevidence.FetchEndpoint, *atomic.Int32) {
	t.Helper()
	slots := make(chan struct{}, conc)
	var seqMu sync.Mutex
	seenSeq := map[int64]bool{}
	var evicted atomic.Int32
	client := &http.Client{Timeout: 5 * time.Second}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req webevidence.FetchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		seqMu.Lock()
		if seenSeq[req.LogicalSeq] {
			seqMu.Unlock()
			evicted.Add(1)
			_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{StopReason: "fetch_sequence_evicted"})
			return
		}
		seenSeq[req.LogicalSeq] = true
		seqMu.Unlock()

		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-r.Context().Done():
			_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{StopReason: "fetch_canceled"})
			return
		}
		if perRequestDelay > 0 {
			timer := time.NewTimer(perRequestDelay)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{StopReason: "fetch_canceled"})
				return
			}
		}
		outReq, err := http.NewRequestWithContext(r.Context(), req.Method, req.URL, nil)
		if err != nil {
			_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{StopReason: "fetch_invalid_method"})
			return
		}
		resp, err := client.Do(outReq)
		if err != nil {
			_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{StopReason: "fetch_network_error"})
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		ev := &webevidence.Response{
			URL:          req.URL,
			ConnectIP:    req.ConnectIP,
			Host:         req.Host,
			ObservedAt:   time.Now().UTC(),
			StatusCode:   resp.StatusCode,
			Proto:        resp.Proto,
			Headers:      resp.Header.Clone(),
			Body:         body,
			BodyStorage:  "inline",
			EncodedBytes: int64(len(body)),
			DecodedBytes: len(body),
			BodySHA256:   webevidence.SHA256(body),
			Completeness: "full",
		}
		_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{Response: ev, ActualSent: true})
	}))
	t.Cleanup(srv.Close)
	_ = targetURL
	return webevidence.FetchEndpoint{URL: srv.URL + "/fetch", Token: "local-fetch-token", OwnerEpoch: "epoch-1"}, &evicted
}

func TestBrowserSPAConcurrentSubresourcesAndRouteChange(t *testing.T) {
	if _, err := exec.LookPath("google-chrome"); err != nil {
		t.Skip("owned-local SPA regression requires Chrome on PATH")
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_CONTEXTS", "1")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")

	t.Run("24_concurrent_spa_subresources", func(t *testing.T) {
		var jsServed, cssServed, apiServed, svgServed, iconServed atomic.Int32
		bigPad := strings.Repeat("/* spa-bundle-pad */", 16<<10) // ~320 KiB per chunk
		var htmlBuf strings.Builder
		htmlBuf.WriteString(`<!doctype html><html><head><link rel="icon" href="/favicon.ico"><link rel="stylesheet" href="/styles/root-styles.css"><link rel="stylesheet" href="/static/css/main.css">`)
		for i := 0; i < 18; i++ {
			fmt.Fprintf(&htmlBuf, `<link rel="modulepreload" href="/static/js/chunk-%02d.js">`, i)
		}
		htmlBuf.WriteString(`</head><body><div id="root"></div><script src="/static/js/main.js"></script></body></html>`)
		indexHTML := []byte(htmlBuf.String())

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(indexHTML)
			case r.URL.Path == "/favicon.ico":
				iconServed.Add(1)
				w.Header().Set("Content-Type", "image/x-icon")
				_, _ = w.Write([]byte{0, 0, 1, 0})
			case r.URL.Path == "/styles/root-styles.css" || r.URL.Path == "/static/css/main.css":
				cssServed.Add(1)
				w.Header().Set("Content-Type", "text/css")
				fmt.Fprint(w, `body{margin:0;background:#123456;color:#fff}#root{padding:40px;font:24px sans-serif}`)
			case strings.HasPrefix(r.URL.Path, "/static/js/chunk-"):
				jsServed.Add(1)
				w.Header().Set("Content-Type", "application/javascript")
				fmt.Fprintf(w, "%s\nwindow.__chunks=(window.__chunks||0)+1;", bigPad)
			case r.URL.Path == "/static/js/main.js":
				jsServed.Add(1)
				w.Header().Set("Content-Type", "application/javascript")
				fmt.Fprint(w, `Promise.all([fetch('/api/session').then(r=>r.json()),fetch('/static/logo.svg').then(r=>r.text())]).then(([api])=>{window.SPAComplete=api.ok?'ready':'no';document.getElementById('root').innerHTML='<div style="background:#1c7ed6;padding:32px;color:#fff"><h1>'+api.title+'</h1><img src="/static/logo.svg" width="48" height="48"></div>';});`)
			case r.URL.Path == "/api/session":
				apiServed.Add(1)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true,"title":"SPA Dashboard Hydrated"}`)
			case r.URL.Path == "/static/logo.svg":
				svgServed.Add(1)
				w.Header().Set("Content-Type", "image/svg+xml")
				fmt.Fprint(w, `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48"><rect width="48" height="48" fill="#40c057"/></svg>`)
			default:
				w.WriteHeader(404)
			}
		}))
		defer srv.Close()

		ep, evicted := startLocalFetchBridge(t, srv.URL, 2, 15*time.Millisecond)
		cff := []byte(`{"apps":{"SPAHydrated":{"js":{"SPAComplete":"^ready$"}}}}`)
		seed := &webevidence.Response{
			URL: srv.URL + "/", Completeness: "full", StatusCode: 200,
			Headers: http.Header{"Content-Type": {"text/html; charset=utf-8"}},
			Body:    indexHTML, DecodedBytes: len(indexHTML), BodySHA256: webevidence.SHA256(indexHTML),
		}
		input := webevidence.BrowserRequest{
			ProbeRequest: webevidence.ProbeRequest{
				ID: "spa-24-concurrent", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile,
				URL: srv.URL + "/", ConnectIP: "127.0.0.1", MaxRequests: 96, EntryTimeoutMillis: 15000,
				FetchEndpoint: ep, Identity: webevidence.ExecutionIdentity{TaskID: "t1", AttemptNo: 1, EntryID: "e1"},
				CFF: cff, CFFSHA256: webevidence.SHA256(cff),
				WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			},
			Seed: seed,
		}
		res, err := probeBrowser(context.Background(), input)
		if err != nil || !res.Complete {
			t.Fatalf("SPA failed: err=%v complete=%v stop=%s errMsg=%s blocked=%d", err, res.Complete, res.StopReason, res.Error, res.BlockedCount)
		}
		if evicted.Load() != 0 {
			t.Fatalf("unexpected fetch_sequence_evicted: %d", evicted.Load())
		}
		if res.Screenshot == nil || res.Screenshot.State != "complete" || len(res.Screenshot.PNG) == 0 || browserScreenshotNearWhite(res.Screenshot) {
			t.Fatalf("expected non-blank complete WebP screenshot, got %+v", res.Screenshot)
		}
		if res.JSDOM == nil || res.JSDOM.State != "complete" || len(res.Matches) != 1 {
			t.Fatalf("expected JSDOM complete with match, got jsdom=%+v matches=%d", res.JSDOM, len(res.Matches))
		}
		if jsServed.Load() != 19 || cssServed.Load() != 2 || apiServed.Load() != 1 || svgServed.Load() < 1 || iconServed.Load() < 1 {
			t.Fatalf("missing subresources: js=%d css=%d api=%d svg=%d icon=%d", jsServed.Load(), cssServed.Load(), apiServed.Load(), svgServed.Load(), iconServed.Load())
		}
	})

	t.Run("slow_queued_chunks_and_pushState_route_change", func(t *testing.T) {
		var htmlBuf strings.Builder
		htmlBuf.WriteString(`<!doctype html><html><head><link rel="icon" href="data:,">`)
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&htmlBuf, `<script defer src="/chunks/chunk-%02d.js"></script>`, i)
		}
		htmlBuf.WriteString(`</head><body style="margin:0;background:#fff"><div id="root"></div></body></html>`)
		indexHTML := []byte(htmlBuf.String())

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/next/":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(indexHTML)
			case strings.HasPrefix(r.URL.Path, "/chunks/chunk-"):
				w.Header().Set("Content-Type", "application/javascript")
				if r.URL.Path == "/chunks/chunk-09.js" {
					// Simulate SPA hydrating + navigating via history.pushState right as screenshot runs.
					fmt.Fprint(w, `setTimeout(()=>{history.pushState({}, '', '/next/#/login');document.body.style.background='#1864ab';document.getElementById('root').innerHTML='<div style="padding:40px;color:#fff"><h1>Nacos Login</h1></div>';window.RouteReady='yes';},300);`)
				} else {
					fmt.Fprint(w, `window.__loaded=(window.__loaded||0)+1;`)
				}
			default:
				w.WriteHeader(404)
			}
		}))
		defer srv.Close()

		// conc=1 with 200ms per chunk = 2.0s total across 10 queued chunks.
		ep, evicted := startLocalFetchBridge(t, srv.URL, 1, 200*time.Millisecond)
		cff := []byte(`{"apps":{"RouteFixture":{"js":{"RouteReady":"^yes$"}}}}`)
		seed := &webevidence.Response{
			URL: srv.URL + "/next/", Completeness: "full", StatusCode: 200,
			Headers: http.Header{"Content-Type": {"text/html; charset=utf-8"}},
			Body:    indexHTML, DecodedBytes: len(indexHTML), BodySHA256: webevidence.SHA256(indexHTML),
		}
		input := webevidence.BrowserRequest{
			ProbeRequest: webevidence.ProbeRequest{
				ID: "spa-slow-chunks-pushstate", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile,
				URL: srv.URL + "/next/", ConnectIP: "127.0.0.1", MaxRequests: 32, EntryTimeoutMillis: 15000,
				FetchEndpoint: ep, Identity: webevidence.ExecutionIdentity{TaskID: "t2", AttemptNo: 1, EntryID: "e2"},
				CFF: cff, CFFSHA256: webevidence.SHA256(cff),
				WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			},
			Seed: seed,
		}
		res, err := probeBrowser(context.Background(), input)
		if err != nil || !res.Complete {
			t.Fatalf("slow chunk pushState SPA failed: err=%v complete=%v stop=%s errMsg=%s", err, res.Complete, res.StopReason, res.Error)
		}
		if evicted.Load() != 0 {
			t.Fatalf("unexpected fetch_sequence_evicted: %d", evicted.Load())
		}
		if res.Screenshot == nil || res.Screenshot.State != "complete" || res.Screenshot.StopReason == "screenshot-document-changed" || len(res.Screenshot.PNG) == 0 || browserScreenshotNearWhite(res.Screenshot) {
			t.Fatalf("screenshot dropped or blank after pushState: %+v", res.Screenshot)
		}
		if !strings.HasSuffix(res.FinalURL, "/next/#/login") {
			t.Fatalf("FinalURL=%q, want suffix /next/#/login", res.FinalURL)
		}
		if res.JSDOM == nil || res.JSDOM.State != "complete" || len(res.Matches) != 1 {
			t.Fatalf("JSDOM did not observe settled pushState route: jsdom=%+v matches=%d", res.JSDOM, len(res.Matches))
		}
	})

	t.Run("deterministic_pushState_mid_screenshot_recapture", func(t *testing.T) {
		var html = []byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:#1c7ed6;color:#fff"><div id="root"><h1>Initial View</h1></div></body></html>`)
		seed := &webevidence.Response{
			URL: "http://127.0.0.1:18999/next/", Completeness: "full", StatusCode: 200,
			Headers: http.Header{"Content-Type": {"text/html; charset=utf-8"}},
			Body:    html, DecodedBytes: len(html), BodySHA256: webevidence.SHA256(html),
		}
		var calls atomic.Int32
		observeScreenshot = func(page *rod.Page, _ time.Duration) {
			if calls.Add(1) == 1 {
				_, _ = page.Eval(`() => {
 history.pushState({}, '', '/next/#/settled');
 document.body.style.background = '#2b8a3e';
 document.getElementById('root').innerHTML = '<h1>Settled View</h1>';
 window.SettledFlag = 'ok';
}`)
			}
		}
		defer func() { observeScreenshot = nil }()

		cff := []byte(`{"apps":{"SettledApp":{"js":{"SettledFlag":"^ok$"}}}}`)
		input := webevidence.BrowserRequest{
			ProbeRequest: webevidence.ProbeRequest{
				ID: "deterministic-pushstate", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile,
				URL: seed.URL, ConnectIP: "127.0.0.1", MaxRequests: 4, EntryTimeoutMillis: 8000,
				CFF: cff, CFFSHA256: webevidence.SHA256(cff),
				WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			},
			Seed: seed,
		}
		res, err := probeBrowser(context.Background(), input)
		if err != nil || !res.Complete {
			t.Fatalf("deterministic pushState recapture failed: err=%v res=%+v", err, res)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 screenshot captures (initial + recapture), got %d", calls.Load())
		}
		if res.Screenshot == nil || res.Screenshot.State != "complete" || res.Screenshot.StopReason == "screenshot-document-changed" || len(res.Screenshot.PNG) == 0 || browserScreenshotNearWhite(res.Screenshot) {
			t.Fatalf("expected complete WebP recapture, got %+v", res.Screenshot)
		}
		if !strings.HasSuffix(res.FinalURL, "/next/#/settled") {
			t.Fatalf("FinalURL=%q, want /next/#/settled", res.FinalURL)
		}
		if res.JSDOM == nil || res.JSDOM.State != "complete" || len(res.Matches) != 1 {
			t.Fatalf("JSDOM did not re-sample settled route: jsdom=%+v matches=%d", res.JSDOM, len(res.Matches))
		}
	})
}
