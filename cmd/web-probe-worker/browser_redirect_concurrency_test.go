package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wapp "github.com/projectdiscovery/wappalyzergo"
	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func requireLocalChrome(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/usr/bin/google-chrome"); err != nil {
		t.Skip("local /usr/bin/google-chrome unavailable")
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	localScreenshotRuntime(t, "chrome")
}

func TestBrowserCrossOrigin3xxSeedNotApplicable(t *testing.T) {
	closeBrowserRuntime()
	body := []byte("<html>Redirecting...</html>")
	input := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "cross-origin-302-seed",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                "http://192.0.2.10:80/",
			ConnectIP:          "192.0.2.10",
			MaxRequests:        96,
			EntryTimeoutMillis: 10000,
			CFF:                []byte(`{"apps":{"Fixture":{"js":{"Fixture.ready":"^1$"}}}}`),
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
		},
		Seed: &webevidence.Response{
			URL:          "http://192.0.2.10:80/",
			StatusCode:   http.StatusFound,
			Headers:      http.Header{"Location": {"https://login.other-origin.example/auth"}},
			Completeness: "full",
			Body:         body,
			DecodedBytes: len(body),
			BodySHA256:   webevidence.SHA256(body),
		},
	}
	result, err := probeBrowser(context.Background(), input)
	if err != nil {
		t.Fatalf("cross-origin 3xx seed returned error: %v", err)
	}
	if !result.Complete || result.StopReason != "cross-origin-redirect" {
		t.Fatalf("unexpected cross-origin result: complete=%v stop=%q error=%q", result.Complete, result.StopReason, result.Error)
	}
	if result.Screenshot == nil || result.Screenshot.State != "not_applicable" || !strings.Contains(result.Screenshot.StopReason, "https://login.other-origin.example/auth") {
		t.Fatalf("screenshot stage not marked not_applicable with target: %+v", result.Screenshot)
	}
	if result.JSDOM == nil || result.JSDOM.State != "not_applicable" || !strings.Contains(result.JSDOM.StopReason, "https://login.other-origin.example/auth") {
		t.Fatalf("js_dom stage not marked not_applicable with target: %+v", result.JSDOM)
	}
	if controlledBrowser.engine != nil {
		t.Fatal("cross-origin 3xx seed unnecessarily launched Chrome")
	}
}

func TestChromeConcurrencyQueueNoDroppedResources(t *testing.T) {
	requireLocalChrome(t)
	var active, peak, hits, permits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,">`)
			for i := 0; i < 6; i++ {
				fmt.Fprintf(w, `<link rel="stylesheet" href="/css/%d.css">`, i)
			}
			fmt.Fprint(w, `</head><body><div id="marker">Queue fixture</div>`)
			for i := 0; i < 10; i++ {
				fmt.Fprintf(w, `<script src="/js/%d.js"></script>`, i)
			}
			fmt.Fprint(w, `</body></html>`)
			return
		}
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		if strings.HasPrefix(r.URL.Path, "/css/") {
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `body{background:rgb(20,60,120);color:#fff}`)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `window.LoadedScripts=(window.LoadedScripts||0)+1;if(window.LoadedScripts===10){window.QueueDone='ok';}`)
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()

	input := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "queue-concurrency",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                target.URL + "/",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        96,
			AdmissionURL:       admission.URL,
			AdmissionToken:     "queue-token",
			EntryTimeoutMillis: 15000,
			CFF:                []byte(`{"apps":{"QueueApp":{"js":{"QueueDone":"^ok$"}}}}`),
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
		},
	}
	result, err := probeBrowser(context.Background(), input)
	if err != nil {
		t.Fatalf("concurrency queue probe failed: %v", err)
	}
	if !result.Complete || result.BlockedCount != 0 || result.Requests != 17 {
		t.Fatalf("subresources dropped under concurrency: complete=%v blocked=%d (%+v) requests=%d err=%q", result.Complete, result.BlockedCount, result.Blocked, result.Requests, result.Error)
	}
	if peak.Load() > browserMaxConcurrentResources {
		t.Fatalf("concurrency exceeded cap: peak=%d cap=%d", peak.Load(), browserMaxConcurrentResources)
	}
	if len(result.Matches) != 1 || result.Matches[0].Name != "QueueApp" {
		t.Fatalf("not all 10 parallel scripts executed: matches=%+v", result.Matches)
	}
	if result.Screenshot == nil || result.Screenshot.State != "complete" || len(result.Screenshot.PNG) == 0 {
		t.Fatalf("screenshot incomplete: %+v", result.Screenshot)
	}
	img, err := renderimage.DecodeScreenshot(result.Screenshot)
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(640, 360).RGBA()
	if !pixelNear(r, 20) || !pixelNear(g, 60) || !pixelNear(b, 120) {
		t.Fatalf("CSS not rendered (blank screenshot?): rgb=%d,%d,%d", r>>8, g>>8, b>>8)
	}
}

func TestChromeSameOriginRedirectsAndSPARouting(t *testing.T) {
	requireLocalChrome(t)
	var outsideHits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideHits.Add(1)
		fmt.Fprint(w, "must-not-reach")
	}))
	defer outside.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/302":
			http.Redirect(w, r, "/landing", http.StatusFound)
		case r.URL.Path == "/meta":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"><meta http-equiv="refresh" content="0;url=/landing"></head><body>Redirecting...</body></html>`)
		case r.URL.Path == "/js-redirect":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"><script>window.location.href='/landing';</script></head><body>Redirecting...</body></html>`)
		case r.URL.Path == "/landing":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(15,120,45);color:#fff"><h1>Landing Page</h1><script>window.LandedApp='yes';</script></body></html>`)
		case r.URL.Path == "/spa":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0"><div id="app"></div><script src="/spa.js"></script></body></html>`)
		case r.URL.Path == "/spa.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `history.pushState({}, '', '/login'); location.hash = '#/login'; fetch('/spa-config').then(r=>r.json()).then(d=>{ window.LandedApp=d.ok; document.body.style.background='rgb(40,80,180)'; document.getElementById('app').innerHTML='<h1>'+d.title+'</h1>'; });`)
		case r.URL.Path == "/spa-config":
			time.Sleep(120 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":"yes","title":"SPA Login"}`)
		case strings.HasPrefix(r.URL.Path, "/loop/"):
			var step int
			fmt.Sscanf(r.URL.Path, "/loop/%d", &step)
			http.Redirect(w, r, fmt.Sprintf("/loop/%d", step+1), http.StatusFound)
		case r.URL.Path == "/meta-outside":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><html><head><link rel="icon" href="data:,"><meta http-equiv="refresh" content="0;url=%s/escape"></head><body>Escape</body></html>`, outside.URL)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `<html><body>404</body></html>`)
		}
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()

	makeReq := func(path string) webevidence.BrowserRequest {
		return webevidence.BrowserRequest{
			ProbeRequest: webevidence.ProbeRequest{
				ID:                 "redir-" + path,
				Protocol:           webevidence.Protocol,
				Profile:            webevidence.BrowserProfile,
				URL:                target.URL + path,
				ConnectIP:          "127.0.0.1",
				MaxRequests:        96,
				AdmissionURL:       admission.URL,
				AdmissionToken:     "redir-token",
				EntryTimeoutMillis: 15000,
				CFF:                []byte(`{"apps":{"LandedApp":{"js":{"LandedApp":"^yes$"}}}}`),
				WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			},
		}
	}

	for _, tc := range []struct {
		name                string
		path                string
		wantR, wantG, wantB uint8
	}{
		{"302-same-origin", "/302", 15, 120, 45},
		{"meta-refresh-same-origin", "/meta", 15, 120, 45},
		{"js-location-same-origin", "/js-redirect", 15, 120, 45},
		{"spa-pushstate-hash-and-async-paint", "/spa", 40, 80, 180},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := probeBrowser(context.Background(), makeReq(tc.path))
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if !result.Complete || result.BlockedCount != 0 || result.JSDOM == nil || result.JSDOM.State != "complete" {
				t.Fatalf("%s incomplete: complete=%v stop=%q err=%q js=%+v blocked=%+v", tc.name, result.Complete, result.StopReason, result.Error, result.JSDOM, result.Blocked)
			}
			if len(result.Matches) != 1 || result.Matches[0].Name != "LandedApp" {
				t.Fatalf("%s missing JS match: %+v", tc.name, result.Matches)
			}
			if result.Screenshot == nil || result.Screenshot.State != "complete" || len(result.Screenshot.PNG) == 0 {
				t.Fatalf("%s missing screenshot: %+v", tc.name, result.Screenshot)
			}
			img, err := renderimage.DecodeScreenshot(result.Screenshot)
			if err != nil {
				t.Fatal(err)
			}
			r, g, b, _ := img.At(900, 500).RGBA()
			if !pixelNear(r, int(tc.wantR)) || !pixelNear(g, int(tc.wantG)) || !pixelNear(b, int(tc.wantB)) {
				t.Fatalf("%s wrong rendered background pixel: got=%d,%d,%d want=%d,%d,%d", tc.name, r>>8, g>>8, b>>8, tc.wantR, tc.wantG, tc.wantB)
			}
		})
	}

	t.Run("redirect-hop-limit", func(t *testing.T) {
		result, _ := probeBrowser(context.Background(), makeReq("/loop/0"))
		if result.Complete || result.BlockedCount == 0 {
			t.Fatalf("infinite same-origin loop was not bounded: complete=%v blocked=%+v requests=%d", result.Complete, result.Blocked, result.Requests)
		}
		foundLimit := false
		for _, b := range result.Blocked {
			if b.Reason == "document_redirect_limit" {
				foundLimit = true
			}
		}
		if !foundLimit {
			t.Fatalf("expected document_redirect_limit, got blocked=%+v", result.Blocked)
		}
	})

	t.Run("cross-origin-meta-refresh-blocked", func(t *testing.T) {
		result, _ := probeBrowser(context.Background(), makeReq("/meta-outside"))
		if outsideHits.Load() != 0 {
			t.Fatalf("cross-origin meta refresh escaped boundary: hits=%d", outsideHits.Load())
		}
		if result.Complete || result.BlockedCount == 0 {
			t.Fatalf("cross-origin meta refresh not blocked: complete=%v blocked=%+v", result.Complete, result.Blocked)
		}
	})
}

func TestChromeWholeCFFNoFalsePartialOnNormal404(t *testing.T) {
	requireLocalChrome(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`)
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
	}))
	defer admission.Close()

	input := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "whole-cff-404",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                target.URL + "/missing",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        96,
			AdmissionURL:       admission.URL,
			AdmissionToken:     "whole-404-token",
			EntryTimeoutMillis: 15000,
			CFF:                []byte(wapp.GetFingerprints()),
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
		},
	}
	result, err := probeBrowser(context.Background(), input)
	if err != nil {
		t.Fatalf("whole CFF 404 probe failed: %v", err)
	}
	if !result.Complete || result.StopReason != "sample-window-complete" || result.JSDOM == nil || result.JSDOM.State != "complete" {
		t.Fatalf("normal 404 misreported partial: complete=%v stop=%q js=%+v err=%q", result.Complete, result.StopReason, result.JSDOM, result.Error)
	}
	if result.TotalRules != 7075 || result.UnsupportedRules != 3 || result.IncompleteRules != 0 || result.EvaluatedRules+result.UnsupportedRules != 7075 {
		t.Fatalf("unexpected whole CFF counters: total=%d evaluated=%d unsupported=%d incomplete=%d", result.TotalRules, result.EvaluatedRules, result.UnsupportedRules, result.IncompleteRules)
	}
	raw, _ := json.Marshal(result)
	if len(raw) == 0 {
		t.Fatal("failed to marshal result")
	}
}
