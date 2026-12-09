package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	wapp "github.com/projectdiscovery/wappalyzergo"
	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func TestSameBrowserRequestURLCanonicalPorts(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"http://192.0.2.10:80/", "http://192.0.2.10/", true},
		{"http://192.0.2.10:80", "http://192.0.2.10/", true},
		{"https://192.0.2.10:443/aqpt/", "https://192.0.2.10/aqpt/", true},
		{"http://EXAMPLE.TEST:80/aqpt/?k=1#frag", "http://example.test/aqpt/?k=1", true},
		{"http://[::1]:80/", "http://[::1]/", true},
		{"http://192.0.2.10:80/", "http://192.0.2.10:8080/", false},
		{"http://192.0.2.10/", "https://192.0.2.10/", false},
		{"http://192.0.2.10/a", "http://192.0.2.10/b", false},
	} {
		if got := sameBrowserRequestURL(tc.a, tc.b); got != tc.want {
			t.Fatalf("sameBrowserRequestURL(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestChromeDefaultPortSeedAndFramesetSubframeIsolation(t *testing.T) {
	requireLocalChrome(t)
	body := []byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(25,90,160);color:#fff"><h1>AQPT Portal</h1></body></html>`)
	input := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "seed-default-port",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                "http://192.0.2.20:80/aqpt/",
			ConnectIP:          "192.0.2.20",
			MaxRequests:        16,
			EntryTimeoutMillis: 8000,
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: false, Screenshot: true},
		},
		Seed: &webevidence.Response{
			URL:          "http://192.0.2.20/aqpt/",
			StatusCode:   http.StatusOK,
			Headers:      http.Header{"Content-Type": {"text/html; charset=utf-8"}},
			Body:         body,
			DecodedBytes: len(body),
			BodySHA256:   webevidence.SHA256(body),
			Completeness: "full",
		},
	}
	res, err := probeBrowser(context.Background(), input)
	if err != nil || !res.Complete || res.Screenshot == nil || res.Screenshot.State != "complete" || res.Requests != 0 {
		t.Fatalf("canonical default-port seed failed: err=%v res=%+v", err, res)
	}

	// Same-origin iframe/frameset blocked by sandbox policy must not break navigation or fail main screenshot.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/aqpt/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(30,110,70);color:#fff"><h1>Portal</h1><iframe src="/aqpt/inner"></iframe></body></html>`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<p>inner</p>`)
	}))
	defer srv.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer allow.Close()
	frameReq := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "iframe-main-complete",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                srv.URL + "/aqpt/",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        16,
			AdmissionURL:       allow.URL,
			AdmissionToken:     "frame-token",
			EntryTimeoutMillis: 8000,
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			CFF:                []byte(`{"apps":{"Portal":{"dom":{"h1":{"text":"Portal"}}}}}`),
		},
	}
	frameRes, err := probeBrowser(context.Background(), frameReq)
	if err != nil || frameRes.Screenshot == nil || frameRes.Screenshot.State != "complete" || frameRes.StopReason == "critical-resource-failed" {
		t.Fatalf("sandboxed subframe poisoned main document: err=%v stop=%q shot=%+v", err, frameRes.StopReason, frameRes.Screenshot)
	}
}

func TestChromeSPAHydrationManifestAndUnauthAPI401(t *testing.T) {
	requireLocalChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="manifest" href="/manifest.json"><link rel="icon" href="/favicon.ico"></head><body style="margin:0"><div id="root"></div><script type="module" src="/app.js"></script></body></html>`)
		case "/manifest.json":
			w.Header().Set("Content-Type", "application/manifest+json")
			fmt.Fprint(w, `{"name":"Console SPA"}`)
		case "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch('/api/session').then(()=>{ setTimeout(()=>{ document.body.style.background='rgb(20,50,110)'; document.getElementById('root').innerHTML='<form><h1>Console Login</h1><input type="text"/><button>Sign In</button></form>'; window.SpaLoaded='yes'; }, 900); });`)
		case "/api/session":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer allow.Close()

	req := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "spa-hydration",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                srv.URL + "/",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        16,
			AdmissionURL:       allow.URL,
			AdmissionToken:     "spa-token",
			EntryTimeoutMillis: 10000,
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			CFF:                []byte(`{"apps":{"ConsoleSPA":{"dom":{"form":{"exists":""}}}}}`),
		},
	}
	res, err := probeBrowser(context.Background(), req)
	if err != nil {
		t.Fatalf("SPA hydration failed: %v", err)
	}
	if !res.Complete || res.StopReason != "sample-window-complete" || res.JSDOM == nil || res.JSDOM.State != "complete" {
		t.Fatalf("SPA marked partial unexpectedly: complete=%v stop=%q js=%+v blocked=%+v", res.Complete, res.StopReason, res.JSDOM, res.Blocked)
	}
	if res.Screenshot == nil || res.Screenshot.State != "complete" {
		t.Fatalf("SPA screenshot stayed blank/partial: %+v", res.Screenshot)
	}
	img, err := renderimage.DecodeScreenshot(res.Screenshot)
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(1100, 600).RGBA()
	if !pixelNear(r, 20) || !pixelNear(g, 50) || !pixelNear(b, 110) {
		t.Fatalf("SPA screenshot captured blank shell instead of hydrated UI: rgb=%d,%d,%d", r>>8, g>>8, b>>8)
	}
}

func TestChrome4xxErrorPageWith404FaviconAndImgRemainsComplete(t *testing.T) {
	requireLocalChrome(t)
	for _, status := range []int{http.StatusBadRequest, http.StatusMisdirectedRequest} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(status)
					fmt.Fprintf(w, `<!doctype html><html><head><link rel="icon" href="/favicon.ico"></head><body style="margin:0;background:rgb(230,230,230)"><h1>%d Error</h1><img src="/missing-icon.png"></body></html>`, status)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"valid_for_ms":475}`)
			}))
			defer allow.Close()

			req := webevidence.BrowserRequest{
				ProbeRequest: webevidence.ProbeRequest{
					ID:                 fmt.Sprintf("err-%d", status),
					Protocol:           webevidence.Protocol,
					Profile:            webevidence.BrowserProfile,
					URL:                srv.URL + "/",
					ConnectIP:          "127.0.0.1",
					MaxRequests:        16,
					AdmissionURL:       allow.URL,
					AdmissionToken:     "err-token",
					EntryTimeoutMillis: 8000,
					WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
					CFF:                []byte(`{"apps":{"ErrPage":{"dom":{"h1":{"text":"Error"}}}}}`),
				},
			}
			res, err := probeBrowser(context.Background(), req)
			if err != nil {
				t.Fatalf("probeBrowser failed: %v", err)
			}
			if !res.Complete || res.StopReason != "sample-window-complete" || res.JSDOM == nil || res.JSDOM.State != "complete" || res.Screenshot == nil || res.Screenshot.State != "complete" {
				t.Fatalf("4xx page with 404 favicon/img downgraded: complete=%v stop=%q js=%+v shot=%+v blocked=%+v", res.Complete, res.StopReason, res.JSDOM, res.Screenshot, res.Blocked)
			}
		})
	}
}

func TestChromeWholeCFFNoFalseRulesPartialOnRichDOMAndLongValues(t *testing.T) {
	requireLocalChrome(t)
	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><link rel="icon" href="data:,">`)
	for i := 0; i < 45; i++ {
		fmt.Fprintf(&b, `<script>window.n%d=%d;</script>`, i, i)
	}
	b.WriteString(`<script>Object.defineProperty(window,'ThrowingProp',{get(){throw new Error('getter denied');}});window.jQuery={fn:{jquery:'3.7.1'}};</script>`)
	b.WriteString(`</head><body style="margin:0;background:rgb(45,85,125);color:#fff">`)
	fmt.Fprintf(&b, `<img src="data:image/png;base64,%s">`, strings.Repeat("AAAA", 600))
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&b, `<div class="item"><a href="/p/%d">Link %d</a></div>`, i, i)
	}
	b.WriteString(`</body></html>`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer allow.Close()

	req := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "rich-dom-whole-cff",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                srv.URL + "/",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        16,
			AdmissionURL:       allow.URL,
			AdmissionToken:     "rich-token",
			EntryTimeoutMillis: 15000,
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
			CFF:                []byte(wapp.GetFingerprints()),
		},
	}
	res, err := probeBrowser(context.Background(), req)
	if err != nil {
		t.Fatalf("rich DOM whole CFF failed: %v", err)
	}
	if !res.Complete || res.StopReason != "sample-window-complete" || res.JSDOM == nil || res.JSDOM.State != "complete" || res.IncompleteRules != 0 {
		t.Fatalf("rich DOM caused false browser-rules-partial: complete=%v stop=%q incomplete=%d js=%+v", res.Complete, res.StopReason, res.IncompleteRules, res.JSDOM)
	}
	if res.Screenshot == nil || res.Screenshot.State != "complete" {
		t.Fatalf("screenshot incomplete: %+v", res.Screenshot)
	}
}

func TestChromeCompletedPageNotCanceledBySlowBackgroundDrainOrZeroBudgetSeed(t *testing.T) {
	requireLocalChrome(t)
	var slowEntered atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(10,130,60);color:#fff"><h1>Welcome to nginx!</h1><script>setTimeout(()=>{fetch('/slow-bg').catch(()=>{})},10)</script></body></html>`)
		case "/slow-bg":
			slowEntered.Store(true)
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer allow.Close()

	req := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "slow-drain-not-canceled",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                srv.URL + "/",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        16,
			AdmissionURL:       allow.URL,
			AdmissionToken:     "drain-token",
			EntryTimeoutMillis: 2500,
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: false, Screenshot: true},
		},
	}
	res, err := probeBrowser(context.Background(), req)
	if err != nil || !res.Complete || res.StopReason == "browser-canceled" || res.Screenshot == nil || res.Screenshot.State != "complete" {
		t.Fatalf("completed page downgraded by drain cancel: err=%v stop=%q shot=%+v", err, res.StopReason, res.Screenshot)
	}
	_ = slowEntered.Load()

	// Seed-only render with MaxRequests == 0 still renders and captures screenshot.
	nginxBody := []byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(15,120,45);color:#fff"><h1>Welcome to nginx!</h1></body></html>`)
	seedReq := webevidence.BrowserRequest{
		ProbeRequest: webevidence.ProbeRequest{
			ID:                 "zero-budget-seed",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                "http://192.0.2.111:443/",
			ConnectIP:          "192.0.2.111",
			MaxRequests:        0,
			EntryTimeoutMillis: 5000,
			WebScanOptions:     &webevidence.WebScanOptions{JSDOM: false, Screenshot: true},
		},
		Seed: &webevidence.Response{
			URL:          "http://192.0.2.111:443/",
			StatusCode:   http.StatusOK,
			Headers:      http.Header{"Content-Type": {"text/html"}},
			Body:         nginxBody,
			DecodedBytes: len(nginxBody),
			BodySHA256:   webevidence.SHA256(nginxBody),
			Completeness: "full",
		},
	}
	seedRes, err := probeBrowser(context.Background(), seedReq)
	if err != nil || !seedRes.Complete || seedRes.Screenshot == nil || seedRes.Screenshot.State != "complete" || seedRes.Requests != 0 {
		t.Fatalf("zero-budget seed render failed: err=%v res=%+v", err, seedRes)
	}
}

func TestChromeTextJSONXMLAndMissingContentTypeScreenshots(t *testing.T) {
	requireLocalChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer allow.Close()
	for _, tc := range []struct {
		name, media, body string
		status            int
		wantSkip          string
	}{
		{"text-plain", "text/plain; charset=utf-8", "hello plain text service", 200, ""},
		{"application-json", "application/json", `{"service":"api","status":"ok"}`, 200, ""},
		{"minio-xml-403", "application/xml", `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>`, 403, ""},
		{"missing-ct-html", "", `<!doctype html><html><body style="margin:0;background:rgb(30,90,150);color:#fff"><h1>Missing CT</h1></body></html>`, 200, ""},
		{"binary-octet-stream", "application/octet-stream", string([]byte{0x00, 0x01, 0x02, 0x03}), 200, "non-html-content-type"},
		{"empty-204", "", "", 204, "empty-response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if tc.media != "" {
				headers.Set("Content-Type", tc.media)
			}
			body := []byte(tc.body)
			req := webevidence.BrowserRequest{
				ProbeRequest: webevidence.ProbeRequest{
					ID:                 "ct-" + tc.name,
					Protocol:           webevidence.Protocol,
					Profile:            webevidence.BrowserProfile,
					URL:                srv.URL + "/",
					ConnectIP:          "127.0.0.1",
					MaxRequests:        4,
					AdmissionURL:       allow.URL,
					AdmissionToken:     "ct-token",
					EntryTimeoutMillis: 8000,
					WebScanOptions:     &webevidence.WebScanOptions{JSDOM: false, Screenshot: true},
				},
				Seed: &webevidence.Response{
					URL:          srv.URL + "/",
					StatusCode:   tc.status,
					Headers:      headers,
					Body:         body,
					DecodedBytes: len(body),
					BodySHA256:   webevidence.SHA256(body),
					Completeness: "full",
				},
			}
			res, err := probeBrowser(context.Background(), req)
			if err != nil {
				t.Fatalf("probeBrowser failed: %v", err)
			}
			if tc.wantSkip != "" {
				if res.StopReason != tc.wantSkip || res.Screenshot == nil || res.Screenshot.State != "not_applicable" || len(res.Screenshot.PNG) != 0 {
					t.Fatalf("expected skip %q, got stop=%q shot=%+v", tc.wantSkip, res.StopReason, res.Screenshot)
				}
				return
			}
			if !res.Complete || res.Screenshot == nil || res.Screenshot.State != "complete" || len(res.Screenshot.PNG) == 0 {
				t.Fatalf("readable non-HTML/text response did not render: complete=%v stop=%q shot=%+v", res.Complete, res.StopReason, res.Screenshot)
			}
			if bytes.HasPrefix(res.Screenshot.PNG, []byte("RIFF")) == false {
				t.Fatalf("expected valid WebP screenshot")
			}
		})
	}
}

func TestZeroBudgetInvalidSeedFailsClosedWithoutWireRequests(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `<html><body>must not be fetched without admission</body></html>`)
	}))
	defer srv.Close()

	body := []byte(`<html><body>invalid seed</body></html>`)
	for _, tc := range []struct {
		name string
		seed webevidence.Response
	}{
		{
			name: "hash-mismatch",
			seed: webevidence.Response{
				URL:          srv.URL + "/",
				StatusCode:   http.StatusOK,
				Headers:      http.Header{"Content-Type": {"text/html"}},
				Body:         body,
				DecodedBytes: len(body),
				BodySHA256:   strings.Repeat("0", 64),
				Completeness: "full",
			},
		},
		{
			name: "partial-completeness",
			seed: webevidence.Response{
				URL:          srv.URL + "/",
				StatusCode:   http.StatusOK,
				Headers:      http.Header{"Content-Type": {"text/html"}},
				Body:         body,
				DecodedBytes: len(body),
				BodySHA256:   webevidence.SHA256(body),
				Completeness: "partial",
			},
		},
		{
			name: "url-mismatch",
			seed: webevidence.Response{
				URL:          srv.URL + "/other",
				StatusCode:   http.StatusOK,
				Headers:      http.Header{"Content-Type": {"text/html"}},
				Body:         body,
				DecodedBytes: len(body),
				BodySHA256:   webevidence.SHA256(body),
				Completeness: "full",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := webevidence.BrowserRequest{
				ProbeRequest: webevidence.ProbeRequest{
					ID:                 "zero-invalid-" + tc.name,
					Protocol:           webevidence.Protocol,
					Profile:            webevidence.BrowserProfile,
					URL:                srv.URL + "/",
					ConnectIP:          "127.0.0.1",
					MaxRequests:        0,
					EntryTimeoutMillis: 5000,
					WebScanOptions:     &webevidence.WebScanOptions{JSDOM: false, Screenshot: true},
				},
				Seed: &tc.seed,
			}
			res, err := probeBrowser(context.Background(), req)
			if err == nil || !strings.Contains(err.Error(), "budget exhausted") || res.Requests != 0 || len(res.Attempts) != 0 {
				t.Fatalf("probeBrowser did not fail closed on zero budget + invalid seed: err=%v res=%+v", err, res)
			}
			out, runErr := runBrowser(context.Background(), browserRunInput{Request: req.ProbeRequest, Seed: tc.seed, Screenshot: true})
			if runErr == nil || !strings.Contains(runErr.Error(), "budget exhausted") || len(out.Attempts) != 0 || out.ActualSent != 0 {
				t.Fatalf("runBrowser did not fail closed on zero budget + invalid seed: err=%v out=%+v", runErr, out)
			}
		})
	}
	if targetHits.Load() != 0 {
		t.Fatalf("zero budget + invalid seed sent %d un-admitted wire requests", targetHits.Load())
	}
}

func TestChromePublicIPPort80NoHttpsUpgradeAndLargeGzipBrotliESModuleSPA(t *testing.T) {
	bin, err := exec.LookPath("google-chrome")
	if err != nil {
		t.Skip("google-chrome unavailable")
	}

	// 1. Verify production disable-features prevents Chrome from speculatively upgrading
	// http://8.8.8.8:80/ (public IP default port 80) to https://8.8.8.8/.
	t.Run("public-ip-port80-stays-http", func(t *testing.T) {
		closeBrowserRuntime()
		defer closeBrowserRuntime()

		denyListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer denyListener.Close()
		denySrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "denied", http.StatusForbidden)
		})}
		go func() { _ = denySrv.Serve(denyListener) }()
		defer denySrv.Close()

		profile := t.TempDir()
		l := launcher.New().Bin(bin).UserDataDir(profile).Headless(true).NoSandbox(true).
			Proxy("http://"+denyListener.Addr().String()).Set("proxy-bypass-list", "<-loopback>").
			Set("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1").Set("disable-quic").Set("dns-prefetch-disable").
			Set("force-webrtc-ip-handling-policy", "disable_non_proxied_udp").
			Set("disable-features", "WebTransport,MediaRouter,OptimizationHints,AutofillServerCommunication,CertificateTransparencyComponentUpdater,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites,HttpsFirstModeV2ForTypicallySecureUsers").
			Set("disable-background-networking").Set("disable-component-update").Set("disable-extensions").Set("disable-sync").Set("no-pings").
			Set("block-new-web-contents").Set("js-flags", "--max-old-space-size=128").
			Delete("disable-popup-blocking").Delete("disable-site-isolation-trials").Delete("disable-ipc-flooding-protection")
		l = browserMemoryFlags(l)
		u, err := l.Launch()
		if err != nil {
			t.Fatal(err)
		}
		client, err := connectBrowserCDP(context.Background(), u)
		if err != nil {
			l.Kill()
			l.Cleanup()
			t.Fatal(err)
		}
		engine := rod.New().Client(client).NoDefaultDevice()
		if err := engine.Connect(); err != nil {
			l.Kill()
			l.Cleanup()
			t.Fatal(err)
		}
		controlledBrowser.engine, controlledBrowser.launcher, controlledBrowser.profile, controlledBrowser.backend = engine, l, profile, "chrome"
		version, _ := (proto.BrowserGetVersion{}).Call(engine)
		if version != nil {
			controlledBrowser.version = version.Product
		}

		// Localhost loopback FetchEndpoint serves /assets/main-BQ2Fa-RE.js without touching 8.8.8.8.
		fetchHits := atomic.Int32{}
		fetchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req webevidence.FetchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			if !strings.HasPrefix(req.URL, "http://8.8.8.8/") {
				t.Errorf("unexpected scheme upgrade or escape: %s", req.URL)
				_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{StopReason: "fetch_outside_origin"})
				return
			}
			fetchHits.Add(1)
			js := []byte(`document.body.style.background='rgb(25,95,155)';document.getElementById('app').innerHTML='<h1>Port80 SPA Ready</h1><button>Login</button>';window.Port80Ready='yes';`)
			_ = json.NewEncoder(w).Encode(webevidence.FetchResponse{
				ActualSent: true,
				Response: &webevidence.Response{
					URL:          req.URL,
					ConnectIP:    "8.8.8.8",
					Host:         "8.8.8.8:80",
					StatusCode:   http.StatusOK,
					Proto:        "HTTP/1.1",
					Headers:      http.Header{"Content-Type": {"application/javascript"}},
					Body:         js,
					BodySHA256:   webevidence.SHA256(js),
					EncodedBytes: int64(len(js)),
					DecodedBytes: len(js),
					Completeness: "full",
				},
			})
		}))
		defer fetchSrv.Close()

		seedHTML := []byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0"><div id="app"></div><script type="module" crossorigin src="/assets/main-BQ2Fa-RE.js"></script></body></html>`)
		res, err := probeBrowser(context.Background(), webevidence.BrowserRequest{
			ProbeRequest: webevidence.ProbeRequest{
				ID:                 "public-ip-80",
				Protocol:           webevidence.Protocol,
				Profile:            webevidence.BrowserProfile,
				URL:                "http://8.8.8.8:80/",
				ConnectIP:          "8.8.8.8",
				Host:               "8.8.8.8:80",
				MaxRequests:        8,
				EntryTimeoutMillis: 10000,
				FetchEndpoint:      webevidence.FetchEndpoint{URL: fetchSrv.URL + "/fetch", Token: "tok", OwnerEpoch: "epoch"},
				WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
				CFF:                []byte(`{"apps":{"Port80SPA":{"js":{"Port80Ready":"^yes$"}}}}`),
			},
			Seed: &webevidence.Response{
				URL:          "http://8.8.8.8:80/",
				StatusCode:   http.StatusOK,
				Headers:      http.Header{"Content-Type": {"text/html"}},
				Body:         seedHTML,
				DecodedBytes: len(seedHTML),
				BodySHA256:   webevidence.SHA256(seedHTML),
				Completeness: "full",
			},
		})
		if err != nil || !res.Complete || res.StopReason != "sample-window-complete" || res.BlockedCount != 0 || res.Screenshot == nil || res.Screenshot.State != "complete" {
			t.Fatalf("http://8.8.8.8:80/ failed: err=%v complete=%v stop=%q blocked=%+v shot=%+v", err, res.Complete, res.StopReason, res.Blocked, res.Screenshot)
		}
		if fetchHits.Load() != 1 || res.Requests != 1 || len(res.Matches) != 1 {
			t.Fatalf("unexpected accounting/matches: hits=%d reqs=%d matches=%+v", fetchHits.Load(), res.Requests, res.Matches)
		}
	})

	// 2. Verify >2.5 MiB gzip & brotli ES module SPA bundles + CORS preflight OPTIONS + fetch init render non-blank UI.
	for _, enc := range []string{"gzip", "br"} {
		t.Run("large-spa-bundle-"+enc, func(t *testing.T) {
			requireLocalChrome(t)
			var jsBuilder strings.Builder
			for i := 0; i < 65000; i++ {
				jsBuilder.WriteString("/* large-spa-vendor-padding-chunk-0123456789 */\n")
			}
			jsBuilder.WriteString(`
const pre = await fetch('/api/init', {method: 'OPTIONS'});
const cfg = await fetch('/api/init', {headers: {'X-Custom-Init': '1'}}).then(r => r.json());
document.body.style.background = 'rgb(20, 60, 120)';
document.getElementById('app').innerHTML = '<main><h1>' + cfg.title + '</h1><input type="text"/><button>Sign In</button></main>';
window.LargeSpaLoaded = '` + enc + `';
`)
			rawJS := []byte(jsBuilder.String())
			if len(rawJS) <= webevidence.MaxBody {
				t.Fatalf("fixture JS not > 2 MiB: %d", len(rawJS))
			}

			var compressed bytes.Buffer
			if enc == "gzip" {
				gw := gzip.NewWriter(&compressed)
				_, _ = gw.Write(rawJS)
				_ = gw.Close()
			} else {
				bw := brotli.NewWriter(&compressed)
				_, _ = bw.Write(rawJS)
				_ = bw.Close()
			}

			var sawOptions, sawInit atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"><link rel="stylesheet" href="/assets/app.css"></head><body style="margin:0"><div id="app"></div><script type="module" crossorigin src="/assets/index.js"></script></body></html>`)
				case "/assets/app.css":
					w.Header().Set("Content-Type", "text/css")
					fmt.Fprint(w, `main { color: #fff; padding: 32px; font-family: sans-serif; }`)
				case "/assets/index.js":
					w.Header().Set("Content-Type", "application/javascript")
					w.Header().Set("Content-Encoding", enc)
					w.Header().Set("Content-Length", fmt.Sprint(compressed.Len()))
					_, _ = w.Write(compressed.Bytes())
				case "/api/init":
					w.Header().Set("Access-Control-Allow-Origin", "*")
					w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "X-Custom-Init")
					if r.Method == http.MethodOptions {
						sawOptions.Store(true)
						w.WriteHeader(http.StatusNoContent)
						return
					}
					sawInit.Store(true)
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, `{"title":"MinIO Console Fixture"}`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"valid_for_ms":475}`)
			}))
			defer allow.Close()

			res, err := probeBrowser(context.Background(), webevidence.BrowserRequest{
				ProbeRequest: webevidence.ProbeRequest{
					ID:                 "large-spa-" + enc,
					Protocol:           webevidence.Protocol,
					Profile:            webevidence.BrowserProfile,
					URL:                srv.URL + "/",
					ConnectIP:          "127.0.0.1",
					MaxRequests:        16,
					AdmissionURL:       allow.URL,
					AdmissionToken:     "spa-large-token",
					EntryTimeoutMillis: 15000,
					WebScanOptions:     &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
					CFF:                []byte(`{"apps":{"LargeSPA":{"dom":{"h1":{"text":"MinIO Console Fixture"}}}}}`),
				},
			})
			if err != nil {
				t.Fatalf("large SPA probe failed: %v", err)
			}
			if !res.Complete || res.StopReason != "sample-window-complete" || res.JSDOM == nil || res.JSDOM.State != "complete" || res.BlockedCount != 0 {
				t.Fatalf("large SPA %s incomplete: complete=%v stop=%q js=%+v blocked=%+v", enc, res.Complete, res.StopReason, res.JSDOM, res.Blocked)
			}
			if !sawOptions.Load() || !sawInit.Load() {
				t.Fatalf("expected OPTIONS preflight and init API fetch: options=%v init=%v", sawOptions.Load(), sawInit.Load())
			}
			if res.Screenshot == nil || res.Screenshot.State != "complete" {
				t.Fatalf("large SPA %s stayed blank-spa-shell/partial: %+v", enc, res.Screenshot)
			}
			img, err := renderimage.DecodeScreenshot(res.Screenshot)
			if err != nil {
				t.Fatal(err)
			}
			r, g, b, _ := img.At(1100, 600).RGBA()
			if !pixelNear(r, 20) || !pixelNear(g, 60) || !pixelNear(b, 120) {
				t.Fatalf("large SPA %s screenshot captured blank shell: rgb=%d,%d,%d", enc, r>>8, g>>8, b>>8)
			}
		})
	}
}

func TestBrowserTransportRetainedBodyCap(t *testing.T) {
	chunk4M := bytes.Repeat([]byte("a"), 4<<20)
	chunk7M := bytes.Repeat([]byte("b"), 7<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><div id='app'></div></html>"))
		case strings.HasPrefix(r.URL.Path, "/big7.js"):
			_, _ = w.Write(chunk7M)
		default:
			_, _ = w.Write(chunk4M)
		}
	}))
	defer srv.Close()

	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"valid_for_ms":475}`))
	}))
	defer allow.Close()

	target, err := url.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	capture := &browserCapture{
		ctx: context.Background(),
		input: webevidence.ProbeRequest{
			URL:            srv.URL + "/",
			ConnectIP:      "127.0.0.1",
			MaxRequests:    16,
			AdmissionURL:   allow.URL,
			AdmissionToken: "cap-token",
		},
		target:  target,
		host:    target.Host,
		timeout: 5 * time.Second,
	}
	rt := capture.wrap(capture.transport(""))

	paths := []string{"/", "/big7.js", "/chunk1.js", "/chunk2.js", "/chunk3.js", "/chunk4.js"}
	for _, p := range paths {
		reqCtx := capture.ctx
		if p != "/" {
			reqCtx = withBrowserResponseMaxBytes(capture.ctx, webevidence.MaxBrowserResourceBody)
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip(%s) failed: %v", p, err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s) failed: %v", p, err)
		}
		wantLen := len(chunk4M)
		if p == "/" {
			wantLen = len("<html><div id='app'></div></html>")
		} else if p == "/big7.js" {
			wantLen = len(chunk7M)
		}
		if len(got) != wantLen {
			t.Fatalf("%s streamed length=%d want=%d", p, len(got), wantLen)
		}
	}

	var retainedTotal int
	for i, att := range capture.attempts {
		retainedTotal += len(att.Body)
		if att.DecodedBytes == 0 || att.BodySHA256 == "" {
			t.Fatalf("attempt %d missing metadata/sha256: decoded=%d sha=%q", i, att.DecodedBytes, att.BodySHA256)
		}
		if i > 0 && len(att.Body) != 0 {
			t.Fatalf("attempt %d (%s) retained %d bytes in capture.attempts, expected drop for GC", i, att.URL, len(att.Body))
		}
		if i > 0 && att.BodyStorage != "hash_only" {
			t.Fatalf("attempt %d BodyStorage=%q want hash_only", i, att.BodyStorage)
		}
	}
	if retainedTotal > webevidence.MaxBody || capture.retainedBodyBytes > webevidence.MaxBody {
		t.Fatalf("retained body budget exceeded: sum=%d counter=%d limit=%d", retainedTotal, capture.retainedBodyBytes, webevidence.MaxBody)
	}
}

func TestBrowserPrimaryDocumentRedirectRetainsFinalSeedBodyWithinBudget(t *testing.T) {
	requireLocalChrome(t)

	redirectBody := bytes.Repeat([]byte("r"), 1<<20) // 1 MiB 301 body
	htmlPad := strings.Repeat("<!-- pad -->", (1536<<10)/len("<!-- pad -->"))
	finalHTML := []byte("<!doctype html><html><body>" + htmlPad + `<div id="app"></div><script src="/bundle.js"></script></body></html>`)
	if len(finalHTML) < (1536<<10) || len(finalHTML) > webevidence.MaxBody {
		t.Fatalf("unexpected 1.5 MiB HTML length: %d", len(finalHTML))
	}
	bundleJS := append(bytes.Repeat([]byte("/* js */"), (4<<20)/8), []byte("\ndocument.getElementById('app').textContent='Redirect Seed Complete:'+document.documentElement.outerHTML.length;window.RedirectSeedReady=true;\n")...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", "/app")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusMovedPermanently)
			_, _ = w.Write(redirectBody)
		case "/app":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(finalHTML)
		case "/bundle.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write(bundleJS)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer allow.Close()

	output, err := runBrowser(context.Background(), browserRunInput{
		Request: webevidence.ProbeRequest{
			ID:                 "redirect-seed-1m-to-15m",
			Protocol:           webevidence.Protocol,
			Profile:            webevidence.BrowserProfile,
			URL:                srv.URL + "/",
			ConnectIP:          "127.0.0.1",
			MaxRequests:        16,
			AdmissionURL:       allow.URL,
			AdmissionToken:     "redirect-seed-token",
			EntryTimeoutMillis: 15000,
		},
		// No pre-existing valid seed: forces initial recollection + 301->200 resolution in runBrowser.
		Seed:       webevidence.Response{},
		Eval:       `() => ({ready: window.RedirectSeedReady === true, text: document.getElementById('app')?.textContent || '', htmlLen: document.documentElement.outerHTML.length})`,
		Screenshot: true,
	})
	if err != nil {
		t.Fatalf("runBrowser failed after 301->200 redirect: %v", err)
	}
	var evalRes struct {
		Ready   bool   `json:"ready"`
		Text    string `json:"text"`
		HTMLLen int    `json:"htmlLen"`
	}
	if err := json.Unmarshal(output.Observation, &evalRes); err != nil {
		t.Fatalf("decode eval output failed: %v (%s)", err, string(output.Observation))
	}
	if !evalRes.Ready || !strings.HasPrefix(evalRes.Text, "Redirect Seed Complete:") || evalRes.HTMLLen < 1536<<10 {
		t.Fatalf("final 1.5 MiB HTML seed did not render in Chrome: %+v", evalRes)
	}
	if len(output.Attempts) < 3 {
		t.Fatalf("expected >=3 attempts (301, 200 html, bundle.js), got %d", len(output.Attempts))
	}
	if output.Attempts[0].StatusCode != http.StatusMovedPermanently || output.Attempts[0].DecodedBytes != len(redirectBody) {
		t.Fatalf("unexpected 301 attempt metadata: status=%d decoded=%d", output.Attempts[0].StatusCode, output.Attempts[0].DecodedBytes)
	}
	if output.Attempts[0].Body != nil || output.Attempts[0].BodyStorage != "hash_only" {
		t.Fatalf("old 301 attempt body must be released as hash_only: len=%d storage=%q", len(output.Attempts[0].Body), output.Attempts[0].BodyStorage)
	}
	if output.Attempts[1].StatusCode != http.StatusOK || !bytes.Equal(output.Attempts[1].Body, finalHTML) || output.Attempts[1].BodyStorage != "inline" {
		t.Fatalf("final 200 HTML seed lost or truncated: status=%d len=%d want=%d storage=%q", output.Attempts[1].StatusCode, len(output.Attempts[1].Body), len(finalHTML), output.Attempts[1].BodyStorage)
	}
	var foundBundle bool
	for _, att := range output.Attempts[2:] {
		if strings.HasSuffix(att.URL, "/bundle.js") {
			foundBundle = true
			if att.Body != nil || att.BodyStorage != "hash_only" || att.DecodedBytes != len(bundleJS) {
				t.Fatalf("4 MiB subresource must be hash_only with nil Body: len=%d storage=%q decoded=%d", len(att.Body), att.BodyStorage, att.DecodedBytes)
			}
		}
	}
	if !foundBundle {
		t.Fatalf("missing /bundle.js attempt in %+v", output.Attempts)
	}

	var retainedSum int
	for i, att := range output.Attempts {
		retainedSum += len(att.Body)
		if att.Body == nil && att.DecodedBytes > 0 && att.BodyStorage == "full" {
			t.Fatalf("attempt %d marked BodyStorage=full with nil Body and DecodedBytes=%d", i, att.DecodedBytes)
		}
	}
	if retainedSum > webevidence.MaxBody {
		t.Fatalf("cumulative retained attempt body bytes exceeded 2 MiB: %d > %d", retainedSum, webevidence.MaxBody)
	}
}
