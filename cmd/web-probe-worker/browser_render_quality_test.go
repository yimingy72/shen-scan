package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
