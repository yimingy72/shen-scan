package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"golang.org/x/net/html"
	"scanplatform/internal/webevidence"
)

func TestBrowserWAFInertMarkup(t *testing.T) {
	base, _ := url.Parse("https://fixture.test/")
	body := []byte(`<body onload="solve()"><meta http-equiv="refresh" content="0;url=/solve"><svg onload="solve()"><script>solve()</script></svg><script src="https://challenges.cloudflare.com/a.js">'</template><script>solve()</script>'</script><iframe srcdoc="&lt;script&gt;solve()&lt;/script&gt;"></iframe></body>`)
	inert, denied, err := browserStaticWAFBody(body, base)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := html.Parse(bytes.NewReader(inert))
	if err != nil {
		t.Fatal(err)
	}
	var inspect func(*html.Node)
	inspect = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "script" || n.Data == "iframe" {
				t.Fatalf("executable element survived: %s", n.Data)
			}
			for _, a := range n.Attr {
				if strings.HasPrefix(a.Key, "on") || a.Key == "srcdoc" || a.Key == "http-equiv" && a.Val == "refresh" {
					t.Fatalf("executable attribute survived: %+v", a)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			inspect(c)
		}
	}
	inspect(doc)
	if len(denied) != 1 || denied[0].Reason != "outside_fixed_origin" || denied[0].Source != "static-declaration" {
		t.Fatalf("external script suppression lost: %+v", denied)
	}
}

func TestBrowserWAFNonHTMLKeepsBlockReason(t *testing.T) {
	closeBrowserRuntime()
	body := []byte(`{"error":"blocked"}`)
	seed := webevidence.Response{URL: "https://fixture.test/", StatusCode: 403, Headers: http.Header{"Content-Type": {"application/json"}, "Cf-Mitigated": {"challenge"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body), Completeness: "full"}
	input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "waf-json", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: seed.URL, ConnectIP: "127.0.0.1", MaxRequests: 4, WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}}, Seed: &seed}
	result, err := probeBrowser(context.Background(), input)
	if err != nil || result.WAF == nil || result.StopReason != "waf-blocked" || result.Screenshot == nil || result.Screenshot.StopReason != "non-html-content-type" || len(result.Screenshot.PNG) != 0 || controlledBrowser.engine != nil {
		t.Fatalf("non-HTML WAF lost block reason or launched renderer: error=%v result=%+v", err, result)
	}
}

func TestBrowserWAFStaticEvidenceNoChallengeExecution(t *testing.T) {
	browserTestEngines(t, func(t *testing.T, engine string) {
		var hits, permits, escaped, solve atomic.Int32
		outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { escaped.Add(1) }))
		defer outside.Close()
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path != "/" {
				solve.Add(1)
				t.Errorf("challenge endpoint must not be requested: %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(403)
			fmt.Fprintf(w, `<!doctype html><html><head><title>Just a moment...</title><link rel="icon" href="data:,"></head><body onload="window.WAFSolved=2;fetch('/solve')" style="margin:0;background:rgb(20,100,180)"><h1 id="block">Verify you are human</h1><script>window.WAFSolved=1;fetch('/solve');</script><script src="/challenge.js"></script><script src="%s/challenge.js"></script><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><iframe srcdoc="&lt;script&gt;parent.WAFSolved=3&lt;/script&gt;"></iframe></body></html>`, outside.URL)
		}))
		defer target.Close()
		admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			permits.Add(1)
			fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
		}))
		defer admission.Close()
		previous := observeScreenshot
		defer func() { observeScreenshot = previous }()
		observeScreenshot = func(page *rod.Page, _ time.Duration) {
			value, err := page.Eval(`() => typeof window.WAFSolved`)
			if err != nil || value.Value.Str() != "undefined" {
				t.Errorf("challenge inline script executed: %v %v", value, err)
			}
		}
		input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "waf-evidence", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: target.URL + "/", ConnectIP: "127.0.0.1", MaxRequests: 8, AdmissionURL: admission.URL, AdmissionToken: "owned-waf-fixture", WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true}, CFF: []byte(`{"apps":{"MustNotMatchChallenge":{"js":{"WAFSolved":"1"}}}}`)}}
		result, err := probeBrowser(context.Background(), input)
		if err != nil || result.WAF == nil || !result.WAF.Blocked || !result.WAF.Challenge || result.WAF.Vendor != "Cloudflare" || result.StopReason != "waf-blocked" || result.Complete || len(result.Matches) != 0 {
			t.Fatalf("invalid WAF evidence: error=%v result=%+v", err, result)
		}
		if result.WAF.DOMSource != "static-inert-dom" || !strings.Contains(result.WAF.DOM, "Verify you are human") || !bytes.Contains(result.WAF.ResponseHTML, []byte("<script>")) || strings.Contains(result.WAF.DOM, "<script>") || result.WAF.DOMSHA256 == "" {
			t.Fatalf("original block DOM not retained: %+v", result.WAF)
		}
		if hits.Load() != 1 || permits.Load() != 1 || result.Requests != 1 || escaped.Load() != 0 || solve.Load() != 0 {
			t.Fatalf("challenge/egress requested: HTTP=%d permits=%d escaped=%d solve=%d", hits.Load(), permits.Load(), escaped.Load(), solve.Load())
		}
		outsideBlocked := false
		for _, blocked := range result.Blocked {
			outsideBlocked = outsideBlocked || blocked.Reason == "outside_fixed_origin" && blocked.Source == "static-declaration" && strings.Contains(blocked.URL, "challenges.cloudflare.com")
		}
		if !outsideBlocked {
			t.Fatalf("third-party challenge did not retain fixed-origin denial: %+v", result.Blocked)
		}
		assertBrowserWebPOnDisk(t, result.Screenshot)
		t.Logf("engine=%s WAF=%s challenge=%v stop=%s HTTP=%d permits=%d external_hits=%d solve_hits=%d WebP=%d", engine, result.WAF.Vendor, result.WAF.Challenge, result.StopReason, hits.Load(), permits.Load(), escaped.Load(), solve.Load(), len(result.Screenshot.PNG))
	})
}
