package webevidence

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestWAFReadOnlyClassification(t *testing.T) {
	for _, tc := range []struct {
		name               string
		status             int
		headers            http.Header
		body, vendor       string
		challenge, blocked bool
	}{
		{"cf-header-challenge", 403, http.Header{"Cf-Mitigated": {"challenge"}}, "<html>Verification</html>", "Cloudflare", true, true},
		{"cf-html-challenge", 503, http.Header{"Server": {"cloudflare"}}, `<title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/test.js"></script>`, "Cloudflare", true, true},
		{"cf-200-challenge", 200, nil, `<title>Just a moment...</title><div class="cf-chl-container"></div>`, "Cloudflare", true, true},
		{"cf-block", 403, http.Header{"Cf-Ray": {"fixture"}}, `<h1>Sorry, you have been blocked</h1>`, "Cloudflare", false, true},
		{"sucuri", 403, http.Header{"X-Sucuri-Id": {"fixture"}}, `<h1>Access denied</h1>`, "Sucuri", false, true},
		{"aws-waf", 403, http.Header{"X-Amzn-Waf-Action": {"captcha"}}, `<html>Blocked</html>`, "AWS WAF", false, true},
		{"generic-waf", 403, nil, `<h1>Web application firewall: request blocked</h1>`, "", false, true},
		{"cdn-normal", 200, http.Header{"Server": {"cloudflare"}}, `<h1>Home</h1>`, "", false, false},
		{"normal-turnstile-widget", 200, nil, `<h1>Login</h1><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>`, "", false, false},
		{"ordinary-forbidden", 403, nil, `<h1>Forbidden</h1>`, "", false, false},
		{"ordinary-access-denied", 403, nil, `<h1>Access denied</h1>`, "", false, false},
		{"ordinary-ratelimit", 429, nil, "Too many requests", "", false, false},
		{"ordinary-unavailable", 503, nil, "Service unavailable", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Response{URL: "https://fixture.test/", StatusCode: tc.status, Headers: tc.headers, Body: []byte(tc.body), DecodedBytes: len(tc.body), BodySHA256: SHA256([]byte(tc.body)), Completeness: "full"}
			w := DetectWAF(r)
			if !tc.blocked {
				if w != nil {
					t.Fatalf("ordinary response classified WAF: %+v", w)
				}
				return
			}
			if w == nil || !w.Blocked || w.Vendor != tc.vendor || w.Challenge != tc.challenge || len(w.Signals) == 0 || w.DOM != tc.body || w.DOMSHA256 != SHA256(r.Body) {
				t.Fatalf("unexpected WAF evidence: %+v", w)
			}
		})
	}
	w := &WAFEvidence{}
	dom := strings.Repeat("x", 128<<10)
	w.SetDOM(dom, "static-rendered-dom")
	if len(w.DOM) != 64<<10 || !w.DOMTruncated || w.DOMSHA256 != SHA256([]byte(dom)) {
		t.Fatal("unbounded WAF DOM or incorrect full DOM digest")
	}
}

func TestWAFHTMLBlockRemainsRenderable(t *testing.T) {
	body := []byte("Access denied")
	r := Response{URL: "https://fixture.test/", StatusCode: 403, Headers: http.Header{"Content-Type": {"text/html"}, "Cf-Mitigated": {"challenge"}}, Body: body, DecodedBytes: len(body), BodySHA256: SHA256(body), Completeness: "full"}
	if reason := RenderSkipReason(r); reason != "" {
		t.Fatal("recognized WAF block page was skipped", reason)
	}
}

func TestWAFRawBytesAndUTF8PreviewBounds(t *testing.T) {
	body := append([]byte{0xff, 0xfe}, []byte(strings.Repeat("拦截", 12000))...)
	w := DetectWAF(Response{URL: "https://fixture.test/", StatusCode: 403, Headers: http.Header{"Cf-Mitigated": {"challenge"}}, Body: body, DecodedBytes: len(body), BodySHA256: SHA256(body), Completeness: "full"})
	raw, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	var saved WAFEvidence
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved.ResponseHTML, body[:64<<10]) || saved.ResponseSHA256 != SHA256(body) || !saved.ResponseTruncated || len(saved.DOM) > 64<<10 || !utf8.ValidString(saved.DOM) {
		t.Fatal("WAF raw bytes changed or UTF-8 preview escaped its bound")
	}
}

func TestWAFResponseBodyIdentity(t *testing.T) {
	body := []byte(`{"error":"blocked","padding":"` + strings.Repeat("x", 160<<10) + `"}`)
	small := []byte(`{"error":"blocked"}`)
	for _, tc := range []struct {
		name, storage, digest string
		body                  []byte
		length                int
		wantStorage           string
		wantPreview           int
		wantDOM               bool
	}{
		{"hash-only-long", "hash_only", SHA256(body), nil, len(body), "hash_only", 0, false},
		{"hash-only-small", "hash_only", SHA256(small), nil, len(small), "hash_only", 0, false},
		{"small-complete", "inline", SHA256(small), small, len(small), "inline", len(small), false},
		{"empty-proven", "hash_only", SHA256(nil), nil, 0, "inline", 0, false},
		{"empty-unproven", "hash_only", "", nil, 0, "unknown", 0, false},
		{"missing-hash", "hash_only", "", nil, len(body), "unknown", 0, false},
		{"invalid-hash", "hash_only", "not-a-digest", nil, len(body), "unknown", 0, false},
		{"prefix-known-digest", "prefix", SHA256(body), body[:128<<10], len(body), "prefix", 64 << 10, false},
		{"prefix-no-digest", "prefix", "", body[:32], len(body), "prefix", 32, false},
		{"unknown-byte-count", "hash_only", SHA256(body), nil, 0, "hash_only", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Response{URL: "https://fixture.test/", StatusCode: 403, Headers: http.Header{"Content-Type": {"application/json"}, "Cf-Mitigated": {"challenge"}}, Body: tc.body, BodyStorage: tc.storage, BodySHA256: tc.digest, DecodedBytes: tc.length, Completeness: "full"}
			w := DetectWAF(r)
			wantDigest := tc.digest
			if tc.name == "invalid-hash" {
				wantDigest = ""
			}
			if w == nil || w.ResponseSHA256 != wantDigest || w.ResponseBodyStorage != tc.wantStorage || len(w.ResponseHTML) != tc.wantPreview {
				t.Fatalf("response identity changed or bytes invented: %+v", w)
			}
			if tc.wantDOM {
				if w.DOMSource != "response-html" || w.DOMSHA256 != tc.digest || w.DOM != string(tc.body) {
					t.Fatal("full observed body lost", w)
				}
			} else if w.DOM != "" || w.DOMSHA256 != "" || w.DOMSource != "" || w.DOMTruncated {
				t.Fatal("unobserved DOM or prefix claimed as full body", w)
			}
			if tc.wantStorage == "prefix" && !w.ResponseTruncated {
				t.Fatal("prefix preview claimed complete", w)
			}
			if !bytes.Equal(w.ResponseHTML, tc.body[:min(len(tc.body), tc.wantPreview)]) {
				t.Fatal("preview is not observed bytes")
			}
		})
	}
}

func TestWAFBodyMediaSource(t *testing.T) {
	for _, tc := range []struct {
		media string
		html  bool
	}{
		{"application/json", false}, {"Application/JSON; charset=utf-8", false}, {"text/plain", false},
		{"text/html", true}, {"Text/HTML; charset=utf-8", true}, {"application/xhtml+xml", true}, {"", true},
	} {
		t.Run(tc.media, func(t *testing.T) {
			body := []byte(`<html><body>Request blocked</body></html>`)
			r := Response{URL: "https://fixture.test/", StatusCode: 403, Headers: http.Header{"Content-Type": {tc.media}, "Cf-Mitigated": {"challenge"}}, Body: body, DecodedBytes: len(body), BodySHA256: SHA256(body), Completeness: "full"}
			w := DetectWAF(r)
			if w == nil || !w.Blocked || !bytes.Equal(w.ResponseHTML, body) || w.ResponseSHA256 != r.BodySHA256 || w.ResponseBodyStorage != "inline" || w.ResponseTruncated {
				t.Fatal("raw byte evidence changed with media type", w)
			}
			if tc.html {
				if w.DOM != string(body) || w.DOMSHA256 != r.BodySHA256 || w.DOMSource != "response-html" {
					t.Fatal("HTML provenance lost", w)
				}
			} else if w.DOM != "" || w.DOMSHA256 != "" || w.DOMSource != "" || w.DOMTruncated {
				t.Fatal("known non-HTML body recorded as DOM", w)
			}
		})
	}
}
