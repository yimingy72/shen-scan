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
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"scanplatform/internal/webevidence"
)

// Use the existing owned-local Chrome harness, never the production launcher.
// These callbacks handle resource failure themselves, so neither script-error
// reporting nor JS matcher errors can conceal a missing resource coverage flag.
func TestBrowserJSDOMResourceCallbacksOwnedLocal(t *testing.T) {
	if _, err := exec.LookPath("google-chrome"); err != nil {
		t.Skip("owned-local resource callbacks require Chrome on PATH")
	}
	fontPath := os.Getenv("SHEN_BENCH_FONT")
	if fontPath == "" {
		raw, err := exec.Command("fc-match", "-f", "%{file}", "DejaVu Sans").Output()
		if err != nil {
			t.Skip("font fixture requires SHEN_BENCH_FONT or fontconfig")
		}
		fontPath = strings.TrimSpace(string(raw))
	}
	font, err := os.ReadFile(fontPath)
	if err != nil || len(font) == 0 || len(font) > webevidence.MaxBody {
		t.Fatal("font fixture must fit the unchanged resource bound", err, len(font))
	}
	var logo bytes.Buffer
	pixel := image.NewNRGBA(image.Rect(0, 0, 1, 1))
	pixel.SetNRGBA(0, 0, color.NRGBA{R: 30, G: 180, B: 60, A: 255})
	if err := png.Encode(&logo, pixel); err != nil {
		t.Fatal(err)
	}
	var hits, permits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.UserAgent() != "shen-scan/3" || !strings.HasPrefix(r.Host, "callbacks.fixture:") {
			t.Errorf("resource bypassed fixed-identity Go transport: UA=%q Host=%q", r.UserAgent(), r.Host)
			http.Error(w, "controlled transport required", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/logo.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(logo.Bytes())
		case "/fixture.ttf":
			w.Header().Set("Content-Type", "font/ttf")
			_, _ = w.Write(font)
		default:
			t.Errorf("unexpected resource request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer target.Close()
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		var request struct {
			URL        string `json:"url"`
			RequestSeq int    `json:"request_seq"`
		}
		err := json.NewDecoder(r.Body).Decode(&request)
		u, parseErr := url.Parse(request.URL)
		if err != nil || parseErr != nil || u.Hostname() != "callbacks.fixture" || request.RequestSeq < 1 {
			t.Error("resource did not request its ordinary sequenced permit", request, err, parseErr)
			http.Error(w, "invalid fixture admission", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer admission.Close()
	base := strings.Replace(target.URL, "127.0.0.1", "callbacks.fixture", 1)
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_CONTEXTS", "1")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")
	for _, fixture := range []struct {
		name, body, jsPath, selector, resourceType string
	}{
		{"image", `<img src="/logo.png" onload="window.LoadedProduct={version:'1.0'};document.body.dataset.product='ready'">`, "LoadedProduct.version", `body[data-product="ready"]`, "Image"},
		{"font", `<style>@font-face{font-family:CallbackFixture;src:url('/fixture.ttf') format('truetype')}</style><script>document.fonts.load('16px CallbackFixture').then(faces=>document.fonts.ready.then(()=>{if(faces.length===1&&document.fonts.check('16px CallbackFixture')){window.LoadedFontProduct={version:'1.0'};document.body.dataset.fontProduct='ready'}})).catch(()=>{});</script>`, "LoadedFontProduct.version", `body[data-font-product="ready"]`, "Font"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			cff, err := json.Marshal(map[string]any{"apps": map[string]any{
				"CallbackJS":  map[string]any{"js": map[string]string{fixture.jsPath: `^1\.0$`}},
				"CallbackDOM": map[string]any{"dom": map[string]any{fixture.selector: map[string]string{"exists": ""}}},
				"StaticReady": map[string]any{"dom": map[string]any{"#static-ready": map[string]string{"text": "Ready"}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			for _, screenshot := range []bool{false, true} {
				t.Run(fmt.Sprintf("screenshot=%t", screenshot), func(t *testing.T) {
					u := base + "/" + fixture.name
					body := []byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body><div id="static-ready">Ready</div>` + fixture.body + `</body></html>`)
					seed := &webevidence.Response{URL: u, StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body), Completeness: "full"}
					input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: fixture.name, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: u, ConnectIP: "127.0.0.1", CFF: cff, CFFSHA256: webevidence.SHA256(cff), MaxRequests: 4, EntryTimeoutMillis: 5000, AdmissionURL: admission.URL, AdmissionToken: "resource-callback-fixture", WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: screenshot}}, Seed: seed}
					beforeHits, beforePermits := hits.Load(), permits.Load()
					out, err := probeBrowser(context.Background(), input)
					if err != nil || out.JSDOM == nil || out.RenderSource != nil {
						t.Fatal("dynamic callback did not execute independently", err, out.JSDOM, out.RenderSource)
					}
					matched := map[string]bool{}
					for _, match := range out.Matches {
						matched[match.Name] = true
					}
					if !matched["StaticReady"] {
						t.Fatal("unaffected positive DOM evidence was lost", out.Matches)
					}
					actualHits, actualPermits := hits.Load()-beforeHits, permits.Load()-beforePermits
					t.Logf("resource=%s screenshot=%t complete=%t js=%s callbacks=%t/%t HTTP=%d permits=%d blocked=%d", fixture.resourceType, screenshot, out.Complete, out.JSDOM.State, matched["CallbackJS"], matched["CallbackDOM"], actualHits, actualPermits, out.BlockedCount)
					if screenshot {
						if !out.Complete || out.JSDOM.State != "complete" || !matched["CallbackJS"] || !matched["CallbackDOM"] || out.Screenshot == nil || out.Screenshot.State != "complete" || out.BlockedCount != 0 || actualHits != 1 || actualPermits != 1 || out.Requests != 1 {
							t.Fatal("admitted resource did not initialize JS and DOM completely")
						}
						return
					}
					if out.Complete || out.JSDOM.State != "partial" || out.JSDOM.Error == "" || out.StopReason != "browser-network-partial" || matched["CallbackJS"] || matched["CallbackDOM"] || out.Screenshot != nil || actualHits != 0 || actualPermits != 0 || out.Requests != 0 {
						t.Fatal("omitted callback resource produced dishonest JS/DOM coverage")
					}
					blocked := false
					for _, resource := range out.Blocked {
						blocked = blocked || resource.Reason == "resource_type_blocked: "+fixture.resourceType
					}
					if out.BlockedCount == 0 || !blocked {
						t.Fatal("omitted resource lost its explicit blocked diagnostic", out.Blocked)
					}
				})
			}
		})
	}
}
