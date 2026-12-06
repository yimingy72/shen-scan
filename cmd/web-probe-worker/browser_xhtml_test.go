package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/draw"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func TestXHTMLOriginIsolationOwnedLocal(t *testing.T) {
	if _, err := exec.LookPath("google-chrome"); err != nil {
		t.Skip("owned-local XHTML regression requires Chrome on PATH")
	}
	const document = `<html xmlns="http://www.w3.org/1999/xhtml" xmlns:h="http://www.w3.org/1999/xhtml"><head><title>Origin fixture</title><link rel="icon" href="data:," /></head><body><p id="ready">initial</p><h:script type="text/javascript">document.getElementById('ready').textContent=location.hostname;</h:script></body></html>`
	var hits, permits atomic.Int64
	var seeds []webevidence.Response
	var targets []string
	for _, hostname := range []string{"alpha.xhtml.fixture", "bravo.xhtml.fixture"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path != "/" || !strings.HasPrefix(r.Host, hostname+":") || (r.UserAgent() != "shen-scan/2" && r.UserAgent() != "shen-scan/3") {
				t.Errorf("XHTML left the fixed-identity Go path: path=%q host=%q UA=%q", r.URL.Path, r.Host, r.UserAgent())
				http.Error(w, "fixture identity required", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/xhtml+xml")
			fmt.Fprint(w, document)
		}))
		t.Cleanup(server.Close)
		targets = append(targets, strings.Replace(server.URL, "127.0.0.1", hostname, 1)+"/")
	}
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		var request struct {
			URL        string `json:"url"`
			RequestSeq int    `json:"request_seq"`
		}
		err := json.NewDecoder(r.Body).Decode(&request)
		u, parseErr := url.Parse(request.URL)
		if err != nil || parseErr != nil || (u.Hostname() != "alpha.xhtml.fixture" && u.Hostname() != "bravo.xhtml.fixture") || request.RequestSeq < 1 {
			t.Error("XHTML request lost its sequenced admission", request, err, parseErr)
			http.Error(w, "invalid fixture admission", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer admission.Close()
	for i, target := range targets {
		parent, err := probe(context.Background(), webevidence.ProbeRequest{ID: fmt.Sprintf("xhtml-parent-%d", i), Protocol: webevidence.Protocol, Profile: webevidence.Profile, EnrichmentProfile: webevidence.EnrichmentProfile, URL: target, ConnectIP: "127.0.0.1", MaxRequests: 1, TimeoutMillis: 1000, EntryTimeoutMillis: 5000, AdmissionURL: admission.URL, AdmissionToken: "xhtml-fixture"})
		if err != nil || parent.Requests != 1 || parent.Response.Completeness != "full" || !bytes.Equal(parent.Response.Body, []byte(document)) || parent.Response.Headers.Get("Content-Type") != "application/xhtml+xml" {
			t.Fatal("XHTML parent collection failed", err, parent.Requests, parent.Response.Completeness)
		}
		seeds = append(seeds, parent.Response)
	}
	if !bytes.Equal(seeds[0].Body, seeds[1].Body) || hits.Load() != 2 || permits.Load() != 2 {
		t.Fatal("origins did not provide identical admitted bytes", hits.Load(), permits.Load())
	}
	secondURL, _ := url.Parse(targets[1])
	cff, err := json.Marshal(map[string]any{"apps": map[string]any{"SecondOrigin": map[string]any{"dom": map[string]any{"#ready": map[string]string{"text": "^" + regexp.QuoteMeta(secondURL.Hostname()) + "$"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_CONTEXTS", "1")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")
	pixels := func(s *webevidence.BrowserScreenshot) []byte {
		t.Helper()
		if s == nil || s.State != "complete" {
			t.Fatal("missing complete XHTML screenshot")
		}
		decoded, err := renderimage.DecodeScreenshot(s)
		if err != nil {
			t.Fatal(err)
		}
		canonical := image.NewNRGBA(decoded.Bounds())
		draw.Draw(canonical, canonical.Bounds(), decoded, decoded.Bounds().Min, draw.Src)
		return canonical.Pix
	}
	for _, screenshot := range []bool{false, true} {
		t.Run(fmt.Sprintf("screenshot=%t", screenshot), func(t *testing.T) {
			var firstPixels []byte
			for i, target := range targets {
				u, _ := url.Parse(target)
				request := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: fmt.Sprintf("xhtml-%t-%d", screenshot, i), Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: target, ConnectIP: "127.0.0.1", CFF: cff, CFFSHA256: webevidence.SHA256(cff), MaxRequests: 4, EntryTimeoutMillis: 5000, AdmissionURL: admission.URL, AdmissionToken: "xhtml-fixture", WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: screenshot}, Identity: webevidence.ExecutionIdentity{TaskID: fmt.Sprintf("xhtml-child-%d", i), AttemptNo: 1}}, Seed: &seeds[i], Parent: webevidence.BrowserParentIdentity{TaskID: fmt.Sprintf("xhtml-parent-%d", i), AttemptNo: 1, CompletionID: fmt.Sprintf("xhtml-completion-%d", i)}, RenderScope: "xhtml-origin-isolation-" + t.Name()}
				// runBrowser is the independent uncached oracle. It observes the
				// actual namespace script and captures this origin's own pixels.
				oracle, err := runBrowser(context.Background(), browserRunInput{Request: request.ProbeRequest, Seed: seeds[i], Screenshot: screenshot, Eval: `()=>({text:document.getElementById('ready').textContent})`})
				var observed struct{ Text string }
				if err != nil || oracle.Partial || json.Unmarshal(oracle.Observation, &observed) != nil || observed.Text != u.Hostname() {
					t.Fatal("namespace script did not observe its own origin", u.Hostname(), observed.Text, err, oracle.Partial)
				}
				out, err := probeBrowser(context.Background(), request)
				if err != nil || !out.Complete || out.JSDOM == nil || out.JSDOM.State != "complete" {
					t.Fatal("guarded XHTML browser path failed", err, out.JSDOM)
				}
				matched := false
				for _, match := range out.Matches {
					matched = matched || match.Name == "SecondOrigin"
				}
				if out.RenderSource != nil || matched != (i == 1) {
					t.Errorf("origin=%s matched=%t reused=%t; expected own-origin evidence", u.Hostname(), matched, out.RenderSource != nil)
				}
				if screenshot {
					actual := pixels(out.Screenshot)
					if !bytes.Equal(actual, pixels(oracle.Screenshot)) {
						t.Error("XHTML screenshot differs from this origin's uncached pixels")
					}
					if i == 0 {
						firstPixels = actual
					} else if bytes.Equal(actual, firstPixels) {
						t.Error("second XHTML origin returned the first origin's pixels")
					}
				} else if out.Screenshot != nil {
					t.Fatal("JS/DOM-only XHTML captured an image")
				}
				t.Logf("origin=%s screenshot=%t text=%s matched=%t reused=%t", u.Hostname(), screenshot, observed.Text, matched, out.RenderSource != nil)
			}
		})
	}
	if hits.Load() != 2 || permits.Load() != 2 {
		t.Fatal("seeded XHTML rendering made unexpected network requests", hits.Load(), permits.Load())
	}
}
