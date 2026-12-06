package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func TestBrowserHTTPRefreshOwnedLocal(t *testing.T) {
	if _, err := exec.LookPath("google-chrome"); err != nil {
		t.Skip("owned-local HTTP Refresh regression requires Chrome on PATH")
	}
	var icon bytes.Buffer
	if err := png.Encode(&icon, image.NewNRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	var hits, readyHits, iconHits, outsideHits, permits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideHits.Add(1)
		http.Error(w, "outside origin must never be reached", http.StatusForbidden)
	}))
	defer outside.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || !strings.HasPrefix(r.Host, "refresh.fixture:") || (r.UserAgent() != "shen-scan/2" && r.UserAgent() != "shen-scan/3") {
			t.Errorf("Refresh bypassed the fixed-identity Go transport: %s %s UA=%q", r.Method, r.Host, r.UserAgent())
			http.Error(w, "fixture transport required", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/favicon.ico" {
			iconHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon.Bytes())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/ready" {
			readyHits.Add(1)
			fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(15,120,45)"><p id="ready">Refresh ready</p><script>window.RefreshProduct={ready:'yes'};</script></body></html>`)
			return
		}
		w.Header().Set("Refresh", "0; url=/ready")
		switch r.URL.Path {
		case "/403":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "Forbidden")
		case "/404":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "Not found")
		case "/":
			w.Header().Set("Content-Length", "0")
		case "/outside":
			w.Header().Set("Refresh", "0; url="+outside.URL+"/ready")
			w.Header().Set("Content-Length", "0")
		default:
			t.Errorf("unexpected Refresh fixture request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer target.Close()
	base := strings.Replace(target.URL, "127.0.0.1", "refresh.fixture", 1)
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		var request struct {
			ID, URL    string
			RequestSeq int `json:"request_seq"`
		}
		err := json.NewDecoder(r.Body).Decode(&request)
		u, parseErr := url.Parse(request.URL)
		if err != nil || parseErr != nil || u.Scheme+"://"+u.Host != base || (request.ID != "refresh-parent" && request.ID != "refresh-browser") || request.RequestSeq < 1 || request.RequestSeq > 2 || (request.ID == "refresh-parent" && request.RequestSeq != 1) {
			t.Error("Refresh lost its fixed-origin sequenced permit", request, err, parseErr)
			http.Error(w, "invalid fixture admission", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"valid_for_ms":475}`)
	}))
	defer admission.Close()
	cff := []byte(`{"apps":{"RefreshJS":{"js":{"RefreshProduct.ready":"^yes$"}},"RefreshDOM":{"dom":{"#ready":{"text":"^Refresh ready$"}}}}}`)
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	t.Setenv("WEB_BROWSER_CONTEXTS", "1")
	t.Setenv("WEB_BROWSER_RSS_MIB", "2048")
	localScreenshotRuntime(t, "chrome")
	for _, screenshot := range []bool{false, true} {
		for _, path := range []string{"/", "/403", "/404", "/outside"} {
			t.Run(fmt.Sprintf("screenshot=%t/path=%s", screenshot, path), func(t *testing.T) {
				entry := base + path
				beforeHits, beforePermits, beforeReady, beforeIcons := hits.Load(), permits.Load(), readyHits.Load(), iconHits.Load()
				parent, err := probe(context.Background(), webevidence.ProbeRequest{ID: "refresh-parent", Protocol: webevidence.Protocol, Profile: webevidence.Profile, EnrichmentProfile: webevidence.EnrichmentProfile, URL: entry, ConnectIP: "127.0.0.1", MaxRequests: 1, TimeoutMillis: 1000, EntryTimeoutMillis: 5000, AdmissionURL: admission.URL, AdmissionToken: "refresh-fixture"})
				if err != nil || parent.Requests != 1 || parent.Response.Completeness != "full" || parent.Response.URL != entry || parent.Response.Host != strings.TrimPrefix(base, "http://") || parent.Response.ConnectIP != "127.0.0.1" || parent.Response.Headers.Get("Refresh") == "" {
					t.Fatal("Refresh parent was not collected with its original identity", err, parent.Response)
				}
				seedBytes, _ := json.Marshal(parent.Response)
				input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "refresh-browser", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: entry, ConnectIP: "127.0.0.1", MaxRequests: 4, EntryTimeoutMillis: 5000, AdmissionURL: admission.URL, AdmissionToken: "refresh-fixture", CFF: cff, CFFSHA256: webevidence.SHA256(cff), WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: screenshot}, Identity: webevidence.ExecutionIdentity{EntryURL: entry, TaskID: "refresh-child", AttemptNo: 2, EntryID: t.Name()}}, Seed: &parent.Response, Parent: webevidence.BrowserParentIdentity{TaskID: "refresh-parent", AttemptNo: 1, CompletionID: "refresh-parent-completion", ObservationID: t.Name(), ObservationSHA256: webevidence.SHA256(seedBytes)}, RenderScope: t.Name()}
				out, runErr := probeBrowser(context.Background(), input)
				afterSeed, _ := json.Marshal(parent.Response)
				if out.Identity != input.Identity || out.Parent != input.Parent || !bytes.Equal(afterSeed, seedBytes) || out.RenderSource != nil {
					t.Fatal("Refresh changed the immutable source or child identity", out.Identity, out.Parent, out.RenderSource)
				}
				actualHits, actualPermits := hits.Load()-beforeHits, permits.Load()-beforePermits
				actualIcons := iconHits.Load() - beforeIcons
				// Empty Refresh documents can request their default favicon before
				// navigation. Account for it rather than hide an actual request.
				if actualIcons < 0 || actualIcons > 1 || (!screenshot && actualIcons != 0) {
					t.Fatal("unexpected favicon HTTP activity", actualIcons)
				}
				readyAttempts, iconAttempts := 0, 0
				for _, attempt := range out.Attempts {
					if attempt.ConnectIP != "127.0.0.1" || attempt.Host != parent.Response.Host || attempt.StatusCode != 200 {
						t.Fatal("Refresh request lost its fixed identity", attempt.URL, attempt.Host, attempt.ConnectIP, attempt.StatusCode)
					}
					switch attempt.URL {
					case base + "/ready":
						readyAttempts++
					case base + "/favicon.ico":
						iconAttempts++
					default:
						t.Fatal("unexpected Refresh HTTP attempt", attempt.URL)
					}
				}
				if int64(iconAttempts) != actualIcons || out.Requests != len(out.Attempts) || actualPermits != actualHits {
					t.Fatal("Refresh attempts, actual connections and permits disagree", out.Requests, len(out.Attempts), actualHits, actualPermits, actualIcons)
				}
				matched := map[string]bool{}
				for _, match := range out.Matches {
					matched[match.Name] = true
				}
				t.Logf("path=%s screenshot=%t complete=%t JS/DOM=%+v matches=%v HTTP=%d permits=%d browser-requests=%d favicon-HTTP=%d blocked=%+v", path, screenshot, out.Complete, out.JSDOM, matched, actualHits, actualPermits, out.Requests, actualIcons, out.Blocked)
				if path == "/outside" {
					blocked := false
					for _, resource := range out.Blocked {
						blocked = blocked || (resource.URL == outside.URL+"/ready" && resource.Reason == "outside_fixed_origin")
					}
					if !blocked || out.Complete || out.JSDOM == nil || out.JSDOM.State == "complete" || out.JSDOM.State == "not_applicable" || matched["RefreshJS"] || matched["RefreshDOM"] || actualHits != 1+actualIcons || readyAttempts != 0 || readyHits.Load() != beforeReady || outsideHits.Load() != 0 || (out.Screenshot != nil && out.Screenshot.State == "complete") {
						t.Fatal("cross-origin Refresh did not fail closed", runErr, out.Blocked)
					}
					return
				}
				if runErr != nil || out.JSDOM == nil || !matched["RefreshJS"] || !matched["RefreshDOM"] || readyAttempts != 1 || actualHits != 2+actualIcons || readyHits.Load()-beforeReady != 1 {
					t.Fatal("same-origin Refresh did not observe admitted destination JS/DOM", runErr, out.Blocked, matched)
				}
				for _, blocked := range out.Blocked {
					// Navigation can cancel the old document's favicon after the
					// guarded Go fetch. Its lost CDP id must also stay Partial.
					allowed := !screenshot && blocked.Reason == "resource_type_blocked: Other"
					allowed = allowed || (screenshot && strings.HasPrefix(blocked.Reason, "resource_fulfill_failed: ") && strings.Contains(blocked.Reason, "Invalid InterceptionId."))
					if blocked.URL != base+"/favicon.ico" || !allowed {
						t.Fatal("Refresh blocked more than its old document's favicon", blocked)
					}
				}
				wantState := "complete"
				if out.BlockedCount > 0 {
					wantState = "partial"
				}
				if out.BlockedCount != len(out.Blocked) || out.Complete != (out.BlockedCount == 0) || out.JSDOM.State != wantState || (wantState == "partial" && (out.JSDOM.Error == "" || out.StopReason != "browser-network-partial")) {
					t.Fatal("Refresh lost honest resource coverage", out.JSDOM, out.Blocked)
				}
				if !screenshot {
					if out.Screenshot != nil {
						t.Fatal("JS/DOM-only Refresh captured a screenshot")
					}
					return
				}
				if out.Screenshot == nil {
					t.Fatal("Refresh destination screenshot is missing")
				}
				if out.Screenshot.State != wantState || (wantState == "partial" && out.Screenshot.Error == "") {
					t.Fatal("Refresh screenshot lost honest resource coverage", out.Screenshot.WebStage, out.Blocked)
				}
				image, err := renderimage.DecodeScreenshot(out.Screenshot)
				if err != nil {
					t.Fatal(err)
				}
				r, g, b, _ := image.At(900, 500).RGBA()
				if !pixelNear(r, 15) || !pixelNear(g, 120) || !pixelNear(b, 45) {
					t.Fatalf("screenshot missed Refresh destination pixels: %d,%d,%d", r>>8, g>>8, b>>8)
				}
			})
		}
	}
}
