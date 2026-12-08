package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"scanplatform/internal/webevidence"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRuntimeCapabilityUpdatesAreScoped(t *testing.T) {
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	a := &Agent{browserCapability: webevidence.BrowserCapability{
		JSDOM:      &webevidence.RendererCapability{Engine: "chrome", Ready: true, Version: "Chrome fixture"},
		Screenshot: &webevidence.RendererCapability{Engine: "obscura", Ready: true, Version: "Obscura fixture"},
	}}
	a.browserCapabilityOnce.Do(func() {})
	a.browserCapability.Summarize()
	snapshot := a.browserAvailability()
	diagnostic := boundedBrowserDiagnostic(strings.Repeat("失败", 100), 512)
	if len(diagnostic) > 512 || !utf8.ValidString(diagnostic) {
		t.Fatal("diagnostic limit broke UTF-8 or heartbeat bounds")
	}
	for _, shot := range []bool{true, false} {
		a.recordBrowserAvailability(webevidence.BrowserResult{StopReason: "browser-unavailable", Error: "runtime removed", BrowserVersion: "old version"}, shot)
		status := a.browserAvailability()
		if status.Ready || status.JSDOM.Ready != shot || status.Screenshot.Ready != !shot {
			t.Fatalf("failure changed wrong runtime: %+v %+v", status.JSDOM, status.Screenshot)
		}
		if !snapshot.JSDOM.Ready || !snapshot.Screenshot.Ready {
			t.Fatal("snapshot changed after lock released")
		}
		a.recordBrowserAvailability(webevidence.BrowserResult{BrowserVersion: "restored runtime"}, shot)
		if !a.browserAvailability().Ready {
			t.Fatal("restored runtime not reflected")
		}
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "invalid")
	before := a.browserAvailability()
	a.recordBrowserAvailability(webevidence.BrowserResult{StopReason: "browser-unavailable"}, true)
	if !reflect.DeepEqual(before, a.browserAvailability()) {
		t.Fatal("invalid screenshot selection affected a runtime")
	}
}

func TestBrowserConcurrencyRequiresBoundedHelperCapability(t *testing.T) {
	for _, test := range []struct{ advertised, want int }{{0, 1}, {-1, 1}, {3, 3}, {4, 4}, {99, 4}} {
		t.Run(fmt.Sprint(test.advertised), func(t *testing.T) {
			helper := filepath.Join(t.TempDir(), "helper")
			raw := fmt.Sprintf("#!/bin/sh\nprintf '{\"concurrent_browser_items\":%d}'\n", test.advertised)
			if err := os.WriteFile(helper, []byte(raw), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("WEB_PROBE_BINARY", helper)
			a := &Agent{}
			if got := a.browserTaskLimit(); got != test.want {
				t.Fatalf("browser capacity=%d, want %d", got, test.want)
			}
		})
	}
}

func TestChromeTasksUpdateTheSharedChromeRuntime(t *testing.T) {
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	a := &Agent{browserCapability: webevidence.BrowserCapability{
		JSDOM:      &webevidence.RendererCapability{Engine: "chrome", Ready: true},
		Screenshot: &webevidence.RendererCapability{Engine: "chrome", Ready: true},
	}}
	a.browserCapabilityOnce.Do(func() {})
	a.recordBrowserAvailability(webevidence.BrowserResult{StopReason: "browser-unavailable", Error: "Chrome removed"}, false)
	s := a.browserAvailability()
	if s.Ready || s.JSDOM.Ready || s.Screenshot.Ready {
		t.Fatal("shared Chrome failure was not reflected")
	}
	a.recordBrowserAvailability(webevidence.BrowserResult{BrowserVersion: "Chrome restored"}, true)
	s = a.browserAvailability()
	if !s.Ready || s.JSDOM.Version != "Chrome restored" || s.Screenshot.Version != "Chrome restored" {
		t.Fatal("shared Chrome recovery was not reflected")
	}
}

func TestLegacyHelperDoesNotProveBothRuntimes(t *testing.T) {
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	helper := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nprintf '{\"browser_ready\":true,\"browser_version\":\"Chrome old helper\"}'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	a := &Agent{}
	status := a.browserAvailability()
	if status.Ready || status.JSDOM.Ready || status.Screenshot.Ready || !strings.Contains(status.UnavailableReason, "not advertised") {
		t.Fatalf("legacy conflation: %+v", status)
	}
}

func TestRuntimeCapabilityRegisterAndHeartbeatAgree(t *testing.T) {
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	var mu sync.Mutex
	var registered webevidence.BrowserCapability
	var beats []webevidence.BrowserCapability
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/workers/register":
			var request RegisterRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if err := json.Unmarshal(request.Spec, &registered); err != nil {
				t.Error(err)
			}
			fmt.Fprint(w, `{"worker_id":"runtime-fixture","worker_token":"fixture-token","heartbeat_seconds":10}`)
		case "/api/workers/heartbeat":
			var request HeartbeatRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if request.BrowserStatus == nil {
				t.Error("missing runtime heartbeat")
			} else {
				beats = append(beats, *request.BrowserStatus)
			}
			fmt.Fprint(w, `{"action":"continue"}`)
		default:
			t.Errorf("unexpected API %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	a, err := New(Config{ControlURL: server.URL, JoinToken: "join", InstanceID: "runtime-fixture", Hostname: "local", SessionID: "runtime-fixture", MaxTasks: 1})
	if err != nil {
		t.Fatal(err)
	}
	a.browserCapabilityOnce.Do(func() {})
	a.browserCapability = webevidence.BrowserCapability{JSDOM: &webevidence.RendererCapability{Engine: "chrome", Ready: true, Version: "Chrome fixture"}, Screenshot: &webevidence.RendererCapability{Engine: "obscura", UnavailableReason: "not installed"}}
	a.browserCapability.Summarize()
	response, err := a.register(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.workerID = response.WorkerID
	a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
	mu.Lock()
	agree := len(beats) == 1 && reflect.DeepEqual(registered, beats[0])
	mu.Unlock()
	if !agree {
		t.Fatal("register/heartbeat runtime status mismatch")
	}
	a.recordBrowserAvailability(webevidence.BrowserResult{BrowserVersion: "Obscura restored"}, true)
	a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
	mu.Lock()
	defer mu.Unlock()
	if len(beats) != 2 || !beats[1].Ready || beats[1].JSDOM.Version != "Chrome fixture" || beats[1].Screenshot.Version != "Obscura restored" {
		t.Fatalf("wrong recovered heartbeat: %+v", beats)
	}
}

func TestChromeCapabilityQueryAllowsSlowPreflight(t *testing.T) {
	if minCombined := webevidence.ChromeRendererCapabilityTimeout + webevidence.ObscuraRendererCapabilityTimeout + time.Second; webevidence.ObscuraHelperCapabilityTimeout < minCombined {
		t.Fatalf("ObscuraHelperCapabilityTimeout (%s) < combined inner timeouts + 1s (%s)", webevidence.ObscuraHelperCapabilityTimeout, minCombined)
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	helper := filepath.Join(t.TempDir(), "helper")
	// Exceeds the old 3s Agent capability timeout; succeeds under the raised 8s bound.
	script := `#!/bin/sh
sleep 3.3
printf '{"js_dom_runtime":{"engine":"chrome","ready":true,"version":"Google Chrome 145"},"screenshot_runtime":{"engine":"chrome","ready":true,"version":"Google Chrome 145"}}\n'
`
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	a := &Agent{}
	started := time.Now()
	status := a.browserAvailability()
	t.Logf("elapsed=%s ready=%v reason=%q", time.Since(started), status.Ready, status.UnavailableReason)
	if !status.Ready || status.JSDOM == nil || !status.JSDOM.Ready || status.Screenshot == nil || !status.Screenshot.Ready {
		t.Fatalf("slow Chrome capability query failed: %+v", status)
	}
}

func TestBrowserMemoryAdaptiveConcurrency(t *testing.T) {
	t.Setenv("WEB_BROWSER_CONTEXTS", "")
	for _, test := range []struct {
		available float64
		want      int
	}{{0, 1}, {768, 1}, {1400, 1}, {1536, 2}, {2048, 3}, {2560, 4}, {4096, 4}} {
		if got := browserConcurrency(test.available); got != test.want {
			t.Fatalf("available=%v got=%d want=%d", test.available, got, test.want)
		}
	}
	t.Setenv("WEB_BROWSER_CONTEXTS", "2")
	if browserConcurrency(4096) != 2 || browserConcurrency(768) != 1 {
		t.Fatal("explicit cap bypassed memory admission")
	}
}
