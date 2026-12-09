package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestBrowserTaskHTTPSUpgradeAdmission(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "browser-admission-fixture")
	program := `#!` + python + `
import sys,json,time,urllib.request,urllib.error,urllib.parse
for line in sys.stdin:
    p=json.loads(line); base=urllib.parse.urlsplit(p['url'])
    port=base.port; secureport=443 if port==80 else port
    secure='https://'+base.hostname+':'+str(secureport)+'/captured'
    def admit(url,seq,expected=200,token=None):
        body=json.dumps({'id':p['id'],'url':url,'request_seq':seq}).encode()
        req=urllib.request.Request(p['admission_url'],body,{'Authorization':'Bearer '+(token or p['admission_token'])})
        try:
            with urllib.request.urlopen(req) as r: code=r.status
        except urllib.error.HTTPError as e: code=e.code
        assert code==expected,(url,code,expected)
    admit(p['url'],1); admit(secure,2)
    time.sleep(.15); admit(secure,2)
    for url,seq in [('https://127.0.0.3:'+str(secureport)+'/',3),('https://'+base.hostname+':8443/',3),('https://user:pass@'+base.hostname+':'+str(secureport)+'/',3),(p['url'],3),(secure+'#fragment',3),(secure+'/changed',2),(secure,0)]:
        admit(url,seq,400)
    admit(secure,3,401,'wrong-token')
    result={k:p[k] for k in ['id','protocol','profile','identity','parent','cff_sha256']}
    result.update(requests=2,complete=False,stop_reason='fixture-complete')
    print(json.dumps(result),flush=True)
`
	if err := os.WriteFile(path, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", path)
	for _, port := range []int{80, 18080} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			var grants atomic.Int32
			control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					IP   string `json:"connect_ip"`
					Host string `json:"host"`
					Port int    `json:"port"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				if request.IP != "127.0.0.2" || request.Host != "127.0.0.2" || request.Port != port {
					t.Errorf("permit escaped original assignment: %+v", request)
				}
				if !strings.HasSuffix(r.URL.Path, "/http-permit") {
					t.Error("unexpected control request", r.URL)
				}
				grants.Add(1)
				now := time.Now()
				json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(100 * time.Millisecond)})
			}))
			defer control.Close()
			a, err := New(Config{ControlURL: control.URL, JoinToken: "join", InstanceID: "fixture", Hostname: "local", SessionID: "session", AllowPrivateTargets: true})
			if err != nil {
				t.Fatal(err)
			}
			defer a.browser.stop()
			entry := fmt.Sprintf("http://127.0.0.2:%d/start", port)
			p := httpPayload{BrowserAssignment: webevidence.BrowserAssignment{Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile, WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}, BrowserCFFSHA256: webevidence.SHA256(nil), BrowserURL: entry, BrowserConnectIP: "127.0.0.2", BrowserHost: fmt.Sprintf("127.0.0.2:%d", port), BrowserDeadline: time.Now().Add(time.Minute)}, Endpoints: []Endpoint{{IP: "127.0.0.2", URL: entry, Port: port}}}
			payload, _ := json.Marshal(p)
			var result webevidence.BrowserResult
			err = a.runBrowserTask(context.Background(), Task{ID: "browser", AttemptNo: 1, Payload: payload}, func(o Observation) error {
				var e struct {
					Browser webevidence.BrowserResult `json:"browser"`
				}
				err := json.Unmarshal([]byte(o.Evidence), &e)
				result = e.Browser
				return err
			})
			if err != nil || result.Error != "" || result.Requests != 2 || grants.Load() != 3 || result.PermitGrants == nil || *result.PermitGrants != 3 {
				t.Fatalf("actual Agent admission failed: err=%v result=%+v grants=%d", err, result, grants.Load())
			}
			t.Logf("Agent task admitted HTTP + HTTPS; logical=2 grants=3; third-party/port/userinfo/fragment/downgrade/changed-sequence/token rejected; fixed IP charged at assignment port %d", port)
		})
	}
}

func TestBrowserRenewedPermitsKeepLogicalRequestCount(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires local Python fixture")
	}
	path := filepath.Join(t.TempDir(), "browser-fixture")
	program := `#!` + python + `
import sys,json,time,urllib.request
for line in sys.stdin:
    p=json.loads(line)
    for n in range(2):
        body=json.dumps({"id":p["id"],"url":p["url"],"request_seq":1}).encode()
        req=urllib.request.Request(p["admission_url"],body,{"Authorization":"Bearer "+p["admission_token"],"Content-Type":"application/json"})
        with urllib.request.urlopen(req) as response: json.load(response)
        if n==0: time.sleep(0.15)
    result={k:p[k] for k in ["id","protocol","profile","identity","parent","cff_sha256"]}
    result.update(requests=1,complete=False,error="controlled fixture incomplete",permit_grants=999)
    print(json.dumps(result),flush=True)
`
	if err = os.WriteFile(path, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", path)
	for _, tc := range []struct {
		name   string
		prior  int
		cancel bool
	}{{"initial", 0, false}, {"retry", 5, false}, {"cancel_pending_renewal", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			prior := tc.prior
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			var cancelPending context.CancelCauseFunc
			if tc.cancel {
				ctx, cancelPending = context.WithCancelCause(ctx)
				defer cancelPending(nil)
			}
			var grants atomic.Int32
			control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request map[string]any
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
					return
				}
				if grants.Add(1) > 1 && tc.cancel {
					cancelPending(context.DeadlineExceeded)
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
						t.Error("permit HTTP request was not cancelled")
					}
					return
				}
				now := time.Now()
				json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(100 * time.Millisecond)})
			}))
			defer control.Close()
			a, err := New(Config{ControlURL: control.URL, JoinToken: "join", InstanceID: "test", Hostname: "fixture", SessionID: "session", AllowPrivateTargets: true})
			if err != nil {
				t.Fatal(err)
			}
			defer a.browser.stop()
			p := httpPayload{BrowserAssignment: webevidence.BrowserAssignment{Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile, WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}, BrowserCFFSHA256: webevidence.SHA256(nil), BrowserURL: "http://127.0.0.2:18080/", BrowserConnectIP: "127.0.0.2", BrowserHost: "127.0.0.2:18080", BrowserSNI: "127.0.0.2", BrowserDeadline: time.Now().Add(time.Minute), BrowserRequestsUsed: prior}, Endpoints: []Endpoint{{IP: "127.0.0.2", URL: "http://127.0.0.2:18080/", Port: 18080}}}
			payload, _ := json.Marshal(p)
			var observations []Observation
			err = a.runBrowserTask(ctx, Task{ID: "browser", AttemptNo: 1 + prior, Payload: payload}, func(o Observation) error { observations = append(observations, o); return nil })
			if tc.cancel {
				if err != context.DeadlineExceeded || len(observations) != 0 || grants.Load() != 2 {
					t.Fatal("cancel fabricated terminal result or failed to stop admission", err, len(observations), grants.Load())
				}
				return
			}
			if err != nil || len(observations) != 1 {
				t.Fatal(err, observations)
			}
			var evidence struct {
				Browser webevidence.BrowserResult `json:"browser"`
			}
			if err = json.Unmarshal([]byte(observations[0].Evidence), &evidence); err != nil {
				t.Fatal(err)
			}
			b := evidence.Browser
			if grants.Load() != 2 || b.Requests != 1 || b.PermitGrants == nil || *b.PermitGrants != prior+2 || b.Complete || b.Error != "controlled fixture incomplete" {
				t.Fatalf("logical request/grants conflated or helper attestation trusted: %+v grants=%d", b, grants.Load())
			}
			t.Logf("logical_requests=%d acknowledged_grants=%d prior_grants=%d", b.Requests, *b.PermitGrants, prior)
		})
	}
}

func TestBrowserSlotPreservesOrdinaryCapacity(t *testing.T) {
	a, err := New(Config{ControlURL: "http://127.0.0.1:1", JoinToken: "join", InstanceID: "test", Hostname: "test", SessionID: "test", MaxTasks: 1})
	if err != nil {
		t.Fatal(err)
	}
	a.active["slow-browser"] = activeTask{typeName: "http", browser: true}
	if ports, ordinary := a.activeTypeCounts(); ports != 0 || ordinary != 0 {
		t.Fatal("browser consumed ordinary task capacity")
	}
	if a.activeStageCount("http") != 0 || a.canAdmitBrowser() {
		t.Fatal("browser occupied httpx capacity or admitted a second browser")
	}
	if got := fmt.Sprint(a.claimOptions()); got != "[[port] [http poc]]" && got != "[[port] [service http poc]]" {
		t.Fatalf("ordinary claim blocked by slow browser: %s", got)
	}
	if used, _ := a.connectionEstimate(); used != 2 {
		t.Fatalf("browser connection resource weight missing: %d", used)
	}
	// Browser stage must execute through its own helper path, before ordinary slots.
	payload, _ := json.Marshal(webevidence.BrowserAssignment{Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile})
	if !browserTask(payload) || browserTask([]byte(`{"web_browser_profile":"wapp-browser-v1"}`)) {
		t.Fatal("phase detection mixed parent and browser tasks")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = (&browserProcess{}).run(ctx, "/missing-browser-helper", webevidence.BrowserRequest{}, a.resources)
	if err == nil {
		t.Fatal("missing browser helper silently succeeded")
	}
}

func TestBrowserEvidencePreservesIndependentPNG(t *testing.T) {
	data := bytes.Repeat([]byte{17, 23, 31, 47}, 100<<10)
	input := webevidence.BrowserResult{Complete: true, TotalRules: 1, EvaluatedRules: 1, Screenshot: &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "partial"}, PNG: data}, Matches: []webevidence.Match{{Name: "retained JS", Evidence: json.RawMessage(`{"ok":true}`)}}}
	result := compactBrowserEvidence(input)
	if !bytes.Equal(result.Screenshot.PNG, data) || len(result.Matches) != 1 || result.Matches[0].Name != "retained JS" {
		t.Fatal("PNG budget consumed JS evidence or image was dropped")
	}
}

func TestBrowserMaxRequestsBudgetIncreased(t *testing.T) {
	if browserMaxRequests != 96 {
		t.Fatalf("browserMaxRequests = %d, want 96", browserMaxRequests)
	}
}

func TestBrowserTaskRetriesOnceOnTransientLaunchOrUnresponsive(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires python3")
	}
	for _, tc := range []struct {
		name         string
		firstFailure string
		succeedNext  bool
	}{
		{"launch_isolated_renderer_recovers", "browser runtime unavailable: launch isolated renderer: context deadline exceeded", true},
		{"shared_engine_unresponsive_recovers", "shared browser engine unresponsive: context deadline exceeded", true},
		{"bounded_to_single_retry", "browser runtime unavailable: launch isolated renderer: context deadline exceeded", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "launches.txt")
			binPath := filepath.Join(t.TempDir(), "browser-retry-fixture")
			program := `#!` + python + `
import json, os, sys, urllib.request
if "--capabilities" in sys.argv:
    print("{}", flush=True)
    sys.exit(0)
state_file = ` + fmt.Sprintf("%q", stateFile) + `
count = 0
if os.path.exists(state_file):
    with open(state_file) as f:
        lines = [l for l in f.read().splitlines() if l]
        count = len(lines)
with open(state_file, "a") as f:
    f.write(str(os.getpid()) + "\n")
attempt = count + 1
succeed_next = ` + map[bool]string{true: "True", false: "False"}[tc.succeedNext] + `
fail_msg = ` + fmt.Sprintf("%q", tc.firstFailure) + `
for line in sys.stdin:
    p = json.loads(line)
    res = {k: p[k] for k in ["id", "protocol", "profile", "identity", "parent", "cff_sha256"]}
    if attempt == 1 or not succeed_next:
        if "unresponsive" in fail_msg:
            body = json.dumps({"id": p["id"], "url": p["url"], "request_seq": 1}).encode()
            req = urllib.request.Request(p["admission_url"], body, {"Authorization": "Bearer " + p["admission_token"], "Content-Type": "application/json"})
            with urllib.request.urlopen(req) as r:
                r.read()
        res.update(requests=1 if "unresponsive" in fail_msg else 0, complete=False, error=fail_msg, stop_reason="browser-timeout")
    else:
        body = json.dumps({"id": p["id"], "url": p["url"], "request_seq": 1}).encode()
        req = urllib.request.Request(p["admission_url"], body, {"Authorization": "Bearer " + p["admission_token"], "Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            r.read()
        res.update(requests=1, complete=True, stop_reason="sample-window-complete", total_rules=1, evaluated_rules=1, plan_sha256="a"*64, final_url=p["url"], js_dom={"state": "complete"})
    print(json.dumps(res), flush=True)
`
			if err := os.WriteFile(binPath, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("WEB_PROBE_BINARY", binPath)
			control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now()
				_ = json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(100 * time.Millisecond)})
			}))
			defer control.Close()
			a, err := New(Config{ControlURL: control.URL, JoinToken: "join", InstanceID: "retry", Hostname: "local", SessionID: "session", AllowPrivateTargets: true})
			if err != nil {
				t.Fatal(err)
			}
			defer a.browser.stop()
			// Verify 2C/2GiB small-node HTTP concurrency throttling while a browser task is active.
			memoryFixtureSample(a, 700)
			a.active["b-active"] = activeTask{typeName: "http", browser: true}
			if limit := a.httpTaskLimit(); limit != 1 {
				t.Fatalf("expected small-node httpTaskLimit=1 while browser active, got %d", limit)
			}
			delete(a.active, "b-active")

			p := httpPayload{
				BrowserAssignment: webevidence.BrowserAssignment{
					Phase:             "browser",
					WebBrowserProfile: webevidence.BrowserProfile,
					WebScanOptions:    &webevidence.WebScanOptions{JSDOM: true, Screenshot: true},
					BrowserCFFSHA256:  webevidence.SHA256(nil),
					BrowserURL:        "http://127.0.0.2:18080/",
					BrowserConnectIP:  "127.0.0.2",
					BrowserHost:       "127.0.0.2:18080",
					BrowserSNI:        "127.0.0.2",
					BrowserDeadline:   time.Now().Add(45 * time.Second),
				},
				Endpoints: []Endpoint{{IP: "127.0.0.2", URL: "http://127.0.0.2:18080/", Port: 18080}},
			}
			payload, _ := json.Marshal(p)
			var obs Observation
			if err := a.runBrowserTask(context.Background(), Task{ID: "retry-browser", AttemptNo: 1, Payload: payload}, func(o Observation) error {
				obs = o
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var env struct {
				Browser    webevidence.BrowserResult     `json:"browser"`
				Accounting webevidence.BrowserAccounting `json:"browser_accounting"`
			}
			if err := json.Unmarshal([]byte(obs.Evidence), &env); err != nil {
				t.Fatal(err)
			}
			rawLaunches, err := os.ReadFile(stateFile)
			if err != nil {
				t.Fatal(err)
			}
			pids := strings.Split(strings.TrimSpace(string(rawLaunches)), "\n")
			if len(pids) != 2 || pids[0] == pids[1] {
				t.Fatalf("expected 2 distinct helper processes (one clean rebuild+retry), got %v", pids)
			}
			if tc.succeedNext {
				if !env.Browser.Complete || env.Browser.Error != "" || env.Accounting.Mismatch {
					t.Fatalf("expected clean retry recovery without accounting mismatch, got browser=%+v accounting=%+v", env.Browser, env.Accounting)
				}
			} else if env.Browser.Complete || !isTransientBrowserFailure(env.Browser.Error) {
				t.Fatalf("expected bounded failure after 1 retry, got %+v", env.Browser)
			}
		})
	}
}

func TestBrowserZeroBudgetSeedAndSiblingIsolation(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires python3")
	}
	binPath := filepath.Join(t.TempDir(), "browser-seed-sibling-fixture")
	program := `#!` + python + `
import json, sys, threading, time
if "--capabilities" in sys.argv:
    print("{}", flush=True)
    sys.exit(0)
lock = threading.Lock()
def handle(line):
    p = json.loads(line)
    if p.get("cancel_id"):
        return
    res = {k: p[k] for k in ["id", "protocol", "profile", "identity", "parent", "cff_sha256"]}
    if p["url"].endswith("/slow-sibling"):
        time.sleep(0.35)
        res.update(requests=0, complete=True, stop_reason="sample-window-complete", final_url=p["url"], js_dom={"state": "complete"})
    elif p["url"].endswith("/fail-transient"):
        time.sleep(0.05)
        res.update(requests=0, complete=False, error="shared browser engine unresponsive: timeout", stop_reason="browser-timeout")
    else:
        assert p.get("max_requests", 0) == 0, p.get("max_requests")
        assert p["entry_timeout_ms"] <= 6000, p["entry_timeout_ms"]
        res.update(requests=0, complete=True, stop_reason="sample-window-complete", final_url=p["url"], js_dom={"state": "not_applicable"}, screenshot={"state": "complete"})
    with lock:
        print(json.dumps(res), flush=True)
for line in sys.stdin:
    threading.Thread(target=handle, args=(line,), daemon=True).start()
`
	if err := os.WriteFile(binPath, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", binPath)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		_ = json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(time.Second)})
	}))
	defer control.Close()
	a, err := New(Config{ControlURL: control.URL, JoinToken: "join", InstanceID: "seed-iso", Hostname: "local", SessionID: "session", AllowPrivateTargets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer a.browser.stop()

	body := []byte(`<html><body>seed</body></html>`)
	seed := &webevidence.Response{
		URL: "http://127.0.0.2:18080/seed", StatusCode: 200, Completeness: "full",
		Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body),
	}
	// 1. Cumulative budget exhausted (96/96) still renders when BrowserSeed is present, and bounds EntryTimeoutMillis.
	pSeed := httpPayload{
		BrowserAssignment: webevidence.BrowserAssignment{
			Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile,
			WebScanOptions:      &webevidence.WebScanOptions{Screenshot: true},
			BrowserCFFSHA256:    webevidence.SHA256(nil),
			BrowserURL:          "http://127.0.0.2:18080/seed",
			BrowserConnectIP:    "127.0.0.2",
			BrowserHost:         "127.0.0.2:18080",
			BrowserSNI:          "127.0.0.2",
			BrowserDeadline:     time.Now().Add(8 * time.Second),
			BrowserRequestsUsed: browserMaxRequests,
			BrowserSeed:         seed,
		},
		Endpoints: []Endpoint{{IP: "127.0.0.2", URL: "http://127.0.0.2:18080/seed", Port: 18080}},
	}
	rawSeed, _ := json.Marshal(pSeed)
	var obsSeed Observation
	if err := a.runBrowserTask(context.Background(), Task{ID: "zero-budget-seed", AttemptNo: 1, Payload: rawSeed}, func(o Observation) error { obsSeed = o; return nil }); err != nil {
		t.Fatalf("zero-budget seed task failed: %v", err)
	}
	var envSeed struct {
		Browser webevidence.BrowserResult `json:"browser"`
	}
	_ = json.Unmarshal([]byte(obsSeed.Evidence), &envSeed)
	if !envSeed.Browser.Complete || envSeed.Browser.Screenshot == nil || envSeed.Browser.Screenshot.State != "complete" {
		t.Fatalf("expected zero-budget seed render to succeed, got %+v", envSeed.Browser)
	}

	// 2. Cumulative budget exhausted without valid BrowserSeed fails closed with cumulative-budget (never reaches helper).
	badSeed := *seed
	badSeed.BodySHA256 = strings.Repeat("0", 64)
	for _, tc := range []struct {
		name string
		seed *webevidence.Response
	}{
		{"nil-seed", nil},
		{"invalid-hash-seed", &badSeed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pNoSeed := pSeed
			pNoSeed.BrowserSeed = tc.seed
			rawNoSeed, _ := json.Marshal(pNoSeed)
			var obsNoSeed Observation
			if err := a.runBrowserTask(context.Background(), Task{ID: "zero-budget-" + tc.name, AttemptNo: 1, Payload: rawNoSeed}, func(o Observation) error { obsNoSeed = o; return nil }); err != nil {
				t.Fatal(err)
			}
			var envNoSeed struct {
				Browser webevidence.BrowserResult `json:"browser"`
			}
			_ = json.Unmarshal([]byte(obsNoSeed.Evidence), &envNoSeed)
			if envNoSeed.Browser.StopReason != "cumulative-budget" || envNoSeed.Browser.Requests != 0 {
				t.Fatalf("expected cumulative-budget without valid seed, got %+v", envNoSeed.Browser)
			}
		})
	}

	// 3. Transient failure on one task does not stop the shared helper while a sibling task is in flight.
	makeSiblingPayload := func(path string) []byte {
		p := httpPayload{
			BrowserAssignment: webevidence.BrowserAssignment{
				Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile,
				WebScanOptions:   &webevidence.WebScanOptions{Screenshot: true},
				BrowserCFFSHA256: webevidence.SHA256(nil),
				BrowserURL:       "http://127.0.0.2:18080" + path,
				BrowserConnectIP: "127.0.0.2",
				BrowserHost:      "127.0.0.2:18080",
				BrowserSNI:       "127.0.0.2",
				BrowserDeadline:  time.Now().Add(20 * time.Second),
			},
			Endpoints: []Endpoint{{IP: "127.0.0.2", URL: "http://127.0.0.2:18080" + path, Port: 18080}},
		}
		b, _ := json.Marshal(p)
		return b
	}
	slowDone := make(chan error, 1)
	var slowObs Observation
	go func() {
		slowDone <- a.runBrowserTask(context.Background(), Task{ID: "slow-sibling", AttemptNo: 1, Payload: makeSiblingPayload("/slow-sibling")}, func(o Observation) error {
			slowObs = o
			return nil
		})
	}()
	time.Sleep(30 * time.Millisecond)
	_ = a.runBrowserTask(context.Background(), Task{ID: "fail-transient", AttemptNo: 1, Payload: makeSiblingPayload("/fail-transient")}, func(o Observation) error { return nil })
	if err := <-slowDone; err != nil {
		t.Fatalf("slow sibling task failed: %v", err)
	}
	var envSlow struct {
		Browser webevidence.BrowserResult `json:"browser"`
	}
	_ = json.Unmarshal([]byte(slowObs.Evidence), &envSlow)
	if !envSlow.Browser.Complete || envSlow.Browser.Error != "" {
		t.Fatalf("sibling task was killed by another task's transient failure: %+v", envSlow.Browser)
	}
}
