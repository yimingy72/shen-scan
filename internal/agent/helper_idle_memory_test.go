//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func memoryFixtureSample(a *Agent, available float64) {
	a.resources.mu.Lock()
	a.resources.updateMemorySampleLocked(time.Now(), memoryFixtureBytes(available), nil)
	a.resources.mu.Unlock()
}

func memoryFixtureBytes(available float64) []byte {
	return []byte(fmt.Sprintf("MemTotal: 1778592 kB\nMemAvailable: %.0f kB\n", available*1024))
}

// Publish repeated controlled samples, like the production one-second sampler.
// Values remain synthetic; process/RSS and IPC in these tests remain real.
func startMemoryFixtureSampler(t *testing.T, a *Agent) {
	t.Helper()
	a.resources.readMeminfo = func() ([]byte, error) {
		a.resources.mu.Lock()
		defer a.resources.mu.Unlock()
		if !a.resources.memoryKnown {
			return nil, nil
		}
		return memoryFixtureBytes(a.resources.memoryAvailable), nil
	}
	a.resources.readMemoryPressure = func() ([]byte, error) { return []byte("full avg10=0.00\n"), nil }
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				a.resources.mu.Lock()
				if a.resources.memoryKnown {
					a.resources.updateMemorySampleLocked(time.Now(), memoryFixtureBytes(a.resources.memoryAvailable), nil)
				}
				a.resources.mu.Unlock()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
}

// Only call when no request/reclaimer is running. Borrow every token before
// returning any so each pool member is inspected exactly once.
func memoryFixtureProcesses(a *Agent) []*exec.Cmd {
	var processes []*webProbeProcess
	var commands []*exec.Cmd
	for i := 0; i < cap(a.webProbes); i++ {
		p := <-a.webProbes
		processes = append(processes, p)
		if p.cmd != nil {
			commands = append(commands, p.cmd)
		}
	}
	for _, p := range processes {
		a.webProbes <- p
	}
	if a.fingerprints.cmd != nil {
		commands = append(commands, a.fingerprints.cmd)
	}
	return commands
}

// Real built helpers load the bundled production SDK corpus and do real loopback
// HTTP via Agent-owned admission IPC. Only host memory samples and Control's task
// queue are synthetic; RSS and process exit are read from actual child processes.
func TestHelperMemoryPressureRealWarmCycles(t *testing.T) {
	binary, fingerprint := os.Getenv("TEST_WEB_PROBE_BINARY"), os.Getenv("TEST_FINGERPRINT_BINARY")
	if binary == "" || fingerprint == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY and TEST_FINGERPRINT_BINARY to built helpers")
	}
	t.Setenv("WEB_PROBE_BINARY", binary)
	t.Setenv("FINGERPRINT_WORKER_BINARY", fingerprint)
	a := newHTTPXTestAgent(t, "unused")
	startMemoryFixtureSampler(t, a)
	a.workerID = "memory-fixture"
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	a.browserCapabilityOnce.Do(func() {})
	defer a.browser.stop()
	browserBinary, _ := memoryIPCHelper(t)
	rules := []rulelib.Rule{httpxRule("fixture", "Fixture", true, `{"html":["fixture-marker"]}`)}
	if path := os.Getenv("TEST_WEB_CFF_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var corpus struct {
			Apps map[string]json.RawMessage `json:"apps"`
		}
		if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Apps) < 7000 {
			t.Fatal("expected full Wappalyzer corpus", err)
		}
		var names []string
		for name := range corpus.Apps {
			names = append(names, name)
		}
		sort.Strings(names)
		for n, name := range names {
			rules = append(rules, httpxRule(fmt.Sprint("corpus-", n), name, true, string(corpus.Apps[name])))
		}
		t.Logf("real Wappalyzer corpus apps=%d bytes=%d SHA256=%s", len(corpus.Apps), len(raw), webevidence.SHA256(raw))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var requests, grants, claims atomic.Int32
	var browserQueued atomic.Bool
	var mu sync.Mutex
	seen := map[string]int{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<title>Warm corpus</title>fixture-marker<meta name="generator" content="WordPress 6.4"><script src="/wp-includes/fixture.js"></script>`)
	}))
	defer target.Close()
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tasks/claim" {
			var in struct {
				Phase string `json:"http_phase"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			if in.Phase == "browser" && browserQueued.Swap(false) {
				n := claims.Add(1)
				fmt.Fprintf(w, `{"task":{"id":"browser-%d","type":"http","attempt_no":1,"payload":{"phase":"browser"}}}`, n)
			} else {
				fmt.Fprint(w, `{"task":null}`)
			}
			return
		}
		grants.Add(1)
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(500 * time.Millisecond)})
	}))
	defer control.Close()
	a.client.baseURL = control.URL
	observations, browserObservations := 0, 0
	for cycle := 0; cycle < 3; cycle++ {
		memoryFixtureSample(a, 1400)
		payload := httpPayload{Rules: rules}
		for entry := 0; entry < 2; entry++ {
			key := fmt.Sprintf("/%d/%d", cycle, entry)
			payload.Endpoints = append(payload.Endpoints, Endpoint{URL: target.URL + key, WorkKey: key})
		}
		if err := a.runWebProbe(a.withHTTPBudget(ctx, Task{ID: fmt.Sprint("http-", cycle), AttemptNo: 1}), Task{}, payload, binary, func(o Observation) error {
			if o.Error != "" || o.StatusCode != 200 || len(o.Technologies) == 0 {
				return fmt.Errorf("incomplete warm response: %+v", o)
			}
			observations++
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		commands := memoryFixtureProcesses(a)
		metrics := a.resources.metrics()
		if len(commands) != 3 || metrics["web_probe_processes"] != 2 || metrics["fingerprint_processes"] != 1 {
			t.Fatalf("not warm: %v", metrics)
		}
		var pids []int
		for _, cmd := range commands {
			pids = append(pids, cmd.Process.Pid)
		}
		t.Logf("utc=%s cycle=%d warm pids=%v web_rss_mib=%v fingerprint_rss_mib=%v real_host=%v", time.Now().UTC().Format(time.RFC3339Nano), cycle, pids, metrics["web_probe_rss_mib"], metrics["fingerprint_rss_mib"], realMemoryFixtureMetrics())
		// Keep warmed helpers in the normal memory path, without claiming a browser.
		if task, err := a.claimAvailable(ctx); err != nil || task != nil {
			t.Fatal(task, err)
		}
		if !a.canAdmitBrowser() || len(memoryFixtureProcesses(a)) != 3 {
			t.Fatal("normal admission changed")
		}
		memoryFixtureSample(a, 170)
		started := time.Now()
		for poll := 0; poll < 3; poll++ {
			if task, err := a.claimAvailable(ctx); err != nil || task != nil {
				t.Fatalf("must not admit using stale low sample: %v %v", task, err)
			}
		}
		metrics = a.resources.metrics()
		if metrics["web_probe_processes"] != 0 || metrics["fingerprint_processes"] != 0 || len(a.webProbes) != cap(a.webProbes) {
			t.Fatalf("idle helpers prevent progress: %v pool=%d/%d", metrics, len(a.webProbes), cap(a.webProbes))
		}
		for _, cmd := range commands {
			if cmd.ProcessState == nil || readToolProcess(cmd.Process.Pid).alive {
				t.Fatalf("PID %d was not reaped", cmd.Process.Pid)
			}
		}
		// Reclamation itself is not proof of adequate RAM. Remain denied until a
		// later (synthetic here, /proc/meminfo in production) sample meets 420 MiB.
		memoryFixtureSample(a, 400)
		if a.canAdmitBrowser() {
			t.Fatal("browser floor lowered")
		}
		memoryFixtureSample(a, 1100)
		browserQueued.Store(true)
		task, err := a.claimAvailable(ctx)
		if err != nil || task == nil || task.ID != fmt.Sprintf("browser-%d", cycle+1) || !browserTask(task.Payload) {
			t.Fatalf("browser did not progress: %v %v", task, err)
		}
		if time.Since(started) > 3*time.Second {
			t.Fatal("idle reclamation blocked claim loop")
		}
		t.Logf("utc=%s cycle=%d reaped=3 claim=%s elapsed=%s real_host=%v", time.Now().UTC().Format(time.RFC3339Nano), cycle, task.ID, time.Since(started), realMemoryFixtureMetrics())
		// Real browser task/IPC/admission, but a deterministic Python renderer:
		// this proves HTTP -> browser execution -> HTTP progress, not Chrome RAM.
		browserURL := fmt.Sprintf("%s/browser-%d", target.URL, cycle)
		browserPayload := httpPayload{BrowserAssignment: webevidence.BrowserAssignment{Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile, BrowserURL: browserURL, BrowserConnectIP: "127.0.0.1", BrowserDeadline: time.Now().Add(time.Minute), BrowserCFFSHA256: webevidence.SHA256(nil), WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}}, Endpoints: []Endpoint{{URL: browserURL, WorkKey: task.ID}}}
		task.Payload, _ = json.Marshal(browserPayload)
		t.Setenv("WEB_PROBE_BINARY", browserBinary)
		if err := a.runBrowserTask(ctx, *task, func(o Observation) error {
			var envelope struct {
				Browser webevidence.BrowserResult `json:"browser"`
			}
			if err := json.Unmarshal([]byte(o.Evidence), &envelope); err != nil {
				return err
			}
			if !envelope.Browser.Complete || envelope.Browser.Requests != 1 || envelope.Browser.PermitGrants == nil || *envelope.Browser.PermitGrants != 1 {
				return fmt.Errorf("incomplete browser IPC: %s", o.Evidence)
			}
			browserObservations++
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("WEB_PROBE_BINARY", binary)
	}
	mu.Lock()
	defer mu.Unlock()
	for path, count := range seen {
		if path != "/favicon.ico" && count != 1 {
			t.Fatalf("duplicate request %s: %d", path, count)
		}
	}
	if observations != 6 || browserObservations != 3 || claims.Load() != 3 || requests.Load() != 15 || grants.Load() != 15 || len(seen) != 10 {
		t.Fatalf("lost/duplicate work: observations=%d claims=%d requests=%d grants=%d paths=%v", observations, claims.Load(), requests.Load(), grants.Load(), seen)
	}
	t.Logf("cycles=3 HTTP_observations=%d browser_observations=%d browser_claims=%d target_requests=%d central_grants=%d", observations, browserObservations, claims.Load(), requests.Load(), grants.Load())
}

func realMemoryFixtureMetrics() map[string]any {
	s := newResourceSampler()
	s.sample()
	m := s.metrics()
	return map[string]any{"mem_total_mib": m["mem_total_mib"], "mem_available_mib": m["mem_available_mib"], "test_process_rss_mib": m["agent_rss_mib"]}
}
