//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

// A real IPC process with a small touched allocation, a descendant, and a gated
// reply. This tests lifetime ownership; it does not emulate SDK or Chrome RSS.
func memoryIPCHelper(t *testing.T) (binary, dir string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	binary = filepath.Join(dir, "helper")
	script := `#!` + python + `
import json,sys,os,time,subprocess,urllib.request
from pathlib import Path
root=Path(` + strconv.Quote(dir) + `)
if '--capabilities' in sys.argv:
    print(json.dumps({'request_admission':'loopback-v2','stream_protocol':'jsonl-item-v1'})); sys.exit(0)
child=subprocess.Popen(['/bin/sleep','120'])
allocation=bytearray(b'x'*(8*1024*1024))
with open(root/'processes','a') as f: f.write(str(os.getpid())+' '+str(child.pid)+' '+os.getcwd()+'\n')
for line in sys.stdin:
    p=json.loads(line); ident=p['id']
    with open(root/'requests','a') as f: f.write(ident+'\n')
    (root/(ident+'.entered')).touch()
    if ident.startswith('busy'):
        while not (root/(ident+'.release')).exists(): time.sleep(.002)
    if ident.startswith('exit'):
        child.terminate(); child.wait(); sys.exit(3)
    if '--browser-worker' in sys.argv:
        data=json.dumps({'id':ident,'url':p['url'],'request_seq':1}).encode()
        req=urllib.request.Request(p['admission_url'],data,{'Authorization':'Bearer '+p['admission_token'],'Content-Type':'application/json'})
        with urllib.request.urlopen(req) as response: json.load(response)
        with urllib.request.urlopen(p['url']) as response: response.read()
        result={k:p[k] for k in ['id','protocol','profile','identity','parent','cff_sha256']}
        result.update(requests=1,complete=True,engine='synthetic-browser-ipc',js_dom_enabled=False)
    elif 'response' in p:
        result={'id':ident,'protocol':p['protocol'],'bundle':p['expected_bundle']}
    else:
        result={'id':ident,'protocol':p['protocol'],'cff_sha256':p['cff_sha256'],'response':{'status_code':200}}
    print(json.dumps(result),flush=True)
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return binary, dir
}

func waitMemoryFile(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture gate timeout", path)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestHelperMemoryPressureBusyCancelExitAndRaces(t *testing.T) {
	binary, dir := memoryIPCHelper(t)
	t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
	a := newHTTPXTestAgent(t, "unused")
	startMemoryFixtureSampler(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	web := func(ctx context.Context, id string) error {
		raw, err := a.runWebHelper(ctx, binary, webevidence.ProbeRequest{Protocol: webevidence.Protocol, ID: id, CFFSHA256: webevidence.SHA256(nil)})
		var out webevidence.ProbeResult
		if err == nil && (json.Unmarshal(raw, &out) != nil || out.ID != id) {
			return fmt.Errorf("lost web identity %s", id)
		}
		return err
	}
	match := func(ctx context.Context, id string) error {
		out, err := a.fingerprints.match(ctx, webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: id, ExpectedBundle: fb.EmbeddedBundle})
		if err == nil && out.ID != id {
			return fmt.Errorf("lost matcher identity %s", id)
		}
		return err
	}
	for _, id := range []string{"warm-web-1", "warm-web-2"} {
		if err := web(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := match(ctx, "warm-match"); err != nil {
		t.Fatal(err)
	}
	initial := memoryFixtureProcesses(a)
	if len(initial) != 3 {
		t.Fatal("expected 3 warm processes")
	}
	busyCtx, cancelBusy := context.WithCancel(ctx)
	defer cancelBusy()
	webDone, matchDone := make(chan error, 1), make(chan error, 1)
	go func() { webDone <- web(busyCtx, "busy-web") }()
	go func() { matchDone <- match(ctx, "busy-match") }()
	waitMemoryFile(t, ctx, filepath.Join(dir, "busy-web.entered"))
	waitMemoryFile(t, ctx, filepath.Join(dir, "busy-match.entered"))
	memoryFixtureSample(a, 170)
	start := time.Now()
	if task, err := a.claimAvailable(ctx); task != nil || err != nil {
		t.Fatal(task, err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("reclaimer waited for busy IPC")
	}
	if m := a.resources.metrics(); m["tools_processes"] != 2 || m["fingerprint_processes"] != 1 || m["web_probe_processes"] != 1 {
		t.Fatalf("busy process killed or idle retained: %v", m)
	}
	select {
	case err := <-matchDone:
		t.Fatalf("busy matcher interrupted: %v", err)
	default:
	}
	queuedCtx, cancelQueued := context.WithCancel(ctx)
	cancelQueued()
	if err := match(queuedCtx, "queued-canceled"); !errors.Is(err, context.Canceled) {
		t.Fatal("queued cancel", err)
	}
	cancelBusy()
	if err := <-webDone; !errors.Is(err, context.Canceled) {
		t.Fatal("busy cancel", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "busy-match.release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-matchDone; err != nil {
		t.Fatal("peer matcher lost", err)
	}
	// Race pressure passes against borrowing, completion, cancellation and lazy
	// initialization. Actual requests/replies and journal counts fence duplication.
	var wg sync.WaitGroup
	stopReaping, reapingDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(reapingDone)
		for {
			select {
			case <-stopReaping:
				return
			case <-time.After(time.Millisecond):
				a.claimAvailable(ctx)
			}
		}
	}()
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := 0; n < 10; n++ {
				id := fmt.Sprintf("race-%d-%d", worker, n)
				var err error
				if worker%2 == 0 {
					err = web(ctx, id)
				} else {
					err = match(ctx, id)
				}
				if err != nil {
					t.Error(id, err)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(stopReaping)
	<-reapingDone
	if err := web(ctx, "exit-web"); err == nil {
		t.Fatal("unexpected web success on process exit")
	}
	if err := match(ctx, "exit-match"); err == nil {
		t.Fatal("unexpected matcher success on process exit")
	}
	if err := web(ctx, "recovered-web"); err != nil {
		t.Fatal(err)
	}
	if err := match(ctx, "recovered-match"); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 20; n++ {
		if err := match(queuedCtx, "idle-canceled"); !errors.Is(err, context.Canceled) {
			t.Fatal("idle canceled request", err)
		}
	}
	a.stopWebProbes()
	a.fingerprints.stop()
	if m := a.resources.metrics(); m["tools_processes"] != 0 || len(a.webProbes) != cap(a.webProbes) {
		t.Fatalf("shutdown leak/pool drift: %v pool=%d", m, len(a.webProbes))
	}
	journal, err := os.ReadFile(filepath.Join(dir, "requests"))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, id := range strings.Fields(string(journal)) {
		counts[id]++
	}
	if len(counts) != 49 {
		t.Fatalf("lost/extra IPC requests: got=%d counts=%v", len(counts), counts)
	}
	for id, n := range counts {
		if n != 1 {
			t.Fatalf("duplicate %s: %d", id, n)
		}
	}
	if counts["queued-canceled"] != 0 {
		t.Fatal("canceled queue item executed")
	}
	processes, err := os.ReadFile(filepath.Join(dir, "processes"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(processes)), "\n") {
		fields := strings.Fields(line)
		for _, field := range fields[:2] {
			pid, _ := strconv.Atoi(field)
			deadline := time.Now().Add(time.Second)
			for readToolProcess(pid).alive && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if readToolProcess(pid).alive {
				t.Errorf("live owned process/descendant %d", pid)
			}
		}
		// Fingerprint has no temporary working directory; web probe dirs must go.
		if strings.Contains(fields[2], "shen-web-") {
			if _, err := os.Stat(fields[2]); !os.IsNotExist(err) {
				t.Error("web temporary directory retained", fields[2])
			}
		}
	}
	t.Logf("IPC requests=49 unique=49 success=46 canceled=1 exited=2 queued_canceled=0 pool=%d/%d process_families=%d live_owned_processes=0", len(a.webProbes), cap(a.webProbes), len(strings.Split(strings.TrimSpace(string(processes)), "\n")))
}

func TestHelperMemoryPressureThresholdsAndHeartbeat(t *testing.T) {
	binary, _ := memoryIPCHelper(t)
	t.Setenv("WEB_PROBE_BINARY", binary)
	a := newHTTPXTestAgent(t, "unused")
	startMemoryFixtureSampler(t, a)
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	a.browserCapabilityOnce.Do(func() {})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, id := range []string{"warm1", "warm2"} {
		if _, err := a.runWebHelper(ctx, binary, webevidence.ProbeRequest{Protocol: webevidence.Protocol, ID: id, CFFSHA256: webevidence.SHA256(nil)}); err != nil {
			t.Fatal(err)
		}
	}
	original := memoryFixtureProcesses(a)
	var heartbeat HeartbeatRequest
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/workers/heartbeat" {
			json.NewDecoder(r.Body).Decode(&heartbeat)
			fmt.Fprint(w, `{"action":"continue"}`)
		} else {
			fmt.Fprint(w, `{"task":null}`)
		}
	}))
	defer control.Close()
	a.client.baseURL = control.URL
	// Unknown memory retains the existing behavior and never purges a cache.
	for _, available := range []float64{-1, 768, 1400} {
		if available >= 0 {
			memoryFixtureSample(a, available)
		}
		if _, err := a.claimAvailable(ctx); err != nil {
			t.Fatal(err)
		}
		current := memoryFixtureProcesses(a)
		if len(current) != 2 || current[0] != original[0] || current[1] != original[1] {
			t.Fatal("normal/unknown memory restarted helpers")
		}
	}
	memoryFixtureSample(a, 400) // ordinary tasks allowed; browser still blocked.
	if _, err := a.claimAvailable(ctx); err != nil {
		t.Fatal(err)
	}
	if len(memoryFixtureProcesses(a)) != 0 || a.canAdmitBrowser() || !a.canAdmitWork() {
		t.Fatal("wrong browser-only pressure behavior")
	}
	a.sendHeartbeat(ctx, func() { t.Error("unexpected stop") })
	if heartbeat.Metrics["browser_memory_paused"] != float64(1) || heartbeat.Metrics["idle_helpers_reclaimed_total"] != float64(2) || heartbeat.Metrics["mem_available_mib"] != float64(400) {
		t.Fatalf("missing reason / invented memory: %+v", heartbeat.Metrics)
	}
	memoryFixtureSample(a, 170)
	for n := 0; n < 3; n++ {
		if task, err := a.claimAvailable(ctx); task != nil || err != nil {
			t.Fatal(task, err)
		}
	}
	a.sendHeartbeat(ctx, func() { t.Error("unexpected stop") })
	if heartbeat.Metrics["admission_paused"] != float64(1) || heartbeat.Metrics["browser_memory_paused"] != float64(1) || a.canAdmitWork() {
		t.Fatal("insufficient memory must remain refused", heartbeat.Metrics)
	}
	t.Logf("unknown/768/1400 retained PIDs; 400 reclaimed=2 browser_memory_paused=1; 170 admission_paused=1; no fabricated RAM")
}

func TestTwoGiBNodeBrowserMemoryAdmissionAndFingerprintReclaim(t *testing.T) {
	binary, _ := memoryIPCHelper(t)
	t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
	a := newHTTPXTestAgent(t, "unused")
	startMemoryFixtureSampler(t, a)
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	a.browserCapabilityOnce.Do(func() {})
	var heartbeat HeartbeatRequest
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/workers/heartbeat" {
			json.NewDecoder(r.Body).Decode(&heartbeat)
			fmt.Fprint(w, `{"action":"continue"}`)
		} else {
			fmt.Fprint(w, `{"task":null}`)
		}
	}))
	defer control.Close()
	a.client.baseURL = control.URL

	// Warm a fingerprint-worker process at 1737 MiB MemTotal / 500 MiB MemAvailable.
	memoryFixtureSample(a, 500)
	if _, err := a.fingerprints.match(context.Background(), webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: "fp-warm", ExpectedBundle: fb.EmbeddedBundle}); err != nil {
		t.Fatal(err)
	}
	if a.fingerprints.cmd == nil {
		t.Fatal("expected fingerprint-worker to be warm")
	}

	// At MemAvailable=500MiB: 1 browser context is admitted, browser_memory_paused=0,
	// 2+ contexts stay capped at 1 (<1024MiB), and idle fingerprint-worker is reclaimed for browser.
	if !a.canAdmitBrowser() || browserConcurrency(500) != 1 || browserConcurrency(900) != 1 || browserConcurrency(1536) != 2 {
		t.Fatalf("unexpected 2GiB browser admission/concurrency: admit=%t c500=%d c900=%d c1536=%d",
			a.canAdmitBrowser(), browserConcurrency(500), browserConcurrency(900), browserConcurrency(1536))
	}
	a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
	if heartbeat.Metrics["browser_memory_paused"] != float64(0) {
		t.Fatalf("expected browser_memory_paused=0 at 500MiB, got %v", heartbeat.Metrics["browser_memory_paused"])
	}
	if !a.reclaimIdleFingerprintsForBrowser() || a.fingerprints.cmd != nil {
		t.Fatal("expected idle fingerprint-worker to be reclaimed before browser execution")
	}

	// Below 420 MiB (<420MiB): browser admission pauses protectively.
	memoryFixtureSample(a, 400)
	if a.canAdmitBrowser() {
		t.Fatal("expected MemAvailable=400MiB (<420MiB) to pause browser admission")
	}
	a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
	if heartbeat.Metrics["browser_memory_paused"] != float64(1) {
		t.Fatalf("expected browser_memory_paused=1 at 400MiB, got %v", heartbeat.Metrics["browser_memory_paused"])
	}
}

func TestBrowserReclaimNoNestedRLockDeadlockWithWriter(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	startMemoryFixtureSampler(t, a)
	memoryFixtureSample(a, 500)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Exercise sequential reclaimIdleFingerprintsForBrowser() -> helperHTTPExecution()
	// ordering while a concurrent writer (like quiesceHTTPHelpers) acquires Lock().
	stopWriter := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-stopWriter:
				return
			default:
				a.httpHelpers.Lock()
				time.Sleep(time.Millisecond)
				a.httpHelpers.Unlock()
			}
		}
	}()

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 32; i++ {
			a.reclaimIdleFingerprintsForBrowser()
			endOwner, err := a.helperHTTPExecution(ctx, "93.184.216.34")
			if err != nil {
				done <- err
				return
			}
			endOwner()
		}
		done <- nil
	}()

	select {
	case err := <-done:
		close(stopWriter)
		<-writerDone
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		close(stopWriter)
		t.Fatal("deadlock waiting for reclaimIdleFingerprintsForBrowser + helperHTTPExecution under writer contention")
	}
}
