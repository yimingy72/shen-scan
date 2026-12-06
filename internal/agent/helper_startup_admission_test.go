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
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

func TestHelperStartupHeadroomKeepsRealPressureGates(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	a.active["cold"] = activeTask{typeName: "http", webHelper: true, connectionSlots: 1}
	memoryFixtureSample(a, 2500)
	if !a.canAdmitWork() {
		t.Fatal("bounded cold pool blocked a node with initialization headroom")
	}
	memoryFixtureSample(a, 1100)
	if a.canAdmitWork() {
		t.Fatal("small node lost startup protection")
	}
	memoryFixtureSample(a, 2500)
	a.resources.mu.Lock()
	a.resources.memoryPressureKnown = true
	a.resources.memoryFullAvg10 = memoryPressurePauseAvg10
	a.resources.mu.Unlock()
	if a.canAdmitWork() {
		t.Fatal("headroom bypassed real PSI pressure")
	}
	a.resources.mu.Lock()
	a.resources.memoryFullAvg10 = 0
	a.resources.cpuKnown, a.resources.cpu = true, 100
	a.resources.mu.Unlock()
	if a.canAdmitNativeWork() || !a.canAdmitWork() {
		t.Fatal("native CPU admission must not block the bounded HTTP I/O queue")
	}
	var http, port bool
	for _, types := range a.claimOptions() {
		for _, kind := range types {
			http = http || kind == "http"
			port = port || kind == "port"
		}
	}
	if !http || port {
		t.Fatal("mixed claim allowed a busy port lane or blocked HTTP", a.claimOptions())
	}
	a.portExecutor = "connect"
	if !a.canAdmitNativeWork() {
		t.Fatal("bounded connect lane blocked behind its own CPU usage")
	}
	memoryFixtureSample(a, 0)
	if a.canAdmitNativeWork() {
		t.Fatal("connect lane bypassed the memory floor")
	}
}

// Real helper processes/IPC, controlled memory and active-task records. This
// reproduces admission across cold startup, not SDK peak RSS or a host stall.
func TestHelperStartupAdmission(t *testing.T) {
	binary, dir := memoryIPCHelper(t)
	t.Setenv("WEB_PROBE_BINARY", binary)
	t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
	a := newHTTPXTestAgent(t, "unused")
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	a.browserCapabilityOnce.Do(func() {})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var matches []<-chan error
	t.Cleanup(func() {
		cancel()
		for _, done := range matches {
			<-done
		}
	})
	var claims atomic.Int32
	var heavyClaims atomic.Int32
	beats := make(chan HeartbeatRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/workers/heartbeat":
			var beat HeartbeatRequest
			if err := json.NewDecoder(r.Body).Decode(&beat); err != nil {
				t.Error(err)
			}
			beats <- beat
			fmt.Fprint(w, `{"action":"continue"}`)
		case "/api/tasks/claim":
			claims.Add(1)
			var in struct {
				Phase string   `json:"http_phase"`
				Types []string `json:"types"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			for _, kind := range in.Types {
				if kind == "http" || kind == "poc" {
					heavyClaims.Add(1)
					break
				}
			}
			if in.Phase == "" {
				for _, kind := range in.Types {
					if kind == "http" {
						fmt.Fprint(w, `{"task":{"id":"next-http","type":"http","attempt_no":1}}`)
						return
					}
				}
			}
			fmt.Fprint(w, `{"task":null}`)
		default:
			t.Errorf("unexpected Control path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	a.mu.Lock()
	a.active["first-http"] = activeTask{typeName: "http", webHelper: true, connectionSlots: 1}
	a.mu.Unlock()
	memoryFixtureSample(a, 1100)
	blocked := func(stage string) {
		t.Helper()
		before := heavyClaims.Load()
		if task, err := a.claimAvailable(ctx); task != nil || err != nil || heavyClaims.Load() != before {
			t.Fatalf("%s admitted a heavy task during helper startup: task=%v err=%v claims=%d", stage, task, err, heavyClaims.Load()-before)
		}
	}
	blocked("task registered before helper spawn")
	if _, err := a.runWebHelper(ctx, binary, webevidence.ProbeRequest{Protocol: webevidence.Protocol, ID: "web-first", CFFSHA256: webevidence.SHA256(nil)}); err != nil {
		t.Fatal(err)
	}
	memoryFixtureSample(a, 1100)
	blocked("probe returned before matcher spawn")
	match := func(ctx context.Context, id string) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := a.fingerprints.match(ctx, webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: id, ExpectedBundle: fb.EmbeddedBundle})
			done <- err
			close(done)
		}()
		matches = append(matches, done)
		return done
	}
	done := match(ctx, "busy-cold")
	waitMemoryFile(t, ctx, filepath.Join(dir, "busy-cold.entered"))
	memoryFixtureSample(a, 700)
	blocked("matcher alive but no first reply")
	oldReadStarted := time.Now()
	a.sendHeartbeat(ctx, func() { t.Error("unexpected Agent stop") })
	if beat := <-beats; beat.Metrics["active_tasks"] != float64(1) || beat.Metrics["admission_paused"] != float64(0) || a.canAdmitWork() {
		t.Fatalf("startup blocked native heartbeat or allowed another heavy helper: %+v", beat)
	}
	if err := os.WriteFile(filepath.Join(dir, "busy-cold.release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	blocked("first reply with pre-reply memory sample")
	a.resources.mu.Lock()
	a.resources.updateMemorySampleLocked(oldReadStarted, memoryFixtureBytes(1100), nil)
	a.resources.mu.Unlock()
	blocked("read started during initialization but published after reply")
	memoryFixtureSample(a, 170)
	blocked("fresh low memory after first reply")
	memoryFixtureSample(a, 700)
	if task, err := a.claimAvailable(ctx); err != nil || task == nil || task.ID != "next-http" || a.canAdmitBrowser() {
		t.Fatalf("fresh adequate sample did not restore ordinary admission: task=%v err=%v", task, err)
	}
	// Reserve the second helper before its task goroutine has spawned it.
	a.mu.Lock()
	a.active["second-http"] = activeTask{typeName: "http", webHelper: true, connectionSlots: 1}
	a.mu.Unlock()
	blocked("second reserved probe has not spawned")
	if _, err := a.runWebHelper(ctx, binary, webevidence.ProbeRequest{Protocol: webevidence.Protocol, ID: "web-second", CFFSHA256: webevidence.SHA256(nil)}); err != nil {
		t.Fatal(err)
	}
	blocked("second probe returned before new memory sample")
	memoryFixtureSample(a, 700)
	a.mu.Lock()
	delete(a.active, "second-http")
	a.mu.Unlock()
	done = match(ctx, "busy-warm")
	waitMemoryFile(t, ctx, filepath.Join(dir, "busy-warm.entered"))
	if task, err := a.claimAvailable(ctx); err != nil || task == nil {
		t.Fatalf("warm helper busy state serialized ordinary work: task=%v err=%v", task, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "busy-warm.release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a.fingerprints.stop()
	blocked("matcher exited and readiness was removed with Wait")
	done = match(ctx, "busy-restart")
	waitMemoryFile(t, ctx, filepath.Join(dir, "busy-restart.entered"))
	blocked("replacement matcher must finish its own first IPC")
	if err := os.WriteFile(filepath.Join(dir, "busy-restart.release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	blocked("replacement needs its own post-reply memory sample")
	memoryFixtureSample(a, 700)
	if !a.canAdmitWork() {
		t.Fatal("replacement readiness did not restore admission")
	}
	t.Log("spawn gap, missing matcher, first IPC and second probe gated; post-reply sample required; low memory denied; heartbeat arrived; warm busy matcher allowed concurrent ordinary claim")
}

func TestHelperStartupCancelAndExit(t *testing.T) {
	for _, outcome := range []string{"cancel", "exit"} {
		t.Run(outcome, func(t *testing.T) {
			binary, dir := memoryIPCHelper(t)
			t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
			a := newHTTPXTestAgent(t, "unused")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			taskCtx, stop := context.WithCancelCause(ctx)
			defer stop(nil)
			a.mu.Lock()
			a.active["starting"] = activeTask{typeName: "http", webHelper: true, connectionSlots: 1, cancel: stop}
			a.mu.Unlock()
			id := "exit-cold"
			if outcome == "cancel" {
				id = "busy-cancel"
			}
			done := make(chan error, 1)
			go func() {
				_, err := a.fingerprints.match(taskCtx, webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: id, ExpectedBundle: fb.EmbeddedBundle})
				done <- err
			}()
			waitMemoryFile(t, ctx, filepath.Join(dir, id+".entered"))
			var pid int
			a.resources.tools.mu.Lock()
			for p := range a.resources.tools.processes {
				pid = p
			}
			a.resources.tools.mu.Unlock()
			cause := errors.New("control requested task stop")
			if outcome == "cancel" {
				a.cancelTasks([]string{"starting"}, cause)
			}
			if err := <-done; err == nil || outcome == "cancel" && !errors.Is(err, cause) {
				t.Fatalf("cold helper did not stop: %v", err)
			}
			if pid != 0 && readToolProcess(pid).alive || a.resources.metrics()["fingerprint_processes"] != 0 {
				t.Fatal("cold helper not reaped / tracker retained readiness")
			}
			memoryFixtureSample(a, 1100)
			if a.canAdmitWork() {
				t.Fatal("cancellation/exit confused with active task removal")
			}
			a.mu.Lock()
			delete(a.active, "starting") // runTask removes ownership after executor exit.
			a.mu.Unlock()
			memoryFixtureSample(a, 170)
			if a.canAdmitWork() {
				t.Fatal("low-memory gate weakened after cancellation/exit")
			}
			memoryFixtureSample(a, 700)
			if !a.canAdmitWork() {
				t.Fatal("finished task left a startup reservation behind")
			}
		})
	}
}

func TestHelperStartupCollectionOnlyOptions(t *testing.T) {
	for _, test := range []struct {
		payload string
		allowed bool
	}{
		{`{"endpoints":[{}]}`, false},
		{`{"endpoints":[{}],"web_scan_options":{"active":false,"passive":false}}`, true},
	} {
		t.Run(test.payload, func(t *testing.T) {
			binary, _ := memoryIPCHelper(t)
			t.Setenv("WEB_PROBE_BINARY", binary)
			a := newHTTPXTestAgent(t, "unused")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			warmMemoryWeb(t, a, ctx, binary)
			memoryFixtureSample(a, 700)
			entered, proceed := make(chan struct{}), make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/tasks/options/release" {
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				close(entered)
				<-proceed
				fmt.Fprint(w, `{"released":true}`)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(func() { close(proceed); a.wg.Wait() })
			a.client.baseURL = server.URL
			// Missing authorization deliberately reaches the real bounded release
			// path, keeping the startTask-owned record visible until release ends.
			a.startTask(ctx, Task{ID: "options", Type: "http", Payload: json.RawMessage(test.payload)})
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("task did not reach release")
			}
			if a.canAdmitWork() != test.allowed {
				t.Fatal("collection-only options incorrectly require an unused matcher")
			}
		})
	}
}

func TestHelperStartupReadinessRegistration(t *testing.T) {
	s := newResourceSampler()
	s.tools.read = func(int) toolProcessSample {
		return toolProcessSample{alive: true, identityKnown: true, identity: 1}
	}
	releaseOld := s.trackTool(toolWebProbe, 123)
	readyOld := s.helperReadiness(123)
	releaseOld()
	releaseNew := s.trackTool(toolWebProbe, 123)
	defer releaseNew()
	readyNew := s.helperReadiness(123)
	readyOld()
	s.mu.Lock()
	s.updateMemorySampleLocked(time.Now(), memoryFixtureBytes(1100), nil)
	s.mu.Unlock()
	if s.helpersReady(1, false) {
		t.Fatal("delayed reply marked a replacement registration ready")
	}
	readyNew()
	if s.helpersReady(1, false) {
		t.Fatal("new registration used a pre-reply memory sample")
	}
	s.sample() // Actual /proc read must also satisfy the readiness fence.
	if !s.helpersReady(1, false) {
		t.Fatal("new registration plus a real post-reply sample remained gated")
	}
}
