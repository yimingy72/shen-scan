//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

// The active task is paused between IPC calls: both real child processes are
// idle, but it can borrow them again. Memory is controlled, not an SDK/OOM replay.
func TestHelperReclaimRetainsActiveHTTP(t *testing.T) {
	binary, _ := memoryIPCHelper(t)
	t.Setenv("WEB_PROBE_BINARY", binary)
	t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
	a := newHTTPXTestAgent(t, "unused")
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	a.browserCapabilityOnce.Do(func() {})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reuse := func(id string) {
		t.Helper()
		if _, err := a.runWebHelper(ctx, binary, webevidence.ProbeRequest{Protocol: webevidence.Protocol, ID: id, CFFSHA256: webevidence.SHA256(nil)}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.fingerprints.match(ctx, webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: id, ExpectedBundle: fb.EmbeddedBundle}); err != nil {
			t.Fatal(err)
		}
	}
	reuse("warm")
	reuse("warm-second-web")
	original := memoryFixtureProcesses(a)
	if len(original) != 3 {
		t.Fatal("expected both web processes and fingerprint process warm")
	}
	taskCtx, stopTask := context.WithCancelCause(ctx)
	defer stopTask(nil)
	a.mu.Lock()
	a.active["in-flight-http"] = activeTask{typeName: "http", cancel: stopTask, webHelper: true, connectionSlots: 1}
	a.mu.Unlock()
	var claims atomic.Int32
	beats := make(chan HeartbeatRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/workers/heartbeat" {
			var beat HeartbeatRequest
			if err := json.NewDecoder(r.Body).Decode(&beat); err != nil {
				t.Error(err)
			}
			beats <- beat
			fmt.Fprint(w, `{"action":"continue"}`)
			return
		}
		claims.Add(1)
		fmt.Fprint(w, `{"task":null}`)
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	memoryFixtureSample(a, 240.69140625)
	if a.reclaimIdleHelpers() {
		t.Fatal("reclaimed helpers still reusable by an active HTTP task; creates a cold-start admission window")
	}
	if task, err := a.claimAvailable(ctx); task != nil || err != nil || claims.Load() != 0 {
		t.Fatalf("low memory admitted work: task=%v err=%v claims=%d", task, err, claims.Load())
	}
	a.sendHeartbeat(ctx, func() { t.Error("unexpected Agent stop") })
	select {
	case beat := <-beats:
		if beat.Metrics["active_tasks"] != float64(1) || beat.Metrics["admission_paused"] != float64(1) || beat.Metrics["idle_helpers_reclaimed_total"] != float64(0) || beat.Metrics["mem_available_mib"] != float64(240.69140625) {
			t.Fatalf("heartbeat lost active/pressure state: %+v", beat)
		}
	default:
		t.Fatal("heartbeat did not reach Control")
	}
	// A later adequate sample still permits ordinary concurrency; no global task
	// serialization or raised memory floor is introduced by retaining helpers.
	memoryFixtureSample(a, 700)
	if task, err := a.claimAvailable(ctx); task != nil || err != nil || claims.Load() == 0 || a.canAdmitBrowser() {
		t.Fatalf("ordinary/browser admission changed: task=%v err=%v claims=%d", task, err, claims.Load())
	}
	reuse("reuse")
	reuse("reuse-second-web")
	current := memoryFixtureProcesses(a)
	if len(current) != 3 || current[0] != original[0] || current[1] != original[1] || current[2] != original[2] {
		t.Fatal("active task had to cold-start helpers")
	}
	stop := errors.New("control requested task stop")
	a.cancelTasks([]string{"in-flight-http"}, stop)
	if !errors.Is(context.Cause(taskCtx), stop) {
		t.Fatal("task stop was not delivered")
	}
	memoryFixtureSample(a, 400)
	if a.reclaimIdleHelpers() {
		t.Fatal("cancellation alone does not establish task exit")
	}
	// Model runTask's deferred removal only after execution has actually ended.
	a.mu.Lock()
	delete(a.active, "in-flight-http")
	a.active["unrelated-port"] = activeTask{typeName: "port", cancel: stopTask}
	a.mu.Unlock()
	if !a.reclaimIdleHelpers() || a.idleHelpersReclaimed.Load() != 3 {
		t.Fatal("helpers not reclaimed after HTTP task exit")
	}
	for _, cmd := range original {
		if cmd.ProcessState == nil || readToolProcess(cmd.Process.Pid).alive {
			t.Fatalf("helper %d not reaped", cmd.Process.Pid)
		}
	}
	if len(memoryFixtureProcesses(a)) != 0 || len(a.webProbes) != cap(a.webProbes) {
		t.Fatal("reclamation leaked processes or slots")
	}
	t.Log("active HTTP retained/reused warm PIDs; low memory denied claims while heartbeat arrived; cancellation retained ownership until exit; exit reclaimed all three helpers despite unrelated port task")
}
