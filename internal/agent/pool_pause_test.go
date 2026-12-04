package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func poolPauseTestAgent(t *testing.T, controlURL string) *Agent {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "no-helper")
	t.Setenv("WEB_PROBE_BINARY", missing)
	a, err := New(Config{ControlURL: controlURL, JoinToken: "fixture-join", InstanceID: "pool-pause",
		Hostname: "fixture", SessionID: "same-process-session", PortExecutor: "connect", MetadataURL: "off",
		NmapBinary: missing, NucleiBinary: missing, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func poolPauseHeartbeatControl(t *testing.T) (string, chan<- HeartbeatResponse) {
	t.Helper()
	replies := make(chan HeartbeatResponse, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(<-replies)
	}))
	t.Cleanup(server.Close)
	return server.URL, replies
}

func TestAgentPoolPauseResume(t *testing.T) {
	url, replies := poolPauseHeartbeatControl(t)
	a := poolPauseTestAgent(t, url)
	send := func(out HeartbeatResponse) {
		replies <- out
		a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
	}
	pause := HeartbeatResponse{Action: "drain", Reason: "worker pool disabled"}
	resume := HeartbeatResponse{Action: "continue"}
	send(pause)
	if status, _, deadline := a.snapshot(); status != "draining" || deadline != nil || len(a.claimOptions()) != 0 || a.canAdmitBrowser() {
		t.Fatal("pool pause must block both claim lanes without a termination deadline")
	}
	send(HeartbeatResponse{})
	if status, _, _ := a.snapshot(); status != "draining" {
		t.Fatal("response without explicit continue resumed the Agent")
	}
	send(resume)
	if status, _, _ := a.snapshot(); status != "ready" || len(a.claimOptions()) == 0 {
		t.Fatal("continue did not resume pool-paused Agent")
	}
	select {
	case <-a.taskFinished:
	default:
		t.Fatal("resume did not wake the blocked Run loop")
	}
	send(resume)
	select {
	case <-a.taskFinished:
		t.Fatal("duplicate continue produced another wakeup")
	default:
	}
	// A completion already queued is also a sufficient wakeup. Resuming must
	// not block on the full channel, and active work must still report running.
	a.active["active"] = activeTask{typeName: "service"}
	a.taskFinished <- struct{}{}
	send(pause)
	send(resume)
	if status, current, _ := a.snapshot(); status != "running" || current != "active" {
		t.Fatal("resume lost active work")
	}
}

func TestAgentPoolPausePermanentDrain(t *testing.T) {
	deadline := time.Now().Add(-time.Second).UTC()
	for _, reason := range []string{"metadata", "forced", "quota isolation", "", "worker pool disabled ", "deadline", "continue deadline", "stop"} {
		t.Run(reason, func(t *testing.T) {
			url, replies := poolPauseHeartbeatControl(t)
			a := poolPauseTestAgent(t, url)
			stops := 0
			send := func(out HeartbeatResponse) {
				replies <- out
				a.sendHeartbeat(context.Background(), func() { stops++ })
			}
			pause := HeartbeatResponse{Action: "drain", Reason: "worker pool disabled"}
			send(pause)
			out := HeartbeatResponse{Action: "drain", Reason: reason}
			switch reason {
			case "metadata":
				metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, deadline.Format(time.RFC3339Nano))
				}))
				defer metadata.Close()
				a.cfg.MetadataURL = metadata.URL
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				a.metadataLoop(ctx)
			case "deadline", "continue deadline":
				out = pause
				out.StopDeadline = &deadline
				if reason == "continue deadline" {
					out.Action = "continue"
				}
				send(out)
			case "stop":
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				a.active["active"] = activeTask{cancel: cancel}
				send(HeartbeatResponse{Action: "stop", Reason: "fixture stop"})
				if ctx.Err() == nil || stops != 1 {
					t.Fatal("stop did not cancel active work and Run")
				}
			default:
				send(out)
			}
			_, _, before := a.snapshot()
			if reason == "metadata" || reason == "deadline" || reason == "continue deadline" {
				if before == nil || !before.Equal(deadline) {
					t.Fatal("termination deadline was not recorded")
				}
			}
			// Pause must not downgrade an earlier permanent drain either.
			send(HeartbeatResponse{Action: "continue"})
			send(pause)
			send(HeartbeatResponse{Action: "continue"})
			status, _, after := a.snapshot()
			if status != "draining" || len(a.claimOptions()) != 0 || a.canAdmitBrowser() {
				t.Fatal("continue resurrected a permanently drained Agent")
			}
			if (before == nil) != (after == nil) || (before != nil && !before.Equal(*after)) {
				t.Fatal("continue changed termination deadline")
			}
		})
	}
}

func TestAgentPoolPauseDrainRace(t *testing.T) {
	url, replies := poolPauseHeartbeatControl(t)
	for i := 0; i < 32; i++ {
		a := poolPauseTestAgent(t, url)
		var wg sync.WaitGroup
		for _, out := range []HeartbeatResponse{{Action: "drain", Reason: "worker pool disabled"}, {Action: "continue"}} {
			wg.Add(1)
			go func(out HeartbeatResponse) {
				defer wg.Done()
				replies <- out
				a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
			}(out)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.setDraining(nil) // Same permanent transition used by metadata.
			_, _, _ = a.snapshot()
			_ = a.claimOptions()
		}()
		wg.Wait()
		replies <- HeartbeatResponse{Action: "continue"}
		a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
		if status, _, _ := a.snapshot(); status != "draining" || a.canAdmitWork() {
			t.Fatal("concurrent pool pause/continue overwrote permanent drain")
		}
	}
}

func TestAgentPoolPauseRunCancellation(t *testing.T) {
	var claims atomic.Int32
	heartbeat := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/workers/register":
			_, _ = io.WriteString(w, `{"worker_id":"fixture","worker_token":"fixture","heartbeat_seconds":60}`)
		case "/api/workers/heartbeat":
			_, _ = io.WriteString(w, `{"action":"drain","reason":"worker pool disabled"}`)
			heartbeat <- struct{}{}
		case "/api/tasks/claim":
			claims.Add(1)
			_, _ = io.WriteString(w, `{"task":null}`)
		}
	}))
	defer server.Close()
	a := poolPauseTestAgent(t, server.URL)
	// Enter pause through the real heartbeat producer before starting Run.
	a.sendHeartbeat(context.Background(), func() { t.Error("unexpected stop") })
	<-heartbeat
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	select {
	case <-heartbeat:
	case <-time.After(time.Second):
		t.Fatal("Run did not send its initial heartbeat")
	}
	select {
	case err := <-done:
		t.Fatalf("Run escaped pause: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	if claims.Load() != 0 || len(a.taskFinished) != 0 {
		t.Fatal("paused Run issued claims or generated wakeups")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("paused Run did not exit on cancellation")
	}
}
