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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

type memoryClaimReply struct {
	task *Task
	err  error
}

func memoryClaimAsync(a *Agent, ctx context.Context) <-chan memoryClaimReply {
	done := make(chan memoryClaimReply, 1)
	go func() { task, err := a.claimAvailable(ctx); done <- memoryClaimReply{task, err} }()
	return done
}

func waitMemorySampleWaiter(t *testing.T, ctx context.Context, s *resourceSampler) {
	t.Helper()
	for {
		s.mu.Lock()
		waiting := s.memoryUpdated != nil
		s.mu.Unlock()
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("memory waiter not reached")
		case <-time.After(time.Millisecond):
		}
	}
}

func assertMemoryClaimBlocked(t *testing.T, done <-chan memoryClaimReply) {
	t.Helper()
	select {
	case reply := <-done:
		t.Fatalf("claim escaped before post-reclaim sample: %+v", reply)
	case <-time.After(10 * time.Millisecond):
	}
}

func memoryClaimControl(t *testing.T, a *Agent) (*atomic.Int32, *atomic.Int32) {
	t.Helper()
	// These fixtures control MemAvailable, independently of host PSI/load.
	a.resources.readMemoryPressure = func() ([]byte, error) { return []byte("full avg10=0.00\n"), nil }
	ordinary, browser := &atomic.Int32{}, &atomic.Int32{}
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Phase string   `json:"http_phase"`
			Types []string `json:"types"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Phase == "browser" {
			browser.Add(1)
			fmt.Fprint(w, `{"task":{"id":"queued-browser","type":"http","attempt_no":1,"payload":{"phase":"browser"}}}`)
			return
		}
		for _, kind := range in.Types {
			if kind == "http" {
				n := ordinary.Add(1)
				fmt.Fprintf(w, `{"task":{"id":"ordinary-%d","type":"http","attempt_no":1}}`, n)
				return
			}
		}
		fmt.Fprint(w, `{"task":null}`)
	}))
	t.Cleanup(server.Close)
	a.client.baseURL = server.URL
	return ordinary, browser
}

func warmMemoryWeb(t *testing.T, a *Agent, ctx context.Context, binary string) {
	t.Helper()
	if _, err := a.runWebHelper(ctx, binary, webevidence.ProbeRequest{Protocol: webevidence.Protocol, ID: "warm", CFFSHA256: webevidence.SHA256(nil)}); err != nil {
		t.Fatal(err)
	}
}

// Gate an actual process Wait handoff to put completion notifications and an
// in-flight memory read inside reclamation. The process is real, not a busy flag.
func TestHelperFreshSampleFenceNotifications(t *testing.T) {
	for _, notification := range []string{"before", "during", "after"} {
		for _, available := range []float64{700, 170, 1100} {
			t.Run(fmt.Sprintf("%s/%.0f", notification, available), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				binary, _ := memoryIPCHelper(t)
				a := newHTTPXTestAgent(t, "unused")
				ordinary, browser := memoryClaimControl(t, a)
				warmMemoryWeb(t, a, ctx, binary)
				commands := memoryFixtureProcesses(a)
				var members []*webProbeProcess
				exited, finishReap := make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				release := func() { releaseOnce.Do(func() { close(finishReap) }) }
				defer release()
				for i := 0; i < cap(a.webProbes); i++ {
					p := <-a.webProbes
					members = append(members, p)
					if p.cmd != nil {
						realDone := p.done
						p.done = make(chan error, 1)
						go func(delayed chan error) { err := <-realDone; close(exited); <-finishReap; delayed <- err }(p.done)
					}
				}
				for _, p := range members {
					a.webProbes <- p
				}
				memoryFixtureSample(a, 400)
				if notification == "before" {
					a.taskFinished <- struct{}{}
				}
				done := memoryClaimAsync(a, ctx)
				select {
				case <-exited:
				case <-ctx.Done():
					t.Fatal("reclamation did not start")
				}
				if notification == "during" {
					a.taskFinished <- struct{}{}
				}
				// This read starts during reclamation, but completes AFTER it. Even
				// a high old read must not authorize admission across the fence.
				reading, finishRead, sampled := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var readOnce sync.Once
				finish := func() { readOnce.Do(func() { close(finishRead) }) }
				defer finish()
				a.resources.readMeminfo = func() ([]byte, error) { close(reading); <-finishRead; return memoryFixtureBytes(1100), nil }
				go func() { a.resources.sample(); close(sampled) }()
				<-reading
				release()
				waitMemorySampleWaiter(t, ctx, a.resources)
				if notification == "after" {
					a.taskFinished <- struct{}{}
				}
				assertMemoryClaimBlocked(t, done)
				finish()
				<-sampled
				// The old publication closed the first notification; require the
				// waiter to re-arm, rather than only relying on a short timeout.
				waitMemorySampleWaiter(t, ctx, a.resources)
				assertMemoryClaimBlocked(t, done)
				for n := 0; n < 100; n++ {
					select {
					case <-a.taskFinished:
					default:
					}
					a.taskFinished <- struct{}{}
				}
				if ordinary.Load() != 0 || browser.Load() != 0 {
					t.Fatal("stale sample reached Control")
				}
				if len(memoryFixtureProcesses(a)) != 0 {
					t.Fatal("process rebuilt before fresh sample")
				}
				path := filepath.Join(t.TempDir(), "meminfo")
				if err := os.WriteFile(path, memoryFixtureBytes(available), 0600); err != nil {
					t.Fatal(err)
				}
				a.resources.readMeminfo = func() ([]byte, error) { return os.ReadFile(path) }
				a.resources.sample()
				reply := <-done
				if reply.err != nil || reply.task != nil {
					t.Fatal("reclaim pass did not yield", reply)
				}
				// Isolate memory policy from the shared host's actual CPU load.
				a.resources.mu.Lock()
				a.resources.cpuKnown = false
				a.resources.mu.Unlock()
				select {
				case <-a.taskFinished:
				default:
					t.Fatal("claim consumed completion notification")
				}
				task, err := a.claimAvailable(ctx)
				if err != nil {
					t.Fatal(err)
				}
				switch available {
				case 700:
					if task == nil || task.ID != "ordinary-1" || ordinary.Load() != 1 || browser.Load() != 0 {
						t.Fatal("fresh 700", task)
					}
				case 170:
					if task != nil || ordinary.Load() != 0 || browser.Load() != 0 {
						t.Fatal("fresh 170", task)
					}
				case 1100:
					if task == nil || task.ID != "queued-browser" || ordinary.Load() != 0 || browser.Load() != 1 {
						t.Fatal("fresh 1100 must prefer browser", task)
					}
				}
				for _, cmd := range commands {
					if cmd.ProcessState == nil || readToolProcess(cmd.Process.Pid).alive {
						t.Fatal("unreaped helper")
					}
				}
				t.Logf("notification=%s old in-flight 1100 blocked; fresh=%.0f ordinary=%d browser=%d; repeated wakeups=100 pool=%d/%d", notification, available, ordinary.Load(), browser.Load(), len(a.webProbes), cap(a.webProbes))
			})
		}
	}
}

func TestHelperFreshSampleFailureUnknownAndCancellation(t *testing.T) {
	for _, kind := range []string{"missing-file", "malformed", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			binary, _ := memoryIPCHelper(t)
			a := newHTTPXTestAgent(t, "unused")
			ordinary, browser := memoryClaimControl(t, a)
			warmMemoryWeb(t, a, ctx, binary)
			memoryFixtureSample(a, 400)
			done := memoryClaimAsync(a, ctx)
			waitMemorySampleWaiter(t, ctx, a.resources)
			if kind == "cancel" {
				start := time.Now()
				cancel()
				reply := <-done
				if !errors.Is(reply.err, context.Canceled) || time.Since(start) > time.Second {
					t.Fatal("wait cancellation", reply)
				}
				if ordinary.Load() != 0 || browser.Load() != 0 {
					t.Fatal("canceled claim reached Control")
				}
				return
			}
			path := filepath.Join(t.TempDir(), "meminfo")
			if kind == "malformed" {
				if err := os.WriteFile(path, []byte("unparseable\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			a.resources.readMeminfo = func() ([]byte, error) { return os.ReadFile(path) }
			a.resources.sample() // Actual successful-malformed or failed file read.
			if reply := <-done; reply.err != nil || reply.task != nil {
				t.Fatal(reply)
			}
			if _, known := a.resources.metrics()["mem_available_mib"]; known {
				t.Fatal("failed sample retained invented/stale memory")
			}
			task, err := a.claimAvailable(ctx)
			if err != nil || task == nil || task.ID != "queued-browser" || browser.Load() != 1 || ordinary.Load() != 0 {
				t.Fatal("unknown-memory policy stalled", task, err)
			}
			t.Log("completed unknown sample released fence without inventing memory; existing unknown policy retained")
		})
	}
}

func TestMemorySamplerRealReadAndOutOfOrderPublication(t *testing.T) {
	s := newResourceSampler()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	after := time.Now()
	done := make(chan error, 1)
	go func() { done <- s.waitForMemorySample(ctx, after) }()
	waitMemorySampleWaiter(t, ctx, s)
	s.sample() // Unmodified production /proc/meminfo reader, not a fixture path.
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if total, ok := s.metrics()["mem_total_mib"].(float64); !ok || total <= 0 {
		t.Fatal("real /proc sample missing")
	}
	var reads atomic.Int32
	reading, release, oldDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.readMeminfo = func() ([]byte, error) {
		if reads.Add(1) == 1 {
			close(reading)
			<-release
			return memoryFixtureBytes(170), nil
		}
		return memoryFixtureBytes(1100), nil
	}
	go func() { s.sample(); close(oldDone) }()
	<-reading
	s.sample()
	close(release)
	<-oldDone
	if s.metrics()["mem_available_mib"] != float64(1100) {
		t.Fatal("late old read overwrote fresh sample")
	}
	t.Log("real /proc read released waiter; late pre-existing read could not overwrite newer 1100 sample")
}
