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
)

// Replays the observed admission inputs, not SDK RSS or the production stall.
func TestMemoryPressureRecoveryAdmission(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	a.client.webCapabilityOnce.Do(func() {})
	a.client.serviceCapabilityOnce.Do(func() {})
	a.browserCapabilityOnce.Do(func() {})
	full, available := "1.20", 896.9
	a.resources.readMeminfo = func() ([]byte, error) { return memoryFixtureBytes(available), nil }
	a.resources.readMemoryPressure = func() ([]byte, error) {
		return []byte("some avg10=1.50 avg60=16.00 avg300=7.00 total=31823267\nfull avg10=" + full + " avg60=16.06 avg300=6.93 total=29031698\n"), nil
	}
	sample := func() {
		a.resources.sample()
		a.resources.mu.Lock()
		a.resources.cpuKnown, a.resources.cpu = true, 5.11
		a.resources.mu.Unlock()
	}
	var claims atomic.Int32
	beats := make(chan HeartbeatRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/workers/heartbeat" {
			var beat HeartbeatRequest
			if err := json.NewDecoder(r.Body).Decode(&beat); err != nil {
				t.Error(err)
			}
			beats <- beat
			fmt.Fprint(w, `{"action":"continue","stop_task_ids":["existing"]}`)
			return
		}
		claims.Add(1)
		fmt.Fprint(w, `{"task":null}`)
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, input := range []struct {
		full      string
		available float64
		blocked   bool
	}{
		{"33.22", 896.9, true}, {"2.00", 896.9, true}, {"1.99", 896.9, false}, {"0.50", 896.9, false}, {"0.00", 896.9, false}, {"0.01", 170, true},
	} {
		full, available = input.full, input.available
		sample()
		before := claims.Load()
		task, err := a.claimAvailable(ctx)
		if task != nil || err != nil || (claims.Load() == before) != input.blocked {
			t.Fatalf("PSI %s / %.1fMiB: claims=%d blocked=%v task=%v err=%v", full, available, claims.Load()-before, input.blocked, task, err)
		}
	}
	full, available = "33.22", 896.9
	sample()
	// Pressure must not suppress the real heartbeat / Control cancellation path.
	taskCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	a.mu.Lock()
	a.active["existing"] = activeTask{typeName: "port", cancel: stop}
	a.mu.Unlock()
	a.sendHeartbeat(ctx, func() { t.Error("unexpected Agent stop") })
	beat := <-beats
	if beat.Metrics["admission_paused"] != float64(1) || beat.Metrics["active_tasks"] != float64(1) || context.Cause(taskCtx) == nil {
		t.Fatal("pressure blocked heartbeat or control-requested task cancellation", beat, context.Cause(taskCtx))
	}
	a.mu.Lock()
	delete(a.active, "existing")
	a.mu.Unlock()
	full = "0.00"
	sample()
	if !a.canAdmitWork() {
		t.Fatal("quiet memory PSI did not restore admission")
	}
	before := claims.Load()
	if _, err := a.claimAvailable(ctx); err != nil || claims.Load() == before {
		t.Fatal("quiet resources did not reach normal claim paths", err)
	}
	available = 170
	sample()
	if a.canAdmitWork() {
		t.Fatal("quiet pressure weakened the existing memory floor")
	}
	available = 1100
	a.resources.readMemoryPressure = func() ([]byte, error) { return nil, errors.New("PSI unsupported") }
	sample()
	if !a.canAdmitWork() {
		t.Fatal("unavailable PSI changed the existing unknown-resource policy")
	}
	t.Log("observed recovery pressure denied new claims; heartbeat and task cancellation continued; quiet pressure restored ordinary admission; low-memory and unknown-resource policies retained")
}

func TestMemoryPressureSamples(t *testing.T) {
	for _, test := range []struct {
		raw   string
		value float64
		known bool
	}{
		{"some avg10=90.00 avg60=30.00\nfull avg10=0.00 avg60=20.00\n", 0, true},
		{"some avg10=40.00\nfull avg10=33.22 avg60=16.06\n", 33.22, true},
		{"full avg60=1.00 avg10=100.00\n", 100, true},
		{"some avg10=1.20\n", 0, false},
		{"full avg10=NaN\n", 0, false},
		{"full avg10=+Inf\n", 0, false},
		{"full avg10=-1\n", 0, false},
		{"full avg10=101\n", 0, false},
		{"full avg10=bad\n", 0, false},
	} {
		value, known := parseMemoryFullAvg10(test.raw)
		if known != test.known || known && value != test.value {
			t.Errorf("parse %q = %v/%v, want %v/%v", test.raw, value, known, test.value, test.known)
		}
	}
	// An old memory read can finish after a newer read; its subsequently-read
	// quiet PSI must not erase the newer pressure sample.
	s := newResourceSampler()
	var memReads, pressureReads atomic.Int32
	reading, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.readMeminfo = func() ([]byte, error) {
		if memReads.Add(1) == 1 {
			close(reading)
			<-release
		}
		return memoryFixtureBytes(1100), nil
	}
	s.readMemoryPressure = func() ([]byte, error) {
		if pressureReads.Add(1) == 1 {
			return []byte("full avg10=33.22\n"), nil
		}
		return []byte("full avg10=0.00\n"), nil
	}
	go func() { s.sample(); close(done) }()
	<-reading
	s.sample()
	close(release)
	<-done
	if !s.memoryUnderPressure() {
		t.Fatal("late old memory read cleared a newer pressure sample")
	}
	s.sample()
	if s.memoryUnderPressure() {
		t.Fatal("new quiet sample did not clear pressure")
	}
}

func TestMemoryPressureAdmissionConcurrent(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	a.resources.readMeminfo = func() ([]byte, error) { return memoryFixtureBytes(1100), nil }
	var reads atomic.Int32
	a.resources.readMemoryPressure = func() ([]byte, error) {
		if reads.Add(1)%2 == 0 {
			return []byte("full avg10=0.00\n"), nil
		}
		return []byte("full avg10=33.22\n"), nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := 0; n < 32; n++ {
			a.resources.sample()
		}
	}()
	for n := 0; n < 64; n++ {
		_ = a.canAdmitWork()
		_ = a.claimOptions()
	}
	<-done
}
