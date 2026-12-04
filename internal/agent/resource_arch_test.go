//go:build linux

package agent

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Auth/session integration is independent of the host's concurrent builds.
// Keep its memory healthy and CPU unknown, just as on unsupported samplers.
func setAdmissionResourceFixture(a *Agent) {
	a.resources.readMeminfo = func() ([]byte, error) {
		a.resources.mu.Lock()
		a.resources.lastTotal, a.resources.lastIdle = 0, 0
		a.resources.mu.Unlock()
		return memoryFixtureBytes(1100), nil
	}
	a.resources.readMemoryPressure = func() ([]byte, error) { return []byte("full avg10=0.00\n"), nil }
}

func TestIdleBrowserReclaimedBeforeWarmHTTPHelpers(t *testing.T) {
	binary, _ := memoryIPCHelper(t)
	a := newHTTPXTestAgent(t, "unused")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	warmMemoryWeb(t, a, ctx, binary)
	if err := a.browser.start(binary, a.resources); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.browser.stop)
	browser := a.browser.cmd
	web := memoryFixtureProcesses(a)[0]
	a.mu.Lock()
	a.active["ordinary"] = activeTask{typeName: "http"}
	a.mu.Unlock()
	memoryFixtureSample(a, 700)
	if !a.reclaimIdleHelpers() || a.browser.cmd != nil || browser.ProcessState == nil {
		t.Fatal("idle browser not stopped/reaped in recovery band")
	}
	if got := memoryFixtureProcesses(a); len(got) != 1 || got[0] != web {
		t.Fatal("warm helper thrashed above 512MiB")
	}
	a.mu.Lock()
	delete(a.active, "ordinary")
	a.mu.Unlock()
	if err := a.browser.start(binary, a.resources); err != nil {
		t.Fatal(err)
	}
	memoryFixtureSample(a, 400)
	if !a.reclaimIdleHelpers() || a.browser.cmd != nil {
		t.Fatal("idle browser did not exit below the helper threshold")
	}
	if got := memoryFixtureProcesses(a); len(got) != 1 || got[0] != web {
		t.Fatal("warm helper reclaimed using the sample from before Chrome exited")
	}
	memoryFixtureSample(a, 700) // Fresh memory after Chrome exit can retain the helper.
	if a.reclaimIdleHelpers() {
		t.Fatal("warm HTTP helper reclaimed at 700MiB")
	}
	memoryFixtureSample(a, 512)
	if a.reclaimIdleHelpers() {
		t.Fatal("512MiB boundary must retain warm helpers")
	}
	memoryFixtureSample(a, 511)
	if !a.reclaimIdleHelpers() || web.ProcessState == nil {
		t.Fatal("idle HTTP helper not reclaimed below 512MiB")
	}
}

func TestBrowserReclaimProtectsActiveAndBusyIPC(t *testing.T) {
	binary, _ := memoryIPCHelper(t)
	a := newHTTPXTestAgent(t, "unused")
	if err := a.browser.start(binary, a.resources); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.browser.stop)
	memoryFixtureSample(a, 400)
	a.mu.Lock()
	a.active["browser"] = activeTask{typeName: "http", browser: true}
	a.mu.Unlock()
	if a.reclaimIdleHelpers() || a.browser.cmd == nil {
		t.Fatal("active browser was reclaimed")
	}
	a.mu.Lock()
	delete(a.active, "browser")
	a.mu.Unlock()
	a.browser.mu.Lock()
	done := make(chan bool, 1)
	go func() { done <- a.reclaimIdleHelpers() }()
	select {
	case reclaimed := <-done:
		if reclaimed {
			t.Error("busy browser reclaimed")
		}
	case <-time.After(time.Second):
		a.browser.mu.Unlock()
		t.Fatal("reclaimer waited on browser IPC")
	}
	a.browser.mu.Unlock()
	if !a.reclaimIdleHelpers() {
		t.Fatal("idle browser remained after ownership ended")
	}
}

func TestServiceConcurrencyAndConnectionBudget(t *testing.T) {
	a := admissionFixture(t)
	if a.cfg.MaxServiceTasks != 3 {
		t.Fatal(a.cfg.MaxServiceTasks)
	}
	containsService := func() bool {
		for _, types := range a.claimOptions() {
			for _, typ := range types {
				if typ == "service" {
					return true
				}
			}
		}
		return false
	}
	for n := 0; n < 3; n++ {
		if !containsService() {
			t.Fatalf("service %d unnecessarily refused", n+1)
		}
		a.active[fmt.Sprint(n)] = activeTask{typeName: "service"}
	}
	if containsService() || a.estimatedConnections() != 6 {
		t.Fatal("service concurrency/connection ceiling not enforced")
	}
	a.cfg.EndpointConcurrency = 7
	delete(a.active, "2")
	if !containsService() {
		t.Fatal("two-slot service reservation was not used")
	}
	a.cfg.EndpointConcurrency = 5
	if containsService() {
		t.Fatal("service exceeded connection budget")
	}
	if _, err := New(Config{ControlURL: "http://127.0.0.1:1", JoinToken: "join", InstanceID: "fixture", Hostname: "fixture", SessionID: "fixture", MaxServiceTasks: 6, HTTPXMaxProcesses: 4}); err != nil {
		t.Fatal("supported service/helper concurrency rejected", err)
	}
	for _, cfg := range []Config{{MaxServiceTasks: 7}, {HTTPXMaxProcesses: 5}} {
		cfg.ControlURL, cfg.JoinToken = "http://127.0.0.1:1", "join"
		cfg.InstanceID, cfg.Hostname, cfg.SessionID = "fixture", "fixture", "fixture"
		if _, err := New(cfg); err == nil {
			t.Fatal("unbounded service/helper concurrency accepted")
		}
	}
}
