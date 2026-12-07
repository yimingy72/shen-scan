package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type coverageDelayTransport struct {
	base http.RoundTripper
}

// Fallback shares the assigned task budget per IP and never extends the task.
// Four seconds of protocol work was impossible with the former 3s override.
func TestServiceFallbackUsesTaskBudget(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		budget, parent, total time.Duration
		identified            int
	}{
		{"configured", 6 * time.Second, 10 * time.Second, 6 * time.Second, 1},
		{"shorter", time.Second, 10 * time.Second, time.Second, 0},
		{"parent", 6 * time.Second, 2 * time.Second, 2 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), tc.parent)
				defer cancel()
				start := time.Now()
				fast := func(context.Context, Endpoint) (Observation, bool) { return Observation{}, false }
				slow := func(ctx context.Context, ep Endpoint) Observation {
					select {
					case <-time.After(4 * time.Second):
						return Observation{Outcome: "identified"}
					case <-ctx.Done():
						return Observation{Outcome: "timeout"}
					}
				}
				identified := 0
				err := runServiceLanes(ctx, []Endpoint{{IP: "127.0.0.1", Port: 1}, {IP: "127.0.0.1", Port: 2}},
					make(chan struct{}, 1), make(chan struct{}, 1), tc.budget, fast, slow, func(obs Observation) error {
						if obs.Outcome == "identified" {
							identified++
						}
						return nil
					})
				if err != nil && !errors.Is(err, context.DeadlineExceeded) || identified != tc.identified || time.Since(start) != tc.total {
					t.Fatalf("fallback budget: identified=%d elapsed=%s error=%v", identified, time.Since(start), err)
				}
			})
		})
	}
}

// This is a protocol boundary, not evidence of historical cloud RTT. With
// uncertainty >= Window-Safety no conservative local start interval remains.
// It must stay fail-closed; extending a task deadline cannot repair it.
func TestHTTPCreditDeliveryUncertaintyFailsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		local := localHTTPCredit{sent: now, received: now.Add(httpcredit.Window - httpcredit.Safety), server: now,
			lease: httpcredit.Lease{Count: 128, Start: now.Add(10 * time.Millisecond)}}
		if slot, err := local.take(true); slot != nil || err != nil || local.next != 128 || local.consumed != 0 {
			t.Fatalf("uncertain grant acquired target rights: slot=%+v error=%v next=%d consumed=%d", slot, err, local.next, local.consumed)
		}
		t.Log("delivery_uncertainty=85ms offered_slots=128 usable_slots=0 issued_slots=0 fail_closed=true")
	})
}

func (d coverageDelayTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/http-ownership") {
		if err := waitHTTPPermit(r.Context(), 400*time.Millisecond); err != nil {
			return nil, err
		}
	}
	return d.base.RoundTrip(r)
}

func coverageServiceTask(f *inflightFixture, a *Agent, id string, ep Endpoint) context.Context {
	f.t.Helper()
	payload, _ := json.Marshal(servicePayload{Endpoints: []Endpoint{ep}})
	f.task(a, id, "http://"+net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port))+"/")
	f.exec(`UPDATE tasks SET type='service',payload=$2 WHERE id=$1`, id, payload)
	f.exec(`UPDATE target_quotas SET dimension='service_jobs' WHERE task_id=$1`, id)
	ctx := a.withHTTPBudget(f.ctx, Task{ID: id, Type: "service", AttemptNo: 1, Payload: payload, HTTPServicePool: true, HTTPCreditVersion: 1, HTTPOwnershipVersion: 1})
	f.t.Cleanup(func() { finishHTTPOwnershipBudget(ctx); settleHTTPBudget(ctx) })
	return ctx
}

func coverageHTTPTask(f *inflightFixture, a *Agent, id, raw string) context.Context {
	f.t.Helper()
	f.task(a, id, raw)
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{
		"endpoints":             []Endpoint{{IP: "127.0.0.1", URL: raw}},
		"web_execution_profile": webevidence.FullProfile,
		"web_scan_options":      webevidence.WebScanOptions{Passive: true},
		"http_progress":         webevidence.EntryProgress{Segment: 1, ReservedSegment: 1, ReservedRequests: 4, SegmentRequestLimit: 4, MaxRequests: 8, MaxSegments: 4, Deadline: now.Add(time.Minute)},
	})
	f.exec(`UPDATE tasks SET type='http',payload=$2 WHERE id=$1`, id, payload)
	ctx := a.withHTTPBudget(f.ctx, Task{ID: id, Type: "http", AttemptNo: 1, Payload: payload, HTTPPassivePool: true,
		HTTPCreditVersion: 1, HTTPOwnershipVersion: 1, ServerTime: now, requestSentAt: now})
	ctx = context.WithValue(ctx, httpFullSegmentKey{}, 1)
	f.t.Cleanup(func() { finishHTTPOwnershipBudget(ctx); settleHTTPBudget(ctx) })
	return ctx
}

// Controller queueing must not consume the native service network deadline.
// The task deliberately remains leased after the physical HEAD closes: it
// must not retain an ownership reference that blocks the next Agent's HTTP.
func TestPostgresServiceHTTPAdmissionCoverage(t *testing.T) {
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	var wire observedInflight
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wire.enter()()
		w.Header().Set("Server", "coverage-fixture")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	ep := Endpoint{IP: "127.0.0.1", Port: target.Listener.Addr().(*net.TCPAddr).Port}
	ctx := coverageServiceTask(f, f.a, "service-queue", ep)
	f.a.client.control.Transport = coverageDelayTransport{base: f.a.client.control.Transport}
	started := time.Now()
	obs, known := f.a.fastService(ctx, ep)
	if !known || obs.Service != "http" || obs.Error != "" {
		t.Fatalf("control wait consumed service network budget: known=%v observation=%+v elapsed=%s", known, obs, time.Since(started))
	}
	f.a.httpOwners.mu.Lock()
	users := f.a.httpOwners.ips[ep.IP].users
	f.a.httpOwners.mu.Unlock()
	if users != 0 {
		t.Fatalf("closed service socket retained %d task-scoped ownership references", users)
	}
	peer := coverageHTTPTask(f, f.b, "http-after-service", target.URL)
	if err := fetchInflight(peer, f.b, target.URL); err != nil {
		t.Fatalf("HTTP could not acquire IP while service task remained live: %v", err)
	}
	wire.check(t, 2)
	t.Logf("service_identified=1 http_responses=1 peak_per_ip=1 admission_delay=400ms elapsed=%s", time.Since(started))
}

func TestPostgresServiceOwnershipEndsWithSocket(t *testing.T) {
	f := newInflightFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer target.Close()
	ep := Endpoint{IP: "127.0.0.1", Port: target.Listener.Addr().(*net.TCPAddr).Port}
	ctx := coverageServiceTask(f, f.a, "service-lifetime", ep)
	obs, known := f.a.fastService(ctx, ep)
	if !known || obs.Service != "http" || obs.Error != "" {
		t.Fatal(known, obs.Error)
	}
	f.a.httpOwners.mu.Lock()
	users := f.a.httpOwners.ips[ep.IP].users
	f.a.httpOwners.mu.Unlock()
	if users != 0 {
		t.Fatalf("closed native HTTP socket retains %d ownership users until task completion", users)
	}
	t.Log("closed_socket_owner_users=0 task_still_leased=true")
}

func TestPostgresErroredProbeSocketProofClosesOwnership(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	f := newInflightFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	raw := target.URL
	target.Close()
	ctx := coverageHTTPTask(f, f.a, "error-proof", raw)
	cff := []byte(`{"apps":{}}`)
	input := webevidence.ProbeRequest{ID: "error-proof", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile,
		URL: raw, ConnectIP: "127.0.0.1", CFF: cff, CFFSHA256: webevidence.SHA256(cff), TimeoutMillis: 100, EntryTimeoutMillis: 1000}
	data, err := f.a.runWebHelper(ctx, binary, input)
	var result webevidence.ProbeResult
	if err == nil || json.Unmarshal(data, &result) != nil || !result.SocketsClosed || result.Error == "" {
		t.Fatalf("fixture did not return a failed transaction with a physical-close certificate: %v %s", err, data)
	}
	f.a.httpOwners.mu.Lock()
	o := f.a.httpOwners.ips["127.0.0.1"]
	pinned, retained, users := o.pinned, o.retained, o.users
	f.a.httpOwners.mu.Unlock()
	if pinned || retained || users != 0 {
		t.Fatalf("validated close certificate was discarded with HTTP error: pinned=%v retained=%v users=%d", pinned, retained, users)
	}
	t.Log("http_error=true sockets_closed=true retained=false owner_users=0")
}

// Two Agents, both phases, one actual IP. Permanent PG contract for the
// native service -> HTTP ownership/credit handoff under competing demand.
func TestPostgresConcurrentServiceHTTPCoverage(t *testing.T) {
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	var wire observedInflight
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wire.enter()()
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	ep := Endpoint{IP: "127.0.0.1", Port: target.Listener.Addr().(*net.TCPAddr).Port}
	var jobs []func() error
	for i := 0; i < 8; i++ {
		a := []*Agent{f.a, f.b}[i%2]
		ctx := coverageServiceTask(f, a, fmt.Sprintf("service-%d", i), ep)
		jobs = append(jobs, func() error {
			obs, known := a.fastService(ctx, ep)
			if !known || obs.Service != "http" || obs.Error != "" {
				return fmt.Errorf("service lost coverage: known=%v error=%s", known, obs.Error)
			}
			return nil
		})
		httpCtx := coverageHTTPTask(f, a, fmt.Sprintf("http-%d", i), target.URL)
		jobs = append(jobs, func() error { return fetchInflight(httpCtx, a, target.URL) })
	}
	var wg sync.WaitGroup
	errors := make(chan error, len(jobs))
	var passed atomic.Int32
	for _, job := range jobs {
		wg.Add(1)
		go func(job func() error) {
			defer wg.Done()
			if err := job(); err != nil {
				errors <- err
			} else {
				passed.Add(1)
			}
		}(job)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	wire.check(t, 16)
	t.Logf("phases=service,http agents=2 jobs=16 passed=%d peak_per_ip=1", passed.Load())
}
