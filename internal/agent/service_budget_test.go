package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestServiceHTTPAdmissionHasEndpointBudget(t *testing.T) {
	var admissions atomic.Int32
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admissions.Add(1)
		select {
		case <-r.Context().Done():
		case <-time.After(serviceHTTPAdmissionTimeout + time.Second):
		}
	}))
	defer control.Close()
	a, err := New(Config{ControlURL: control.URL, JoinToken: "fixture", InstanceID: "fixture", Hostname: "fixture", SessionID: "fixture", AllowPrivateTargets: true, NmapBinary: "unused-nmap-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	silent := serviceFixture(t, 0, func(c net.Conn) { io.Copy(io.Discard, c) })
	ssh := serviceFixture(t, 0, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n"); io.Copy(io.Discard, c) })
	payload, _ := json.Marshal(servicePayload{Endpoints: []Endpoint{silent, ssh}, TimeoutSeconds: 90})
	started := time.Now()
	var got []Observation
	err = a.runService(context.Background(), Task{ID: "budget", RunID: "run", Type: "service", AttemptNo: 1, Payload: payload}, func(obs Observation) error {
		got = append(got, obs)
		if obs.Service == "ssh" && time.Since(started) > 500*time.Millisecond {
			t.Error("slow HTTP admission held confirmed sibling")
		}
		return nil
	})
	if err != nil || len(got) != 2 || admissions.Load() != 1 || time.Since(started) > serviceHTTPAdmissionTimeout+250*time.Millisecond {
		t.Fatal("admission escaped endpoint budget or retried batch", err, got, admissions.Load(), time.Since(started))
	}
	for _, obs := range got {
		if obs.Port == silent.Port && (obs.Service != "unknown" || obs.Outcome != "unknown" || obs.Coverage != "incomplete" || obs.WebCandidate == nil || !*obs.WebCandidate || obs.Engine != "go-fastpath-v1") {
			t.Fatal("silent endpoint incorrectly dispatched to deep fallback", obs)
		}
	}
}

func TestServiceLocalFetchQueuesWithinEndpointBudget(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	a, ctx, _, _ := fetchFixture(t, target.URL)
	u, _ := url.Parse(target.URL)
	port, _ := strconv.Atoi(u.Port())
	ep := Endpoint{IP: "127.0.0.1", Port: port}
	ctx, cancel := context.WithTimeout(ctx, fastServiceTimeout)
	defer cancel()
	done := make(chan bool, 4)
	for range 4 {
		go func() {
			obs, known := a.fastHTTPProbe(ctx, ep, nmapObservation(ep), false)
			done <- known && obs.StatusCode == http.StatusOK
		}()
	}
	for range 4 {
		if !<-done {
			t.Error("paced same-IP HEAD was mistaken for an unknown service")
		}
	}
}

func TestServiceOwnershipRetriesTransientControlJitterAndClearsBlackhole(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()
	u, _ := url.Parse(httpSrv.URL)
	httpPort, _ := strconv.Atoi(u.Port())
	blackhole := serviceFixture(t, 0, func(c net.Conn) { io.Copy(io.Discard, c) })

	var ownershipCalls atomic.Int32
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/http-ownership") {
			n := ownershipCalls.Add(1)
			if n == 1 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			if n == 2 {
				time.Sleep(2100 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"granted": true, "released": true, "ownership_id": "ep-1", "fetch_version": 1, "fetch_lanes": []int{0}, "fetch_max_requests": 16,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true})
	}))
	defer control.Close()

	a, err := New(Config{
		ControlURL: control.URL, JoinToken: "fixture", InstanceID: "fixture", Hostname: "fixture",
		SessionID: "fixture", AllowPrivateTargets: true, NmapBinary: "unused-nmap-fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	a.workerID, a.client.workerToken = "w1", "tok"
	payload, _ := json.Marshal(map[string]any{
		"executor":           "builtin",
		"http_fetch_profile": "agent-fetch-v1",
		"endpoints":          []Endpoint{{IP: "127.0.0.1", Port: httpPort}, blackhole},
		"timeout_seconds":    30,
	})
	var obsList []Observation
	err = a.runService(context.Background(), Task{
		ID: "svc-jitter", RunID: "run", Type: "service", AttemptNo: 1,
		Payload: payload, HTTPOwnershipVersion: 1,
	}, func(obs Observation) error {
		obsList = append(obsList, obs)
		return nil
	})
	if err != nil || len(obsList) != 2 {
		t.Fatalf("runService failed: err=%v obs=%+v", err, obsList)
	}
	for _, obs := range obsList {
		if obs.Port == httpPort {
			if obs.Service != "http" || obs.WebCandidate == nil || !*obs.WebCandidate {
				t.Fatalf("HTTP port lost identification after 2.1s jitter + 503 retry: %+v", obs)
			}
		} else if obs.Port == blackhole.Port {
			if obs.WebCandidate == nil || *obs.WebCandidate {
				t.Fatalf("silent blackhole high port stayed WebCandidate=true: %+v", obs)
			}
		}
	}
}
