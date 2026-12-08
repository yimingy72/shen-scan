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
		case <-time.After(3 * time.Second):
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
	if err != nil || len(got) != 2 || admissions.Load() != 1 || time.Since(started) > fastServiceTimeout+250*time.Millisecond {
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
