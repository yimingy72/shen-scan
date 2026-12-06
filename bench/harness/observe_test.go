package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
)

func TestConnectClaimIsFullRangeAndOwnedOnly(t *testing.T) {
	t.Setenv("SHEN_BENCH_OWNED_LOCAL", "1")
	frame := func(host, interval string) []byte {
		b, _ := json.Marshal(map[string]any{"task": map[string]any{"id": "task-fixture", "attempt_no": 3, "type": "port", "payload": map[string]any{"targets": []string{host}, "ports": interval}}})
		return b
	}
	for _, span := range []struct {
		interval    string
		first, last int
	}{{"1-65535", 1, 65535}, {"4097-8192", 4097, 8192}} {
		b, e := connectClaim(frame("127.88.0.10", span.interval))
		if e != nil {
			t.Fatal(e)
		}
		var got struct {
			Task struct {
				ID      string
				Attempt int `json:"attempt_no"`
				Payload struct {
					Ports     string
					TestPorts []int `json:"test_ports"`
				}
			}
		}
		if e = json.Unmarshal(b, &got); e != nil {
			t.Fatal(e)
		}
		p := got.Task.Payload.TestPorts
		if got.Task.ID != "task-fixture" || got.Task.Attempt != 3 || got.Task.Payload.Ports != span.interval || len(p) != span.last-span.first+1 {
			t.Fatal("claim identity or interval changed")
		}
		for i, n := range p {
			if n != span.first+i {
				t.Fatal("full dispatched interval not enumerated")
			}
		}
	}
	if _, e := connectClaim(frame("192.0.2.1", "1-65535")); e == nil {
		t.Fatal("test seam accepted an unowned target")
	}
	t.Setenv("SHEN_BENCH_OWNED_LOCAL", "")
	if _, e := connectClaim(frame("127.88.0.10", "1-65535")); e == nil {
		t.Fatal("test seam activated without explicit switch")
	}
}

func TestCreditLeaseObservationUsesRealSlotScheduleAndDeduplicatesReplay(t *testing.T) {
	base := time.Unix(100, 0).UTC()
	c := httpcredit.Lease{ID: "fixture-lease", Count: 4, SeqStart: 1, SeqEnd: 4, Start: base, Until: base.Add(3*110*time.Millisecond + 90*time.Millisecond), IntervalMS: 110, WindowMS: 90, SessionPool: true}
	o := newObserver(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "credit": c})
	}))
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/tasks/fixture/http-permit", strings.NewReader(`{"connect_ip":"127.0.0.2","attempt_no":1,"request_id":"1"}`))
		o.ServeHTTP(w, r)
	}
	if len(o.grants["127.0.0.2"]) != 4 || len(o.latencies) != 2 {
		t.Fatal("credit observation invented or duplicated grants", o.grants)
	}
	for i, at := range o.grants["127.0.0.2"] {
		if !at.Equal(base.Add(time.Duration(i) * 110 * time.Millisecond)) {
			t.Fatal("credit slot timestamp changed", at)
		}
	}
}

func TestGrantWindowIsHalfOpen(t *testing.T) {
	// An exact boundary grant belongs to the next one-second window.
	// Integer timestamps avoid floating point threshold ambiguity.
	base := time.Unix(1, 0)
	var grants []time.Time
	for i := 0; i < 11; i++ {
		grants = append(grants, base.Add(time.Duration(i)*100*time.Millisecond))
	}
	if peakSecond(grants) != 10 {
		t.Fatal("grant-window boundary counted twice")
	}
}
