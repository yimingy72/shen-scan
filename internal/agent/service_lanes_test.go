package agent

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestServiceLanesFairnessAndCancellation(t *testing.T) {
	pool := &serviceProbePool{}
	slots := make(chan struct{}, 64)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	hold := make(chan struct{})
	started := make(chan Endpoint, 44)
	done := make(chan error, 2)
	var emitted, deepCalls atomic.Int32
	fast := func(ctx context.Context, ep Endpoint) (Observation, bool) {
		started <- ep
		select {
		case <-hold:
		case <-ctx.Done():
		}
		return Observation{IP: ep.IP, Port: ep.Port, Service: "unknown", Outcome: "unknown", Coverage: "incomplete", WebCandidate: webCandidate(true)}, false
	}
	deep := func(context.Context, Endpoint, Observation) Observation {
		deepCalls.Add(1)
		return Observation{}
	}
	for batch := 0; batch < 2; batch++ {
		var endpoints []Endpoint
		for i := 0; i < 22; i++ {
			ip := "127.0.0.2"
			if i >= 8 {
				ip = fmt.Sprintf("127.0.%d.%d", batch+1, i)
			}
			endpoints = append(endpoints, Endpoint{IP: ip, Port: 10000 + batch*100 + i})
		}
		go func() {
			done <- runServiceLanes(ctx, endpoints, slots, pool, time.Second, fast, deep, func(obs Observation) error {
				if obs.Outcome != "unknown" || obs.WebCandidate == nil || !*obs.WebCandidate {
					return errors.New("unknown endpoint lost its terminal state")
				}
				emitted.Add(1)
				return nil
			})
		}()
	}
	// Two batches share the same IP gate: four on the dense IP plus 28 other
	// IPs must start together, without the old two-worker or single-slow slots.
	dense := 0
	for i := 0; i < 32; i++ {
		select {
		case ep := <-started:
			if ep.IP == "127.0.0.2" {
				dense++
			}
		case <-ctx.Done():
			t.Fatal("cross-IP work blocked behind dense IP", i)
		}
	}
	if dense != 4 {
		t.Fatal("same IP exceeded four active probes", dense)
	}
	close(hold)
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if emitted.Load() != 44 || deepCalls.Load() != 0 || len(slots) != 0 {
		t.Fatal("silent unknowns retried or leaked slots", emitted.Load(), deepCalls.Load(), len(slots))
	}
	endpoints := []Endpoint{{IP: "127.0.0.2", Port: 10000}, {IP: "127.0.0.2", Port: 80}, {IP: "127.0.0.3", Port: 22}}
	ordered := serviceProbeOrder(endpoints)
	if len(ordered) != 3 || ordered[0].Port != 80 || ordered[1].IP != "127.0.0.3" {
		t.Fatal("common ports or IP fairness lost", ordered)
	}
	cancel()
	if err := runServiceLanes(ctx, endpoints, slots, pool, time.Second, fast, deep, func(Observation) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation", err)
	}
	sentinel := errors.New("emit failed")
	if err := runServiceLanes(context.Background(), endpoints, slots, pool, time.Second, fast, deep, func(Observation) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal("emission failure", err)
	}
}
