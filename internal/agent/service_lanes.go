package agent

import (
	"context"
	"sync"
	"time"
)

// Each task keeps at most 16 endpoints queued for the slow lane. Across all
// tasks one slow probe can run, leaving the fast lane its own connection slots.
// An overflowing tail has an explicit incomplete result, never silent success.
func runServiceLanes(ctx context.Context, endpoints []Endpoint, fastSlots, slowSlots chan struct{}, slowBudget time.Duration, fast func(context.Context, Endpoint) (Observation, bool), slow func(context.Context, Endpoint) Observation, emit func(Observation) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan Endpoint)
	type pending struct {
		ep  Endpoint
		obs Observation
	}
	tail := make(chan pending, 16)
	results := make(chan Observation)
	var all, fastWorkers sync.WaitGroup
	put := func(obs Observation) bool {
		select {
		case results <- obs:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if fastSlots == nil {
		fastSlots = make(chan struct{}, 1)
	}
	if slowSlots == nil {
		slowSlots = make(chan struct{}, 1)
	}
	for i := 0; i < min(2, cap(fastSlots)); i++ {
		all.Add(1)
		fastWorkers.Add(1)
		go func() {
			defer all.Done()
			defer fastWorkers.Done()
			for ep := range jobs {
				select {
				case fastSlots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				obs, known := fast(ctx, ep)
				<-fastSlots
				if known {
					if !put(obs) {
						return
					}
					continue
				}
				select {
				case tail <- pending{ep, obs}:
				case <-ctx.Done():
					return
				default:
					obs.Error = "slow lane queue budget exhausted"
					obs.Outcome, obs.Coverage = "unknown", "incomplete"
					if !put(obs) {
						return
					}
				}
			}
		}()
	}
	all.Add(1)
	go func() {
		defer all.Done()
		deadlines := map[string]time.Time{}
		for item := range tail {
			ep, obs := item.ep, item.obs
			deadline, exists := deadlines[ep.IP]
			if !exists {
				// Share the frozen task's fallback budget across this IP, rather
				// than replacing its configured timeout with a hard-coded 3s.
				deadline = time.Now().Add(slowBudget)
				deadlines[ep.IP] = deadline
			}
			probeCtx, stop := context.WithDeadline(ctx, deadline)
			select {
			case slowSlots <- struct{}{}:
				if probeCtx.Err() == nil {
					next := slow(probeCtx, ep)
					if next.Banner == "" {
						next.Banner = obs.Banner
					}
					obs = next
				} else {
					obs.Outcome, obs.Coverage, obs.Error = "timeout", "incomplete", "target slow lane budget exhausted"
				}
				<-slowSlots
			case <-probeCtx.Done():
				obs.Outcome, obs.Coverage, obs.Error = "timeout", "incomplete", "target slow lane budget exhausted"
			}
			stop()
			if !put(obs) {
				return
			}
		}
	}()
	all.Add(1)
	go func() {
		defer all.Done()
		defer close(jobs)
		for _, ep := range endpoints {
			select {
			case jobs <- ep:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { fastWorkers.Wait(); close(tail) }()
	done := make(chan struct{})
	go func() { all.Wait(); close(results); close(done) }()
	for obs := range results {
		if err := emit(obs); err != nil {
			cancel()
			<-done
			return err
		}
	}
	return context.Cause(ctx)
}
