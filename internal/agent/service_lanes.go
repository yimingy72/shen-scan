package agent

import (
	"context"
	"sort"
	"sync"
	"time"
)

func (a *Agent) serviceProbePool() *serviceProbePool {
	return &a.serviceProbes
}

type serviceDeepKey struct{ run, ip string }

type serviceProbePool struct {
	mu          sync.Mutex
	ips         map[string]int
	deepSeen    map[serviceDeepKey]bool
	running     int
	deepRunning int
	wake        chan struct{}
}

func (p *serviceProbePool) changed() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wake == nil {
		p.wake = make(chan struct{})
	}
	return p.wake
}

// Reserve the IP and node slot together: waiting for a dense IP never occupies
// a connection slot. Deep probes have no waiting queue and at most two processes.
func (p *serviceProbePool) tryAcquire(slots chan struct{}, ip, run string, deep bool) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := serviceDeepKey{run, ip}
	if p.running >= 64 || p.ips[ip] >= 4 || deep && (p.deepRunning >= 2 || p.deepSeen[key]) {
		return nil
	}
	select {
	case slots <- struct{}{}:
	default:
		return nil
	}
	if p.ips == nil {
		p.ips = make(map[string]int)
	}
	p.ips[ip]++
	p.running++
	if deep {
		if p.deepSeen == nil {
			p.deepSeen = make(map[serviceDeepKey]bool)
		}
		// One short deep probe per run/IP, shared across microtasks. Silence is
		// not eligibility; only unexplained response bytes can reach this gate.
		p.deepSeen[key] = true
		p.deepRunning++
	}
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		<-slots
		p.running--
		p.ips[ip]--
		if p.ips[ip] == 0 {
			delete(p.ips, ip)
		}
		if deep {
			p.deepRunning--
		}
		if p.wake != nil {
			close(p.wake)
		}
		p.wake = make(chan struct{})
	}
}

// Every endpoint gets one streamed terminal observation. Native results do not
// wait for deep work; unknown endpoints never cause a batch error or retry.
func runServiceLanes(ctx context.Context, endpoints []Endpoint, slots chan struct{}, pool *serviceProbePool, deepBudget time.Duration, fast func(context.Context, Endpoint) (Observation, bool), deep func(context.Context, Endpoint, Observation) Observation, emit func(Observation) error) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	if slots == nil {
		slots = make(chan struct{}, 64)
	}
	if pool == nil {
		pool = &serviceProbePool{}
	}
	run := ""
	if budget, ok := ctx.Value(httpBudgetKey{}).(*httpTaskBudget); ok {
		run = budget.task.RunID
		if run == "" {
			run = budget.task.ID
		}
	}
	type result struct {
		ep    Endpoint
		obs   Observation
		known bool
	}
	results := make(chan result, 64)
	// Other stages also release endpointSlots, without the Service pool's wake.
	retry := time.NewTicker(25 * time.Millisecond)
	defer retry.Stop()
	pending := serviceProbeOrder(endpoints)
	running := 0
	launch := func(ep Endpoint, obs Observation, release func(), isDeep bool) {
		running++
		workers.Add(1)
		go func() {
			defer workers.Done()
			known := true
			if isDeep {
				probeCtx, stop := context.WithTimeout(ctx, min(deepBudget, 4*time.Second))
				obs = deep(probeCtx, ep, obs)
				stop()
			} else {
				obs, known = fast(ctx, ep)
			}
			release()
			select {
			case results <- result{ep, obs, known}:
			case <-ctx.Done():
			}
		}()
	}
	for len(pending) > 0 || running > 0 {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		wake := pool.changed()
		next := pending[:0]
		for _, ep := range pending {
			var release func()
			if running < 64 {
				release = pool.tryAcquire(slots, ep.IP, run, false)
			}
			if release != nil {
				launch(ep, Observation{}, release, false)
			} else {
				next = append(next, ep)
			}
		}
		pending = next
		select {
		case item := <-results:
			running--
			if !item.known && deep != nil && len(item.obs.Banner) > 0 {
				if release := pool.tryAcquire(slots, item.ep.IP, run, true); release != nil {
					launch(item.ep, item.obs, release, true)
					continue
				}
			}
			if err := emit(item.obs); err != nil {
				return err
			}
		case <-wake:
		case <-retry.C:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	return nil
}

// Common services first within each IP, then round-robin across IPs. All
// selected ports are retained, including high-density targets' unknown tails.
func serviceProbeOrder(endpoints []Endpoint) []Endpoint {
	groups := make(map[string][]Endpoint)
	var hosts []string
	for _, ep := range endpoints {
		if groups[ep.IP] == nil {
			hosts = append(hosts, ep.IP)
		}
		groups[ep.IP] = append(groups[ep.IP], ep)
	}
	priority := func(port int) int {
		if serviceHTTPPort(port) {
			return 0
		}
		switch port {
		case 7, 19, 21, 22, 25, 110, 143, 3306, 5900, 5901, 5902:
			return 1
		}
		if isTLSPort(port) || isWinRMPort(port) {
			return 1
		}
		for _, probe := range serviceProtocolProbes {
			for _, hint := range probe.ports {
				if hint == port {
					return 1
				}
			}
		}
		return 2
	}
	for _, host := range hosts {
		sort.SliceStable(groups[host], func(i, j int) bool {
			return priority(groups[host][i].Port) < priority(groups[host][j].Port)
		})
	}
	ordered := make([]Endpoint, 0, len(endpoints))
	for len(ordered) < len(endpoints) {
		for _, host := range hosts {
			if group := groups[host]; len(group) > 0 {
				ordered = append(ordered, group[0])
				groups[host] = group[1:]
			}
		}
	}
	return ordered
}

func serviceHTTPPort(port int) bool {
	switch port {
	case 80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8880, 8888,
		3000, 3001, 5000, 7001, 7002, 8090, 9000, 9001, 9080, 9090, 9200, 9443:
		return true
	}
	return false
}
