package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type helperHTTPKey struct{}

// Set only after beginHTTPRequest acquired the local slot and distributed
// epoch for a raw native probe; its caller closes the socket before release.
type nativeHTTPOwnerKey struct{}
type httpOwner struct {
	req                         httpcredit.OwnershipRequest
	taskID                      string
	id                          string
	ready, done                 chan struct{}
	users                       int
	helperUsers                 int
	retained                    bool
	pinned, draining, releasing bool
	last                        time.Time
	fetchLast                   time.Time
	fetchBackoff                time.Time
	fetchMu                     sync.Mutex
	fetchHealthy, fetchDegraded atomic.Bool
	fetchSafeUsers              atomic.Int64
}

// One owner epoch per actual IP, independently of cached rate credit. Pending
// local users and helper execution references prevent an idle/yield release.
type httpOwnerPool struct {
	mu  sync.Mutex
	ips map[string]*httpOwner
}

func (a *Agent) takeHTTPOwner(ctx context.Context, b *httpTaskBudget, key httpPermitKey, pin bool) (func(), error) {
	if b.task.HTTPOwnershipVersion != 1 {
		return func() {}, nil
	}
	ip, err := netip.ParseAddr(key.ip)
	if err != nil {
		return nil, err
	}
	key.ip = ip.Unmap().String()
	for {
		a.httpOwners.mu.Lock()
		if a.httpOwners.ips == nil {
			a.httpOwners.ips = make(map[string]*httpOwner)
		}
		if old := a.httpOwners.ips[key.ip]; old != nil {
			wait := old.ready
			continuation, _ := ctx.Value(helperHTTPKey{}).(bool)
			// A resident helper may retain a target socket after its IPC reply.
			// Native callers trigger a real helper drain, never reuse that pin.
			if old.pinned && !pin && !continuation {
				old.draining = true
			}
			if old.releasing || old.draining && !continuation {
				wait = old.done
			}
			select {
			case <-wait:
				if wait == old.ready && old.id != "" && (!old.draining || continuation) && !old.releasing {
					old.users++
					old.pinned = old.pinned || pin
					a.httpOwners.mu.Unlock()
					end := a.httpOwnerUse(old)
					if err := a.ensureHTTPFetchBudget(ctx, b, old, key); err != nil {
						end()
						return nil, err
					}
					return end, nil
				}
			default:
			}
			a.httpOwners.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		}
		o := &httpOwner{taskID: b.task.ID, req: httpcredit.OwnershipRequest{WorkerID: a.workerID, SessionID: a.cfg.SessionID, AttemptNo: b.task.AttemptNo, IP: key.ip, Host: key.host, Nonce: a.creditNonce}, ready: make(chan struct{}), done: make(chan struct{}), users: 1, pinned: pin, last: time.Now()}
		if b.localFetch {
			o.req.FetchVersion = 1
		}
		o.req.Port, err = strconv.Atoi(key.port)
		if err != nil {
			a.httpOwners.mu.Unlock()
			return nil, err
		}
		o.req.ID, err = RandomID()
		if err != nil {
			a.httpOwners.mu.Unlock()
			return nil, err
		}
		a.httpOwners.ips[key.ip] = o
		a.httpOwners.mu.Unlock()
		for retryAttempt := 0; ctx.Err() == nil; retryAttempt++ {
			var response httpcredit.OwnershipResponse
			err = a.doOwnershipRPC(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(o.taskID)+"/http-ownership", a.client.workerToken, o.req, &response)
			if err != nil {
				break
			}
			if response.Granted {
				if response.ID == "" {
					err = errors.New("ownership reply has no epoch")
					break
				}
				if b.localFetch && (response.FetchVersion != 1 || len(response.FetchLanes) == 0) {
					err = errors.New("local fetch lane was not granted")
					break
				}
				if b.localFetch {
					a.httpFetches.setLanes(response.FetchLanes)
					b.fetchMu.Lock()
					b.fetchRequestLimit, b.fetchLimitKnown = response.FetchMaxRequests, true
					b.fetchMu.Unlock()
				}
				a.httpOwners.mu.Lock()
				o.id = response.ID
				o.fetchLast = time.Now()
				if response.TaskID != "" {
					o.taskID = response.TaskID
					o.req.AttemptNo = response.AttemptNo
				}
				close(o.ready)
				a.httpOwners.mu.Unlock()
				return a.httpOwnerUse(o), nil
			}
			if b.localFetch && response.OwnerWorkerID != "" && response.OwnerWorkerID != a.workerID {
				err = &TaskError{Reason: "actual IP belongs to another Agent; requeue to sticky owner", Retryable: true}
				break
			}
			if response.RetryMS < 1 || response.RetryMS > 5000 {
				err = errors.New("invalid ownership retry")
				break
			}
			if err = waitHTTPPermit(ctx, ownershipRetryDelay(response.RetryMS, retryAttempt)); err != nil {
				break
			}
		}
		if err == nil {
			err = context.Cause(ctx)
		}
		// The acquire reply may have been lost after commit. Keep its caller-
		// chosen epoch until an idempotent quiescent release closes/tombstones it.
		a.httpOwners.mu.Lock()
		o.id = o.req.ID
		o.users = 0
		o.pinned = false
		o.draining = true
		close(o.ready)
		a.httpOwners.mu.Unlock()
		return nil, err
	}
}

func (a *Agent) httpOwnerUse(o *httpOwner) func() {
	return onceRelease(func() { a.httpOwners.mu.Lock(); o.users--; o.last = time.Now(); a.httpOwners.mu.Unlock() })
}

// The common transport calls this after final IP validation and before opening
// a socket. Its matching end hook runs only after Body.Close and socket close.
func beginHTTPRequest(ctx context.Context, ip, host, port string) (func(), error) {
	b, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if b == nil {
		return func() {}, nil
	}
	parsed, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	ip = parsed.Unmap().String()
	local, err := b.agent.acquireHTTPTarget(ctx, ip)
	if err != nil {
		return nil, err
	}
	owner, err := b.agent.takeHTTPOwner(ctx, b, httpPermitKey{ip: ip, host: host, port: port}, false)
	if err != nil {
		local()
		return nil, err
	}
	return onceRelease(func() { owner(); local() }), nil
}

func (b *httpTaskBudget) scopeHTTPOwner(ctx context.Context, key httpPermitKey) error {
	native, _ := ctx.Value(nativeHTTPOwnerKey{}).(bool)
	if b.task.HTTPOwnershipVersion != 1 || httpadmission.HasLifetime(ctx) || native {
		return nil
	}
	if b.ownerScopes == nil {
		b.ownerScopes = make(map[string]func())
	}
	if b.ownerScopes[key.ip] != nil {
		return nil
	}
	pinned, _ := ctx.Value(helperHTTPKey{}).(bool)
	end, err := b.agent.takeHTTPOwner(ctx, b, key, pinned)
	if err != nil {
		return err
	}
	if pinned {
		end()
		return nil
	}
	b.ownerScopes[key.ip] = end
	return nil
}

// Entry-point defers call this after all scoped native sockets have closed.
// It is separate from rate settlement, which may also happen at a checkpoint.
func finishHTTPOwnershipBudget(ctx context.Context) {
	b, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if b == nil {
		return
	}
	b.agent.closeHTTPFetches(b.task.ID)
	b.ownerMu.Lock()
	defer b.ownerMu.Unlock()
	for ip, end := range b.ownerScopes {
		end()
		delete(b.ownerScopes, ip)
	}
}

func (a *Agent) beginHelperHTTP(ctx context.Context, ip string) (func(), error) {
	b, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if b == nil || b.task.HTTPOwnershipVersion != 1 {
		return func() {}, nil
	}
	var p struct {
		Endpoints []Endpoint `json:"endpoints"`
		Endpoint  *Endpoint  `json:"endpoint"`
	}
	if json.Unmarshal(b.task.Payload, &p) != nil {
		return nil, errors.New("invalid helper ownership scope")
	}
	if p.Endpoint != nil {
		p.Endpoints = append(p.Endpoints, *p.Endpoint)
	}
	for _, ep := range p.Endpoints {
		raw, err := endpointURL(ep)
		if err != nil {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if ep.IP != "" {
			assigned, err := netip.ParseAddr(ep.IP)
			actual, e := netip.ParseAddr(ip)
			if err != nil || e != nil || assigned.Unmap() != actual.Unmap() {
				continue
			}
		}
		return a.takeHTTPOwner(ctx, b, httpPermitKey{ip: ip, host: u.Hostname(), port: urlPort(u)}, true)
	}
	return nil, errors.New("helper has no authorized ownership origin")
}

// RLock spans a whole IPC execution. A yield takes the exclusive lock, waits
// for running IPCs, kills/waits every resident helper, then drops their pins.
func (a *Agent) matchHTTPBundle(ctx context.Context, input webevidence.MatchRequest, schema string, resolve func(context.Context) (string, error)) (webevidence.MatchResult, error) {
	if input.Active != nil {
		if a.isSmallBrowserNode() {
			if err := a.waitBrowserColdStart(ctx); err != nil {
				return webevidence.MatchResult{}, err
			}
			if a.activeBrowserCount() > 0 && a.smallNodeActiveMatch != nil {
				select {
				case a.smallNodeActiveMatch <- struct{}{}:
					defer func() { <-a.smallNodeActiveMatch }()
				case <-ctx.Done():
					return webevidence.MatchResult{}, context.Cause(ctx)
				}
			}
		}
		end, err := a.helperHTTPExecutionProof(ctx, input.Active.ConnectIP)
		if err != nil {
			return webevidence.MatchResult{}, err
		}
		closed := false
		defer func() { end(closed) }()
		// Active templates may spend seconds waiting on this IP. A separate,
		// bounded engine keeps passive work on other peers out of that queue.
		result, err := a.activeFingerprints.matchBundle(ctx, input, schema, resolve)
		closed = err == nil && result.SocketsClosed
		return result, err
	} else {
		a.httpHelpers.RLock()
		defer a.httpHelpers.RUnlock()
	}
	return a.fingerprints.matchBundle(ctx, input, schema, resolve)
}

func (a *Agent) helperHTTPExecution(ctx context.Context, ip string) (func(), error) {
	end, err := a.helperHTTPExecutionProof(ctx, ip)
	if err != nil {
		return nil, err
	}
	return func() { end(false) }, nil
}

func (a *Agent) helperHTTPExecutionProof(ctx context.Context, ip string) (func(bool), error) {
	if localHTTPFetch(ctx) {
		return func(bool) {}, nil
	}
	for {
		end, err := a.beginHelperHTTP(ctx, ip)
		if err != nil {
			return nil, err
		}
		a.httpHelpers.RLock()
		if ctx.Err() != nil {
			a.httpHelpers.RUnlock()
			end()
			return nil, context.Cause(ctx)
		}
		a.httpOwners.mu.Lock()
		parsed, _ := netip.ParseAddr(ip)
		o := a.httpOwners.ips[parsed.Unmap().String()]
		ready := o == nil || !o.draining
		if ready && o != nil {
			o.pinned = true
			o.helperUsers++
		}
		a.httpOwners.mu.Unlock()
		if ready {
			var once sync.Once
			return func(closed bool) {
				once.Do(func() {
					a.httpOwners.mu.Lock()
					if o != nil {
						o.helperUsers--
						o.retained = o.retained || !closed
						o.pinned = o.retained || o.helperUsers > 0
					}
					a.httpOwners.mu.Unlock()
					a.httpHelpers.RUnlock()
					end()
				})
			}, nil
		}
		// A writer may have drained helpers while this execution waited for
		// RLock. Drop the old reference and join the handoff, rather than start
		// a new process after the stop proof with an old ownership epoch.
		a.httpHelpers.RUnlock()
		end()
	}
}

func (a *Agent) quiesceHTTPHelpers() {
	a.httpHelpers.Lock()
	defer a.httpHelpers.Unlock()
	a.stopWebProbes()
	a.probeRPC.stop()
	a.fingerprints.stop()
	a.activeFingerprints.stop()
	a.browser.stop()
	a.httpOwners.mu.Lock()
	for _, o := range a.httpOwners.ips {
		o.pinned = false
		o.retained = false
	}
	a.httpOwners.mu.Unlock()
}

const fetchOwnershipStatusPollInterval = 10 * time.Second

func isTransientControlError(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *controlAPIError
	if errors.As(err, &apiErr) {
		return apiErr.status == http.StatusRequestTimeout || apiErr.status == http.StatusTooManyRequests || apiErr.status >= http.StatusInternalServerError
	}
	return true
}

func (a *Agent) doOwnershipRPC(ctx context.Context, method, path, token string, req, out any) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		_, err = a.client.do(ctx, a.client.control, method, path, token, req, out)
		if err == nil || ctx.Err() != nil || !isTransientControlError(err) || attempt == 2 {
			return err
		}
		delay := time.Duration(150*(attempt+1)) * time.Millisecond
		delay += rand.N(delay / 2)
		if waitErr := waitHTTPPermit(ctx, delay); waitErr != nil {
			return waitErr
		}
	}
	return err
}

func ownershipRetryDelay(retryMS, attempt int) time.Duration {
	base := time.Duration(retryMS) * time.Millisecond
	if attempt > 0 {
		base = min(500*time.Millisecond, base+time.Duration(min(attempt, 4))*50*time.Millisecond)
	}
	if jitter := base / 2; jitter > 0 {
		base += rand.N(jitter)
	}
	return base
}

func (a *Agent) maintainHTTPOwnership(ctx context.Context) {
	defer a.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var lastStatusPoll time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		a.httpOwners.mu.Lock()
		any := len(a.httpOwners.ips) > 0
		pollInterval := fetchOwnershipStatusPollInterval
		for _, o := range a.httpOwners.ips {
			if o.req.FetchVersion == 0 {
				pollInterval = 250 * time.Millisecond
				break
			}
		}
		a.httpOwners.mu.Unlock()
		if !any {
			continue
		}
		var status httpcredit.OwnershipStatus
		err := errors.New("skipped poll")
		if lastStatusPoll.IsZero() && pollInterval > time.Second {
			// New FetchVersion=1 owners were just acquired; defer the first status
			// poll by one interval instead of bursting /status at startup.
			lastStatusPoll = time.Now()
		} else if lastStatusPoll.IsZero() || time.Since(lastStatusPoll) >= pollInterval {
			lastStatusPoll = time.Now()
			statusCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, err = a.client.do(statusCtx, a.client.control, http.MethodPost, "/api/http-ownership/status", a.client.workerToken, httpcredit.OwnershipStatusRequest{WorkerID: a.workerID, SessionID: a.cfg.SessionID, Nonce: a.creditNonce}, &status)
			cancel()
		}
		needStop := false
		a.httpOwners.mu.Lock()
		if err == nil {
			for _, id := range status.Yield {
				for _, o := range a.httpOwners.ips {
					if o.id == id {
						o.draining = true
					}
				}
			}
		}
		for _, o := range a.httpOwners.ips {
			// A running item may prove that its sockets closed. Waiting for that
			// item must not enqueue a global writer and stall unrelated IPs.
			// Legacy/retained sockets still require the real process-stop proof.
			needStop = needStop || o.draining && o.pinned && (o.retained || o.helperUsers == 0)
		}
		a.httpOwners.mu.Unlock()
		if err == nil {
			a.closeHTTPFetchOwners(status.Yield)
		}
		if needStop {
			a.quiesceHTTPHelpers()
		}
		a.releaseIdleHTTPOwners(ctx, false)
	}
}

func (a *Agent) releaseIdleHTTPOwners(ctx context.Context, all bool) {
	a.httpOwners.mu.Lock()
	var idle []*httpOwner
	now := time.Now()
	for _, o := range a.httpOwners.ips {
		idleExpired := !o.last.IsZero() && now.Sub(o.last) >= 2*time.Second
		if o.id != "" && o.users == 0 && !o.pinned && !o.releasing && (all || o.draining || idleExpired) {
			o.releasing = true
			idle = append(idle, o)
		}
	}
	a.httpOwners.mu.Unlock()
	// Epochs on different peers are independent. Bound shutdown/handoff RPC
	// concurrency instead of paying one network round trip per historical IP.
	var workers sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, o := range idle {
		slots <- struct{}{}
		workers.Add(1)
		go func(o *httpOwner) {
			defer workers.Done()
			defer func() { <-slots }()
			req := o.req
			req.ID = o.id
			req.Release = true
			req.Quiescent = true
			var out httpcredit.OwnershipResponse
			releaseCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, err := a.client.do(releaseCtx, a.client.control, http.MethodPost, "/api/tasks/"+url.PathEscape(o.taskID)+"/http-ownership", a.client.workerToken, req, &out)
			cancel()
			a.httpOwners.mu.Lock()
			if err == nil && out.Released {
				delete(a.httpOwners.ips, o.req.IP)
				close(o.done)
			} else {
				o.releasing = false
				o.draining = true
			}
			a.httpOwners.mu.Unlock()
		}(o)
	}
	workers.Wait()
}
