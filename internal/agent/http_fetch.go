package agent

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type httpFetchLane struct{ next time.Time }

const fetchLaneInterval = 100 * time.Millisecond

type httpFetchPool struct {
	mu     sync.Mutex
	lanes  chan *httpFetchLane
	scopes map[*httpFetch]struct{}
}

func (p *httpFetchPool) setLanes(ids []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lanes != nil {
		return
	}
	p.lanes = make(chan *httpFetchLane, len(ids))
	for range ids {
		p.lanes <- &httpFetchLane{next: time.Now().Add(fetchLaneInterval)}
	}
}

// A lane is held through Write, then dated from that actual write's completion.
// Delayed goroutines therefore cannot turn old reservations into a burst.
func (p *httpFetchPool) beginSend(ctx context.Context, owner *httpOwner, profile string) (func(bool), error) {
	p.mu.Lock()
	lanes := p.lanes
	p.mu.Unlock()
	if lanes == nil {
		return nil, errors.New("local fetch has no cluster lane")
	}
	var lane *httpFetchLane
	select {
	case lane = <-lanes:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	owner.fetchMu.Lock()
	for {
		next := owner.fetchLast.Add(owner.fetchInterval(profile))
		if lane.next.After(next) {
			next = lane.next
		}
		if owner.fetchBackoff.After(next) {
			next = owner.fetchBackoff
		}
		if !next.After(time.Now()) {
			break
		}
		if err := waitHTTPPermit(ctx, time.Until(next)); err != nil {
			owner.fetchMu.Unlock()
			lanes <- lane
			return nil, err
		}
	}
	return func(sent bool) {
		if sent {
			owner.fetchLast = time.Now()
			lane.next = owner.fetchLast.Add(fetchLaneInterval)
		}
		owner.fetchMu.Unlock()
		lanes <- lane
	}, nil
}

func (o *httpOwner) fetchConcurrency(profile string) int {
	if profile == webevidence.HTTPRateFast && o.fetchSafeUsers.Load() == 0 && o.fetchHealthy.Load() && !o.fetchDegraded.Load() {
		return 2
	}
	return 1
}

func (o *httpOwner) fetchInterval(profile string) time.Duration {
	if o.fetchConcurrency(profile) == 2 {
		return time.Second / 25
	}
	return time.Second / 10
}

type httpFetchReplay struct {
	digest [32]byte
	result webevidence.FetchResponse
	bytes  int
}

func localHTTPFetch(ctx context.Context) bool {
	b, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	return b != nil && b.localFetch
}

// Legacy helpers hold the IP slot while they own sockets. Local-fetch helpers
// hold no target sockets; /fetch takes that slot around each actual send.
func (a *Agent) acquireHelperHTTPTarget(ctx context.Context, ip string) (func(), error) {
	if localHTTPFetch(ctx) {
		return func() {}, nil
	}
	return a.acquireHTTPTarget(ctx, ip)
}

func startWebFetch(ctx context.Context, input *webevidence.ProbeRequest, base *url.URL, limit *webAdmissionLimit) (func() error, error) {
	if localHTTPFetch(ctx) {
		b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
		if input.Identity.TaskID == "" {
			input.Identity = webevidence.ExecutionIdentity{TaskID: b.task.ID, AttemptNo: b.task.AttemptNo, EntryID: input.ID, EntryURL: input.URL}
		}
		host, sni := input.Host, input.SNI
		if host == "" {
			host = input.HTTPHost
		}
		if sni == "" {
			sni = input.TLSSNI
		}
		if sni == "" {
			sni = base.Hostname()
		}
		endpoint, closeFetch, err := startHTTPFetch(ctx, input.Identity, input.ConnectIP, base, input.AlternateScheme, limit, host, sni)
		input.FetchEndpoint = endpoint
		return closeFetch, err
	}
	admission, token, closeAdmission, err := startWebProbeAdmission(ctx, input.ID, input.ConnectIP, base, input.AlternateScheme, limit)
	if err != nil {
		return nil, err
	}
	input.AdmissionURL, input.AdmissionToken = admission, token
	return func() error { closeAdmission(); return nil }, nil
}

// In-process HTTP (including Service HEAD) uses the same bound egress. Resolve
// from the assignment, never from a helper-selected peer or transport proxy.
func (t budgetHTTPTransport) localRoundTrip(request *http.Request) (*http.Response, error) {
	b := request.Context().Value(httpBudgetKey{}).(*httpTaskBudget)
	var scope struct {
		Endpoints []Endpoint `json:"endpoints"`
		Endpoint  *Endpoint  `json:"endpoint"`
	}
	if err := json.Unmarshal(b.task.Payload, &scope); err != nil {
		return nil, err
	}
	if scope.Endpoint != nil {
		scope.Endpoints = append(scope.Endpoints, *scope.Endpoint)
	}
	for _, ep := range scope.Endpoints {
		raw, err := endpointURL(ep)
		if err != nil {
			continue
		}
		base, err := url.Parse(raw)
		if err != nil || !allowedWebEntryURL(base, request.URL, ep.URL == "") {
			continue
		}
		ip, err := b.agent.httpDialHost(request.Context(), request.URL.Hostname(), urlPort(request.URL), ep.IP, base.Hostname())
		if err != nil {
			return nil, err
		}
		sni := request.URL.Hostname()
		if t.transport.TLSClientConfig != nil && t.transport.TLSClientConfig.ServerName != "" {
			sni = t.transport.TLSClientConfig.ServerName
		}
		identity := webevidence.ExecutionIdentity{TaskID: b.task.ID, AttemptNo: b.task.AttemptNo, EntryID: webevidence.SHA256([]byte(raw))}
		endpoint, closeFetch, err := startHTTPFetch(request.Context(), identity, ip, request.URL, ep.URL == "", &webAdmissionLimit{networkTimeout: t.timeout, noRetry: t.singleAttempt, permitPort: urlPort(base)}, request.Host, sni)
		if err != nil {
			return nil, err
		}
		result, err := endpoint.Do(request, identity, 1, ip, sni)
		if closeErr := closeFetch(); closeErr != nil {
			return nil, closeErr
		}
		if err != nil {
			return nil, err
		}
		return result.HTTPResponse(request)
	}
	return nil, errors.New("HTTP request outside fetch task scope")
}

const (
	maxFetchSequenceWindow = 256
	maxFetchIdleConns      = 2
)

type httpFetchConn struct {
	conn      net.Conn
	reader    *bufio.Reader
	readLimit *io.LimitedReader
	origin    string
}

type httpFetch struct {
	agent                  *Agent
	budget                 *httpTaskBudget
	owner                  *httpOwner
	identity               webevidence.ExecutionIdentity
	ip, host, sni          string
	permitHost, permitPort string
	base                   *url.URL
	alternate, httpsLocked bool
	limit                  *webAdmissionLimit
	maximum                int
	maxResponseBody        int
	ctx                    context.Context
	cancel                 context.CancelFunc
	server                 *http.Server
	endOwner               func()
	mu                     sync.Mutex
	closed                 bool
	wg                     sync.WaitGroup
	once                   sync.Once
	closeErr               error
	stateMu                sync.Mutex
	httpsWriteMu           sync.RWMutex
	low                    int64
	executed               map[int64]struct{}
	inFlight               map[int64]chan struct{}
	replays                map[int64]httpFetchReplay
	order                  []int64
	replayBytes            int
	requests               int
	responded              bool
	consecutiveDead        int
	retryErr               error
	connMu                 sync.Mutex
	idleConns              []*httpFetchConn
	activeConns            map[*httpFetchConn]struct{}
	dialContext            func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Reusing an IP epoch still needs this task's frozen cumulative allowance.
// The initial takeHTTPOwner reply already supplies it, so it is not posted twice.
func (a *Agent) ensureHTTPFetchBudget(ctx context.Context, b *httpTaskBudget, owner *httpOwner, key httpPermitKey) error {
	if !b.localFetch {
		return nil
	}
	b.fetchMu.Lock()
	defer b.fetchMu.Unlock()
	if b.fetchLimitKnown {
		return nil
	}
	req := owner.req
	var err error
	req.ID, err = RandomID()
	if err != nil {
		return err
	}
	req.AttemptNo, req.Host, req.FetchVersion = b.task.AttemptNo, key.host, 1
	req.Port, _ = strconv.Atoi(key.port)
	var out httpcredit.OwnershipResponse
	err = a.doOwnershipRPC(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(b.task.ID)+"/http-ownership", a.client.workerToken, req, &out)
	if err != nil {
		return err
	}
	if !out.Granted || out.ID != owner.id || out.FetchVersion != 1 {
		return errors.New("fetch task budget is unavailable")
	}
	b.fetchRequestLimit, b.fetchLimitKnown = out.FetchMaxRequests, true
	return nil
}

// Agent callers bind the execution and optional frozen HTTP Host/TLS SNI here.
// Helpers receive only FetchEndpoint and cannot choose another peer or identity.
// The close function cancels, closes and joins all sockets before dropping the
// owner reference, and returns the cumulative checkpoint error to the caller.
func startHTTPFetch(ctx context.Context, identity webevidence.ExecutionIdentity, fixedIP string, base *url.URL, alternate bool, limit *webAdmissionLimit, authority ...string) (webevidence.FetchEndpoint, func() error, error) {
	b, _ := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if b == nil || !b.localFetch || b.task.HTTPOwnershipVersion != 1 || identity.TaskID != b.task.ID || identity.AttemptNo != b.task.AttemptNo || identity.EntryID == "" {
		return webevidence.FetchEndpoint{}, nil, errors.New("fetch requires a frozen local-fetch task and exact execution identity")
	}
	ip, err := netip.ParseAddr(fixedIP)
	if err != nil || ip.Zone() != "" {
		return webevidence.FetchEndpoint{}, nil, errors.New("fetch requires a fixed IP")
	}
	ip = ip.Unmap()
	if err = b.agent.policy.validateIP(ip); err != nil {
		return webevidence.FetchEndpoint{}, nil, err
	}
	if !allowedWebEntryURL(base, base, alternate) {
		return webevidence.FetchEndpoint{}, nil, errors.New("invalid fetch origin")
	}
	var scope struct {
		Endpoints []Endpoint `json:"endpoints"`
		Endpoint  *Endpoint  `json:"endpoint"`
	}
	if json.Unmarshal(b.task.Payload, &scope) != nil {
		return webevidence.FetchEndpoint{}, nil, errors.New("invalid fetch task scope")
	}
	if scope.Endpoint != nil {
		scope.Endpoints = append(scope.Endpoints, *scope.Endpoint)
	}
	authorized := false
	requestedPort := ""
	if limit != nil {
		requestedPort = limit.permitPort
	}
	var permitHost, permitPort string
	for _, endpoint := range scope.Endpoints {
		raw, endpointErr := endpointURL(endpoint)
		if endpointErr != nil {
			continue
		}
		assigned, endpointErr := url.Parse(raw)
		if endpointErr != nil || !allowedWebEntryURL(assigned, base, alternate) {
			continue
		}
		fixed := endpoint.IP
		if fixed == "" && net.ParseIP(assigned.Hostname()) != nil {
			fixed = assigned.Hostname()
		}
		if fixed != "" {
			bound, parseErr := netip.ParseAddr(fixed)
			if parseErr != nil || bound.Unmap() != ip {
				continue
			}
		}
		if !authorized {
			authorized = true
			permitHost = assigned.Hostname()
			permitPort = urlPort(assigned)
		}
		if requestedPort == "" || urlPort(assigned) == requestedPort {
			permitHost = assigned.Hostname()
			permitPort = urlPort(assigned)
			break
		}
	}
	if !authorized {
		return webevidence.FetchEndpoint{}, nil, errors.New("fetch origin does not match task")
	}
	if requestedPort != "" {
		permitPort = requestedPort
	}
	if err = b.agent.policy.validateEndpoint(ctx, ip.String(), urlPort(base)); err != nil {
		return webevidence.FetchEndpoint{}, nil, err
	}
	end, err := b.agent.takeHTTPOwner(ctx, b, httpPermitKey{ip: ip.String(), host: permitHost, port: permitPort}, false)
	if err != nil {
		return webevidence.FetchEndpoint{}, nil, fmt.Errorf("http-ownership: %w", err)
	}
	b.agent.httpOwners.mu.Lock()
	owner := b.agent.httpOwners.ips[ip.String()]
	b.agent.httpOwners.mu.Unlock()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		end()
		return webevidence.FetchEndpoint{}, nil, err
	}
	token, err := RandomID()
	if err != nil {
		listener.Close()
		end()
		return webevidence.FetchEndpoint{}, nil, err
	}
	scopeCtx, cancel := context.WithCancel(ctx)
	copyBase := *base
	maxResponseBody := webevidence.MaxBody
	if limit != nil && limit.maxResponseBody > maxResponseBody {
		maxResponseBody = min(limit.maxResponseBody, webevidence.MaxBrowserResourceBody)
	}
	p := &httpFetch{agent: b.agent, budget: b, owner: owner, identity: identity, ip: ip.String(), host: base.Host, sni: base.Hostname(), permitHost: permitHost, permitPort: permitPort, base: &copyBase,
		alternate: alternate, httpsLocked: base.Scheme == "https" && !alternate, responded: limit != nil && limit.responded, limit: limit, maxResponseBody: maxResponseBody, ctx: scopeCtx, cancel: cancel, endOwner: end,
		executed: make(map[int64]struct{}), inFlight: make(map[int64]chan struct{}), replays: make(map[int64]httpFetchReplay), activeConns: make(map[*httpFetchConn]struct{})}
	if b.fetchRateProfile != webevidence.HTTPRateFast {
		owner.fetchSafeUsers.Add(1)
	}
	if len(authority) > 0 && authority[0] != "" {
		p.host = authority[0]
	}
	if len(authority) > 1 {
		p.sni = authority[1]
	}
	b.fetchMu.Lock()
	p.maximum = b.fetchRequestLimit
	b.fetchMu.Unlock()
	p.server = &http.Server{ReadHeaderTimeout: time.Second, BaseContext: func(net.Listener) context.Context { return scopeCtx }}
	p.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/fetch" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		var req webevidence.FetchRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, webevidence.MaxMessage))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			http.Error(w, "invalid fetch request", 400)
			return
		}
		result := p.fetch(r.Context(), req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})
	b.agent.httpFetches.mu.Lock()
	if b.agent.httpFetches.scopes == nil {
		b.agent.httpFetches.scopes = make(map[*httpFetch]struct{})
	}
	b.agent.httpFetches.scopes[p] = struct{}{}
	b.agent.httpFetches.mu.Unlock()
	go p.server.Serve(listener)
	go func() { <-scopeCtx.Done(); _ = p.close() }()
	return webevidence.FetchEndpoint{URL: "http://" + listener.Addr().String() + "/fetch", Token: token, OwnerEpoch: owner.id}, p.close, nil
}

func (p *httpFetch) fetch(ctx context.Context, in webevidence.FetchRequest) webevidence.FetchResponse {
	fail := func(reason string) webevidence.FetchResponse { return webevidence.FetchResponse{StopReason: reason} }
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return fail("fetch_closed")
	}
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()
	if ctx.Err() != nil || p.ctx.Err() != nil {
		return fail("fetch_canceled")
	}
	if in.ExecutionIdentity != p.identity || in.OwnerEpoch != p.owner.id || in.ConnectIP != p.ip || in.SNI != p.sni || in.LogicalSeq < 1 || len(in.Body) > webevidence.MaxBody || in.MaxResponseBody < 0 || in.MaxResponseBody > webevidence.MaxBrowserResourceBody {
		return fail("fetch_scope_mismatch")
	}
	responseLimit := webevidence.MaxBody
	if in.MaxResponseBody > responseLimit && p.maxResponseBody > webevidence.MaxBody {
		responseLimit = min(in.MaxResponseBody, p.maxResponseBody)
	}
	u, err := url.Parse(in.URL)
	if err != nil || !allowedWebEntryURL(p.base, u, p.alternate) {
		return fail("fetch_outside_origin")
	}
	host := p.host
	if p.base.Scheme == "http" && urlPort(p.base) == "80" && u.Scheme == "https" && urlPort(u) == "443" {
		if h, port, err := net.SplitHostPort(host); err == nil && port == "80" {
			host = h
		}
	}
	if in.Host != host {
		return fail("fetch_scope_mismatch")
	}
	if p.limit != nil && p.limit.exactURL && (u.Scheme != p.base.Scheme || u.EscapedPath() != p.base.EscapedPath() || u.RawQuery != p.base.RawQuery || u.ForceQuery != p.base.ForceQuery) {
		return fail("fetch_outside_exact_url")
	}
	outbound, err := http.NewRequestWithContext(ctx, in.Method, in.URL, bytes.NewReader(in.Body))
	if err != nil || in.Method == http.MethodConnect || in.Method == "" {
		return fail("fetch_invalid_method")
	}
	outbound.Host = in.Host
	outbound.Header = in.Headers.Clone()
	raw, _ := json.Marshal(in)
	digest := sha256.Sum256(raw)

	var doneCh chan struct{}
	p.stateMu.Lock()
	for {
		if p.httpsLocked && u.Scheme == "http" {
			p.stateMu.Unlock()
			return fail("fetch_outside_origin")
		}
		if old, exists := p.replays[in.LogicalSeq]; exists {
			if old.digest != digest {
				p.stateMu.Unlock()
				return fail("fetch_sequence_changed")
			}
			result := old.result
			result.ActualSent = false
			p.stateMu.Unlock()
			p.budget.fetchMu.Lock()
			c := p.budget.fetchCounts[p.ip]
			reused := int64(1)
			if c.ReusedRequests != nil {
				reused += *c.ReusedRequests
			}
			c.ReusedRequests = &reused
			p.budget.fetchCounts[p.ip] = c
			p.budget.fetchMu.Unlock()
			return result
		}
		if ch, busy := p.inFlight[in.LogicalSeq]; busy {
			p.stateMu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return fail("fetch_canceled")
			case <-p.ctx.Done():
				return fail("fetch_canceled")
			}
			p.stateMu.Lock()
			continue
		}
		if p.isSequenceEvictedLocked(in.LogicalSeq) {
			p.stateMu.Unlock()
			return fail("fetch_sequence_evicted")
		}
		if !p.responded && p.consecutiveDead >= 3 {
			p.stateMu.Unlock()
			return fail("fetch_circuit_open")
		}
		if !p.consume() {
			p.stateMu.Unlock()
			return fail("fetch_request_budget")
		}
		doneCh = make(chan struct{})
		p.inFlight[in.LogicalSeq] = doneCh
		p.stateMu.Unlock()
		break
	}

	settled := false
	var result webevidence.FetchResponse
	defer func() {
		if settled {
			return
		}
		p.stateMu.Lock()
		p.markExecutedLocked(in.LogicalSeq)
		p.rememberLocked(in.LogicalSeq, digest, result)
		delete(p.inFlight, in.LogicalSeq)
		close(doneCh)
		p.stateMu.Unlock()
	}()

	for attempt := 0; ; attempt++ {
		var retry bool
		result, retry = p.send(ctx, outbound.Clone(ctx), responseLimit)
		if result.ActualSent {
			p.budget.grants.Add(1)
			p.budget.fetchMu.Lock()
			c := p.budget.fetchCounts[p.ip]
			c.ActualSent++
			p.budget.fetchCounts[p.ip] = c
			p.budget.fetchMu.Unlock()
		}
		if !retry || p.budget.fetchRateProfile != webevidence.HTTPRateFast || (p.limit != nil && p.limit.noRetry) {
			break
		}
		if p.isHTTPSDowngrade(u) {
			result = fail("https to http downgrade blocked")
			break
		}
		if !p.isResponded() {
			// Skip retrying initial TLS probe failures; keep one lightweight retry
			// for transient network errors without poisoning IP-wide backoff.
			if result.StopReason == "fetch_tls_error" || attempt >= 1 || in.Method != http.MethodGet && in.Method != http.MethodHead || ctx.Err() != nil || !p.consumeLocked() {
				break
			}
			if waitErr := waitHTTPPermit(ctx, 100*time.Millisecond); waitErr != nil {
				break
			}
			p.dropIdleConns()
			continue
		}
		// One-way decrease for this actual-IP epoch. Recovery starts only with
		// a fresh owner, never by immediately testing a fragile target again.
		p.owner.fetchDegraded.Store(true)
		delay := time.Second << min(attempt, 3)
		if result.Response != nil {
			value := result.Response.Headers.Get("Retry-After")
			if retryAfter, err := time.ParseDuration(value + "s"); err == nil && retryAfter > 0 {
				delay = max(delay, retryAfter)
			} else if at, err := http.ParseTime(value); err == nil {
				delay = max(delay, time.Until(at))
			}
		}
		p.owner.fetchMu.Lock()
		p.owner.fetchBackoff = time.Now().Add(delay)
		p.owner.fetchMu.Unlock()
		if attempt >= 3 || in.Method != http.MethodGet && in.Method != http.MethodHead || ctx.Err() != nil || !p.consumeLocked() {
			result.StopReason = "fetch_retry_exhausted"
			break
		}
		p.dropIdleConns()
	}
	p.stateMu.Lock()
	if !p.responded && result.Response == nil && result.StopReason != "" && result.StopReason != "fetch_canceled" {
		p.consecutiveDead++
	}
	p.markExecutedLocked(in.LogicalSeq)
	p.rememberLocked(in.LogicalSeq, digest, result)
	delete(p.inFlight, in.LogicalSeq)
	close(doneCh)
	settled = true
	p.stateMu.Unlock()
	return result
}

func (p *httpFetch) isResponded() bool {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.responded
}

func (p *httpFetch) isHTTPSLocked() bool {
	p.stateMu.Lock()
	locked := p.httpsLocked
	p.stateMu.Unlock()
	return locked
}

func (p *httpFetch) isHTTPSDowngrade(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	return p.isHTTPSLocked()
}

func (p *httpFetch) consumeLocked() bool {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.consume()
}

func (p *httpFetch) isSequenceEvictedLocked(seq int64) bool {
	if seq <= p.low {
		return true
	}
	_, done := p.executed[seq]
	return done
}

func (p *httpFetch) markExecutedLocked(seq int64) {
	if seq > p.low+maxFetchSequenceWindow {
		p.low = seq - maxFetchSequenceWindow
		for s := range p.executed {
			if s <= p.low {
				delete(p.executed, s)
			}
		}
	}
	if seq > p.low {
		p.executed[seq] = struct{}{}
		for {
			if _, ok := p.executed[p.low+1]; !ok {
				break
			}
			p.low++
			delete(p.executed, p.low)
		}
	}
}

func redirectUpgradesToHTTPS(base *url.URL, status int, headers http.Header) bool {
	if base == nil || (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) {
		return false
	}
	loc := strings.TrimSpace(headers.Get("Location"))
	if loc == "" {
		return false
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return false
	}
	next := base.ResolveReference(ref)
	return strings.EqualFold(next.Scheme, "https") && strings.EqualFold(strings.TrimSuffix(next.Hostname(), "."), strings.TrimSuffix(base.Hostname(), "."))
}

func (p *httpFetch) consume() bool {
	p.budget.fetchMu.Lock()
	defer p.budget.fetchMu.Unlock()
	if p.budget.fetchCounts == nil {
		p.budget.fetchCounts = make(map[string]httpcredit.FetchCheckpoint)
	}
	c := p.budget.fetchCounts[p.ip]
	if c.ReusedRequests == nil {
		c.ReusedRequests = new(int64)
	}
	if c.LogicalAttempts >= int64(p.maximum) {
		return false
	}
	if p.limit != nil && p.limit.maxRequests > 0 && p.requests >= p.limit.maxRequests {
		return false
	}
	if p.limit != nil && p.limit.entry != nil {
		e := p.limit.entry
		e.mu.Lock()
		defer e.mu.Unlock()
		maximum := e.maximum
		if maximum <= 0 {
			maximum = p.maximum
		}
		if e.used >= maximum {
			return false
		}
		e.used++
	}
	p.requests++
	c.LogicalAttempts++
	p.budget.fetchCounts[p.ip] = c
	return true
}

// One wire attempt, no redirect. The caller accounts and bounds safe retries.
func (p *httpFetch) send(ctx context.Context, req *http.Request, responseLimit int) (result webevidence.FetchResponse, retry bool) {
	endIP, err := p.agent.acquireHTTPTargetLimit(ctx, p.ip, func() int { return p.owner.fetchConcurrency(p.budget.fetchRateProfile) })
	if err != nil {
		result.StopReason = "fetch_canceled"
		return
	}
	defer endIP()
	endLane, err := p.agent.httpFetches.beginSend(ctx, p.owner, p.budget.fetchRateProfile)
	if err != nil {
		result.StopReason = "fetch_canceled"
		return
	}
	ended := false
	defer func() {
		if !ended {
			endLane(result.ActualSent)
		}
	}()
	if p.isHTTPSDowngrade(req.URL) {
		result.StopReason = "https to http downgrade blocked"
		return
	}
	networkTimeout := 8 * time.Second
	if p.limit != nil && p.limit.networkTimeout > 0 {
		networkTimeout = p.limit.networkTimeout
	}
	netCtx, cancel := context.WithTimeout(ctx, networkTimeout)
	defer cancel()
	started := time.Now()
	var networkErr error
	defer func() {
		var timeout net.Error
		retry = retry || errors.Is(networkErr, syscall.ECONNRESET) || errors.Is(networkErr, syscall.EPIPE) || errors.Is(networkErr, io.EOF) || errors.Is(networkErr, io.ErrUnexpectedEOF) || errors.As(networkErr, &timeout) && timeout.Timeout() || netCtx.Err() != nil && ctx.Err() == nil
		if retry && p.budget.fetchRateProfile == webevidence.HTTPRateFast {
			p.owner.fetchDegraded.Store(true)
		}
		if !retry && result.Response != nil && result.Response.Completeness == "full" && result.Response.StatusCode < 400 && time.Since(started) <= 500*time.Millisecond {
			p.owner.fetchHealthy.Store(true)
		}
	}()
	origin := req.URL.Scheme + "://" + req.URL.Host
	fc, stopReason, dialErr := p.borrowConn(netCtx, req, origin)
	if stopReason != "" {
		if dialErr != nil {
			networkErr = dialErr
		}
		result.StopReason = stopReason
		return
	}
	stop := context.AfterFunc(netCtx, func() { fc.conn.Close() })
	keepConn := false
	defer func() {
		if !stop() {
			keepConn = false
		}
		if keepConn {
			_ = fc.conn.SetDeadline(time.Time{})
			p.returnConn(fc)
		} else {
			p.closeConn(fc)
		}
	}()
	deadline, _ := netCtx.Deadline()
	_ = fc.conn.SetDeadline(deadline)
	writer := &httpFetchWriter{Writer: fc.conn}
	if strings.EqualFold(req.URL.Scheme, "http") {
		p.httpsWriteMu.RLock()
		if p.isHTTPSDowngrade(req.URL) {
			p.httpsWriteMu.RUnlock()
			result.StopReason = "https to http downgrade blocked"
			return
		}
		err = req.Write(writer)
		p.httpsWriteMu.RUnlock()
	} else {
		err = req.Write(writer)
	}
	result.ActualSent = writer.sent
	endLane(result.ActualSent)
	ended = true
	if err != nil {
		networkErr = err
		result.StopReason = "fetch_write_error"
		return
	}
	fc.readLimit.N = 64 << 10
	response, err := http.ReadResponse(fc.reader, req)
	for err == nil && response.StatusCode >= 100 && response.StatusCode < 200 && response.StatusCode != 101 {
		response, err = http.ReadResponse(fc.reader, req)
	}
	if err != nil {
		networkErr = err
		result.StopReason = "fetch_response_error"
		return
	}
	fc.readLimit.N = 1 << 62 // Framing is streamed; only headers and retained bodies need memory bounds.
	if responseLimit <= 0 {
		responseLimit = webevidence.MaxBody
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, int64(responseLimit)+1))
	networkErr = readErr
	retry = response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable
	evidence := &webevidence.Response{URL: req.URL.String(), ConnectIP: p.ip, Host: req.Host, ObservedAt: time.Now().UTC(), StatusCode: response.StatusCode,
		Proto: response.Proto, Headers: response.Header.Clone(), Body: body, BodyStorage: "inline", EncodedBytes: int64(len(body)), DecodedBytes: len(body), Completeness: "full"}
	if readErr != nil || len(body) > responseLimit || response.StatusCode == http.StatusSwitchingProtocols {
		evidence.Body = body[:min(len(body), responseLimit)]
		evidence.DecodedBytes = len(evidence.Body)
		evidence.Completeness = "partial"
		evidence.Error = "response body incomplete or exceeds fetch profile"
		result.StopReason = "fetch_incomplete_body"
	} else if !response.Close {
		keepConn = true
	}
	response.Body.Close()
	if encoding := strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding"))); encoding != "" && encoding != "identity" && req.Method != http.MethodHead && len(evidence.Body) > 0 {
		var data []byte
		var decodeErr error
		switch encoding {
		case "gzip", "x-gzip":
			var decoded io.ReadCloser
			decoded, decodeErr = gzip.NewReader(bytes.NewReader(evidence.Body))
			if decodeErr == nil {
				data, decodeErr = io.ReadAll(io.LimitReader(decoded, int64(responseLimit)+1))
				decoded.Close()
			}
		case "deflate":
			var decoded io.ReadCloser
			decoded, decodeErr = zlib.NewReader(bytes.NewReader(evidence.Body))
			if decodeErr == nil {
				data, decodeErr = io.ReadAll(io.LimitReader(decoded, int64(responseLimit)+1))
				decoded.Close()
			}
		case "br":
			data, decodeErr = io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(evidence.Body)), int64(responseLimit)+1))
		case "zstd":
			var dec *zstd.Decoder
			dec, decodeErr = zstd.NewReader(bytes.NewReader(evidence.Body), zstd.WithDecoderMaxMemory(16<<20), zstd.WithDecoderConcurrency(1))
			if decodeErr == nil {
				data, decodeErr = io.ReadAll(io.LimitReader(dec, int64(responseLimit)+1))
				dec.Close()
			}
		default:
			decodeErr = errors.New("unsupported content encoding")
		}
		if decodeErr == nil {
			evidence.Body = data[:min(len(data), responseLimit)]
			evidence.DecodedBytes = len(evidence.Body)
			if len(data) > responseLimit {
				decodeErr = errors.New("decoded body exceeds limit")
			}
		}
		if decodeErr != nil {
			evidence.Completeness = "partial"
			evidence.Error = decodeErr.Error()
			result.StopReason = "fetch_incomplete_encoding"
		}
	}
	evidence.BodySHA256 = webevidence.SHA256(evidence.Body)
	if secure, ok := fc.conn.(*tls.Conn); ok {
		state := secure.ConnectionState()
		evidence.TLS = &webevidence.TLS{Source: "agent-fetch", ServerName: state.ServerName, Version: state.Version}
		for _, cert := range state.PeerCertificates {
			evidence.TLS.PeerCertificates = append(evidence.TLS.PeerCertificates, append([]byte(nil), cert.Raw...))
		}
	}
	var header bytes.Buffer
	fmt.Fprintf(&header, "%s %s\r\n", response.Proto, response.Status)
	_ = response.Header.Write(&header)
	if header.Len() <= 64<<10 {
		evidence.HeaderRaw = header.String() + "\r\n"
	}
	result.Response = evidence
	if evidence.StatusCode > 0 {
		lockHTTPS := req.URL.Scheme == "https" || redirectUpgradesToHTTPS(req.URL, evidence.StatusCode, evidence.Headers)
		if lockHTTPS && !p.isHTTPSLocked() {
			p.httpsWriteMu.Lock()
			p.stateMu.Lock()
			p.responded = true
			p.consecutiveDead = 0
			p.httpsLocked = true
			p.stateMu.Unlock()
			p.httpsWriteMu.Unlock()
		} else {
			p.stateMu.Lock()
			p.responded = true
			p.consecutiveDead = 0
			if lockHTTPS {
				p.httpsLocked = true
			}
			p.stateMu.Unlock()
		}
	}
	return
}

type httpFetchWriter struct {
	io.Writer
	sent bool
}

func (w *httpFetchWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.sent = w.sent || n > 0
	return n, err
}

func (p *httpFetch) borrowConn(netCtx context.Context, req *http.Request, origin string) (*httpFetchConn, string, error) {
	p.connMu.Lock()
	for len(p.idleConns) > 0 {
		idx := len(p.idleConns) - 1
		fc := p.idleConns[idx]
		p.idleConns = p.idleConns[:idx]
		if fc.origin == origin {
			p.connMu.Unlock()
			return fc, "", nil
		}
		delete(p.activeConns, fc)
		fc.conn.Close()
	}
	p.connMu.Unlock()

	ip, dialErr := p.agent.httpDialHost(netCtx, req.URL.Hostname(), urlPort(req.URL), p.ip, p.base.Hostname())
	if dialErr != nil || ip != p.ip {
		return nil, "fetch_target_guard", dialErr
	}
	dial := (&net.Dialer{}).DialContext
	if p.dialContext != nil {
		dial = p.dialContext
	}
	conn, dialErr := dial(netCtx, "tcp", net.JoinHostPort(ip, urlPort(req.URL)))
	if dialErr != nil {
		return nil, "fetch_network_error", dialErr
	}
	if req.URL.Scheme == "https" {
		secure := tls.Client(conn, &tls.Config{ServerName: p.sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, NextProtos: []string{"http/1.1"}})
		if dialErr = secure.HandshakeContext(netCtx); dialErr != nil {
			conn.Close()
			return nil, "fetch_tls_error", dialErr
		}
		conn = secure
	}
	peer, _, peerErr := net.SplitHostPort(conn.RemoteAddr().String())
	if peerErr != nil || net.ParseIP(peer) == nil || !net.ParseIP(peer).Equal(net.ParseIP(p.ip)) {
		conn.Close()
		return nil, "fetch_peer_mismatch", nil
	}
	readLimit := &io.LimitedReader{R: conn, N: 64 << 10}
	fc := &httpFetchConn{conn: conn, reader: bufio.NewReaderSize(readLimit, 16<<10), readLimit: readLimit, origin: origin}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	p.connMu.Lock()
	if closed {
		p.connMu.Unlock()
		conn.Close()
		return nil, "fetch_canceled", nil
	}
	p.activeConns[fc] = struct{}{}
	p.connMu.Unlock()
	return fc, "", nil
}

func (p *httpFetch) returnConn(fc *httpFetchConn) {
	if fc == nil {
		return
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	p.connMu.Lock()
	if closed || len(p.idleConns) >= maxFetchIdleConns {
		delete(p.activeConns, fc)
		p.connMu.Unlock()
		fc.conn.Close()
		return
	}
	p.idleConns = append(p.idleConns, fc)
	p.connMu.Unlock()
}

func (p *httpFetch) closeConn(fc *httpFetchConn) {
	if fc == nil {
		return
	}
	p.connMu.Lock()
	delete(p.activeConns, fc)
	p.connMu.Unlock()
	fc.conn.Close()
}

func (p *httpFetch) dropIdleConns() {
	p.connMu.Lock()
	idle := p.idleConns
	p.idleConns = nil
	for _, fc := range idle {
		delete(p.activeConns, fc)
	}
	p.connMu.Unlock()
	for _, fc := range idle {
		fc.conn.Close()
	}
}

func (p *httpFetch) dropAllConns() {
	p.connMu.Lock()
	p.idleConns = nil
	all := make([]*httpFetchConn, 0, len(p.activeConns))
	for fc := range p.activeConns {
		all = append(all, fc)
		delete(p.activeConns, fc)
	}
	p.connMu.Unlock()
	for _, fc := range all {
		fc.conn.Close()
	}
}

func (p *httpFetch) rememberLocked(seq int64, digest [32]byte, result webevidence.FetchResponse) {
	size := 0
	if result.Response != nil {
		size = len(result.Response.Body) + len(result.Response.HeaderRaw)
	}
	p.replays[seq] = httpFetchReplay{digest: digest, result: result, bytes: size}
	p.order = append(p.order, seq)
	p.replayBytes += size
	for len(p.order) > 16 || p.replayBytes > 16<<20 {
		old := p.order[0]
		p.order = p.order[1:]
		p.replayBytes -= p.replays[old].bytes
		delete(p.replays, old)
	}
}

func (p *httpFetch) close() error {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		p.cancel()
		_ = p.server.Close()
		p.dropAllConns()
		p.wg.Wait()
		p.dropAllConns()
		p.budget.fetchMu.Lock()
		checkpoint := p.budget.fetchCounts[p.ip]
		p.budget.fetchMu.Unlock()
		if checkpoint.LogicalAttempts > 0 {
			req := p.owner.req
			req.ID = p.owner.id
			req.AttemptNo = p.budget.task.AttemptNo
			req.Host = p.permitHost
			req.Port, _ = strconv.Atoi(p.permitPort)
			req.Checkpoint = &checkpoint
			req.FetchVersion = 1
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			var out httpcredit.OwnershipResponse
			_, p.closeErr = p.agent.client.do(ctx, p.agent.client.control, http.MethodPost, "/api/tasks/"+url.PathEscape(p.budget.task.ID)+"/http-ownership", p.agent.client.workerToken, req, &out)
			cancel()
		}
		if p.closeErr == nil {
			p.closeErr = p.retryErr
		}
		if p.closeErr != nil {
			p.budget.fetchMu.Lock()
			p.budget.fetchErr = p.closeErr
			p.budget.fetchMu.Unlock()
		}
		p.agent.httpFetches.mu.Lock()
		delete(p.agent.httpFetches.scopes, p)
		p.agent.httpFetches.mu.Unlock()
		if p.budget.fetchRateProfile != webevidence.HTTPRateFast {
			p.owner.fetchSafeUsers.Add(-1)
		}
		p.endOwner()
	})
	return p.closeErr
}

func (a *Agent) closeHTTPFetches(taskID string) {
	a.httpFetches.mu.Lock()
	var scopes []*httpFetch
	for scope := range a.httpFetches.scopes {
		if scope.budget.task.ID == taskID {
			scopes = append(scopes, scope)
		}
	}
	a.httpFetches.mu.Unlock()
	for _, scope := range scopes {
		if err := scope.close(); err != nil && a.log != nil {
			a.log.Warn("fetch checkpoint failed", "task_id", taskID, "error", err)
		}
	}
}

// The status poll carries stop intent, not a release proof. Cancel and join the
// affected scopes before releaseIdleHTTPOwners may report quiescence.
func (a *Agent) closeHTTPFetchOwners(ids []string) {
	a.httpFetches.mu.Lock()
	var scopes []*httpFetch
	var tasks []string
	for scope := range a.httpFetches.scopes {
		for _, id := range ids {
			if scope.owner.id == id {
				scopes = append(scopes, scope)
				tasks = append(tasks, scope.budget.task.ID)
				break
			}
		}
	}
	a.httpFetches.mu.Unlock()
	a.cancelTasks(tasks, errors.New("HTTP ownership revoked"))
	for _, scope := range scopes {
		_ = scope.close()
	}
}
