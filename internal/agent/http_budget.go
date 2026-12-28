package agent

import (
	"context"
	"crypto/subtle"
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
	"sync/atomic"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

type httpBudgetKey struct{}
type httpFullSegmentKey struct{}
type httpPermitBatchLimitKey struct{}
type httpPermitBatchLimit struct {
	remaining int
	multi     bool
}
type httpPermitKey struct {
	ip, host, port string
	segment        int
}
type httpPermitSlot struct{ notBefore, validUntil time.Time }
type httpTaskBudget struct {
	localFetch        bool
	fetchMu           sync.Mutex
	fetchCounts       map[string]httpcredit.FetchCheckpoint
	fetchLimitKnown   bool
	fetchRequestLimit int
	fetchRateProfile  string
	fetchErr          error
	agent             *Agent
	task              Task
	lock              chan struct{}
	seq               int64
	grants            atomic.Int64
	// Single grants retain the old wire format until Control advertises batching.
	shared              *httpSessionCredits
	reservation         *httpcredit.SegmentReservation
	reservationDeadline time.Time
	sessionPool         bool
	bindings            map[httpPermitKey]string
	creditSupported     bool
	clockSupported      bool
	arrivalSupported    bool
	ownerMu             sync.Mutex
	ownerScopes         map[string]func()
	credits             map[httpPermitKey]*localHTTPCredit
	batchSupported      bool
	key                 httpPermitKey
	slots               []httpPermitSlot
	tcpFetchLast        time.Time
}

func (a *Agent) withHTTPBudget(ctx context.Context, task Task) context.Context {
	budget := &httpTaskBudget{agent: a, task: task, lock: make(chan struct{}, 1), creditSupported: task.HTTPCreditVersion == 1, clockSupported: task.HTTPClockVersion == httpcredit.ClockVersion, arrivalSupported: task.HTTPArrivalVersion == httpcredit.ClockArrivalVersion}
	var profile struct {
		Fetch string `json:"http_fetch_profile"`
		Rate  string `json:"http_rate_profile"`
	}
	budget.localFetch = json.Unmarshal(task.Payload, &profile) == nil && profile.Fetch == webevidence.FetchProfile
	budget.fetchRateProfile = profile.Rate
	if budget.localFetch {
		return context.WithValue(ctx, httpBudgetKey{}, budget)
	}
	if task.HTTPPassivePool && task.Type == "http" && !task.requestSentAt.IsZero() && !task.ServerTime.IsZero() {
		budget.reservation = httpcredit.PassiveReservation(task.Payload)
	}
	if budget.reservation != nil {
		budget.reservationDeadline = localDeadline(task.requestSentAt, task.ServerTime, budget.reservation.Deadline)
	}
	if (plainHTTPTask(task) || budget.reservation != nil) && a.httpCredits != nil {
		budget.shared = a.httpCredits
		budget.sessionPool = true
	}
	return context.WithValue(ctx, httpBudgetKey{}, budget)
}

func finishHTTPFetchBudget(ctx context.Context, runErr *error) {
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchMu.Lock()
	defer b.fetchMu.Unlock()
	if b.fetchErr != nil {
		*runErr = b.fetchErr
	}
}

func admitHTTPRequest(ctx context.Context, ip, host, port string) error {
	_, err := admitHTTPPermit(ctx, ip, host, port)
	return err
}

// admitTCPConnection admits a single outbound TCP PoC dial against the target IP.
// Unlike HTTP transport probes, TCP PoC traffic uses the loopback TCP proxy
// rather than /fetch, so local-fetch-v1 runs still pace per IP via collaborative
// ownership/fetch lanes (or per-budget IP interval when ownership v1 is unset)
// without tripping "local-fetch task must send through /fetch".
func admitTCPConnection(ctx context.Context, ip, host, port string) error {
	budget, ok := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if !ok || !budget.localFetch {
		return admitHTTPRequest(ctx, ip, host, port)
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("invalid TCP admission IP %q: %w", ip, err)
	}
	ip = parsed.Unmap().String()
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return errors.New("invalid TCP admission port")
	}
	if budget.agent != nil {
		releaseLocal, err := budget.agent.acquireHTTPTarget(ctx, ip)
		if err != nil {
			return err
		}
		defer releaseLocal()
	}
	var owner *httpOwner
	if budget.agent != nil && budget.task.HTTPOwnershipVersion == 1 {
		key := httpPermitKey{ip: ip, host: host, port: port}
		ownerRelease, err := budget.agent.takeHTTPOwner(ctx, budget, key, false)
		if err != nil {
			return err
		}
		defer ownerRelease()
		budget.agent.httpOwners.mu.Lock()
		owner = budget.agent.httpOwners.ips[ip]
		budget.agent.httpOwners.mu.Unlock()
	}
	if owner != nil {
		done, err := budget.agent.httpFetches.beginSend(ctx, owner, budget.fetchRateProfile)
		if err != nil {
			return err
		}
		done(true)
		return nil
	}
	select {
	case budget.lock <- struct{}{}:
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	defer func() { <-budget.lock }()
	interval := time.Second / 10
	if budget.fetchRateProfile == webevidence.HTTPRateFast {
		interval = time.Second / 25
	}
	if !budget.tcpFetchLast.IsZero() {
		if delay := time.Until(budget.tcpFetchLast.Add(interval)); delay > 0 {
			if err := waitHTTPPermit(ctx, delay); err != nil {
				return err
			}
		}
	}
	budget.tcpFetchLast = time.Now()
	return nil
}
func admitHTTPPermit(ctx context.Context, ip, host, port string) (time.Time, error) {
	return admitHTTPPermitMode(ctx, ip, host, port, true)
}
func admitHTTPPermitMode(ctx context.Context, ip, host, port string, wait bool) (time.Time, error) {
	budget, ok := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if !ok {
		return time.Now().Add(500 * time.Millisecond), nil
	}
	if budget.localFetch {
		return time.Time{}, errors.New("local-fetch task must send through /fetch")
	}
	// Queueing and renewing burned credit stay within the entry's existing
	// admission bound. This does not extend any individual lease or slot.
	if wait {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, 90*time.Second)
		defer stop()
	}
	number, err := strconv.Atoi(port)
	if err != nil || net.ParseIP(ip) == nil || number < 1 || number > 65535 {
		return time.Time{}, fmt.Errorf("invalid HTTP admission target")
	}
	parsedIP, _ := netip.ParseAddr(ip)
	ip = parsedIP.Unmap().String()
	segment, _ := ctx.Value(httpFullSegmentKey{}).(int)
	key := httpPermitKey{ip, host, port, segment}
	budget.ownerMu.Lock()
	ownerErr := budget.scopeHTTPOwner(ctx, key)
	budget.ownerMu.Unlock()
	if ownerErr != nil {
		return time.Time{}, ownerErr
	}
	for {
		select {
		case budget.lock <- struct{}{}:
		case <-ctx.Done():
			return time.Time{}, context.Cause(ctx)
		}
		slot, retry, err := func() (*httpPermitSlot, time.Duration, error) {
			if ctx.Err() != nil {
				return nil, 0, context.Cause(ctx)
			}
			if budget.creditSupported {
				if budget.shared != nil {
					return budget.pooledPermit(ctx, key, wait)
				}
				return budget.creditPermit(ctx, key, wait)
			}
			if budget.key != key {
				budget.key, budget.slots = key, nil
			}
			now := time.Now()
			for len(budget.slots) > 0 && !now.Before(budget.slots[0].validUntil) {
				budget.slots = budget.slots[1:]
			}
			if len(budget.slots) > 0 {
				slot := budget.slots[0]
				if !wait && now.Before(slot.notBefore) {
					return nil, 0, httpadmission.ErrPending
				}
				budget.slots = budget.slots[1:]
				return &slot, 0, nil
			}
			count := 1
			limit, limited := ctx.Value(httpPermitBatchLimitKey{}).(httpPermitBatchLimit)
			if budget.batchSupported && segment > 0 && budget.grants.Load() >= 2 && (!limited || limit.multi) {
				count = 8
			}
			if limited {
				count = min(count, max(1, limit.remaining))
			}
			budget.seq++
			request := map[string]any{"worker_id": budget.agent.workerID, "session_id": budget.agent.cfg.SessionID, "attempt_no": budget.task.AttemptNo, "request_id": strconv.FormatInt(budget.seq, 10), "connect_ip": ip, "host": host, "port": number}
			if budget.task.HTTPOwnershipVersion == 1 {
				request["ownership_version"] = 1
			}
			if count > 1 {
				request["count"] = count
			}
			if segment > 0 {
				request["segment"] = segment
			}
			var response struct {
				CreditVersion int       `json:"credit_lease_version"`
				Granted       bool      `json:"granted"`
				GrantCount    int       `json:"grant_count"`
				IntervalMS    int64     `json:"interval_ms"`
				ServerTime    time.Time `json:"server_time"`
				ValidUntil    time.Time `json:"valid_until"`
				RetryAfterMS  int64     `json:"retry_after_ms"`
			}
			sentAt, err := budget.agent.client.do(ctx, budget.agent.client.control, http.MethodPost, "/api/tasks/"+url.PathEscape(budget.task.ID)+"/http-permit", budget.agent.client.workerToken, request, &response)
			if err != nil {
				return nil, 0, fmt.Errorf("HTTP permit: %w", err)
			}
			budget.creditSupported = response.CreditVersion == 1
			if !response.Granted {
				if budget.creditSupported {
					return nil, 0, nil
				}
				if response.RetryAfterMS < 1 || response.RetryAfterMS > 5000 {
					return nil, 0, fmt.Errorf("invalid HTTP permit retry interval")
				}
				return nil, time.Duration(response.RetryAfterMS) * time.Millisecond, nil
			}
			granted := response.GrantCount
			if granted == 0 {
				granted = 1
			} // Old Control returns a single grant without these fields.
			if granted < 1 || granted > count || granted > 1 && response.IntervalMS != 100 {
				return nil, 0, fmt.Errorf("invalid HTTP permit batch")
			}
			budget.batchSupported = response.GrantCount > 0 && response.IntervalMS == 100
			budget.grants.Add(int64(granted)) // Expired/cancelled/unused slots remain charged.
			if response.ServerTime.IsZero() || response.ValidUntil.IsZero() {
				return nil, 0, fmt.Errorf("invalid HTTP permit deadline")
			}
			interval := time.Duration(response.IntervalMS) * time.Millisecond
			remaining := response.ValidUntil.Sub(response.ServerTime)
			receivedAt := time.Now()
			for i := 0; i < granted; i++ {
				tail := time.Duration(granted-1-i) * interval
				deadline := sentAt.Add(remaining - tail - 25*time.Millisecond)
				if !receivedAt.Before(deadline) {
					continue
				}
				// Receive time bounds not-before conservatively; send time bounds expiry.
				delay := max(time.Duration(0), remaining-tail-500*time.Millisecond)
				budget.slots = append(budget.slots, httpPermitSlot{receivedAt.Add(delay), deadline})
			}
			if len(budget.slots) == 0 {
				return nil, 0, errCreditExpired
			}
			// Own the first usable slot before another endpoint can replace the cache.
			slot := budget.slots[0]
			if !wait && receivedAt.Before(slot.notBefore) {
				return nil, 0, httpadmission.ErrPending
			}
			budget.slots = budget.slots[1:]
			return &slot, 0, nil
		}()
		<-budget.lock
		if slot != nil {
			if err := waitHTTPPermit(ctx, time.Until(slot.notBefore)); err != nil {
				return time.Time{}, err
			}
			if !validHTTPPermitDeadline(slot.validUntil) {
				err = errCreditExpired
			} else {
				return slot.validUntil, nil
			}
		}
		if errors.Is(err, errCreditExpired) {
			if !wait {
				return time.Time{}, fmt.Errorf("%w: %v", httpadmission.ErrPending, err)
			}
			// Normal credit contention is not a terminal helper failure. Burn
			// unusable slots, then renew without ever widening their windows.
			if err := waitHTTPPermit(ctx, httpcredit.Safety); err != nil {
				return time.Time{}, err
			}
			continue
		}
		if err != nil {
			return time.Time{}, err
		}
		if retry > 0 {
			if !wait {
				return time.Time{}, httpadmission.ErrPending
			}
			if err := waitHTTPPermit(ctx, retry); err != nil {
				return time.Time{}, err
			}
		}
	}
}

func waitHTTPPermit(ctx context.Context, delay time.Duration) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}

// localAdmissionFailureStatus classifies a local admission failure that
// survived admitHTTPPermitMode. Queue and window-edge conditions are renewed
// inside that loop, so a remaining error is terminal for this helper request.
// The helper-visible body is a bounded category, never raw Control/DB text.
func localAdmissionFailureStatus(err error) (int, string) {
	switch {
	case errors.Is(err, httpadmission.ErrPending):
		return http.StatusTooManyRequests, "pending"
	case errors.Is(err, errCreditExpired):
		// With wait=true this is renewed inside the loop; keep the category for
		// the non-waiting transport path and for diagnostics.
		return http.StatusServiceUnavailable, "admission window expired"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusServiceUnavailable, "admission budget exhausted"
	case errors.Is(err, context.Canceled):
		return http.StatusServiceUnavailable, "admission canceled"
	case errors.Is(err, errCreditArrivalStampMissing):
		return http.StatusServiceUnavailable, "admission protocol error"
	default:
		var apiErr *controlAPIError
		if errors.As(err, &apiErr) {
			return http.StatusServiceUnavailable, "admission rejected by control"
		}
		return http.StatusServiceUnavailable, "admission failed"
	}
}

type budgetHTTPTransport struct {
	transport     *http.Transport
	timeout       time.Duration
	singleAttempt bool
}

func (b budgetHTTPTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if localHTTPFetch(request.Context()) {
		return b.localRoundTrip(request)
	}
	return (httpadmission.Transport{Base: b.transport, NetworkTimeout: b.timeout, Permit: admitHTTPPermitMode, Begin: beginHTTPRequest}).RoundTrip(request)
}

// This callback carries only one item's random bearer token. Worker credentials
// and the complete task binding remain in this process, never helper IPC/env.
type webEntryBudget struct {
	mu         sync.Mutex
	used       int
	operations map[string]string
	maximum    int
}

func (b *webEntryBudget) consumeAtLeast(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used = max(b.used, n)
}
func (b *webEntryBudget) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.used }

type webAdmissionLimit struct {
	entry           *webEntryBudget
	exactURL        bool
	maxRequests     int
	maxResponseBody int
	permitPort      string // Original assignment port when execution follows a verified upgrade.
	networkTimeout  time.Duration
	noRetry         bool
	responded       bool
}

func startWebAdmission(ctx context.Context, inputID, fixedIP string, base *url.URL, alternate bool) (string, string, func(), error) {
	return startWebAdmissionLimited(ctx, inputID, fixedIP, base, alternate, nil)
}
func startWebAdmissionLimited(ctx context.Context, inputID, fixedIP string, base *url.URL, alternate bool, limit *webAdmissionLimit) (string, string, func(), error) {
	ctx = context.WithValue(ctx, helperHTTPKey{}, true)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	token, err := RandomID()
	if err != nil {
		listener.Close()
		return "", "", nil, err
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	localOperations := map[int]string{}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		if r.Method != http.MethodPost || r.URL.Path != "/admit" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		var item struct {
			ID         string `json:"id"`
			URL        string `json:"url"`
			Wait       *bool  `json:"wait,omitempty"`
			RequestSeq int    `json:"request_seq,omitempty"`
		}
		bodyLimit := int64(4097)
		if limit != nil {
			bodyLimit = 8193
		}
		if json.NewDecoder(io.LimitReader(r.Body, bodyLimit)).Decode(&item) != nil || item.ID != inputID {
			http.Error(w, "invalid item", 400)
			return
		}
		target, err := url.Parse(item.URL)
		if err != nil || target.User != nil || target.Fragment != "" || !sameAuthority(target, base) || (target.Scheme != base.Scheme && (!alternate || target.Scheme != "http" && target.Scheme != "https")) {
			http.Error(w, "outside entry", 400)
			return
		}
		var batchLimit httpPermitBatchLimit
		if limit != nil {
			status, message := func() (int, string) {
				if !strings.EqualFold(target.Hostname(), base.Hostname()) {
					return 400, "outside exact entry host"
				}
				limit.entry.mu.Lock()
				defer limit.entry.mu.Unlock()
				maximum := limit.entry.maximum
				if maximum <= 0 {
					maximum = 8
				}
				if item.RequestSeq < 1 || item.RequestSeq > maximum {
					return 400, "invalid logical request sequence"
				}
				if limit.exactURL && (target.Scheme != base.Scheme || target.EscapedPath() != base.EscapedPath() || target.RawQuery != base.RawQuery || target.ForceQuery != base.ForceQuery) {
					return 400, "outside supplemental URL"
				}
				if prior, exists := localOperations[item.RequestSeq]; exists && prior != item.URL {
					return 400, "logical request URL changed"
				}
				key := item.ID + "/" + strconv.Itoa(item.RequestSeq)
				if limit.entry.operations == nil {
					limit.entry.operations = map[string]string{}
				}
				if prior, exists := limit.entry.operations[key]; exists {
					if prior != item.URL {
						return 400, "logical request URL changed"
					}
				} else {
					if limit.entry.used >= maximum || limit.maxRequests > 0 && len(localOperations) >= limit.maxRequests {
						return 429, "entry request budget exhausted"
					}
					limit.entry.used++
					limit.entry.operations[key] = item.URL
					localOperations[item.RequestSeq] = item.URL
				}
				batchLimit = httpPermitBatchLimit{remaining: maximum - limit.entry.used + 1, multi: len(limit.entry.operations) >= 3}
				if limit.maxRequests > 0 {
					batchLimit.remaining = min(batchLimit.remaining, limit.maxRequests-len(localOperations)+1)
				}
				return 0, ""
			}()
			if status != 0 {
				http.Error(w, message, status)
				return
			}
		}
		wait := item.Wait == nil || *item.Wait
		permitCtx := r.Context()
		if limit != nil {
			permitCtx = context.WithValue(permitCtx, httpPermitBatchLimitKey{}, batchLimit)
		}
		deadline, err := admitHTTPPermitMode(permitCtx, fixedIP, target.Hostname(), urlPort(target), wait)
		if err != nil {
			status, reason := localAdmissionFailureStatus(err)
			http.Error(w, reason, status)
			return
		}
		now := time.Now()
		json.NewEncoder(w).Encode(map[string]int64{
			"valid_for_ms": max(int64(0), deadline.Sub(now).Milliseconds()),
			"waited_ms":    now.Sub(started).Milliseconds(),
		})
	})
	go server.Serve(listener)
	return "http://" + listener.Addr().String() + "/admit", token, func() { server.Close() }, nil
}
