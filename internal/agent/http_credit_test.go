package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

func TestHTTPCreditDeterministicSlotAccounting(t *testing.T) {
	for _, pause := range []time.Duration{0, 250 * time.Millisecond, 450 * time.Millisecond} {
		t.Run(pause.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var local *localHTTPCredit
				var nextLeaseStart time.Time
				pauseAt64 := pause
				leases, expired, consumed := 0, 0, 0
				var arrivals []time.Time
				for i := 0; i < 128; i++ {
					for {
						if local == nil {
							now := time.Now()
							slotStart := now.Add(10 * time.Millisecond)
							if nextLeaseStart.After(slotStart) {
								slotStart = nextLeaseStart
							}
							local = &localHTTPCredit{sent: now, received: now, server: now, lease: httpcredit.Lease{Count: httpcredit.MaxCount, Start: slotStart, Until: slotStart.Add(127*httpcredit.Interval + httpcredit.Window)}}
							leases++
						}
						if i == 64 && pauseAt64 > 0 {
							time.Sleep(pauseAt64)
							pauseAt64 = 0
						}
						slot, err := local.take(true)
						if err != nil {
							t.Fatal(err)
						}
						if slot == nil {
							expired += local.next - local.consumed
							nextLeaseStart = local.lease.Until.Add(httpcredit.Interval)
							local = nil
							continue
						}
						if err = waitHTTPPermit(context.Background(), time.Until(slot.notBefore)); err != nil || !validHTTPPermitDeadline(slot.validUntil) {
							t.Fatal("controlled clock lost an allocated slot", err)
						}
						arrivals = append(arrivals, time.Now())
						consumed++
						break
					}
				}
				expired += local.next - local.consumed
				if consumed != 128 || leases != (128+expired+127)/128 {
					t.Fatal(leases, expired, consumed)
				}
				if pause == 0 && (expired != 0 || leases != 1 || local.next != 128 || local.consumed != 128) {
					t.Fatal("zero-loss clock did not serve exactly one lease", leases, expired)
				}
				if pause > 0 && (expired < 1 || leases != 2) {
					t.Fatal("pause did not burn slots and require renewal", leases, expired)
				}
				for i := 10; i < len(arrivals); i++ {
					if arrivals[i].Sub(arrivals[i-10]) < time.Second {
						t.Fatal("controlled clock exceeded 10/s")
					}
				}
				t.Logf("controlled_clock=true actual_allocations=%d expired_slots=%d leases=%d virtual_elapsed=%s", consumed, expired, leases, time.Since(start))
			})
		})
	}
}

func creditControl(t *testing.T, a *Agent, count int, delay time.Duration) (*atomic.Int32, func()) {
	t.Helper()
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			Credit   httpcredit.Request `json:"credit"`
			Sequence string             `json:"request_id"`
			Worker   string             `json:"worker_id"`
			Session  string             `json:"session_id"`
			IP       string             `json:"connect_ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req.Credit.LeaseID != "" {
			json.NewEncoder(w).Encode(map[string]any{"settled": true})
			return
		}
		if req.Worker != a.workerID || req.Session != a.cfg.SessionID || req.IP != "127.0.0.2" {
			t.Error("credit binding changed", req)
		}
		seq, _ := strconv.ParseInt(req.Sequence, 10, 64)
		now := time.Now().UTC()
		c := httpcredit.Lease{IssuerNonce: req.Credit.IssuerNonce, SessionPool: req.Credit.SessionPool, ID: strconv.Itoa(int(calls.Load())), SeqStart: seq, SeqEnd: seq + int64(count) - 1, Count: count, Start: now.Add(10 * time.Millisecond), IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds()}
		c.Until = c.Start.Add(time.Duration(count-1)*httpcredit.Interval + httpcredit.Window)
		time.Sleep(delay)
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "credit": c})
	}))
	t.Cleanup(s.Close)
	a.client.baseURL = s.URL
	return &calls, s.Close
}

func TestPassiveSegmentSharedRateCannotSpendAnotherTaskBudget(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	calls, _ := creditControl(t, a, 4, 0)
	now := time.Now()
	raw, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{IP: "127.0.0.2", URL: "http://credit.test/"}}, "web_execution_profile": webevidence.FullProfile, "web_scan_options": webevidence.WebScanOptions{Passive: true}, "http_progress": webevidence.EntryProgress{Segment: 1, ReservedSegment: 1, ReservedRequests: 3, SegmentRequestLimit: 3, MaxRequests: 8, MaxSegments: 4, Deadline: now.Add(time.Minute)}})
	task := Task{ID: "passive", Type: "http", AttemptNo: 1, HTTPCreditVersion: 1, Payload: raw, ServerTime: now, requestSentAt: now}
	if b := a.withHTTPBudget(context.Background(), task).Value(httpBudgetKey{}).(*httpTaskBudget); b.reservation != nil || b.shared != nil {
		t.Fatal("older Control assignment implicitly enabled passive rate pooling")
	}
	task.HTTPPassivePool = true
	ctx := context.WithValue(a.withHTTPBudget(context.Background(), task), httpFullSegmentKey{}, 1)
	for i := 0; i < 3; i++ {
		if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err == nil {
		t.Fatal("unused shared rate credit bypassed the segment budget")
	}
	if calls.Load() != 1 {
		t.Fatal("budget exhaustion contacted Control", calls.Load())
	}
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if b.grants.Load() != 3 {
		t.Fatal("task grant attestation counted pooled reservation", b.grants.Load())
	}
	a.closeSharedHTTPCredits()
}

func TestHTTPCreditLocalConcurrentCallbacks(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	calls, _ := creditControl(t, a, 24, 0)
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "credit", AttemptNo: 1, HTTPCreditVersion: 1}), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	var admitted []time.Time
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deadline, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80")
			if err != nil {
				t.Error(err)
				return
			}
			now := time.Now()
			if !now.Before(deadline) {
				t.Error("expired slot issued")
			}
			mu.Lock()
			admitted = append(admitted, now)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(admitted) != 24 || calls.Load() != 1 {
		t.Fatal("local callback dispatch", len(admitted), calls.Load())
	}
	sort.Slice(admitted, func(i, j int) bool { return admitted[i].Before(admitted[j]) })
	for i := 10; i < len(admitted); i++ {
		if admitted[i].Sub(admitted[i-10]) < time.Second {
			t.Fatal("more than 10 starts in a rolling second")
		}
	}
	settleHTTPBudget(ctx)
	if calls.Load() != 2 {
		t.Fatal("missing batch settlement", calls.Load())
	}
	t.Logf("callbacks=24 controller_requests=%d zero_overspeed=true", calls.Load())
}

func TestHTTPCreditDelayedReplyAndCancellation(t *testing.T) {
	t.Run("reply past all slot windows", func(t *testing.T) {
		a := newHTTPXTestAgent(t, "unused")
		calls, _ := creditControl(t, a, 2, 250*time.Millisecond)
		ctx, stop := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "delayed", AttemptNo: 1, HTTPCreditVersion: 1}), 550*time.Millisecond)
		defer stop()
		if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("waiting credit did not retain the caller deadline", err)
		}
		if calls.Load() < 1 || calls.Load() > 3 {
			t.Fatal("expired lease ignored cancellation or spun without pacing", calls.Load())
		}
	})
	t.Run("nonwaiting and cancelled wait", func(t *testing.T) {
		a := newHTTPXTestAgent(t, "unused")
		calls, _ := creditControl(t, a, 128, 0)
		ctx, cancel := context.WithCancel(a.withHTTPBudget(context.Background(), Task{ID: "queued", AttemptNo: 1, HTTPCreditVersion: 1}))
		defer cancel()
		if _, err := admitHTTPPermitMode(ctx, "127.0.0.2", "credit.test", "80", false); !errors.Is(err, httpadmission.ErrPending) {
			t.Fatal(err)
		}
		short, stop := context.WithTimeout(ctx, 5*time.Millisecond)
		_, err := admitHTTPPermit(short, "127.0.0.2", "credit.test", "80")
		stop()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("queued wait ignored cancellation", err)
		}
		cancel()
		settleHTTPBudget(ctx)
		if calls.Load() != 1 {
			t.Fatal("cancelled task contacted Control", calls.Load())
		}
	})
}

func TestHTTPCreditWaitingCallbacksRenewPastExpiredLeases(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	const concurrent = 12
	var leases atomic.Int32
	thirdExpired := make(chan struct{})
	var rateMu sync.Mutex
	var nextStart time.Time
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Sequence string             `json:"request_id"`
			Credit   httpcredit.Request `json:"credit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if req.Credit.LeaseID != "" {
			json.NewEncoder(w).Encode(map[string]bool{"settled": true})
			return
		}
		n := leases.Add(1)
		count := min(4, req.Credit.Count)
		if n <= 4 {
			count = 1
		}
		now := time.Now()
		start := now.Add(10 * time.Millisecond)
		rateMu.Lock()
		if nextStart.After(start) {
			start = nextStart
		}
		nextStart = start.Add(time.Duration(count) * httpcredit.Interval)
		rateMu.Unlock()
		seq, _ := strconv.ParseInt(req.Sequence, 10, 64)
		credit := httpcredit.Lease{ID: strconv.Itoa(int(n)), IssuerNonce: req.Credit.IssuerNonce, Count: count, SeqStart: seq, SeqEnd: seq + int64(count) - 1, Start: start, Until: start.Add(time.Duration(count-1)*httpcredit.Interval + httpcredit.Window), IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds()}
		if n <= 4 {
			select {
			case <-time.After(120 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "credit": credit})
		if n == 3 {
			close(thirdExpired)
		}
	}))
	defer control.Close()
	a.client.baseURL = control.URL
	ctx, stop := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "waiting", AttemptNo: 1, HTTPCreditVersion: 1}), 8*time.Second)
	defer stop()
	base, _ := url.Parse("http://credit.test/")
	entry := &webEntryBudget{maximum: concurrent}
	endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "entry", "127.0.0.2", base, false, &webAdmissionLimit{entry: entry, maxRequests: concurrent})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	admit := func(seq int) error {
		body, _ := json.Marshal(map[string]any{"id": "entry", "url": base.String(), "request_seq": seq, "wait": true})
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("wait=true terminated with HTTP %d", response.StatusCode)
		}
		var result struct {
			ValidMS int64 `json:"valid_for_ms"`
		}
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			return err
		}
		if result.ValidMS <= 0 {
			return fmt.Errorf("expired local credit issued")
		}
		return nil
	}
	results := make(chan error, concurrent)
	go func() { results <- admit(1) }()
	select {
	case <-thirdExpired:
	case <-ctx.Done():
		t.Fatal("expired credit injection did not complete")
	}
	for i := 2; i <= concurrent; i++ {
		go func(seq int) { results <- admit(seq) }(i)
	}
	for i := 0; i < concurrent; i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	// Renewing a previously counted logical operation also waits normally.
	if err := admit(1); err != nil {
		t.Error(err)
	}
	if entry.count() != concurrent || leases.Load() < 5 {
		t.Fatal("renewal changed logical bounds or skipped expiry injection", entry.count(), leases.Load())
	}
	settleHTTPBudget(ctx)
}

func TestHTTPCreditSparsePoCDoesNotReserveLongRateTail(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	var mu sync.Mutex
	var nextStart time.Time
	var counts []int
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Sequence string             `json:"request_id"`
			Credit   httpcredit.Request `json:"credit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if req.Credit.LeaseID != "" {
			json.NewEncoder(w).Encode(map[string]bool{"settled": true})
			return
		}
		mu.Lock()
		now := time.Now()
		if nextStart.After(now.Add(100 * time.Millisecond)) {
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"granted": false, "retry_after_ms": 1000})
			return
		}
		counts = append(counts, req.Credit.Count)
		first := len(counts) == 1
		start := now.Add(10 * time.Millisecond)
		if nextStart.After(start) {
			start = nextStart
		}
		nextStart = start.Add(time.Duration(req.Credit.Count) * httpcredit.Interval)
		mu.Unlock()
		seq, _ := strconv.ParseInt(req.Sequence, 10, 64)
		credit := httpcredit.Lease{ID: req.Sequence, IssuerNonce: req.Credit.IssuerNonce, Count: req.Credit.Count, SeqStart: seq, SeqEnd: seq + int64(req.Credit.Count) - 1, Start: start, Until: start.Add(time.Duration(req.Credit.Count-1)*httpcredit.Interval + httpcredit.Window), IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds()}
		if first {
			time.Sleep(120 * time.Millisecond) // Reply past the entire usable window.
		}
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "credit": credit})
	}))
	defer control.Close()
	a.client.baseURL = control.URL
	ctx, stop := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "sparse-poc", Type: "poc", AttemptNo: 1, HTTPCreditVersion: 1}), time.Second)
	defer stop()
	if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err != nil {
		t.Fatal("a sparse probe retained an unusable long rate reservation", err)
	}
	mu.Lock()
	if len(counts) != 2 || counts[0] != 1 || counts[1] != 1 {
		t.Error("cold PoC reserved speculative bulk credit", counts)
	}
	mu.Unlock()
	settleHTTPBudget(ctx)
}

func TestHTTPCreditControlDisconnectAndProcessRestart(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	calls, stopControl := creditControl(t, a, 4, 0)
	task := Task{ID: "disconnect", AttemptNo: 1, HTTPCreditVersion: 1}
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), task), 3*time.Second)
	defer cancel()
	if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err != nil {
		t.Fatal(err)
	}
	stopControl()
	for i := 0; i < 3; i++ {
		if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err != nil {
			t.Fatal("valid local credit lost on partition", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("partition caused per-request Control calls", calls.Load())
	}
	if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err == nil {
		t.Fatal("partition minted credit beyond the lease")
	}
	// Restarted task budgets have no local credit, including the same attempt.
	restarted := a.withHTTPBudget(context.Background(), task)
	if _, err := admitHTTPPermit(restarted, "127.0.0.2", "credit.test", "80"); err == nil {
		t.Fatal("restart inherited unconfirmed credit")
	}
}

func TestHTTPCreditSessionPoolOriginGuard(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	calls, _ := creditControl(t, a, 128, 0)
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		host := fmt.Sprintf("entry%d.test", i)
		raw, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{IP: "127.0.0.2", URL: "http://" + host + "/"}}})
		taskCtx := a.withHTTPBudget(ctx, Task{ID: strconv.Itoa(i), Type: "http", AttemptNo: 1, HTTPCreditVersion: 1, Payload: raw})
		if _, err := admitHTTPPermit(taskCtx, "::ffff:127.0.0.2", host, "80"); err != nil {
			t.Fatal(err)
		}
		if _, err := admitHTTPPermit(taskCtx, "127.0.0.2", "outside.test", "80"); err == nil {
			t.Fatal("pooled credit escaped task origin")
		}
		settleHTTPBudget(taskCtx)
	}
	if calls.Load() != 1 {
		t.Fatal("small tasks did not share IP rate credit", calls.Load())
	}
	a.closeSharedHTTPCredits()
	if calls.Load() != 2 {
		t.Fatal("session pool usage was not batched", calls.Load())
	}
}

func TestHTTPCreditDNSBindingCanonicalHost(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	raw, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{URL: "http://dns.test/"}}})
	ctx := a.withHTTPBudget(context.Background(), Task{ID: "dns", Type: "http", AttemptNo: 1, Payload: raw, HTTPCreditVersion: 1})
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if err := b.bindCreditEndpoint(httpPermitKey{"127.0.0.2", "DNS.TEST.", "80", 0}); err != nil {
		t.Fatal(err)
	}
	if err := b.bindCreditEndpoint(httpPermitKey{"127.0.0.3", "dns.test", "80", 0}); err == nil {
		t.Fatal("case/trailing-dot alias changed a pinned IP")
	}
}

func BenchmarkHTTPCreditLocalDispatch(b *testing.B) {
	budget := &httpTaskBudget{credits: make(map[httpPermitKey]*localHTTPCredit)}
	key := httpPermitKey{"127.0.0.2", "credit.test", "80", 0}
	now := time.Now()
	local := &localHTTPCredit{lease: httpcredit.Lease{Count: 128, Start: now.Add(time.Hour), Until: now.Add(time.Hour + 14*time.Second)}, sent: now, received: now, server: now}
	budget.credits[key] = local
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Reuse one future slot to isolate bookkeeping from the real 10/s clock.
		local.next = 1
		_, _, err := budget.creditPermit(context.Background(), key, true)
		if err != nil {
			b.Fatal(err)
		}
	}
}
