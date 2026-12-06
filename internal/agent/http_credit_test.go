package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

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
		ctx := a.withHTTPBudget(context.Background(), Task{ID: "delayed", AttemptNo: 1, HTTPCreditVersion: 1})
		if _, err := admitHTTPPermit(ctx, "127.0.0.2", "credit.test", "80"); err == nil {
			t.Fatal("expired in-transit credit was admitted")
		}
		if calls.Load() != 1 {
			t.Fatal("expired lease caused an unbounded retry loop", calls.Load())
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
