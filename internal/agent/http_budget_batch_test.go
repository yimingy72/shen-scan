package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpadmission"
)

func TestHTTPPermitBatchPacingAndBinding(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Count   int `json:"count"`
			Segment int `json:"segment"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if req.Count == 0 {
			req.Count = 1
		}
		n := calls.Add(1)
		if n <= 2 && req.Count != 1 || n == 3 && req.Count != 8 {
			t.Errorf("request %d count=%d", n, req.Count)
		}
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "grant_count": req.Count, "interval_ms": 100, "server_time": now, "valid_until": now.Add(500*time.Millisecond + time.Duration(req.Count-1)*100*time.Millisecond)})
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "batch", AttemptNo: 1}), 4*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, httpFullSegmentKey{}, 1)
	for i := 0; i < 3; i++ {
		if _, err := admitHTTPPermit(ctx, "127.0.0.1", "one.test", "80"); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if _, err := admitHTTPPermitMode(ctx, "127.0.0.1", "one.test", "80", false); !errors.Is(err, httpadmission.ErrPending) {
		t.Fatal("future slot was not pending", err)
	}
	if time.Since(start) > 50*time.Millisecond || calls.Load() != 3 {
		t.Fatal("non-waiting cache hit blocked or made another remote call")
	}
	if _, err := admitHTTPPermit(ctx, "127.0.0.1", "one.test", "80"); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 90*time.Millisecond || calls.Load() != 3 {
		t.Fatal("batch slot pacing was bypassed")
	}
	short, stop := context.WithTimeout(ctx, 10*time.Millisecond)
	_, err := admitHTTPPermit(short, "127.0.0.1", "one.test", "80")
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("queued slot did not respect cancellation", err)
	}
	if _, err := admitHTTPPermit(ctx, "127.0.0.1", "two.test", "80"); err != nil || calls.Load() != 4 {
		t.Fatal("endpoint change reused prior slots", err, calls.Load())
	}
	ctx = context.WithValue(ctx, httpFullSegmentKey{}, 2)
	if _, err := admitHTTPPermit(ctx, "127.0.0.1", "two.test", "80"); err != nil || calls.Load() != 5 {
		t.Fatal("segment change reused prior slots", err, calls.Load())
	}
	budget := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	if budget.grants.Load() != 26 {
		t.Fatal("central reserved-slot accounting", budget.grants.Load())
	}
}

func TestHTTPPermitBatchLegacyAndRemaining(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		segment, remaining, want int
		old, multi               bool
	}{
		{"legacy", 0, 0, 1, false, false}, {"browser", 0, 1, 1, false, false},
		{"single request renewal", 1, 8, 1, false, false},
		{"short segment", 1, 2, 2, false, true}, {"old Control", 1, 8, 1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newHTTPXTestAgent(t, "unused")
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var fields map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
					t.Error(err)
				}
				if tc.old && fields["count"] != nil {
					t.Error("old Control rejects unknown count field")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				count := 1
				if raw := fields["count"]; raw != nil {
					if err := json.Unmarshal(raw, &count); err != nil {
						t.Error(err)
					}
				}
				n := calls.Add(1)
				if n == 3 && count != tc.want {
					t.Errorf("count=%d want%d", count, tc.want)
				}
				now := time.Now().UTC()
				result := map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(500 * time.Millisecond)}
				if !tc.old {
					result["grant_count"] = count
					result["interval_ms"] = 100
					result["valid_until"] = now.Add(500*time.Millisecond + time.Duration(count-1)*100*time.Millisecond)
				}
				json.NewEncoder(w).Encode(result)
			}))
			defer server.Close()
			a.client.baseURL = server.URL
			ctx := context.WithValue(a.withHTTPBudget(context.Background(), Task{ID: "compat", AttemptNo: 1}), httpFullSegmentKey{}, tc.segment)
			if tc.remaining > 0 {
				ctx = context.WithValue(ctx, httpPermitBatchLimitKey{}, httpPermitBatchLimit{remaining: tc.remaining, multi: tc.multi})
			}
			for i := 0; i < 3; i++ {
				if _, err := admitHTTPPermit(ctx, "127.0.0.1", "one.test", "80"); err != nil {
					t.Fatal(err)
				}
			}
			want := int64(2 + tc.want)
			if tc.old {
				want = 3
			}
			if ctx.Value(httpBudgetKey{}).(*httpTaskBudget).grants.Load() != want {
				t.Fatal("grant count did not match reserved slots")
			}
		})
	}
}

func TestHTTPPermitBatchWaitDoesNotHoldBudgetLock(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	ctx, cancel := context.WithCancel(a.withHTTPBudget(context.Background(), Task{ID: "queued"}))
	defer cancel()
	budget := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	budget.key = httpPermitKey{"127.0.0.1", "one.test", "80", 0}
	now := time.Now()
	budget.slots = []httpPermitSlot{
		{now.Add(time.Hour), now.Add(2 * time.Hour)},
		{now.Add(time.Hour + 100*time.Millisecond), now.Add(2 * time.Hour)},
	}
	done := make(chan error, 1)
	go func() {
		_, err := admitHTTPPermit(ctx, "127.0.0.1", "one.test", "80")
		done <- err
	}()
	// Wait for ownership of the first slot, inspecting only under the real lock.
	until := time.Now().Add(time.Second)
	for {
		select {
		case budget.lock <- struct{}{}:
			remaining := len(budget.slots)
			<-budget.lock
			if remaining == 1 {
				goto allocated
			}
		default:
		}
		if time.Now().After(until) {
			t.Fatal("pacing retained the budget lock")
		}
		time.Sleep(time.Millisecond)
	}
allocated:
	probe, stop := context.WithTimeout(ctx, time.Second)
	_, err := admitHTTPPermitMode(probe, "127.0.0.1", "one.test", "80", false)
	stop()
	if !errors.Is(err, httpadmission.ErrPending) {
		t.Fatal("another caller could not inspect its future slot", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("buffered wait ignored cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("buffered wait did not exit")
	}
}
