package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentEndpointPermits(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(strconv.FormatBool(batch), func(t *testing.T) {
			a := newHTTPXTestAgent(t, "unused")
			ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "endpoints", AttemptNo: 1}), 2*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, httpFullSegmentKey{}, 1)
			warmups := 0
			if batch {
				warmups = 2
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Count     int    `json:"count"`
					RequestID string `json:"request_id"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				n := calls.Add(1)
				if req.RequestID != strconv.Itoa(int(n)) {
					t.Errorf("request sequence %q, want %d", req.RequestID, n)
				}
				if int(n) == warmups+1 {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				// Both endpoints wait on the same task budget during Control's RTT.
				select {
				case <-time.After(60 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				now := time.Now()
				count := max(1, req.Count)
				out := map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(500*time.Millisecond + time.Duration(count-1)*100*time.Millisecond)}
				if batch {
					out["grant_count"], out["interval_ms"] = count, 100
				}
				json.NewEncoder(w).Encode(out)
			}))
			t.Cleanup(central.Close)
			a.client.baseURL = central.URL
			for n := 0; n < warmups; n++ {
				if _, err := admitHTTPPermit(ctx, "93.184.216.1", "one.test", "80"); err != nil {
					t.Fatal(err)
				}
			}
			results := make(chan error, 2)
			go func() { _, err := admitHTTPPermit(ctx, "93.184.216.1", "one.test", "80"); results <- err }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("first admission did not reach Control")
			}
			go func() { _, err := admitHTTPPermit(ctx, "93.184.216.2", "two.test", "80"); results <- err }()
			time.Sleep(10 * time.Millisecond)
			close(release)
			first, second := <-results, <-results
			if first != nil || second != nil || int(calls.Load()) != warmups+2 {
				t.Fatalf("fresh grants lost: first=%v second=%v Control calls=%d", first, second, calls.Load())
			}
		})
	}
}

type httpBudgetTestRequest struct {
	Count int `json:"count"`
	Port  int `json:"port"`
}

func httpBudgetTestControl(t *testing.T, a *Agent, before func(*http.Request)) <-chan httpBudgetTestRequest {
	t.Helper()
	requests := make(chan httpBudgetTestRequest, 32)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req httpBudgetTestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		req.Count = max(1, req.Count)
		requests <- req
		if before != nil {
			before(r)
		}
		now := time.Now()
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "grant_count": req.Count, "interval_ms": 100, "server_time": now, "valid_until": now.Add(500*time.Millisecond + time.Duration(req.Count-1)*100*time.Millisecond)})
	}))
	t.Cleanup(central.Close)
	a.client.baseURL = central.URL
	return requests
}

func postHTTPBudgetCallback(ctx context.Context, endpoint, token, rawURL string, seq int) (int, error) {
	body, _ := json.Marshal(map[string]any{"id": "entry", "url": rawURL, "request_seq": seq})
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return response.StatusCode, err
}

func TestFullCallbackRenewalsStaySingle(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	requests := httpBudgetTestControl(t, a, nil)
	ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "renewals", AttemptNo: 1}), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, httpFullSegmentKey{}, 1)
	base, _ := url.Parse("http://one.test/")
	entry := &webEntryBudget{maximum: 1024}
	endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "entry", "93.184.216.1", base, false, &webAdmissionLimit{entry: entry, maxRequests: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	for n := 0; n < 3; n++ {
		if n > 0 {
			time.Sleep(510 * time.Millisecond) // Renew the same operation after permit expiry.
		}
		if status, err := postHTTPBudgetCallback(ctx, endpoint, token, base.String(), 1); err != nil || status != 200 {
			t.Fatal(status, err)
		}
		if got := <-requests; got.Count != 1 {
			t.Fatalf("single logical renewal reserved %d permits, want 1", got.Count)
		}
	}
	if entry.count() != 1 || ctx.Value(httpBudgetKey{}).(*httpTaskBudget).grants.Load() != 3 {
		t.Fatal("renewals changed logical or central accounting")
	}
}

func TestHTTPBudgetFullCallbackBounds(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		used, maximum, callbackMax, want int
	}{{"entry", 7, 12, 1024, 3}, {"segment", 0, 1024, 4, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			a := newHTTPXTestAgent(t, "unused")
			requests := httpBudgetTestControl(t, a, nil)
			ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "bounds", AttemptNo: 1}), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, httpFullSegmentKey{}, 1)
			base, _ := url.Parse("https://one.test/")
			entry := &webEntryBudget{used: tc.used, maximum: tc.maximum}
			limit := &webAdmissionLimit{entry: entry, maxRequests: tc.callbackMax, permitPort: "80"}
			endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "entry", "93.184.216.1", base, false, limit)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAdmission()
			for seq := 1; seq <= 2+tc.want; seq++ {
				if status, err := postHTTPBudgetCallback(ctx, endpoint, token, base.String()+strconv.Itoa(seq), seq); err != nil || status != 200 {
					t.Fatal(seq, status, err)
				}
				if seq <= 3 {
					want := 1
					if seq == 3 {
						want = tc.want
					}
					if got := <-requests; got.Count != want || got.Port != 80 {
						t.Fatalf("permit %+v, want count=%d original port=80", got, want)
					}
				}
			}
			if status, err := postHTTPBudgetCallback(ctx, endpoint, token, "http://one.test/downgrade", 3+tc.want); err != nil || status != 400 {
				t.Fatal("HTTPS floor lost", status, err)
			}
			if status, err := postHTTPBudgetCallback(ctx, endpoint, token, base.String()+"exhausted", 3+tc.want); err != nil || status != 429 {
				t.Fatal("entry/segment bound lost", status, err)
			}
			if len(requests) != 0 || entry.count() != tc.used+2+tc.want || ctx.Value(httpBudgetKey{}).(*httpTaskBudget).grants.Load() != int64(2+tc.want) {
				t.Fatal("cached permits bypassed the logical bound or made extra Control calls")
			}
		})
	}
}

func TestHTTPBudgetFullCallbackLockScope(t *testing.T) {
	for _, phase := range []string{"Control", "pacing"} {
		t.Run(phase, func(t *testing.T) {
			a := newHTTPXTestAgent(t, "unused")
			ctx, cancel := context.WithTimeout(a.withHTTPBudget(context.Background(), Task{ID: "lock-scope", AttemptNo: 1}), 5*time.Second)
			defer cancel()
			clientCtx, stopClients := context.WithTimeout(context.Background(), 5*time.Second)
			defer stopClients()
			ctx = context.WithValue(ctx, httpFullSegmentKey{}, 1)
			budget := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
			entered, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			requests := httpBudgetTestControl(t, a, func(r *http.Request) {
				if calls.Add(1) == 1 && phase == "Control" {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
					}
				}
			})
			if phase == "pacing" {
				budget.key = httpPermitKey{"93.184.216.1", "one.test", "80", 1}
				now := time.Now()
				budget.slots = []httpPermitSlot{{now.Add(time.Hour), now.Add(2 * time.Hour)}, {now.Add(time.Hour + 100*time.Millisecond), now.Add(2 * time.Hour)}}
			}
			base, _ := url.Parse("http://one.test/")
			entry := &webEntryBudget{maximum: 1024}
			endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "entry", "93.184.216.1", base, false, &webAdmissionLimit{entry: entry, maxRequests: 1024})
			if err != nil {
				t.Fatal(err)
			}
			defer closeAdmission()
			type reply struct {
				status int
				err    error
			}
			done := make(chan reply, 2)
			start := func(seq int) {
				go func() {
					status, err := postHTTPBudgetCallback(clientCtx, endpoint, token, base.String()+strconv.Itoa(seq), seq)
					done <- reply{status, err}
				}()
			}
			start(1)
			if phase == "Control" {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("callback did not reach Control")
				}
			}
			start(2)
			until := time.Now().Add(time.Second)
			for {
				used := 0
				if entry.mu.TryLock() {
					used = entry.used
					entry.mu.Unlock()
				}
				allocated := phase == "Control"
				select {
				case budget.lock <- struct{}{}:
					allocated = allocated || len(budget.slots) == 0
					<-budget.lock
				default:
				}
				if used == 2 && allocated {
					break
				}
				if time.Now().After(until) {
					t.Fatalf("entry mutex serialized callbacks during %s", phase)
				}
				time.Sleep(time.Millisecond)
			}
			if phase == "pacing" {
				cancel()
			} else {
				close(release)
			}
			for n := 0; n < 2; n++ {
				want := 200
				if phase == "pacing" {
					want = 503 // Observe server-side cancellation with a live client.
				}
				if got := <-done; got.err != nil || got.status != want {
					t.Fatal("callback failed to finish/cancel", got.status, got.err)
				}
			}
			if phase == "Control" && len(requests) != 2 || phase == "pacing" && len(requests) != 0 {
				t.Fatal("unexpected Control calls")
			}
		})
	}
}
