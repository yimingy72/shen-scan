package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

func TestHTTPFetchFastNoMissExhaustionDoesNotFailTask(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer target.Close()

	_, ctx, identity, _ := fetchFixture(t, target.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	base, _ := url.Parse(target.URL + "/")
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{networkTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	doFetch := func(req webevidence.FetchRequest) webevidence.FetchResponse {
		reqRaw, _ := json.Marshal(req)
		httpReq, _ := http.NewRequest(http.MethodPost, ep.URL, bytes.NewReader(reqRaw))
		httpReq.Header.Set("Authorization", "Bearer "+ep.Token)
		resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out webevidence.FetchResponse
		if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	res := doFetch(webevidence.FetchRequest{
		ExecutionIdentity: identity,
		OwnerEpoch:        ep.OwnerEpoch,
		LogicalSeq:        1,
		ConnectIP:         "127.0.0.1",
		Host:              base.Host,
		SNI:               base.Hostname(),
		Method:            http.MethodGet,
		URL:               target.URL + "/fail",
	})
	if res.StopReason != "fetch_retry_exhausted" {
		t.Fatalf("expected fetch_retry_exhausted on exhausted endpoint, got %+v", res)
	}
	okRes := doFetch(webevidence.FetchRequest{
		ExecutionIdentity: identity,
		OwnerEpoch:        ep.OwnerEpoch,
		LogicalSeq:        2,
		ConnectIP:         "127.0.0.1",
		Host:              base.Host,
		SNI:               base.Hostname(),
		Method:            http.MethodGet,
		URL:               target.URL + "/healthy",
	})
	if okRes.Response == nil || okRes.Response.StatusCode != http.StatusOK {
		t.Fatalf("expected sibling request to succeed after single endpoint exhaustion, got %+v", okRes)
	}
	if err := closeFetch(); err != nil {
		t.Fatalf("single exhausted request must not fail task closeFetch: %v", err)
	}
	b.fetchMu.Lock()
	fetchErr := b.fetchErr
	b.fetchMu.Unlock()
	if fetchErr != nil {
		t.Fatalf("single exhausted request must not poison task fetchErr: %v", fetchErr)
	}
}

func TestLocalRoundTripAlternateSchemeForPort443(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "plain-http-on-port")
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	a, ctx, _, _ := fetchFixture(t, fmt.Sprintf("https://127.0.0.1:%d/", port))
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	payload, _ := json.Marshal(map[string]any{
		"http_fetch_profile": webevidence.FetchProfile,
		"endpoints":          []Endpoint{{IP: "127.0.0.1", Port: port, URL: ""}},
		"max_requests":       32,
	})
	b.task.Payload = payload
	b.localFetch = true

	tr := budgetHTTPTransport{
		transport: &http.Transport{},
	}
	_ = a
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.localRoundTrip(req)
	if err != nil {
		if strings.Contains(err.Error(), "fetch origin does not match task") {
			t.Fatalf("unexpected origin rejection for scheme-free endpoint: %v", err)
		}
		t.Fatalf("localRoundTrip failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestReleaseIdleHTTPOwnersExpiresAfterIdleAndThrottlesPoll(t *testing.T) {
	var releases, statusPolls atomic.Int32
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/http-ownership/status":
			statusPolls.Add(1)
			_ = json.NewEncoder(w).Encode(httpcredit.OwnershipStatus{})
		default:
			var req httpcredit.OwnershipRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Release {
				releases.Add(1)
			}
			_ = json.NewEncoder(w).Encode(httpcredit.OwnershipResponse{Released: req.Release})
		}
	}))
	defer central.Close()

	a, err := New(Config{ControlURL: central.URL, JoinToken: "j", InstanceID: "i", Hostname: "h", SessionID: "s", AllowPrivateTargets: true})
	if err != nil {
		t.Fatal(err)
	}
	a.workerID, a.client.workerToken = "w1", "tok"
	done := make(chan struct{})
	ready := make(chan struct{})
	close(ready)
	a.httpOwners.ips = map[string]*httpOwner{
		"127.0.0.1": {
			req:    httpcredit.OwnershipRequest{ID: "ep1", WorkerID: "w1", SessionID: "s", AttemptNo: 1, IP: "127.0.0.1", FetchVersion: 1},
			taskID: "t1",
			id:     "ep1",
			ready:  ready,
			done:   done,
			last:   time.Now().Add(-3 * time.Second),
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.wg.Add(1)
	go a.maintainHTTPOwnership(ctx)
	time.Sleep(600 * time.Millisecond)
	cancel()
	a.wg.Wait()

	if releases.Load() != 1 {
		t.Fatalf("expected idle owner released once, got %d", releases.Load())
	}
	if statusPolls.Load() > 1 {
		t.Fatalf("expected FetchVersion=1 status polls throttled to <=1, got %d", statusPolls.Load())
	}
}

func TestOwnershipRetryDelayAndClaimBackoff(t *testing.T) {
	for i := 0; i < 20; i++ {
		d0 := ownershipRetryDelay(100, 0)
		if d0 < 100*time.Millisecond || d0 >= 150*time.Millisecond {
			t.Fatalf("attempt 0 retry delay out of bounds: %v", d0)
		}
		d5 := ownershipRetryDelay(100, 5)
		if d5 < 300*time.Millisecond || d5 >= 450*time.Millisecond {
			t.Fatalf("attempt 5 retry delay out of bounds: %v", d5)
		}
		b1 := emptyClaimBackoff(1)
		if b1 < 200*time.Millisecond || b1 >= 300*time.Millisecond {
			t.Fatalf("emptyClaims=1 backoff out of bounds: %v", b1)
		}
		b2 := emptyClaimBackoff(2)
		if b2 < 400*time.Millisecond || b2 >= 600*time.Millisecond {
			t.Fatalf("emptyClaims=2 backoff out of bounds: %v", b2)
		}
		b3 := emptyClaimBackoff(3)
		if b3 < 800*time.Millisecond || b3 >= 1200*time.Millisecond {
			t.Fatalf("emptyClaims=3 backoff out of bounds: %v", b3)
		}
	}
}
