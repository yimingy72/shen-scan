package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
)

func TestHTTPCreditSlowIPDoesNotHoldUnrelatedIP(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	slowIP, fastIP := "127.0.0.2", "127.0.0.3"
	if a.httpCredits.forIP(slowIP) == a.httpCredits.forIP(fastIP) {
		t.Fatal("test needs distinct shards")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	endSlow := onceRelease(func() { close(release) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IP     string             `json:"connect_ip"`
			Seq    string             `json:"request_id"`
			Credit httpcredit.Request `json:"credit"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(400)
			return
		}
		if req.Credit.LeaseID != "" {
			json.NewEncoder(w).Encode(map[string]bool{"settled": true})
			return
		}
		if req.IP == slowIP {
			once.Do(func() { close(entered) })
			<-release
		}
		now := time.Now()
		seq, _ := strconv.ParseInt(req.Seq, 10, 64)
		c := httpcredit.Lease{ID: req.IP + req.Seq, IssuerNonce: req.Credit.IssuerNonce, SessionPool: true, Count: 4, SeqStart: seq, SeqEnd: seq + 3, Start: now.Add(10 * time.Millisecond), Until: now.Add(10*time.Millisecond + 3*httpcredit.Interval + httpcredit.Window), IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds()}
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "credit": c})
	}))
	defer server.Close()
	a.client.baseURL = server.URL
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	budget := func(id, ip string) context.Context {
		raw, _ := json.Marshal(map[string]any{"endpoints": []Endpoint{{IP: ip, URL: "http://credit.fixture/"}}})
		return a.withHTTPBudget(ctx, Task{ID: id, Type: "http", AttemptNo: 1, Payload: raw, HTTPCreditVersion: 1})
	}
	slowDone := make(chan error, 1)
	go func() {
		_, err := admitHTTPPermit(budget("slow", slowIP), slowIP, "credit.fixture", "80")
		slowDone <- err
	}()
	defer func() { endSlow(); stop(); <-slowDone; a.closeSharedHTTPCredits() }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("slow request never entered Control")
	}
	fastCtx, cancel := context.WithTimeout(budget("fast", fastIP), 200*time.Millisecond)
	defer cancel()
	if _, err := admitHTTPPermit(fastCtx, fastIP, "credit.fixture", "80"); err != nil {
		t.Fatal("slow IP blocked unrelated credit", err)
	}
	endSlow()
}
