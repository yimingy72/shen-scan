package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestActiveWorkersSerializeActualIP(t *testing.T) {
	var live, peak, hits atomic.Int32
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		n := live.Add(1)
		defer live.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		hits.Add(1)
		// Headers arrive early; the gate must also cover the slow body.
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond)
		fmt.Fprint(w, "slow-body-positive")
	})
	var records []string
	for i := 0; i < 8; i++ {
		records = append(records, fmt.Sprintf(`{"id":"slow-%d","http":[{"method":"GET","path":["{{BaseURL}}/slow/%d"],"matchers":[{"type":"word","words":["slow-body-positive"]}]}]}`, i, i))
	}
	engine := fixtureEngine(t, `[]`, `[`+strings.Join(records, ",")+`]`, `{"fingerprint":[]}`)
	matches, out, err := executeActive(engine, input)
	if err != nil || !out.Complete || len(out.CompletedRuleIDs) != 8 || len(matches) != 8 || hits.Load() != 8 || out.Requests != 8 {
		t.Fatalf("recall/accounting lost: err=%v result=%+v matches=%d hits=%d", err, out, len(matches), hits.Load())
	}
	if peak.Load() != 1 {
		t.Fatalf("same actual IP peak concurrency = %d, want 1", peak.Load())
	}
	t.Logf("four workers, eight URLs: requests=%d matched=%d peak_per_actual_ip=%d", hits.Load(), len(matches), peak.Load())
}

func TestActiveIPGateAcrossTransportsAndCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, err := acquireActiveIP(ctx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	blocked, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		end, err := acquireActiveIP(blocked, "::ffff:127.0.0.1")
		if end != nil {
			end()
		}
		done <- err
	}()
	other, err := acquireActiveIP(ctx, "127.0.0.2")
	if err != nil {
		t.Fatal("different IP blocked:", err)
	}
	other()
	select {
	case err := <-done:
		t.Fatal("same peer entered while held:", err)
	case <-time.After(20 * time.Millisecond):
	}
	stop()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	release()
	next, err := acquireActiveIP(ctx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	next()
}
