package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestConcurrentFullProbeCancellationJoinsGeneration(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	a := newHTTPXTestAgent(t, "unused")
	defer a.quiesceHTTPHelpers()
	entered := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			entered <- struct{}{}
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, `<title>restarted</title><link rel="icon" href="data:image/x-icon;base64,AAABAA==">`)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request := func(id, path string) webevidence.ProbeRequest {
		cff := []byte(`{"apps":{"Fixture":{"html":["restarted"]}}}`)
		return webevidence.ProbeRequest{Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, ID: id, URL: server.URL + path, ConnectIP: "127.0.0.1", CFF: cff, CFFSHA256: webevidence.SHA256(cff), TimeoutMillis: 5000}
	}
	slowCtx, stopSlow := context.WithCancel(ctx)
	defer stopSlow()
	slow, queued := make(chan error, 1), make(chan error, 1)
	go func() { _, err := a.runWebHelper(slowCtx, binary, request("slow", "/slow")); slow <- err }()
	select {
	case <-entered:
	case err := <-slow:
		t.Fatalf("helper exited before target request: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() { _, err := a.runWebHelper(ctx, binary, request("queued", "/")); queued <- err }()
	for {
		a.probeRPC.mu.Lock()
		n := len(a.probeRPC.pending)
		a.probeRPC.mu.Unlock()
		if n == 2 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	stopSlow()
	if err := <-slow; err == nil {
		t.Fatal("canceled item succeeded")
	}
	if err := <-queued; err == nil {
		t.Fatal("stopped generation supplied a successful sibling reply")
	}
	a.probeRPC.mu.Lock()
	stopped := a.probeRPC.cmd == nil && len(a.probeRPC.pending) == 0
	a.probeRPC.mu.Unlock()
	if !stopped {
		t.Fatal("helper not joined before new generation")
	}
	raw, err := a.runWebHelper(ctx, binary, request("new-generation", "/"))
	var result webevidence.ProbeResult
	if err != nil || json.Unmarshal(raw, &result) != nil || result.ID != "new-generation" || !result.SocketsClosed {
		t.Fatalf("restart identity lost: %v %+v", err, result)
	}
}
