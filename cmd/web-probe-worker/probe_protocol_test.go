package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestConcurrentProbeItemsKeepPeerAndReplyIsolation(t *testing.T) {
	var live, peak atomic.Int32
	blocked := make(chan struct{})
	entered := make(chan struct{}, 8)
	defer close(blocked)
	target := func(ip string, slow bool) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if slow {
				n := live.Add(1)
				defer live.Add(-1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				entered <- struct{}{}
				<-blocked
			}
			fmt.Fprint(w, `<title>complete</title><link rel="icon" href="data:image/x-icon;base64,AAABAA==">`)
		}))
		ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		s.Listener = ln
		s.Start()
		t.Cleanup(s.Close)
		return s
	}
	slow, fast := target("127.0.0.1", true), target("127.0.0.2", false)
	rd, wr := io.Pipe()
	responsesR, responsesW := io.Pipe()
	done := make(chan error, 1)
	go func() { err := serveConcurrentProbes(rd, responsesW); responsesW.Close(); done <- err }()
	encode := json.NewEncoder(wr)
	send := func(id, raw, ip string) {
		in := fullInput(raw)
		in.ID, in.ConnectIP = id, ip
		in.TimeoutMillis = 4000
		if err := encode.Encode(in); err != nil {
			t.Fatal(err)
		}
	}
	send("slow-one", slow.URL+"/", "127.0.0.1")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("slow request never entered")
	}
	send("same-peer", slow.URL+"/", "127.0.0.1")
	send("independent", fast.URL+"/", "127.0.0.2")
	decoded := make(chan webevidence.ProbeResult, 3)
	go func() {
		dec := json.NewDecoder(responsesR)
		for {
			var r webevidence.ProbeResult
			if dec.Decode(&r) != nil {
				return
			}
			decoded <- r
		}
	}()
	select {
	case r := <-decoded:
		if r.ID != "independent" || r.Error != "" || !r.SocketsClosed || !bytes.Contains(r.Response.Body, []byte("complete")) {
			t.Fatalf("wrong fast reply: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("different IP waited behind slow peer")
	}
	// Unblock both slow requests without closing twice in deferred cleanup.
	blocked <- struct{}{}
	blocked <- struct{}{}
	wr.Close()
	for i := 0; i < 2; i++ {
		r := <-decoded
		if r.Error != "" || r.Protocol != webevidence.Protocol || !r.SocketsClosed {
			t.Fatalf("invalid reply: %+v", r)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if peak.Load() != 1 {
		t.Fatalf("same peer peak=%d", peak.Load())
	}
}
