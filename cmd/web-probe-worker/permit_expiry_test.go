package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestFullProbeRenewsZeroTTLBeforeSending(t *testing.T) {
	var calls, hits atomic.Int32
	admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ttl := 475
		if calls.Add(1) == 1 {
			ttl = 0
		}
		fmt.Fprintf(w, `{"valid_for_ms":%d,"waited_ms":0}`, ttl)
	}))
	defer admission.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `<title>admitted</title><link rel="icon" href="data:image/x-icon;base64,AAABAA==">`)
	}))
	defer target.Close()
	in := fullInput(target.URL + "/")
	in.AdmissionURL, in.AdmissionToken = admission.URL, "expiry-fixture"
	out, err := probeFull(context.Background(), in)
	if err != nil || hits.Load() != 1 || out.Requests != 1 || calls.Load() < 2 {
		t.Fatalf("err=%v wire=%d logical=%d permits=%d", err, hits.Load(), out.Requests, calls.Load())
	}
}
