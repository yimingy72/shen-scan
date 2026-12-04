package main

import (
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chainreactors/fingers/resources"
)

// Opt in to the same real-bundle, local dynamic-target measurement on either
// revision: FINGERPRINT_PERF_BUNDLE=/path/to/prepared.json go test -run TestPerformanceRealBundle -v.
func TestPerformanceRealBundle(t *testing.T) {
	path := os.Getenv("FINGERPRINT_PERF_BUNDLE")
	if path == "" {
		t.Skip("set FINGERPRINT_PERF_BUNDLE for the real bundle benchmark")
	}
	native, hub, ehole, aliases := resources.FingersHTTPData, resources.FingerprinthubWebData, resources.EholeData, resources.AliasesData
	goby, sockets, services, ports := resources.GobyData, resources.FingersSocketData, resources.FingerprinthubServiceData, resources.PortData
	t.Cleanup(func() {
		resources.FingersHTTPData, resources.FingerprinthubWebData, resources.EholeData, resources.AliasesData = native, hub, ehole, aliases
		resources.GobyData, resources.FingersSocketData, resources.FingerprinthubServiceData, resources.PortData = goby, sockets, services, ports
	})
	p, _, err := readBundle(path)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := loadSnapshotEngine(p)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Set-Cookie", "sid=abc; Path=/")
		w.Header().Set("Cache-Control", "private, no-store")
		fmt.Fprint(w, "unrecognized-benchmark-page")
	})
	input.Active.MaxRequests, input.Active.SegmentMaxRequests = 10000, 10000
	input.Active.Deadline = time.Now().Add(90 * time.Second)
	start := time.Now()
	_, out, err := executeActive(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("active_seconds=%.6f http_requests=%d completed=%d remaining=%d stop=%s", time.Since(start).Seconds(), requests.Load(), len(out.CompletedRuleIDs), len(out.RemainingRuleIDs), out.StopReason)
	if !out.Complete {
		t.Fatalf("benchmark incomplete: %s", out.StopReason)
	}
}
