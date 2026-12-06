package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

// This test intentionally uses only APIs present in the original baseline, so
// the identical source can measure both trees. It is opt-in, never a timing
// assertion on a shared CI host. /usr/bin/time supplies process peak RSS.
func TestStageAFingerprintMicrobenchmark(t *testing.T) {
	if os.Getenv("STAGE_A_FINGERPRINT_METRICS") == "" {
		t.Skip("opt-in controlled stage A experiment")
	}
	var records []string
	for i := 0; i < 512; i++ {
		records = append(records, fmt.Sprintf(`{"id":"fixture-proof-%d","http":[{"method":"GET","path":["{{BaseURL}}/path/%d"],"matchers":[{"type":"word","words":["fixture genuine portal"]}]}]}`, i, i%4))
	}
	compiledAt := time.Now()
	engine := fixtureEngine(t, `[]`, "["+strings.Join(records, ",")+"]", `{"fingerprint":[]}`)
	compileMS := float64(time.Since(compiledAt).Microseconds()) / 1000
	var requests atomic.Int32
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.HasPrefix(r.URL.Path, "/.shen-missing-") {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "fixture genuine portal")
	})
	var frozen webevidence.WebScanOptions
	if err := json.Unmarshal([]byte(`{"active":true,"fingerprint_mode":"fast-v1"}`), &frozen); err != nil {
		t.Fatal(err)
	}
	input.WebScanOptions = &frozen
	var epochs []float64
	var allocated []uint64
	for epoch := 0; epoch < 5; epoch++ {
		input.Active.Deadline = time.Now().Add(30 * time.Second)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		matches, out, err := executeActive(engine, input)
		elapsed := float64(time.Since(started).Microseconds()) / 1000
		runtime.ReadMemStats(&after)
		if err != nil || !out.Complete || len(matches) != len(records) {
			t.Fatalf("microbenchmark lost matches: err=%v complete=%v count=%d", err, out.Complete, len(matches))
		}
		for _, match := range matches {
			if match.Candidate {
				t.Fatal("genuine page became a candidate")
			}
		}
		epochs = append(epochs, elapsed)
		allocated = append(allocated, after.TotalAlloc-before.TotalAlloc)
	}
	metric, _ := json.Marshal(map[string]any{"rules": len(records), "epochs": len(epochs), "compile_ms": compileMS, "requests": requests.Load(), "epoch_ms": epochs, "allocated_bytes": allocated, "recall": 1.0})
	t.Log("STAGE_A_METRIC " + string(metric))
}
