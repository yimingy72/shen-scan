package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An admission wait uses the entry budget, then must survive SDK output as
// its real error; request dumping must not silently discard the OnResult.
func TestFullRunnerAdmissionDeadlineEvidence(t *testing.T) {
	var arrivals, admissions atomic.Int32
	target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		arrivals.Add(1)
		fmt.Fprint(w, "full-marker")
	})
	callback, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		admissions.Add(1)
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	input := fullInput(target.URL)
	input.EntryTimeoutMillis = 2000
	input.AdmissionURL, input.AdmissionToken = callback.URL, "fixture"
	start := time.Now()
	result, err := probeFull(context.Background(), input)
	if err == nil || strings.Contains(err.Error(), "without OnResult") || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("SDK swallowed admission deadline: %v", err)
	}
	if arrivals.Load() != 0 || admissions.Load() != 1 || result.Requests != 1 || result.Response.StatusCode != 0 || len(result.SDKResult) == 0 {
		t.Fatalf("deadline invented success or lost terminal SDK evidence: arrivals=%d admissions=%d result=%+v", arrivals.Load(), admissions.Load(), result)
	}
	var native struct {
		Failed bool   `json:"failed"`
		Error  string `json:"error"`
	}
	if json.Unmarshal(result.SDKResult, &native) != nil || !native.Failed || native.Error == "" || len(result.Attempts) != 1 || result.Attempts[0].Error == "" {
		t.Fatalf("deadline missing from SDK or transport evidence: native=%+v attempts=%+v", native, result.Attempts)
	}
	t.Logf("target_requests=0 admission_calls=1 terminal_error=%v elapsed=%s", err, time.Since(start))
}
