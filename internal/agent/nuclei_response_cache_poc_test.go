package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func TestRealRunPoCFreshResponsesDoNotCrossExecutions(t *testing.T) {
	binary := os.Getenv("NUCLEI_TEST_BINARY")
	if binary == "" {
		t.Skip("NUCLEI_TEST_BINARY is not set")
	}
	rule, err := rulelib.ParseNucleiOriginal(`id: source-cache-isolation
info:
  name: Source cache isolation fixture
  author: fixture
  severity: info
  metadata:
    product: CacheIsolationFixture
http:
  - method: GET
    path: ["{{BaseURL}}/health"]
    headers:
      User-Agent: shen-cache-isolation
      Accept-Encoding: identity
    matchers:
      - type: word
        part: body
        words: ["new"]
`)
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	for _, profile := range []struct{ name, value string }{
		{"single", ""},
		{"batch", rulelib.NucleiSingleResponseBatchProfile},
		{"clustered", rulelib.NucleiClusteredBatchProfile},
	} {
		for _, next := range []struct {
			name, task string
			attempt    int
			source     bool
		}{
			{"different-task", "Q", 1, false},
			{"retry", "P", 2, false},
			{"original-source/different-task", "Q", 1, true},
			{"original-source/retry", "P", 2, true},
		} {
			t.Run(profile.name+"/"+next.name, func(t *testing.T) {
				var version, requests atomic.Int32
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					body := "old"
					if version.Load() != 0 {
						body = "new"
					}
					fmt.Fprint(w, body)
				}))
				defer target.Close()
				a := newHTTPXTestAgent(t, "unused")
				a.cfg.NucleiBinary, a.workerID = binary, "worker"
				observedAt := time.Now()
				if next.source {
					body := []byte("old")
					response := webevidence.Response{
						URL: target.URL + "/health", ConnectIP: "127.0.0.1", StatusCode: 200,
						ObservedAt: observedAt, Completeness: "full", Body: body, BodySHA256: webevidence.SHA256(body),
						Headers:    http.Header{"Date": {observedAt.UTC().Format(http.TimeFormat)}, "Content-Length": {"3"}, "Content-Type": {"text/plain; charset=utf-8"}},
						RequestRaw: "GET /health HTTP/1.1\r\nHost: " + strings.TrimPrefix(target.URL, "http://") + "\r\nUser-Agent: shen-cache-isolation\r\nAccept: */*\r\nAccept-Encoding: identity\r\nAccept-Language: en\r\n\r\n",
					}
					evidence, err := json.Marshal(webEvidenceEnvelope{Probe: webevidence.ProbeResult{Response: response}})
					if err != nil {
						t.Fatal(err)
					}
					obs := Observation{Kind: "http", Evidence: string(evidence), WebScanOptions: &webevidence.WebScanOptions{FingerprintMode: "fast-v1"}}
					a.retainFingerprintObservation(context.Background(), Task{ID: "H", RunID: "run", AttemptNo: 1}, &obs)
				}
				payload, err := json.Marshal(pocPayload{
					SourceTaskID: "H", SourceAttemptNo: 1,
					Endpoint: Endpoint{IP: "127.0.0.1", URL: target.URL},
					Rules:    []rulelib.Rule{rule}, BatchProfile: profile.value,
				})
				if err != nil {
					t.Fatal(err)
				}
				run := func(id string, attempt int) Observation {
					t.Helper()
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					var observations []Observation
					if err := a.runPoC(ctx, Task{ID: id, RunID: "run", AttemptNo: attempt, Payload: payload}, func(o Observation) error {
						observations = append(observations, o)
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					if len(observations) != 1 {
						t.Fatalf("outcomes=%d, want one attributed PoC", len(observations))
					}
					return observations[0]
				}
				first := run("P", 1)
				wantRequests := int32(1)
				if next.source {
					wantRequests = 0
				}
				if first.Error != "" || first.FindingStatus != "not_matched" {
					t.Fatalf("first execution did not produce a complete outcome: %+v", first)
				}
				firstInput := parseCheckEvidence(t, rulelib.CheckEvidence{RequestRaw: first.RequestRaw, ResponseRaw: first.ResponseRaw}, strings.TrimPrefix(target.URL, "http://"), rulelib.Request{Method: "GET", Path: "/health"})
				if first.Error != "" || first.FindingStatus != "not_matched" || firstInput.Body != "old" || requests.Load() != wantRequests {
					t.Fatalf("first execution did not read expected evidence: %+v requests=%d want=%d", first, requests.Load(), wantRequests)
				}
				version.Store(1)
				second := run(next.task, next.attempt)
				if time.Since(observedAt) >= nucleiCacheTTL {
					t.Fatal("fixture exceeded cache TTL; execution isolation was not exercised")
				}
				secondInput := parseCheckEvidence(t, rulelib.CheckEvidence{RequestRaw: second.RequestRaw, ResponseRaw: second.ResponseRaw}, strings.TrimPrefix(target.URL, "http://"), rulelib.Request{Method: "GET", Path: "/health"})
				if first.RequestRaw != second.RequestRaw {
					t.Fatalf("fixture changed request identity: first=%q second=%q", first.RequestRaw, second.RequestRaw)
				}
				wantStatus, wantBody := "matched", "new"
				wantRequests++
				if next.source {
					wantStatus, wantBody, wantRequests = "not_matched", "old", 0
				}
				if second.Error != "" || second.FindingStatus != wantStatus || secondInput.Body != wantBody || requests.Load() != wantRequests {
					t.Fatalf("execution %s/%d inherited a PoC response: %+v requests=%d", next.task, next.attempt, second, requests.Load())
				}
				a.nucleiResponses.Lock()
				defer a.nucleiResponses.Unlock()
				if next.source {
					if len(a.nucleiResponses.entries) != 1 {
						t.Fatal("lost the original source observation")
					}
					for _, entry := range a.nucleiResponses.entries {
						if !entry.at.Equal(observedAt) || string(entry.body) != "old" {
							t.Fatal("PoC execution refreshed or changed the source observation")
						}
					}
					return
				}
				if len(a.nucleiResponses.entries) != 0 || a.nucleiResponses.bytes != 0 {
					t.Fatal("PoC execution populated the source fingerprint evidence cache")
				}
			})
		}
	}
}
