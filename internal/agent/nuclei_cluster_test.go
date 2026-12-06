package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/rulelib"
)

func TestRealNucleiClusterBroadcastsEveryPositiveAndNegative(t *testing.T) {
	binary := os.Getenv("NUCLEI_TEST_BINARY")
	if binary == "" {
		t.Skip("NUCLEI_TEST_BINARY is not set")
	}
	for _, tls := range []bool{false, true} {
		t.Run(fmt.Sprint(tls), func(t *testing.T) {
			var requests atomic.Int32
			fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); fmt.Fprint(w, "shen-batch-ready") }))
			if tls {
				fixture.StartTLS()
			} else {
				fixture.Start()
			}
			defer fixture.Close()
			var rules []rulelib.Rule
			for i := 0; i < 32; i++ {
				word := "ready"
				if i%2 != 0 {
					word = "absent"
				}
				rules = append(rules, batchFixtureRule(t, fmt.Sprintf("cluster-%02d", i), word))
			}
			a := &Agent{cfg: Config{NucleiBinary: binary}, policy: targetPolicy{allowPrivate: true}}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var got []Observation
			if err := a.runNucleiBatchProfile(ctx, Endpoint{IP: "127.0.0.1", URL: fixture.URL}, rules, rulelib.NucleiClusteredBatchProfile, func(o Observation) error { got = append(got, o); return nil }); err != nil {
				t.Fatal(err)
			}
			var positives, negatives int
			for _, o := range got {
				switch o.FindingStatus {
				case "matched":
					positives++
				case "not_matched":
					if !o.CanProveNoMatch {
						t.Fatal("negative has no proof")
					}
					negatives++
				default:
					t.Errorf("unknown cluster result: %+v", o)
				}
			}
			if len(got) != 32 || positives != 16 || negatives != 16 || requests.Load() != 1 {
				t.Fatalf("events=%d positive=%d negative=%d wire=%d", len(got), positives, negatives, requests.Load())
			}
		})
	}
}

func TestScopeProxyEnforcesFrozenRequestBudget(t *testing.T) {
	var requests atomic.Int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); fmt.Fprint(w, "ready") }))
	defer fixture.Close()
	a := &Agent{policy: targetPolicy{allowPrivate: true}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxy, err := a.startScopeProxy(ctx, Endpoint{IP: "127.0.0.1", URL: fixture.URL}, fixture.URL, []rulelib.Request{{Method: "GET", Path: "/health"}})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	proxy.mu.Lock()
	proxy.requestLimit = 1
	proxy.mu.Unlock()
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest("GET", fixture.URL+"/health", nil)
		writer := httptest.NewRecorder()
		proxy.ServeHTTP(writer, request)
		response := writer.Result()
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		want := 200
		if i == 1 {
			want = 502
		}
		if response.StatusCode != want {
			t.Fatalf("response=%d want=%d", response.StatusCode, want)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("proxy exceeded frozen request budget")
	}
}
