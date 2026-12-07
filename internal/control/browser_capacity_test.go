package control

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
)

func TestPostgresBrowserClaimsRespectNegotiatedCapacity(t *testing.T) {
	for _, capacity := range []int{0, 3} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			f := newThroughputFixture(t)
			f.s.allowLocal = true
			var worker throughputWorker
			callAPI(t, f.h, "POST", "/api/workers/register", "join-policy", map[string]any{
				"instance_id": "browser-capacity", "hostname": "fixture", "session_id": "s1",
				"spec": map[string]any{"stage_capacity": map[string]int{"browser": capacity}},
			}, 200, &worker)
			for i := 0; i < 5; i++ {
				f.add(fmt.Sprint("browser-", i), "http", fmt.Sprint("127.0.0.", i+2), "browser", 1)
			}
			other := &Server{db: f.s.db, allowLocal: true}
			handlers := []http.Handler{f.h, other.Handler()}
			claimed := make(chan *Task, 5)
			var wg sync.WaitGroup
			for i := 0; i < 5; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					var out struct{ Task *Task }
					callAPI(t, handlers[i%len(handlers)], "POST", "/api/tasks/claim", worker.Token, map[string]any{
						"worker_id": worker.ID, "session_id": "s1", "request_id": fmt.Sprint("claim-", i),
						"types": []string{"http"}, "supports_confirmed_stop": true, "supports_http_request_budget": true,
						"http_phase": "browser", "web_browser_profile": "wapp-browser-v1",
					}, 200, &out)
					if out.Task != nil {
						claimed <- out.Task
					}
				}(i)
			}
			wg.Wait()
			close(claimed)
			want := max(1, capacity)
			if len(claimed) != want {
				t.Fatalf("concurrent claims=%d, want %d", len(claimed), want)
			}
			f.release(worker, <-claimed, false)
			if f.claim(worker, "browser", "http") == nil {
				t.Fatal("stopped browser slot was not reusable")
			}
		})
	}
}
