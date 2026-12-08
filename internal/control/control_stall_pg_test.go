package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/httpcredit"
)

func TestPostgresFiveWorkersNoLockConvoyOrStall(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	schemaName := "stall_test_" + strings.ReplaceAll(newID(), "-", "")
	if _, err = db.Exec(ctx, `CREATE SCHEMA `+schemaName); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(databaseURL)
	q := u.Query()
	q.Set("search_path", schemaName)
	u.RawQuery = q.Encode()
	s, err := New(ctx, u.String(), "admin-stall", "join-stall")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); _, _ = db.Exec(ctx, `DROP SCHEMA `+schemaName+` CASCADE`) })
	if _, err = s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}

	var targets []string
	for i := 10; i < 30; i++ {
		targets = append(targets, fmt.Sprintf("93.184.216.%d", i))
	}
	var run Run
	callAPI(t, s.Handler(), http.MethodPost, "/api/runs", "admin-stall", map[string]any{
		"name":    "five-worker-stall",
		"targets": targets,
		"modes":   []string{"port", "http"},
	}, 201, &run)
	if _, err = s.db.Exec(ctx, `UPDATE http_cluster_budget SET fetch_profile='agent-fetch-v1' WHERE singleton`); err != nil {
		t.Fatal(err)
	}

	// Mark generated port tasks completed and enqueue 20 fresh service tasks +
	// > candidateLimit (10) blocked retry tasks on 93.184.216.99 so workers must
	// fall through retry=true exhaustion to fresh attempt_no=0 work without stalling.
	if _, err = s.db.Exec(ctx, `UPDATE tasks SET state='completed',attempt_no=1,accepted_attempt_no=1,coverage='complete' WHERE run_id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	for i := 10; i < 30; i++ {
		target := fmt.Sprintf("93.184.216.%d", i)
		tid := newID()
		payload := fmt.Sprintf(`{"http_enabled":true,"http_fetch_profile":"agent-fetch-v1","targets":[%q],"endpoints":[{"ip":%q,"port":80}]}`, target, target)
		if _, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,derived_key,target_key,state,attempt_no,payload) VALUES($1,$2,'service',$1,$3,'queued',0,$4)`, tid, run.ID, target, payload); err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES($1,$2)`, tid, target); err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.db.Exec(ctx, `INSERT INTO http_inflight_owners(id,actual_ip,task_id,attempt_no,worker_id,instance_id,session_id,issuer_nonce,want_yield,created_at)
	 VALUES('stale-owner-1','93.184.216.250'::inet,'stale-task',1,'dead-w','dead-inst','dead-s','n',true,now()-interval '10 minutes')`)
	if err != nil {
		t.Fatal(err)
	}
	var otherReg struct {
		WorkerID string `json:"worker_id"`
	}
	callAPI(t, s.Handler(), http.MethodPost, "/api/workers/register", "join-stall", map[string]any{
		"instance_id": "other-inst",
		"hostname":    "other-node",
		"session_id":  "other-s",
		"spec":        map[string]any{"http_fetch_version": 1},
	}, 200, &otherReg)
	var blockTaskID string
	if err = s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1 LIMIT 1`, run.ID).Scan(&blockTaskID); err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(ctx, `INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until)
	 VALUES('ep-block-quota',$1,99,$2,'other-inst','other-s','93.184.216.99','service_jobs',4,'active',now()+interval '5 minutes')`, blockTaskID, otherReg.WorkerID)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		tid := newID()
		_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,derived_key,target_key,state,attempt_no,payload)
		 VALUES($1,$2,'service',$1,'93.184.216.99','queued',1,'{"targets":["93.184.216.99"],"endpoints":[{"ip":"93.184.216.99","port":80}]}')`, tid, run.ID)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Register 5 concurrent workers.
	type workerCred struct {
		id, token, session string
	}
	workers := make([]workerCred, 5)
	for i := 0; i < 5; i++ {
		var reg struct {
			WorkerID    string `json:"worker_id"`
			WorkerToken string `json:"worker_token"`
		}
		sess := "sess-" + strconv.Itoa(i)
		callAPI(t, s.Handler(), http.MethodPost, "/api/workers/register", "join-stall", map[string]any{
			"instance_id": "inst-" + strconv.Itoa(i),
			"hostname":    "node-" + strconv.Itoa(i),
			"session_id":  sess,
			"spec":        map[string]any{"http_fetch_version": 1},
		}, 200, &reg)
		workers[i] = workerCred{id: reg.WorkerID, token: reg.WorkerToken, session: sess}
	}

	testCtx, testCancel := context.WithTimeout(ctx, 20*time.Second)
	defer testCancel()
	errCh := make(chan error, 32)
	fail := func(err error) {
		select {
		case errCh <- err:
		default:
		}
		testCancel()
	}
	doAPI := func(method, path, token string, body any, wantStatus int, out any) error {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != wantStatus {
			return fmt.Errorf("%s %s: got %d body=%s", method, path, w.Code, w.Body.String())
		}
		if out != nil && w.Body.Len() > 0 {
			return json.Unmarshal(w.Body.Bytes(), out)
		}
		return nil
	}

	var completed atomic.Int64
	var heartbeatMaxNs atomic.Int64
	stopReaders := make(chan struct{})
	var readersWG sync.WaitGroup
	readersWG.Add(1)
	go func() {
		defer readersWG.Done()
		for {
			select {
			case <-stopReaders:
				return
			case <-testCtx.Done():
				return
			default:
			}
			var runsResp struct{ Items []Run }
			if err := doAPI(http.MethodGet, "/api/runs?summary=true", "admin-stall", nil, 200, &runsResp); err != nil {
				fail(err)
				return
			}
			var res map[string]any
			if err := doAPI(http.MethodGet, "/api/runs/"+run.ID+"/results", "admin-stall", nil, 200, &res); err != nil {
				fail(err)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	var workerWG sync.WaitGroup
	for idx, w := range workers {
		workerWG.Add(1)
		go func(idx int, wc workerCred) {
			defer workerWG.Done()
			hbDone := make(chan struct{})
			defer close(hbDone)
			go func() {
				ticker := time.NewTicker(25 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-hbDone:
						return
					case <-testCtx.Done():
						return
					case <-ticker.C:
						t0 := time.Now()
						var hb map[string]any
						if err := doAPI(http.MethodPost, "/api/workers/heartbeat", wc.token, map[string]any{
							"worker_id":  wc.id,
							"session_id": wc.session,
							"status":     "running",
							"metrics":    map[string]any{"active_tasks": 1},
						}, 200, &hb); err != nil {
							fail(err)
							return
						}
						if d := time.Since(t0).Nanoseconds(); d > heartbeatMaxNs.Load() {
							heartbeatMaxNs.Store(d)
						}
					}
				}
			}()

			for completed.Load() < 20 && testCtx.Err() == nil {
				var claimResp struct {
					Task *Task `json:"task"`
				}
				if err := doAPI(http.MethodPost, "/api/tasks/claim", wc.token, map[string]any{
					"worker_id":                    wc.id,
					"session_id":                   wc.session,
					"request_id":                   newID(),
					"types":                        []string{"service"},
					"transient_empty_claims":       true,
					"supports_confirmed_stop":      true,
					"supports_http_request_budget": true,
					"concurrent_service_http":      true,
				}, 200, &claimResp); err != nil {
					fail(err)
					return
				}
				if claimResp.Task == nil {
					if err := s.db.QueryRow(testCtx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='service' AND attempt_no=0 AND state IN ('queued','leased')`, run.ID).Scan(new(int)); err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
					if completed.Load() >= 20 {
						return
					}
					continue
				}
				task := claimResp.Task
				var pl struct {
					Targets []string `json:"targets"`
				}
				_ = json.Unmarshal(task.Payload, &pl)
				targetKey := pl.Targets[0]
				epoch := "ep-" + task.ID
				ownReq := httpcredit.OwnershipRequest{
					ID:           epoch,
					WorkerID:     wc.id,
					SessionID:    wc.session,
					AttemptNo:    task.AttemptNo,
					IP:           targetKey,
					Host:         targetKey,
					Port:         80,
					Nonce:        "n-" + wc.id,
					FetchVersion: 1,
				}
				var ownResp httpcredit.OwnershipResponse
				if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/http-ownership", wc.token, ownReq, 200, &ownResp); err != nil {
					fail(err)
					return
				}
				var items []map[string]any
				if targetKey == "93.184.216.11" {
					items = []map[string]any{{"kind": "service", "target": targetKey, "ip": targetKey, "port": 80, "service": "unknown", "error": "http-ownership: timeout", "web_candidate": true}}
				} else {
					items = []map[string]any{{"kind": "service", "target": targetKey, "ip": targetKey, "port": 80, "service": "http", "web_candidate": true}}
				}
				if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/batches", wc.token, map[string]any{
					"worker_id": wc.id, "session_id": wc.session, "attempt_no": task.AttemptNo, "batch_seq": 0, "items": items,
				}, 200, nil); err != nil {
					fail(err)
					return
				}
				ownReq.Release = true
				ownReq.Quiescent = true
				if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/http-ownership", wc.token, ownReq, 200, &ownResp); err != nil {
					fail(err)
					return
				}
				if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/complete", wc.token, map[string]any{
					"worker_id": wc.id, "session_id": wc.session, "attempt_no": task.AttemptNo, "last_batch_seq": 0,
				}, 200, nil); err != nil {
					fail(err)
					return
				}
				completed.Add(1)
			}
		}(idx, w)
	}
	workerWG.Wait()
	close(stopReaders)
	readersWG.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
	if completed.Load() != 20 {
		t.Fatalf("expected all 20 fresh tasks completed by 5 workers, got %d (ctxErr=%v)", completed.Load(), testCtx.Err())
	}

	if err := s.maintainExecutionRows(ctx); err != nil {
		t.Fatalf("maintainExecutionRows failed: %v", err)
	}
	var staleCount int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM http_inflight_owners WHERE id='stale-owner-1'`).Scan(&staleCount); err != nil {
		t.Fatal(err)
	}
	if staleCount != 0 {
		t.Fatalf("expected stale http_inflight_owners row pruned, remaining=%d", staleCount)
	}
	if got := time.Duration(heartbeatMaxNs.Load()); got > 2*time.Second {
		t.Fatalf("heartbeat latency too high under concurrency: %v", got)
	}

	var resultResp struct {
		Summary struct {
			TargetsWithErrors int `json:"targets_with_errors"`
		} `json:"summary"`
	}
	callAPI(t, s.Handler(), http.MethodGet, "/api/runs/"+run.ID+"/results", "admin-stall", nil, 200, &resultResp)
	if resultResp.Summary.TargetsWithErrors < 1 {
		t.Fatalf("expected targets_with_errors >= 1 from observation error_count, got %+v", resultResp.Summary)
	}
	var derivedHTTP int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND target_key='93.184.216.11' AND type='http'`, run.ID).Scan(&derivedHTTP); err != nil {
		t.Fatal(err)
	}
	if derivedHTTP != 1 {
		t.Fatalf("expected transient error service item with web_candidate=true to derive HTTP task, got %d", derivedHTTP)
	}
}

func TestServiceNeedsWebPreservesExplicitCandidateOnTransientError(t *testing.T) {
	yes := true
	if !serviceNeedsWeb(Observation{Service: "unknown", Error: "http-ownership: context deadline exceeded", WebCandidate: &yes}) {
		t.Fatal("expected explicit web_candidate=true with transient error to remain eligible for HTTP probing")
	}
}
