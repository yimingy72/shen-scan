package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestApplyDBPoolConfigDefaultsAndOverride(t *testing.T) {
	t.Setenv("SCAN_DB_MAX_CONNS", "")
	dsn := "postgres://user:pass@127.0.0.1:5432/db"
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	applyDBPoolConfig(cfg, dsn)
	if cfg.MaxConns != defaultDBMaxConns || cfg.MinConns != defaultDBMinConns ||
		cfg.MaxConnIdleTime != defaultDBMaxConnIdleTime || cfg.MaxConnLifetime != defaultDBMaxConnLifetime {
		t.Fatalf("unexpected defaults: max=%d min=%d idle=%v life=%v",
			cfg.MaxConns, cfg.MinConns, cfg.MaxConnIdleTime, cfg.MaxConnLifetime)
	}

	t.Setenv("SCAN_DB_MAX_CONNS", "1")
	cfgMin, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	applyDBPoolConfig(cfgMin, dsn)
	if cfgMin.MaxConns != 1 || cfgMin.MinConns != 1 {
		t.Fatalf("expected MinConns clamped to MaxConns=1, got max=%d min=%d", cfgMin.MaxConns, cfgMin.MinConns)
	}

	t.Setenv("SCAN_DB_MAX_CONNS", "")
	explicitDSN := "postgres://user:pass@127.0.0.1:5432/db?pool_max_conns=14&pool_min_conns=3&pool_max_conn_idle_time=5m&pool_max_conn_lifetime=30m"
	cfgExplicit, err := pgxpool.ParseConfig(explicitDSN)
	if err != nil {
		t.Fatal(err)
	}
	applyDBPoolConfig(cfgExplicit, explicitDSN)
	if cfgExplicit.MaxConns != 14 || cfgExplicit.MinConns != 3 ||
		cfgExplicit.MaxConnIdleTime != 5*time.Minute || cfgExplicit.MaxConnLifetime != 30*time.Minute {
		t.Fatalf("explicit DSN settings overwritten: max=%d min=%d idle=%v life=%v",
			cfgExplicit.MaxConns, cfgExplicit.MinConns, cfgExplicit.MaxConnIdleTime, cfgExplicit.MaxConnLifetime)
	}
}

func TestPostgresRunNoKeyUpdateDoesNotBlockTaskPayloadUpdate(t *testing.T) {
	s, _ := newPolicyTestServer(t, "nokey_lock")
	if got := s.db.Config().MaxConns; got != defaultDBMaxConns {
		t.Fatalf("default MaxConns=%d, want %d", got, defaultDBMaxConns)
	}
	t.Setenv("SCAN_DB_MAX_CONNS", "20")
	cfg, err := pgxpool.ParseConfig(s.db.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	applyDBPoolConfig(cfg, s.db.Config().ConnString())
	if cfg.MaxConns != 20 {
		t.Fatalf("SCAN_DB_MAX_CONNS override MaxConns=%d, want 20", cfg.MaxConns)
	}

	ctx := context.Background()
	runID := "nokey-run-" + newID()
	taskID := "nokey-task-" + newID()
	if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES($1,'nokey','["93.184.216.10"]','{http}','running','{}')`, runID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,derived_key,target_key) VALUES($1,$2,'http','{"endpoints":[{"ip":"93.184.216.10","port":80}],"http_progress":{"requests_used":0}}','leased',1,'nokey-http','93.184.216.10')`, taskID, runID); err != nil {
		t.Fatal(err)
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var lockedRun string
	if err := tx.QueryRow(ctx, `SELECT id FROM runs WHERE id=$1 FOR NO KEY UPDATE`, runID).Scan(&lockedRun); err != nil {
		t.Fatal(err)
	}

	updateCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, execErr := s.db.Exec(updateCtx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$2::jsonb) WHERE id=$1`, taskID, `{"requests_used":7}`)
		done <- execErr
	}()

	select {
	case execErr := <-done:
		if execErr != nil {
			t.Fatalf("UPDATE tasks failed while runs FOR NO KEY UPDATE held: %v", execErr)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("UPDATE tasks took too long (%v) while runs FOR NO KEY UPDATE held", elapsed)
		}
	case <-updateCtx.Done():
		t.Fatal("UPDATE tasks blocked on runs FOR NO KEY UPDATE")
	}

	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var used int
	if err := s.db.QueryRow(ctx, `SELECT (payload->'http_progress'->>'requests_used')::int FROM tasks WHERE id=$1`, taskID).Scan(&used); err != nil || used != 7 {
		t.Fatalf("unexpected updated http_progress: used=%d err=%v", used, err)
	}
}

func TestPostgresConcurrentSubmitBatchNoDeadlock(t *testing.T) {
	if !isDeadlockError(&pgconn.PgError{Code: "40P01"}) {
		t.Fatal("isDeadlockError did not match SQLSTATE 40P01")
	}
	if isDeadlockError(errors.New("other error")) {
		t.Fatal("isDeadlockError matched non-40P01 error")
	}

	s, h := newPolicyTestServer(t, "batch_deadlock")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}

	targets := []string{
		"93.184.216.10",
		"93.184.216.11",
		"93.184.216.12",
		"93.184.216.13",
		"93.184.216.14",
		"93.184.216.15",
	}
	var run Run
	callAdminAPI(t, h, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name":    "concurrent-batch-deadlock",
		"targets": targets,
		"modes":   []string{"port", "http"},
	}, 201, &run)

	// Split discovery into 6 independent port tasks (1 target each, plus extra
	// multi-target port tasks) so multiple workers concurrently run port
	// submitBatch with interleaved target/port orders while others claim &
	// submit service batches.
	if _, err := s.db.Exec(ctx, `DELETE FROM tasks WHERE run_id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		tid := fmt.Sprintf("port-task-%d", i)
		// Reverse target order on odd tasks to stress interleaved batch lock orders.
		tlist := append([]string(nil), targets...)
		if i%2 == 1 {
			for l, r := 0, len(tlist)-1; l < r; l, r = l+1, r-1 {
				tlist[l], tlist[r] = tlist[r], tlist[l]
			}
		}
		payload, _ := json.Marshal(map[string]any{
			"targets":      tlist,
			"ports":        "1-65535",
			"rate_pps":     500,
			"http_enabled": true,
		})
		if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key,state,attempt_no) VALUES($1,$2,'port',$3,$1,$4,'queued',0)`, tid, run.ID, payload, tlist[0]); err != nil {
			t.Fatal(err)
		}
		tx, err := s.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := insertTaskTargets(ctx, tx, tid, payload); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	type workerCred struct{ id, token, session string }
	workers := make([]workerCred, 6)
	for i := 0; i < 6; i++ {
		var reg struct {
			WorkerID    string `json:"worker_id"`
			WorkerToken string `json:"worker_token"`
		}
		sess := "sess-" + strconv.Itoa(i)
		callAPI(t, h, http.MethodPost, "/api/workers/register", "join-policy", map[string]any{
			"instance_id": "inst-dl-" + strconv.Itoa(i),
			"hostname":    "node-dl-" + strconv.Itoa(i),
			"session_id":  sess,
			"spec":        map[string]any{"http_fetch_version": 1},
		}, 200, &reg)
		workers[i] = workerCred{id: reg.WorkerID, token: reg.WorkerToken, session: sess}
	}

	doAPI := func(method, path, token string, body any, wantStatus int, out any) error {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != wantStatus {
			return fmt.Errorf("%s %s: got %d want %d body=%s", method, path, w.Code, wantStatus, w.Body.String())
		}
		if out != nil && w.Body.Len() > 0 {
			return json.Unmarshal(w.Body.Bytes(), out)
		}
		return nil
	}

	testCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var portCompleted atomic.Int64
	errCh := make(chan error, 32)
	fail := func(err error) {
		select {
		case errCh <- err:
		default:
		}
		cancel()
	}

	var wg sync.WaitGroup
	for idx, wc := range workers {
		wg.Add(1)
		go func(idx int, wc workerCred) {
			defer wg.Done()
			for testCtx.Err() == nil && portCompleted.Load() < 6 {
				var claimResp struct {
					Task *Task `json:"task"`
				}
				if err := doAPI(http.MethodPost, "/api/tasks/claim", wc.token, map[string]any{
					"worker_id":                    wc.id,
					"session_id":                   wc.session,
					"request_id":                   newID(),
					"types":                        []string{"port", "service"},
					"supports_port_ranges":         true,
					"transient_empty_claims":       true,
					"supports_confirmed_stop":      true,
					"supports_http_request_budget": true,
					"concurrent_service_http":      true,
				}, 200, &claimResp); err != nil {
					fail(err)
					return
				}
				if claimResp.Task == nil {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				task := claimResp.Task
				if task.Type == "port" {
					// Stream 4 batches per port task with reversed target & port order on
					// alternating batches to maximize lock-order interleaving.
					ports := []int{80, 443, 8080, 8443}
					for seq := 0; seq < 4; seq++ {
						var items []Observation
						for k := 0; k < len(targets); k++ {
							ti := k
							if (idx+seq)%2 == 1 {
								ti = len(targets) - 1 - k
							}
							ip := targets[ti]
							p := ports[seq]
							items = append(items, Observation{Kind: "port", Target: ip, IP: ip, Port: p})
						}
						if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/batches", wc.token, map[string]any{
							"worker_id":  wc.id,
							"session_id": wc.session,
							"attempt_no": task.AttemptNo,
							"batch_seq":  seq,
							"items":      items,
						}, 200, nil); err != nil {
							fail(err)
							return
						}
					}
					if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/complete", wc.token, map[string]any{
						"worker_id":      wc.id,
						"session_id":     wc.session,
						"attempt_no":     task.AttemptNo,
						"last_batch_seq": 3,
					}, 200, nil); err != nil {
						fail(err)
						return
					}
					portCompleted.Add(1)
					continue
				}

				// Service task: submit observation batch & complete concurrently with port batches.
				var pl struct {
					Endpoints []struct {
						IP   string `json:"ip"`
						Port int    `json:"port"`
					} `json:"endpoints"`
				}
				_ = json.Unmarshal(task.Payload, &pl)
				items := make([]Observation, 0, len(pl.Endpoints))
				for _, ep := range pl.Endpoints {
					items = append(items, Observation{Kind: "service", Target: ep.IP, IP: ep.IP, Port: ep.Port, Service: "http"})
				}
				if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/batches", wc.token, map[string]any{
					"worker_id":  wc.id,
					"session_id": wc.session,
					"attempt_no": task.AttemptNo,
					"batch_seq":  0,
					"items":      items,
				}, 200, nil); err != nil {
					fail(err)
					return
				}
				if err := doAPI(http.MethodPost, "/api/tasks/"+task.ID+"/complete", wc.token, map[string]any{
					"worker_id":      wc.id,
					"session_id":     wc.session,
					"attempt_no":     task.AttemptNo,
					"last_batch_seq": 0,
				}, 200, nil); err != nil {
					fail(err)
					return
				}
			}
		}(idx, wc)
	}

	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("concurrent submitBatch failed: %v", err)
	default:
	}
	if portCompleted.Load() != 6 {
		t.Fatalf("completed port tasks=%d, want 6", portCompleted.Load())
	}

	var receipts, work int
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM port_positive_receipts WHERE run_id=$1), (SELECT count(*) FROM port_service_work WHERE run_id=$1)`, run.ID).Scan(&receipts, &work); err != nil {
		t.Fatal(err)
	}
	if receipts != 24 || work != 24 {
		t.Fatalf("unexpected receipts=%d work=%d, want 24/24", receipts, work)
	}
}
