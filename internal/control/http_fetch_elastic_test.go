package control

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"scanplatform/internal/httpcredit"
)

func TestPostgresHTTPFetchElasticLanes(t *testing.T) {
	s, handler := newPolicyTestServer(t, "fetch_elastic")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE http_cluster_budget SET fetch_profile='agent-fetch-v1'`); err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	acquire := func(worker, session string) {
		t.Helper()
		tx, err := s.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		lanes, err := acquireHTTPFetchLanes(ctx, tx, httpcredit.OwnershipRequest{WorkerID: worker, SessionID: session, Nonce: session})
		if err != nil || len(lanes) != 25 {
			t.Fatalf("lanes=%v err=%v", lanes, err)
		}
		for _, lane := range lanes {
			if seen[lane] {
				t.Fatalf("recycled unconfirmed lane %d", lane)
			}
			seen[lane] = true
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 30; i++ {
		worker := fmt.Sprintf("elastic-%d", i)
		if _, err := s.db.Exec(ctx, `INSERT INTO workers(id,instance_id,hostname,status,agent_version,session_id,token_hash,spec) VALUES($1,$1,'fixture','ready','test','session',decode(repeat('00',32),'hex'),'{"http_fetch_version":1}')`, worker); err != nil {
			t.Fatal(err)
		}
		acquire(worker, "session")
		if i == 4 || i == 14 || i == 29 {
			status, err := s.HTTPBudgetStatus(ctx)
			if err != nil || status["cluster_rps"] != 250*(i+1) || len(seen) != 25*(i+1) {
				t.Fatal("nonlinear budget", status, len(seen), err)
			}
		}
	}
	// A re-registration cannot take an old unknown session's lanes. Only an
	// exact stop confirmation releases them, leaving the new session intact.
	if _, err := s.db.Exec(ctx, `UPDATE workers SET session_id='new-session' WHERE id='elastic-0'`); err != nil {
		t.Fatal(err)
	}
	acquire("elastic-0", "new-session")
	if err := s.ConfirmWorkerStopped(ctx, "elastic-0", "session", "fixture process stopped"); err != nil {
		t.Fatal(err)
	}
	var old, current int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE owner_session='session'),count(*) FILTER(WHERE owner_session='new-session') FROM http_credit_lanes WHERE owner_worker='elastic-0'`).Scan(&old, &current); err != nil || old != 0 || current != 25 {
		t.Fatal(old, current, err)
	}
	var run Run
	callAdminAPI(t, handler, "POST", "/api/runs", adminCookie, map[string]any{"name": "elastic speed fixture", "targets": []string{"scale.example.test"}, "modes": []string{"http"}, "scan_speed_profile": "fast-nomiss"}, 201, &run)
	if run.ScanSpeed == nil || run.ScanSpeed.PortRatePPS != 20000 || run.ScanSpeed.PortWaitSeconds != 5 || run.ScanSpeed.HTTPRateProfile != "fast-nomiss" || run.POCEnabled || run.WebScanOptions == nil || !run.WebScanOptions.Active {
		t.Fatal("speed changed coverage/policy", run)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// Dense non-flood targets keep full service coverage under fast-nomiss,
	// while true open-flood hosts (>= 1024 ports) stay bounded at 64 priority ports.
	densePorts := make([]int, 223)
	for i := range densePorts {
		densePorts[i] = i + 1
	}
	selectedDense, err := fingerprintPorts(ctx, tx, run.ID, "dense.example.test", densePorts, false)
	if err != nil || len(selectedDense) != len(densePorts) {
		t.Fatal("dense non-flood host lost coverage", len(selectedDense), err)
	}
	if limited, err := targetOpenFlood(ctx, tx, run.ID, "dense.example.test"); err != nil || limited {
		t.Fatal("dense non-flood host treated as open_flood", limited, err)
	}
	floodPorts := make([]int, 1101)
	for i := range floodPorts {
		floodPorts[i] = i + 1
	}
	selectedFlood, err := fingerprintPorts(ctx, tx, run.ID, "coverage.example.test", floodPorts, false)
	if err != nil || len(selectedFlood) != defaultOpenFloodFingerprintLimit {
		t.Fatal("open-flood host bypassed 64-port protection", len(selectedFlood), err)
	}
	if limited, err := targetOpenFlood(ctx, tx, run.ID, "coverage.example.test"); err != nil || !limited {
		t.Fatal("open-flood host failed to retain flood guard under fast-nomiss", limited, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var taskID string
	if err := s.db.QueryRow(ctx, `UPDATE tasks SET state='completed',attempt_no=1,first_started_at=now()-interval '2 seconds',completed_at=now(),created_at=now()-interval '3 seconds' WHERE id=(SELECT id FROM tasks WHERE run_id=$1 ORDER BY id LIMIT 1) RETURNING id`, run.ID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO http_fetch_checkpoints(task_id,attempt_no,worker_id,session_id,actual_ip,logical_attempts,actual_sent,reused_requests) VALUES($1,1,'elastic-0','new-session','127.0.0.1',5,5,2)`, taskID); err != nil {
		t.Fatal(err)
	}
	var stages, failures, recent, fetch json.RawMessage
	if err := s.db.QueryRow(ctx, runOverviewQuery, run.ID).Scan(&stages, &failures, &recent, &fetch); err != nil {
		t.Fatal(err)
	}
	var counts struct {
		Wire   int `json:"actual_wire_requests"`
		Reused int `json:"reused_requests"`
	}
	var timings []struct {
		Wall  float64 `json:"wall_seconds"`
		Queue float64 `json:"queue_seconds"`
	}
	if err := json.Unmarshal(fetch, &counts); err != nil || counts.Wire != 5 || counts.Reused != 2 {
		t.Fatal(string(fetch), err)
	}
	if err := json.Unmarshal(stages, &timings); err != nil || len(timings) != 1 || timings[0].Wall != 2 || timings[0].Queue < 1 {
		t.Fatal(string(stages), err)
	}
}
