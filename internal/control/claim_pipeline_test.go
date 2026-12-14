package control

import (
	"context"
	"testing"

	"scanplatform/internal/httpcredit"
)

func TestPostgresPipelineEmptyClaimsAndConnectCapacity(t *testing.T) {
	s, h := newPolicyTestServer(t, "pipeline_claim")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	s.allowLocal = true
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	var worker struct {
		ID      string `json:"worker_id"`
		Token   string `json:"worker_token"`
		Version int    `json:"pipeline_version"`
	}
	callAPI(t, h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "pipeline-worker", "hostname": "fixture", "session_id": "pipeline-session", "spec": map[string]any{"port_executor": "connect", "stage_capacity": map[string]int{"port": 3}}}, 200, &worker)
	if worker.Version != 1 {
		t.Fatal("pipeline extension not negotiated", worker.Version)
	}
	// Sequence increments survive rollback, so this catches speculative INSERTs
	// even if an implementation hides them behind an empty-poll rollback.
	if _, err := s.db.Exec(ctx, `CREATE SEQUENCE transient_receipt_inserts;
		CREATE FUNCTION count_transient_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM nextval('transient_receipt_inserts'); RETURN NEW; END $$;
		CREATE TRIGGER count_transient_insert BEFORE INSERT ON claim_requests FOR EACH ROW
		WHEN (NEW.request_id='transient') EXECUTE FUNCTION count_transient_insert()`); err != nil {
		t.Fatal(err)
	}
	claim := func(id string, transient, parallel bool) *Task {
		var out struct {
			Task *Task `json:"task"`
		}
		callAPI(t, h, "POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "pipeline-session", "request_id": id, "types": []string{"port"}, "supports_confirmed_stop": true, "supports_port_ranges": true, "supports_http_request_budget": true, "port_start_reserved": true, "transient_empty_claims": transient, "concurrent_connect": parallel}, 200, &out)
		return out.Task
	}
	if claim("transient", true, true) != nil || claim("legacy", false, false) != nil {
		t.Fatal("empty pool returned task")
	}
	var attempted bool
	if err := s.db.QueryRow(ctx, `SELECT is_called FROM transient_receipt_inserts`).Scan(&attempted); err != nil || attempted {
		t.Fatal("empty poll attempted a receipt INSERT", attempted, err)
	}
	var receipts int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM claim_requests WHERE worker_id=$1`, worker.ID).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatal("empty poll persisted", receipts, err)
	}
	var run Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": "pipeline", "targets": []string{"127.0.0.20", "127.0.0.21", "127.0.0.22"}, "modes": []string{"port"}}, 201, &run)
	if claim("legacy", false, false) != nil {
		t.Fatal("legacy empty receipt changed")
	}
	first := claim("transient", true, true)
	if first == nil {
		t.Fatal("uncommitted empty poll prevented new work")
	}
	if first.HTTPClockVersion != httpcredit.ClockVersion || first.HTTPArrivalVersion != httpcredit.ClockArrivalVersion {
		t.Fatal("claim did not advertise the clock sample capabilities", first.HTTPClockVersion, first.HTTPArrivalVersion)
	}
	if replay := claim("transient", true, true); replay == nil || replay.ID != first.ID || replay.AttemptNo != first.AttemptNo || replay.HTTPClockVersion != httpcredit.ClockVersion || replay.HTTPArrivalVersion != httpcredit.ClockArrivalVersion {
		t.Fatal("committed claim replay changed", first, replay)
	}
	var inserts int
	if err := s.db.QueryRow(ctx, `SELECT last_value FROM transient_receipt_inserts`).Scan(&inserts); err != nil || inserts != 1 {
		t.Fatal("successful claim or replay attempted duplicate receipt INSERTs", inserts, err)
	}
	if claim("legacy-cap", true, false) != nil {
		t.Fatal("legacy one-port slot relaxed")
	}
	second, third := claim("second", true, true), claim("third", true, true)
	if second == nil || third == nil {
		t.Fatal("native capacity did not dispatch distinct targets")
	}
	if claim("full", true, true) != nil {
		t.Fatal("connect capacity exceeded")
	}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM claim_requests WHERE worker_id=$1`, worker.ID).Scan(&receipts); err != nil || receipts != 4 {
		t.Fatal("empty miss or replay wrote a receipt", receipts, err)
	}
	for i, task := range []*Task{first, second, third} {
		callAPI(t, h, "POST", "/api/tasks/"+task.ID+"/complete", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "pipeline-session", "attempt_no": task.AttemptNo, "last_batch_seq": -1}, 200, nil)
		var status string
		var current *string
		if err := s.db.QueryRow(ctx, `SELECT status,current_task_id FROM workers WHERE id=$1`, worker.ID).Scan(&status, &current); err != nil {
			t.Fatal(err)
		}
		if i < 2 && (status != "running" || current == nil || *current == task.ID) || i == 2 && (status != "ready" || current != nil) {
			t.Fatal("completion lost concurrent worker summary", i, status, current)
		}
	}
	if _, err := s.db.Exec(ctx, `UPDATE workers SET session_id='replacement',status='offline',current_task_id='replacement-task' WHERE id=$1`, worker.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := summarizeWorkerTasks(ctx, tx, worker.ID, "pipeline-session"); err != nil {
		t.Fatal(err)
	}
	var unchanged bool
	if err := tx.QueryRow(ctx, `SELECT session_id='replacement' AND status='offline' AND current_task_id='replacement-task' FROM workers WHERE id=$1`, worker.ID).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("stale completion changed replacement worker", unchanged, err)
	}
}

func TestPostgresSharedServiceRateSettlementFences(t *testing.T) {
	f := newCreditFixture(t, 1)
	f.exec(`UPDATE tasks SET type='service';UPDATE target_quotas SET dimension='service_jobs'`)
	req := creditReq(0, 1, httpcredit.Request{Count: 4, SessionPool: true})
	code, out := f.call(req)
	if code != 200 || out.Credit == nil {
		t.Fatal(code, out)
	}
	f.exec(`UPDATE tasks SET state='completed',accepted_attempt_no=1;UPDATE target_quotas SET state='released',stop_evidence='fixture confirmed exit'`)
	close := creditReq(0, 1, httpcredit.Request{LeaseID: out.Credit.ID, Consumed: 2, SessionPool: true})
	if code, out = f.call(close); code != 200 || !out.Settled {
		t.Fatal("completed service anchor could not settle usage", code, out)
	}
	close.AttemptNo = 2
	if code, _ = f.call(close); code != 409 {
		t.Fatal("late attempt changed shared accounting", code)
	}
	var held int
	if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM target_quotas WHERE state<>'released'`).Scan(&held); err != nil || held != 0 {
		t.Fatal("settlement changed allocation state", held, err)
	}
}
