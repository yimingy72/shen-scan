package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestHTTPPermitCountValidation(t *testing.T) {
	for _, count := range []int{-1, 11} {
		raw, _ := json.Marshal(httpPermitRequest{Count: count})
		w := httptest.NewRecorder()
		(&Server{}).httpPermit(w, httptest.NewRequest("POST", "/", bytes.NewReader(raw)))
		if w.Code != 400 {
			t.Fatal(count, w.Code)
		}
	}
}

func TestPostgresHTTPPermitBatches(t *testing.T) {
	s, h := newPolicyTestServer(t, "permit_batches")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE worker_pool SET enabled=true; INSERT INTO runs(id,name,targets,modes,status) VALUES('batch-run','batch','[]','{http}','running')`)
	hash := sha256.Sum256([]byte("batch-token"))
	exec(`INSERT INTO workers(id,instance_id,hostname,status,agent_version,session_id,token_hash) VALUES('batch-worker','batch-worker','test','running','test','session',$1)`, hash[:])
	insert := func(id string, payload any) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,worker_id,session_id,lease_until,rate_until,derived_key,target_key) VALUES($1,'batch-run','http',$2,'leased',1,'batch-worker','session',now()+interval '1 minute',now()+interval '1 minute',$1,'93.184.216.1')`, id, raw)
		exec(`INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until) VALUES($1,$1,1,'batch-worker','batch-worker','session','93.184.216.1','web_jobs',1,'active',now()+interval '1 minute')`, id)
	}
	endpoint := []map[string]any{{"ip": "93.184.216.1", "url": "http://one.test:80/"}}
	insert("full", map[string]any{"endpoints": endpoint, "web_execution_profile": webevidence.FullProfile, "http_progress": webevidence.EntryProgress{MaxRequests: 20, MaxSegments: 4, Segment: 1, ReservedSegment: 1, SegmentRequestLimit: 6, Deadline: time.Now().Add(time.Minute)}})
	insert("legacy", map[string]any{"endpoints": endpoint})
	insert("browser", map[string]any{"endpoints": endpoint, "phase": "browser", "browser_requests_used": 94, "browser_deadline": time.Now().Add(time.Minute)})
	call := func(id, seq string, count int) (int, httpPermitResponse) {
		t.Helper()
		raw, _ := json.Marshal(httpPermitRequest{Count: count, Segment: 1, WorkerID: "batch-worker", SessionID: "session", AttemptNo: 1, RequestID: seq, ConnectIP: "93.184.216.1", Host: "one.test", Port: 80})
		r := httptest.NewRequest("POST", "http://control.test/api/tasks/"+id+"/http-permit", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer batch-token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out httpPermitResponse
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, out := call("full", "1", 8)
	if code != 200 || !out.Granted || out.GrantCount != 6 || out.IntervalMS != 100 {
		t.Fatal("segment clamp", code, out)
	}
	var used, segmentUsed, stored int
	var ipNext, clusterNext time.Time
	if err := s.db.QueryRow(ctx, `SELECT (payload->'http_progress'->>'requests_used')::int,(payload->'http_progress'->>'segment_requests_used')::int FROM tasks WHERE id='full'`).Scan(&used, &segmentUsed); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(ctx, `SELECT grant_count FROM http_permit_receipts WHERE task_id='full'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if used != 6 || segmentUsed != 6 || stored != 6 {
		t.Fatal(used, segmentUsed, stored)
	}
	if err := s.db.QueryRow(ctx, `SELECT i.next_at,c.next_at FROM http_ip_budgets i CROSS JOIN http_cluster_budget c WHERE i.connect_ip='93.184.216.1'`).Scan(&ipNext, &clusterNext); err != nil {
		t.Fatal(err)
	}
	if !ipNext.Equal(out.ServerTime.Add(600*time.Millisecond)) || !clusterNext.Equal(out.ServerTime.Add(24*time.Millisecond)) {
		t.Fatal("weighted IP/cluster reservations", ipNext, clusterNext, out)
	}
	code, replay := call("full", "1", 8)
	if code != 200 || !replay.Granted || replay.GrantCount != 6 || !replay.ValidUntil.Equal(out.ValidUntil) {
		t.Fatal("batch replay", code, replay)
	}
	if code, _ = call("full", "2", 8); code != 409 {
		t.Fatal("exhausted segment", code)
	}
	exec(`UPDATE http_ip_budgets SET next_at='epoch';UPDATE http_cluster_budget SET next_at='epoch'`)
	code, out = call("browser", "1", 8)
	if code != 200 || out.GrantCount != 2 {
		t.Fatal("browser remaining budget", code, out)
	}
	exec(`UPDATE http_ip_budgets SET next_at='epoch';UPDATE http_cluster_budget SET next_at='epoch';UPDATE tasks SET lease_until=clock_timestamp()+interval '650 milliseconds' WHERE id='legacy'`)
	code, out = call("legacy", "1", 8)
	if code != 200 || out.GrantCount < 1 || out.GrantCount > 2 {
		t.Fatal("lease-bound batch", code, out)
	}
	var lease time.Time
	if err := s.db.QueryRow(ctx, `SELECT lease_until FROM tasks WHERE id='legacy'`).Scan(&lease); err != nil || out.ValidUntil.After(lease) {
		t.Fatal("permit outlived lease", lease, out, err)
	}
	// Simulate upgrade from the existing receipt table, retaining its old row.
	exec(`ALTER TABLE http_permit_receipts DROP COLUMN grant_count`)
	upgraded, err := New(ctx, s.db.Config().ConnString(), "admin-policy", "join-policy")
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	if err := s.db.QueryRow(ctx, `SELECT grant_count FROM http_permit_receipts WHERE task_id='legacy'`).Scan(&stored); err != nil || stored != 1 {
		t.Fatal("legacy receipt migration", stored, err)
	}
}
