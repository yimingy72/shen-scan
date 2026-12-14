package control

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Exercise the public intake/claim/completion protocol against PostgreSQL, with
// the small streaming batches that the single-1100-item flood fixture missed.
// Public-form IPs are declarations only: this fixture injects observations and
// never starts an Agent or target connection. Historical SQL-only data may use TEST-NET.
func TestServiceTailStreamingDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		ports, selected int
		hot             bool
		tasks           int
	}{{"normal", 40, 42, false, 11}, {"dense_below_flood", 866, 868, false, 217}, {"open_flood", 2048, 64, false, 16}, {"dense_hot", 866, 868, true, 217}, {"flood_hot", 2048, 64, true, 16}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SCAN_CALIBRATED_PORT_PROFILE", "")
			t.Setenv("SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT", "")
			s, h := newPolicyTestServer(t, "service_tail")
			ctx := context.Background()
			if tc.hot {
				// Other targets' warm histories must not change this target's cold
				// admission. Keep these samples outside the run under test.
				if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status) VALUES('history','history','[]','{port}','completed');
 INSERT INTO tasks(id,run_id,type,derived_key,payload,state,outcome,coverage,attempt_no,accepted_attempt_no,first_started_at,completed_at)
 SELECT 'history-'||i,'history','service','history-'||i,'{"service_profile":"nmap-light-v1","endpoints":[{"ip":"192.0.2.10","port":20001},{"ip":"192.0.2.10","port":20002},{"ip":"192.0.2.10","port":20003}]}',
 'completed','processed','complete',1,1,now()-interval '2 minutes'-i*interval '1 second',now()-interval '2 minutes'-i*interval '1 second'+interval '27 seconds'
 FROM generate_series(1,32) i`); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
				t.Fatal(err)
			}
			call := earlyEvidenceCaller(t, h)
			adminCall := earlyEvidenceAdminCaller(t, s, h)
			var worker struct {
				ID    string `json:"worker_id"`
				Token string `json:"worker_token"`
			}
			call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "tail", "hostname": "fixture", "session_id": "session"}, 200, &worker)
			var run Run
			adminCall("POST", "/api/runs", map[string]any{"name": tc.name, "targets": []string{"93.184.216.70"}, "modes": []string{"port"}}, 201, &run)
			claim := func(stage string) *Task {
				var out struct {
					Task *Task `json:"task"`
				}
				call("POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "request_id": newID(), "types": []string{stage}, "supports_confirmed_stop": true, "supports_port_ranges": true, "service_profile": "nmap-light-v1"}, 200, &out)
				return out.Task
			}
			source := claim("port")
			if source == nil {
				t.Fatal("missing source")
			}
			submit := func(task *Task, seq int, items []Observation) {
				call("POST", "/api/tasks/"+task.ID+"/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "attempt_no": task.AttemptNo, "batch_seq": seq, "items": items}, 200, nil)
			}
			complete := func(task *Task, seq int) {
				call("POST", "/api/tasks/"+task.ID+"/complete", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "attempt_no": task.AttemptNo, "last_batch_seq": seq}, 200, nil)
			}
			seq := 0
			for start := 0; start < tc.ports; start += 32 {
				items := []Observation{}
				for i := start; i < min(start+32, tc.ports); i++ {
					items = append(items, Observation{Kind: "port", IP: "93.184.216.70", Port: 20000 + i})
				}
				submit(source, seq, items)
				seq++
			}
			// Common entry points arrive after all the noise, not conveniently in
			// the first batch. They must still fit the flood budget.
			submit(source, seq, []Observation{{Kind: "port", IP: "93.184.216.70", Port: 443}, {Kind: "port", IP: "93.184.216.70", Port: 8443}})
			complete(source, seq)
			var receipts, selected, tasks, preferred int
			if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM port_positive_receipts WHERE run_id=$1),(SELECT count(*) FROM port_service_work WHERE run_id=$1),(SELECT count(*) FROM tasks WHERE run_id=$1 AND type='service'),(SELECT count(*) FROM port_service_work WHERE run_id=$1 AND port IN(443,8443))`, run.ID).Scan(&receipts, &selected, &tasks, &preferred); err != nil {
				t.Fatal(err)
			}
			t.Logf("positive_ports=%d service_endpoints=%d service_tasks=%d late_priority_ports=%d", receipts, selected, tasks, preferred)
			if receipts != tc.ports+2 || selected != tc.selected || preferred != 2 || tasks != tc.tasks {
				t.Fatalf("coverage/budget mismatch: receipts=%d selected=%d priority=%d", receipts, selected, preferred)
			}
			var page struct {
				Total int `json:"total"`
				Items []struct {
					Port      int    `json:"port"`
					Open      bool   `json:"is_open"`
					State     string `json:"service_state"`
					Reason    string `json:"service_reason"`
					ServiceID string `json:"service_observation_id"`
				} `json:"items"`
			}
			adminCall("GET", "/api/runs/"+run.ID+"/ports?target=93.184.216.70", nil, 200, &page)
			if page.Total != receipts {
				t.Fatal("lost visible evidence", page.Total, receipts)
			}
			skipped := 0
			for _, item := range page.Items {
				if !item.Open || item.ServiceID != "" || item.Reason == "" {
					t.Fatal("invented result or missing reason", item)
				}
				if item.State == "skipped_by_policy" {
					skipped++
				}
			}
			if tc.selected < receipts && skipped == 0 {
				t.Fatal("missing explicit unexecuted ports")
			}
			started := time.Now()
			completed := 0
			for task := claim("service"); task != nil; task = claim("service") {
				var p struct {
					Endpoints []taskEndpoint `json:"endpoints"`
				}
				if err := json.Unmarshal(task.Payload, &p); err != nil {
					t.Fatal(err)
				}
				items := []Observation{}
				for _, ep := range p.Endpoints {
					items = append(items, Observation{Kind: "service", IP: ep.IP, Port: ep.Port, Outcome: "unknown", Coverage: "complete"})
				}
				submit(task, 0, items)
				complete(task, 0)
				completed++
			}
			var status string
			if err := s.db.QueryRow(ctx, `SELECT status FROM runs WHERE id=$1`, run.ID).Scan(&status); err != nil || status != "completed" || completed != tasks {
				t.Fatal(status, completed, tasks, err)
			}
			t.Logf("drained=%d api_fixture_elapsed=%s worst_case_tool_seconds_at_4_slots=%d (not a network benchmark)", completed, time.Since(started), ((tasks+3)/4)*60)
		})
	}
}

func TestServiceTailConcurrentSlices(t *testing.T) {
	t.Setenv("SCAN_CALIBRATED_PORT_PROFILE", "")
	// A configured subset smaller than the priority set must also be reserved.
	t.Setenv("SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT", "8")
	s, h := newPolicyTestServer(t, "tail_slices")
	ctx := context.Background()
	call := earlyEvidenceCaller(t, h)
	adminCall := earlyEvidenceAdminCaller(t, s, h)
	var run Run
	adminCall("POST", "/api/runs", map[string]any{"name": "concurrent slices", "targets": []string{"93.184.216.72"}, "modes": []string{"port"}}, 201, &run)
	var source string
	if err := s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1`, run.ID).Scan(&source); err != nil {
		t.Fatal(err)
	}
	// Model the real range splitter with two disjoint immutable assignments.
	if _, err := s.db.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(jsonb_set(payload,'{ports}','"1-32767"'),'{rate_pps}','2500') WHERE id=$1`, source); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key) SELECT 'high-slice',run_id,'port',jsonb_set(payload,'{ports}','"32768-65535"'),target_key,'high-slice' FROM tasks WHERE id=$1`, source); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES('high-slice','93.184.216.72'); UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	type worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	workers := make([]worker, 2)
	tasks := make([]*Task, 2)
	for i := range workers {
		call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": fmt.Sprint("slice", i), "hostname": "fixture", "session_id": "session"}, 200, &workers[i])
		var out struct {
			Task *Task `json:"task"`
		}
		call("POST", "/api/tasks/claim", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "session", "request_id": newID(), "types": []string{"port"}, "supports_confirmed_stop": true, "supports_port_ranges": true}, 200, &out)
		if out.Task == nil {
			t.Fatal("slice not claimed")
		}
		tasks[i] = out.Task
	}
	upload := func(i, seq int, ports []int) {
		items := []Observation{}
		for _, port := range ports {
			items = append(items, Observation{Kind: "port", IP: "93.184.216.72", Port: port})
		}
		// callAPI owns its request/recorder; no shared transcript across goroutines.
		callAPI(t, h, "POST", "/api/tasks/"+tasks[i].ID+"/batches", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "session", "attempt_no": tasks[i].AttemptNo, "batch_seq": seq, "items": items}, 200, nil)
	}
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var p struct {
				Ports string `json:"ports"`
			}
			if err := json.Unmarshal(tasks[i].Payload, &p); err != nil {
				t.Error(err)
				return
			}
			first, _, err := parsePortInterval(p.Ports)
			if err != nil {
				t.Error(err)
				return
			}
			if first == 1 {
				first = 20000
			}
			// Out-of-order sequences and identical replays are both accepted; the
			// two source leases cross the flood threshold concurrently.
			for _, seq := range []int{1, 0, 2, 2} {
				ports := []int{}
				for n := 0; n < 200; n++ {
					ports = append(ports, first+seq*200+n)
				}
				upload(i, seq, ports)
			}
		}(i)
	}
	wg.Wait()
	low := 0
	if tasks[low].ID != source {
		low = 1
	}
	high := 1 - low
	finish := func(i, last int) {
		call("POST", "/api/tasks/"+tasks[i].ID+"/complete", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "session", "attempt_no": tasks[i].AttemptNo, "last_batch_seq": last}, 200, nil)
	}
	finish(high, 2)
	var selected int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM port_service_work WHERE run_id=$1`, run.ID).Scan(&selected); err != nil || selected != 0 {
		t.Fatal("expanded before last slice", selected, err)
	}
	upload(low, 3, []int{80, 443, 8080, 8443})
	finish(low, 3)
	var receipts, preferred int
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM port_positive_receipts WHERE run_id=$1),(SELECT count(*) FROM port_service_work WHERE run_id=$1),(SELECT count(*) FROM port_service_work WHERE run_id=$1 AND port IN(80,443,8080,8443))`, run.ID).Scan(&receipts, &selected, &preferred); err != nil || receipts != 1204 || selected != 8 || preferred != 4 {
		t.Fatal(receipts, selected, preferred, err)
	}
	// API cancellation fences a claimed service and leaves all source evidence.
	var leased struct {
		Task *Task `json:"task"`
	}
	call("POST", "/api/tasks/claim", workers[low].Token, map[string]any{"worker_id": workers[low].ID, "session_id": "session", "request_id": newID(), "types": []string{"service"}, "supports_confirmed_stop": true, "service_profile": "nmap-light-v1"}, 200, &leased)
	if leased.Task == nil {
		t.Fatal("service not claimed")
	}
	adminCall("POST", "/api/runs/"+run.ID+"/cancel", nil, 200, nil)
	call("POST", "/api/tasks/"+leased.Task.ID+"/complete", workers[low].Token, map[string]any{"worker_id": workers[low].ID, "session_id": "session", "attempt_no": leased.Task.AttemptNo, "last_batch_seq": -1}, 409, nil)
	call("POST", "/api/tasks/"+leased.Task.ID+"/release", workers[low].Token, map[string]any{"worker_id": workers[low].ID, "session_id": "session", "attempt_no": leased.Task.AttemptNo, "reason": "fixture child exited", "retryable": true, "stopped": true}, 200, nil)
	var pending, held int
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM tasks WHERE run_id=$1 AND state IN('queued','leased')),(SELECT count(*) FROM target_quotas q JOIN tasks t ON t.id=q.task_id WHERE t.run_id=$1 AND q.state<>'released')`, run.ID).Scan(&pending, &held); err != nil || pending != 0 || held != 0 {
		t.Fatal(pending, held, err)
	}
}

func TestServiceTailQuotaAndFairness(t *testing.T) {
	s, h := newPolicyTestServer(t, "tail_fairness")
	ctx := context.Background()
	call := earlyEvidenceCaller(t, h)
	adminCall := earlyEvidenceAdminCaller(t, s, h)
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true;
 INSERT INTO runs(id,name,targets,modes,status) VALUES('fairness','fairness','["192.0.2.80","192.0.2.81"]','{port}','running');
 INSERT INTO tasks(id,run_id,type,derived_key,target_key,payload)
 SELECT 'service-'||i,'fairness','service','service-'||i,CASE WHEN i=9 THEN '192.0.2.81' ELSE '192.0.2.80' END,
 jsonb_build_object('service_profile','nmap-light-v1','timeout_seconds',60,'execution_timeout_seconds',90,'endpoints',
 jsonb_build_array(jsonb_build_object('ip',CASE WHEN i=9 THEN '192.0.2.81' ELSE '192.0.2.80' END,'port',20000+i)))
 FROM generate_series(1,9) i;
 INSERT INTO task_targets(task_id,target_key) SELECT id,target_key FROM tasks WHERE run_id='fairness'`); err != nil {
		t.Fatal(err)
	}
	type worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	workers := make([]worker, 6)
	claimed := make([]*Task, 6)
	for i := range workers {
		call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": fmt.Sprint("fairness-", i), "hostname": "fixture", "session_id": "session"}, 200, &workers[i])
		var out struct {
			Task *Task `json:"task"`
		}
		call("POST", "/api/tasks/claim", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "session", "request_id": "claim", "types": []string{"service"}, "supports_confirmed_stop": true, "service_profile": "nmap-light-v1"}, 200, &out)
		claimed[i] = out.Task
	}
	if claimed[0] == nil || payloadTarget(claimed[0].Payload) != "192.0.2.80" || claimed[1] == nil || payloadTarget(claimed[1].Payload) != "192.0.2.81" || claimed[5] != nil {
		t.Fatal("dense queue starved normal target or exceeded quota", claimed)
	}
	var held int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id='fairness' AND state='leased' AND target_key='192.0.2.80'`).Scan(&held); err != nil || held != 4 {
		t.Fatal("per-target service limit changed", held, err)
	}
	adminCall("POST", "/api/runs/fairness/cancel", nil, 200, nil)
	for i, task := range claimed {
		if task != nil {
			call("POST", "/api/tasks/"+task.ID+"/release", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "session", "attempt_no": task.AttemptNo, "stopped": true, "retryable": true, "reason": "fixture process stopped"}, 200, nil)
		}
	}
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM target_quotas WHERE state<>'released'`).Scan(&held); err != nil || held != 0 {
		t.Fatal("cancellation retained allocations", held, err)
	}
}

func TestServiceTailPendingDiscoveryTermination(t *testing.T) {
	for _, terminal := range []string{"failed", "exhausted", "cancelled"} {
		t.Run(terminal, func(t *testing.T) {
			s, h := newPolicyTestServer(t, "tail_terminal")
			ctx := context.Background()
			var run Run
			adminCall := earlyEvidenceAdminCaller(t, s, h)
			adminCall("POST", "/api/runs", map[string]any{"name": terminal, "targets": []string{"93.184.216.71"}, "modes": []string{"port"}}, 201, &run)
			// Two discovery slices for the same target. Accepted nonstandard
			// positives stream before the last slice settles and survive failure.
			var source string
			if err := s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1`, run.ID).Scan(&source); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key) SELECT 'sibling',$1,'port',payload,target_key,'sibling' FROM tasks WHERE id=$2`, run.ID, source); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES('sibling','93.184.216.71')`); err != nil {
				t.Fatal(err)
			}
			tx, err := s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			obs := `{"kind":"port","ip":"93.184.216.71","port":20001}`
			if _, err = tx.Exec(ctx, `INSERT INTO task_batches(task_id,attempt_no,batch_seq,content_hash,items) VALUES($1,1,0,'fixture','[]')`, source); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES('positive',$2,$1,1,0,0,'93.184.216.71',$3)`, source, run.ID, obs); err != nil {
				t.Fatal(err)
			}
			if err = acceptPortPositives(ctx, tx, source, run.ID, 1, 0); err != nil {
				t.Fatal(err)
			}
			var payload []byte
			if err = tx.QueryRow(ctx, `SELECT payload FROM tasks WHERE id=$1`, source).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			if err = derivePortTasks(ctx, tx, source, run.ID, 1, payload, 0); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `UPDATE tasks SET state='failed' WHERE id=$1`, source); err != nil {
				t.Fatal(err)
			}
			if err = finalizeRun(ctx, tx, run.ID); err != nil {
				t.Fatal(err)
			}
			var count int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM port_service_work WHERE run_id=$1`, run.ID).Scan(&count); err != nil || count != 1 {
				t.Fatalf("accepted positive did not stream before sibling settled: %d %v", count, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if terminal == "cancelled" {
				adminCall("POST", "/api/runs/"+run.ID+"/cancel", nil, 200, nil)
			} else if terminal == "exhausted" {
				if _, err = s.db.Exec(ctx, `UPDATE tasks SET attempt_no=6,first_started_at=now()-interval '31 minutes' WHERE id='sibling'`); err != nil {
					t.Fatal(err)
				}
				if err = s.reconcileExpiredWork(ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err = s.db.Exec(ctx, `UPDATE tasks SET state='failed' WHERE id='sibling'`); err != nil {
					t.Fatal(err)
				}
			}
			tx, err = s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if err = finalizeRun(ctx, tx, run.ID); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = s.db.QueryRow(ctx, `SELECT count(*) FROM port_service_work WHERE run_id=$1`, run.ID).Scan(&count); err != nil || count != 1 {
				t.Fatal("terminal path lost or duplicated accepted work", count, err)
			}
			var positives, runnable int
			if err = s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM port_positive_receipts WHERE run_id=$1),(SELECT count(*) FROM tasks WHERE run_id=$1 AND type='service' AND state IN('queued','leased'))`, run.ID).Scan(&positives, &runnable); err != nil || positives != 1 {
				t.Fatal("terminal path lost port evidence", positives, err)
			}
			wantRunnable := 1
			if terminal == "cancelled" {
				wantRunnable = 0
			}
			if runnable != wantRunnable {
				t.Fatal("cancellation did not stop streamed work, or failure retracted it", runnable, wantRunnable)
			}
		})
	}
}
