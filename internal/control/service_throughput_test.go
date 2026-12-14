package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"

	"scanplatform/internal/webevidence"
)

// These assertions exercise the real claim handler/SQL. They also compile on
// e9b08f2, where the HTTP alternation and quota fallback assertions must fail.
type throughputWorker struct {
	ID    string `json:"worker_id"`
	Token string `json:"worker_token"`
}

type throughputFixture struct {
	t *testing.T
	s *Server
	h http.Handler
}

func newThroughputFixture(t *testing.T) *throughputFixture {
	t.Helper()
	if os.Getenv("CONTROL_TEST_DATABASE_URL") == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is required for real PostgreSQL regression")
	}
	s, h := newPolicyTestServer(t, "service_throughput")
	f := &throughputFixture{t, s, h}
	f.exec(`UPDATE worker_pool SET enabled=true;
 INSERT INTO runs(id,name,targets,modes,status,last_claim_target_key)
 VALUES('fair','fixture','["192.0.2.10","192.0.2.15","192.0.2.20"]','{port,http}','running','192.0.2.15')`)
	return f
}

func (f *throughputFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.s.db.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *throughputFixture) worker() throughputWorker {
	f.t.Helper()
	var w throughputWorker
	callAPI(f.t, f.h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": newID(), "hostname": "fixture", "session_id": "s1"}, 200, &w)
	return w
}

func (f *throughputFixture) add(id, stage, target, phase string, ports int) {
	f.t.Helper()
	endpoints := []map[string]any{}
	for i := 0; i < ports; i++ {
		endpoints = append(endpoints, map[string]any{"ip": target, "port": 20000 + i, "work_key": fmt.Sprintf("%s:%d", id, i)})
	}
	p := map[string]any{"endpoints": endpoints, "timeout_seconds": 60, "execution_timeout_seconds": 90, "http_enabled": false}
	if stage == "service" {
		p["service_profile"] = "nmap-light-v1"
	}
	if phase != "" {
		p["phase"] = phase
		// Bind the fixture browser claim to immutable accepted parent evidence.
		// This tests real browser claim validation, without a browser process.
		parent := id + "-parent"
		url := "http://" + target + ":20000/"
		probe := webevidence.ProbeResult{Response: webevidence.Response{URL: url, ConnectIP: target}}
		evidence, _ := json.Marshal(map[string]any{"probe": probe})
		observation, _ := json.Marshal(Observation{Kind: "http", IP: target, URL: url, Evidence: string(evidence)})
		f.exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,accepted_attempt_no,completion_id,derived_key,target_key)
 VALUES($1,'fair','http','{}','completed',1,1,$1,$1,$2)`, parent, target)
		f.exec(`INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation,target_key)
 VALUES($1,'fair',$1,1,0,0,$2,$3)`, parent, observation, target)
		var canonical []byte
		if err := f.s.db.QueryRow(context.Background(), `SELECT observation FROM assets WHERE id=$1`, parent).Scan(&canonical); err != nil {
			f.t.Fatal(err)
		}
		p["web_browser_profile"] = webevidence.BrowserProfile
		p["browser_parent"] = webevidence.BrowserParentIdentity{TaskID: parent, AttemptNo: 1, CompletionID: parent, ObservationID: parent, ObservationSHA256: webevidence.SHA256(canonical)}
		p["browser_url"], p["browser_connect_ip"] = url, target
	}
	raw, _ := json.Marshal(p)
	f.exec(`INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key,created_at)
 VALUES($1,'fair',$2,$3,$4,$1,now()-interval '10 minutes')`, id, stage, raw, target)
	f.exec(`INSERT INTO task_targets(task_id,target_key) VALUES($1,$2)`, id, target)
}

func (f *throughputFixture) claim(w throughputWorker, phase string, types ...string) *Task {
	f.t.Helper()
	var out struct {
		Task    *Task  `json:"task"`
		Blocked string `json:"blocked_reason"`
	}
	callAPI(f.t, f.h, "POST", "/api/tasks/claim", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "request_id": newID(), "types": types, "supports_confirmed_stop": true, "supports_http_request_budget": true, "service_profile": "nmap-light-v1", "http_phase": phase, "web_browser_profile": "wapp-browser-v1"}, 200, &out)
	target := ""
	if out.Task != nil {
		target = payloadTarget(out.Task.Payload)
	}
	f.t.Logf("types=%v phase=%q target=%s blocked=%s", types, phase, target, out.Blocked)
	return out.Task
}

func (f *throughputFixture) release(w throughputWorker, task *Task, retry bool) {
	f.t.Helper()
	if task == nil {
		f.t.Fatal("expected claim")
	}
	callAPI(f.t, f.h, "POST", "/api/tasks/"+task.ID+"/release", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": task.AttemptNo, "stopped": true, "retryable": retry, "reason": "fixture executor stopped; no target connection"}, 200, nil)
}

func TestServiceThroughputPhaseCursor(t *testing.T) {
	for _, phase := range []string{"service_only", "http", "browser", "mixed", "mixed_browser"} {
		t.Run(phase, func(t *testing.T) {
			f := newThroughputFixture(t)
			w := f.worker()
			f.exec(`INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key)
 VALUES('keepalive','fair','port','{"targets":["192.0.2.30"],"ports":"1-65535","rate_pps":5000}','192.0.2.30','keepalive')`)
			// Prime B through a real claim, independent of the cursor schema.
			f.add("prime", "service", "192.0.2.20", "", 1)
			f.release(w, f.claim(w, "", "service"), false)
			f.add("old-A", "service", "192.0.2.10", "", 1)
			for i := 0; i < 12; i++ {
				f.add(fmt.Sprintf("B-%02d", i), "service", "192.0.2.20", "", 1)
				p := ""
				if phase == "browser" || phase == "mixed_browser" {
					p = "browser"
				}
				f.add(fmt.Sprintf("H-%02d", i), "http", "192.0.2.15", p, 1)
			}
			found := false
			for i := 0; i < 2; i++ {
				p := ""
				if phase == "browser" || phase == "mixed_browser" {
					p = "browser"
				}
				if phase != "service_only" {
					f.release(w, f.claim(w, p, "http"), false)
				}
				types := []string{"service"}
				if phase == "mixed" || phase == "mixed_browser" {
					types = []string{"http", "service"}
				}
				task := f.claim(w, p, types...)
				if task != nil && task.ID == "old-A" {
					found = true
				}
				f.release(w, task, false)
			}
			if !found {
				t.Fatal("old service A must advance within two opportunities despite cross-phase polling")
			}
		})
	}
}

func TestServiceThroughputQuotaFallback(t *testing.T) {
	f := newThroughputFixture(t)
	for i := 0; i < 4; i++ {
		f.add(fmt.Sprint("held-", i), "service", "192.0.2.20", "", 1)
		if task := f.claim(f.worker(), "", "service"); task == nil {
			t.Fatal("failed to fill B quota")
		}
	}
	f.add("old-A", "service", "192.0.2.10", "", 1)
	for i := 0; i < 16; i++ {
		f.add(fmt.Sprint("blocked-B-", i), "service", "192.0.2.20", "", 1)
	}
	f.add("H", "http", "192.0.2.15", "", 1)
	w := f.worker()
	f.release(w, f.claim(w, "", "http"), false)
	// Force the next service candidate to B, on both old and new schemas.
	// The conditional statement also runs against the old baseline schema.
	f.exec(`UPDATE runs r SET last_claim_target_key='192.0.2.15';
 DO $$ BEGIN IF EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='runs' AND column_name='last_service_claim_target_key') THEN
 EXECUTE 'UPDATE runs SET last_service_claim_target_key=''192.0.2.15'''; END IF; END $$`)
	task := f.claim(w, "", "service")
	if task == nil || task.ID != "old-A" {
		t.Fatal("quota-full B must not hide eligible A in this request", task)
	}
	var held int
	if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM target_quotas WHERE scope='192.0.2.20' AND state<>'released'`).Scan(&held); err != nil || held != 4 {
		t.Fatal("changed global per-target quota", held, err)
	}
}

func TestServiceThroughputRetryAndFence(t *testing.T) {
	f := newThroughputFixture(t)
	w := f.worker()
	f.add("retry", "service", "192.0.2.10", "", 1)
	first := f.claim(w, "", "service")
	f.release(w, first, true)
	f.add("fresh", "http", "192.0.2.15", "", 1)
	second := f.claim(w, "", "http", "service")
	if second == nil || second.ID != first.ID || second.AttemptNo != 2 {
		t.Fatal("mixed request lost retry priority", second)
	}
	callAPI(t, f.h, "POST", "/api/tasks/"+first.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": 1, "last_batch_seq": -1}, 409, nil)
	callAdminAPI(t, f.h, "POST", "/api/runs/fair/cancel", issueTestSessionCookie(t, f.s, testAdminUsername), nil, 200, nil)
	callAPI(t, f.h, "POST", "/api/tasks/"+second.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": 2, "last_batch_seq": -1}, 409, nil)
	f.release(w, second, true)
	if task := f.claim(w, "", "service"); task != nil {
		t.Fatal("cancelled work reclaimed", task)
	}
	var held int
	if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM target_quotas WHERE state<>'released'`).Scan(&held); err != nil || held != 0 {
		t.Fatal("cancel/retry leaked quota", held, err)
	}
}

func TestServiceThroughputConcurrentClaim(t *testing.T) {
	f := newThroughputFixture(t)
	for _, target := range []string{"192.0.2.10", "192.0.2.20"} {
		for i := 0; i < 12; i++ {
			f.add(fmt.Sprintf("%s-%d", target, i), "service", target, "", 1)
		}
	}
	workers := make([]throughputWorker, 12)
	for i := range workers {
		workers[i] = f.worker()
	}
	// SKIP LOCKED may give a concurrent caller nil. Repeated finite rounds
	// establish available capacity without requiring it to wait on a run lock.
	claims := make([]*Task, len(workers))
	for round := 0; round < 12; round++ {
		var wg sync.WaitGroup
		for i := range workers {
			if claims[i] != nil {
				continue
			}
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				claims[i] = f.claim(workers[i], "", "service")
			}(i)
		}
		wg.Wait()
	}
	seen, byTarget := map[string]bool{}, map[string]int{}
	for _, task := range claims {
		if task == nil {
			continue
		}
		if seen[task.ID] {
			t.Fatal("duplicate claim", task.ID)
		}
		seen[task.ID] = true
		byTarget[payloadTarget(task.Payload)]++
	}
	if len(seen) != 8 || byTarget["192.0.2.10"] != 4 || byTarget["192.0.2.20"] != 4 {
		t.Fatal("available capacity not filled or exceeded", byTarget)
	}
}

func TestServiceThroughputCandidateBudget(t *testing.T) {
	f := newThroughputFixture(t)
	heldBy := f.worker()
	for i := 11; i <= 19; i++ {
		target := fmt.Sprintf("192.0.2.%d", i)
		heldID := fmt.Sprint("held-", i)
		f.add(heldID, "service", target, "", 1)
		f.exec(`UPDATE tasks SET state='leased',attempt_no=1,worker_id=$2,session_id='s1',lease_until=now()+interval '10 minutes',first_started_at=now() WHERE id=$1`, heldID, heldBy.ID)
		// Synthetic already-running allocations fill the real shared PG quota.
		// The separate fallback regression fills all four via actual API claims.
		f.exec(`INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until)
 SELECT $1,$1,1,id,instance_id,'s1',$3,'service_jobs',4,'active',now()+interval '10 minutes' FROM workers WHERE id=$2`, heldID, heldBy.ID, target)
		f.add(fmt.Sprint("queued-", i), "service", target, "", 1)
	}
	f.add("eligible", "service", "192.0.2.20", "", 1)
	f.exec(`UPDATE runs SET last_claim_target_key='' WHERE id='fair'`)
	w := f.worker()
	if task := f.claim(w, "", "service"); task != nil {
		t.Fatal("candidate budget must stop after eight rejected targets")
	}
	var cursor string
	if err := f.s.db.QueryRow(context.Background(), `SELECT COALESCE(to_jsonb(r)->>'last_service_claim_target_key',last_claim_target_key) FROM runs r WHERE id='fair'`).Scan(&cursor); err != nil || cursor != "192.0.2.18" {
		t.Fatal("bounded pass did not persist its progress", cursor, err)
	}
	if task := f.claim(w, "", "service"); task == nil || task.ID != "eligible" {
		t.Fatal("next bounded request did not advance to eligible work", task)
	}
}

func TestServiceThroughputSessionIsolation(t *testing.T) {
	f := newThroughputFixture(t)
	w := f.worker()
	f.add("active", "service", "192.0.2.10", "", 1)
	first := f.claim(w, "", "service")
	var instance string
	if err := f.s.db.QueryRow(context.Background(), `SELECT instance_id FROM workers WHERE id=$1`, w.ID).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	var replacement throughputWorker
	callAPI(t, f.h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": instance, "hostname": "fixture", "session_id": "s2"}, 200, &replacement)
	callAPI(t, f.h, "POST", "/api/tasks/"+first.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": first.AttemptNo, "last_batch_seq": -1}, 401, nil)
	var out struct {
		Task *Task `json:"task"`
	}
	callAPI(t, f.h, "POST", "/api/tasks/claim", replacement.Token, map[string]any{"worker_id": replacement.ID, "session_id": "s2", "request_id": "new-session", "types": []string{"service"}, "supports_confirmed_stop": true, "service_profile": "nmap-light-v1"}, 200, &out)
	if out.Task != nil {
		t.Fatal("new session inherited old allocation", out.Task)
	}
	var held int
	if err := f.s.db.QueryRow(context.Background(), `SELECT count(*) FROM target_quotas WHERE session_id='s1' AND state<>'released'`).Scan(&held); err != nil || held != 1 {
		t.Fatal("registration recycled old quota", held, err)
	}
	if err := f.s.ConfirmWorkerStopped(context.Background(), instance, "s1", "fixture old session has no executor"); err != nil {
		t.Fatal(err)
	}
}
