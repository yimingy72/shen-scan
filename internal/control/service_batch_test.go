package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
)

func addServiceHistory(f *throughputFixture, target string, sizes []int, seconds float64, coverage string) {
	f.t.Helper()
	for i, size := range sizes {
		id := newID()
		f.add(id, "service", target, "", size)
		f.exec(`UPDATE tasks SET state='completed',attempt_no=1,accepted_attempt_no=1,coverage=$2,
 first_started_at=now()-interval '5 minutes'+$3::int*interval '1 second',
 completed_at=now()-interval '5 minutes'+($3::int+$4::float8)*interval '1 second' WHERE id=$1`, id, coverage, i, seconds)
	}
}

// Exercise real discovery derivation, not a second implementation of tuning.
// All declared addresses are database fixtures; no target connection is made.
func TestServiceThroughputTargetBatchDispatch(t *testing.T) {
	for _, mode := range []string{"cold", "other_fast", "same_fast", "same_slow", "same_partial", "unaccepted"} {
		t.Run(mode, func(t *testing.T) {
			f := newThroughputFixture(t)
			const target = "192.0.2.10"
			wantMax := 4
			switch mode {
			case "other_fast":
				addServiceHistory(f, "192.0.2.20", []int{4, 4, 4, 8, 8, 8, 12, 12, 12, 16}, .5, "complete")
			case "same_fast", "unaccepted":
				addServiceHistory(f, target, []int{4, 4, 4, 8, 8, 8, 12, 12, 12}, .5, "complete")
				wantMax = 16
				if mode == "unaccepted" {
					f.exec(`UPDATE tasks SET accepted_attempt_no=NULL WHERE state='completed'`)
					wantMax = 4
				}
			case "same_slow":
				addServiceHistory(f, target, []int{4, 4, 4, 4}, 26.539, "complete")
			case "same_partial":
				addServiceHistory(f, target, []int{16, 16, 16, 16}, 60, "partial")
				wantMax = 1
			}
			f.exec(`UPDATE runs SET rules_snapshot='{"service_profile":"nmap-light-v1"}' WHERE id='fair'`)
			payload, _ := json.Marshal(map[string]any{"targets": []string{target}, "ports": "1-65535", "http_enabled": false})
			f.exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,accepted_attempt_no,derived_key,target_key)
 VALUES('source','fair','port',$1,'completed',1,1,'source',$2)`, payload, target)
			for i := 0; i < 40; i++ {
				raw, _ := json.Marshal(Observation{Kind: "port", IP: target, Port: 20000 + i})
				f.exec(`INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation,target_key)
 VALUES($1,'fair','source',1,0,$2,$3,$4)`, fmt.Sprint("port-", i), i, raw, target)
			}
			tx, err := f.s.db.Begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err = tx.Exec(context.Background(), `SELECT id FROM runs WHERE id='fair' FOR UPDATE`); err == nil {
				err = derivePortTasks(context.Background(), tx, "source", "fair", 1, payload)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(context.Background()); err != nil {
				t.Fatal(err)
			}
			var total, distinct, maxSize, work int
			err = f.s.db.QueryRow(context.Background(), `SELECT count(*),count(DISTINCT e->>'work_key'),max(jsonb_array_length(t.payload->'endpoints')),
 (SELECT count(*) FROM port_service_work WHERE run_id='fair')
 FROM tasks t CROSS JOIN LATERAL jsonb_array_elements(t.payload->'endpoints') e
 WHERE t.run_id='fair' AND t.type='service' AND t.state='queued'`).Scan(&total, &distinct, &maxSize, &work)
			if err != nil || total != 40 || distinct != 40 || work != 40 || maxSize != wantMax {
				t.Fatal("selected coverage/target calibration", total, distinct, work, maxSize, wantMax, err)
			}
			t.Logf("mode=%s selected=%d distinct_work=%d batch_max=%d", mode, total, distinct, maxSize)
		})
	}
}

func TestServiceThroughputLegacyBatchSplit(t *testing.T) {
	f := newThroughputFixture(t)
	f.add("legacy", "service", "192.0.2.10", "", 16)
	f.exec(`INSERT INTO port_service_work(run_id,target_key,port,profile,task_id)
 SELECT 'fair','192.0.2.10',(e->>'port')::int,'nmap-light-v1','legacy'
 FROM tasks t CROSS JOIN LATERAL jsonb_array_elements(t.payload->'endpoints') e WHERE t.id='legacy'`)
	// Real accepted port receipts should survive redistribution byte-for-byte.
	f.exec(`INSERT INTO tasks(id,run_id,type,payload,derived_key,state,attempt_no,accepted_attempt_no) VALUES('source','fair','port','{}','source','completed',1,1);
 INSERT INTO task_batches(task_id,attempt_no,batch_seq,content_hash,items) VALUES('source',1,0,'digest','[]');
 INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation,target_key)
 SELECT 'port-'||port,'fair','source',1,0,port,jsonb_build_object('kind','port','ip',target_key,'port',port),target_key FROM port_service_work;
 INSERT INTO port_positive_receipts(id,run_id,target_key,port,source_task_id,source_attempt_no,batch_seq,batch_digest,observation_id)
 SELECT 'port-'||port,run_id,target_key,port,'source',1,0,'digest','port-'||port FROM port_service_work;
 UPDATE tasks t SET payload=jsonb_set(payload,'{endpoints}',(SELECT jsonb_agg(e||jsonb_build_object('positive_port_receipt_id','port-'||(e->>'port')) ORDER BY ord)
 FROM jsonb_array_elements(t.payload->'endpoints') WITH ORDINALITY x(e,ord))) WHERE id='legacy'`)
	var original, receiptsBefore []byte
	if err := f.s.db.QueryRow(context.Background(), `SELECT payload->'endpoints' FROM tasks WHERE id='legacy'`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if err := f.s.db.QueryRow(context.Background(), `SELECT jsonb_agg(to_jsonb(p) ORDER BY port) FROM port_positive_receipts p`).Scan(&receiptsBefore); err != nil {
		t.Fatal(err)
	}
	workers := make([]throughputWorker, 4)
	claims := make([]*Task, 4)
	for i := range workers {
		workers[i] = f.worker()
	}
	for round := 0; round < 4; round++ {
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
	var before []map[string]any
	_ = json.Unmarshal(original, &before)
	seen := map[string]bool{}
	for _, task := range claims {
		if task == nil {
			t.Fatal("unclaimed split tail")
		}
		var p struct {
			Endpoints []map[string]any `json:"endpoints"`
		}
		_ = json.Unmarshal(task.Payload, &p)
		if len(p.Endpoints) != 4 {
			t.Fatal("unsafe legacy claim", len(p.Endpoints))
		}
		for _, e := range p.Endpoints {
			key := e["work_key"].(string)
			if seen[key] {
				t.Fatal("duplicate logical work", key)
			}
			seen[key] = true
			var bound string
			if err := f.s.db.QueryRow(context.Background(), `SELECT task_id FROM port_service_work WHERE port=$1`, int(e["port"].(float64))).Scan(&bound); err != nil || bound != task.ID {
				t.Fatal("logical binding mismatch", bound, task.ID, err)
			}
		}
	}
	if len(seen) != len(before) {
		t.Fatal("lost selected endpoints", len(seen), len(before))
	}
	var receiptsAfter []byte
	if err := f.s.db.QueryRow(context.Background(), `SELECT jsonb_agg(to_jsonb(p) ORDER BY port) FROM port_positive_receipts p`).Scan(&receiptsAfter); err != nil || !bytes.Equal(receiptsBefore, receiptsAfter) {
		t.Fatal("positive receipt changed", err)
	}
	// Retry preserves the already leased payload and execution identity.
	f.release(workers[0], claims[0], true)
	retry := f.claim(workers[0], "", "service")
	if retry == nil || retry.ID != claims[0].ID || retry.AttemptNo != 2 || !bytes.Equal(retry.Payload, claims[0].Payload) {
		t.Fatal("retry payload changed", retry)
	}
}

func TestServiceThroughputGrowthNeedsFullBatches(t *testing.T) {
	samples := []batchCostSample{}
	for i := 0; i < 32; i++ {
		samples = append(samples, batchCostSample{4, .5, false})
	}
	if got := tuneServiceBatch(samples, 16, 30); got.Size != 8 {
		t.Fatal("four-port samples cannot establish larger waves", got)
	}
	for _, n := range []int{8, 12} {
		for i := 0; i < 3; i++ {
			samples = append(samples, batchCostSample{n, .5, false})
		}
	}
	if got := tuneServiceBatch(samples, 16, 30); got.Size != 16 {
		t.Fatal("same-target full fast waves should support bounded growth", got)
	}
}

func TestServiceThroughputFrozenLegacyBatch(t *testing.T) {
	for _, mode := range []string{"retry", "accepted", "batched", "asset"} {
		t.Run(mode, func(t *testing.T) {
			f := newThroughputFixture(t)
			f.add("frozen", "service", "192.0.2.10", "", 16)
			switch mode {
			case "retry":
				f.exec(`UPDATE tasks SET attempt_no=1,first_started_at=now() WHERE id='frozen'`)
			case "accepted":
				f.exec(`UPDATE tasks SET accepted_attempt_no=1 WHERE id='frozen'`)
			case "batched":
				f.exec(`INSERT INTO task_batches(task_id,attempt_no,batch_seq,content_hash,items) VALUES('frozen',1,0,'digest','[]')`)
			case "asset":
				f.exec(`INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('frozen-obs','fair','frozen',1,0,0,'{}')`)
			}
			var before []byte
			if err := f.s.db.QueryRow(context.Background(), `SELECT payload FROM tasks WHERE id='frozen'`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			task := f.claim(f.worker(), "", "service")
			var after []byte
			if err := f.s.db.QueryRow(context.Background(), `SELECT payload FROM tasks WHERE id='frozen'`).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if task == nil || task.ID != "frozen" || !bytes.Equal(before, after) {
				t.Fatal("rewrote previously executed/evidenced persisted payload")
			}
		})
	}
}

// Run after the real Agent fixture. Actual Nmap observations go through the
// server's batch, completion and acceptance gates. The port-positive input is
// a declared fixture backed by the listener evidence, not a masscan benchmark.
func TestServiceThroughputAcceptRealNmap(t *testing.T) {
	path := os.Getenv("SERVICE_THROUGHPUT_NMAP_RESULTS")
	if path == "" {
		t.Skip("set SERVICE_THROUGHPUT_NMAP_RESULTS after the real loopback fixture")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Selected []taskEndpoint `json:"selected"`
		Legacy   struct {
			Observations []Observation `json:"observations"`
		} `json:"legacy"`
		Safe []struct {
			Observations []Observation `json:"observations"`
		} `json:"safe"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || len(result.Selected) != 16 {
		t.Fatal("invalid real Nmap evidence", err)
	}
	f := newThroughputFixture(t)
	w := f.worker()
	f.exec(`UPDATE runs SET targets='["127.0.0.1"]',rules_snapshot='{"service_profile":"nmap-light-v1"}' WHERE id='fair';
 INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key) VALUES('source','fair','port','{"targets":["127.0.0.1"],"ports":"1-65535","rate_pps":5000,"wait_seconds":15,"http_enabled":false}','127.0.0.1','source');
 INSERT INTO task_targets(task_id,target_key) VALUES('source','127.0.0.1')`)
	source := f.claim(w, "", "port")
	if source == nil {
		t.Fatal("missing fixture discovery source")
	}
	positives := []Observation{}
	for _, ep := range result.Selected {
		positives = append(positives, Observation{Kind: "port", IP: ep.IP, Port: ep.Port})
	}
	callAPI(t, f.h, "POST", "/api/tasks/"+source.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": source.AttemptNo, "batch_seq": 0, "items": positives}, 200, nil)
	callAPI(t, f.h, "POST", "/api/tasks/"+source.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": source.AttemptNo, "last_batch_seq": 0}, 200, nil)
	byPort := map[int]Observation{}
	for _, b := range result.Safe {
		for _, o := range b.Observations {
			byPort[o.Port] = o
		}
	}
	for i := 0; i < 4; i++ {
		task := f.claim(w, "", "service")
		if task == nil {
			t.Fatal("missing safe service task")
		}
		var payload struct {
			Endpoints []taskEndpoint `json:"endpoints"`
		}
		_ = json.Unmarshal(task.Payload, &payload)
		if len(payload.Endpoints) != 4 {
			t.Fatal("not a cold four-port dispatch", string(task.Payload))
		}
		items := []Observation{}
		for _, ep := range payload.Endpoints {
			o, ok := byPort[ep.Port]
			if !ok || o.IP != ep.IP {
				t.Fatal("missing actual Nmap observation", ep)
			}
			o.WorkKey = ep.WorkKey // Bind the real port result to the server's stable selection key.
			items = append(items, o)
		}
		callAPI(t, f.h, "POST", "/api/tasks/"+task.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": task.AttemptNo, "batch_seq": 0, "items": items}, 200, nil)
		callAPI(t, f.h, "POST", "/api/tasks/"+task.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": task.AttemptNo, "last_batch_seq": 0}, 200, nil)
	}
	var positive, selected, accepted, complete, identified, unknown int
	err = f.s.db.QueryRow(context.Background(), `SELECT
 (SELECT count(*) FROM port_positive_receipts WHERE run_id='fair'),(SELECT count(*) FROM port_service_work WHERE run_id='fair'),
 count(*),count(*) FILTER(WHERE a.observation->>'coverage'='complete'),count(*) FILTER(WHERE a.observation->>'outcome'='identified'),count(*) FILTER(WHERE a.observation->>'outcome'='unknown')
 FROM assets a JOIN tasks t ON t.id=a.task_id AND a.attempt_no=t.accepted_attempt_no WHERE a.observation->>'kind'='service'`).Scan(&positive, &selected, &accepted, &complete, &identified, &unknown)
	if err != nil || positive != 16 || selected != 16 || accepted != 16 || complete != 16 || identified != 4 || unknown != 12 {
		t.Fatal("real acceptance funnel", positive, selected, accepted, complete, identified, unknown, err)
	}
	t.Logf("real_nmap positive=%d selected=%d accepted=%d complete=%d identified=%d unknown=%d", positive, selected, accepted, complete, identified, unknown)
	// Old already-started work remains large. Its actual incomplete XML input
	// must remain incomplete after acceptance, never become complete silence.
	f.exec(`UPDATE runs SET status='running' WHERE id='fair'`)
	f.add("old-started", "service", "127.0.0.1", "", 16)
	legacyPayload, _ := json.Marshal(map[string]any{"endpoints": result.Selected, "service_profile": "nmap-light-v1", "timeout_seconds": 60, "execution_timeout_seconds": 90, "http_enabled": false})
	f.exec(`UPDATE tasks SET payload=$1,attempt_no=1,first_started_at=now() WHERE id='old-started'`, legacyPayload)
	legacy := f.claim(w, "", "service")
	if legacy == nil || legacy.AttemptNo != 2 {
		t.Fatal("old work compatibility", legacy)
	}
	callAPI(t, f.h, "POST", "/api/tasks/"+legacy.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": legacy.AttemptNo, "batch_seq": 0, "items": result.Legacy.Observations}, 200, nil)
	callAPI(t, f.h, "POST", "/api/tasks/"+legacy.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": legacy.AttemptNo, "last_batch_seq": 0}, 200, nil)
	var coverage, outcome string
	if err := f.s.db.QueryRow(context.Background(), `SELECT coverage,outcome FROM tasks WHERE id='old-started'`).Scan(&coverage, &outcome); err != nil || coverage == "complete" || outcome != "incomplete" {
		t.Fatal("incomplete results became successful silence", coverage, outcome, err)
	}
	t.Logf("old_started accepted_coverage=%s outcome=%s", coverage, outcome)
}
