package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	scanagent "scanplatform/internal/agent"
	"scanplatform/internal/webevidence"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestP0PartitionGainAndScope(t *testing.T) {
	if k := choosePortPartitions(65535, 10, 5000, 50000, 15, 0); k != 4 {
		t.Fatalf("expected 4, got %d", k)
	}
	// Previously k=2 violated the final selected candidate's gain threshold.
	if k := choosePortPartitions(65535, 10, 20000, 200000, 15, 0); k == 2 {
		t.Fatal("selected under-threshold split")
	}
	if k := choosePortPartitions(65535, 10, 5000, 5000, 15, 0); k != 1 {
		t.Fatal("splitting invented target capacity")
	}
	if k := choosePortPartitions(65535, 0, 0, 5000, 15, 0); k != 1 {
		t.Fatal("missing baseline must fall back")
	}
	for k := 1; k <= 15; k++ {
		next := 1
		for i := 0; i < k; i++ {
			lo, hi, err := parsePortInterval(fmt.Sprintf("%d-%d", 1+i*65535/k, (i+1)*65535/k))
			if err != nil || lo != next {
				t.Fatal("coverage gap")
			}
			next = hi + 1
		}
		if next != 65536 {
			t.Fatal("coverage tail gap")
		}
	}
	raw := []byte(`{"targets":["192.0.2.1"],"ports":"16384-32767"}`)
	if _, err := observationTarget("port", raw, "192.0.2.1", &Observation{Kind: "port", IP: "192.0.2.1", Port: 80}); err == nil {
		t.Fatal("foreign interval result accepted")
	}
}

func TestP0CorePipelineAndQuotaRecovery(t *testing.T) {
	t.Setenv("SCAN_PORT_RATE_PPS", "5000")
	t.Setenv("SCAN_TARGET_DISCOVERY_PPS", "20000")
	t.Setenv("SCAN_CALIBRATED_PORT_PROFILE", "local-fixture")
	t.Setenv("SCAN_CALIBRATED_SYN_RATE", "5000")
	t.Setenv("SCAN_CALIBRATED_PPS", "5000")
	s, h := newPolicyTestServer(t, "p0_core")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	type worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	workers := make([]worker, 4)
	for i := range workers {
		callAPI(t, h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": fmt.Sprintf("fixture-%d", i), "hostname": "local", "agent_version": "p0", "session_id": "s1", "spec": map[string]any{"port_profile": "local-fixture"}}, 200, &workers[i])
	}
	var run Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": "P0 closure", "targets": []string{"93.184.216.1"}, "modes": []string{"port", "http"}}, 201, &run)
	claims := make([]*Task, 4)
	errors := make([]string, 4)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rr := recordAPI(h, "POST", "/api/tasks/claim", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "s1", "supports_confirmed_stop": true, "supports_http_request_budget": true, "request_id": "start", "types": []string{"port"}, "supports_port_ranges": true, "port_start_reserved": true})
			if rr.Code != 200 {
				errors[i] = rr.Body.String()
				return
			}
			var out struct {
				Task *Task `json:"task"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
				errors[i] = err.Error()
				return
			}
			claims[i] = out.Task
		}(i)
	}
	wg.Wait()
	for _, err := range errors {
		if err != "" {
			t.Fatal(err)
		}
	}
	count := 0
	intervals := [][2]int{}
	for _, task := range claims {
		if task != nil {
			count++
			var p struct {
				Ports string `json:"ports"`
			}
			json.Unmarshal(task.Payload, &p)
			lo, hi, err := parsePortInterval(p.Ports)
			if err != nil {
				t.Fatal(err)
			}
			intervals = append(intervals, [2]int{lo, hi})
		}
	}
	if count < 2 {
		var diagnostic []byte
		s.db.QueryRow(ctx, `SELECT jsonb_build_object('tasks',(SELECT jsonb_agg(jsonb_build_object('payload',payload,'worker',worker_id)) FROM tasks),'tickets',(SELECT jsonb_agg(to_jsonb(p)) FROM port_start_tickets p),'quotas',(SELECT jsonb_agg(to_jsonb(q)) FROM target_quotas q))`).Scan(&diagnostic)
		t.Fatalf("real startup reservations did not split: %d %s", count, diagnostic)
	}
	sort.Slice(intervals, func(i, j int) bool { return intervals[i][0] < intervals[j][0] })
	next := 1
	for _, interval := range intervals {
		if interval[0] != next {
			t.Fatal("manifest gap")
		}
		next = interval[1] + 1
	}
	if next != 65536 {
		t.Fatal("manifest incomplete")
	}
	var portWorker int
	for i, task := range claims {
		if task == nil {
			continue
		}
		var p struct{ Ports string }
		json.Unmarshal(task.Payload, &p)
		lo, _, _ := parsePortInterval(p.Ports)
		identity := map[string]any{"worker_id": workers[i].ID, "session_id": "s1", "attempt_no": task.AttemptNo, "last_batch_seq": -1}
		if lo == 1 {
			portWorker = i
			identity["last_batch_seq"] = 0
			callAPI(t, h, "POST", "/api/tasks/"+task.ID+"/batches", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "s1", "attempt_no": task.AttemptNo, "batch_seq": 0, "items": []Observation{{Kind: "port", IP: "93.184.216.1", Target: "93.184.216.1", Port: 80, Protocol: "tcp"}}}, 200, nil)
		}
		callAPI(t, h, "POST", "/api/tasks/"+task.ID+"/complete", workers[i].Token, identity, 200, nil)
	}
	var services, web int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE type='service'),count(*) FILTER(WHERE type='http') FROM tasks WHERE run_id=$1`, run.ID).Scan(&services, &web); err != nil {
		t.Fatal(err)
	}
	if services != 1 || web != 0 {
		t.Fatalf("port bypassed service stage: %d/%d", services, web)
	}
	w := workers[portWorker]
	request := 0
	claim := func(types ...string) *Task {
		t.Helper()
		request++
		var out struct {
			Task *Task `json:"task"`
		}
		callAPI(t, h, "POST", "/api/tasks/claim", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "supports_confirmed_stop": true, "supports_http_request_budget": true, "request_id": fmt.Sprintf("next-%d", request), "types": types, "service_profile": "nmap-light-v1", "web_evidence_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile, "web_execution_profile": webevidence.FullProfile, "supports_web_scan_options": true, "fingerprint_bundle": webevidence.FingerprintBundle}, 200, &out)
		return out.Task
	}
	service := claim("service")
	if service == nil {
		t.Fatal("service not claimable")
	}
	var serviceProfile struct {
		Profile                 string `json:"service_profile"`
		TimeoutSeconds          int    `json:"timeout_seconds"`
		ExecutionTimeoutSeconds int    `json:"execution_timeout_seconds"`
	}
	if err := json.Unmarshal(service.Payload, &serviceProfile); err != nil || serviceProfile.Profile != "nmap-light-v1" || serviceProfile.TimeoutSeconds != 60 || serviceProfile.ExecutionTimeoutSeconds != 90 {
		t.Fatalf("Nmap batch requires a 60-second tool budget within a 90-second task: %s (%v)", service.Payload, err)
	}
	callAPI(t, h, "POST", "/api/tasks/"+service.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": service.AttemptNo, "batch_seq": 0, "items": []Observation{{Kind: "service", IP: "93.184.216.1", Target: "93.184.216.1", Port: 80, Service: "http", Outcome: "identified"}}}, 200, nil)
	complete := map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": service.AttemptNo, "last_batch_seq": 0}
	callAPI(t, h, "POST", "/api/tasks/"+service.ID+"/complete", w.Token, complete, 200, nil)
	complete["last_batch_seq"] = -1
	callAPI(t, h, "POST", "/api/tasks/"+service.ID+"/complete", w.Token, complete, http.StatusConflict, nil)
	httpTask := claim("http")
	if httpTask == nil {
		t.Fatal("Web stage not derived")
	}
	var ep struct{ Endpoints []taskEndpoint }
	json.Unmarshal(httpTask.Payload, &ep)
	if len(ep.Endpoints) != 1 {
		t.Fatal("Web unit is not one entry")
	}
	callAPI(t, h, "POST", "/api/tasks/"+httpTask.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": httpTask.AttemptNo, "batch_seq": 0, "items": []Observation{{Kind: "http", IP: "93.184.216.1", Target: "93.184.216.1", Port: 80, URL: "http://93.184.216.1:80/", Error: "fixture timeout", Outcome: "error", Coverage: "partial"}}}, 200, nil)
	callAPI(t, h, "POST", "/api/tasks/"+httpTask.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": httpTask.AttemptNo, "last_batch_seq": 0}, 200, nil)
	callAdminAPI(t, h, "GET", "/api/runs/"+run.ID, adminCookie, nil, 200, &run)
	if run.Status != "completed" || run.TaskDone != run.TaskTotal || run.TaskFailed != 0 {
		t.Fatalf("all-tasks-completed run with target timeout reported %+v", run)
	}
	var targetPage struct {
		Summary struct {
			TargetsWithErrors    int `json:"targets_with_errors"`
			TargetsWithNoResponse int `json:"targets_with_no_response"`
		} `json:"summary"`
	}
	callAdminAPI(t, h, "GET", "/api/runs/"+run.ID+"/results", adminCookie, nil, 200, &targetPage)
	if targetPage.Summary.TargetsWithErrors != 1 || targetPage.Summary.TargetsWithNoResponse != 1 {
		t.Fatalf("target timeout alert counts lost on completed run: %+v", targetPage.Summary)
	}
	// An expired external process is not made safe by an expired lease or cancel.
	var run2 Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": "quota recovery", "targets": []string{"93.184.216.2"}, "modes": []string{"port"}}, 201, &run2)
	old := claim("port")
	if old == nil {
		t.Fatal("port start missing")
	}
	if _, err := s.db.Exec(ctx, `UPDATE tasks SET lease_until=now()-interval '1 minute' WHERE id=$1;`, old.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE target_quotas SET valid_until=now()-interval '1 minute' WHERE task_id=$1 AND state='active'`, old.ID); err != nil {
		t.Fatal(err)
	}
	if retry := claim("port"); retry != nil {
		t.Fatal("lease expiry recycled unknown process quota")
	}
	pending, err := s.PendingStopInstances(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("stop recovery=%v %v", pending, err)
	}
	if err = s.ConfirmWorkerStopped(ctx, pending[0], "different-session", "fixture stopped"); err != nil {
		t.Fatal(err)
	}
	if retry := claim("port"); retry != nil {
		t.Fatal("wrong session released quota")
	}
	if err = s.ConfirmInstanceStopped(ctx, pending[0], "fixture terminal instance evidence"); err != nil {
		t.Fatal(err)
	}
	retry := claim("port")
	if retry == nil || retry.ID != old.ID || retry.AttemptNo != old.AttemptNo+1 {
		t.Fatalf("same range not retried after stop proof: %#v", retry)
	}
	callAPI(t, h, "POST", "/api/tasks/"+old.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "attempt_no": old.AttemptNo, "batch_seq": 0, "items": []Observation{{Kind: "port", IP: "93.184.216.2", Port: 443}}}, http.StatusConflict, nil)
}

// fullHTTPFixture mirrors the normalized primary evidence a real Agent sends
// for the frozen full execution profile. Storage, receipt and library fixtures
// must satisfy that contract instead of bypassing it with legacy evidence.
func fullHTTPFixture(t *testing.T, task Task, o Observation) Observation {
	t.Helper()
	var payload fullHTTPPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil || len(payload.Endpoints) != 1 || payload.Progress == nil {
		t.Fatalf("full HTTP fixture requires one initialized entry: %v %s", err, task.Payload)
	}
	entry := payload.Endpoints[0]
	progress := *payload.Progress
	if o.Coverage == "complete" {
		progress.Complete = true
	}
	inputURL := entry.URL
	if inputURL == "" {
		inputURL = progress.EntryURL
	}
	url := o.URL
	if url == "" {
		url = inputURL
	}
	response := webevidence.Response{URL: url, StatusCode: o.StatusCode, Completeness: "full"}
	if o.IP != "" {
		response.ConnectIP = o.IP
	}
	identity := webevidence.ExecutionIdentity{EntryURL: progress.EntryURL, RulesRef: progress.RulesRef,
		ManifestHash: progress.ManifestHash, SelectionProfileHash: progress.SelectionProfileHash,
		TaskID: task.ID, AttemptNo: task.AttemptNo, EntryID: entry.WorkKey, Segment: max(1, progress.Segment)}
	probe := webevidence.ProbeResult{ID: "fixture-probe", Protocol: webevidence.Protocol, Profile: webevidence.FullProfile,
		ExecutionProfile: webevidence.FullProfile, Identity: identity, InputURL: inputURL, Response: response,
		Attempts: []webevidence.Response{response}, Requests: 1}
	match := webevidence.MatchResult{ID: "fixture-match", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile,
		Identity: identity, Active: &webevidence.ActiveResult{Complete: progress.Complete}}
	evidence, err := json.Marshal(map[string]any{"probe": probe, "fingerprint": match})
	if err != nil {
		t.Fatal(err)
	}
	o.Evidence = string(evidence)
	o.ExecutionProfile = webevidence.FullProfile
	o.WebScanOptions = payload.WebScanOptions
	o.HTTPProgress = &progress
	return o
}

func TestServiceNeedsWebRequiresProtocolEvidence(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name string
		o    Observation
		want bool
	}{
		{"protocol-confirmed ssh", Observation{Service: "ssh", ServiceConfidence: "protocol_confirmed", WebCandidate: &no, Outcome: "identified"}, false},
		{"legacy probed label", Observation{Service: "ms-wbt-server", ServiceConfidence: "nmap_probed", WebCandidate: &no, Outcome: "identified"}, false},
		{"false without protocol evidence", Observation{Service: "ssh", ServiceConfidence: "nmap_table", WebCandidate: &no, Outcome: "identified"}, true},
		{"unknown stays a candidate", Observation{Service: "unknown", ServiceConfidence: "nmap_probed", WebCandidate: &yes, Outcome: "unknown"}, true},
		{"legacy record keeps candidacy", Observation{Service: "ssh", ServiceConfidence: "nmap_probed"}, true},
		{"https stays a candidate", Observation{Service: "https", ServiceConfidence: "protocol_confirmed", WebCandidate: &yes, Outcome: "identified"}, true},
		{"pipeline error is never dispatched", Observation{Service: "ssh", ServiceConfidence: "protocol_confirmed", WebCandidate: &no, Outcome: "identified", Error: "nmap timeout"}, false},
		{"skipped is never dispatched", Observation{Service: "unknown", Outcome: "skipped_by_policy"}, false},
	}
	for _, test := range cases {
		if got := serviceNeedsWeb(test.o); got != test.want {
			t.Fatalf("%s: serviceNeedsWeb=%t want %t", test.name, got, test.want)
		}
	}
}

func TestServiceWebDispatchHonoursAgentProtocolRejection(t *testing.T) {
	rejected := false
	encoded, err := json.Marshal(scanagent.Observation{Kind: "service", Target: "192.0.2.23", IP: "192.0.2.23", Port: 22,
		Service: "ssh", Outcome: "identified", ServiceConfidence: "protocol_confirmed", WebCandidate: &rejected})
	if err != nil {
		t.Fatal(err)
	}
	var decoded Observation
	if err = json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.WebCandidate == nil {
		t.Fatalf("agent explicit false was lost in transit: %s", encoded)
	}
	if serviceNeedsWeb(decoded) {
		t.Fatalf("protocol-confirmed SSH dispatched to the HTTP queue: %s", encoded)
	}
	undecided, err := json.Marshal(scanagent.Observation{Kind: "service", Target: "192.0.2.23", IP: "192.0.2.23", Port: 8080, Service: "unknown", Outcome: "unknown"})
	if err != nil {
		t.Fatal(err)
	}
	decoded = Observation{}
	if err = json.Unmarshal(undecided, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.WebCandidate != nil || !serviceNeedsWeb(decoded) {
		t.Fatalf("undecided endpoint lost candidacy: %s", undecided)
	}
}

func TestServiceWebDispatchFiltersOpenFloodUnknownPorts(t *testing.T) {
	s, _ := newPolicyTestServer(t, "p0_flood_web")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	var run Run
	callAdminAPI(t, s.Handler(), "POST", "/api/runs", adminCookie, map[string]any{"name": "flood web dispatch", "targets": []string{"93.184.216.21", "93.184.216.22"}, "modes": []string{"port", "http"}}, 201, &run)
	var parentID string
	if err := s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1 AND type='port' ORDER BY target_key LIMIT 1`, run.ID).Scan(&parentID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO run_target_policies(run_id,target_key,open_flood,open_port_count,fingerprint_limit) VALUES($1,'93.184.216.21',true,2000,$2)`, run.ID, defaultOpenFloodFingerprintLimit); err != nil {
		t.Fatal(err)
	}
	no, yes := false, true
	cases := []Observation{
		// Open flood: confirmed SSH is never Web work, unknown ports only keep
		// conventional Web entry points, and explicit HTTP evidence is kept.
		{Kind: "service", IP: "93.184.216.21", Port: 22, Service: "ssh", Outcome: "identified", ServiceConfidence: "protocol_confirmed", WebCandidate: &no},
		{Kind: "service", IP: "93.184.216.21", Port: 80, Service: "unknown", Outcome: "unknown", ServiceConfidence: "nmap_probed", WebCandidate: &yes},
		{Kind: "service", IP: "93.184.216.21", Port: 8080, Service: "http", Outcome: "identified", ServiceConfidence: "protocol_confirmed", WebCandidate: &yes},
		{Kind: "service", IP: "93.184.216.21", Port: 8443, Service: "http", ServiceTunnel: "ssl", Outcome: "identified", ServiceConfidence: "protocol_confirmed", WebCandidate: &yes},
		// An unidentified inner protocol behind TLS is still a plausible HTTPS
		// entry point and must survive the bounded flood queue.
		{Kind: "service", IP: "93.184.216.21", Port: 18443, Service: "unknown", ServiceTunnel: "tls", Outcome: "unknown", ServiceConfidence: "nmap_probed", WebCandidate: &yes},
		{Kind: "service", IP: "93.184.216.21", Port: 12345, Service: "unknown", Outcome: "unknown", ServiceConfidence: "nmap_probed", WebCandidate: &yes},
		{Kind: "service", IP: "93.184.216.21", Port: 2375, Service: "unknown", Outcome: "unknown", ServiceConfidence: "nmap_probed", WebCandidate: &yes},
		// A dense host below the flood threshold keeps its unknown findings.
		{Kind: "service", IP: "93.184.216.22", Port: 12345, Service: "unknown", Outcome: "unknown", ServiceConfidence: "nmap_probed", WebCandidate: &yes},
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for i, o := range cases {
		raw, marshalErr := json.Marshal(o)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES($1,$2,$3,1,0,$4,$5)`, newID(), run.ID, parentID, i, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err = deriveServiceWebTasks(ctx, tx, parentID, run.ID, 1, []byte(`{"http_enabled":true}`)); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `SELECT target_key,(payload->'endpoints'->0->>'port')::int,COALESCE(payload->'endpoints'->0->>'url','') FROM tasks WHERE run_id=$1 AND type='http' ORDER BY target_key,(payload->'endpoints'->0->>'port')::int`, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	derived := map[string][]int{}
	derivedURL := map[int]string{}
	for rows.Next() {
		var target, url string
		var port int
		if err = rows.Scan(&target, &port, &url); err != nil {
			t.Fatal(err)
		}
		derived[target] = append(derived[target], port)
		derivedURL[port] = url
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(derived["93.184.216.21"]); got != "[80 8080 8443 18443]" {
		t.Fatalf("open-flood HTTP dispatch = %s", got)
	}
	if got := derivedURL[18443]; got != "https://93.184.216.21:18443/" {
		t.Fatalf("TLS-wrapped unknown was not queued as HTTPS: %q", got)
	}
	if got := fmt.Sprint(derived["93.184.216.22"]); got != "[12345]" {
		t.Fatalf("bounded target lost its unknown endpoint: %s", got)
	}
}

func TestP0ExpiredStartupReservationDoesNotPoisonNewExecution(t *testing.T) {
	s, h := newPolicyTestServer(t, "p0_takeover")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	type worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	var a, b worker
	for i, w := range []*worker{&a, &b} {
		callAPI(t, h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": fmt.Sprintf("takeover-%d", i), "hostname": "local", "session_id": "s1"}, 200, w)
	}
	var run Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": "expired startup", "targets": []string{"93.184.216.9"}, "modes": []string{"port"}}, 201, &run)
	var taskID string
	if err := s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1`, run.ID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until)
        SELECT 'expired-ticket',$1,1,id,instance_id,'s1','93.184.216.9','discovery_pps',5000,'reserved',now()-interval '1 second' FROM workers WHERE id=$2`, taskID, a.ID); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Task *Task `json:"task"`
	}
	callAPI(t, h, "POST", "/api/tasks/claim", b.Token, map[string]any{"worker_id": b.ID, "session_id": "s1", "supports_confirmed_stop": true, "supports_http_request_budget": true, "request_id": "takeover", "types": []string{"port"}, "supports_port_ranges": true}, 200, &out)
	if out.Task == nil || out.Task.ID != taskID || out.Task.AttemptNo != 1 {
		t.Fatalf("B did not take over attempt 1: %+v", out.Task)
	}
	var oldUntil time.Time
	var oldState, oldEvidence string
	if err := s.db.QueryRow(ctx, `SELECT valid_until,state,stop_evidence FROM target_quotas WHERE epoch='expired-ticket'`).Scan(&oldUntil, &oldState, &oldEvidence); err != nil || oldState != "released" {
		t.Fatalf("expired reservation not released: %s %v", oldState, err)
	}
	// A previous session of B is also historical, even with the same worker ID.
	if _, err := s.db.Exec(ctx, `INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until,stop_evidence)
        SELECT 'old-session',$1,1,id,instance_id,'s0','93.184.216.9','discovery_pps',5000,'released',$3,'old session stopped' FROM workers WHERE id=$2`, taskID, b.ID, oldUntil); err != nil {
		t.Fatal(err)
	}
	identity := map[string]any{"worker_id": b.ID, "session_id": "s1", "attempt_no": 1}
	var renewed struct {
		Action string `json:"action"`
	}
	callAPI(t, h, "POST", "/api/tasks/"+taskID+"/renew", b.Token, identity, 200, &renewed)
	if renewed.Action != "continue" {
		t.Fatalf("historical reservation stopped B: %s", renewed.Action)
	}
	// Stop evidence for the old session must not release the replacement.
	if err := s.ConfirmWorkerStopped(ctx, "takeover-0", "s1", "old worker stopped"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmWorkerStopped(ctx, "takeover-1", "s0", "old B session stopped"); err != nil {
		t.Fatal(err)
	}
	var active int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM target_quotas WHERE task_id=$1 AND worker_id=$2 AND session_id='s1' AND state='active'`, taskID, b.ID).Scan(&active); err != nil || active != 1 {
		t.Fatalf("old stop confirmation affected B: %d %v", active, err)
	}
	for _, state := range []string{"suspect", "released"} {
		if _, err := s.db.Exec(ctx, `UPDATE target_quotas SET state=$3 WHERE task_id=$1 AND worker_id=$2 AND session_id='s1'`, taskID, b.ID, state); err != nil {
			t.Fatal(err)
		}
		callAPI(t, h, "POST", "/api/tasks/"+taskID+"/renew", b.Token, identity, 200, &renewed)
		if renewed.Action != "stop" {
			t.Fatalf("current %s quota was renewed", state)
		}
	}
	if _, err := s.db.Exec(ctx, `UPDATE target_quotas SET state='active' WHERE task_id=$1 AND worker_id=$2 AND session_id='s1'`, taskID, b.ID); err != nil {
		t.Fatal(err)
	}
	identity["stopped"], identity["reason"] = true, "replacement exited"
	callAPI(t, h, "POST", "/api/tasks/"+taskID+"/release", b.Token, identity, 200, nil)
	var unchanged bool
	if err := s.db.QueryRow(ctx, `SELECT valid_until=$1 AND state=$2 AND stop_evidence=$3 FROM target_quotas WHERE epoch='expired-ticket'`, oldUntil, oldState, oldEvidence).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("B renewed or overwrote old reservation evidence: %v %v", unchanged, err)
	}
	if err := s.db.QueryRow(ctx, `SELECT valid_until=$1 AND state='released' AND stop_evidence='old session stopped' FROM target_quotas WHERE epoch='old-session'`, oldUntil).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("current session renewed or overwrote old session evidence: %v %v", unchanged, err)
	}
}

func TestP0IndependentWebEntriesShareTargetSlots(t *testing.T) {
	s, h := newPolicyTestServer(t, "p0_web_slots")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	var w struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	callAPI(t, h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "web-slots", "hostname": "local", "session_id": "s1"}, 200, &w)
	create := func(path string) Run {
		t.Helper()
		var run Run
		callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": path, "targets": []string{"http://example.com/" + path}, "modes": []string{"http"}}, 201, &run)
		return run
	}
	request := 0
	claim := func(stage string) *Task {
		t.Helper()
		request++
		var out struct {
			Task *Task `json:"task"`
		}
		callAPI(t, h, "POST", "/api/tasks/claim", w.Token, map[string]any{"worker_id": w.ID, "session_id": "s1", "supports_confirmed_stop": true, "supports_http_request_budget": true, "request_id": fmt.Sprintf("web-%d", request), "types": []string{stage}, "service_profile": "nmap-light-v1", "web_evidence_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile, "web_execution_profile": webevidence.FullProfile, "supports_web_scan_options": true, "fingerprint_bundle": webevidence.FingerprintBundle}, 200, &out)
		return out.Task
	}
	slow := create("slow")
	if task := claim("http"); task == nil || task.RunID != slow.ID {
		t.Fatalf("slow entry not claimed: %+v", task)
	}
	create("slow")
	if task := claim("http"); task != nil {
		t.Fatalf("duplicate entry claimed concurrently: %+v", task)
	}
	// Independent entries of one host share the bounded per-target Web quota.
	// A hard lock of two left most of a ten-node pool idle behind dense targets.
	limit := webTargetQuota()
	if limit != 4 {
		t.Fatalf("unexpected default Web target quota %d", limit)
	}
	for i := 1; i < limit; i++ {
		run := create(fmt.Sprintf("entry-%d", i))
		if task := claim("http"); task == nil || task.RunID != run.ID {
			t.Fatalf("Web target slot %d/%d not used: %+v", i+1, limit, task)
		}
	}
	create("overflow")
	if task := claim("http"); task != nil {
		t.Fatalf("exceeded %d per-target Web slots: %+v", limit, task)
	}
	for _, stage := range []string{"service", "poc"} {
		payload, _ := json.Marshal(map[string]any{"endpoints": []map[string]any{{"host": "example.com", "port": 80}}})
		if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,target_key,derived_key) VALUES($1,$2,$3,$4,'example.com',$3)`, newID(), slow.ID, stage, payload); err != nil {
			t.Fatal(err)
		}
		if task := claim(stage); task != nil {
			t.Fatalf("Web concurrency bypassed %s target exclusion: %+v", stage, task)
		}
	}
}

func TestP0ServiceWebDispatchPreservesSchemeEvidence(t *testing.T) {
	s, h := newPolicyTestServer(t, "p0_web_scheme")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	var run Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": "scheme evidence", "targets": []string{"93.184.216.19"}, "modes": []string{"port", "http"}}, 201, &run)
	var parentID string
	if err := s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1`, run.ID).Scan(&parentID); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	cases := []struct {
		service, tunnel string
		port            int
		url             string
	}{
		{"http", "ssl", 18081, "https://93.184.216.19:18081/"},
		{"http", "tls", 18082, "https://93.184.216.19:18082/"},
		{"https", "", 18083, "https://93.184.216.19:18083/"},
		{"ssl/http", "", 18084, "https://93.184.216.19:18084/"},
		{"http", "", 443, "http://93.184.216.19:443/"},
		{"unknown", "", 18085, ""},
	}
	for i, test := range cases {
		o := Observation{Kind: "service", IP: "93.184.216.19", Port: test.port, Service: test.service, ServiceTunnel: test.tunnel, Outcome: "identified"}
		raw, _ := json.Marshal(o)
		if _, err := tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES($1,$2,$3,1,0,$4,$5)`, newID(), run.ID, parentID, i, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := deriveServiceWebTasks(ctx, tx, parentID, run.ID, 1, []byte(`{"http_enabled":true}`)); err != nil {
		t.Fatal(err)
	}
	for _, test := range cases {
		var payload []byte
		if err := tx.QueryRow(ctx, `SELECT payload FROM tasks WHERE run_id=$1 AND type='http' AND (payload->'endpoints'->0->>'port')::int=$2`, run.ID, test.port).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		var p struct{ Endpoints []taskEndpoint }
		if json.Unmarshal(payload, &p) != nil || len(p.Endpoints) != 1 || p.Endpoints[0].URL != test.url || p.Endpoints[0].Port != test.port {
			t.Fatalf("service=%s tunnel=%s: wrong dispatch %s", test.service, test.tunnel, payload)
		}
	}
}

func TestFastNoMissOpenFloodAndServiceWebBlackholeFiltering(t *testing.T) {
	s, h := newPolicyTestServer(t, "fast_nomiss_flood_web")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	var run Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{
		"name":               "fast-nomiss flood guard",
		"targets":            []string{"93.184.216.85", "93.184.216.75"},
		"modes":              []string{"port", "http"},
		"scan_speed_profile": "fast-nomiss",
	}, 201, &run)

	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)

	// Simulate an open_flood host with 2,727 open ports including common Web ports.
	floodPorts := make([]int, 0, 2727)
	seenPort := map[int]bool{}
	for _, p := range []int{80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9001, 9090, 9443, 7001, 8090} {
		floodPorts = append(floodPorts, p)
		seenPort[p] = true
	}
	for p := 20000; len(floodPorts) < 2727; p++ {
		if !seenPort[p] {
			floodPorts = append(floodPorts, p)
		}
	}
	selected, err := fingerprintPorts(ctx, tx, run.ID, "93.184.216.85", floodPorts, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != defaultOpenFloodFingerprintLimit {
		t.Fatalf("expected open_flood under fast-nomiss capped at %d, got %d", defaultOpenFloodFingerprintLimit, len(selected))
	}
	chosen := map[int]bool{}
	for _, p := range selected {
		chosen[p] = true
	}
	for _, webPort := range []int{80, 443, 8080, 8443, 7001, 8090, 9001, 9090} {
		if !chosen[webPort] {
			t.Fatalf("common web port %d missing from flood selection", webPort)
		}
	}

	var parentID string
	if err := tx.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id=$1 AND type='port' ORDER BY id LIMIT 1`, run.ID).Scan(&parentID); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	serviceObs := []Observation{
		// Non-common high ports with pure network blackhole errors -> must NOT derive HTTP.
		{Kind: "service", IP: "93.184.216.75", Port: 23456, Service: "unknown", Outcome: "unknown", WebCandidate: &no, Error: `Head "http://93.184.216.75:23456/": context deadline exceeded`},
		{Kind: "service", IP: "93.184.216.75", Port: 23457, Service: "unknown", Outcome: "unknown", WebCandidate: &yes, Error: "Agent fetch: fetch_response_error"},
		// Common Web ports with network timeout -> MUST derive HTTP.
		{Kind: "service", IP: "93.184.216.75", Port: 80, Service: "unknown", Outcome: "unknown", WebCandidate: &yes, Error: "context deadline exceeded"},
		{Kind: "service", IP: "93.184.216.75", Port: 7001, Service: "unknown", Outcome: "unknown", WebCandidate: &yes, Error: "EOF"},
		{Kind: "service", IP: "93.184.216.75", Port: 8090, Service: "unknown", Outcome: "unknown", WebCandidate: &yes, Error: "connection refused"},
		// High non-standard port that returned real HTTP/TLS bytes -> MUST derive HTTP.
		{Kind: "service", IP: "93.184.216.75", Port: 9680, Service: "http", StatusCode: 403, Banner: "HTTP/1.1 403 Forbidden\r\n\r\n", Outcome: "identified", ServiceConfidence: "protocol_confirmed", WebCandidate: &yes},
		{Kind: "service", IP: "93.184.216.75", Port: 18443, Service: "unknown", ServiceTunnel: "tls", Outcome: "unknown", WebCandidate: &yes, Error: "Agent fetch: fetch_response_error"},
		// High port that hit internal ownership/admission error -> MUST derive HTTP.
		{Kind: "service", IP: "93.184.216.75", Port: 23458, Service: "unknown", Outcome: "unknown", WebCandidate: &yes, Error: "http-ownership: context deadline exceeded"},
	}
	for i, o := range serviceObs {
		raw, _ := json.Marshal(o)
		if _, err := tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES($1,$2,$3,1,0,$4,$5)`, newID(), run.ID, parentID, i, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := deriveServiceWebTasks(ctx, tx, parentID, run.ID, 1, []byte(`{"http_enabled":true}`)); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `SELECT (payload->'endpoints'->0->>'port')::int FROM tasks WHERE run_id=$1 AND target_key='93.184.216.75' AND type='http' ORDER BY 1`, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var derivedPorts []int
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		derivedPorts = append(derivedPorts, p)
	}
	if got := fmt.Sprint(derivedPorts); got != "[80 7001 8090 9680 18443 23458]" {
		t.Fatalf("derived HTTP ports = %s, want [80 7001 8090 9680 18443 23458]", got)
	}
}
