package control

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"scanplatform/internal/rulelib"
)

func TestPostgresClusteredProfileClaimsAndAttemptFence(t *testing.T) {
	server, handler := newPolicyTestServer(t, "cluster_fence")
	ctx := context.Background()
	var rules []rulelib.Rule
	for i := 0; i < 32; i++ {
		rules = append(rules, controlBatchRule(t, fmt.Sprintf("cluster-fence-%02d", i)))
	}
	payload, _ := json.Marshal(pocBatchPayload{Endpoint: taskEndpoint{IP: "192.0.2.1", URL: "http://192.0.2.1:8080/"}, Rules: rules, Profile: rulelib.NucleiClusteredBatchProfile})
	for _, q := range []string{
		`UPDATE worker_pool SET enabled=true`,
		`INSERT INTO runs(id,name,targets,modes,status,poc_enabled) VALUES('cluster-run','cluster','["192.0.2.1"]','{http}','pending',true)`,
	} {
		if _, err := server.db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := server.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES('cluster-task','cluster-run','poc',$1,'cluster-task','192.0.2.1')`, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := server.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES('cluster-task','192.0.2.1')`); err != nil {
		t.Fatal(err)
	}
	var worker struct {
		WorkerID    string `json:"worker_id"`
		WorkerToken string `json:"worker_token"`
	}
	callAPI(t, handler, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "cluster-worker", "hostname": "fixture", "agent_version": "test", "session_id": "cluster-session"}, 200, &worker)
	claim := map[string]any{"worker_id": worker.WorkerID, "session_id": "cluster-session", "request_id": "old-profile", "types": []string{"poc"}, "supports_confirmed_stop": true, "supports_http_request_budget": true, "supports_nuclei_http_original": true, "supports_nuclei_http_batch": true}
	var claimed struct {
		Task *Task `json:"task"`
	}
	callAPI(t, handler, "POST", "/api/tasks/claim", worker.WorkerToken, claim, 200, &claimed)
	if claimed.Task != nil {
		t.Fatal("old batch capability claimed the clustered profile")
	}
	claim["nuclei_cluster_profile"], claim["request_id"] = rulelib.NucleiClusteredBatchProfile, "new-profile"
	callAPI(t, handler, "POST", "/api/tasks/claim", worker.WorkerToken, claim, 200, &claimed)
	if claimed.Task == nil {
		t.Fatal("verified clustered agent did not claim the batch")
	}
	rule := rules[0]
	obs := Observation{Kind: "poc", Target: "192.0.2.1", IP: "192.0.2.1", Port: 8080, Protocol: "http", URL: "http://192.0.2.1:8080/health", RuleID: rule.ID, RuleName: rule.Name, RuleRevision: rule.Revision, Engine: rule.Engine, Severity: rule.Severity, TemplateID: rule.Nuclei.TemplateID, ContentSHA256: rule.Nuclei.ContentSHA256, ExecutionProfile: rule.Nuclei.ExecutionProfile, EngineVersion: "3.11.1", EvidenceProfile: "nuclei-3.11.1-single-http-response-v1", FindingStatus: "matched", RequestRaw: "GET /health HTTP/1.1\r\nHost: 192.0.2.1:8080\r\n\r\n", ResponseRaw: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}
	batch := map[string]any{"worker_id": worker.WorkerID, "session_id": "cluster-session", "attempt_no": claimed.Task.AttemptNo + 1, "batch_seq": 1, "items": []Observation{obs}}
	callAPI(t, handler, "POST", "/api/tasks/cluster-task/batches", worker.WorkerToken, batch, 409, nil)
	var count int
	if err := server.db.QueryRow(ctx, `SELECT count(*) FROM poc_template_receipts WHERE task_id='cluster-task'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale attempt polluted receipts: count=%d err=%v", count, err)
	}
	batch["attempt_no"] = claimed.Task.AttemptNo
	callAPI(t, handler, "POST", "/api/tasks/cluster-task/batches", worker.WorkerToken, batch, 200, nil)
	if err := server.db.QueryRow(ctx, `SELECT count(*) FROM poc_template_receipts WHERE task_id='cluster-task'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("current template did not retain its own receipt: count=%d err=%v", count, err)
	}
}
