package control

import (
	"context"
	"testing"
)

func TestStreamingNonstandardPortsReserveLatePriorityOnFlood(t *testing.T) {
	s, h := newPolicyTestServer(t, "port_stream")
	s.allowLocal = true
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	call := earlyEvidenceCaller(t, h)
	adminCall := earlyEvidenceAdminCaller(t, s, h)
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "stream-fixture", "hostname": "fixture", "session_id": "session"}, 200, &worker)
	var run Run
	adminCall("POST", "/api/runs", map[string]any{"name": "stream fixture", "targets": []string{"127.0.0.2"}, "modes": []string{"port"}}, 201, &run)
	var claim struct {
		Task *Task `json:"task"`
	}
	call("POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "request_id": "stream", "types": []string{"port"}, "supports_confirmed_stop": true, "supports_port_ranges": true}, 200, &claim)
	if claim.Task == nil {
		t.Fatal("no port assignment")
	}
	submit := func(seq int, ports []int) {
		items := make([]Observation, len(ports))
		for i, port := range ports {
			items[i] = Observation{Kind: "port", IP: "127.0.0.2", Port: port, Protocol: "tcp"}
		}
		call("POST", "/api/tasks/"+claim.Task.ID+"/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "attempt_no": claim.Task.AttemptNo, "batch_seq": seq, "items": items}, 200, nil)
	}
	var tail []int
	for i := 20000; i < 20032; i++ {
		tail = append(tail, i)
	}
	submit(0, tail)
	var early int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM port_service_work WHERE run_id=$1`, run.ID).Scan(&early); err != nil || early != defaultOpenFloodFingerprintLimit-len(fingerprintPriorityPorts) {
		t.Fatal("nonstandard ports did not stream within reserved budget", early, err)
	}
	late := append([]int(nil), fingerprintPriorityPorts...)
	for i := 30000; i < 31030; i++ {
		late = append(late, i)
	}
	submit(1, late)
	var evidence, work, priority int
	var flood bool
	var state string
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM port_positive_receipts WHERE run_id=$1),(SELECT count(*) FROM port_service_work WHERE run_id=$1),(SELECT count(*) FROM port_service_work WHERE run_id=$1 AND port=ANY($2)),open_flood,(SELECT state FROM tasks WHERE id=$3) FROM run_target_policies WHERE run_id=$1`, run.ID, fingerprintPriorityPorts, claim.Task.ID).Scan(&evidence, &work, &priority, &flood, &state); err != nil {
		t.Fatal(err)
	}
	if evidence != len(tail)+len(late) || work != defaultOpenFloodFingerprintLimit || priority != len(fingerprintPriorityPorts) || !flood || state != "leased" {
		t.Fatal("stream evidence/flood/late recall", evidence, work, priority, flood, state)
	}
	t.Logf("discovery_still_leased=true early_nonstandard=%d positive_evidence=%d fingerprint_work=%d late_priority_recall=%d/%d", early, evidence, work, priority, len(fingerprintPriorityPorts))
}
