package control

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"testing"
)

func TestAdaptiveBatchCosts(t *testing.T) {
	if got := tuneBatch(nil, 32, 45); got.Size != 32 || got.Reason != "cold" {
		t.Fatal(got)
	}
	slow := []batchCostSample{{32, 90, false}, {32, 90, true}, {32, 1, false}}
	got := tuneBatch(slow, 32, 45)
	before := tuneBatch(slow[:2], 32, 45)
	if got.Size >= 32 || got.Size > before.Size || got.Reason != "degraded" {
		t.Fatal(got, before)
	}
	for _, seconds := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		if got := tuneBatch([]batchCostSample{{8, seconds, false}}, 32, 45); got.Samples != 0 || got.Size != 32 {
			t.Fatal(got)
		}
	}
	many := make([]batchCostSample, 32)
	for i := range many {
		many[i] = batchCostSample{1, 180, true}
	}
	if got := tuneBatch(many, 32, 45); got.Size != 1 {
		t.Fatal(got)
	}
}

func TestAdaptiveServiceBatchBounds(t *testing.T) {
	cold := tuneServiceBatch(nil, serviceBatchMaximum, serviceBatchTargetSeconds)
	if cold.Size != serviceBatchColdSize || cold.Reason != "cold" {
		t.Fatalf("cold service batch = %+v", cold)
	}
	if capped := tuneServiceBatch(nil, 32, serviceBatchTargetSeconds); capped.Size != serviceBatchColdSize {
		t.Fatalf("service batch ignored the hard cap: %+v", capped)
	}
	// A batch that consumes 45 of the 60 Nmap seconds is already unsafe.
	degraded := tuneServiceBatch([]batchCostSample{{serviceBatchMaximum, 45, false}}, serviceBatchMaximum, serviceBatchTargetSeconds)
	if degraded.Reason != "degraded" || degraded.Size >= serviceBatchMaximum {
		t.Fatalf("slow service batch was not tightened: %+v", degraded)
	}
	failed := tuneServiceBatch([]batchCostSample{{serviceBatchMaximum, 1, true}}, serviceBatchMaximum, serviceBatchTargetSeconds)
	if failed.Reason != "degraded" || failed.Size >= serviceBatchMaximum {
		t.Fatalf("failed service batch was not tightened: %+v", failed)
	}
	samples := make([]batchCostSample, 8)
	for i := range samples {
		samples[i] = batchCostSample{serviceBatchColdSize, 1.2, false}
	}
	grown := tuneServiceBatch(samples, serviceBatchMaximum, serviceBatchTargetSeconds)
	if grown.Reason != "observed" || grown.Size < serviceBatchColdSize || grown.Size > serviceBatchMaximum {
		t.Fatalf("healthy service history left bounds: %+v", grown)
	}
	// No caller may widen the service target: the old 45s value would put the
	// unhealthy threshold at 67.5s, past the 60s Nmap host timeout.
	for _, target := range []float64{45, 90, 0, -1, math.NaN(), math.Inf(1)} {
		tuning := tuneServiceBatch([]batchCostSample{{serviceBatchMaximum, 45, false}}, serviceBatchMaximum, target)
		if tuning.Reason != "degraded" || tuning.Size != degraded.Size {
			t.Fatalf("target %v escaped the service clamp: %+v", target, tuning)
		}
	}
	// Cold starts with one four-port wave. Sparse healthy samples cannot enlarge it.
	one := tuneServiceBatch([]batchCostSample{{serviceBatchColdSize, 30, false}}, serviceBatchMaximum, serviceBatchTargetSeconds)
	if one.Reason != "observed" || one.Size != serviceBatchColdSize {
		t.Fatalf("first healthy sample jumped off the cold size: %+v", one)
	}
	two := tuneServiceBatch([]batchCostSample{{serviceBatchColdSize, 30, false}, {serviceBatchColdSize, 30, false}}, serviceBatchMaximum, serviceBatchTargetSeconds)
	if two.Reason != "observed" || two.Size != serviceBatchColdSize {
		t.Fatalf("sparse healthy history changed the cold size: %+v", two)
	}
}

func TestAdaptiveServiceParallelWaves(t *testing.T) {
	// Production medians, redacted: successful small batches spend approximately
	// one receive/probe wave, while five silent ports need two. Per-port division
	// incorrectly learns three ports per batch and wastes the fourth existing slot.
	for _, tc := range []struct {
		name    string
		samples []batchCostSample
		want    int
	}{
		{"small_silent", []batchCostSample{{2, 27.519, false}, {3, 26.865, false}, {4, 27.155, false}}, 4},
		{"two_waves", []batchCostSample{{5, 53.364, false}, {4, 26.975, false}, {5, 53.031, false}}, 4},
		{"mixed_fast_slow", []batchCostSample{{4, 27, false}, {3, 27, false}, {4, 27, false}}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tuneServiceBatch(tc.samples, serviceBatchMaximum, serviceBatchTargetSeconds)
			if got.Size != tc.want {
				t.Fatalf("one measured wave should fill existing slots: %+v", got)
			}
		})
	}
	bad := make([]batchCostSample, 8)
	for i := range bad {
		bad[i] = batchCostSample{4, 60, true}
	}
	if got := tuneServiceBatch(bad, serviceBatchMaximum, serviceBatchTargetSeconds); got.Size != 1 || got.Reason != "degraded" {
		t.Fatal("timeout history cannot enlarge work", got)
	}
}

func TestAdaptiveWeightedPortCosts(t *testing.T) {
	samples := []portCostSample{}
	for _, work := range []float64{8192, 16384, 32768, 65535} {
		samples = append(samples, portCostSample{work, 20 + work/1000})
	}
	model, ok := fitPortCost(samples, 5000)
	if !ok || math.Abs(model.Rate-1000) > .01 || math.Abs(model.Overhead-20) > .01 {
		t.Fatal(model, ok)
	}
	if _, ok = fitPortCost([]portCostSample{{65535, 80}, {65535, 81}, {65535, 79}, {65535, 80}}, 5000); ok {
		t.Fatal("identical workloads cannot separate startup and rate")
	}
	fast := portStartCandidate{worker: "fast", model: portCostModel{Rate: 1000, Overhead: 15}}
	slow := portStartCandidate{worker: "slow", model: portCostModel{Rate: 300, Overhead: 15}}
	slices := planPortStart(65535, []portStartCandidate{slow, fast}, 5000, 10000, 1)
	if len(slices) != 2 {
		t.Fatal(slices)
	}
	if slices[0].candidate.worker != "fast" || slices[0].last < 49000 || slices[0].last > 52000 {
		t.Fatal(slices)
	}
	next := 1
	for _, slice := range slices {
		if slice.first != next || slice.last < slice.first {
			t.Fatal(slices)
		}
		next = slice.last + 1
	}
	if next != 65536 {
		t.Fatal("coverage gap")
	}
	if got := planPortStart(65535, []portStartCandidate{fast, slow}, 5000, 5000, 1); len(got) != 1 {
		t.Fatal("invented PPS quota", got)
	}
	slow.model.Overhead = 100
	if got := planPortStart(65535, []portStartCandidate{fast, slow}, 5000, 10000, 1); len(got) != 1 {
		t.Fatal("ignored slow startup/wait", got)
	}
	if got := planPortStart(65535, []portStartCandidate{{model: portCostModel{Rate: math.NaN(), Overhead: 15}}}, 5000, 10000, 1); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestAdaptiveHeterogeneousStartupManifest(t *testing.T) {
	t.Setenv("SCAN_PORT_WAIT_SECONDS", "15")
	t.Setenv("SCAN_PORT_RATE_PPS", "5000")
	t.Setenv("SCAN_TARGET_DISCOVERY_PPS", "10000")
	t.Setenv("SCAN_CALIBRATED_PORT_PROFILE", "")
	s, h := newPolicyTestServer(t, "adaptive_heterogeneous")
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	type worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	workers := make([]worker, 2)
	calibrationRun := newID()
	if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status) VALUES($1,'synthetic calibration fixture','[]','{port}','completed')`, calibrationRun); err != nil {
		t.Fatal(err)
	}
	for i := range workers {
		callAPI(t, h, "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": fmt.Sprintf("weighted-fixture-%d", i), "hostname": "fixture", "agent_version": "p1-fixture", "session_id": "session", "spec": map[string]any{"port_profile": fmt.Sprintf("fixture-profile-%d", i)}}, 200, &workers[i])
		rate := 1000.0
		if i == 1 {
			rate = 300
		}
		for n, work := range []int{4096, 8192, 16384, 32768} {
			payload, _ := json.Marshal(map[string]any{"targets": []string{"93.184.216.44"}, "ports": fmt.Sprintf("1-%d", work), "rate_pps": 5000, "wait_seconds": 15})
			id := newID()
			_, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,accepted_attempt_no,worker_id,session_id,derived_key,coverage,first_started_at,completed_at)
    VALUES($1,$2,'port',$3,'completed',1,1,$4,'session',$5,'complete',now()-$6::float8*interval '1 second',now())`, id, calibrationRun, payload, workers[i].ID, fmt.Sprintf("calibration-%d-%d", i, n), 15+float64(work)/rate)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var run Run
	callAPI(t, h, "POST", "/api/runs", "admin-policy", map[string]any{"name": "weighted live reservations fixture", "targets": []string{"93.184.216.45"}, "modes": []string{"port"}}, 201, &run)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([]string, 2)
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rr := recordAPI(h, "POST", "/api/tasks/claim", workers[i].Token, map[string]any{"worker_id": workers[i].ID, "session_id": "session", "request_id": "weighted-start", "types": []string{"port"}, "supports_confirmed_stop": true, "supports_port_ranges": true, "port_start_reserved": true})
			codes[i] = rr.Code
			bodies[i] = rr.Body.String()
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Fatal(code, bodies[i])
		}
	}
	rows, err := s.db.Query(ctx, `SELECT m.port_start,m.port_end,t.worker_id FROM port_range_manifest m JOIN tasks t ON t.id=m.task_id WHERE m.run_id=$1 ORDER BY m.port_start`, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	next, count := 1, 0
	for rows.Next() {
		var first, last int
		var workerID string
		if err = rows.Scan(&first, &last, &workerID); err != nil {
			t.Fatal(err)
		}
		if first != next {
			t.Fatal("gap", first, next)
		}
		if count == 0 && (workerID != workers[0].ID || last < 49000 || last > 52000) {
			t.Fatal("not proportional", workerID, last)
		}
		next = last + 1
		count++
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 2 || next != 65536 {
		t.Fatal("manifest", count, next, bodies)
	}
	var pps int
	if err = s.db.QueryRow(ctx, `SELECT COALESCE(sum(amount),0) FROM target_quotas WHERE scope='93.184.216.45' AND state<>'released'`).Scan(&pps); err != nil || pps != 10000 {
		t.Fatal("PPS quota", pps, err)
	}
}
