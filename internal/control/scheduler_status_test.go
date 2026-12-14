package control

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// Operator-visible status and real dispatch must run the same service tuning.
// A legacy target of 45s reported 16 endpoints while dispatch already
// downshifted to a much smaller batch, which is exactly the disagreement this
// test locks down.
func TestSchedulerStatusServiceBatchMatchesDispatch(t *testing.T) {
	cases := []struct {
		name       string
		items      int
		seconds    int
		wantSize   int
		wantReason string
	}{
		// A slow historical large batch cannot enlarge the new-target default.
		{"slow batch stays conservative", serviceBatchMaximum, 45, serviceMicroBatchSize, "fixed_microbatch"},
		{"normal batch keeps cold size", serviceBatchColdSize, 30, serviceBatchColdSize, "fixed_microbatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, h := newPolicyTestServer(t, "scheduler_service_batch")
			ctx := context.Background()
			if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status) VALUES('scheduler-run','fixture','[]','{port}','running')`); err != nil {
				t.Fatal(err)
			}
			endpoints := make([]map[string]any, tc.items)
			for i := range endpoints {
				endpoints[i] = map[string]any{"ip": "192.0.2.80", "port": 1000 + i}
			}
			payload, err := json.Marshal(map[string]any{"endpoints": endpoints, "service_profile": "nmap-light-v1", "timeout_seconds": 60, "execution_timeout_seconds": 90})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,first_started_at,completed_at,coverage,error,derived_key)
 VALUES('scheduler-service','scheduler-run','service',$1,'completed',1,date_trunc('second',now())-($2::int*interval '1 second'),date_trunc('second',now()),'complete','','scheduler-service')`, payload, tc.seconds); err != nil {
				t.Fatal(err)
			}
			tx, err := s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			dispatch, err := loadAdaptiveBatch(ctx, tx, "service", serviceBatchMaximum, serviceBatchTargetSeconds)
			_ = tx.Rollback(ctx)
			if err != nil {
				t.Fatal(err)
			}
			adminCall := earlyEvidenceAdminCaller(t, s, h)
			var status struct {
				ServiceBatch BatchTuning `json:"service_batch"`
			}
			adminCall(http.MethodGet, "/api/scheduler/status", nil, http.StatusOK, &status)
			if status.ServiceBatch != dispatch {
				t.Fatalf("status batch %+v disagrees with dispatch %+v", status.ServiceBatch, dispatch)
			}
			if dispatch.Size != tc.wantSize || dispatch.Reason != tc.wantReason || dispatch.Samples != 0 {
				t.Fatalf("dispatch tuning = %+v", dispatch)
			}
		})
	}
}
