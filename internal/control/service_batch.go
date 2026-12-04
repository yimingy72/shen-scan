package control

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// The caller holds both the run and task locks. Resize only never-claimed work:
// one head and one tail keep the number of writes per claim bounded, even for a
// historical large payload. Later claims can resize the tail in the same way.
// Work keys, positive receipts, source trace fields and selection budgets do not
// change. No leased/retried payload or accepted service evidence is rewritten.
func resizeUnclaimedServiceBatch(ctx context.Context, tx pgx.Tx, taskID, runID, target string, payload json.RawMessage) (json.RawMessage, error) {
	var p struct {
		Profile   string            `json:"service_profile"`
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}
	if p.Profile != "nmap-light-v1" || len(p.Endpoints) <= 1 {
		return payload, nil
	}
	tuning, err := loadAdaptiveBatch(ctx, tx, "service", serviceBatchMaximum, serviceBatchTargetSeconds, target)
	if err != nil || len(p.Endpoints) <= tuning.Size {
		return payload, err
	}
	var mutable bool
	err = tx.QueryRow(ctx, `SELECT state='queued' AND attempt_no=0 AND first_started_at IS NULL
 AND worker_id IS NULL AND session_id IS NULL AND lease_until IS NULL AND reserved_until IS NULL
 AND accepted_attempt_no IS NULL AND completion_id IS NULL AND last_batch_seq=-1
 AND NOT EXISTS(SELECT 1 FROM task_batches WHERE task_id=t.id)
 AND NOT EXISTS(SELECT 1 FROM assets WHERE task_id=t.id)
 AND NOT EXISTS(SELECT 1 FROM task_item_completions WHERE task_id=t.id)
 FROM tasks t WHERE id=$1`, taskID).Scan(&mutable)
	if err != nil || !mutable {
		return payload, err
	}
	head, err := json.Marshal(p.Endpoints[:tuning.Size])
	if err != nil {
		return nil, err
	}
	tail, err := json.Marshal(p.Endpoints[tuning.Size:])
	if err != nil {
		return nil, err
	}
	tailID := newID()
	var tailPayload []byte
	err = tx.QueryRow(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key,created_at)
 SELECT $2,run_id,type,jsonb_set(payload,'{endpoints}',$3::jsonb),$4,target_key,created_at
 FROM tasks WHERE id=$1 RETURNING payload`, taskID, tailID, tail, "service-split:"+tailID).Scan(&tailPayload)
	if err != nil {
		return nil, err
	}
	if err = insertTaskTargets(ctx, tx, tailID, tailPayload); err != nil {
		return nil, err
	}
	// Rebind existing logical work instead of inserting a second selection or
	// receipt. Direct service tasks need not have a port_service_work row.
	_, err = tx.Exec(ctx, `UPDATE port_service_work w SET task_id=$2
 FROM jsonb_array_elements($3::jsonb) e
 WHERE w.task_id=$1 AND w.run_id=$4 AND w.target_key=e->>'ip'
 AND w.port=(e->>'port')::int AND w.profile=$5`, taskID, tailID, tail, runID, p.Profile)
	if err != nil {
		return nil, fmt.Errorf("rebind service tail: %w", err)
	}
	err = tx.QueryRow(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{endpoints}',$2::jsonb),updated_at=now()
 WHERE id=$1 RETURNING payload`, taskID, head).Scan(&payload)
	return payload, err
}
