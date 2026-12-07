package control

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

func workerPortCapacity(spec []byte, concurrentConnect bool) int {
	var p struct {
		Executor string `json:"port_executor"`
		Capacity struct {
			Port int `json:"port"`
		} `json:"stage_capacity"`
	}
	if !concurrentConnect || json.Unmarshal(spec, &p) != nil || p.Executor != "connect" {
		return 1
	}
	return max(1, min(8, p.Capacity.Port))
}

func workerBrowserCapacity(spec []byte) int {
	var p struct {
		Capacity struct {
			Browser int `json:"browser"`
		} `json:"stage_capacity"`
	}
	if json.Unmarshal(spec, &p) != nil {
		return 1
	}
	return max(1, min(3, p.Capacity.Browser))
}

// The caller holds the worker claim advisory lock. Negotiated empty polls must
// not even attempt an INSERT; a successful assignment writes its receipt in
// the same transaction as the task lease. Legacy empty receipts remain sticky.
func prepareClaimReceipt(ctx context.Context, tx pgx.Tx, worker, session, request string, transient bool) (bool, error) {
	if transient {
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM claim_requests WHERE worker_id=$1 AND session_id=$2 AND request_id=$3)`, worker, session, request).Scan(&exists)
		return !exists, err
	}
	inserted, err := tx.Exec(ctx, `INSERT INTO claim_requests(worker_id,session_id,request_id,response)
		VALUES ($1,$2,$3,'null'::jsonb) ON CONFLICT DO NOTHING`, worker, session, request)
	return inserted.RowsAffected() == 1, err
}

// An opt-in empty poll has no receipt: only a granted assignment is an
// idempotent claim. Legacy empty receipts and blocked-target cursor progress
// retain their historical commit behavior. Quota reconciliation already ran
// before this transaction; rolling back a pure miss cannot release an epoch.
func finishEmptyClaim(ctx context.Context, tx pgx.Tx, transient bool) error {
	if transient {
		return tx.Rollback(ctx)
	}
	return tx.Commit(ctx)
}

// Complete/release already owns a writing transaction. Keep its worker summary
// representative of concurrent tasks so the next claim need not write it again.
// This summary is diagnostic; task/quota ownership remains independently fenced.
func summarizeWorkerTasks(ctx context.Context, tx pgx.Tx, workerID, sessionID string) error {
	_, err := tx.Exec(ctx, `WITH active AS (
		SELECT id FROM tasks WHERE worker_id=$1 AND session_id=$2 AND state='leased' ORDER BY id LIMIT 1
	) UPDATE workers SET
		status=CASE WHEN status IN ('draining','offline') THEN status WHEN EXISTS(SELECT 1 FROM active) THEN 'running' ELSE 'ready' END,
		current_task_id=(SELECT id FROM active)
		WHERE id=$1 AND session_id=$2`, workerID, sessionID)
	return err
}
