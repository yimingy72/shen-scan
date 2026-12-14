package control

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

var maintenanceServers sync.Map

func (s *Server) startMaintenance() {
	if s.ctx == nil {
		return
	}
	if _, started := maintenanceServers.LoadOrStore(s, true); started {
		return
	}
	go func() {
		defer maintenanceServers.Delete(s)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
			err := s.maintainExecutionRows(ctx)
			cancel()
			if err != nil && s.ctx.Err() == nil {
				slog.Warn("execution maintenance failed", "error", err)
			}
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *Server) maintainExecutionRows(ctx context.Context) error {
	var cursorErr error
	claimCursorHints.Range(func(key, value any) bool {
		hint := value.(*claimCursorHint)
		if hint.server != s {
			return true
		}
		_, cursorErr = s.db.Exec(ctx, `UPDATE runs SET status=CASE WHEN status='pending' AND EXISTS(
 SELECT 1 FROM tasks WHERE run_id=runs.id AND state='leased') THEN 'running' ELSE status END,
 last_claim_at=now(),last_claim_target_key=$2,last_service_claim_target_key=$3
 WHERE id IN (SELECT id FROM runs WHERE id=$1 AND (status='pending' OR last_claim_target_key IS DISTINCT FROM $2 OR last_service_claim_target_key IS DISTINCT FROM $3 OR last_claim_at < now()-interval '5 seconds') FOR NO KEY UPDATE SKIP LOCKED)`, hint.run, hint.target, hint.service)
		if cursorErr != nil {
			return false
		}
		claimCursorHints.CompareAndDelete(key, value)
		return true
	})
	if cursorErr != nil {
		return cursorErr
	}
	if err := s.reconcileExpiredWork(ctx); err != nil {
		return err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = expireQuotas(ctx, tx); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM http_credit_leases WHERE id IN(
 SELECT id FROM http_credit_leases WHERE valid_until<clock_timestamp()-interval '1 hour' LIMIT 256 FOR UPDATE SKIP LOCKED);
 DELETE FROM http_ip_budgets WHERE connect_ip IN(
 SELECT connect_ip FROM http_ip_budgets WHERE next_at<clock_timestamp()-interval '1 hour' LIMIT 256 FOR UPDATE SKIP LOCKED);
 DELETE FROM http_inflight_waiters p WHERE NOT EXISTS(
 SELECT 1 FROM tasks t JOIN workers w ON w.id=t.worker_id JOIN runs r ON r.id=t.run_id
 WHERE t.id=p.task_id AND t.attempt_no=p.attempt_no AND t.worker_id=p.worker_id AND t.session_id=p.session_id
 AND w.session_id=p.session_id AND t.state='leased' AND t.lease_until>now() AND t.rate_until>now()
 AND r.status IN('pending','running') AND w.status IN('ready','running','draining')
 AND EXISTS(SELECT 1 FROM target_quotas q WHERE q.task_id=t.id AND q.attempt_no=t.attempt_no
 AND q.worker_id=w.id AND q.session_id=t.session_id AND q.state='active' AND q.valid_until>now()
 AND q.dimension=CASE WHEN t.type='service' THEN 'service_jobs' ELSE 'web_jobs' END)
 AND NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.task_id=t.id AND q.attempt_no=t.attempt_no
 AND q.worker_id=w.id AND q.session_id=t.session_id AND q.state IN('suspect','revoking')));
 DELETE FROM http_inflight_owners WHERE id IN(
  SELECT o.id FROM http_inflight_owners o
  WHERE o.created_at<clock_timestamp()-interval '5 minutes'
  AND NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.epoch=o.id AND q.state<>'released')
  LIMIT 256 FOR UPDATE SKIP LOCKED);`)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Maintenance only fences new claims; current executors and cloud capacity keep running.
func (s *Server) setWorkerMaintenance(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Enabled           *bool  `json:"enabled"`
		ExpectedSessionID string `json:"expected_session_id"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if request.Enabled == nil || (!*request.Enabled && request.ExpectedSessionID == "") {
		writeError(w, 400, "enabled is required; disabling maintenance requires expected_session_id")
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, 503, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	id := r.PathValue("id")
	if _, err = tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock($1,hashtext($2))`, workerClaimLockNamespace, id); err != nil {
		writeError(w, 503, "lock worker claims failed")
		return
	}
	var sessionID string
	if err = tx.QueryRow(r.Context(), `SELECT session_id FROM workers WHERE id=$1 FOR UPDATE`, id).Scan(&sessionID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, 404, "worker not found")
		return
	} else if err != nil {
		writeError(w, 503, "load worker failed")
		return
	}
	if request.ExpectedSessionID != "" && request.ExpectedSessionID != sessionID {
		writeError(w, 409, "worker session changed; reload before changing maintenance")
		return
	}
	if _, err = tx.Exec(r.Context(), `UPDATE workers SET maintenance=$2 WHERE id=$1`, id, *request.Enabled); err != nil {
		writeError(w, 503, "update maintenance failed")
		return
	}
	var active int
	// Expired leases and unconfirmed stops are not evidence that a worker is idle.
	if err = tx.QueryRow(r.Context(), `SELECT count(*) FROM (SELECT id FROM tasks WHERE worker_id=$1 AND state='leased'
	 UNION SELECT task_id FROM target_quotas WHERE worker_id=$1 AND state IN('active','suspect','revoking')) executions`, id).Scan(&active); err != nil {
		writeError(w, 503, "load active executions failed")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, 503, "commit maintenance failed")
		return
	}
	response := map[string]any{"worker_id": id, "session_id": sessionID, "maintenance": *request.Enabled, "active_tasks": active}
	if !*request.Enabled {
		poolEnabled, errPool := s.enableManualPoolIfDisabled(r.Context())
		if errPool != nil {
			writeError(w, 503, "enable manual worker pool failed")
			return
		}
		response["pool_enabled"] = poolEnabled
	}
	writeJSON(w, 200, response)
}

func (s *Server) enableManualPoolIfDisabled(ctx context.Context) (bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, controlLockID); err != nil {
		return false, err
	}
	var pool Pool
	err = tx.QueryRow(ctx, `SELECT desired_workers,enabled,generation,healthy_workers,starting_workers,draining_workers,provider,configured,error
		FROM worker_pool WHERE singleton FOR UPDATE`).Scan(
		&pool.DesiredWorkers, &pool.Enabled, &pool.Generation, &pool.HealthyWorkers, &pool.StartingWorkers,
		&pool.DrainingWorkers, &pool.Provider, &pool.Configured, &pool.Error)
	if err != nil {
		return false, err
	}
	s.providerMu.RLock()
	provider := s.provider
	s.providerMu.RUnlock()
	if provider == "" {
		provider = pool.Provider
	}
	if provider != "manual" {
		return pool.Enabled, nil
	}
	if !pool.Enabled {
		err = tx.QueryRow(ctx, `UPDATE worker_pool
			SET enabled=true,configured=true,generation=generation+1,provider='manual',error='',updated_at=now()
			WHERE singleton
			RETURNING desired_workers,enabled,generation,healthy_workers,starting_workers,draining_workers,provider,configured,error`).Scan(
			&pool.DesiredWorkers, &pool.Enabled, &pool.Generation, &pool.HealthyWorkers, &pool.StartingWorkers,
			&pool.DrainingWorkers, &pool.Provider, &pool.Configured, &pool.Error)
		if err != nil {
			return false, err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE workers
		SET spec = spec - 'drain_reason' - 'termination_at',
		    status = CASE WHEN status='draining' AND COALESCE(spec->>'drain_reason','') IN ('', 'worker pool disabled') AND COALESCE(spec->>'termination_at','')='' THEN CASE WHEN current_task_id IS NOT NULL THEN 'running' ELSE 'ready' END ELSE status END
		WHERE COALESCE(spec->>'drain_reason','')='worker pool disabled' OR (status='draining' AND COALESCE(spec->>'drain_reason','')='' AND COALESCE(spec->>'termination_at','')='')`); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	s.triggerReconcile(pool)
	notifyClaims()
	return true, nil
}
