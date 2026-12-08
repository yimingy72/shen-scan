package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Notifications are process-local hints. The bounded retry also covers another
// Control process and time-based expiry; it never holds a transaction asleep.
var claimEvents struct {
	sync.Mutex
	changed chan struct{}
}

type claimCursorHint struct {
	server               *Server
	run, target, service string
}

var claimCursorHints sync.Map

func (s *Server) rememberClaimCursor(run, target, service string) {
	claimCursorHints.Store(run, &claimCursorHint{s, run, target, service})
}

func notifyClaims() {
	claimEvents.Lock()
	defer claimEvents.Unlock()
	if claimEvents.changed != nil {
		close(claimEvents.changed)
		claimEvents.changed = nil
	}
}

func (s *Server) claimTask(w http.ResponseWriter, r *http.Request) {
	s.startMaintenance()
	waitMS, _ := strconv.Atoi(r.URL.Query().Get("wait_ms"))
	if waitMS <= 0 {
		s.claimTaskOnce(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSONBody))
	if err != nil {
		writeError(w, 400, "invalid claim body")
		return
	}
	var options struct {
		Transient bool `json:"transient_empty_claims"`
	}
	_ = json.Unmarshal(body, &options)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !options.Transient {
		s.claimTaskOnce(w, r)
		return
	}
	claimEvents.Lock()
	if claimEvents.changed == nil {
		claimEvents.changed = make(chan struct{})
	}
	changed := claimEvents.changed
	claimEvents.Unlock()
	result := &claimResponse{header: make(http.Header)}
	s.claimTaskOnce(result, r)
	var out struct {
		Task    json.RawMessage `json:"task"`
		Blocked string          `json:"blocked_reason"`
		Expired bool            `json:"expired"`
	}
	if result.status == 200 && json.Unmarshal(result.body.Bytes(), &out) == nil && string(out.Task) == "null" && out.Blocked == "" && !out.Expired {
		timer := time.NewTimer(time.Duration(min(waitMS, 1000)) * time.Millisecond)
		select {
		case <-r.Context().Done():
		case <-timer.C:
		case <-changed:
		}
		timer.Stop()
		if r.Context().Err() == nil {
			result = &claimResponse{header: make(http.Header)}
			r.Body = io.NopCloser(bytes.NewReader(body))
			s.claimTaskOnce(result, r)
		}
	}
	for name, values := range result.header {
		w.Header()[name] = values
	}
	w.WriteHeader(result.status)
	_, _ = w.Write(result.body.Bytes())
}

type claimResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *claimResponse) Header() http.Header    { return w.header }
func (w *claimResponse) WriteHeader(status int) { w.status = status }
func (w *claimResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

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
	return max(1, min(4, p.Capacity.Browser))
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

// An opt-in empty poll has no receipt: only a granted assignment is idempotent.
// Cursor hints are separate from execution state; rolling back a miss cannot
// release an epoch. Periodic maintenance owns reconciliation and pruning.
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
