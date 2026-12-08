package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

const httpCreditSchema = `
CREATE TABLE IF NOT EXISTS http_credit_lanes (
 lane integer PRIMARY KEY CHECK(lane BETWEEN 0 AND 24), next_at timestamptz NOT NULL DEFAULT 'epoch'
);
INSERT INTO http_credit_lanes(lane) SELECT generate_series(0,24) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS http_credit_leases (
 id text PRIMARY KEY,
 task_id text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 attempt_no integer NOT NULL, worker_id text NOT NULL, session_id text NOT NULL,
 connect_ip inet NOT NULL, host text NOT NULL, port integer NOT NULL, segment integer NOT NULL,
 seq_start bigint NOT NULL CHECK(seq_start>0), seq_end bigint NOT NULL,
 grant_count integer NOT NULL CHECK(grant_count BETWEEN 1 AND 128),
 consumed integer, start_at timestamptz NOT NULL, valid_until timestamptz NOT NULL,
 UNIQUE(task_id,attempt_no,worker_id,session_id,seq_start),
 CHECK(seq_end=seq_start+grant_count-1), CHECK(consumed BETWEEN 0 AND grant_count)
);
ALTER TABLE http_credit_leases ADD COLUMN IF NOT EXISTS issuer_nonce text NOT NULL DEFAULT '';
ALTER TABLE http_credit_leases ADD COLUMN IF NOT EXISTS session_pool boolean NOT NULL DEFAULT false;
ALTER TABLE http_credit_leases ADD COLUMN IF NOT EXISTS requested_count integer NOT NULL DEFAULT 128;
CREATE INDEX IF NOT EXISTS http_credit_expiry_idx ON http_credit_leases(valid_until);
`

func (s *Server) httpClock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WorkerID  string `json:"worker_id"`
		SessionID string `json:"session_id"`
	}
	if err := decodeJSONLimit(w, r, &req, 4096); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if err := s.authenticateWorker(r.Context(), req.WorkerID, req.SessionID); err != nil {
		writeError(w, 401, err.Error())
		return
	}
	// A read-only sample from the same PostgreSQL clock domain as the credit
	// ledger. It takes no task/run lock and writes no row.
	out := httpcredit.Clock{Version: httpcredit.ClockVersion, Domain: s.clockDomain}
	if err := s.db.QueryRow(r.Context(), `SELECT clock_timestamp()`).Scan(&out.Server); err != nil {
		writeError(w, 503, "HTTP clock unavailable")
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) admitHTTPCredit(ctx context.Context, taskID string, req httpPermitRequest, seq int64) (httpPermitResponse, int, error) {
	out := httpPermitResponse{CreditVersion: httpcredit.Version, RateRPS: httpBudgetRPS, ClusterRPS: httpClusterRPS, Burst: 1}
	// Sample PostgreSQL before the first row lock of this grant. The stamp is
	// the only way an Agent can tell a backward clock step hidden in server
	// pre-sampling work from ordinary processing delay. Legacy Agents do not
	// negotiate it and pay no extra query.
	if req.ArrivalVersion == httpcredit.ClockArrivalVersion {
		if err := s.db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ServerArrival); err != nil {
			return out, 503, err
		}
	}
	c := req.Credit
	if c == nil || c.IssuerNonce == "" || len(c.IssuerNonce) > 64 || c.Count < 0 || c.Count > httpcredit.MaxCount || c.Consumed < 0 || c.Consumed > httpcredit.MaxCount || seq > math.MaxInt64-httpcredit.MaxCount || c.LeaseID == "" && (c.Count == 0 || c.Consumed != 0) || c.LeaseID != "" && c.Count != 0 {
		return out, 400, errors.New("invalid credit request")
	}
	if req.LeadMS < 0 || req.LeadMS > httpcredit.ClockMaxLead.Milliseconds() {
		return out, 400, errors.New("invalid credit clock lead")
	}
	// Contending pollers do not open a write transaction behind an already
	// reserved IP. The locked path below remains authoritative on every grant.
	if c.LeaseID == "" {
		var next time.Time
		err := s.db.QueryRow(ctx, `SELECT clock_timestamp(),next_at FROM http_ip_budgets WHERE connect_ip=$1`, req.ConnectIP).Scan(&out.ServerTime, &next)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return out, 503, err
		}
		// Replays must reach the ledger, not be mistaken for a fresh contender.
		if err == nil && next.Sub(out.ServerTime) > time.Second {
			var replay bool
			var high int64
			if err = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM http_credit_leases WHERE task_id=$1 AND attempt_no=$2 AND worker_id=$3 AND session_id=$4 AND seq_start=$5),COALESCE((SELECT request_seq FROM http_permit_receipts WHERE task_id=$1 AND attempt_no=$2 AND worker_id=$3 AND session_id=$4),0)`, taskID, req.AttemptNo, req.WorkerID, req.SessionID, seq).Scan(&replay, &high); err != nil {
				return out, 503, err
			}
			if !replay && seq <= high {
				return out, 409, errors.New("credit sequence is superseded")
			}
			if !replay {
				out.RetryAfterMS = min(int64(5000), next.Sub(out.ServerTime).Milliseconds())
				return out, 200, nil
			}
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, 503, err
	}
	defer tx.Rollback(ctx)
	var lease, rate time.Time
	var payload []byte
	if c.LeaseID != "" && c.SessionPool {
		payload, err = lockSharedCreditSettlement(ctx, tx, taskID, req)
	} else {
		lease, rate, payload, err = lockHTTPExecution(ctx, tx, taskID, req)
	}
	if err != nil {
		return out, 409, err
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ServerTime); err != nil {
		return out, 503, err
	}
	if c.LeaseID != "" {
		return settleHTTPCredit(ctx, tx, taskID, req, seq, out, payload)
	}
	// Bind the final connection IP under the same task lock used by legacy calls.
	bound, err := tx.Exec(ctx, `INSERT INTO http_endpoint_bindings(task_id,host,port,attempt_no,worker_id,session_id,connect_ip) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(task_id,host,port) DO UPDATE SET attempt_no=EXCLUDED.attempt_no,worker_id=EXCLUDED.worker_id,session_id=EXCLUDED.session_id,connect_ip=EXCLUDED.connect_ip
 WHERE http_endpoint_bindings.attempt_no<>EXCLUDED.attempt_no OR http_endpoint_bindings.worker_id<>EXCLUDED.worker_id OR http_endpoint_bindings.session_id<>EXCLUDED.session_id OR http_endpoint_bindings.connect_ip=EXCLUDED.connect_ip`, taskID, req.Host, req.Port, req.AttemptNo, req.WorkerID, req.SessionID, req.ConnectIP)
	if err != nil {
		return out, 503, err
	}
	if bound.RowsAffected() != 1 {
		return out, 409, errors.New("HTTP endpoint connect IP changed within this execution")
	}
	var old httpcredit.Lease
	var consumed *int
	var requested int
	err = tx.QueryRow(ctx, `SELECT id,seq_start,seq_end,grant_count,start_at,valid_until,consumed,session_pool,requested_count,issuer_nonce FROM http_credit_leases WHERE task_id=$1 AND attempt_no=$2 AND worker_id=$3 AND session_id=$4 AND seq_start=$5 AND connect_ip=$6 AND host=$7 AND port=$8 AND segment=$9`, taskID, req.AttemptNo, req.WorkerID, req.SessionID, seq, req.ConnectIP, req.Host, req.Port, req.Segment).Scan(&old.ID, &old.SeqStart, &old.SeqEnd, &old.Count, &old.Start, &old.Until, &consumed, &old.SessionPool, &requested, &old.IssuerNonce)
	if err == nil {
		if consumed != nil || !old.Until.After(out.ServerTime) || old.IssuerNonce != c.IssuerNonce || old.SessionPool != c.SessionPool || requested != c.Count {
			return out, 409, errors.New("credit lease closed or expired")
		}
		owned, ownerErr := legacyHTTPInflight(ctx, tx, taskID, req)
		if ownerErr != nil {
			return out, 409, ownerErr
		}
		if !owned {
			out.RetryAfterMS = 100
			return out, 200, tx.Commit(ctx)
		}
		old.IntervalMS, old.WindowMS = httpcredit.Interval.Milliseconds(), httpcredit.Window.Milliseconds()
		old.ClockDomain = s.clockDomain
		out.Credit, out.Granted = &old, true
		return s.completeHTTPGrant(ctx, tx, req, out)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return out, 503, err
	}
	var high int64
	err = tx.QueryRow(ctx, `SELECT request_seq FROM http_permit_receipts WHERE task_id=$1 AND attempt_no=$2 AND worker_id=$3 AND session_id=$4`, taskID, req.AttemptNo, req.WorkerID, req.SessionID).Scan(&high)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, 503, err
	}
	if seq <= high {
		return out, 409, errors.New("credit sequence is superseded")
	}
	owned, ownerErr := legacyHTTPInflight(ctx, tx, taskID, req)
	if ownerErr != nil {
		return out, 409, ownerErr
	}
	if !owned {
		out.RetryAfterMS = 100
		return out, 200, tx.Commit(ctx)
	}
	var full fullHTTPPayload
	var browser webevidence.BrowserAssignment
	if json.Unmarshal(payload, &full) != nil || json.Unmarshal(payload, &browser) != nil {
		return out, 503, errors.New("invalid HTTP payload")
	}
	if c.SessionPool {
		var kind string
		if err = tx.QueryRow(ctx, `SELECT type FROM tasks WHERE id=$1`, taskID).Scan(&kind); err != nil {
			return out, 503, err
		}
		if kind != "http" && kind != "service" || !sharedCreditPayload(payload) {
			return out, 400, errors.New("session credit requires an HTTP task without cumulative request accounting")
		}
	}
	if full.Profile == webevidence.FullProfile && c.SessionPool && (full.Progress == nil || req.Segment != full.Progress.ReservedSegment) {
		return out, 400, errors.New("session rate credit changed reserved passive segment")
	}
	count := c.Count
	limit := minTime(minTime(lease, rate), out.ServerTime.Add(httpcredit.TTL))
	if full.Progress != nil {
		limit = minTime(limit, full.Progress.Deadline)
	}
	if browser.Phase == "browser" {
		count = min(count, browserMaxRequests-browser.BrowserRequestsUsed)
		limit = minTime(limit, browser.BrowserDeadline)
	}
	if full.Profile == webevidence.FullProfile && !c.SessionPool {
		if full.Progress != nil && req.Segment > full.Progress.ReservedSegment {
			reserveHTTPFullSegment(full.Progress, req.Segment)
		}
		p := full.Progress
		if p == nil || req.Segment < 1 || req.Segment > p.MaxSegments || req.Segment < p.Segment {
			return out, 409, errors.New("invalid HTTP credit segment")
		}
		count = min(count, p.MaxRequests-p.RequestsUsed, p.SegmentRequestLimit-p.SegmentRequestsUsed)
		limit = minTime(limit, p.Deadline)
	}
	if count <= 0 || !limit.After(out.ServerTime) {
		return out, 409, errors.New("HTTP credit budget exhausted")
	}
	if _, err = tx.Exec(ctx, `INSERT INTO http_ip_budgets(connect_ip,next_at) VALUES($1,'epoch') ON CONFLICT DO NOTHING`, req.ConnectIP); err != nil {
		return out, 503, err
	}
	var ipNext, clusterNext, laneNext time.Time
	if err = tx.QueryRow(ctx, `SELECT next_at FROM http_ip_budgets WHERE connect_ip=$1 FOR UPDATE`, req.ConnectIP).Scan(&ipNext); err != nil {
		return out, 503, err
	}
	if err = tx.QueryRow(ctx, `SELECT next_at FROM http_cluster_budget WHERE singleton FOR SHARE`).Scan(&clusterNext); err != nil {
		return out, 503, err
	}
	// Credit transactions share the legacy barrier: a legacy grant still takes
	// its exclusive lock and waits for every in-flight lane reservation. Distinct
	// credit callers can reserve independent lanes without a global write lock.
	var lane int
	err = tx.QueryRow(ctx, `SELECT lane,next_at FROM http_credit_lanes ORDER BY next_at,lane LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&lane, &laneNext)
	if errors.Is(err, pgx.ErrNoRows) {
		out.RetryAfterMS = 10
		return out, 200, tx.Commit(ctx)
	}
	if err != nil {
		return out, 503, err
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ServerTime); err != nil {
		return out, 503, err
	}
	var legacyUntil time.Time
	if err = tx.QueryRow(ctx, `SELECT COALESCE(max(valid_until),'epoch'::timestamptz) FROM http_permit_receipts WHERE NOT credit_lease`).Scan(&legacyUntil); err != nil {
		return out, 503, err
	}
	start := out.ServerTime.Add(10 * time.Millisecond)
	for _, next := range []time.Time{ipNext, laneNext, clusterNext.Add(httpPermitLifetime + httpcredit.Interval), legacyUntil.Add(httpcredit.Interval)} {
		if next.After(start) {
			start = next
		}
	}
	// A client that sampled the same PostgreSQL clock asks for enough lead to
	// cover its measured lease RPC. The lead is still bounded by the original
	// one-second admission window and cannot move an already-persisted slot.
	if req.LeadMS > 0 {
		if lead := out.ServerTime.Add(time.Duration(req.LeadMS) * time.Millisecond); lead.After(start) {
			start = lead
		}
	}
	// Do not queue an unbounded future lease behind a competing Agent. No writes
	// or new reservation on contention; the caller retries after the existing one.
	if start.Sub(out.ServerTime) > time.Second {
		out.RetryAfterMS = min(int64(5000), start.Sub(out.ServerTime).Milliseconds())
		return out, 200, tx.Commit(ctx)
	}
	for count > 0 && start.Add(time.Duration(count-1)*httpcredit.Interval+httpcredit.Window).After(limit) {
		count--
	}
	if count == 0 {
		return out, 409, errors.New("authorization too short for a credit slot")
	}
	credit := httpcredit.Lease{IssuerNonce: c.IssuerNonce, SessionPool: c.SessionPool, ID: newID(), SeqStart: seq, SeqEnd: seq + int64(count) - 1, Count: count, Start: start, Until: start.Add(time.Duration(count-1)*httpcredit.Interval + httpcredit.Window), IntervalMS: httpcredit.Interval.Milliseconds(), WindowMS: httpcredit.Window.Milliseconds(), ClockDomain: s.clockDomain}
	// Reserve cumulative budgets up front. A crash or a lost acknowledgement
	// burns the reservation; only an exact, timely close can refund its unused tail.
	if full.Profile == webevidence.FullProfile && !c.SessionPool {
		full.Progress.RequestsUsed += count
		full.Progress.SegmentRequestsUsed += count
		full.Progress.Segment = max(full.Progress.Segment, req.Segment)
		raw, _ := json.Marshal(full.Progress)
		if _, err = tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$2::jsonb) WHERE id=$1`, taskID, raw); err != nil {
			return out, 503, err
		}
	}
	if browser.Phase == "browser" {
		if _, err = tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{browser_requests_used}',to_jsonb($2::int)) WHERE id=$1`, taskID, browser.BrowserRequestsUsed+count); err != nil {
			return out, 503, err
		}
	}
	// Never move a rate reservation backwards, even after settlement/expiry/stop.
	fence := credit.Until.Add(httpcredit.Interval)
	if _, err = tx.Exec(ctx, `UPDATE http_ip_budgets SET next_at=$2 WHERE connect_ip=$1`, req.ConnectIP, fence); err != nil {
		return out, 503, err
	}
	if _, err = tx.Exec(ctx, `UPDATE http_credit_lanes SET next_at=$2 WHERE lane=$1`, lane, fence); err != nil {
		return out, 503, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO http_credit_leases(id,task_id,attempt_no,worker_id,session_id,connect_ip,host,port,segment,seq_start,seq_end,grant_count,start_at,valid_until,session_pool,requested_count,issuer_nonce) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, credit.ID, taskID, req.AttemptNo, req.WorkerID, req.SessionID, req.ConnectIP, req.Host, req.Port, req.Segment, seq, credit.SeqEnd, count, start, credit.Until, c.SessionPool, c.Count, c.IssuerNonce); err != nil {
		return out, 503, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO http_permit_receipts(task_id,attempt_no,worker_id,session_id,request_seq,connect_ip,host,port,granted_at,valid_until,grant_count,credit_lease) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,true)
 ON CONFLICT(task_id) DO UPDATE SET attempt_no=EXCLUDED.attempt_no,worker_id=EXCLUDED.worker_id,session_id=EXCLUDED.session_id,request_seq=EXCLUDED.request_seq,connect_ip=EXCLUDED.connect_ip,host=EXCLUDED.host,port=EXCLUDED.port,granted_at=EXCLUDED.granted_at,valid_until=EXCLUDED.valid_until,grant_count=EXCLUDED.grant_count,credit_lease=true`, taskID, req.AttemptNo, req.WorkerID, req.SessionID, credit.SeqEnd, req.ConnectIP, req.Host, req.Port, out.ServerTime, credit.Until, count); err != nil {
		return out, 503, err
	}
	out.Granted, out.Credit = true, &credit
	if _, err = tx.Exec(ctx, `DELETE FROM http_credit_leases WHERE id IN(SELECT id FROM http_credit_leases WHERE valid_until<clock_timestamp()-interval '1 hour' LIMIT 32 FOR UPDATE SKIP LOCKED)`); err != nil {
		return out, 503, err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM http_ip_budgets WHERE connect_ip IN(SELECT connect_ip FROM http_ip_budgets WHERE next_at<clock_timestamp()-interval '1 hour' LIMIT 32 FOR UPDATE SKIP LOCKED)`); err != nil {
		return out, 503, err
	}
	return s.completeHTTPGrant(ctx, tx, req, out)
}

// completeHTTPGrant commits the ledger and then stamps the PostgreSQL clock
// immediately before the grant response is written. Because the completion
// stamp is taken after every lock and the whole persistence delay, a clock step
// anywhere before it (backward or forward) cancels in start_at-completed_at and
// the Agent maps both ends from the completion stamp, not the older sample. A
// step after this stamp is outside every server observation and remains the
// client-side residual. Both stamps are mandatory once the Agent negotiated
// the capability: this Control answers 503 and burns the committed lease if
// either sample fails, and an Agent that receives a grant with either stamp
// missing burns it instead of mapping it.
func (s *Server) completeHTTPGrant(ctx context.Context, tx pgx.Tx, req httpPermitRequest, out httpPermitResponse) (httpPermitResponse, int, error) {
	if err := tx.Commit(ctx); err != nil {
		return out, 503, err
	}
	if req.ArrivalVersion == httpcredit.ClockArrivalVersion && out.Granted && out.Credit != nil {
		if err := s.db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ServerCompleted); err != nil {
			return out, 503, err
		}
	}
	return out, 200, nil
}

func settleHTTPCredit(ctx context.Context, tx pgx.Tx, taskID string, req httpPermitRequest, seq int64, out httpPermitResponse, payload []byte) (httpPermitResponse, int, error) {
	var count int
	var used *int
	var until time.Time
	var shared bool
	err := tx.QueryRow(ctx, `SELECT grant_count,consumed,valid_until,session_pool FROM http_credit_leases WHERE id=$1 AND task_id=$2 AND attempt_no=$3 AND worker_id=$4 AND session_id=$5 AND seq_start=$6 AND connect_ip=$7 AND host=$8 AND port=$9 AND segment=$10 AND issuer_nonce=$11 FOR UPDATE`, req.Credit.LeaseID, taskID, req.AttemptNo, req.WorkerID, req.SessionID, seq, req.ConnectIP, req.Host, req.Port, req.Segment, req.Credit.IssuerNonce).Scan(&count, &used, &until, &shared)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (req.Credit.Consumed > count || shared != req.Credit.SessionPool) {
		return out, 409, errors.New("credit settlement binding changed")
	}
	if err != nil {
		return out, 503, err
	}
	if used != nil {
		if *used != req.Credit.Consumed {
			return out, 409, errors.New("credit settlement changed")
		}
		out.Settled = true
		return out, 200, tx.Commit(ctx)
	}
	if !until.After(out.ServerTime) {
		return out, 409, errors.New("credit settlement expired; reservation remains charged")
	}
	unused := count - req.Credit.Consumed
	var full fullHTTPPayload
	var browser webevidence.BrowserAssignment
	if json.Unmarshal(payload, &full) != nil || json.Unmarshal(payload, &browser) != nil {
		return out, 503, errors.New("invalid HTTP payload")
	}
	if !shared && full.Profile == webevidence.FullProfile && full.Progress != nil {
		full.Progress.RequestsUsed -= unused
		if full.Progress.ReservedSegment == req.Segment {
			full.Progress.SegmentRequestsUsed -= unused
		}
		raw, _ := json.Marshal(full.Progress)
		if _, err = tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$2::jsonb) WHERE id=$1`, taskID, raw); err != nil {
			return out, 503, err
		}
	}
	if browser.Phase == "browser" {
		if _, err = tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{browser_requests_used}',to_jsonb($2::int)) WHERE id=$1`, taskID, browser.BrowserRequestsUsed-unused); err != nil {
			return out, 503, err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE http_credit_leases SET consumed=$2 WHERE id=$1`, req.Credit.LeaseID, req.Credit.Consumed); err != nil {
		return out, 503, err
	}
	out.Settled = true
	return out, 200, tx.Commit(ctx)
}

func lockHTTPExecution(ctx context.Context, tx pgx.Tx, taskID string, req httpPermitRequest) (time.Time, time.Time, []byte, error) {
	// Match cancellation/renewal's run-before-task lock order. Otherwise a
	// cancellation holding the run row could deadlock a reader holding the task.
	var runID string
	var payload []byte
	err := tx.QueryRow(ctx, `SELECT r.id FROM runs r WHERE r.id=(SELECT run_id FROM tasks WHERE id=$1) FOR SHARE`, taskID).Scan(&runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, time.Time{}, nil, errors.New("HTTP execution is stale")
	}
	if err != nil {
		return time.Time{}, time.Time{}, nil, errors.New("lock HTTP run failed")
	}
	var token []byte
	var lease, rate time.Time
	// Share locks serialize with task completion/cancel, run pause/cancel and worker
	// registration. Revalidate the token inside this transaction to fence rotation.
	err = tx.QueryRow(ctx, `SELECT w.token_hash,t.lease_until,t.rate_until,t.payload FROM tasks t JOIN runs r ON r.id=t.run_id JOIN workers w ON w.id=t.worker_id
 WHERE t.id=$1 AND t.worker_id=$2 AND t.session_id=$3 AND w.session_id=$3 AND t.attempt_no=$4
 AND t.type IN('http','poc','service') AND t.state='leased' AND t.lease_until>clock_timestamp() AND t.rate_until>clock_timestamp()
 AND r.status IN('pending','running') AND w.status IN('ready','running','draining')
 AND EXISTS(SELECT 1 FROM worker_pool WHERE enabled)
 AND EXISTS(SELECT 1 FROM target_quotas q WHERE q.task_id=t.id AND q.attempt_no=t.attempt_no AND q.worker_id=w.id AND q.session_id=t.session_id AND q.dimension=CASE WHEN t.type='service' THEN 'service_jobs' ELSE 'web_jobs' END AND q.state='active' AND q.valid_until>clock_timestamp())
 AND NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.task_id=t.id AND q.attempt_no=t.attempt_no AND q.worker_id=w.id AND q.session_id=t.session_id AND q.state IN('suspect','revoking'))
 FOR UPDATE OF t FOR SHARE OF r,w`, taskID, req.WorkerID, req.SessionID, req.AttemptNo).Scan(&token, &lease, &rate, &payload)
	hash, ok := ctx.Value(workerTokenKey{}).([32]byte)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!ok || subtle.ConstantTimeCompare(token, hash[:]) != 1) {
		return time.Time{}, time.Time{}, nil, errors.New("HTTP execution is stale or stopped")
	}
	if err != nil {
		return time.Time{}, time.Time{}, nil, errors.New("check HTTP execution failed")
	}
	// Lock the occupied allocations as well: unknown-stop freezes must fence
	// admission, and a quota may expire while awaiting the shared IP lock.
	rows, quotaErr := tx.Query(ctx, `SELECT state,valid_until FROM target_quotas WHERE task_id=$1 AND attempt_no=$2 AND worker_id=$3 AND session_id=$4 AND dimension=CASE WHEN (SELECT type FROM tasks WHERE id=$1)='service' THEN 'service_jobs' ELSE 'web_jobs' END AND state<>'released' FOR SHARE`, taskID, req.AttemptNo, req.WorkerID, req.SessionID)
	if quotaErr != nil {
		return time.Time{}, time.Time{}, nil, errors.New("lock HTTP quota failed")
	}
	quotaCount := 0
	for rows.Next() {
		var state string
		var until time.Time
		if err = rows.Scan(&state, &until); err != nil {
			rows.Close()
			return time.Time{}, time.Time{}, nil, err
		}
		if state != "active" {
			rows.Close()
			return time.Time{}, time.Time{}, nil, errors.New("HTTP quota is frozen")
		}
		if until.Before(rate) {
			rate = until
		}
		quotaCount++
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return time.Time{}, time.Time{}, nil, err
	}
	if quotaCount == 0 {
		return time.Time{}, time.Time{}, nil, errors.New("HTTP quota is unavailable")
	}
	return lease, rate, payload, nil
}

func sharedCreditPayload(payload []byte) bool {
	var p struct {
		Profile  string          `json:"web_execution_profile"`
		Phase    string          `json:"phase"`
		Progress json.RawMessage `json:"http_progress"`
	}
	return json.Unmarshal(payload, &p) == nil && p.Profile == "" && p.Phase == "" && len(p.Progress) == 0 || httpcredit.PassiveReservation(payload) != nil
}

// Closing a session rate lease after its anchor task completed only records
// usage. It cannot modify results or release/refund any target allocation. A
// changed attempt/session or a cumulative-budget task is always rejected.
func lockSharedCreditSettlement(ctx context.Context, tx pgx.Tx, taskID string, req httpPermitRequest) ([]byte, error) {
	var state string
	if err := tx.QueryRow(ctx, `SELECT state FROM tasks WHERE id=$1`, taskID).Scan(&state); err != nil {
		return nil, err
	}
	if state != "completed" {
		_, _, payload, err := lockHTTPExecution(ctx, tx, taskID, req)
		return payload, err
	}
	var runID string
	if err := tx.QueryRow(ctx, `SELECT r.id FROM runs r WHERE r.id=(SELECT run_id FROM tasks WHERE id=$1) FOR SHARE`, taskID).Scan(&runID); err != nil {
		return nil, err
	}
	var payload, token []byte
	err := tx.QueryRow(ctx, `SELECT t.payload,w.token_hash FROM tasks t JOIN workers w ON w.id=t.worker_id
 WHERE t.id=$1 AND t.attempt_no=$2 AND t.worker_id=$3 AND t.session_id=$4 AND w.session_id=$4 AND t.state='completed' AND t.type IN('http','service')
 FOR UPDATE OF t FOR SHARE OF w`, taskID, req.AttemptNo, req.WorkerID, req.SessionID).Scan(&payload, &token)
	hash, ok := ctx.Value(workerTokenKey{}).([32]byte)
	if err != nil || !ok || subtle.ConstantTimeCompare(token, hash[:]) != 1 || !sharedCreditPayload(payload) {
		return nil, errors.New("session credit settlement is stale or budgeted")
	}
	return payload, nil
}
