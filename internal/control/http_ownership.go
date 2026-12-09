package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

const httpOwnershipSchema = `
SELECT pg_advisory_xact_lock(1935894906,0);
CREATE TABLE IF NOT EXISTS http_inflight_owners (
 id text PRIMARY KEY, actual_ip inet NOT NULL, task_id text NOT NULL,
 attempt_no integer NOT NULL, worker_id text NOT NULL, instance_id text NOT NULL,
 session_id text NOT NULL, issuer_nonce text NOT NULL, want_yield boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS http_inflight_ip_idx ON http_inflight_owners(actual_ip);
CREATE INDEX IF NOT EXISTS http_inflight_actor_idx ON http_inflight_owners(worker_id,session_id,issuer_nonce);
CREATE INDEX IF NOT EXISTS http_inflight_yield_idx ON http_inflight_owners(worker_id,session_id,issuer_nonce) WHERE want_yield;
CREATE INDEX IF NOT EXISTS http_inflight_created_idx ON http_inflight_owners(created_at);
DROP INDEX IF EXISTS target_quotas_active_epoch_idx;
ALTER TABLE http_credit_lanes ADD COLUMN IF NOT EXISTS owner_worker text;
ALTER TABLE http_credit_lanes ADD COLUMN IF NOT EXISTS owner_session text;
ALTER TABLE http_credit_lanes ADD COLUMN IF NOT EXISTS owner_nonce text;
CREATE INDEX IF NOT EXISTS http_fetch_lane_actor_idx ON http_credit_lanes(owner_worker,owner_session,owner_nonce);
ALTER TABLE http_cluster_budget ADD COLUMN IF NOT EXISTS fetch_profile text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS http_fetch_checkpoints (
 task_id text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 attempt_no integer NOT NULL, worker_id text NOT NULL, session_id text NOT NULL,
 actual_ip inet NOT NULL, logical_attempts bigint NOT NULL, actual_sent bigint NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(task_id,attempt_no,worker_id,session_id,actual_ip)
);
CREATE TABLE IF NOT EXISTS http_inflight_waiters (
 actual_ip inet NOT NULL, task_id text NOT NULL, attempt_no integer NOT NULL,
 worker_id text NOT NULL, session_id text NOT NULL, issuer_nonce text NOT NULL,
 request_id text NOT NULL, enqueue_no bigserial NOT NULL UNIQUE,
 PRIMARY KEY(actual_ip,request_id)
);
CREATE INDEX IF NOT EXISTS http_inflight_waiters_ip_enqueue_idx ON http_inflight_waiters(actual_ip,enqueue_no);
CREATE TABLE IF NOT EXISTS http_inflight_upgrade(singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton));
ALTER TABLE http_fetch_checkpoints ADD COLUMN IF NOT EXISTS reused_requests bigint;
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM http_inflight_upgrade) THEN
  INSERT INTO http_inflight_owners(id,actual_ip,task_id,attempt_no,worker_id,instance_id,session_id,issuer_nonce)
   SELECT 'legacy-'||md5(b.task_id||':'||b.attempt_no::text||':'||b.worker_id||':'||b.session_id||':'||host(b.connect_ip)),
    b.connect_ip,b.task_id,b.attempt_no,b.worker_id,w.instance_id,b.session_id,'migration-unknown'
   FROM http_endpoint_bindings b JOIN workers w ON w.id=b.worker_id
   GROUP BY b.task_id,b.attempt_no,b.worker_id,b.session_id,b.connect_ip,w.instance_id;
  INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until,suspect_since,revoke_deadline,stop_evidence)
   SELECT id,task_id,attempt_no,worker_id,instance_id,session_id,host(actual_ip),'http_inflight',1,'suspect','infinity',now(),now(),
    'ownership upgrade requires confirmed stop of pre-upgrade execution'
   FROM http_inflight_owners ON CONFLICT DO NOTHING;
  INSERT INTO http_inflight_upgrade VALUES(true);
 END IF;
END $$;
`

func lockInflightIP(ctx context.Context, tx pgx.Tx, ip string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1935894905,hashtext($1))`, ip)
	return err
}

var errHTTPOwnershipClosed = errors.New("HTTP ownership epoch is closed or changed")

// A frozen profile is switched only after draining the old fleet. In particular,
// lease expiry never substitutes for ConfirmWorkerStopped on unknown owners.
func setHTTPFetchProfile(ctx context.Context, tx pgx.Tx, profile string) error {
	if profile != "" && profile != webevidence.FetchProfile {
		return errors.New("unsupported http_fetch_profile")
	}
	var current string
	if err := tx.QueryRow(ctx, `SELECT fetch_profile FROM http_cluster_budget WHERE singleton FOR UPDATE`).Scan(&current); err != nil {
		return err
	}
	if current == profile {
		return nil
	}
	var busy bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE state IN('queued','leased'))
 OR EXISTS(SELECT 1 FROM target_quotas WHERE state<>'released')
 OR EXISTS(SELECT 1 FROM http_credit_leases WHERE valid_until+interval '110 milliseconds'>clock_timestamp())
 OR EXISTS(SELECT 1 FROM http_permit_receipts WHERE valid_until+interval '110 milliseconds'>clock_timestamp())
 OR EXISTS(SELECT 1 FROM http_credit_lanes WHERE owner_worker IS NOT NULL)`).Scan(&busy)
	if err != nil {
		return err
	}
	if busy {
		return errors.New("HTTP profile change requires drained tasks and confirmed worker stop")
	}
	_, err = tx.Exec(ctx, `UPDATE http_cluster_budget SET fetch_profile=$1 WHERE singleton`, profile)
	return err
}

const legacyHTTPOwnerPrefix = "legacy-"

// target_quotas is the stop-state authority, including for migration blockers.
// Multiple unknown legacy holders can block an IP; new acquisition is serialized.
func acquireHTTPInflight(ctx context.Context, tx pgx.Tx, taskID string, req httpcredit.OwnershipRequest) (httpcredit.OwnershipResponse, error) {
	out := httpcredit.OwnershipResponse{RetryMS: 100}
	if req.ID == "" {
		// Old permit callers have no ownership token. Keep their implicit epoch
		// and pending queue entry stable across retries, until confirmed stop.
		sum := sha256.Sum256([]byte(taskID + "\x00" + strconv.Itoa(req.AttemptNo) + "\x00" + req.WorkerID + "\x00" + req.SessionID + "\x00" + req.Nonce + "\x00" + req.IP))
		req.ID = legacyHTTPOwnerPrefix + hex.EncodeToString(sum[:16])
	}
	if err := lockInflightIP(ctx, tx, req.IP); err != nil {
		return out, err
	}
	var closed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM http_inflight_owners o WHERE id=$1 AND
 (actual_ip<>$2 OR task_id<>$3 OR attempt_no<>$4 OR worker_id<>$5 OR session_id<>$6 OR issuer_nonce<>$7
 OR NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.epoch=o.id AND q.state<>'released')))`, req.ID, req.IP, taskID, req.AttemptNo, req.WorkerID, req.SessionID, req.Nonce).Scan(&closed)
	if err != nil {
		return out, err
	}
	if closed {
		return out, errHTTPOwnershipClosed
	}
	rows, err := tx.Query(ctx, `SELECT o.id,o.worker_id,o.session_id,o.issuer_nonce,q.state,o.task_id,o.attempt_no FROM http_inflight_owners o JOIN target_quotas q ON q.epoch=o.id WHERE o.actual_ip=$1 AND q.state<>'released' ORDER BY o.id FOR UPDATE OF q`, req.IP)
	if err != nil {
		return out, err
	}
	var own string
	var anchor string
	var attempt int
	blocked := false
	for rows.Next() {
		var id, worker, session, nonce, state, task string
		var currentAttempt int
		if err = rows.Scan(&id, &worker, &session, &nonce, &state, &task, &currentAttempt); err != nil {
			break
		}
		// An implicit legacy epoch may cover opaque helper activity that this
		// Agent cannot track. Even an identical process nonce cannot upgrade it
		// into a native/releasable epoch (or admit legacy traffic under one).
		sameProtocol := strings.HasPrefix(id, legacyHTTPOwnerPrefix) == strings.HasPrefix(req.ID, legacyHTTPOwnerPrefix)
		if worker == req.WorkerID && session == req.SessionID && nonce == req.Nonce && state == "active" && sameProtocol {
			own = id
			anchor = task
			attempt = currentAttempt
		} else {
			blocked = true
			out.OwnerWorkerID = worker
		}
	}
	rows.Close()
	if err != nil {
		return out, err
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if own != "" && !blocked {
		return httpcredit.OwnershipResponse{Granted: true, ID: own, TaskID: anchor, AttemptNo: attempt}, nil
	}
	// Fetch tasks stay on their actual-IP Agent. A late DNS binding may
	// requeue once to that Agent; it must not force an active owner to migrate.
	if blocked && req.FetchVersion == 1 {
		return out, nil
	}
	// Fast path: when unblocked and no waiters exist for this IP, acquire without
	// writing/deleting an ephemeral row in http_inflight_waiters.
	hasWaiters := false
	if !blocked {
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM http_inflight_waiters WHERE actual_ip=$1)`, req.IP).Scan(&hasWaiters); err != nil {
			return out, err
		}
		if hasWaiters {
			var preferred bool
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM (SELECT * FROM http_inflight_waiters WHERE actual_ip=$1 ORDER BY enqueue_no LIMIT 1) p WHERE worker_id=$2 AND session_id=$3 AND issuer_nonce=$4 AND task_id=$5 AND attempt_no=$6 AND request_id=$7)`, req.IP, req.WorkerID, req.SessionID, req.Nonce, taskID, req.AttemptNo, req.ID).Scan(&preferred)
			if err != nil {
				return out, err
			}
			if !preferred {
				_, err = tx.Exec(ctx, `INSERT INTO http_inflight_waiters(actual_ip,task_id,attempt_no,worker_id,session_id,issuer_nonce,request_id) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, req.IP, taskID, req.AttemptNo, req.WorkerID, req.SessionID, req.Nonce, req.ID)
				return out, err
			}
		}
	} else {
		// Register every non-owner arrival, including an unowned handoff gap with
		// a preferred waiter. Otherwise later retries could jump earlier arrivals.
		_, err = tx.Exec(ctx, `INSERT INTO http_inflight_waiters(actual_ip,task_id,attempt_no,worker_id,session_id,issuer_nonce,request_id) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, req.IP, taskID, req.AttemptNo, req.WorkerID, req.SessionID, req.Nonce, req.ID)
		if err != nil {
			return out, err
		}
		_, err = tx.Exec(ctx, `UPDATE http_inflight_owners o SET want_yield=true WHERE actual_ip=$1 AND NOT want_yield AND EXISTS(SELECT 1 FROM target_quotas q WHERE q.epoch=o.id AND q.state<>'released')`, req.IP)
		return out, err
	}
	id := req.ID
	_, err = tx.Exec(ctx, `INSERT INTO http_inflight_owners(id,actual_ip,task_id,attempt_no,worker_id,instance_id,session_id,issuer_nonce) SELECT $1,$2,$3,$4,id,instance_id,$6,$7 FROM workers WHERE id=$5 AND session_id=$6`, id, req.IP, taskID, req.AttemptNo, req.WorkerID, req.SessionID, req.Nonce)
	if err == nil {
		var changed pgconn.CommandTag
		changed, err = tx.Exec(ctx, `INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until) SELECT id,task_id,attempt_no,worker_id,instance_id,session_id,host(actual_ip),'http_inflight',1,'active','infinity' FROM http_inflight_owners WHERE id=$1
 ON CONFLICT(task_id,attempt_no,worker_id,session_id,scope,dimension) DO UPDATE SET epoch=EXCLUDED.epoch,state='active',valid_until='infinity',stop_evidence='',released_at=NULL,suspect_since=NULL,revoke_deadline=NULL WHERE target_quotas.state='released'`, id)
		if err == nil && changed.RowsAffected() != 1 {
			err = errors.New("ownership quota remains fenced")
		}
	}
	if err == nil && hasWaiters {
		_, err = tx.Exec(ctx, `DELETE FROM http_inflight_waiters WHERE actual_ip=$1 AND request_id=$2`, req.IP, req.ID)
	}
	return httpcredit.OwnershipResponse{Granted: err == nil, ID: id, TaskID: taskID, AttemptNo: req.AttemptNo}, err
}

func (s *Server) httpOwnership(w http.ResponseWriter, r *http.Request) {
	var req httpcredit.OwnershipRequest
	if err := decodeJSONLimit(w, r, &req, 4096); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	ip, err := netip.ParseAddr(req.IP)
	if err != nil || ip.Zone() != "" || req.FetchVersion < 0 || req.FetchVersion > 1 || req.AttemptNo < 1 || req.Nonce == "" || len(req.Nonce) > 64 || req.ID == "" || len(req.ID) > 64 || strings.HasPrefix(req.ID, legacyHTTPOwnerPrefix) || req.Port < 1 || req.Port > 65535 || req.Host == "" || len(req.Host) > 253 {
		writeError(w, 400, "invalid HTTP ownership identity")
		return
	}
	ip = ip.Unmap()
	req.IP = ip.String()
	req.Host = canonicalTarget(req.Host)
	if !allowedAddress(ip, s.allowLocal) || ip == netip.MustParseAddr("100.100.100.200") {
		writeError(w, 400, "ownership IP is not authorized")
		return
	}
	if err = s.authenticateWorker(r.Context(), req.WorkerID, req.SessionID); err != nil {
		writeError(w, 401, err.Error())
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, 503, "ownership unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	if req.Release {
		if !req.Quiescent || req.ID == "" {
			writeError(w, 400, "quiescence and exact ownership epoch required")
			return
		}
		if err = lockInflightIP(r.Context(), tx, req.IP); err == nil {
			// Reserve even an unacknowledged acquisition ID as a closed tombstone.
			// A delayed acquire can never activate it after this release returns.
			_, err = tx.Exec(r.Context(), `INSERT INTO http_inflight_owners(id,actual_ip,task_id,attempt_no,worker_id,instance_id,session_id,issuer_nonce)
 SELECT $1,$2,$3,$4,id,instance_id,$6,$7 FROM workers WHERE id=$5 AND session_id=$6 ON CONFLICT(id) DO NOTHING`, req.ID, req.IP, r.PathValue("id"), req.AttemptNo, req.WorkerID, req.SessionID, req.Nonce)
			var exact bool
			if err == nil {
				err = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM http_inflight_owners WHERE id=$1 AND actual_ip=$2 AND task_id=$3 AND attempt_no=$4 AND worker_id=$5 AND session_id=$6 AND issuer_nonce=$7)`, req.ID, req.IP, r.PathValue("id"), req.AttemptNo, req.WorkerID, req.SessionID, req.Nonce).Scan(&exact)
			}
			if err == nil && !exact {
				err = errors.New("ownership epoch is stale")
			}
			if err == nil {
				_, err = tx.Exec(r.Context(), `UPDATE target_quotas SET state='released',released_at=COALESCE(released_at,now()),stop_evidence=CASE WHEN state='released' THEN stop_evidence ELSE 'Agent proved HTTP sockets closed and helper pins stopped' END WHERE epoch=$1`, req.ID)
			}
			if err == nil {
				_, err = tx.Exec(r.Context(), `DELETE FROM http_inflight_waiters WHERE actual_ip=$1 AND worker_id=$2 AND session_id=$3 AND issuer_nonce=$4 AND task_id=$5 AND attempt_no=$6 AND request_id=$7`, req.IP, req.WorkerID, req.SessionID, req.Nonce, r.PathValue("id"), req.AttemptNo, req.ID)
			}
		}
		if err != nil {
			writeError(w, 409, err.Error())
			return
		}
		if err = tx.Commit(r.Context()); err != nil {
			writeError(w, 503, "release ownership failed")
			return
		}
		writeJSON(w, 200, httpcredit.OwnershipResponse{Released: true})
		return
	}
	_, _, payload, err := lockHTTPExecution(r.Context(), tx, r.PathValue("id"), httpPermitRequest{WorkerID: req.WorkerID, SessionID: req.SessionID, AttemptNo: req.AttemptNo})
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	if !httpPermitEndpoint(payload, httpPermitRequest{Host: req.Host, Port: req.Port}, ip) {
		writeError(w, 400, "ownership origin does not match task")
		return
	}
	if req.FetchVersion == 1 {
		var p struct {
			Profile string `json:"http_fetch_profile"`
		}
		if json.Unmarshal(payload, &p) != nil || p.Profile != webevidence.FetchProfile {
			writeError(w, 409, "local fetch is not frozen for this task")
			return
		}
		bindingUnchanged := false
		if req.Checkpoint != nil {
			var boundIP string
			if bindReadErr := tx.QueryRow(r.Context(), `SELECT host(connect_ip) FROM http_endpoint_bindings
 WHERE task_id=$1 AND host=$2 AND port=$3 AND attempt_no=$4 AND worker_id=$5 AND session_id=$6`,
				r.PathValue("id"), req.Host, req.Port, req.AttemptNo, req.WorkerID, req.SessionID).Scan(&boundIP); bindReadErr == nil {
				if boundIP != req.IP {
					writeError(w, 409, "HTTP endpoint connect IP changed")
					return
				}
				bindingUnchanged = true
			}
		}
		if !bindingUnchanged {
			bound, bindErr := tx.Exec(r.Context(), `INSERT INTO http_endpoint_bindings(task_id,host,port,attempt_no,worker_id,session_id,connect_ip) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(task_id,host,port) DO UPDATE SET attempt_no=EXCLUDED.attempt_no,worker_id=EXCLUDED.worker_id,session_id=EXCLUDED.session_id,connect_ip=EXCLUDED.connect_ip
 WHERE http_endpoint_bindings.attempt_no<>EXCLUDED.attempt_no OR http_endpoint_bindings.worker_id<>EXCLUDED.worker_id OR http_endpoint_bindings.session_id<>EXCLUDED.session_id OR http_endpoint_bindings.connect_ip=EXCLUDED.connect_ip`, r.PathValue("id"), req.Host, req.Port, req.AttemptNo, req.WorkerID, req.SessionID, req.IP)
			if bindErr != nil || bound.RowsAffected() != 1 {
				writeError(w, 409, "HTTP endpoint connect IP changed")
				return
			}
		}
	}
	if req.Checkpoint != nil {
		c := req.Checkpoint
		if c.ActualSent < 0 || c.LogicalAttempts < c.ActualSent || c.ReusedRequests != nil && *c.ReusedRequests < 0 {
			writeError(w, 400, "invalid fetch checkpoint")
			return
		}
		var exact bool
		err = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM http_inflight_owners o JOIN target_quotas q ON q.epoch=o.id
 WHERE o.id=$1 AND o.actual_ip=$2 AND o.worker_id=$3 AND o.session_id=$4 AND o.issuer_nonce=$5 AND q.state='active')`, req.ID, req.IP, req.WorkerID, req.SessionID, req.Nonce).Scan(&exact)
		if err != nil || !exact {
			writeError(w, 409, "fetch ownership changed")
			return
		}
		_, err = tx.Exec(r.Context(), `INSERT INTO http_fetch_checkpoints(task_id,attempt_no,worker_id,session_id,actual_ip,logical_attempts,actual_sent,reused_requests)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(task_id,attempt_no,worker_id,session_id,actual_ip) DO UPDATE SET
 logical_attempts=GREATEST(http_fetch_checkpoints.logical_attempts,EXCLUDED.logical_attempts),
 actual_sent=GREATEST(http_fetch_checkpoints.actual_sent,EXCLUDED.actual_sent),
 reused_requests=CASE WHEN EXCLUDED.reused_requests IS NULL THEN http_fetch_checkpoints.reused_requests ELSE GREATEST(COALESCE(http_fetch_checkpoints.reused_requests,0),EXCLUDED.reused_requests) END,updated_at=now()`, r.PathValue("id"), req.AttemptNo, req.WorkerID, req.SessionID, req.IP, c.LogicalAttempts, c.ActualSent, c.ReusedRequests)
		if err != nil || tx.Commit(r.Context()) != nil {
			writeError(w, 503, "fetch checkpoint failed")
			return
		}
		writeJSON(w, 200, httpcredit.OwnershipResponse{Granted: true, ID: req.ID, FetchVersion: 1})
		return
	}
	out, err := acquireHTTPInflight(r.Context(), tx, r.PathValue("id"), req)
	if errors.Is(err, errHTTPOwnershipClosed) {
		writeError(w, 409, err.Error())
		return
	}
	if err == nil && out.Granted && req.FetchVersion == 1 {
		out.FetchLanes, err = acquireHTTPFetchLanes(r.Context(), tx, req)
		if errors.Is(err, pgx.ErrNoRows) {
			out.Granted, out.RetryMS, err = false, 100, nil
		} else if err == nil {
			out.FetchVersion = 1
			out.FetchMaxRequests, err = reserveHTTPFetchBudget(r.Context(), tx, r.PathValue("id"), req.AttemptNo, payload)
		}
	}
	if err != nil {
		slog.Error("acquire ownership failed", "task_id", r.PathValue("id"), "error", err)
		writeError(w, 503, "acquire ownership failed")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		slog.Error("acquire ownership commit failed", "task_id", r.PathValue("id"), "error", err)
		writeError(w, 503, "acquire ownership failed")
		return
	}
	writeJSON(w, 200, out)
}

// Each session owns 25 lanes until confirmed worker stop. Adding a node adds
// capacity without moving actual-IP owners or recycling an unknown session.
func acquireHTTPFetchLanes(ctx context.Context, tx pgx.Tx, req httpcredit.OwnershipRequest) ([]int, error) {
	var profile string
	if err := tx.QueryRow(ctx, `SELECT fetch_profile FROM http_cluster_budget WHERE singleton`).Scan(&profile); err != nil {
		return nil, err
	}
	if profile != webevidence.FetchProfile {
		return nil, errors.New("cluster requires drained local-fetch cutover")
	}
	var lanes []int
	err := tx.QueryRow(ctx, `SELECT array_agg(lane ORDER BY lane) FROM http_credit_lanes WHERE owner_worker=$1 AND owner_session=$2 AND owner_nonce=$3`, req.WorkerID, req.SessionID, req.Nonce).Scan(&lanes)
	if err != nil || len(lanes) >= httpcredit.ClusterLanes {
		return lanes, err
	}
	// Serialize new lane allocations on http_cluster_budget only when needed.
	if err := tx.QueryRow(ctx, `SELECT fetch_profile FROM http_cluster_budget WHERE singleton FOR UPDATE`).Scan(&profile); err != nil {
		return nil, err
	}
	if profile != webevidence.FetchProfile {
		return nil, errors.New("cluster requires drained local-fetch cutover")
	}
	err = tx.QueryRow(ctx, `SELECT array_agg(lane ORDER BY lane) FROM http_credit_lanes WHERE owner_worker=$1 AND owner_session=$2 AND owner_nonce=$3`, req.WorkerID, req.SessionID, req.Nonce).Scan(&lanes)
	if err != nil || len(lanes) >= httpcredit.ClusterLanes {
		return lanes, err
	}
	missing := httpcredit.ClusterLanes - len(lanes)
	var free int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM http_credit_lanes WHERE owner_worker IS NULL AND next_at<=clock_timestamp()`).Scan(&free); err != nil {
		return nil, err
	}
	if missing > free {
		// The cluster-budget row above serializes ID allocation. Legacy credit
		// only uses its original range, including after fleet scale-in.
		if _, err = tx.Exec(ctx, `INSERT INTO http_credit_lanes(lane)
 SELECT COALESCE((SELECT max(lane) FROM http_credit_lanes),-1)+n FROM generate_series(1,$1::int) n`, missing-free); err != nil {
			return nil, err
		}
	}
	var added []int
	err = tx.QueryRow(ctx, `WITH free AS (SELECT lane FROM http_credit_lanes WHERE owner_worker IS NULL AND next_at<=clock_timestamp()
 ORDER BY lane LIMIT $4 FOR UPDATE SKIP LOCKED), assigned AS (
 UPDATE http_credit_lanes l SET owner_worker=$1,owner_session=$2,owner_nonce=$3 FROM free WHERE l.lane=free.lane RETURNING l.lane)
 SELECT array_agg(lane ORDER BY lane) FROM assigned`, req.WorkerID, req.SessionID, req.Nonce, missing).Scan(&added)
	return append(lanes, added...), err
}

func (s *Server) httpOwnershipStatus(w http.ResponseWriter, r *http.Request) {
	var req httpcredit.OwnershipStatusRequest
	if err := decodeJSONLimit(w, r, &req, 4096); err != nil || req.Nonce == "" || len(req.Nonce) > 64 {
		writeError(w, 400, "invalid ownership status identity")
		return
	}
	if err := s.authenticateWorker(r.Context(), req.WorkerID, req.SessionID); err != nil {
		writeError(w, 401, err.Error())
		return
	}
	// A reachable owner can also drain an unknown/revoking execution without a
	// competing Agent. This only asks for stop proof; it never releases a quota.
	rows, err := s.db.Query(r.Context(), `SELECT o.id FROM http_inflight_owners o JOIN target_quotas q ON q.epoch=o.id
 WHERE o.worker_id=$1 AND o.session_id=$2 AND o.issuer_nonce=$3 AND o.want_yield AND q.state<>'released'
 UNION
 SELECT o.id FROM target_quotas q JOIN http_inflight_owners o ON o.id=q.epoch
 WHERE q.worker_id=$1 AND q.session_id=$2 AND q.state IN('suspect','revoking') AND o.issuer_nonce=$3`, req.WorkerID, req.SessionID, req.Nonce)
	if err != nil {
		writeError(w, 503, "ownership status unavailable")
		return
	}
	defer rows.Close()
	out := httpcredit.OwnershipStatus{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		out.Yield = append(out.Yield, id)
	}
	if err != nil || rows.Err() != nil {
		writeError(w, 503, "ownership status unavailable")
		return
	}
	writeJSON(w, 200, out)
}

// Old callers cannot report socket completion. Keep their implicit ownership
// until confirmed worker stop; upgraded callers acquire/release separately.
func legacyHTTPInflight(ctx context.Context, tx pgx.Tx, taskID string, req httpPermitRequest) (bool, error) {
	if req.OwnershipVersion == httpcredit.OwnershipVersion {
		var capable bool
		err := tx.QueryRow(ctx, `SELECT COALESCE(spec->>'http_ownership_version','0')='1' FROM workers WHERE id=$1 AND session_id=$2`, req.WorkerID, req.SessionID).Scan(&capable)
		if err != nil {
			return false, err
		}
		if !capable {
			return false, errors.New("HTTP ownership protocol was not negotiated")
		}
		return true, nil
	}
	nonce := "legacy-" + req.SessionID
	if req.Credit != nil {
		nonce = req.Credit.IssuerNonce
	}
	out, err := acquireHTTPInflight(ctx, tx, taskID, httpcredit.OwnershipRequest{IP: req.ConnectIP, WorkerID: req.WorkerID, SessionID: req.SessionID, AttemptNo: req.AttemptNo, Nonce: nonce})
	return out.Granted, err
}
