package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

const (
	httpBudgetRPS      = 10
	httpClusterRPS     = 250
	httpPermitLifetime = 500 * time.Millisecond
	browserMaxRequests = 96
)

// Admission is paced at 10 grants/second/IP and 250/second/cluster, burst one. A worker must
// begin the request before its conservative local permit deadline. With the
// 500ms lifetime, request starts may bunch: this is not exact wire-arrival RPS.
// Storage is one row/IP plus one high-water receipt/task, never one row/request.
const httpBudgetSchema = `
CREATE TABLE IF NOT EXISTS http_ip_budgets (
 connect_ip inet PRIMARY KEY,
 next_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS http_ip_budgets_next_idx ON http_ip_budgets(next_at);
CREATE TABLE IF NOT EXISTS http_permit_receipts (
 task_id text PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
 attempt_no integer NOT NULL,
 worker_id text NOT NULL,
 session_id text NOT NULL,
 request_seq bigint NOT NULL CHECK(request_seq>0),
 connect_ip inet NOT NULL,
 host text NOT NULL,
 port integer NOT NULL,
 granted_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 grant_count integer NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS http_cluster_budget (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 next_at timestamptz NOT NULL DEFAULT 'epoch'
);
INSERT INTO http_cluster_budget(singleton) VALUES(true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS http_endpoint_bindings (
 task_id text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 host text NOT NULL,port integer NOT NULL,
 attempt_no integer NOT NULL,worker_id text NOT NULL,session_id text NOT NULL,
 connect_ip inet NOT NULL,
 PRIMARY KEY(task_id,host,port)
);
CREATE INDEX IF NOT EXISTS http_endpoint_bindings_ip_idx ON http_endpoint_bindings(host(connect_ip),task_id);` + pocReceiptSchema

type httpPermitRequest struct {
	OwnershipVersion int                 `json:"ownership_version,omitempty"`
	Credit           *httpcredit.Request `json:"credit,omitempty"`
	Count            int                 `json:"count,omitempty"`
	Segment          int                 `json:"segment,omitempty"`
	WorkerID         string              `json:"worker_id"`
	SessionID        string              `json:"session_id"`
	AttemptNo        int                 `json:"attempt_no"`
	RequestID        string              `json:"request_id"`
	ConnectIP        string              `json:"connect_ip"`
	Host             string              `json:"host"`
	Port             int                 `json:"port"`
	// LeadMS is negotiated out of band in the query string so a Control that
	// strictly rejects unknown JSON fields never sees a new body key.
	LeadMS int64 `json:"-"`
	// ArrivalVersion similarly selects the optional arrival/completion stamps
	// only for Agents whose claim advertised the capability.
	ArrivalVersion int `json:"-"`
}

type httpPermitResponse struct {
	CreditVersion int               `json:"credit_lease_version,omitempty"`
	Credit        *httpcredit.Lease `json:"credit,omitempty"`
	Settled       bool              `json:"settled,omitempty"`
	GrantCount    int               `json:"grant_count,omitempty"`
	IntervalMS    int64             `json:"interval_ms,omitempty"`
	Granted       bool              `json:"granted"`
	ServerTime    time.Time         `json:"server_time"`
	// ServerArrival is sampled before any grant row lock; ServerCompleted is
	// sampled after the ledger commit. Either is omitted for legacy Agents.
	ServerArrival   time.Time `json:"server_arrival,omitempty"`
	ServerCompleted time.Time `json:"server_completed,omitempty"`
	ValidUntil      time.Time `json:"valid_until,omitempty"`
	RetryAfterMS    int64     `json:"retry_after_ms,omitempty"`
	RateRPS         int       `json:"rate_rps"`
	ClusterRPS      int       `json:"cluster_rps"`
	Burst           int       `json:"burst"`
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *Server) httpPermit(w http.ResponseWriter, r *http.Request) {
	var req httpPermitRequest
	if err := decodeJSONLimit(w, r, &req, 4096); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if req.Count < 0 || req.Count > 10 {
		writeError(w, 400, "count must be between 0 and 10")
		return
	}
	query := r.URL.Query()
	if query.Has("clock_version") || query.Has("lead_ms") {
		if query.Get("clock_version") != strconv.Itoa(httpcredit.ClockVersion) {
			writeError(w, 400, "unsupported HTTP clock version")
			return
		}
		lead, leadErr := int64(0), error(nil)
		if query.Has("lead_ms") {
			lead, leadErr = strconv.ParseInt(query.Get("lead_ms"), 10, 64)
		}
		if leadErr != nil || lead < 0 || lead > httpcredit.ClockMaxLead.Milliseconds() {
			writeError(w, 400, "lead_ms must be within the existing one-second bound")
			return
		}
		req.LeadMS = lead
	}
	if query.Has("arrival_version") {
		if query.Get("clock_version") != strconv.Itoa(httpcredit.ClockVersion) || query.Get("arrival_version") != strconv.Itoa(httpcredit.ClockArrivalVersion) {
			writeError(w, 400, "unsupported HTTP arrival version")
			return
		}
		req.ArrivalVersion = httpcredit.ClockArrivalVersion
	}
	seq, err := strconv.ParseInt(req.RequestID, 10, 64)
	ip, ipErr := netip.ParseAddr(req.ConnectIP)
	if err != nil || seq < 1 || strconv.FormatInt(seq, 10) != req.RequestID || ipErr != nil || ip.Zone() != "" || req.AttemptNo < 1 || req.Port < 1 || req.Port > 65535 || len(req.Host) > 253 || req.Host == "" {
		writeError(w, 400, "positive decimal request_id, attempt_no and valid connect_ip/host/port are required")
		return
	}
	ip = ip.Unmap()
	req.ConnectIP = ip.String()
	req.Host = canonicalTarget(req.Host)
	if !allowedAddress(ip, s.allowLocal) || ip == netip.MustParseAddr("100.100.100.200") {
		writeError(w, 400, "connect IP is not authorized")
		return
	}
	if err = s.authenticateWorker(r.Context(), req.WorkerID, req.SessionID); err != nil {
		writeError(w, 401, err.Error())
		return
	}
	// Endpoint origin and any pinned IP are checked before acquiring locks.
	// Unpinned domain IPs rely on authenticated Agents' address-policy validation;
	// the first IP binding is then fixed for this execution/origin below.
	var payload []byte
	err = s.db.QueryRow(r.Context(), `SELECT payload FROM tasks WHERE id=$1 AND type IN('http','poc','service') AND worker_id=$2 AND session_id=$3 AND attempt_no=$4 AND (state='leased' AND lease_until>clock_timestamp() OR $5 AND state='completed')`, r.PathValue("id"), req.WorkerID, req.SessionID, req.AttemptNo, req.Credit != nil && req.Credit.LeaseID != "" && req.Credit.SessionPool).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, 409, "HTTP execution is stale")
		return
	}
	if err != nil {
		writeError(w, 503, "load HTTP execution failed")
		return
	}
	if !httpPermitEndpoint(payload, req, ip) {
		writeError(w, 400, "connect IP, host and port do not match an authorized task endpoint")
		return
	}
	var out httpPermitResponse
	var status int
	if req.Credit != nil {
		out, status, err = s.admitHTTPCredit(r.Context(), r.PathValue("id"), req, seq)
	} else {
		out, status, err = s.admitHTTP(r.Context(), r.PathValue("id"), req, seq)
	}
	if err != nil {
		if status < 400 {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func httpPermitEndpoint(payload []byte, req httpPermitRequest, ip netip.Addr) bool {
	var p struct {
		Endpoints []taskEndpoint `json:"endpoints"`
		Endpoint  *taskEndpoint  `json:"endpoint"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return false
	}
	if p.Endpoint != nil {
		p.Endpoints = append(p.Endpoints, *p.Endpoint)
	}
	for _, ep := range p.Endpoints {
		base, err := endpointBaseURL(ep)
		if err != nil || canonicalTarget(base.Hostname()) != req.Host || urlPortNumber(base) != req.Port {
			continue
		}
		if ep.IP != "" {
			assigned, err := netip.ParseAddr(ep.IP)
			if err == nil && assigned.Unmap() == ip {
				return true
			}
			continue
		}
		if assigned, err := netip.ParseAddr(base.Hostname()); err == nil {
			if assigned.Unmap() == ip {
				return true
			}
			continue
		}
		// Cooperative authenticated Agent owns DNS and validates the address.
		return true
	}
	return false
}

func (s *Server) admitHTTP(ctx context.Context, taskID string, req httpPermitRequest, seq int64) (httpPermitResponse, int, error) {
	out := httpPermitResponse{RateRPS: httpBudgetRPS, ClusterRPS: httpClusterRPS, Burst: 1, CreditVersion: httpcredit.Version}
	if req.Count < 0 || req.Count > 10 {
		return out, 400, errors.New("count must be between 0 and 10")
	}
	grantCount := max(1, req.Count)
	ipInterval := time.Second / httpBudgetRPS
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, 503, errors.New("HTTP admission unavailable")
	}
	defer tx.Rollback(ctx)
	lease, rate, _, err := lockHTTPExecution(ctx, tx, taskID, req)
	if err != nil {
		return out, 409, err
	}
	owned, ownerErr := legacyHTTPInflight(ctx, tx, taskID, req)
	if ownerErr != nil {
		return out, 409, ownerErr
	}
	if !owned {
		out.RetryAfterMS = 100
		return out, 200, tx.Commit(ctx)
	}
	// Different IP requests within one task still share one monotonic ID stream.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1935894901,hashtext($1))`, taskID); err != nil {
		return out, 503, errors.New("lock HTTP execution failed")
	}
	// One binding per task endpoint; a changed DNS answer cannot distribute an
	// execution over arbitrarily many fresh IP buckets. A new execution may bind.
	bound, bindErr := tx.Exec(ctx, `INSERT INTO http_endpoint_bindings(task_id,host,port,attempt_no,worker_id,session_id,connect_ip) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(task_id,host,port) DO UPDATE SET attempt_no=EXCLUDED.attempt_no,worker_id=EXCLUDED.worker_id,session_id=EXCLUDED.session_id,connect_ip=EXCLUDED.connect_ip
 WHERE http_endpoint_bindings.attempt_no<>EXCLUDED.attempt_no OR http_endpoint_bindings.worker_id<>EXCLUDED.worker_id OR http_endpoint_bindings.session_id<>EXCLUDED.session_id OR http_endpoint_bindings.connect_ip=EXCLUDED.connect_ip`, taskID, req.Host, req.Port, req.AttemptNo, req.WorkerID, req.SessionID, req.ConnectIP)
	if bindErr != nil {
		return out, 503, errors.New("bind HTTP endpoint failed")
	}
	if bound.RowsAffected() != 1 {
		return out, 409, errors.New("HTTP endpoint connect IP changed within this execution")
	}
	var old httpPermitRequest
	var oldSeq int64
	var oldCredit bool
	var grantedAt, validUntil time.Time
	err = tx.QueryRow(ctx, `SELECT attempt_no,worker_id,session_id,request_seq,host(connect_ip),host,port,granted_at,valid_until,grant_count,credit_lease FROM http_permit_receipts WHERE task_id=$1`, taskID).Scan(&old.AttemptNo, &old.WorkerID, &old.SessionID, &oldSeq, &old.ConnectIP, &old.Host, &old.Port, &grantedAt, &validUntil, &old.Count, &oldCredit)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, 503, errors.New("read HTTP receipt failed")
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ServerTime); err != nil {
		return out, 503, err
	}
	if !lease.After(out.ServerTime) || !rate.After(out.ServerTime) {
		return out, 409, errors.New("HTTP execution expired while awaiting admission")
	}
	if old.AttemptNo == req.AttemptNo && old.WorkerID == req.WorkerID && old.SessionID == req.SessionID && seq <= oldSeq {
		if oldCredit || old.Count > 10 || seq != oldSeq || old.ConnectIP != req.ConnectIP || old.Host != req.Host || old.Port != req.Port || !validUntil.After(out.ServerTime) || validUntil.After(lease) || validUntil.After(rate) {
			return out, 409, errors.New("HTTP request_id is superseded, changed or expired")
		}
		out.Granted = true
		out.ValidUntil = validUntil
		out.GrantCount, out.IntervalMS = old.Count, ipInterval.Milliseconds()
		return out, 200, tx.Commit(ctx)
	}
	var full fullHTTPPayload
	var taskPayload []byte
	if err = tx.QueryRow(ctx, `SELECT payload FROM tasks WHERE id=$1`, taskID).Scan(&taskPayload); err != nil {
		return out, 503, err
	}
	if json.Unmarshal(taskPayload, &full) != nil {
		return out, 503, errors.New("invalid HTTP payload")
	}
	var browser webevidence.BrowserAssignment
	_ = json.Unmarshal(taskPayload, &browser)
	if browser.Phase == "browser" && (browser.BrowserRequestsUsed >= browserMaxRequests || browser.BrowserDeadline.IsZero() || !browser.BrowserDeadline.After(out.ServerTime)) {
		return out, 409, errors.New("browser cumulative budget or deadline exhausted")
	}
	if browser.Phase == "browser" {
		grantCount = min(grantCount, browserMaxRequests-browser.BrowserRequestsUsed)
	}
	if full.Profile == webevidence.FullProfile {
		if full.Progress != nil && req.Segment > full.Progress.ReservedSegment {
			reserveHTTPFullSegment(full.Progress, req.Segment)
		}
		if full.Progress == nil || full.Progress.RequestsUsed >= full.Progress.MaxRequests || full.Progress.SegmentRequestLimit <= 0 || full.Progress.SegmentRequestsUsed >= full.Progress.SegmentRequestLimit || !full.Progress.Deadline.After(out.ServerTime) || req.Segment < 1 || req.Segment > full.Progress.MaxSegments || req.Segment < full.Progress.Segment {
			return out, 409, errors.New("full HTTP cumulative budget, deadline or segment exhausted")
		}
		grantCount = min(grantCount, full.Progress.MaxRequests-full.Progress.RequestsUsed, full.Progress.SegmentRequestLimit-full.Progress.SegmentRequestsUsed)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO http_ip_budgets(connect_ip,next_at) VALUES($1,'epoch') ON CONFLICT DO NOTHING`, req.ConnectIP); err != nil {
		return out, 503, err
	}
	var next time.Time
	if err = tx.QueryRow(ctx, `SELECT next_at FROM http_ip_budgets WHERE connect_ip=$1 FOR UPDATE`, req.ConnectIP).Scan(&next); err != nil {
		return out, 503, err
	}
	var clusterNext time.Time
	var fetchProfile string
	if err = tx.QueryRow(ctx, `SELECT next_at,fetch_profile FROM http_cluster_budget WHERE singleton FOR UPDATE`).Scan(&clusterNext, &fetchProfile); err != nil {
		return out, 503, err
	}
	if fetchProfile != "" {
		return out, 409, errors.New("cluster requires Agent local fetch")
	}
	// Legacy admissions wait out credit lanes; existing single-grant semantics
	// cannot share their short validity windows with a leased lane.
	var creditNext time.Time
	if err = tx.QueryRow(ctx, `SELECT COALESCE(max(next_at),'epoch'::timestamptz) FROM http_credit_lanes`).Scan(&creditNext); err != nil {
		return out, 503, err
	}
	if creditNext.After(next) {
		next = creditNext
	}
	if clusterNext.After(next) {
		next = clusterNext
	}
	// Refresh DB time after a potentially contended lock. Never sleep in a tx.
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ServerTime); err != nil {
		return out, 503, err
	}
	if next.After(out.ServerTime) {
		out.RetryAfterMS = min(int64(5000), max(int64(1), (next.Sub(out.ServerTime).Microseconds()+999)/1000))
		return out, 200, tx.Commit(ctx)
	}
	if !lease.After(out.ServerTime) || !rate.After(out.ServerTime) {
		return out, 409, errors.New("HTTP execution expired while awaiting admission")
	}
	limit := minTime(lease, rate)
	if browser.Phase == "browser" {
		limit = minTime(limit, browser.BrowserDeadline)
	}
	if full.Profile == webevidence.FullProfile {
		limit = minTime(limit, full.Progress.Deadline)
	}
	if !limit.After(out.ServerTime) {
		return out, 409, errors.New("HTTP execution deadline exhausted")
	}
	for grantCount > 1 && out.ServerTime.Add(time.Duration(grantCount-1)*ipInterval+httpPermitLifetime).After(limit) {
		grantCount--
	}
	if full.Profile == webevidence.FullProfile {
		full.Progress.RequestsUsed += grantCount
		full.Progress.SegmentRequestsUsed += grantCount
		full.Progress.Segment = max(full.Progress.Segment, req.Segment)
		progress, _ := json.Marshal(full.Progress)
		if _, err = tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$2::jsonb) WHERE id=$1`, taskID, progress); err != nil {
			return out, 503, err
		}
	}
	if browser.Phase == "browser" {
		browser.BrowserRequestsUsed += grantCount
		if _, err = tx.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{browser_requests_used}',to_jsonb($2::int)) WHERE id=$1`, taskID, browser.BrowserRequestsUsed); err != nil {
			return out, 503, err
		}
	}
	out.Granted = true
	out.GrantCount, out.IntervalMS = grantCount, ipInterval.Milliseconds()
	out.ValidUntil = minTime(limit, out.ServerTime.Add(time.Duration(grantCount-1)*ipInterval+httpPermitLifetime))
	if _, err = tx.Exec(ctx, `UPDATE http_ip_budgets SET next_at=$2 WHERE connect_ip=$1`, req.ConnectIP, out.ServerTime.Add(time.Duration(grantCount)*ipInterval)); err != nil {
		return out, 503, err
	}
	if _, err = tx.Exec(ctx, `UPDATE http_cluster_budget SET next_at=$1 WHERE singleton`, out.ServerTime.Add(time.Duration(grantCount)*(time.Second/httpClusterRPS))); err != nil {
		return out, 503, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO http_permit_receipts(task_id,attempt_no,worker_id,session_id,request_seq,connect_ip,host,port,granted_at,valid_until,grant_count,credit_lease) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,false)
 ON CONFLICT(task_id) DO UPDATE SET attempt_no=EXCLUDED.attempt_no,worker_id=EXCLUDED.worker_id,session_id=EXCLUDED.session_id,request_seq=EXCLUDED.request_seq,connect_ip=EXCLUDED.connect_ip,host=EXCLUDED.host,port=EXCLUDED.port,granted_at=EXCLUDED.granted_at,valid_until=EXCLUDED.valid_until,grant_count=EXCLUDED.grant_count,credit_lease=false`, taskID, req.AttemptNo, req.WorkerID, req.SessionID, seq, req.ConnectIP, req.Host, req.Port, out.ServerTime, out.ValidUntil, grantCount)
	if err != nil {
		return out, 503, err
	}
	return out, 200, tx.Commit(ctx)
}

// HTTPBudgetStatus is the read-only HTTP admission section of scheduler status.
func (s *Server) HTTPBudgetStatus(ctx context.Context) (map[string]any, error) {
	var activeIPs, receipts int64
	var nodes int
	var profile string
	err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM http_ip_budgets WHERE next_at>clock_timestamp()-interval '1 minute'),
 (SELECT count(*) FROM http_permit_receipts WHERE valid_until>clock_timestamp()),fetch_profile,
 (SELECT count(*) FROM workers w WHERE status IN('ready','running') AND NOT maintenance AND last_heartbeat>now()-interval '45 seconds'
 AND spec->>'http_fetch_version'='1' AND NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.worker_id=w.id AND q.state IN('suspect','revoking')))
 FROM http_cluster_budget WHERE singleton`).Scan(&activeIPs, &receipts, &profile, &nodes)
	clusterRPS := httpClusterRPS
	if profile == webevidence.FetchProfile {
		clusterRPS *= nodes
	}
	return map[string]any{"per_connect_ip_rps": httpBudgetRPS, "fast_nomiss_max_ip_rps": 25, "cluster_rps": clusterRPS, "fetch_node_rps": httpClusterRPS, "active_fetch_nodes": nodes, "admission_burst": 1, "permit_lifetime_ms": httpPermitLifetime.Milliseconds(), "active_connect_ips": activeIPs, "unexpired_permit_receipts": receipts, "enforcement": "cooperative_request_admission"}, err
}
