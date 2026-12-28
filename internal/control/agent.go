package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"scanplatform/internal/httpcredit"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

const (
	controlLockID                     int64  = 0x5343414e
	workerClaimLockNamespace          int32  = 0x53434e
	originalNucleiExecutionProfileSQL string = "('http-basic-v1','tcp-basic-v1','ssl-basic-v1','dns-basic-v1')"
)

func (s *Server) registerWorker(w http.ResponseWriter, r *http.Request) {
	var request struct {
		InstanceID   string          `json:"instance_id"`
		Hostname     string          `json:"hostname"`
		AgentVersion string          `json:"agent_version"`
		SessionID    string          `json:"session_id"`
		AZ           string          `json:"az"`
		Spec         json.RawMessage `json:"spec"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	request.InstanceID = strings.TrimSpace(request.InstanceID)
	request.Hostname = strings.TrimSpace(request.Hostname)
	request.SessionID = strings.TrimSpace(request.SessionID)
	if request.InstanceID == "" || request.Hostname == "" || request.SessionID == "" ||
		len(request.InstanceID) > 200 || len(request.Hostname) > 255 || len(request.SessionID) > 200 {
		writeError(w, http.StatusBadRequest, "instance_id, hostname, and session_id are required and bounded")
		return
	}
	if len(request.Spec) == 0 {
		request.Spec = json.RawMessage(`{}`)
	}
	var object map[string]any
	if json.Unmarshal(request.Spec, &object) != nil {
		writeError(w, http.StatusBadRequest, "spec must be a JSON object")
		return
	}
	// Registration and heartbeat use the same optional runtime diagnostics.
	// Preserve unrelated spec fields, and do not infer new readiness from legacy
	// browser_ready alone.
	var browserStatus webevidence.BrowserCapability
	if json.Unmarshal(request.Spec, &browserStatus) != nil || !validBrowserCapability(&browserStatus) {
		writeError(w, http.StatusBadRequest, "invalid browser runtime status")
		return
	}
	if object != nil {
		browserStatus.Summarize()
		object["browser_ready"] = browserStatus.Ready
		object["browser_version"] = browserStatus.Version
		object["browser_unavailable_reason"] = browserStatus.UnavailableReason
		request.Spec, _ = json.Marshal(object)
	}
	workerToken, proposedID := newToken(), newID()
	tokenHash := sha256.Sum256([]byte(workerToken))
	var workerID string
	err := s.db.QueryRow(r.Context(), `INSERT INTO workers
		(id,instance_id,hostname,status,agent_version,session_id,token_hash,az,spec)
		VALUES ($1,$2,$3,CASE WHEN (SELECT enabled FROM worker_pool WHERE singleton) THEN 'ready' ELSE 'draining' END,$4,$5,$6,$7,$8)
		ON CONFLICT (instance_id) DO UPDATE SET hostname=EXCLUDED.hostname,status=EXCLUDED.status,
		agent_version=EXCLUDED.agent_version,session_id=EXCLUDED.session_id,token_hash=EXCLUDED.token_hash,
		last_heartbeat=now(),current_task_id=NULL,az=EXCLUDED.az,spec=EXCLUDED.spec,metrics='{}'::jsonb
		RETURNING id`, proposedID, request.InstanceID, request.Hostname, request.AgentVersion,
		request.SessionID, tokenHash[:], request.AZ, request.Spec).Scan(&workerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "register worker failed")
		return
	}
	s.startMaintenance()
	writeJSON(w, http.StatusOK, map[string]any{"worker_id": workerID, "worker_token": workerToken, "heartbeat_seconds": heartbeatInterval, "pipeline_version": 1, "claim_wait_version": 1})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	var request struct {
		BrowserStatus *webevidence.BrowserCapability `json:"browser_status,omitempty"`
		NucleiStatus  *struct {
			Ready   bool   `json:"ready"`
			Version string `json:"version,omitempty"`
		} `json:"nuclei_status,omitempty"`
		WorkerID      string          `json:"worker_id"`
		SessionID     string          `json:"session_id"`
		CurrentTaskID string          `json:"current_task_id"`
		Status        string          `json:"status"`
		TerminationAt *time.Time      `json:"termination_at"`
		Metrics       json.RawMessage `json:"metrics"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authenticateWorker(r.Context(), request.WorkerID, request.SessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if request.Status != "ready" && request.Status != "running" && request.Status != "draining" {
		writeError(w, http.StatusBadRequest, "status must be ready, running, or draining")
		return
	}
	metrics, err := validateWorkerMetrics(request.Metrics)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	metricsJSON, _ := json.Marshal(metrics)
	var browserStatusJSON []byte
	if request.BrowserStatus != nil {
		if !validBrowserCapability(request.BrowserStatus) {
			writeError(w, 400, "browser status exceeds bounds")
			return
		}
		request.BrowserStatus.Summarize()
		browserStatusJSON, _ = json.Marshal(request.BrowserStatus)
	}
	var nucleiSpecJSON []byte
	if request.NucleiStatus != nil {
		ver := strings.TrimSpace(request.NucleiStatus.Version)
		if len(ver) > 128 {
			writeError(w, 400, "nuclei version exceeds bounds")
			return
		}
		nucleiSpec := map[string]any{"nuclei_ready": request.NucleiStatus.Ready}
		if ver != "" {
			nucleiSpec["nuclei_version"] = ver
		}
		nucleiSpecJSON, _ = json.Marshal(nucleiSpec)
	}
	pool, err := s.loadPool(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	action, reason := "continue", ""
	status := request.Status
	var forcedReason, forcedDeadline string
	if err := s.db.QueryRow(r.Context(), `SELECT COALESCE(spec->>'drain_reason',''),COALESCE(spec->>'termination_at','')
		FROM workers WHERE id=$1 AND session_id=$2`, request.WorkerID, request.SessionID).Scan(&forcedReason, &forcedDeadline); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	clearStaleManualDrain := false
	if pool.Provider == "manual" && pool.Enabled && forcedReason == "worker pool disabled" && forcedDeadline == "" {
		forcedReason = ""
		clearStaleManualDrain = true
	}
	if forcedReason != "" {
		action, reason, status = "drain", forcedReason, "draining"
	} else if !pool.Enabled {
		action, reason, status = "drain", "worker pool disabled", "draining"
	} else if request.TerminationAt != nil {
		action, reason, status = "drain", "instance termination scheduled", "draining"
	}
	stopTaskIDs := make([]string, 0)
	rows, err := s.db.Query(r.Context(), `SELECT t.id FROM tasks t
		WHERE t.worker_id=$1 AND t.session_id=$2
		AND (t.state='cancelled' OR (t.state='leased' AND t.lease_until <= now()))`,
		request.WorkerID, request.SessionID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	for rows.Next() {
		var taskID string
		if err := rows.Scan(&taskID); err != nil {
			rows.Close()
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		stopTaskIDs = append(stopTaskIDs, taskID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	rows.Close()
	if request.CurrentTaskID != "" {
		var isCurrent bool
		err := s.db.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM tasks WHERE id=$1 AND worker_id=$2
			AND session_id=$3 AND state='leased' AND lease_until > now())`, request.CurrentTaskID, request.WorkerID, request.SessionID).Scan(&isCurrent)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		if !isCurrent && !contains(stopTaskIDs, request.CurrentTaskID) {
			stopTaskIDs = append(stopTaskIDs, request.CurrentTaskID)
		}
	}
	// A present status replaces the entire capability group, including optional
	// diagnostics omitted by JSON encoding when a runtime recovers.
	result, err := s.db.Exec(r.Context(), `UPDATE workers SET status=$1,last_heartbeat=now(),current_task_id=NULLIF($2,''),metrics=$5,
		spec=CASE WHEN $8::jsonb IS NULL THEN
			CASE WHEN $6::jsonb IS NULL THEN CASE WHEN $7 THEN spec-'drain_reason'-'termination_at' ELSE spec END
			ELSE ((CASE WHEN $7 THEN spec-'drain_reason'-'termination_at' ELSE spec END)-'browser_ready'-'browser_version'-'browser_unavailable_reason'-'js_dom_runtime'-'screenshot_runtime')||$6::jsonb END
		ELSE
			((CASE WHEN $6::jsonb IS NULL THEN CASE WHEN $7 THEN spec-'drain_reason'-'termination_at' ELSE spec END
			ELSE ((CASE WHEN $7 THEN spec-'drain_reason'-'termination_at' ELSE spec END)-'browser_ready'-'browser_version'-'browser_unavailable_reason'-'js_dom_runtime'-'screenshot_runtime')||$6::jsonb END)-'nuclei_ready'-'nuclei_version')||$8::jsonb
		END
		WHERE id=$3 AND session_id=$4`, status, request.CurrentTaskID, request.WorkerID, request.SessionID, metricsJSON, browserStatusJSON, clearStaleManualDrain, nucleiSpecJSON)
	if err != nil || result.RowsAffected() != 1 {
		writeError(w, http.StatusInternalServerError, "record heartbeat failed")
		return
	}
	response := map[string]any{"action": action, "control_generation": pool.Generation, "reason": reason, "stop_task_ids": stopTaskIDs}
	response["prefer_service"] = false
	if action == "continue" {
		pressure := s.servicePressureSnapshot(r.Context())
		response["prefer_service"] = pressure.Available && pressure.PreferService
	}
	response["preference_ttl_seconds"] = servicePreferenceTTL
	if request.TerminationAt != nil {
		response["stop_deadline"] = request.TerminationAt.UTC()
	} else if forcedDeadline != "" {
		if deadline, err := time.Parse(time.RFC3339, forcedDeadline); err == nil {
			response["stop_deadline"] = deadline.UTC()
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func validBrowserCapability(status *webevidence.BrowserCapability) bool {
	if len(status.Version) > 128 || len(status.UnavailableReason) > 512 {
		return false
	}
	for _, item := range []*webevidence.RendererCapability{status.JSDOM, status.Screenshot} {
		if item == nil {
			continue
		} // Old Agents do not provide separate runtimes.
		if item.Engine != "chrome" && item.Engine != "obscura" && item.Engine != "invalid" {
			return false
		}
		if item.Engine == "invalid" && item.Ready {
			return false
		}
		if len(item.Version) > 128 || len(item.UnavailableReason) > 512 {
			return false
		}
	}
	return true
}

var workerMetricLimits = map[string]float64{
	"active_tasks":           1000,
	"cpu_percent":            100,
	"mem_total_mib":          1_000_000_000,
	"mem_available_mib":      1_000_000_000,
	"agent_rss_mib":          1_000_000_000,
	"masscan_rss_mib":        1_000_000_000,
	"peak_cpu_percent":       100,
	"peak_agent_rss_mib":     1_000_000_000,
	"peak_masscan_rss_mib":   1_000_000_000,
	"min_mem_available_mib":  1_000_000_000,
	"tools_rss_mib":          1_000_000_000,
	"peak_tools_rss_mib":     1_000_000_000,
	"nmap_rss_mib":           1_000_000_000,
	"httpx_rss_mib":          1_000_000_000,
	"web_probe_rss_mib":      1_000_000_000,
	"fingerprint_rss_mib":    1_000_000_000,
	"nuclei_rss_mib":         1_000_000_000,
	"tools_processes":        1000,
	"masscan_processes":      1000,
	"nmap_processes":         1000,
	"httpx_processes":        1000,
	"web_probe_processes":    1000,
	"fingerprint_processes":  1000,
	"nuclei_processes":       1000,
	"connection_slots_used":  1_000_000,
	"connection_slots_limit": 1_000_000,
	"upload_queued_bytes":    1_000_000_000,
	"admission_paused":       1,
	"browser_ready":          1, "browser_processes": 1000, "browser_rss_mib": 1_000_000_000, "browser_cpu_percent": 1_000_000,

	"idle_helpers_reclaimed_total": 1_000_000_000,
	"browser_memory_paused":        1,
}

func validateWorkerMetrics(raw json.RawMessage) (map[string]float64, error) {
	metrics := make(map[string]float64)
	if len(raw) == 0 || string(raw) == "null" {
		return metrics, nil
	}
	if len(raw) > 4096 {
		return nil, errors.New("metrics exceeds 4096 bytes")
	}
	// Reject null values instead of decoding them as a healthy zero.
	var values map[string]*float64
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, errors.New("metrics must be a numeric JSON object")
	}
	for name, number := range values {
		if number == nil {
			return nil, errors.New("metrics must be a numeric JSON object")
		}
		value := *number
		limit, allowed := workerMetricLimits[name]
		if !allowed {
			return nil, fmt.Errorf("unsupported metrics field %q", name)
		}
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > limit {
			return nil, fmt.Errorf("metrics field %q is out of range", name)
		}
		integer := name == "active_tasks" || strings.HasSuffix(name, "_processes") ||
			strings.HasPrefix(name, "connection_slots_") || name == "upload_queued_bytes" || name == "admission_paused" ||
			name == "idle_helpers_reclaimed_total" || name == "browser_memory_paused"
		if integer && value != math.Trunc(value) {
			return nil, fmt.Errorf("metrics field %q must be an integer", name)
		}
		metrics[name] = value
	}
	return metrics, nil
}

func (s *Server) claimTaskOnce(w http.ResponseWriter, r *http.Request) {
	var request struct {
		WorkerID                   string   `json:"worker_id"`
		SessionID                  string   `json:"session_id"`
		RequestID                  string   `json:"request_id"`
		TransientEmptyClaims       bool     `json:"transient_empty_claims"`
		ConcurrentConnect          bool     `json:"concurrent_connect"`
		ConcurrentServiceHTTP      bool     `json:"concurrent_service_http"`
		Types                      []string `json:"types"`
		UseRuleSets                bool     `json:"use_rule_sets"`
		SupportsHTTPXCFF           bool     `json:"supports_httpx_cff"`
		SupportsNucleiHTTPOriginal bool     `json:"supports_nuclei_http_original"`
		NucleiClusterProfile       string   `json:"nuclei_cluster_profile"`
		SupportsNucleiHTTPBatch    bool     `json:"supports_nuclei_http_batch"`
		SupportsPortRanges         bool     `json:"supports_port_ranges"`
		SupportsConfirmedStop      bool     `json:"supports_confirmed_stop"`
		SupportsHTTPRequestBudget  bool     `json:"supports_http_request_budget"`
		PortStartReserved          bool     `json:"port_start_reserved"`
		ServiceProfile             string   `json:"service_profile"`
		WebExecutionProfile        string   `json:"web_execution_profile"`
		HTTPPhase                  string   `json:"http_phase"`
		WebBrowserProfile          string   `json:"web_browser_profile"`
		SupportsWebScanOptions     bool     `json:"supports_web_scan_options"`
		PassiveMatcherProfile      string   `json:"passive_matcher_profile"`
		WebEvidenceProfile         string   `json:"web_evidence_profile"`
		WebEnrichmentProfile       string   `json:"web_enrichment_profile"`
		FingerprintBundleSchema    string   `json:"fingerprint_bundle_schema"`
		FingerprintBundle          string   `json:"fingerprint_bundle"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authenticateWorker(r.Context(), request.WorkerID, request.SessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if request.RequestID == "" || len(request.RequestID) > 200 {
		writeError(w, http.StatusBadRequest, "request_id is required and must not exceed 200 characters")
		return
	}
	if request.HTTPPhase != "" && request.HTTPPhase != "browser" {
		writeError(w, 400, "unsupported HTTP phase")
		return
	}
	if !webevidence.ValidPassiveMatcherProfile(request.PassiveMatcherProfile) {
		writeError(w, 400, "unsupported passive_matcher_profile capability")
		return
	}
	if request.HTTPPhase == "browser" && request.WebBrowserProfile != webevidence.BrowserProfile {
		writeError(w, 400, "browser protocol is required")
		return
	}
	types, err := normalizeTaskTypes(request.Types)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !request.SupportsHTTPRequestBudget {
		filtered := make([]string, 0, len(types))
		for _, stage := range types {
			if stage != "http" && stage != "poc" {
				filtered = append(filtered, stage)
			}
		}
		types = filtered
	}
	if request.SupportsConfirmedStop && request.SupportsPortRanges && request.PortStartReserved && contains(types, "port") {
		if err := s.preparePortStart(r.Context(), request.WorkerID, request.SessionID, request.RequestID); err != nil {
			writeError(w, 503, "prepare startup reservation failed")
			return
		}
	}
	httpxCapable := request.SupportsHTTPXCFF && request.UseRuleSets
	originalNucleiCapable := request.SupportsNucleiHTTPOriginal
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	var poolEnabled bool
	var generation int64
	if err = tx.QueryRow(r.Context(), `SELECT enabled,generation FROM worker_pool WHERE singleton FOR SHARE`).Scan(&poolEnabled, &generation); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if _, err = tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock($1,hashtext($2))`, workerClaimLockNamespace, request.WorkerID); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var workerStatus string
	var workerPortCostProfile string
	var workerSpec []byte
	var maintenance bool
	if err = tx.QueryRow(r.Context(), `SELECT status,maintenance,COALESCE(spec->>'port_cost_profile',''),spec FROM workers WHERE id=$1 AND session_id=$2`,
		request.WorkerID, request.SessionID).Scan(&workerStatus, &maintenance, &workerPortCostProfile, &workerSpec); err != nil {
		writeError(w, http.StatusUnauthorized, "worker session is invalid")
		return
	}
	var sessionSuspect bool
	if err = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM target_quotas WHERE worker_id=$1 AND state IN('suspect','revoking'))`, request.WorkerID).Scan(&sessionSuspect); err != nil {
		writeError(w, 503, "quota reconciliation failed")
		return
	}
	newReceipt, err := prepareClaimReceipt(r.Context(), tx, request.WorkerID, request.SessionID, request.RequestID, request.TransientEmptyClaims)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "claim task failed")
		return
	}
	if newReceipt && (!poolEnabled || workerStatus == "draining" || workerStatus == "offline" || sessionSuspect || maintenance || !request.SupportsConfirmedStop || len(types) == 0) {
		if err := finishEmptyClaim(r.Context(), tx, request.TransientEmptyClaims); err != nil {
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		response := map[string]any{"task": nil}
		if !request.SupportsConfirmedStop || len(types) == 0 {
			response["blocked_reason"] = "agent_upgrade_required"
		} else if maintenance {
			response["blocked_reason"] = "worker_maintenance"
		} else if sessionSuspect {
			response["blocked_reason"] = "blocked_quota_unknown"
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	var previousTaskID *string
	var previousAttempt *int
	var previousResponse []byte
	if !newReceipt {
		err = tx.QueryRow(r.Context(), `SELECT task_id,attempt_no,response FROM claim_requests
			WHERE worker_id=$1 AND session_id=$2 AND request_id=$3`, request.WorkerID, request.SessionID, request.RequestID).Scan(&previousTaskID, &previousAttempt, &previousResponse)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "claim task failed")
			return
		}
		var task *Task
		expired := false
		if previousTaskID != nil {
			expired = !poolEnabled || workerStatus == "draining" || workerStatus == "offline"
			if !expired && !request.SupportsHTTPRequestBudget {
				var needsBudget bool
				if err := tx.QueryRow(r.Context(), `SELECT type IN('http','poc') FROM tasks WHERE id=$1`, *previousTaskID).Scan(&needsBudget); err != nil {
					writeError(w, 500, "load HTTP budget compatibility failed")
					return
				}
				expired = needsBudget
			}
			if !expired && !request.SupportsNucleiHTTPBatch {
				var needsBatch bool
				if err := tx.QueryRow(r.Context(), `SELECT COALESCE(payload->>'nuclei_batch_profile','')<>'' FROM tasks WHERE id=$1`, *previousTaskID).Scan(&needsBatch); err != nil {
					writeError(w, 500, "load batch compatibility failed")
					return
				}
				expired = needsBatch
			}
			if !expired && request.NucleiClusterProfile != rulelib.NucleiClusteredBatchProfile {
				var requiresCluster bool
				if err := tx.QueryRow(r.Context(), `SELECT COALESCE(payload->>'nuclei_batch_profile','')=$2 FROM tasks WHERE id=$1`, *previousTaskID, rulelib.NucleiClusteredBatchProfile).Scan(&requiresCluster); err != nil {
					writeError(w, 500, "load cluster compatibility failed")
					return
				}
				expired = requiresCluster
			}
			if !expired && !originalNucleiCapable {
				var requiresOriginal bool
				checkErr := tx.QueryRow(r.Context(), `SELECT COALESCE(payload->'rules'->0->'nuclei'->>'execution_profile','') IN `+originalNucleiExecutionProfileSQL+`
					FROM tasks WHERE id=$1`, *previousTaskID).Scan(&requiresOriginal)
				if checkErr == nil && requiresOriginal {
					expired = true
				}
			}
			if !expired {
				var incompatible bool
				checkErr := tx.QueryRow(r.Context(), `SELECT type='http' AND (COALESCE(payload->>'phase','')<>$7 OR ($7='browser' AND $8<>'wapp-browser-v1') OR ((payload ? 'web_scan_options') AND NOT $9) OR
                    (COALESCE(payload->'web_scan_options'->>'passive_matcher_profile','')<>'' AND payload->'web_scan_options'->>'passive_matcher_profile'<>$10) OR
                    (COALESCE(payload->>'web_profile','')<>'' AND
                    (payload->>'web_profile'<>$2 OR CASE WHEN COALESCE(payload->>'fingerprint_bundle_schema','')='' THEN NOT (payload->>'fingerprint_bundle'=$3 OR payload->>'fingerprint_bundle'='b5946286a877ff75a1c7b9914e9c3e4b0aba4e15287ee1cf594eef6db8e18538' AND $3='6f267d12bdb5e7f6fc64db8b44c71cdae78b70175dd93a346a9d05405867e84e') ELSE NOT (payload->>'fingerprint_bundle_schema'=$4 OR payload->>'fingerprint_bundle_schema'='shen-fingerprint-bundle-v1' AND $4='shen-fingerprint-bundle-v2') OR $4='' END)) OR
                    (COALESCE(payload->>'web_enrichment_profile','')<>'' AND payload->>'web_enrichment_profile'<>$5) OR (COALESCE(payload->>'web_execution_profile','')<>'' AND payload->>'web_execution_profile'<>$6))
                    FROM tasks WHERE id=$1`, *previousTaskID, request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile, request.HTTPPhase, request.WebBrowserProfile, request.SupportsWebScanOptions, request.PassiveMatcherProfile).Scan(&incompatible)
				if checkErr != nil {
					writeError(w, 500, "load claim compatibility failed")
					return
				}
				expired = incompatible
			}
			if !expired {
				valid, validErr := claimStillValid(r.Context(), tx, *previousTaskID, *previousAttempt, request.WorkerID, request.SessionID)
				if validErr != nil {
					writeError(w, http.StatusInternalServerError, "load idempotent claim failed")
					return
				}
				expired = !valid
			}
		}
		if !expired && len(previousResponse) != 0 && string(previousResponse) != "null" {
			var loaded Task
			if json.Unmarshal(previousResponse, &loaded) != nil {
				writeError(w, http.StatusInternalServerError, "load idempotent claim failed")
				return
			}
			loaded.HTTPClockVersion = httpcredit.ClockVersion
			loaded.HTTPArrivalVersion = httpcredit.ClockArrivalVersion
			loaded.ServerTime = utcNow()
			task = &loaded
		} else if !expired && previousTaskID != nil {
			loaded, loadErr := loadTask(r.Context(), tx, *previousTaskID, *previousAttempt)
			if loadErr != nil {
				writeError(w, http.StatusInternalServerError, "load idempotent claim failed")
				return
			}
			loaded.ServerTime = utcNow()
			task = &loaded
		}
		if task != nil && task.Type == "poc" {
			task.Payload, err = remainingPOCRules(r.Context(), tx, task.ID, task.Payload)
			if err != nil {
				writeError(w, 500, "filter accepted PoC templates failed")
				return
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		response := map[string]any{"task": task}
		if expired {
			response["expired"] = true
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	portCapacity := workerPortCapacity(workerSpec, request.ConcurrentConnect)
	browserCapacity := workerBrowserCapacity(workerSpec)
	var activePorts, activeBrowsers int
	var hasReserved bool
	if err = tx.QueryRow(r.Context(), `SELECT
		count(*) FILTER (WHERE type='port'),
		count(*) FILTER (WHERE type='http' AND payload->>'phase'='browser'),
		EXISTS(SELECT 1 FROM tasks WHERE worker_id=$1 AND session_id=$2 AND state='queued' AND reserved_until>now())
		FROM tasks WHERE worker_id=$1 AND session_id=$2 AND state='leased' AND lease_until>now()`,
		request.WorkerID, request.SessionID).Scan(&activePorts, &activeBrowsers, &hasReserved); err != nil {
		writeError(w, 503, "load worker capacity failed")
		return
	}
	claimTypes := make([]string, 0, len(types))
	for _, stage := range types {
		if stage == "port" && activePorts >= portCapacity {
			continue
		}
		if stage == "http" && request.HTTPPhase == "browser" && (request.WebBrowserProfile != webevidence.BrowserProfile || activeBrowsers >= browserCapacity) {
			continue
		}
		claimTypes = append(claimTypes, stage)
	}
	if len(claimTypes) == 0 {
		if err := finishEmptyClaim(r.Context(), tx, request.TransientEmptyClaims); err != nil {
			writeError(w, http.StatusInternalServerError, "record empty claim failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"task": nil})
		return
	}
	// Candidate discovery is read-only. A shared run fence below excludes
	// cancellation/finalization without serializing independent claimers.
	var reservedRunID string
	reserveErr := tx.QueryRow(r.Context(), `SELECT t.run_id FROM port_start_tickets p JOIN tasks t ON t.id=p.task_id
        WHERE p.worker_id=$1 AND p.session_id=$2 AND p.request_id=$3 AND t.state='queued' AND t.reserved_until>now()`, request.WorkerID, request.SessionID, request.RequestID).Scan(&reservedRunID)
	if reserveErr != nil && !errors.Is(reserveErr, pgx.ErrNoRows) {
		writeError(w, 503, "load startup reservation failed")
		return
	}
	type activeRunInfo struct {
		id, lastTarget, lastServiceTarget string
		requiresHTTPXCFF, hasRetry        bool
		fetchProfile, rateProfile         string
	}
	var runs []activeRunInfo
	var runRows pgx.Rows
	runRetryExpr := `EXISTS(SELECT 1 FROM tasks t WHERE t.run_id=r.id AND ((t.state='queued' AND t.attempt_no>0) OR (t.state='leased' AND t.lease_until<=now())))`
	if reservedRunID != "" {
		runRows, err = tx.Query(r.Context(), `SELECT r.id,r.last_claim_target_key,r.last_service_claim_target_key,r.requires_httpx_cff,`+runRetryExpr+`,COALESCE(r.rules_snapshot->>'http_fetch_profile',''),COALESCE(r.rules_snapshot->>'http_rate_profile','safe') FROM runs r WHERE r.id=$1 AND r.status IN('pending','running')`, reservedRunID)
	} else {
		runRows, err = tx.Query(r.Context(), `SELECT r.id,r.last_claim_target_key,r.last_service_claim_target_key,r.requires_httpx_cff,`+runRetryExpr+`,COALESCE(r.rules_snapshot->>'http_fetch_profile',''),COALESCE(r.rules_snapshot->>'http_rate_profile','safe') FROM runs r WHERE r.status IN('pending','running') ORDER BY r.last_claim_at,r.created_at,r.id`)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "claim task failed")
		return
	}
	for runRows.Next() {
		var item activeRunInfo
		if scanErr := runRows.Scan(&item.id, &item.lastTarget, &item.lastServiceTarget, &item.requiresHTTPXCFF, &item.hasRetry, &item.fetchProfile, &item.rateProfile); scanErr != nil {
			runRows.Close()
			writeError(w, http.StatusInternalServerError, "claim task failed")
			return
		}
		runs = append(runs, item)
	}
	runRows.Close()
	if err = runRows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "claim task failed")
		return
	}
	if len(runs) == 0 {
		if err := finishEmptyClaim(r.Context(), tx, request.TransientEmptyClaims); err != nil {
			writeError(w, http.StatusInternalServerError, "record empty claim failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"task": nil})
		return
	}
	var foreignScopes []string
	scopeRows, err := tx.Query(r.Context(), `SELECT DISTINCT scope FROM target_quotas
		WHERE state<>'released' AND dimension IN('service_jobs','web_jobs','http_inflight')
		AND (worker_id<>$1 OR session_id<>$2)`, request.WorkerID, request.SessionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "claim task failed")
		return
	}
	for scopeRows.Next() {
		var scope string
		if scanErr := scopeRows.Scan(&scope); scanErr != nil {
			scopeRows.Close()
			writeError(w, http.StatusInternalServerError, "claim task failed")
			return
		}
		foreignScopes = append(foreignScopes, scope)
	}
	scopeRows.Close()
	if err = scopeRows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "claim task failed")
		return
	}
	var workerCapability struct {
		Version int `json:"http_fetch_version"`
	}
	_ = json.Unmarshal(workerSpec, &workerCapability)

	const candidateLimit = 8
	commonPredicate := `AND NOT(t.id=ANY($4::text[]))
		AND NOT(t.target_key=ANY($5::text[]))
		AND (t.type='port' OR NOT(t.target_key=ANY($6::text[])))
		AND t.attempt_no<6 AND (t.first_started_at IS NULL OR t.first_started_at>now()-interval '30 minutes')
		AND (t.type<>'port' OR $7 OR t.payload->>'ports'='1-65535')
		AND (t.state<>'queued' OR t.worker_id IS NULL OR t.reserved_until<=now() OR (t.worker_id=$2 AND t.session_id=$3))
		AND NOT EXISTS(SELECT 1 FROM port_start_tickets p WHERE p.root_task_id=t.id AND p.task_id IS NULL AND p.expires_at>now())
		AND NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.task_id=t.id AND q.attempt_no=t.attempt_no AND q.state IN('active','suspect','revoking'))
		AND (t.type<>'service' OR COALESCE(t.payload->>'service_profile','')='' OR t.payload->>'service_profile'=$8)
		AND (t.type<>'http' OR COALESCE(t.payload->>'phase','')=$9)
		AND (NOT (t.payload ? 'web_scan_options') OR $10)
		AND (COALESCE(t.payload->'web_scan_options'->>'passive_matcher_profile','')='' OR t.payload->'web_scan_options'->>'passive_matcher_profile'=$11)
		AND (t.type<>'http' OR COALESCE(t.payload->>'web_profile','')='' OR (t.payload->>'web_profile'=$12 AND CASE WHEN COALESCE(t.payload->>'fingerprint_bundle_schema','')='' THEN (t.payload->>'fingerprint_bundle'=$13 OR t.payload->>'fingerprint_bundle'='b5946286a877ff75a1c7b9914e9c3e4b0aba4e15287ee1cf594eef6db8e18538' AND $13='6f267d12bdb5e7f6fc64db8b44c71cdae78b70175dd93a346a9d05405867e84e') ELSE $14<>'' AND (t.payload->>'fingerprint_bundle_schema'=$14 OR t.payload->>'fingerprint_bundle_schema'='shen-fingerprint-bundle-v1' AND $14='shen-fingerprint-bundle-v2') END))
		AND (t.type<>'http' OR COALESCE(t.payload->>'web_enrichment_profile','')='' OR t.payload->>'web_enrichment_profile'=$15)
		AND (t.type<>'http' OR COALESCE(t.payload->>'web_execution_profile','')='' OR t.payload->>'web_execution_profile'=$16)
		AND (t.type<>'poc' OR COALESCE(t.payload->'rules'->0->'nuclei'->>'execution_profile','') NOT IN `+originalNucleiExecutionProfileSQL+` OR $17)
		AND (COALESCE(t.payload->>'nuclei_batch_profile','')='' OR $18)
		AND (COALESCE(t.payload->>'nuclei_batch_profile','')<>'nuclei-3.11.1-clustered-http-batch-v1' OR $19='nuclei-3.11.1-clustered-http-batch-v1')
		AND (t.type='port' OR NOT EXISTS (SELECT 1 FROM tasks active_target
			WHERE active_target.worker_id=$2 AND active_target.session_id=$3
			AND active_target.type IN ('service','http','poc') AND active_target.target_key=t.target_key
			AND (NOT $20 OR t.type NOT IN('service','http') OR active_target.type NOT IN('service','http') OR active_target.type=t.type)
			AND COALESCE(active_target.payload->>'phase','')=COALESCE(t.payload->>'phase','')
			AND (t.type<>'http' OR active_target.type<>'http' OR
				((active_target.payload->'endpoints'->0) - 'work_key') = ((t.payload->'endpoints'->0) - 'work_key'))
			AND active_target.state='leased' AND active_target.lease_until > now()))`

	retrySQL := `SELECT t.id,t.run_id,t.type,t.payload,t.target_key,t.attempt_no
		FROM tasks t JOIN runs r ON r.id=t.run_id
		WHERE t.run_id=$1 AND r.status IN('pending','running') AND t.type=ANY($21::text[])
		AND ((t.state='leased' AND t.lease_until<=now()) OR (t.state='queued' AND t.attempt_no>0))
		` + commonPredicate + `
		ORDER BY (t.worker_id=$2 AND t.session_id=$3 AND t.reserved_until>now()) DESC NULLS LAST,
			t.target_key,t.created_at,t.id
		LIMIT 1 FOR UPDATE OF t SKIP LOCKED`

	reservedSQL := `SELECT t.id,t.run_id,t.type,t.payload,t.target_key,t.attempt_no
		FROM tasks t JOIN runs r ON r.id=t.run_id
		WHERE t.worker_id=$2 AND t.session_id=$3 AND t.state='queued' AND t.attempt_no=0 AND t.reserved_until>now()
		AND t.run_id=$1 AND r.status IN('pending','running') AND t.type=ANY($21::text[])
		` + commonPredicate + `
		ORDER BY t.target_key,t.created_at,t.id LIMIT 1 FOR UPDATE OF t SKIP LOCKED`

	singleTypeSQL := `WITH cand AS (
			(SELECT t.id,t.created_at,0 AS wrap,t.target_key
			FROM tasks t
			WHERE t.run_id=$1 AND t.type=$21
			AND COALESCE(t.payload->>'phase','')=$22
			AND t.state='queued' AND t.attempt_no=0 AND t.target_key>$23
			` + commonPredicate + `
			ORDER BY t.target_key,t.created_at,t.id LIMIT 16)
			UNION ALL
			(SELECT t.id,t.created_at,1 AS wrap,t.target_key
			FROM tasks t
			WHERE t.run_id=$1 AND t.type=$21
			AND COALESCE(t.payload->>'phase','')=$22
			AND t.state='queued' AND t.attempt_no=0 AND t.target_key<=$23
			` + commonPredicate + `
			ORDER BY t.target_key,t.created_at,t.id LIMIT 16)
		)
		SELECT locked.id,locked.run_id,locked.type,locked.payload,locked.target_key,locked.attempt_no
		FROM (SELECT id,wrap,target_key,created_at FROM cand ORDER BY wrap,target_key,created_at,id) c
		CROSS JOIN LATERAL (
			SELECT t.id,t.run_id,t.type,t.payload,t.target_key,t.attempt_no
			FROM tasks t JOIN runs r ON r.id=t.run_id
			WHERE t.id=c.id AND r.status IN('pending','running') AND t.state='queued' AND t.attempt_no=0
			FOR UPDATE OF t SKIP LOCKED
		) locked
		LIMIT 1`

	multiNonServiceSQL := `WITH other_raw AS (
			SELECT picked.id,picked.target_key,picked.created_at,picked.wrap
			FROM unnest($21::text[]) AS req(type_name)
			CROSS JOIN LATERAL (
				(SELECT t.id,t.target_key,t.created_at,0 AS wrap
				FROM tasks t
				WHERE t.run_id=$1 AND t.type=req.type_name
				AND COALESCE(t.payload->>'phase','')=CASE WHEN req.type_name='http' THEN $9 ELSE '' END
				AND t.state='queued' AND t.attempt_no=0 AND t.target_key>$22
				` + commonPredicate + `
				ORDER BY t.target_key,t.created_at,t.id LIMIT 16)
				UNION ALL
				(SELECT t.id,t.target_key,t.created_at,1 AS wrap
				FROM tasks t
				WHERE t.run_id=$1 AND t.type=req.type_name
				AND COALESCE(t.payload->>'phase','')=CASE WHEN req.type_name='http' THEN $9 ELSE '' END
				AND t.state='queued' AND t.attempt_no=0 AND t.target_key<=$22
				` + commonPredicate + `
				ORDER BY t.target_key,t.created_at,t.id LIMIT 16)
			) AS picked
		)
		SELECT locked.id,locked.run_id,locked.type,locked.payload,locked.target_key,locked.attempt_no
		FROM (SELECT id,wrap,target_key,created_at FROM other_raw ORDER BY wrap,target_key,created_at,id) c
		CROSS JOIN LATERAL (
			SELECT t.id,t.run_id,t.type,t.payload,t.target_key,t.attempt_no
			FROM tasks t JOIN runs r ON r.id=t.run_id
			WHERE t.id=c.id AND r.status IN('pending','running') AND t.state='queued' AND t.attempt_no=0
			FOR UPDATE OF t SKIP LOCKED
		) locked
		LIMIT 1`

	mixedLaneSQL := `WITH service_after AS (
			SELECT t.id,t.target_key,t.created_at,0 AS wrap
			FROM tasks t
			WHERE t.run_id=$1 AND t.type='service' AND COALESCE(t.payload->>'phase','')=''
			AND t.state='queued' AND t.attempt_no=0 AND t.target_key>$21
			` + commonPredicate + `
			ORDER BY t.target_key,t.created_at,t.id LIMIT 16
		),
		service_wrap AS (
			SELECT t.id,t.target_key,t.created_at,1 AS wrap
			FROM tasks t
			WHERE t.run_id=$1 AND t.type='service' AND COALESCE(t.payload->>'phase','')=''
			AND t.state='queued' AND t.attempt_no=0 AND t.target_key<=$21
			` + commonPredicate + `
			ORDER BY t.target_key,t.created_at,t.id LIMIT 16
		),
		service_lane AS (
			SELECT id,created_at,row_number() OVER (ORDER BY wrap,target_key,created_at,id) AS position
			FROM (SELECT * FROM service_after UNION ALL SELECT * FROM service_wrap) s
		),
		other_raw AS (
			SELECT picked.id,picked.target_key,picked.created_at,picked.wrap
			FROM unnest($22::text[]) AS req(type_name)
			CROSS JOIN LATERAL (
				(SELECT t.id,t.target_key,t.created_at,0 AS wrap
				FROM tasks t
				WHERE t.run_id=$1 AND t.type=req.type_name
				AND COALESCE(t.payload->>'phase','')=CASE WHEN req.type_name='http' THEN $9 ELSE '' END
				AND t.state='queued' AND t.attempt_no=0 AND t.target_key>$23
				` + commonPredicate + `
				ORDER BY t.target_key,t.created_at,t.id LIMIT 16)
				UNION ALL
				(SELECT t.id,t.target_key,t.created_at,1 AS wrap
				FROM tasks t
				WHERE t.run_id=$1 AND t.type=req.type_name
				AND COALESCE(t.payload->>'phase','')=CASE WHEN req.type_name='http' THEN $9 ELSE '' END
				AND t.state='queued' AND t.attempt_no=0 AND t.target_key<=$23
				` + commonPredicate + `
				ORDER BY t.target_key,t.created_at,t.id LIMIT 16)
			) AS picked
		),
		other_lane AS (
			SELECT id,created_at,row_number() OVER (ORDER BY wrap,target_key,created_at,id) AS position
			FROM other_raw
		),
		candidates AS (
			SELECT id,created_at,position FROM service_lane
			UNION ALL
			SELECT id,created_at,position FROM other_lane
		)
		SELECT locked.id,locked.run_id,locked.type,locked.payload,locked.target_key,locked.attempt_no
		FROM (SELECT id,position,created_at FROM candidates ORDER BY position,created_at,id) c
		CROSS JOIN LATERAL (
			SELECT t.id,t.run_id,t.type,t.payload,t.target_key,t.attempt_no
			FROM tasks t JOIN runs r ON r.id=t.run_id
			WHERE t.id=c.id AND r.status IN('pending','running') AND t.state='queued' AND t.attempt_no=0
			FOR UPDATE OF t SKIP LOCKED
		) locked
		LIMIT 1`

	var runID, fetchProfile, rateProfile, lastTargetKey, lastServiceTargetKey string
	var taskID, typeName, targetKey string
	var previousAttemptNo int
	var payload json.RawMessage
	var blockedRunID, blockedTargetCursor, blockedServiceCursor string
	blocked, claimed := false, false
	serverTime := utcNow()
	leaseUntil, rateUntil := serverTime.Add(leaseDuration), serverTime.Add(rateDuration)

	for _, run := range runs {
		runTypes := make([]string, 0, len(claimTypes))
		var nonServiceTypes []string
		hasService := false
		for _, stage := range claimTypes {
			if stage == "http" && run.requiresHTTPXCFF && !httpxCapable {
				continue
			}
			runTypes = append(runTypes, stage)
			if stage == "service" {
				hasService = true
			} else {
				nonServiceTypes = append(nonServiceTypes, stage)
			}
		}
		if len(runTypes) == 0 {
			continue
		}
		foreignTargets := []string{}
		if run.fetchProfile != "" && len(foreignScopes) > 0 {
			foreignTargets = append(foreignTargets, foreignScopes...)
			bindRows, bindErr := tx.Query(r.Context(), `SELECT DISTINCT bound.target_key
				FROM http_endpoint_bindings b JOIN tasks bound ON bound.id=b.task_id
				WHERE host(b.connect_ip)=ANY($1::text[]) AND bound.run_id=$2`, foreignScopes, run.id)
			if bindErr != nil {
				writeError(w, 500, "claim task failed")
				return
			}
			for bindRows.Next() {
				var boundTarget string
				if scanErr := bindRows.Scan(&boundTarget); scanErr != nil {
					bindRows.Close()
					writeError(w, 500, "claim task failed")
					return
				}
				foreignTargets = append(foreignTargets, boundTarget)
			}
			bindRows.Close()
			if bindErr = bindRows.Err(); bindErr != nil {
				writeError(w, 500, "claim task failed")
				return
			}
		}
		curTarget, curServiceTarget := run.lastTarget, run.lastServiceTarget
		if hint, ok := claimCursorHints.Load(run.id); ok && hint.(*claimCursorHint).server == s {
			curTarget, curServiceTarget = hint.(*claimCursorHint).target, hint.(*claimCursorHint).service
		}
		excludedIDs, blockedServiceTargets := []string{}, []string{}
		retry := run.hasRetry
		for tried := 0; ; {
			if tried >= candidateLimit {
				if retry {
					retry = false
					tried = 0
					continue
				}
				break
			}
			if retry {
				err = tx.QueryRow(r.Context(), retrySQL,
					run.id, request.WorkerID, request.SessionID, excludedIDs, blockedServiceTargets, foreignTargets,
					request.SupportsPortRanges, request.ServiceProfile, request.HTTPPhase, request.SupportsWebScanOptions, request.PassiveMatcherProfile,
					request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile,
					originalNucleiCapable, request.SupportsNucleiHTTPBatch, request.NucleiClusterProfile, request.ConcurrentServiceHTTP,
					runTypes).Scan(&taskID, &runID, &typeName, &payload, &targetKey, &previousAttemptNo)
			} else {
				err = pgx.ErrNoRows
				if hasReserved {
					err = tx.QueryRow(r.Context(), reservedSQL,
						run.id, request.WorkerID, request.SessionID, excludedIDs, blockedServiceTargets, foreignTargets,
						request.SupportsPortRanges, request.ServiceProfile, request.HTTPPhase, request.SupportsWebScanOptions, request.PassiveMatcherProfile,
						request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile,
						originalNucleiCapable, request.SupportsNucleiHTTPBatch, request.NucleiClusterProfile, request.ConcurrentServiceHTTP,
						runTypes).Scan(&taskID, &runID, &typeName, &payload, &targetKey, &previousAttemptNo)
				}
				if errors.Is(err, pgx.ErrNoRows) {
					switch {
					case hasService && len(nonServiceTypes) == 0:
						err = tx.QueryRow(r.Context(), singleTypeSQL,
							run.id, request.WorkerID, request.SessionID, excludedIDs, blockedServiceTargets, foreignTargets,
							request.SupportsPortRanges, request.ServiceProfile, request.HTTPPhase, request.SupportsWebScanOptions, request.PassiveMatcherProfile,
							request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile,
							originalNucleiCapable, request.SupportsNucleiHTTPBatch, request.NucleiClusterProfile, request.ConcurrentServiceHTTP,
							"service", "", curServiceTarget).Scan(&taskID, &runID, &typeName, &payload, &targetKey, &previousAttemptNo)
					case !hasService && len(nonServiceTypes) == 1:
						phase := ""
						if nonServiceTypes[0] == "http" {
							phase = request.HTTPPhase
						}
						err = tx.QueryRow(r.Context(), singleTypeSQL,
							run.id, request.WorkerID, request.SessionID, excludedIDs, blockedServiceTargets, foreignTargets,
							request.SupportsPortRanges, request.ServiceProfile, request.HTTPPhase, request.SupportsWebScanOptions, request.PassiveMatcherProfile,
							request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile,
							originalNucleiCapable, request.SupportsNucleiHTTPBatch, request.NucleiClusterProfile, request.ConcurrentServiceHTTP,
							nonServiceTypes[0], phase, curTarget).Scan(&taskID, &runID, &typeName, &payload, &targetKey, &previousAttemptNo)
					case !hasService:
						err = tx.QueryRow(r.Context(), multiNonServiceSQL,
							run.id, request.WorkerID, request.SessionID, excludedIDs, blockedServiceTargets, foreignTargets,
							request.SupportsPortRanges, request.ServiceProfile, request.HTTPPhase, request.SupportsWebScanOptions, request.PassiveMatcherProfile,
							request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile,
							originalNucleiCapable, request.SupportsNucleiHTTPBatch, request.NucleiClusterProfile, request.ConcurrentServiceHTTP,
							nonServiceTypes, curTarget).Scan(&taskID, &runID, &typeName, &payload, &targetKey, &previousAttemptNo)
					default:
						err = tx.QueryRow(r.Context(), mixedLaneSQL,
							run.id, request.WorkerID, request.SessionID, excludedIDs, blockedServiceTargets, foreignTargets,
							request.SupportsPortRanges, request.ServiceProfile, request.HTTPPhase, request.SupportsWebScanOptions, request.PassiveMatcherProfile,
							request.WebEvidenceProfile, request.FingerprintBundle, request.FingerprintBundleSchema, request.WebEnrichmentProfile, request.WebExecutionProfile,
							originalNucleiCapable, request.SupportsNucleiHTTPBatch, request.NucleiClusterProfile, request.ConcurrentServiceHTTP,
							curServiceTarget, nonServiceTypes, curTarget).Scan(&taskID, &runID, &typeName, &payload, &targetKey, &previousAttemptNo)
					}
				}
			}
			if errors.Is(err, pgx.ErrNoRows) {
				if retry {
					retry = false
					tried = 0
					continue
				}
				break
			}
			if err != nil {
				writeError(w, 500, "claim task failed")
				return
			}
			if run.fetchProfile != "" && workerCapability.Version != 1 {
				writeJSON(w, 200, map[string]any{"task": nil, "blocked_reason": "agent_upgrade_required"})
				return
			}
			tried++
			fetchProfile, rateProfile = run.fetchProfile, run.rateProfile
			if fetchProfile != "" {
				var fields map[string]json.RawMessage
				if err = json.Unmarshal(payload, &fields); err != nil {
					writeError(w, 500, "invalid task payload")
					return
				}
				fields["http_fetch_profile"], _ = json.Marshal(fetchProfile)
				fields["http_rate_profile"], _ = json.Marshal(rateProfile)
				payload, _ = json.Marshal(fields)
			}
			// Roll back a rejected allocation to release its advisory locks before
			// trying another target. Across runs, retaining several rejected target
			// locks in cursor order could otherwise deadlock concurrent claimers.
			quotaTx, quotaErr := tx.Begin(r.Context())
			if quotaErr != nil {
				writeError(w, 500, "reserve target quota failed")
				return
			}
			allowed, quotaErr := acquireTaskQuota(r.Context(), quotaTx, taskID, previousAttemptNo+1, request.WorkerID, request.SessionID, typeName, payload, rateUntil)
			if quotaErr == nil && allowed {
				quotaErr = quotaTx.Commit(r.Context())
			} else {
				rollbackErr := quotaTx.Rollback(r.Context())
				if quotaErr == nil {
					quotaErr = rollbackErr
				}
			}
			if quotaErr != nil {
				writeError(w, 500, "reserve target quota failed")
				return
			}
			if typeName == "service" {
				curServiceTarget = targetKey
			} else {
				curTarget = targetKey
			}
			if allowed {
				claimed = true
				lastTargetKey, lastServiceTargetKey = curTarget, curServiceTarget
				break
			}
			blocked = true
			blockedRunID, blockedTargetCursor, blockedServiceCursor = run.id, curTarget, curServiceTarget
			// Skip a blocked service target as a whole, rather than spending the
			// finite budget on its other batches. Other dimensions remain eligible.
			if typeName == "service" || fetchProfile != "" {
				blockedServiceTargets = append(blockedServiceTargets, targetKey)
			}
			excludedIDs = append(excludedIDs, taskID)
		}
		if claimed {
			break
		}
	}
	if !claimed {
		if finishEmptyClaim(r.Context(), tx, request.TransientEmptyClaims) != nil {
			writeError(w, 503, "record empty claim failed")
			return
		}
		if blocked && blockedRunID != "" {
			s.rememberClaimCursor(blockedRunID, blockedTargetCursor, blockedServiceCursor)
		}
		response := map[string]any{"task": nil}
		if blocked {
			response["blocked_reason"] = "target_quota_unavailable"
		}
		writeJSON(w, 200, response)
		return
	}
	var attempt int
	if !validPortCostProfile(workerPortCostProfile) {
		workerPortCostProfile = ""
	}
	err = tx.QueryRow(r.Context(), `UPDATE tasks SET state='leased' ,attempt_no=attempt_no+1,worker_id=$1,session_id=$2,
		payload=CASE WHEN type='port' AND attempt_no=0 THEN jsonb_set($7::jsonb,'{port_cost_profile}',to_jsonb($6::text)) ELSE $7::jsonb END,
		lease_until=$3,rate_until=$4,last_batch_seq=-1,first_started_at=COALESCE(first_started_at,now()),reserved_until=NULL,updated_at=now() WHERE id=$5 RETURNING attempt_no,payload`,
		request.WorkerID, request.SessionID, leaseUntil, rateUntil, taskID, workerPortCostProfile, payload).Scan(&attempt, &payload)
	if err == nil {
		payload, err = attachClaimRules(r.Context(), tx, runID, typeName, payload, request.UseRuleSets)
	}
	if err == nil && typeName == "http" {
		payload, err = initializeHTTPProgress(r.Context(), tx, taskID, payload)
		if err == nil {
			payload, err = initializeBrowserAssignment(r.Context(), tx, taskID, payload)
		}
	}
	if err == nil && typeName == "poc" {
		payload, err = remainingPOCRules(r.Context(), tx, taskID, payload)
	}
	task := Task{ID: taskID, RunID: runID, Type: typeName, AttemptNo: attempt, Payload: payload,
		LeaseUntil: leaseUntil, RateUntil: rateUntil, ServerTime: serverTime, ControlGeneration: generation, HTTPCreditVersion: 1, HTTPClockVersion: httpcredit.ClockVersion, HTTPArrivalVersion: httpcredit.ClockArrivalVersion}
	task.HTTPPassivePool = typeName == "http" && httpcredit.PassiveReservation(payload) != nil
	task.HTTPServicePool = typeName == "service"
	var ownershipSpec struct {
		Version int `json:"http_ownership_version"`
	}
	if json.Unmarshal(workerSpec, &ownershipSpec) == nil && ownershipSpec.Version == 1 {
		task.HTTPOwnershipVersion = 1
	}
	if err == nil {
		response, _ := json.Marshal(task)
		query := `UPDATE claim_requests SET task_id=$4,attempt_no=$5,response=$6
			WHERE worker_id=$1 AND session_id=$2 AND request_id=$3`
		if request.TransientEmptyClaims {
			query = `INSERT INTO claim_requests(worker_id,session_id,request_id,task_id,attempt_no,response) VALUES($1,$2,$3,$4,$5,$6)`
		}
		_, err = tx.Exec(r.Context(), query, request.WorkerID, request.SessionID, request.RequestID, taskID, attempt, response)
	}
	if err != nil || tx.Commit(r.Context()) != nil {
		writeError(w, http.StatusInternalServerError, "claim task failed")
		return
	}
	// Cursor persistence is coalesced by maintenance. A successful claim never
	// upgrades its shared run fence or waits for an exclusive run-row write.
	s.rememberClaimCursor(runID, lastTargetKey, lastServiceTargetKey)
	_, _ = s.db.Exec(r.Context(), `UPDATE workers SET status='running',current_task_id=$1
		WHERE id=$2 AND session_id=$3 AND status NOT IN ('draining','offline') AND (status<>'running' OR current_task_id IS NULL)`, taskID, request.WorkerID, request.SessionID)
	writeJSON(w, http.StatusOK, map[string]any{"task": task})
}

func normalizeTaskTypes(input []string) ([]string, error) {
	seen := make(map[string]bool)
	result := make([]string, 0, len(input))
	for _, value := range input {
		if value != "port" && value != "service" && value != "http" && value != "poc" {
			return nil, fmt.Errorf("unsupported task type %q", value)
		}
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("types must contain port, service, http, or poc")
	}
	return result, nil
}

func (s *Server) getTaskRules(w http.ResponseWriter, r *http.Request) {
	workerID := strings.TrimSpace(r.URL.Query().Get("worker_id"))
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	attempt, err := strconv.Atoi(r.URL.Query().Get("attempt_no"))
	if err != nil || attempt < 1 {
		writeError(w, http.StatusBadRequest, "positive attempt_no is required")
		return
	}
	if err = s.authenticateWorker(r.Context(), workerID, sessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	var runID, typeName string
	var snapshotRaw []byte
	err = s.db.QueryRow(r.Context(), `SELECT t.run_id,t.type,r.rules_snapshot FROM tasks t JOIN runs r ON r.id=t.run_id
		WHERE t.id=$1 AND t.worker_id=$2 AND t.session_id=$3 AND t.attempt_no=$4
		AND t.state='leased' AND t.lease_until>now() AND t.type IN ('http','service')`,
		r.PathValue("id"), workerID, sessionID, attempt).Scan(&runID, &typeName, &snapshotRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "task execution is stale or has no rule set")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load task rules failed")
		return
	}
	if len(snapshotRaw) == 0 || string(snapshotRaw) == "null" {
		writeError(w, http.StatusConflict, "task has no frozen rule set")
		return
	}
	var snapshot ruleSnapshot
	if json.Unmarshal(snapshotRaw, &snapshot) != nil {
		writeError(w, http.StatusInternalServerError, "load task rules failed")
		return
	}
	kind := "http"
	rules := executionRules(snapshot.HTTP)
	if typeName == "service" {
		kind = "port"
		rules = executionRules(snapshot.Port)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ref": runID + ":" + typeName, "kind": kind, "rules": rules})
}

func loadTask(ctx context.Context, tx pgx.Tx, id string, attempt int) (Task, error) {
	var task Task
	var lease, rate *time.Time
	err := tx.QueryRow(ctx, `SELECT t.id,t.run_id,t.type,t.attempt_no,t.payload,t.lease_until,t.rate_until,
		now(),p.generation FROM tasks t CROSS JOIN worker_pool p WHERE t.id=$1 AND t.attempt_no=$2`, id, attempt).Scan(
		&task.ID, &task.RunID, &task.Type, &task.AttemptNo, &task.Payload, &lease, &rate, &task.ServerTime, &task.ControlGeneration)
	if lease != nil {
		task.LeaseUntil = lease.UTC()
	}
	if rate != nil {
		task.RateUntil = rate.UTC()
	}
	task.ServerTime = task.ServerTime.UTC()
	task.HTTPClockVersion = httpcredit.ClockVersion
	task.HTTPArrivalVersion = httpcredit.ClockArrivalVersion
	if err == nil {
		task.Payload, err = attachClaimRules(ctx, tx, task.RunID, task.Type, task.Payload, false)
	}
	if err == nil && task.Type == "poc" {
		task.Payload, err = remainingPOCRules(ctx, tx, task.ID, task.Payload)
	}
	return task, err
}

func claimStillValid(ctx context.Context, tx pgx.Tx, taskID string, attempt int, workerID, sessionID string) (bool, error) {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM tasks t JOIN runs r ON r.id=t.run_id
		WHERE t.id=$1 AND t.attempt_no=$2 AND t.worker_id=$3 AND t.session_id=$4
		AND t.state='leased' AND t.lease_until > now() AND r.status IN ('pending','running'))`,
		taskID, attempt, workerID, sessionID).Scan(&valid)
	return valid, err
}

func (s *Server) renewTask(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.decodeTaskIdentity(w, r)
	if !ok {
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	var pool Pool
	if err = tx.QueryRow(r.Context(), `SELECT enabled,generation FROM worker_pool WHERE singleton FOR SHARE`).Scan(
		&pool.Enabled, &pool.Generation); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var runID string
	if err = tx.QueryRow(r.Context(), `SELECT run_id FROM tasks WHERE id=$1 AND worker_id=$2 AND session_id=$3 AND attempt_no=$4`,
		r.PathValue("id"), identity.WorkerID, identity.SessionID, identity.AttemptNo).Scan(&runID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "task execution is stale")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "renew task failed")
		return
	}
	var state, typeName, runStatus string
	var payload []byte
	var currentLease *time.Time
	err = tx.QueryRow(r.Context(), `SELECT t.state,t.lease_until,t.type,t.payload,r.status FROM tasks t JOIN runs r ON r.id=t.run_id
		WHERE t.id=$1 AND t.run_id=$2 AND t.worker_id=$3 AND t.session_id=$4 AND t.attempt_no=$5 FOR UPDATE OF t`,
		r.PathValue("id"), runID, identity.WorkerID, identity.SessionID, identity.AttemptNo).Scan(&state, &currentLease, &typeName, &payload, &runStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "task execution is stale")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "renew task failed")
		return
	}
	serverTime := utcNow()
	action, reason := "continue", ""
	var leaseUntil, rateUntil time.Time
	if state != "leased" || currentLease == nil || !currentLease.After(serverTime) || runStatus == "cancelled" || runStatus == "cancelling" || !pool.Enabled {
		action, reason = "stop", "task is no longer authorized to scan"
	} else if runStatus == "paused" {
		action, reason = "drain", "run paused"
	} else {
		leaseUntil, rateUntil = serverTime.Add(leaseDuration), serverTime.Add(rateDuration)
		var allowed bool
		allowed, err = renewTaskQuota(r.Context(), tx, r.PathValue("id"), identity.AttemptNo, identity.WorkerID, identity.SessionID, typeName, payload, rateUntil)
		if err == nil && !allowed {
			action, reason = "stop", "execution quota expired or stop is unconfirmed"
			leaseUntil, rateUntil = time.Time{}, time.Time{}
		} else if err == nil {
			_, err = tx.Exec(r.Context(), `UPDATE tasks SET lease_until=$1,rate_until=$2,updated_at=now() WHERE id=$3`, leaseUntil, rateUntil, r.PathValue("id"))
		}
	}
	if err != nil || tx.Commit(r.Context()) != nil {
		writeError(w, http.StatusInternalServerError, "renew task failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": action, "lease_until": leaseUntil, "rate_until": rateUntil,
		"server_time": serverTime, "control_generation": pool.Generation, "reason": reason})
}

type taskIdentity struct {
	WorkerID  string `json:"worker_id"`
	SessionID string `json:"session_id"`
	AttemptNo int    `json:"attempt_no"`
}

func (s *Server) decodeTaskIdentity(w http.ResponseWriter, r *http.Request) (taskIdentity, bool) {
	var identity taskIdentity
	if err := decodeJSON(w, r, &identity); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return identity, false
	}
	if identity.AttemptNo < 1 {
		writeError(w, http.StatusBadRequest, "attempt_no must be positive")
		return identity, false
	}
	if err := s.authenticateWorker(r.Context(), identity.WorkerID, identity.SessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return identity, false
	}
	return identity, true
}

const maxBatchDeadlockRetries = 3

func isDeadlockError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

type submitBatchRequest struct {
	taskIdentity
	BatchSeq int           `json:"batch_seq"`
	Items    []Observation `json:"items"`
}

func (s *Server) submitBatch(w http.ResponseWriter, r *http.Request) {
	var request submitBatchRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authenticateWorker(r.Context(), request.WorkerID, request.SessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if request.AttemptNo < 1 || request.BatchSeq < 0 || len(request.Items) == 0 || len(request.Items) > maxBatchItems {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("attempt_no must be positive; batch_seq non-negative; items must contain 1 to %d observations", maxBatchItems))
		return
	}
	for index, item := range request.Items {
		if item.Kind != "port" && item.Kind != "service" && item.Kind != "http" && item.Kind != "poc" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("items[%d].kind is invalid", index))
			return
		}
		if item.Port < 0 || item.Port > 65535 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("items[%d].port is out of range", index))
			return
		}
	}
	itemsJSON, _ := json.Marshal(request.Items)
	hash := sha256.Sum256(itemsJSON)
	batchIndex, _, err := observationStorageJSON(itemsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid observation JSON")
		return
	}
	taskID := r.PathValue("id")
	for retry := 0; ; retry++ {
		attemptItems := append([]Observation(nil), request.Items...)
		status, errMsg, dbErr := s.trySubmitBatch(r.Context(), taskID, request.taskIdentity, request.BatchSeq, attemptItems, hash[:], batchIndex)
		if dbErr == nil && status == http.StatusOK {
			notifyClaims()
			writeJSON(w, http.StatusOK, map[string]bool{"accepted": true})
			return
		}
		if isDeadlockError(dbErr) && retry < maxBatchDeadlockRetries {
			backoff := time.Duration(10*(1<<retry)) * time.Millisecond
			slog.Warn("retrying task batch after PostgreSQL deadlock", "task_id", taskID, "attempt_no", request.AttemptNo, "batch_seq", request.BatchSeq, "retry", retry+1, "backoff_ms", backoff.Milliseconds(), "error", dbErr)
			timer := time.NewTimer(backoff)
			select {
			case <-r.Context().Done():
				timer.Stop()
				writeError(w, http.StatusServiceUnavailable, "request cancelled")
				return
			case <-timer.C:
			}
			continue
		}
		if status != 0 {
			writeError(w, status, errMsg)
			return
		}
		slog.Error("store task batch failed", "task_id", taskID, "attempt_no", request.AttemptNo, "batch_seq", request.BatchSeq, "error", dbErr)
		if errMsg == "" {
			errMsg = "store batch failed"
		}
		writeError(w, http.StatusInternalServerError, errMsg)
		return
	}
}

func (s *Server) trySubmitBatch(ctx context.Context, taskID string, identity taskIdentity, batchSeq int, items []Observation, hash, batchIndex []byte) (int, string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return http.StatusServiceUnavailable, "database unavailable", err
	}
	defer tx.Rollback(ctx)
	var priorHash []byte
	err = tx.QueryRow(ctx, `SELECT b.content_hash FROM task_batches b WHERE b.task_id=$1 AND b.attempt_no=$2 AND b.batch_seq=$3
		AND EXISTS (SELECT 1 FROM claim_requests c WHERE c.task_id=b.task_id AND c.attempt_no=b.attempt_no
			AND c.worker_id=$4 AND c.session_id=$5)`, taskID, identity.AttemptNo, batchSeq,
		identity.WorkerID, identity.SessionID).Scan(&priorHash)
	if err == nil {
		if !bytes.Equal(priorHash, hash) {
			return http.StatusConflict, "batch_seq was already committed with different content", nil
		}
		if err := tx.Commit(ctx); err != nil {
			if isDeadlockError(err) {
				return 0, "", err
			}
			return http.StatusServiceUnavailable, "database unavailable", err
		}
		return http.StatusOK, "", nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, "", err
	}
	// Lock runs FOR NO KEY UPDATE only for port batches (which derive new tasks on
	// the run) so child FK checks (FOR KEY SHARE) never block behind it.
	var lockedRunID, lockedType string
	if err = tx.QueryRow(ctx, `SELECT run_id,type FROM tasks WHERE id=$1`, taskID).Scan(&lockedRunID, &lockedType); err != nil {
		if isDeadlockError(err) {
			return 0, "", err
		}
		return http.StatusConflict, "task execution is stale", nil
	}
	if lockedType == "port" {
		if err = tx.QueryRow(ctx, `SELECT id FROM runs WHERE id=$1 FOR NO KEY UPDATE`, lockedRunID).Scan(&lockedRunID); err != nil {
			return 0, "lock source run failed", err
		}
	}
	var runID, typeName, state, sourceTarget string
	var payload json.RawMessage
	var leaseUntil *time.Time
	err = tx.QueryRow(ctx, `SELECT run_id,type,state,payload,target_key,lease_until FROM tasks
		WHERE id=$1 AND worker_id=$2 AND session_id=$3 AND attempt_no=$4 FOR NO KEY UPDATE`,
		taskID, identity.WorkerID, identity.SessionID, identity.AttemptNo).Scan(
		&runID, &typeName, &state, &payload, &sourceTarget, &leaseUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return http.StatusConflict, "task execution is stale", nil
	}
	if err != nil {
		return 0, "", err
	}
	err = tx.QueryRow(ctx, `SELECT content_hash FROM task_batches WHERE task_id=$1 AND attempt_no=$2 AND batch_seq=$3`,
		taskID, identity.AttemptNo, batchSeq).Scan(&priorHash)
	if err == nil {
		if !bytes.Equal(priorHash, hash) {
			return http.StatusConflict, "batch_seq was already committed with different content", nil
		}
		if err := tx.Commit(ctx); err != nil {
			if isDeadlockError(err) {
				return 0, "", err
			}
			return http.StatusServiceUnavailable, "database unavailable", err
		}
		return http.StatusOK, "", nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, "", err
	}
	if state != "leased" || leaseUntil == nil || !leaseUntil.After(utcNow()) {
		return http.StatusConflict, "task execution is stale", nil
	}
	if typeName == "http" && !fullHTTPRunLive(ctx, tx, runID, payload) {
		return 409, "full HTTP run is stopped or paused", nil
	}
	assetRows := make([][]any, len(items))
	seenPOCRules := map[string]bool{}
	for index := range items {
		item := &items[index]
		if typeName == "http" && !browserTaskPayload(payload) {
			reconcileFullHTTPObservation(payload, item)
		}
		if browserTaskPayload(payload) {
			if len(items) != 1 || batchSeq != 0 {
				return 422, "browser requires one endpoint outcome", nil
			}
			if err := mergeBrowserObservation(ctx, tx, taskID, identity.AttemptNo, payload, item); err != nil {
				if isDeadlockError(err) {
					return 0, "", err
				}
				return 422, err.Error(), nil
			}
		}
		if typeName == "poc" {
			if seenPOCRules[item.RuleID] {
				return 422, "duplicate PoC template outcome in one batch", nil
			}
			seenPOCRules[item.RuleID] = true
		}
		targetKey, err := observationTarget(typeName, payload, sourceTarget, item)
		if err != nil {
			return http.StatusUnprocessableEntity, fmt.Sprintf("items[%d]: %v", index, err), nil
		}
		if typeName == "poc" {
			var alreadyAccepted bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM poc_template_receipts WHERE task_id=$1 AND rule_id=$2)`, taskID, item.RuleID).Scan(&alreadyAccepted); err != nil {
				if isDeadlockError(err) {
					return 0, "", err
				}
				return 500, "check accepted template failed", err
			}
			if alreadyAccepted {
				return 422, "PoC template already has an immutable completion receipt", nil
			}
		}
		if typeName == "http" {
			if err := validateFullHTTPIdentity(*item, taskID, identity.AttemptNo, payload); err != nil && !browserTaskPayload(payload) {
				return 422, err.Error(), nil
			}
			if err := preserveFullHTTPPositive(ctx, tx, taskID, payload, item); err != nil {
				if isDeadlockError(err) {
					return 0, "", err
				}
				return 500, "preserve full HTTP response failed", err
			}
		}
		raw, _ := json.Marshal(item)
		stored, original, err := observationStorageJSON(raw)
		if err != nil {
			return http.StatusBadRequest, "invalid observation JSON", nil
		}
		assetRows[index] = []any{newID(), runID, taskID, identity.AttemptNo, batchSeq, index, targetKey, stored, original}
	}
	if browserTaskPayload(payload) {
		sanitized, _ := json.Marshal(items)
		batchIndex, _, err = observationStorageJSON(sanitized)
		if err != nil {
			return 422, "invalid browser index", nil
		}
	}
	// Sort CopyFrom rows deterministically by (target_key, item_index) while
	// keeping original item_index values intact for ordered replay.
	sort.Slice(assetRows, func(i, j int) bool {
		ti, tj := assetRows[i][6].(string), assetRows[j][6].(string)
		if ti != tj {
			return ti < tj
		}
		return assetRows[i][5].(int) < assetRows[j][5].(int)
	})
	_, err = tx.Exec(ctx, `INSERT INTO task_batches(task_id,attempt_no,batch_seq,content_hash,items) VALUES ($1,$2,$3,$4,$5)`,
		taskID, identity.AttemptNo, batchSeq, hash, batchIndex)
	if err == nil && typeName == "http" {
		err = acceptHTTPProgress(ctx, tx, taskID, identity.AttemptNo, payload, items)
	}
	if err == nil {
		var copied int64
		copied, err = tx.CopyFrom(ctx, pgx.Identifier{"assets"},
			[]string{"id", "run_id", "task_id", "attempt_no", "batch_seq", "item_index", "target_key", "observation", "observation_raw"},
			pgx.CopyFromRows(assetRows))
		if err == nil && copied != int64(len(assetRows)) {
			err = fmt.Errorf("copied %d of %d assets", copied, len(assetRows))
		}
	}
	if err == nil && typeName == "poc" {
		err = acceptPOCTemplates(ctx, tx, taskID, identity.AttemptNo, batchSeq, payload)
	}
	if err == nil && typeName == "port" {
		err = acceptPortPositives(ctx, tx, taskID, runID, identity.AttemptNo, batchSeq)
		if err == nil {
			err = derivePortTasks(ctx, tx, taskID, runID, identity.AttemptNo, payload, batchSeq)
		}
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		return 0, "", err
	}
	return http.StatusOK, "", nil
}

func (s *Server) completeTask(w http.ResponseWriter, r *http.Request) {
	var request struct {
		taskIdentity
		LastBatchSeq int `json:"last_batch_seq"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authenticateWorker(r.Context(), request.WorkerID, request.SessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if request.AttemptNo < 1 || request.LastBatchSeq < -1 {
		writeError(w, http.StatusBadRequest, "attempt_no must be positive and last_batch_seq must be at least -1")
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	var runID string
	if err = tx.QueryRow(r.Context(), `SELECT run_id FROM tasks WHERE id=$1 AND worker_id=$2 AND session_id=$3`,
		r.PathValue("id"), request.WorkerID, request.SessionID).Scan(&runID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "task not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "complete task failed")
		return
	}
	if err = tx.QueryRow(r.Context(), `SELECT id FROM runs WHERE id=$1 FOR NO KEY UPDATE`, runID).Scan(&runID); err != nil {
		writeError(w, http.StatusInternalServerError, "complete task failed")
		return
	}
	var typeName, state, sourceTarget string
	var payload json.RawMessage
	var attempt, committedLastSeq int
	var acceptedCompletionID *string
	var leaseUntil *time.Time
	err = tx.QueryRow(r.Context(), `SELECT type,state,attempt_no,payload,target_key,lease_until,last_batch_seq,completion_id FROM tasks
		WHERE id=$1 AND run_id=$2 AND worker_id=$3 AND session_id=$4 FOR NO KEY UPDATE`,
		r.PathValue("id"), runID, request.WorkerID, request.SessionID).Scan(&typeName, &state, &attempt, &payload, &sourceTarget, &leaseUntil, &committedLastSeq, &acceptedCompletionID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "task not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "complete task failed")
		return
	}
	if state == "completed" && attempt == request.AttemptNo {
		if committedLastSeq != request.LastBatchSeq {
			writeError(w, http.StatusConflict, "completion receipt has a different final batch")
			return
		}
		_ = tx.Commit(r.Context())
		notifyClaims()
		writeJSON(w, http.StatusOK, map[string]any{"completed": true, "completion_id": acceptedCompletionID})
		return
	}
	if state != "leased" || attempt != request.AttemptNo || leaseUntil == nil || !leaseUntil.After(utcNow()) {
		writeError(w, http.StatusConflict, "task execution is stale")
		return
	}
	var count int
	var minSeq, maxSeq *int
	if err := tx.QueryRow(r.Context(), `SELECT count(*),min(batch_seq),max(batch_seq) FROM task_batches WHERE task_id=$1 AND attempt_no=$2`,
		r.PathValue("id"), request.AttemptNo).Scan(&count, &minSeq, &maxSeq); err != nil {
		writeError(w, http.StatusInternalServerError, "verify batches failed")
		return
	}
	if (request.LastBatchSeq == -1 && count != 0) || (request.LastBatchSeq >= 0 &&
		(count != request.LastBatchSeq+1 || minSeq == nil || *minSeq != 0 || maxSeq == nil || *maxSeq != request.LastBatchSeq)) {
		writeError(w, http.StatusConflict, "complete batch sequence is not committed")
		return
	}
	if typeName == "http" && !fullHTTPRunLive(r.Context(), tx, runID, payload) {
		writeError(w, 409, "full HTTP run is stopped or paused")
		return
	}
	if err = finishTaskQuota(r.Context(), tx, r.PathValue("id"), request.AttemptNo, request.WorkerID, request.SessionID, true, "agent completed after process exit"); err != nil {
		writeError(w, 500, "release completion quota failed")
		return
	}
	if typeName == "port" {
		if err := derivePortTasks(r.Context(), tx, r.PathValue("id"), runID, request.AttemptNo, payload); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if typeName == "service" {
		if err := deriveServiceWebTasks(r.Context(), tx, r.PathValue("id"), runID, request.AttemptNo, payload); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	completionID := newID()
	if typeName == "http" && !browserTaskPayload(payload) {
		if err := deriveBrowserTasks(r.Context(), tx, r.PathValue("id"), runID, request.AttemptNo, completionID, payload); err != nil {
			writeError(w, 422, err.Error())
			return
		}
	}
	if browserTaskPayload(payload) {
		if err := validateBrowserParent(r.Context(), tx, payload); err != nil {
			writeError(w, 409, err.Error())
			return
		}
	}
	// Browser applicability can finalize the parent's observation (for example
	// a blocked cross-origin redirect). Summarize that final evidence, not its
	// earlier pending-browser state. Any validation failure rolls back derivation.
	outcome, coverage, err := completeOutcome(r.Context(), tx, r.PathValue("id"), typeName, request.AttemptNo, payload)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if typeName == "http" || typeName == "service" {
		if err := derivePOCTasks(r.Context(), tx, r.PathValue("id"), runID, request.AttemptNo, typeName, sourceTarget, payload); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	_, err = tx.Exec(r.Context(), `UPDATE tasks SET state='completed',last_batch_seq=$1,lease_until=NULL,rate_until=NULL,
		completed_at=now(),updated_at=now(),accepted_attempt_no=attempt_no,completion_id=$3,outcome=$4,coverage=$5 WHERE id=$2`, request.LastBatchSeq, r.PathValue("id"), completionID, outcome, coverage)
	if err == nil {
		err = sealCompletionEvidence(r.Context(), tx, r.PathValue("id"), typeName, request.AttemptNo, payload)
	}
	if err == nil && typeName == "poc" {
		err = sealPOCBatchReceipts(r.Context(), tx, r.PathValue("id"), payload)
	}
	if err == nil {
		_, err = tx.Exec(r.Context(), `UPDATE tasks SET payload=payload||jsonb_build_object('source_completion_id',$3::text)
      WHERE run_id=$1 AND payload->>'source_task_id'=$2 AND state='queued'`, runID, r.PathValue("id"), completionID)
	}
	if err == nil {
		err = summarizeWorkerTasks(r.Context(), tx, request.WorkerID, request.SessionID)
	}
	if err == nil {
		err = finalizeRun(r.Context(), tx, runID)
	}
	if err != nil || tx.Commit(r.Context()) != nil {
		writeError(w, http.StatusInternalServerError, "complete task failed")
		return
	}
	notifyClaims()
	writeJSON(w, http.StatusOK, map[string]any{"completed": true, "completion_id": completionID})
}

func derivePortTasks(ctx context.Context, tx pgx.Tx, taskID, runID string, attempt int, payload json.RawMessage, batches ...int) error {
	var config struct {
		HTTPEnabled bool `json:"http_enabled"`
	}
	if err := json.Unmarshal(payload, &config); err != nil {
		return errors.New("invalid persisted port task payload")
	}
	var batch *int
	if len(batches) > 0 {
		batch = &batches[0]
	}
	rows, err := tx.Query(ctx, `SELECT a.observation,t.payload FROM assets a JOIN tasks t ON t.id=a.task_id WHERE a.task_id=$1 AND a.attempt_no=$2
		AND ($3::int IS NULL OR a.batch_seq=$3) AND a.observation->>'kind'='port' AND COALESCE(a.observation->>'error','')='' AND COALESCE((a.observation->>'port')::int,0) BETWEEN 1 AND 65535
 UNION ALL SELECT a.observation,t.payload FROM port_positive_receipts p JOIN assets a ON a.id=p.observation_id JOIN tasks t ON t.id=p.source_task_id
 WHERE $3::int IS NULL AND p.run_id=$4 AND p.target_key=ANY($5::text[])`, taskID, attempt, batch, runID, taskTargetKeys(payload))
	if err != nil {
		return fmt.Errorf("load discovered ports: %w", err)
	}
	defer rows.Close()
	portsByIP := make(map[string]map[int]struct{})
	for rows.Next() {
		var raw, sourcePayload []byte
		var observation Observation
		if err := rows.Scan(&raw, &sourcePayload); err != nil || json.Unmarshal(raw, &observation) != nil {
			return errors.New("invalid persisted port observation")
		}
		ip, err := observationTarget("port", sourcePayload, payloadTarget(sourcePayload), &observation)
		if err != nil {
			return fmt.Errorf("invalid persisted port observation: %w", err)
		}
		if portsByIP[ip] == nil {
			portsByIP[ip] = make(map[int]struct{})
		}
		portsByIP[ip][observation.Port] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("load discovered ports: %w", err)
	}
	ips := make([]string, 0, len(portsByIP))
	for ip := range portsByIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	var serviceProfile string
	if err = tx.QueryRow(ctx, `SELECT COALESCE(rules_snapshot->>'service_profile','') FROM runs WHERE id=$1`, runID).Scan(&serviceProfile); err != nil {
		return err
	}
	for _, ip := range ips {
		ports := make([]int, 0, len(portsByIP[ip]))
		for port := range portsByIP[ip] {
			ports = append(ports, port)
		}
		sort.Ints(ports)
		selectedRows, err := tx.Query(ctx, `SELECT port FROM port_service_work WHERE run_id=$1 AND target_key=$2 AND profile=$3`, runID, ip, serviceProfile)
		if err != nil {
			return err
		}
		for selectedRows.Next() {
			var port int
			if err = selectedRows.Scan(&port); err != nil {
				selectedRows.Close()
				return err
			}
			delete(portsByIP[ip], port)
		}
		selectedRows.Close()
		if err = selectedRows.Err(); err != nil {
			return err
		}
		pending := ports[:0]
		for _, port := range ports {
			if _, exists := portsByIP[ip][port]; exists {
				pending = append(pending, port)
			}
		}
		ports = pending
		var discovering bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks t JOIN task_targets tt ON tt.task_id=t.id
 WHERE t.run_id=$1 AND tt.target_key=$2 AND t.type='port' AND t.state IN('queued','leased'))`, runID, ip).Scan(&discovering); err != nil {
			return err
		}
		ports, err = fingerprintPorts(ctx, tx, runID, ip, ports, discovering)
		if err != nil {
			return err
		}
		if err := insertPortServiceBatch(ctx, tx, runID, taskID, ip, serviceProfile, attempt, ports, config.HTTPEnabled, serviceMicroBatchSize); err != nil {
			return err
		}
	}
	return nil
}

type taskEndpoint struct {
	WorkKey string `json:"work_key,omitempty"`
	IP      string `json:"ip,omitempty"`
	Port    int    `json:"port,omitempty"`
	Host    string `json:"host,omitempty"`
	URL     string `json:"url,omitempty"`
}

func endpointBaseURL(endpoint taskEndpoint) (*url.URL, error) {
	if endpoint.URL != "" {
		u, err := url.Parse(endpoint.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, errors.New("invalid HTTP endpoint URL")
		}
		return u, nil
	}
	host := endpoint.Host
	if host == "" {
		host = endpoint.IP
	}
	if host == "" {
		return nil, errors.New("HTTP endpoint has no host")
	}
	scheme := "http"
	if endpoint.Port == 443 || endpoint.Port == 8443 || endpoint.Port == 9443 {
		scheme = "https"
	}
	if endpoint.Port > 0 {
		host = net.JoinHostPort(host, strconv.Itoa(endpoint.Port))
	}
	return url.Parse(scheme + "://" + host + "/")
}

func origin(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + strconv.Itoa(urlPortNumber(u))
}

func urlPortNumber(u *url.URL) int {
	if port, err := strconv.Atoi(u.Port()); err == nil && port > 0 {
		return port
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func sameOriginURL(base *url.URL, raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && origin(base) == origin(u)
}

func observedEndpoint(endpoint taskEndpoint, raw string) (*url.URL, bool) {
	if endpoint.URL != "" {
		base, err := endpointBaseURL(endpoint)
		if err != nil {
			return nil, false
		}
		return sameOriginURL(base, raw)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, false
	}
	host := endpoint.Host
	if host == "" {
		host = endpoint.IP
	}
	if canonicalTarget(host) != canonicalTarget(u.Hostname()) {
		return nil, false
	}
	if endpoint.Port > 0 {
		if urlPortNumber(u) != endpoint.Port {
			return nil, false
		}
	}
	return u, true
}

func derivePOCTasks(ctx context.Context, tx pgx.Tx, triggerTaskID, runID string, triggerAttempt int, triggerType, sourceTarget string, payload json.RawMessage) error {
	var snapshotRaw []byte
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT poc_enabled,rules_snapshot FROM runs WHERE id=$1`, runID).Scan(&enabled, &snapshotRaw); err != nil {
		return fmt.Errorf("load PoC snapshot: %w", err)
	}
	if !enabled {
		return nil
	}
	var snapshot ruleSnapshot
	if err := json.Unmarshal(snapshotRaw, &snapshot); err != nil {
		return errors.New("invalid persisted PoC snapshot")
	}
	if len(snapshot.POC) == 0 {
		return nil
	}
	if snapshot.POCPolicy == "" {
		if triggerType != "http" {
			return nil
		}
		if err := deriveLegacyPOCTasks(ctx, tx, triggerTaskID, runID, triggerAttempt, sourceTarget, payload, snapshot.POC); err != nil {
			return err
		}
		return groupDerivedPOCBatches(ctx, tx, runID)
	}
	if snapshot.POCPolicy != "fingerprint" {
		return fmt.Errorf("unsupported persisted PoC policy %q", snapshot.POCPolicy)
	}
	if err := deriveFingerprintPOCTasks(ctx, tx, triggerTaskID, runID, triggerAttempt, triggerType, sourceTarget, snapshot); err != nil {
		return err
	}
	return groupDerivedPOCBatches(ctx, tx, runID)
}

func deriveLegacyPOCTasks(ctx context.Context, tx pgx.Tx, parentID, runID string, attempt int, sourceTarget string, payload json.RawMessage, rules []rulelib.Rule) error {
	var config struct {
		Endpoints []taskEndpoint `json:"endpoints"`
	}
	if err := json.Unmarshal(payload, &config); err != nil || len(config.Endpoints) == 0 {
		return errors.New("invalid persisted HTTP task payload")
	}
	rows, err := tx.Query(ctx, `SELECT observation FROM assets WHERE task_id=$1 AND attempt_no=$2
		AND observation->>'kind'='http' AND COALESCE((observation->>'status_code')::int,0)>0 ORDER BY batch_seq,item_index`, parentID, attempt)
	if err != nil {
		return fmt.Errorf("load HTTP observations: %w", err)
	}
	defer rows.Close()
	endpoints := make(map[string]taskEndpoint)
	for rows.Next() {
		var raw []byte
		var observation Observation
		if err := rows.Scan(&raw); err != nil || json.Unmarshal(raw, &observation) != nil {
			return errors.New("invalid persisted HTTP observation")
		}
		for _, endpoint := range config.Endpoints {
			observedURL, ok := observedEndpoint(endpoint, observation.URL)
			if !ok {
				continue
			}
			endpointTarget := endpoint.URL
			if endpointTarget == "" {
				endpointTarget = endpoint.Host
			}
			if endpointTarget == "" {
				endpointTarget = endpoint.IP
			}
			if observation.Target != "" && canonicalTarget(observation.Target) != canonicalTarget(endpointTarget) {
				continue
			}
			observedURL.Path, observedURL.RawPath, observedURL.RawQuery, observedURL.Fragment = "/", "", "", ""
			derivedEndpoint := endpoint
			derivedEndpoint.URL = observedURL.String()
			if endpoint.URL != "" {
				if inputURL, parseErr := url.Parse(endpoint.URL); parseErr == nil {
					inputURL.Scheme, inputURL.Host = observedURL.Scheme, observedURL.Host
					inputURL.Path = strings.TrimRight(inputURL.Path, "/")
					inputURL.RawPath = strings.TrimRight(inputURL.RawPath, "/")
					inputURL.RawQuery, inputURL.Fragment, inputURL.ForceQuery = "", "", false
					derivedEndpoint.URL = inputURL.String()
				}
			}
			endpoints[origin(observedURL)] = derivedEndpoint
			break
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("load HTTP observations: %w", err)
	}
	rows.Close()
	keys := make([]string, 0, len(endpoints))
	for key := range endpoints {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, endpointKey := range keys {
		for _, rule := range rules {
			if err := insertPOCTask(ctx, tx, runID, parentID, attempt, endpointKey, sourceTarget, endpoints[endpointKey], rule, nil, "legacy_all_enabled", false, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func insertPOCTask(ctx context.Context, tx pgx.Tx, runID, parentID string, attempt int, endpointKey, targetKey string, endpoint taskEndpoint, rule rulelib.Rule, matchedProducts []string, triggerReason string, fingerprintPolicy bool, cluster ...bool) error {
	payload, _ := json.Marshal(map[string]any{"endpoint": endpoint, "rules": []rulelib.Rule{rule}, "execution_timeout_seconds": 90,
		"matched_products": matchedProducts, "trigger_reason": triggerReason, "source_task_id": parentID, "source_attempt_no": attempt, "nuclei_cluster": len(cluster) > 0 && cluster[0]})
	taskID := newID()
	derivedKey := fmt.Sprintf("poc:%s:%d:%s:%s", parentID, attempt, endpointKey, rule.ID)
	if fingerprintPolicy {
		derivedKey = fmt.Sprintf("poc-fingerprint:%s:%s:%d", endpointKey, rule.ID, rule.Revision)
	}
	var grouped bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM poc_batch_derived_keys WHERE run_id=$1 AND derived_key=$2)`, runID, derivedKey).Scan(&grouped); err != nil {
		return err
	}
	if grouped {
		return nil
	}
	result, err := tx.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES($1,$2,'poc',$3,$4,$5)
		ON CONFLICT(run_id,derived_key) DO NOTHING`, taskID, runID, payload, derivedKey, targetKey)
	if err != nil || result.RowsAffected() == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES($1,$2)`, taskID, targetKey)
	return err
}

func insertDerivedTask(ctx context.Context, tx pgx.Tx, runID, parentID, typeName, targetKey string, chunk, timeout int, endpoints []map[string]any) error {
	profile := map[string]any{"endpoints": endpoints, "timeout_seconds": timeout, "execution_timeout_seconds": 90, "source_task_id": parentID}
	if typeName == "service" {
		var required string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(rules_snapshot->>'service_profile','') FROM runs WHERE id=$1`, runID).Scan(&required); err != nil {
			return err
		}
		if required != "" {
			profile["service_profile"] = required
		}
	}
	if typeName == "http" {
		var bundle, webProfile, bundleSchema, enrichmentProfile, executionProfile, browserProfile string
		var scanOptions []byte
		if err := tx.QueryRow(ctx, `SELECT COALESCE(rules_snapshot->>'fingerprint_bundle',''),COALESCE(rules_snapshot->>'web_profile',''),COALESCE(rules_snapshot->>'fingerprint_bundle_schema',''),COALESCE(rules_snapshot->>'web_enrichment_profile',''),COALESCE(rules_snapshot->>'web_execution_profile',''),COALESCE(rules_snapshot->>'web_browser_profile',''),rules_snapshot->'web_scan_options' FROM runs WHERE id=$1`, runID).Scan(&bundle, &webProfile, &bundleSchema, &enrichmentProfile, &executionProfile, &browserProfile, &scanOptions); err != nil {
			return err
		}
		if bundle != "" {
			profile["fingerprint_bundle"] = bundle
			profile["fingerprint_bundle_schema"] = bundleSchema
			profile["web_profile"] = webProfile
		}
		if enrichmentProfile != "" {
			profile["web_enrichment_profile"] = enrichmentProfile
		}
		for i := range endpoints {
			endpoints[i]["work_key"] = fmt.Sprintf("web:%s:%d", targetKey, chunk)
		}
		profile["max_requests"] = 8
		if executionProfile != "" {
			profile["web_execution_profile"] = executionProfile
			profile["web_browser_profile"] = browserProfile
			if len(scanOptions) > 0 && string(scanOptions) != "null" {
				profile["web_scan_options"] = json.RawMessage(scanOptions)
			}
			profile["execution_timeout_seconds"] = 1260
			profile["max_requests"] = 16384
		}
		profile["max_body_bytes"] = 2 << 20
		profile["max_icons"] = 2
	}
	payload, _ := json.Marshal(profile)
	taskID := newID()
	result, err := tx.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (run_id,derived_key) DO NOTHING`,
		taskID, runID, typeName, payload, fmt.Sprintf("derived:%s:%s:%s:%d", parentID, typeName, targetKey, chunk), targetKey)
	if err != nil || result.RowsAffected() == 0 {
		return err
	}
	return insertTaskTargets(ctx, tx, taskID, payload)
}

func (s *Server) releaseTask(w http.ResponseWriter, r *http.Request) {
	var request struct {
		taskIdentity
		Reason       string `json:"reason"`
		Retryable    bool   `json:"retryable"`
		FailureClass string `json:"failure_class"`
		Stopped      bool   `json:"stopped"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authenticateWorker(r.Context(), request.WorkerID, request.SessionID); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	request.FailureClass = strings.TrimSpace(request.FailureClass)
	if request.AttemptNo < 1 || len(request.Reason) > 2000 || (request.FailureClass != "" && request.FailureClass != "execution_timeout") {
		writeError(w, http.StatusBadRequest, "attempt_no must be positive; reason must not exceed 2000 characters; failure_class must be empty or execution_timeout")
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	var runID string
	if err = tx.QueryRow(r.Context(), `SELECT run_id FROM tasks WHERE id=$1 AND worker_id=$2 AND session_id=$3 AND attempt_no=$4`,
		r.PathValue("id"), request.WorkerID, request.SessionID, request.AttemptNo).Scan(&runID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "task execution is stale")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "release task failed")
		return
	}
	if err = tx.QueryRow(r.Context(), `SELECT id FROM runs WHERE id=$1 FOR NO KEY UPDATE`, runID).Scan(&runID); err != nil {
		writeError(w, http.StatusInternalServerError, "release task failed")
		return
	}
	var finalState string
	err = tx.QueryRow(r.Context(), `UPDATE tasks SET
		state=CASE WHEN state='cancelled' THEN 'cancelled' WHEN $1 AND ($2='' OR execution_failures+1<3) AND attempt_no<6 AND COALESCE(first_started_at,now())>now()-interval '30 minutes' THEN 'queued' ELSE 'failed' END,
		execution_failures=execution_failures+CASE WHEN $2='execution_timeout' THEN 1 ELSE 0 END,
		error=$3,worker_id=NULL,session_id=NULL,lease_until=NULL,rate_until=NULL,updated_at=now()
		WHERE id=$4 AND run_id=$5 AND worker_id=$6 AND session_id=$7 AND attempt_no=$8 AND state IN('leased','cancelled')
		RETURNING run_id,state`, request.Retryable, request.FailureClass, request.Reason, r.PathValue("id"), runID,
		request.WorkerID, request.SessionID, request.AttemptNo).Scan(&runID, &finalState)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "task execution is stale")
		return
	}
	if err == nil {
		err = finishTaskQuota(r.Context(), tx, r.PathValue("id"), request.AttemptNo, request.WorkerID, request.SessionID, request.Stopped, request.Reason)
	}
	if err == nil {
		err = summarizeWorkerTasks(r.Context(), tx, request.WorkerID, request.SessionID)
	}
	if err == nil && finalState == "failed" {
		err = finalizeRun(r.Context(), tx, runID)
	}
	if err != nil || tx.Commit(r.Context()) != nil {
		writeError(w, http.StatusInternalServerError, "release task failed")
		return
	}
	notifyClaims()
	writeJSON(w, http.StatusOK, map[string]bool{"released": true})
}

func finalizeRun(ctx context.Context, tx pgx.Tx, runID string) error {
	if err := dispatchSettledPortServices(ctx, tx, runID); err != nil {
		return err
	}
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE run_id=$1 AND state IN ('queued','leased'))`, runID).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return nil
	}
	var failed, cancelled, completed int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='failed'),count(*) FILTER (WHERE state='cancelled'),count(*) FILTER (WHERE state='completed') FROM tasks WHERE run_id=$1`, runID).Scan(&failed, &cancelled, &completed); err != nil {
		return err
	}
	status := "completed"
	if (failed > 0 || cancelled > 0) && completed > 0 {
		status = "partial"
	} else if failed > 0 {
		status = "failed"
	} else if cancelled > 0 {
		status = "cancelled"
	}
	_, err := tx.Exec(ctx, `UPDATE runs SET status=$1,error=COALESCE((SELECT NULLIF(error,'') FROM tasks WHERE run_id=$2 AND state='failed' ORDER BY updated_at DESC LIMIT 1),''),updated_at=now() WHERE id=$2 AND status NOT IN ('cancelled','cancelling')`, status, runID)
	if err == nil {
		_, err = tx.Exec(ctx, `DELETE FROM run_summaries WHERE run_id=$1`, runID)
	}
	return err
}
