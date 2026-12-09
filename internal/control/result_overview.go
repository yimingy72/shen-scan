package control

import (
	"encoding/json"
	"net/http"
)

// Read-only task counters: browser work is an HTTP task with phase=browser.
// Denominators grow as earlier stages discover new work; they are not ETAs.
const runOverviewQuery = `WITH work AS (
 SELECT id,target_key,type,state,error,updated_at,coverage,created_at,first_started_at,completed_at,
 CASE WHEN payload->>'phase'='browser' THEN 'browser' ELSE type END stage,
 CASE WHEN error ~* 'timeout|deadline|timed out' THEN 'timeout'
 WHEN error ~* 'browser|chrom|obscura|render' THEN 'browser'
 WHEN error ~* 'budget|quota|permit' THEN 'quota'
 WHEN error ~* 'guard|blocked|forbidden|disallowed' THEN 'guard'
 WHEN error ~* 'connect|dns|network|refused|reset|tls' THEN 'network'
 ELSE 'other' END category
 FROM tasks WHERE run_id=$1
), stages AS (
 SELECT stage,count(*) total,count(*) FILTER(WHERE state='completed') completed,
 count(*) FILTER(WHERE state='queued') queued,count(*) FILTER(WHERE state='leased') running,
 count(*) FILTER(WHERE state='failed') failed,count(*) FILTER(WHERE state='cancelled') cancelled,
 count(*) FILTER(WHERE state='completed' AND coverage='partial') partial,
 extract(epoch FROM max(CASE WHEN first_started_at IS NOT NULL THEN COALESCE(completed_at,CASE WHEN state IN('queued','leased') THEN now() ELSE updated_at END) END)-min(first_started_at))::float8 wall_seconds,
 sum(CASE WHEN first_started_at IS NOT NULL OR state='queued' THEN GREATEST(extract(epoch FROM COALESCE(first_started_at,now())-created_at),0) END)::float8 queue_seconds,
 count(first_started_at) timing_tasks
 FROM work GROUP BY stage
), failures AS (
 SELECT category,count(*) count FROM work WHERE state='failed' GROUP BY category
), recent AS (
 SELECT id,target_key target,stage,state,error,updated_at FROM work
 WHERE state='failed' ORDER BY updated_at DESC,id LIMIT 20
)
SELECT COALESCE((SELECT jsonb_agg(to_jsonb(s) ORDER BY stage) FROM stages s),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(to_jsonb(f) ORDER BY count DESC,category) FROM failures f),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY updated_at DESC,id) FROM recent r),'[]'::jsonb),
 (SELECT jsonb_build_object('actual_wire_requests',sum(c.actual_sent),'reused_requests',sum(c.reused_requests),
 'checkpointed_executions',count(DISTINCT (c.task_id,c.attempt_no,c.worker_id,c.session_id)),
 'last_checkpoint_at',max(c.updated_at),'scope','agent-fetch checkpoints across all attempts; reuse includes fetch replays and reported active cache hits')
 FROM http_fetch_checkpoints c JOIN tasks t ON t.id=c.task_id WHERE t.run_id=$1)`

const runTargetAlertsQuery = `WITH ` + browserSupersededKeyCTE + `,
 ` + validTasksCTE + `,
 ` + receiptIDsCTE + `,
 active_http AS (
  SELECT a.target_key,
   COALESCE((a.observation->>'status_code')::int,0) status_code,
   COALESCE(a.observation->>'error','') error,
   COALESCE(a.observation->>'coverage','') coverage,
   COALESCE(a.observation->>'outcome','') outcome,
   COALESCE(a.observation->'browser'->>'stop_reason','') browser_stop,
   COALESCE(a.observation->'screenshot'->>'stop_reason','') shot_stop
  FROM assets a JOIN valid_tasks t ON t.id=a.task_id
  WHERE a.run_id=$1 AND a.observation->>'kind'='http'
   AND ((t.eff_attempt=a.attempt_no AND t.state='completed') OR a.id IN (SELECT observation_id FROM receipt_ids))
   AND (t.accepted_attempt_no IS NULL OR t.completion_id IS NULL OR (a.id||chr(31)||t.id||chr(31)||t.accepted_attempt_no::text||chr(31)||t.completion_id) NOT IN (SELECT k FROM browser_superseded))
 )
 SELECT jsonb_build_object(
  'targets_total',(SELECT count(DISTINCT tt.target_key) FROM task_targets tt JOIN tasks t ON t.id=tt.task_id WHERE t.run_id=$1),
  'targets_with_failed_tasks',(SELECT count(DISTINCT tt.target_key) FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=$1 AND t.state='failed'),
  'targets_with_errors',(SELECT count(DISTINCT target_key) FROM (
   SELECT tt.target_key FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=$1 AND t.state='failed'
   UNION
   SELECT a.target_key FROM assets a JOIN valid_tasks t ON t.id=a.task_id WHERE a.run_id=$1 AND COALESCE(a.observation->>'error','')<>'' AND ((t.eff_attempt=a.attempt_no AND t.state='completed') OR a.id IN (SELECT observation_id FROM receipt_ids))
  ) e),
  'limited_targets',(SELECT count(*) FROM run_target_policies WHERE run_id=$1 AND open_flood AND fingerprint_count<open_port_count),
  'http_no_response',(SELECT count(*) FROM active_http WHERE status_code=0),
  'targets_with_no_response',(SELECT count(DISTINCT target_key) FROM active_http WHERE status_code=0),
  'http_redirect_blocked',(SELECT count(*) FROM active_http WHERE browser_stop LIKE 'cross-origin-redirect%' OR browser_stop='tls-downgrade-blocked' OR shot_stop IN('cross-origin-redirect','tls-downgrade-blocked')),
  'targets_with_redirect_blocked',(SELECT count(DISTINCT target_key) FROM active_http WHERE browser_stop LIKE 'cross-origin-redirect%' OR browser_stop='tls-downgrade-blocked' OR shot_stop IN('cross-origin-redirect','tls-downgrade-blocked')),
  'http_waf_blocked',(SELECT count(*) FROM active_http WHERE browser_stop='waf-blocked' OR shot_stop='waf-blocked'),
  'targets_with_waf',(SELECT count(DISTINCT target_key) FROM active_http WHERE browser_stop='waf-blocked' OR shot_stop='waf-blocked'),
  'http_non_html',(SELECT count(*) FROM active_http WHERE browser_stop='non-html-content-type' OR shot_stop='non-html-content-type'),
  'targets_with_non_html',(SELECT count(DISTINCT target_key) FROM active_http WHERE browser_stop='non-html-content-type' OR shot_stop='non-html-content-type'),
  'http_partial',(SELECT count(*) FROM active_http WHERE coverage='partial' OR outcome='incomplete'),
  'targets_with_partial_http',(SELECT count(DISTINCT target_key) FROM active_http WHERE coverage='partial' OR outcome='incomplete')
 )`

func (s *Server) getRunOverview(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	var stages, failures, recent, fetch, alerts json.RawMessage
	if err := s.db.QueryRow(r.Context(), runOverviewQuery, r.PathValue("id")).Scan(&stages, &failures, &recent, &fetch); err != nil {
		writeError(w, http.StatusInternalServerError, "读取任务概览失败")
		return
	}
	if err := s.db.QueryRow(r.Context(), runTargetAlertsQuery, r.PathValue("id")).Scan(&alerts); err != nil {
		writeError(w, http.StatusInternalServerError, "读取目标告警汇总失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stages": stages, "failures": failures, "recent_failures": recent, "http_fetch": fetch, "target_alerts": alerts})
}
