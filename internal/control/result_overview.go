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
 active_obs AS MATERIALIZED (
  SELECT a.target_key,
   x.kind,
   COALESCE(x.status_code,0) status_code,
   COALESCE(x.error,'') error,
   COALESCE(x.coverage,'') coverage,
   COALESCE(x.outcome,'') outcome,
   COALESCE(x.browser->>'stop_reason','') browser_stop,
   COALESCE(x.screenshot->>'stop_reason','') shot_stop
  FROM (
   SELECT a.id,a.task_id,a.target_key,a.observation,t.accepted_attempt_no,t.completion_id
   FROM assets a JOIN valid_tasks t ON t.id=a.task_id
   WHERE a.run_id=$1
    AND ((t.eff_attempt=a.attempt_no AND t.state='completed') OR a.id IN (SELECT observation_id FROM receipt_ids))
   OFFSET 0
  ) a
  CROSS JOIN LATERAL jsonb_to_record(a.observation) AS x(kind text,status_code int,error text,coverage text,outcome text,browser jsonb,screenshot jsonb)
  WHERE x.kind<>'http' OR a.accepted_attempt_no IS NULL OR a.completion_id IS NULL OR (a.id||chr(31)||a.task_id||chr(31)||a.accepted_attempt_no::text||chr(31)||a.completion_id) NOT IN (SELECT k FROM browser_superseded)
 ),
 obs_summary AS (
  SELECT
   count(*) FILTER(WHERE kind='http' AND status_code=0) http_no_response,
   count(DISTINCT target_key) FILTER(WHERE kind='http' AND status_code=0) targets_with_no_response,
   count(*) FILTER(WHERE kind='http' AND (browser_stop LIKE 'cross-origin-redirect%' OR browser_stop='tls-downgrade-blocked' OR shot_stop IN('cross-origin-redirect','tls-downgrade-blocked'))) http_redirect_blocked,
   count(DISTINCT target_key) FILTER(WHERE kind='http' AND (browser_stop LIKE 'cross-origin-redirect%' OR browser_stop='tls-downgrade-blocked' OR shot_stop IN('cross-origin-redirect','tls-downgrade-blocked'))) targets_with_redirect_blocked,
   count(*) FILTER(WHERE kind='http' AND (browser_stop='waf-blocked' OR shot_stop='waf-blocked')) http_waf_blocked,
   count(DISTINCT target_key) FILTER(WHERE kind='http' AND (browser_stop='waf-blocked' OR shot_stop='waf-blocked')) targets_with_waf,
   count(*) FILTER(WHERE kind='http' AND (browser_stop='non-html-content-type' OR shot_stop='non-html-content-type')) http_non_html,
   count(DISTINCT target_key) FILTER(WHERE kind='http' AND (browser_stop='non-html-content-type' OR shot_stop='non-html-content-type')) targets_with_non_html,
   count(*) FILTER(WHERE kind='http' AND (coverage='partial' OR outcome='incomplete')) http_partial,
   count(DISTINCT target_key) FILTER(WHERE kind='http' AND (coverage='partial' OR outcome='incomplete')) targets_with_partial_http
  FROM active_obs
 )
 SELECT jsonb_build_object(
  'targets_total',(SELECT count(DISTINCT tt.target_key) FROM task_targets tt JOIN tasks t ON t.id=tt.task_id WHERE t.run_id=$1),
  'targets_with_failed_tasks',(SELECT count(DISTINCT tt.target_key) FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=$1 AND t.state='failed'),
  'targets_with_errors',(SELECT count(DISTINCT target_key) FROM (
   SELECT tt.target_key FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=$1 AND t.state='failed'
   UNION
   SELECT target_key FROM active_obs WHERE error<>''
  ) e),
  'limited_targets',(SELECT count(*) FROM run_target_policies WHERE run_id=$1 AND open_flood AND fingerprint_count<open_port_count),
  'http_no_response',s.http_no_response,
  'targets_with_no_response',s.targets_with_no_response,
  'http_redirect_blocked',s.http_redirect_blocked,
  'targets_with_redirect_blocked',s.targets_with_redirect_blocked,
  'http_waf_blocked',s.http_waf_blocked,
  'targets_with_waf',s.targets_with_waf,
  'http_non_html',s.http_non_html,
  'targets_with_non_html',s.targets_with_non_html,
  'http_partial',s.http_partial,
  'targets_with_partial_http',s.targets_with_partial_http
 ) FROM obs_summary s`

const runPOCSummaryQuery = `WITH raw_findings AS (
 SELECT a.id,a.observed_at,
  a.observation->>'finding_status' finding_status,
  a.observation->>'severity' severity,
  COALESCE(NULLIF(a.observation->>'template_id',''),'') template_id,
  COALESCE(NULLIF(a.observation->>'matched_at',''),'') matched_at
 FROM assets a JOIN tasks t ON t.id=a.task_id AND t.run_id=$1
 LEFT JOIN poc_template_receipts p ON p.observation_id=a.id
 WHERE a.run_id=$1 AND a.observation->>'kind'='poc'
  AND ((COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed') OR p.observation_id IS NOT NULL)
), dedup AS (
 SELECT DISTINCT ON (
  CASE WHEN template_id<>'' AND matched_at<>'' THEN template_id ELSE id END,
  CASE WHEN template_id<>'' AND matched_at<>'' THEN matched_at ELSE id END
 ) finding_status, severity
 FROM raw_findings
 ORDER BY
  CASE WHEN template_id<>'' AND matched_at<>'' THEN template_id ELSE id END,
  CASE WHEN template_id<>'' AND matched_at<>'' THEN matched_at ELSE id END,
  CASE finding_status WHEN 'matched' THEN 0 WHEN 'not_matched' THEN 1 WHEN 'incomplete' THEN 2 ELSE 3 END,
  observed_at DESC, id DESC
)
SELECT jsonb_build_object(
 'poc_enabled',r.poc_enabled,
 'poc_dispatch_mode',COALESCE(NULLIF(r.poc_dispatch_mode,''),'fingerprint'),
 'poc_rules_count',` + runPOCRulesCountExpr + `,
 'findings_total',(SELECT count(*) FROM dedup),
 'findings_matched',(SELECT count(*) FROM dedup WHERE finding_status='matched'),
 'findings_not_matched',(SELECT count(*) FROM dedup WHERE finding_status='not_matched'),
 'findings_error',(SELECT count(*) FROM dedup WHERE finding_status='error'),
 'findings_incomplete',(SELECT count(*) FROM dedup WHERE finding_status='incomplete')
) FROM runs r WHERE r.id=$1`

func (s *Server) getRunOverview(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	var stages, failures, recent, fetch, alerts, pocSummary json.RawMessage
	if err := s.db.QueryRow(r.Context(), runOverviewQuery, r.PathValue("id")).Scan(&stages, &failures, &recent, &fetch); err != nil {
		writeError(w, http.StatusInternalServerError, "读取任务概览失败")
		return
	}
	if err := s.db.QueryRow(r.Context(), runTargetAlertsQuery, r.PathValue("id")).Scan(&alerts); err != nil {
		writeError(w, http.StatusInternalServerError, "读取目标告警汇总失败")
		return
	}
	if err := s.db.QueryRow(r.Context(), runPOCSummaryQuery, r.PathValue("id")).Scan(&pocSummary); err != nil {
		writeError(w, http.StatusInternalServerError, "读取 PoC 汇总失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stages": stages, "failures": failures, "recent_failures": recent, "http_fetch": fetch, "target_alerts": alerts, "poc_summary": pocSummary})
}
