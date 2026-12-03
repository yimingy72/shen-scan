\set ON_ERROR_STOP on
-- Supply exactly one run_id with psql -v run_id=... . Not executed here.
-- Final endpoint view is not original-input/port-discovery coverage.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT type,CASE WHEN type='http' THEN COALESCE(NULLIF(payload->>'phase',''),'base') ELSE '' END phase,
 state,outcome,coverage,attempt_no,(COALESCE(error,'')<>'') task_error,count(*)
FROM tasks WHERE run_id=:'run_id' GROUP BY 1,2,3,4,5,6,7 ORDER BY 1,2,3,4,5,6,7;
WITH rt AS (SELECT t.id,t.type,t.state,t.attempt_no,t.updated_at,t.error,t.coverage,tt.target_key FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=:'run_id'),
 ob AS (SELECT a.id,a.task_id,a.observed_at,a.observation,a.target_key,t.payload task_payload FROM assets a JOIN tasks t
 ON t.id=a.task_id WHERE a.run_id=:'run_id' AND ((COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed') OR EXISTS(SELECT 1 FROM port_positive_receipts p WHERE p.observation_id=a.id) OR EXISTS(SELECT 1 FROM poc_template_receipts p WHERE p.observation_id=a.id))
 AND (COALESCE(t.payload->>'phase','')<>'browser' OR EXISTS(SELECT 1 FROM tasks bp JOIN assets pa ON pa.task_id=bp.id AND pa.id=t.payload->'browser_parent'->>'observation_id' WHERE bp.id=t.payload->>'source_task_id' AND bp.state='completed' AND bp.accepted_attempt_no=(t.payload->>'source_attempt_no')::int AND bp.completion_id=t.payload->>'source_completion_id'))
 AND NOT EXISTS(SELECT 1 FROM tasks b JOIN assets ba ON ba.task_id=b.id AND ba.attempt_no=b.accepted_attempt_no
 WHERE b.run_id=t.run_id AND b.state='completed' AND b.payload->>'phase'='browser' AND b.payload->'browser_parent'->>'observation_id'=a.id
 AND b.payload->>'source_task_id'=t.id AND (b.payload->>'source_attempt_no')::int=t.accepted_attempt_no AND b.payload->>'source_completion_id'=t.completion_id)), latest AS (
 SELECT DISTINCT ON(target_key,COALESCE(observation->>'url',observation->>'target')) *
 FROM ob WHERE observation->>'kind'='http'
 ORDER BY target_key,COALESCE(observation->>'url',observation->>'target'),
 (COALESCE((observation->>'status_code')::int,0)>0) DESC,observed_at DESC,id DESC)
SELECT observation->>'coverage' AS coverage, observation->>'outcome' AS outcome,
 COALESCE(observation->'browser'->'js_dom'->>'state',observation->'browser'->>'state','not_selected_or_legacy') AS js_dom,
 COALESCE(observation->'screenshot'->>'state','not_selected_or_legacy') AS screenshot,
 (COALESCE(observation->>'error','')<>'') AS observation_error,
 (COALESCE((observation->>'status_code')::int,0)>0) AS responded, count(*)
FROM latest GROUP BY 1,2,3,4,5,6 ORDER BY 1,2,3,4,5,6;
ROLLBACK;
