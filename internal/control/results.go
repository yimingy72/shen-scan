package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// payloadTarget remains the scheduling cursor; task_targets preserves every IP
// in a multi-target port shard and assets.target_key attributes each observation.
func payloadTarget(raw []byte) string {
	keys := taskTargetKeys(raw)
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

func backfillTargetKeys(ctx context.Context, db *pgxpool.Pool) error {
	for {
		rows, err := db.Query(ctx, `SELECT id,payload FROM tasks WHERE target_key='' LIMIT 500`)
		if err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for rows.Next() {
			var id string
			var raw []byte
			if err = rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return err
			}
			key := payloadTarget(raw)
			if key == "" {
				rows.Close()
				return errors.New("task has no source target")
			}
			batch.Queue(`UPDATE tasks SET target_key=$2 WHERE id=$1`, id, key)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if batch.Len() == 0 {
			break
		}
		if err = db.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	// Historical versions created only single-target tasks. New tasks always insert
	// all target mappings in the same transaction, including every IP in a shard.
	if _, err := db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) SELECT id,target_key FROM tasks WHERE target_key<>'' ON CONFLICT DO NOTHING`); err != nil {
		return err
	}
	_, err := db.Exec(ctx, `UPDATE assets a SET target_key=CASE WHEN a.observation->>'kind' IN('port','service') THEN COALESCE(NULLIF(a.observation->>'ip',''),NULLIF(a.observation->>'target',''),t.target_key) ELSE t.target_key END FROM tasks t WHERE t.id=a.task_id AND a.target_key=''`)
	if err != nil {
		return err
	}
	return initializeEarlyPorts(ctx, db)
}

const browserSupersededCTE = `browser_superseded AS MATERIALIZED (
 SELECT DISTINCT (b.payload->'browser_parent'->>'observation_id') obs_id,
  b.payload->>'source_task_id' src_task_id,
  (b.payload->>'source_attempt_no')::int src_attempt_no,
  b.payload->>'source_completion_id' src_completion_id
 FROM tasks b
 WHERE b.run_id=$1 AND b.state='completed' AND b.payload->>'phase'='browser'
  AND EXISTS(SELECT 1 FROM assets ba WHERE ba.task_id=b.id AND ba.attempt_no=b.accepted_attempt_no)
)`

const browserSupersededKeyCTE = `browser_superseded AS MATERIALIZED (
 SELECT DISTINCT (b.payload->'browser_parent'->>'observation_id')||chr(31)||(b.payload->>'source_task_id')||chr(31)||((b.payload->>'source_attempt_no')::int)::text||chr(31)||(b.payload->>'source_completion_id') k
 FROM tasks b
 WHERE b.run_id=$1 AND b.state='completed' AND b.payload->>'phase'='browser'
  AND NULLIF(b.payload->'browser_parent'->>'observation_id','') IS NOT NULL
  AND NULLIF(b.payload->>'source_task_id','') IS NOT NULL
  AND NULLIF(b.payload->>'source_attempt_no','') IS NOT NULL
  AND NULLIF(b.payload->>'source_completion_id','') IS NOT NULL
  AND EXISTS(SELECT 1 FROM assets ba WHERE ba.task_id=b.id AND ba.attempt_no=b.accepted_attempt_no)
)`

const validTasksCTE = `valid_tasks AS MATERIALIZED (
 SELECT t.id,t.state,t.attempt_no,t.accepted_attempt_no,t.completion_id,COALESCE(t.accepted_attempt_no,t.attempt_no) eff_attempt
 FROM tasks t
 WHERE t.run_id=$1
  AND (COALESCE(t.payload->>'phase','')<>'browser' OR EXISTS(
   SELECT 1 FROM tasks bp JOIN assets pa ON pa.task_id=bp.id AND pa.id=t.payload->'browser_parent'->>'observation_id'
   WHERE bp.id=t.payload->>'source_task_id' AND bp.state='completed'
    AND bp.accepted_attempt_no=(t.payload->>'source_attempt_no')::int
    AND bp.completion_id=t.payload->>'source_completion_id'))
)`

const receiptIDsCTE = `receipt_ids AS MATERIALIZED (
 SELECT observation_id FROM port_positive_receipts WHERE run_id=$1
 UNION
 SELECT p.observation_id FROM poc_template_receipts p JOIN tasks pt ON pt.id=p.task_id WHERE pt.run_id=$1
)`

const currentResults = `WITH rt AS (SELECT t.id,t.type,t.state,t.attempt_no,t.updated_at,t.error,t.coverage,tt.target_key FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=$1),
 ` + browserSupersededCTE + `,
 ob AS (SELECT a.id,a.task_id,a.observed_at,a.observation,a.target_key,t.payload task_payload FROM assets a JOIN tasks t
 ON t.id=a.task_id WHERE a.run_id=$1 AND ((COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed') OR EXISTS(SELECT 1 FROM port_positive_receipts p WHERE p.observation_id=a.id) OR EXISTS(SELECT 1 FROM poc_template_receipts p WHERE p.observation_id=a.id))
 AND (COALESCE(t.payload->>'phase','')<>'browser' OR EXISTS(SELECT 1 FROM tasks bp JOIN assets pa ON pa.task_id=bp.id AND pa.id=t.payload->'browser_parent'->>'observation_id' WHERE bp.id=t.payload->>'source_task_id' AND bp.state='completed' AND bp.accepted_attempt_no=(t.payload->>'source_attempt_no')::int AND bp.completion_id=t.payload->>'source_completion_id'))
 AND (a.observation->>'kind'<>'http' OR NOT EXISTS(SELECT 1 FROM browser_superseded bs WHERE bs.obs_id=a.id AND bs.src_task_id=t.id AND bs.src_attempt_no=t.accepted_attempt_no AND bs.src_completion_id=t.completion_id)))`

const targetResults = `WITH rt AS (SELECT t.id,t.type,t.state,t.attempt_no,t.updated_at,t.error,t.coverage,tt.target_key FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=$1),
 ` + browserSupersededKeyCTE + `,
 ` + validTasksCTE + `,
 ` + receiptIDsCTE + `,
 ppr_targets AS MATERIALIZED (SELECT DISTINCT target_key FROM port_positive_receipts WHERE run_id=$1),
 ob AS (SELECT a.target_key,
  x.kind,
  CASE WHEN x.kind='port' AND COALESCE(x.error,'')='' THEN NULLIF(x.port,'')::int END open_port,
  CASE WHEN x.kind='http' AND COALESCE(x.status_code,0)>0 THEN x.url END http_url,
  COALESCE(x.error,'')<>'' has_error,
  NULLIF(x.ip,'') ip,
  CASE WHEN x.kind IN('service','http') THEN COALESCE(NULLIF(x.service,''),CASE WHEN COALESCE(x.status_code,0)>0 THEN x.protocol END) END svc,
  CASE WHEN x.kind IN('service','http') THEN COALESCE(NULLIF(x.product,''),NULLIF(x.server,'')) END prod,
  NULLIF(x.title,'') title,
  CASE WHEN x.kind IN('service','http') AND jsonb_typeof(x.technologies)='array' AND jsonb_array_length(x.technologies)>0 THEN x.technologies END techs,
  CASE WHEN $2<>'' THEN x.port END port_text,
  (x.kind='http' AND COALESCE(x.status_code,0)=0) http_no_response,
  (x.kind='http' AND (COALESCE(x.browser->>'stop_reason','') LIKE 'cross-origin-redirect%' OR COALESCE(x.browser->>'stop_reason','')='tls-downgrade-blocked' OR COALESCE(x.screenshot->>'stop_reason','') IN('cross-origin-redirect','tls-downgrade-blocked'))) redirect_blocked,
  (x.kind='http' AND (COALESCE(x.browser->>'stop_reason','')='waf-blocked' OR COALESCE(x.screenshot->>'stop_reason','')='waf-blocked')) waf_blocked,
  (x.kind='http' AND (COALESCE(x.screenshot->>'stop_reason','')='non-html-content-type' OR COALESCE(x.browser->>'stop_reason','')='non-html-content-type')) non_html,
  (x.kind='http' AND (COALESCE(x.coverage,'')='partial' OR COALESCE(x.outcome,'')='incomplete')) partial_http
  FROM (
   SELECT a.id,a.task_id,a.target_key,a.observation,t.accepted_attempt_no,t.completion_id
   FROM assets a JOIN valid_tasks t ON t.id=a.task_id
   WHERE a.run_id=$1
    AND ((t.eff_attempt=a.attempt_no AND t.state='completed') OR a.id IN (SELECT observation_id FROM receipt_ids))
   OFFSET 0
  ) a
  CROSS JOIN LATERAL jsonb_to_record(a.observation) AS x(kind text,port text,url text,status_code int,error text,ip text,service text,protocol text,product text,server text,title text,technologies jsonb,browser jsonb,screenshot jsonb,coverage text,outcome text)
  WHERE x.kind<>'http' OR a.accepted_attempt_no IS NULL OR a.completion_id IS NULL OR (a.id||chr(31)||a.task_id||chr(31)||a.accepted_attempt_no::text||chr(31)||a.completion_id) NOT IN (SELECT k FROM browser_superseded)),
 ts AS (SELECT rt.target_key AS target,count(*) task_total,count(*) FILTER(WHERE rt.state='completed') task_done,
 count(*) FILTER(WHERE rt.state='failed') task_failed,COALESCE(max(NULLIF(rt.error,'')) FILTER(WHERE rt.state='failed'),'') failure_reason,
 CASE WHEN bool_or(rt.state='leased') THEN 'running' WHEN bool_or(rt.state='queued') THEN 'pending'
 WHEN bool_or(rt.state='failed') THEN 'failed' WHEN bool_or(rt.state='cancelled') THEN 'cancelled' ELSE 'completed' END state,
 CASE WHEN count(*) FILTER(WHERE rt.type='port')=0 THEN 'not_scanned'
 WHEN bool_or(rt.state='leased' AND rt.type='port') THEN 'running' WHEN bool_or(rt.state='queued' AND rt.type='port') THEN 'pending'
 WHEN bool_or(rt.state='failed' AND rt.type='port') THEN 'failed' WHEN bool_or(rt.state='cancelled' AND rt.type='port') THEN 'cancelled' ELSE 'completed' END port_state,
 CASE WHEN count(*) FILTER(WHERE rt.type='port')=0 THEN 'not_scanned'
 WHEN count(*) FILTER(WHERE rt.type='port' AND rt.state='completed' AND rt.coverage='complete')=count(*) FILTER(WHERE rt.type='port') THEN 'complete'
 WHEN bool_or(rt.type='port' AND rt.state IN('completed','failed','cancelled')) OR bool_or(ppr_t.target_key IS NOT NULL) THEN 'partial' ELSE 'unconfirmed' END port_coverage,
 max(rt.updated_at) updated_at FROM rt LEFT JOIN ppr_targets ppr_t ON ppr_t.target_key=rt.target_key GROUP BY rt.target_key),
 os AS (SELECT target_key,
 count(DISTINCT open_port) open_port_count,
 (array_agg(DISTINCT open_port ORDER BY open_port) FILTER(WHERE open_port IS NOT NULL))[1:32] ports,
 count(DISTINCT http_url) http_count,
 count(*) FILTER(WHERE has_error) error_count,
 count(*) FILTER(WHERE http_no_response) http_no_response_count,
 count(*) FILTER(WHERE redirect_blocked) redirect_blocked_count,
 count(*) FILTER(WHERE waf_blocked) waf_blocked_count,
 count(*) FILTER(WHERE non_html) non_html_count,
 count(*) FILTER(WHERE partial_http) partial_http_count,
 (array_agg(DISTINCT ip) FILTER(WHERE ip IS NOT NULL))[1:8] ips,
 (array_agg(DISTINCT svc) FILTER(WHERE svc IS NOT NULL))[1:12] services,
 (array_agg(DISTINCT prod) FILTER(WHERE prod IS NOT NULL))[1:12] products,
 (array_agg(DISTINCT title) FILTER(WHERE title IS NOT NULL))[1:3] titles
 FROM ob GROUP BY target_key),
 tech AS (SELECT target_key,(array_agg(DISTINCT (t->>'name') || CASE WHEN t->>'candidate'='true' THEN '（候选）' ELSE '' END))[1:12] technologies FROM ob
 CROSS JOIN LATERAL jsonb_array_elements(ob.techs) t WHERE ob.techs IS NOT NULL GROUP BY target_key),
 results AS (SELECT ts.*,COALESCE(os.open_port_count,0) open_port_count,COALESCE(os.ports,'{}'::int[]) ports,
 COALESCE(os.http_count,0) http_count,COALESCE(os.error_count,0) error_count,
 COALESCE(os.http_no_response_count,0) http_no_response_count,COALESCE(os.redirect_blocked_count,0) redirect_blocked_count,
 COALESCE(os.waf_blocked_count,0) waf_blocked_count,COALESCE(os.non_html_count,0) non_html_count,COALESCE(os.partial_http_count,0) partial_http_count,
 COALESCE(os.ips,'{}'::text[]) ips,COALESCE(os.services,'{}'::text[]) services,
 COALESCE(os.products,'{}'::text[]) products,COALESCE(os.titles,'{}'::text[]) titles,COALESCE(tech.technologies,'{}'::text[]) technologies,COALESCE(pol.open_flood,false) open_flood,COALESCE(pol.fingerprint_count,0) fingerprint_count,COALESCE(pol.open_flood AND pol.fingerprint_count<pol.open_port_count,false) fingerprint_limited
 FROM ts LEFT JOIN os ON os.target_key=ts.target LEFT JOIN tech ON tech.target_key=ts.target LEFT JOIN run_target_policies pol ON pol.run_id=$1 AND pol.target_key=ts.target),
 filtered AS (SELECT * FROM results WHERE ($2='' OR target ILIKE '%'||$2||'%' OR
 array_to_string(ips||services||products||technologies||titles,' ') ILIKE '%'||$2||'%' OR EXISTS(SELECT 1 FROM ob WHERE ob.target_key=results.target AND ob.port_text ILIKE '%'||$2||'%')) AND
 ($3='' OR ($3='ports' AND open_port_count>0) OR ($3='http' AND http_count>0) OR
 ($3='errors' AND (task_failed>0 OR error_count>0)) OR ($3='limited' AND fingerprint_limited) OR ($3='empty' AND open_port_count=0 AND port_state='completed')))`

const portResultBase = `WITH latest AS (SELECT DISTINCT ON(a.observation->>'kind',a.observation->>'port') a.id,a.observed_at,
  a.observation->>'kind' kind,(a.observation->>'port')::int port,a.observation->>'service' service,
  a.observation->>'product' product,a.observation->>'version' version,a.observation->>'error' error,
  receipt.id positive_port_receipt_id
	 FROM assets a JOIN tasks t ON t.id=a.task_id AND t.run_id=$1
	 LEFT JOIN port_positive_receipts receipt ON receipt.observation_id=a.id
	 LEFT JOIN poc_template_receipts poc_rc ON poc_rc.observation_id=a.id
	 WHERE a.run_id=$1 AND a.target_key=$2 AND a.observation->>'kind' IN('port','service')
  AND ((COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed') OR receipt.observation_id IS NOT NULL OR poc_rc.observation_id IS NOT NULL)
	 ORDER BY a.observation->>'kind',a.observation->>'port',(COALESCE(a.observation->>'error','')='') DESC,(receipt.id IS NOT NULL) DESC,a.observed_at DESC,a.id DESC),
 ports AS (SELECT port,bool_or(kind='port') is_open,
 max(service) service,max(product) product,max(version) version,
 max(error) error,max(observed_at) observed_at,max(id) FILTER(WHERE kind='service') service_observation_id,
 max(id) FILTER(WHERE kind='port') port_observation_id,max(positive_port_receipt_id) positive_port_receipt_id
 FROM latest GROUP BY port)`

const slimTechnologiesJSON = `CASE WHEN jsonb_typeof(a.observation->'technologies')='array' THEN COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('name',tech->'name','version',tech->'version','candidate',tech->'candidate'))) FROM jsonb_array_elements(a.observation->'technologies') tech),'[]'::jsonb) ELSE '[]'::jsonb END`

func buildHTTPResultQuery(facets string, activeExpr string) string {
	return `WITH ` + browserSupersededKeyCTE + `,
 ` + validTasksCTE + `,
 ` + receiptIDsCTE + `,
 ob AS (SELECT a.id,a.target_key,a.observed_at,
  COALESCE(a.observation->>'url',a.observation->>'target') dedup_url,
  a.observation->>'url' obs_url,
  COALESCE((a.observation->>'status_code')::int,0) status_code
  FROM assets a JOIN valid_tasks t ON t.id=a.task_id LEFT JOIN receipt_ids rc ON rc.observation_id=a.id
  WHERE a.run_id=$1 AND a.observation->>'kind'='http' AND ($2='' OR a.target_key=$2)
  AND ((t.eff_attempt=a.attempt_no AND t.state='completed') OR rc.observation_id IS NOT NULL)
  AND (t.accepted_attempt_no IS NULL OR t.completion_id IS NULL OR (a.id||chr(31)||t.id||chr(31)||t.accepted_attempt_no::text||chr(31)||t.completion_id) NOT IN (SELECT k FROM browser_superseded))),
 latest AS (SELECT DISTINCT ON(target_key,dedup_url) id,target_key,observed_at,obs_url,status_code FROM ob
  ORDER BY target_key,dedup_url,(status_code>0) DESC,observed_at DESC,id DESC),
 filtered AS (SELECT l.id,l.target_key,l.obs_url FROM latest l
  LEFT JOIN assets a ON a.id=l.id AND (` + activeExpr + `)
  WHERE ($4='' OR $4='all' OR ($4='responded' AND l.status_code>0) OR ($4='no_response' AND l.status_code=0))
  AND ($3='' OR (a.observation-'request_raw'-'response_raw'-'body_excerpt'-'headers'-'evidence'-'http_progress')::text ILIKE '%'||$3||'%' OR l.target_key ILIKE '%'||$3||'%')` + facets + `),
 page AS (SELECT id,target_key,obs_url FROM filtered ORDER BY target_key,obs_url,id LIMIT $5 OFFSET $6)
 SELECT (SELECT count(*) FROM filtered),COALESCE((SELECT jsonb_agg(
  (a.observation-'request_raw'-'response_raw'-'body_excerpt'-'headers'-'evidence'-'http_progress'-'checks'-'banner'-'verification'-'technologies') ||
  CASE WHEN jsonb_typeof(a.observation->'technologies')='array' THEN jsonb_build_object('technologies',` + slimTechnologiesJSON + `) ELSE '{}'::jsonb END ||
  CASE WHEN jsonb_typeof(a.observation->'http_progress'->'complete')='boolean' THEN jsonb_build_object('http_progress',jsonb_build_object('complete',a.observation->'http_progress'->'complete','stop_reason',a.observation->'http_progress'->'stop_reason')) ELSE '{}'::jsonb END ||
  jsonb_build_object('id',a.id,'source_target',p.target_key,'observed_at',a.observed_at,
   'has_html',COALESCE(a.observation->>'body_excerpt','')<>'' OR COALESCE(a.observation->>'response_raw','')<>'',
   'has_dom',COALESCE(a.observation->'browser'->'js_dom'->>'state','') IN('complete','partial') OR COALESCE(a.observation->'browser'->>'state','') IN('complete','partial'),
   'has_waf_body',COALESCE(a.observation->'browser'->>'stop_reason','')='waf-blocked' OR COALESCE(a.observation->'screenshot'->>'stop_reason','')='waf-blocked')
  ORDER BY p.target_key,p.obs_url,p.id) FROM page p JOIN assets a ON a.id=p.id),'[]'::jsonb)`
}

const findingResultBase = `WITH raw_findings AS (SELECT a.id,a.task_id,a.observed_at,a.target_key,
  a.observation->>'finding_status' finding_status,
  a.observation->>'severity' severity,
  COALESCE(NULLIF(a.observation->>'purpose',''),'discovery') purpose,
  COALESCE(NULLIF(a.observation->>'template_id',''),'') template_id,
  COALESCE(NULLIF(a.observation->>'matched_at',''),'') matched_at,
  COALESCE(NULLIF(a.observation->>'matched_product',''),a.observation->>'product','') obs_product,
  COALESCE(t.payload->'rule_triggers'->(a.observation->>'rule_id')->'matched_products',t.payload->'matched_products','[]'::jsonb) task_products
  FROM assets a JOIN tasks t ON t.id=a.task_id AND t.run_id=$1
  LEFT JOIN poc_template_receipts p ON p.observation_id=a.id
  WHERE a.run_id=$1 AND a.observation->>'kind'='poc'
  AND ((COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed') OR p.observation_id IS NOT NULL)),
 findings AS (SELECT DISTINCT ON (
  CASE WHEN template_id<>'' AND matched_at<>'' THEN template_id ELSE id END,
  CASE WHEN template_id<>'' AND matched_at<>'' THEN matched_at ELSE id END
 ) id,task_id,observed_at,target_key,finding_status,severity,purpose,obs_product,task_products
  FROM raw_findings
  ORDER BY
   CASE WHEN template_id<>'' AND matched_at<>'' THEN template_id ELSE id END,
   CASE WHEN template_id<>'' AND matched_at<>'' THEN matched_at ELSE id END,
   CASE finding_status WHEN 'matched' THEN 0 WHEN 'not_matched' THEN 1 WHEN 'incomplete' THEN 2 ELSE 3 END,
   observed_at DESC,id DESC),
 filtered AS (SELECT f.* FROM findings f LEFT JOIN assets a ON a.id=f.id AND $4<>'' WHERE ($2='all' OR f.finding_status=$2)
  AND ($3='' OR f.severity=$3) AND ($4='' OR
  (a.observation-'request_raw'-'response_raw'-'body_excerpt'-'headers'-'checks')::text ILIKE '%'||$4||'%' OR f.target_key ILIKE '%'||$4||'%')
  AND ($5='' OR f.purpose=$5)`

const targetResultPagePrefix = targetResults + `, page AS (SELECT * FROM filtered
 ORDER BY open_port_count DESC,http_count DESC,CASE WHEN target ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' THEN string_to_array(target,'.')::int[] END NULLS LAST,target LIMIT $4 OFFSET $5)
 SELECT (SELECT count(*) FROM filtered),count(*),COALESCE(sum(open_port_count),0),COALESCE(sum(http_count),0),count(*) FILTER(WHERE task_failed>0 OR error_count>0),count(*) FILTER(WHERE fingerprint_limited),
 COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY open_port_count DESC,http_count DESC,CASE WHEN target ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' THEN string_to_array(target,'.')::int[] END NULLS LAST,target) FROM page p),'[]'::jsonb)`

const targetResultPageQuery = targetResultPagePrefix + ` FROM results`

const targetResultWithAlertsPageQuery = targetResultPagePrefix + `,
 jsonb_build_object(
  'targets_with_no_response',count(*) FILTER(WHERE http_no_response_count>0),
  'targets_with_redirect_blocked',count(*) FILTER(WHERE redirect_blocked_count>0),
  'targets_with_waf',count(*) FILTER(WHERE waf_blocked_count>0),
  'targets_with_non_html',count(*) FILTER(WHERE non_html_count>0),
  'targets_with_partial_http',count(*) FILTER(WHERE partial_http_count>0)
 ) FROM results`

const portResultPageQuery = portResultBase + `, page AS (SELECT * FROM ports WHERE is_open ORDER BY port LIMIT $3 OFFSET $4),
	 http_latest AS (SELECT DISTINCT ON((a.observation->>'port')::int,a.observation->>'url')
	  (a.observation->>'port')::int port,a.observation->>'url' url,
	  jsonb_build_object('id',a.id,'url',a.observation->>'url','status_code',a.observation->'status_code','title',a.observation->>'title','technologies',` + slimTechnologiesJSON + `) item
	 FROM assets a JOIN tasks t ON t.id=a.task_id AND t.run_id=$1 AND COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed'
	 WHERE a.run_id=$1 AND a.target_key=$2 AND a.observation->>'kind'='http' AND a.observation->>'ip'=$2 AND COALESCE((a.observation->>'status_code')::int,0)>0
	 ORDER BY (a.observation->>'port')::int,a.observation->>'url',a.observed_at DESC,a.id DESC),
	 http_by_port AS (SELECT port,jsonb_agg(item ORDER BY url) http FROM (
	  SELECT *,row_number() OVER(PARTITION BY port ORDER BY url) item_no FROM http_latest) ranked WHERE item_no<=8 GROUP BY port),
	 items AS (SELECT to_jsonb(p)||jsonb_build_object('http',COALESCE(h.http,'[]'::jsonb),
 'service_state',CASE WHEN p.service_observation_id IS NOT NULL THEN 'completed' WHEN work.state IS NOT NULL THEN work.state
 WHEN r.status IN('cancelled','cancelling') THEN 'cancelled'
 WHEN policy.fingerprint_count>=policy.fingerprint_limit THEN 'skipped_by_policy' ELSE 'deferred' END,
 'service_reason',CASE WHEN p.service_observation_id IS NOT NULL THEN COALESCE(p.error,'')
 WHEN work.state IS NOT NULL THEN CASE work.state WHEN 'queued' THEN '等待服务识别配额' WHEN 'leased' THEN '服务识别执行中' ELSE COALESCE(NULLIF(work.error,''),'服务识别未完成') END
 WHEN r.status IN('cancelled','cancelling') THEN '扫描已取消，未执行服务识别'
 WHEN policy.fingerprint_count>=policy.fingerprint_limit THEN '目标指纹预算已用尽，保留开放端口证据，未执行服务识别'
 ELSE '等待目标端口发现分片结束后选择服务识别端口' END) item,p.port
	 FROM page p LEFT JOIN http_by_port h ON h.port=p.port
 JOIN runs r ON r.id=$1 LEFT JOIN run_target_policies policy ON policy.run_id=r.id AND policy.target_key=$2
 LEFT JOIN LATERAL (SELECT t.state,t.error FROM port_service_work sw JOIN tasks t ON t.id=sw.task_id
 WHERE sw.run_id=$1 AND sw.target_key=$2 AND sw.port=p.port ORDER BY t.created_at DESC,t.id LIMIT 1) work ON true)
 SELECT count(*) FILTER(WHERE is_open),COALESCE((SELECT jsonb_agg(item ORDER BY port) FROM items),'[]'::jsonb) FROM ports`

var portFilteredPageQuery = strings.ReplaceAll(portResultPageQuery, "WHERE is_open", "WHERE is_open AND ($5='' OR concat_ws(' ',port::text,service,product,version,error) ILIKE '%'||$5||'%')")

// Keep the original unfiltered query for callers and exports. Additional facets
// are applied before pagination, never to just the visible page.
const httpWAFExpression = `EXISTS(SELECT 1 FROM jsonb_array_elements(COALESCE(a.observation->'technologies','[]'::jsonb)) tech WHERE tech->>'name' ~* 'waf|cloudflare|safedog|safeline|yunsuo|安全狗|雷池|云锁')`
const httpStoredScreenshot = `COALESCE(a.observation->'screenshot'->>'id','')<>'' AND COALESCE(a.observation->'screenshot'->>'sha256','')<>'' AND COALESCE((a.observation->'screenshot'->>'bytes')::bigint,0)>0 AND a.observation->'screenshot'->>'state' IN('complete','partial')`
const httpScreenshotExpression = `CASE
 WHEN a.observation->'screenshot'->>'stop_reason' ~* 'non.html|not.html' THEN 'non_html'
 WHEN (` + httpStoredScreenshot + `) AND (a.observation->'screenshot'->>'stop_reason' ~* 'blank|empty.image' OR a.observation->'screenshot'->>'dhash' IN('0000000000000000','ffffffffffffffff')) THEN 'blank'
 WHEN (` + httpStoredScreenshot + `) THEN a.observation->'screenshot'->>'state'
 WHEN a.observation->'screenshot'->>'state' IN('error','failed') THEN 'error'
 WHEN a.observation->'screenshot'->>'state' IN('pending','not_applicable','not_selected') THEN a.observation->'screenshot'->>'state'
 ELSE 'missing' END`
const httpErrorExpression = `CASE
 WHEN COALESCE(a.observation->>'error','')='' THEN 'none'
 WHEN a.observation->>'error' ~* 'timeout|deadline|timed out' THEN 'timeout'
 WHEN a.observation->>'error' ~* 'browser|chrom|obscura|render' THEN 'browser'
 WHEN a.observation->>'error' ~* 'connect|dns|network|refused|reset|tls' THEN 'network'
 ELSE 'other' END`
const httpFacets = ` AND ($7='' OR a.observation->>'status_code'=$7 OR
 (right($7,2)='xx' AND left(a.observation->>'status_code',1)=left($7,1)))
 AND ($8='' OR (` + httpScreenshotExpression + `)=CASE WHEN $8='failed' THEN 'error' ELSE $8 END)
 AND ($9='' OR ($9='yes' AND (` + httpWAFExpression + `)) OR ($9='no' AND NOT (` + httpWAFExpression + `)))
 AND ($10='' OR (` + httpErrorExpression + `)=$10)`

var httpResultPageQuery = buildHTTPResultQuery("", "$3<>''")
var httpFacetedPageQuery = buildHTTPResultQuery(httpFacets, "$3<>'' OR $7<>'' OR $8<>'' OR $9<>'' OR $10<>''")

func buildFindingResultQuery(productClause, extraSelect string) string {
	return findingResultBase + productClause + `), page AS (SELECT id,task_id,observed_at,target_key FROM filtered ORDER BY observed_at DESC,id DESC LIMIT $6 OFFSET $7)
	 SELECT (SELECT count(*) FROM filtered),count(*) FILTER(WHERE finding_status='matched'),
	 count(*) FILTER(WHERE finding_status='not_matched'),count(*) FILTER(WHERE finding_status='error'),count(*) FILTER(WHERE finding_status='incomplete'),
	 count(*) FILTER(WHERE finding_status='matched' AND purpose='verification'),
	 count(*) FILTER(WHERE finding_status='matched' AND purpose='check'),
	 count(*) FILTER(WHERE finding_status='matched' AND purpose='discovery'),
	 COALESCE((SELECT jsonb_agg((a.observation-'request_raw'-'response_raw'-'body_excerpt'-'headers'-'checks'-'banner'-'technologies') ||
	 jsonb_build_object('id',p.id,'run_id',$1::text,'source_target',p.target_key,'observed_at',p.observed_at,
	 'evidence',split_part(COALESCE(a.observation->>'evidence',''),'; JSONL: ',1),
	 'has_evidence',COALESCE(a.observation->>'evidence','')<>'',
	 'matched_product',COALESCE(NULLIF(a.observation->>'matched_product',''),COALESCE(t.payload->'rule_triggers'->(a.observation->>'rule_id')->'matched_products'->>0,t.payload->'matched_products'->>0,'')),
	 'matched_products',COALESCE(t.payload->'rule_triggers'->(a.observation->>'rule_id')->'matched_products',t.payload->'matched_products','[]'::jsonb),'trigger_reason',COALESCE(t.payload->'rule_triggers'->(a.observation->>'rule_id')->>'trigger_reason',t.payload->>'trigger_reason',''))
	 ORDER BY p.observed_at DESC,p.id DESC) FROM page p JOIN assets a ON a.id=p.id JOIN tasks t ON t.id=p.task_id),'[]'::jsonb)` + extraSelect + `
	 FROM findings`
}

var (
	findingResultPageQuery   = buildFindingResultQuery("", "")
	findingFilteredPageQuery = buildFindingResultQuery(" AND ($8='' OR f.obs_product ILIKE '%'||$8||'%' OR f.task_products::text ILIKE '%'||$8||'%')", `,jsonb_build_object('critical',count(*) FILTER(WHERE finding_status='matched' AND severity='critical'),'high',count(*) FILTER(WHERE finding_status='matched' AND severity='high'),'medium',count(*) FILTER(WHERE finding_status='matched' AND severity='medium'),'low',count(*) FILTER(WHERE finding_status='matched' AND severity='low'),'info',count(*) FILTER(WHERE finding_status='matched' AND severity='info'))`)
)

func (s *Server) requireResultRun(w http.ResponseWriter, r *http.Request) bool {
	var exists bool
	err := s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM runs WHERE id=$1)`, r.PathValue("id")).Scan(&exists)
	if err != nil {
		writeError(w, 503, "数据库暂不可用")
		return false
	}
	if !exists {
		writeError(w, 404, "任务不存在")
		return false
	}
	return true
}

func (s *Server) listTargetResults(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	filter := r.URL.Query().Get("filter")
	if filter != "" && !contains([]string{"ports", "http", "errors", "empty", "limited"}, filter) {
		writeError(w, 400, "未知结果筛选条件")
		return
	}
	args := []any{r.PathValue("id"), strings.TrimSpace(r.URL.Query().Get("q")), filter, limit, offset}
	var total, targets, ports, httpCount, withErrors, limited int64
	var items, alertsRaw json.RawMessage
	err = s.db.QueryRow(r.Context(), targetResultWithAlertsPageQuery, args...).Scan(&total, &targets, &ports, &httpCount, &withErrors, &limited, &items, &alertsRaw)
	if err != nil {
		writeError(w, 500, "汇总扫描结果失败")
		return
	}
	var alerts struct {
		TargetsWithNoResponse      int64 `json:"targets_with_no_response"`
		TargetsWithRedirectBlocked int64 `json:"targets_with_redirect_blocked"`
		TargetsWithWAF             int64 `json:"targets_with_waf"`
		TargetsWithNonHTML         int64 `json:"targets_with_non_html"`
		TargetsWithPartialHTTP     int64 `json:"targets_with_partial_http"`
	}
	if len(alertsRaw) > 0 {
		_ = json.Unmarshal(alertsRaw, &alerts)
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "summary": map[string]int64{
		"targets":                       targets,
		"open_ports":                    ports,
		"http_endpoints":                httpCount,
		"targets_with_errors":           withErrors,
		"limited_targets":               limited,
		"targets_with_no_response":      alerts.TargetsWithNoResponse,
		"targets_with_redirect_blocked": alerts.TargetsWithRedirectBlocked,
		"targets_with_waf":              alerts.TargetsWithWAF,
		"targets_with_non_html":         alerts.TargetsWithNonHTML,
		"targets_with_partial_http":     alerts.TargetsWithPartialHTTP,
	}})
}

func (s *Server) listPortResults(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	target := r.URL.Query().Get("target")
	if target == "" {
		writeError(w, 400, "请选择目标")
		return
	}
	var total int64
	var items json.RawMessage
	err = s.db.QueryRow(r.Context(), portFilteredPageQuery, r.PathValue("id"), target, limit, offset, strings.TrimSpace(r.URL.Query().Get("q"))).Scan(&total, &items)
	if err != nil {
		writeError(w, 500, "读取端口失败")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Server) listHTTPResults(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if status := r.URL.Query().Get("status"); status != "" && !contains([]string{"all", "responded", "no_response"}, status) {
		writeError(w, 400, "未知 HTTP 响应筛选条件")
		return
	}
	args := []any{r.PathValue("id"), r.URL.Query().Get("target"), strings.TrimSpace(r.URL.Query().Get("q")), r.URL.Query().Get("status"), limit, offset}
	code := r.URL.Query().Get("code")
	if code != "" {
		n, codeErr := strconv.Atoi(code)
		if !(contains([]string{"1xx", "2xx", "3xx", "4xx", "5xx"}, code) || (codeErr == nil && n >= 100 && n <= 599)) {
			writeError(w, 400, "未知 HTTP 状态码")
			return
		}
	}
	shot, err := libraryFilter(r.URL.Query().Get("screenshot"), "screenshot", "complete", "partial", "blank", "missing", "pending", "error", "failed", "not_applicable", "not_selected", "non_html")
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	waf, err := libraryFilter(r.URL.Query().Get("waf"), "waf", "yes", "no")
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	errorKind, err := libraryFilter(r.URL.Query().Get("error_kind"), "error_kind", "none", "timeout", "browser", "network", "other")
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	args = append(args, code, shot, waf, errorKind)
	var total int64
	var items json.RawMessage
	err = s.db.QueryRow(r.Context(), httpFacetedPageQuery, args...).Scan(&total, &items)
	if err != nil {
		writeError(w, 500, "读取 HTTP 结果失败")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "all"
	}
	if !contains([]string{"matched", "not_matched", "error", "incomplete", "all"}, status) {
		writeError(w, http.StatusBadRequest, "unknown finding status")
		return
	}
	severity, err := libraryFilter(r.URL.Query().Get("severity"), "severity", "info", "low", "medium", "high", "critical")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	purpose, err := libraryFilter(r.URL.Query().Get("purpose"), "purpose", "discovery", "verification", "check")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	product := strings.TrimSpace(r.URL.Query().Get("product"))
	var total, matched, notMatched, failed, incomplete, verificationMatched, checkMatched, discoveryMatched int64
	var items, severityCounts json.RawMessage
	err = s.db.QueryRow(r.Context(), findingFilteredPageQuery, r.PathValue("id"), status, severity, query, purpose, limit, offset, product).Scan(
		&total, &matched, &notMatched, &failed, &incomplete, &verificationMatched, &checkMatched, &discoveryMatched, &items, &severityCounts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load findings failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total,
		"severity_counts": severityCounts,
		"summary": map[string]int64{"matched": matched, "not_matched": notMatched, "error": failed, "incomplete": incomplete,
			"verification_matched": verificationMatched, "check_matched": checkMatched, "discovery_matched": discoveryMatched}})
}

func (s *Server) getObservation(w http.ResponseWriter, r *http.Request) {
	var item Asset
	var raw, taskPayload []byte
	var positiveReceipt json.RawMessage
	err := s.db.QueryRow(r.Context(), `SELECT a.id,a.run_id,a.observed_at,COALESCE(NULLIF(a.observation_raw,''::bytea),convert_to(a.observation::text,'UTF8')),t.payload,
 (SELECT jsonb_build_object('id',p.id,'source_task_id',p.source_task_id,'source_attempt_no',p.source_attempt_no,'batch_seq',p.batch_seq,'batch_sha256',encode(p.batch_digest,'hex'),'accepted_at',p.accepted_at,'coverage_independent',true) FROM port_positive_receipts p WHERE p.observation_id=a.id)
		FROM assets a JOIN tasks t ON t.id=a.task_id WHERE a.id=$1`, r.PathValue("id")).Scan(&item.ID, &item.RunID, &item.ObservedAt, &raw, &taskPayload, &positiveReceipt)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, 404, "结果不存在")
		return
	}
	if err != nil || json.Unmarshal(raw, &item.Observation) != nil {
		writeError(w, 500, "读取结果详情失败")
		return
	}
	var trace struct {
		MatchedProducts []string `json:"matched_products,omitempty"`
		TriggerReason   string   `json:"trigger_reason,omitempty"`
	}
	_ = json.Unmarshal(taskPayload, &trace)
	var perRule struct {
		Triggers map[string]json.RawMessage `json:"rule_triggers"`
	}
	_ = json.Unmarshal(taskPayload, &perRule)
	if raw := perRule.Triggers[item.RuleID]; len(raw) > 0 {
		_ = json.Unmarshal(raw, &trace)
	}
	if len(item.MatchedProducts) == 0 && len(trace.MatchedProducts) > 0 {
		item.MatchedProducts = trace.MatchedProducts
	}
	if item.MatchedProduct == "" && len(item.MatchedProducts) > 0 {
		item.MatchedProduct = item.MatchedProducts[0]
	}
	writeJSON(w, 200, struct {
		Asset
		MatchedProducts     []string        `json:"matched_products,omitempty"`
		TriggerReason       string          `json:"trigger_reason,omitempty"`
		PositivePortReceipt json.RawMessage `json:"positive_port_receipt,omitempty"`
	}{Asset: item, MatchedProducts: item.MatchedProducts, TriggerReason: trace.TriggerReason, PositivePortReceipt: positiveReceipt})
}
