package control

import (
	"encoding/json"
	"net/http"
)

// Read-only task counters: browser work is an HTTP task with phase=browser.
// Denominators grow as earlier stages discover new work; they are not ETAs.
const runOverviewQuery = `WITH work AS (
 SELECT id,target_key,type,state,error,updated_at,coverage,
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
 count(*) FILTER(WHERE state='completed' AND coverage='partial') partial
 FROM work GROUP BY stage
), failures AS (
 SELECT category,count(*) count FROM work WHERE state='failed' GROUP BY category
), recent AS (
 SELECT id,target_key target,stage,state,error,updated_at FROM work
 WHERE state='failed' ORDER BY updated_at DESC,id LIMIT 20
)
SELECT COALESCE((SELECT jsonb_agg(to_jsonb(s) ORDER BY stage) FROM stages s),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(to_jsonb(f) ORDER BY count DESC,category) FROM failures f),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY updated_at DESC,id) FROM recent r),'[]'::jsonb)`

func (s *Server) getRunOverview(w http.ResponseWriter, r *http.Request) {
	if !s.requireResultRun(w, r) {
		return
	}
	var stages, failures, recent json.RawMessage
	if err := s.db.QueryRow(r.Context(), runOverviewQuery, r.PathValue("id")).Scan(&stages, &failures, &recent); err != nil {
		writeError(w, http.StatusInternalServerError, "读取任务概览失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stages": stages, "failures": failures, "recent_failures": recent})
}
