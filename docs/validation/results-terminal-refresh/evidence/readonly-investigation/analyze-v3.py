"""Offline analysis of delivered evidence; never opens a database or network."""
import collections
import csv
import hashlib
import json
import pathlib
import re

root = pathlib.Path(__file__).resolve().parents[2]
out = pathlib.Path(__file__).resolve().parent
source = pathlib.Path('/var/lib/orca/.orca/bots/bot-4/.cache/tail-prod-evidence-20261203/deployment-heartbeat-contract-e9b08f2')
tasks = list(csv.DictReader((source / 'tasks-24.csv').open()))
audit = json.loads((source / 'final-evidence/parent-child-audit.json').read_text())
gate = json.loads((source / 'final-evidence/gate-summary.json').read_text())
chain = json.loads((source / 'final-evidence/chain-audit-v3.json').read_text())
post_path = source / 'final-evidence/post-rollout-fixture.json'
post = json.loads(post_path.read_text())
assert len(tasks) == 24
assert all(t['state'] == 'completed' and t['attempt_no'] == '1' for t in tasks)
assert all(t['endpoint_count'] == '1' for t in tasks if t['scope'] == 'three-round-gate')
supp_path = source / 'final-evidence/supplement-fixture.json'
supp = json.loads(supp_path.read_text())
assert len(supp['request']['targets']) == len(set(supp['request']['targets'])) == len(supp['tasks']) == 4
assert {t['id'] for t in supp['tasks']} == {t['id'] for t in tasks if t['scope'] == 'supplement'}
main_rows = [r for r in chain['response_proof'] if r['run_id'] == supp['run_id'] and r['role'] == 'main']
assert len(main_rows) == 3 and {r['task_id'] for r in main_rows} == {t['id'] for t in supp['tasks'] if t['coverage'] == 'complete'}
assert len(post['request']['targets']) == 1
# Direct URL inputs each create one httpSeed: admin.go:298-306.
# The six supplemental CSV rows omit endpoint_count, not evidence of zero endpoints.
assert collections.Counter(t['coverage'] for t in tasks) == {'complete': 16, 'partial': 8}
assert len(audit['pairs']) == 6
parents = set()
pair_rows = []
for pair in audit['pairs']:
    parent, child, binding = pair['parent_task'], pair['child_task'], pair['binding']
    po, co, browser = pair['parent_observation'], pair['child_observation'], pair['browser_evidence']
    assert pair['parent_hash_matches']
    assert binding['task_id'] == parent['id'] and binding['attempt_no'] == parent['accepted_attempt_no']
    assert binding['completion_id'] == parent['completion_id'] and binding['observation_id'] == pair['parent_observation_id']
    assert parent['coverage'] == po['coverage'] == 'partial' and not po['error']
    assert po['http_progress']['complete'] and po['http_progress']['stop_reason'] == 'active-disabled'
    assert po['browser']['state'] == po['screenshot']['state'] == 'pending'
    assert child['coverage'] == co['coverage'] == co['browser']['state'] == co['screenshot']['state'] == 'complete'
    assert not co['error'] and not browser['error'] and browser['complete']
    assert [browser[k] for k in ('total_rules', 'evaluated_rules', 'unsupported_rules', 'incomplete_rules')] == [7195, 7192, 3, 0]
    parents.add(parent['id'])
    pair_rows.append({'run_id': pair['run_id'], 'parent_task': parent['id'], 'parent_observation': pair['parent_observation_id'], 'child_task': child['id'], 'child_observation': pair['child_observation_id'], 'effective_coverage': co['coverage'], 'screenshot_state': co['screenshot']['state'], 'parent_sha_matches': True})
assert len(gate['phases']) == 6
assert all(p['run']['status'] == 'completed' and p['run']['http_count'] == p['run']['asset_count'] == 2 for p in gate['phases'])
assert sum(p['run']['task_total'] for p in gate['phases']) == 18
assert len(post['assets']) == 2
post_children = [a for a in post['assets'] if a['phase'] == 'browser']
post_parents = [a for a in post['assets'] if a['phase'] != 'browser']
assert len(post_children) == len(post_parents) == 1
post_child = post_children[0]
post_browser = json.loads(post_child['observation']['evidence'])['browser']
post_parent = post_browser['parent']['task_id']
assert post_parents[0]['id'] == post_browser['parent']['observation_id']
assert post_parents[0]['task_id'] == post_parent and post_parents[0]['observation']['coverage'] == 'partial'
assert post_child['observation']['coverage'] == post_child['observation']['screenshot']['state'] == 'complete'
assert post['run']['status'] == 'completed' and post['run']['asset_count'] == post['run']['http_count'] == 1
parents.add(post_parent)
assert len(parents) == 7
assert len(chain['diagnostics']) == 1 and 'EOF' in chain['diagnostics'][0]['error']
eof = chain['diagnostics'][0]['task_id']
assert eof not in parents
effective = [t for t in tasks if t['id'] not in parents]
assert len(effective) == 17
assert [t['id'] for t in effective if t['coverage'] == 'partial'] == [eof]
groups = collections.Counter((t['scope'], t['phase'] or 'http-base', t['state'], t['outcome'], t['coverage']) for t in tasks)
summary = {
    'scope': 'offline delivered snapshots, 24 single-endpoint tasks / 8 runs only; not a generic task-subtraction coverage algorithm',
    'original_tasks': 24, 'original_task_complete': 16, 'original_task_partial': 8,
    'verified_superseded_parent_tasks': 7, 'effective_entry_executions': 17,
    'effective_complete': 16, 'effective_partial_real_EOF': 1,
    'three_round_gate': {'raw_tasks': 18, 'raw_complete': 12, 'raw_partial': 6, 'effective_entry_executions': 12, 'effective_complete': 12},
    'raw_groups': [dict(zip(('scope', 'phase', 'state', 'outcome', 'coverage', 'count'), (*key, value))) for key, value in sorted(groups.items())],
    'pairs': pair_rows,
    'post_rollout': {'parent_task': post_parent, 'child_task': post_child['task_id'], 'child_observation': post_child['id'], 'coverage': post_child['observation']['coverage']},
    'EOF': chain['diagnostics'][0],
    'source_gate_runs': [{'label': p['label'], **{k: p['run'][k] for k in ('id', 'status', 'task_total', 'task_done', 'asset_count', 'http_count')}} for p in gate['phases']],
}
(out / 'snapshot-analysis.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
with (out / 'raw-task-groups.csv').open('w') as f:
    writer = csv.DictWriter(f, fieldnames=('scope', 'phase', 'state', 'outcome', 'coverage', 'count'))
    writer.writeheader()
    writer.writerows(summary['raw_groups'])
(out / 'EXTRA_INPUTS.json').write_text(json.dumps([{'path': str(post_path), 'sha256': hashlib.sha256(post_path.read_bytes()).hexdigest()}], indent=2) + '\n')

# Operator aid only: exact currentResults CTE plus the existing UI latest-key
# ordering. This file is not executed by this investigator.
results_source = (root / 'internal/control/results.go').read_text()
cte = re.search(r'const currentResults = `(.*?)`', results_source, re.S).group(1)
latest = """, latest AS (
 SELECT DISTINCT ON(target_key,COALESCE(observation->>'url',observation->>'target')) *
 FROM ob WHERE observation->>'kind'='http'
 ORDER BY target_key,COALESCE(observation->>'url',observation->>'target'),
 (COALESCE((observation->>'status_code')::int,0)>0) DESC,observed_at DESC,id DESC)
SELECT observation->>'coverage' AS coverage, observation->>'outcome' AS outcome,
 COALESCE(observation->'browser'->'js_dom'->>'state',observation->'browser'->>'state','not_selected_or_legacy') AS js_dom,
 COALESCE(observation->'screenshot'->>'state','not_selected_or_legacy') AS screenshot,
 (COALESCE(observation->>'error','')<>'') AS observation_error,
 (COALESCE((observation->>'status_code')::int,0)>0) AS responded, count(*)
FROM latest GROUP BY 1,2,3,4,5,6 ORDER BY 1,2,3,4,5,6;"""
raw_sql = """SELECT type,CASE WHEN type='http' THEN COALESCE(NULLIF(payload->>'phase',''),'base') ELSE '' END phase,
 state,outcome,coverage,attempt_no,(COALESCE(error,'')<>'') task_error,count(*)
FROM tasks WHERE run_id=:'run_id' GROUP BY 1,2,3,4,5,6,7 ORDER BY 1,2,3,4,5,6,7;\n"""
sql = "\\set ON_ERROR_STOP on\n-- Supply exactly one run_id with psql -v run_id=... . Not executed here.\n-- Final endpoint view is not original-input/port-discovery coverage.\nBEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + raw_sql + cte.replace('$1', ":'run_id'") + latest + '\nROLLBACK;\n'
(out / 'read-only-statistics.sql').write_text(sql)
print('PASS offline snapshots: 24 tasks = 16 complete + 8 partial; 7 exact known parents superseded; 17 single-entry outcomes = 16 complete + 1 real EOF partial; six hashes and gate run summaries consistent')
