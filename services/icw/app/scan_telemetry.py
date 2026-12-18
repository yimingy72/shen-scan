"""Small instrumentation hook shared by collectors and the read-only API."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from app.proxy_pool import manual_proxy_url, manual_proxy_urls, managed_proxy_urls, proxy_region

TERMINAL = {"succeeded", "partial", "failed", "cancelled"}


async def record_work(repo, run_id, stage, key, state):
    record = getattr(repo, "record_scan_work", None)
    if record is not None:
        await record(run_id, "collection", stage, str(key), state)


def incomplete_warnings(warnings) -> int:
    """Explicit coverage wins; legacy strings cannot prove complete coverage.

    Informational notes can opt in with {complete: true}. Missing pages,
    failed sources, deferred DNS and untyped legacy warnings fail closed.
    """
    if hasattr(warnings, "incomplete"):
        return int(warnings.incomplete)
    return sum(
        1 for warning in warnings
        if not (isinstance(warning, Mapping) and warning.get("complete") is True)
        and not (getattr(warning, "complete", None) is True)
    )


def proxy_summary(config):
    manual = config.get("manual_proxies") or []
    manual_routes = set(manual_proxy_urls(config))
    managed_routes = set(managed_proxy_urls(config)) | set(managed_proxy_urls(config, "global_ok"))
    all_routes = manual_routes | managed_routes
    cn, globally = set(), set()
    for row in [*manual, *(config.get("proxy_pool_nodes") or [])]:
        route = row.get("url") or manual_proxy_url(row)
        if route not in all_routes:
            continue
        capabilities = row.get("capabilities") or {}
        if capabilities.get("icp_ok") or proxy_region(row) == "cn":
            cn.add(route)
        if capabilities.get("global_ok"):
            globally.add(route)
    return dict(manual_enabled=sum(bool(row.get("enabled")) for row in manual),
                manual_routable=len(manual_routes), pool_active=len(managed_routes),
                total_routable=len(all_routes), cn_routable=len(cn), global_routable=len(globally))


class ScanTelemetryRepository:
    """Additive database queries; deliberately separate from business writes."""

    async def record_scan_work(self, run_id, kind, stage, key, state):
        await self.pool.execute(
            """INSERT INTO scan_stage_items(run_id,run_kind,stage,item_key,state,attempts,started_at)
               VALUES($1,$2,$3,$4,$5,CASE WHEN $5='running' THEN 1 ELSE 0 END,clock_timestamp())
               ON CONFLICT(run_id,run_kind,stage,item_key) DO UPDATE SET
                 state=$5, attempts=scan_stage_items.attempts+CASE WHEN $5='running' THEN 1 ELSE 0 END,
                 updated_at=clock_timestamp()""", run_id, kind, stage, key, state,
        )

    async def scan_incomplete_count(self, run_id):
        return int(await self.pool.fetchval(
            """SELECT
                 (SELECT count(*) FROM scan_stage_items WHERE run_id=$1 AND run_kind='collection'
                   AND state IN ('queued','running','failed')
                   AND NOT (stage='_coverage' AND item_key LIKE '%:holding_percent_unknown')) +
                 (SELECT count(*) FROM icp_company_queries WHERE run_id=$1 AND
                   (status<>'complete' OR reported_total IS NULL OR record_count<>reported_total))""", run_id,
        ))

    async def scan_work_counts(self, run_id, kind):
        rows = await self.pool.fetch(
            """SELECT stage, count(*) discovered,
                      count(*) FILTER(WHERE state IN ('succeeded','zero','failed')) completed,
                      count(*) FILTER(WHERE state='succeeded') succeeded,
                      count(*) FILTER(WHERE state='zero') zero,
                      count(*) FILTER(WHERE state='failed') failed,
                      count(*) FILTER(WHERE state='queued') queued,
                      count(*) FILTER(WHERE state='running') inflight,
                      count(*) FILTER(WHERE state IN ('succeeded','zero','failed')
                        AND updated_at>clock_timestamp()-interval '30 seconds') / 30.0 rate_per_sec,
                      min(started_at) started_at, max(updated_at) updated_at
                 FROM scan_stage_items i WHERE run_id=$1 AND run_kind=$2
                   -- Upstream missing holding_percent is a data attribute, never a coverage failure.
                   AND NOT (stage='_coverage' AND item_key LIKE '%:holding_percent_unknown')
                   -- A failed page already represents this company's coverage gap.
                   -- Match the full provider/company key, never a name or prefix.
                   AND NOT (stage='_coverage' AND state='failed' AND item_key IN (
                     SELECT regexp_replace(p.item_key, ':[^:]+$', '') FROM scan_stage_items p
                      WHERE p.run_id=$1 AND p.run_kind=$2
                        AND p.stage='investment' AND p.state='failed'
                   ))
                 GROUP BY stage""", run_id, kind,
        )
        return [dict(row) for row in rows]

    async def scan_pool_health(self):
        # Read only safe columns, including additive Track-2 capability fields
        # when present. Neither credentials nor upstream HTTP enter this API.
        row = await self.pool.fetchrow(
            """WITH nodes AS (
                 SELECT id, enabled, status, last_tested_at AS last_probe_at,
                        status IN ('ok','ready') OR last_ok_at IS NOT NULL AS verified,
                        true AS routable,
                        region_hint='cn' AND scheme<>'socks4' AS cn_ok,
                        status IN ('ok','ready') AND scheme<>'socks4' AS icp_ok,
                        tyc_ok AND scheme<>'socks4' AS tyc_ok,
                        true AS global_ok,
                        'manual' AS origin
                   FROM manual_proxy_nodes
                 UNION ALL
                 SELECT id, disabled_at IS NULL AND status<>'disabled',
                        CASE status WHEN 'active' THEN 'ok' ELSE status END, last_probe_at,
                        status IN ('active','degraded')
                          AND (capabilities->>'global_ok'='true'
                               OR capabilities->>'icp_ok'='true'
                               OR capabilities->>'tyc_ok'='true'),
                        approved AND status IN ('active','degraded') AND
                          (capabilities->>'global_ok'='true' OR
                           (scheme<>'socks4' AND (capabilities->>'icp_ok'='true' OR capabilities->>'tyc_ok'='true'))),
                        COALESCE(NULLIF(to_jsonb(n)->>'region','unknown'),to_jsonb(n)->>'region_hint','unknown')='cn'
                          AND scheme<>'socks4' AND capabilities->>'icp_ok'='true',
                        scheme<>'socks4' AND capabilities->>'icp_ok'='true',
                        scheme<>'socks4' AND capabilities->>'tyc_ok'='true',
                        capabilities->>'global_ok'='true',
                        'pool' AS origin
                   FROM proxy_pool_nodes n
               ), health AS (
                 SELECT n.*, b.cooldown_until>clock_timestamp() AS cooling
                   FROM nodes n LEFT JOIN icp_egress_budgets b ON b.budget_key='proxy:'||n.id::text
               ) SELECT count(*) total,
                 count(*) FILTER(WHERE enabled AND routable AND status NOT IN ('dead','error')) routable,
                 count(*) FILTER(WHERE enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false)) ready,
                 count(*) FILTER(WHERE enabled AND routable AND status NOT IN ('dead','error') AND cooling) cooling,
                 count(*) FILTER(WHERE (origin='pool' OR enabled) AND status IN ('probing','testing')) probing,
                 count(*) FILTER(WHERE (origin='pool' OR enabled) AND status='dead') dead,
                 count(*) FILTER(WHERE NOT enabled) disabled,
                 count(*) FILTER(WHERE enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false)
                   AND cn_ok) cn_ready,
                 count(*) FILTER(WHERE enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false)
                   AND icp_ok) icp_ready,
                 count(*) FILTER(WHERE enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false)
                   AND tyc_ok) tyc_ready,
                 count(*) FILTER(WHERE enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false)
                   AND global_ok) global_ready,
                 count(*) FILTER(WHERE origin='manual') manual_total,
                 count(*) FILTER(WHERE origin='manual' AND enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false)) manual_ready,
                 count(*) FILTER(WHERE origin='manual' AND enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false) AND icp_ok) manual_icp_ok,
                 count(*) FILTER(WHERE origin='manual' AND enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false) AND tyc_ok) manual_tyc_ok,
                 count(*) FILTER(WHERE origin='pool') pool_total,
                 count(*) FILTER(WHERE origin='pool' AND enabled AND status IN ('ok','degraded') AND verified) pool_active,
                 count(*) FILTER(WHERE origin='pool' AND enabled AND status='degraded' AND verified) pool_degraded,
                 count(*) FILTER(WHERE origin='pool' AND status='error') pool_error,
                 count(*) FILTER(WHERE origin='pool' AND status='dead') pool_dead,
                 count(*) FILTER(WHERE origin='pool' AND status='probing') pool_probing,
                 count(*) FILTER(WHERE origin='pool' AND enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false) AND icp_ok) pool_icp_ok,
                 count(*) FILTER(WHERE origin='pool' AND enabled AND routable AND verified AND status NOT IN ('dead','error') AND NOT COALESCE(cooling,false) AND tyc_ok) pool_tyc_ok,
                 max(last_probe_at) last_probe_at,
                 (SELECT CASE WHEN isfinite(cooldown_until) AND cooldown_until>clock_timestamp()
                     THEN cooldown_until END FROM icp_egress_budgets WHERE budget_key='global') global_cooldown_until,
                 (SELECT count(*) FROM icp_egress_budgets WHERE lease_id IS NOT NULL AND lease_until>clock_timestamp()) active_lanes
               FROM health"""
        )
        return dict(row)

    async def scan_progress_data(self, run_id, kind):
        run = await (self.get_run(run_id) if kind == "collection" else self.get_subdomain_run(run_id))
        if run is None:
            return None
        stages = await self.scan_work_counts(run_id, kind)
        counts = {}
        if kind == "collection":
            counts = await self.icp_company_states(run_id)
            counts.update(dict(await self.pool.fetchrow(
                """SELECT count(*) FILTER(WHERE status='pending') queued,
                          count(*) FILTER(WHERE status='running') inflight,
                          count(*) FILTER(WHERE status IN ('complete','incomplete')
                            AND updated_at>clock_timestamp()-interval '30 seconds') recent_completed,
                          (SELECT count(*) FROM results WHERE run_id=$1) persisted,
                          (SELECT count(*) FROM relationships WHERE run_id=$1
                            AND holding_percent IS NULL) unknown_holding_percent_count
                     FROM icp_company_queries WHERE run_id=$1""", run_id,
            )))
        else:
            counts = dict(await self.pool.fetchrow(
                """SELECT count(*) persisted,
                          count(*) FILTER(WHERE http_status IS NOT NULL) http_completed,
                          count(*) FILTER(WHERE http_status BETWEEN 200 AND 399) http_succeeded
                     FROM subdomain_results WHERE run_id=$1""", run_id,
            ))
            sources = await self.pool.fetch(
                """SELECT root_domain, source_id, status FROM subdomain_run_sources
                     WHERE run_id=$1""", run_id,
            )
            observed = {(row["root_domain"], row["source_id"]) for row in sources}
            expected = {(root, source) for root in run["domains"] for source in run.get("selected_sources") or []}
            missing = expected - observed
            source_counts = Counter(row["status"] for row in sources)
            if missing:
                source_counts["missing"] = len(missing)
            counts["source_counts"] = dict(source_counts)
            counts["source_incomplete_roots"] = len({row["root_domain"] for row in sources
                                                    if row["status"] in {"partial", "failed", "cancelled"}})
            problem_roots = {row["root_domain"] for row in sources if row["status"] not in {"complete", "skipped"}}
            counts["source_problem_roots"] = len(problem_roots | {root for root, _ in missing})
        return dict(run), stages, counts, await self.scan_pool_health()

    async def scan_overview_data(self):
        counts = dict(await self.pool.fetchrow(
            """WITH runs AS (
                 SELECT status, finished_at FROM collection_runs UNION ALL
                 SELECT status, finished_at FROM subdomain_runs
               ) SELECT count(*) FILTER(WHERE status='running') running,
                 count(*) FILTER(WHERE status='queued') queued,
                 count(*) FILTER(WHERE status='succeeded' AND finished_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') succeeded_today,
                 count(*) FILTER(WHERE status='partial' AND finished_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') partial_today,
                 count(*) FILTER(WHERE status='failed' AND finished_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') failed_today,
                 (SELECT count(DISTINCT company_name) FROM icp_company_queries WHERE status='complete') total_companies_verified,
                 (SELECT count(DISTINCT hostname) FROM subdomain_results) total_subdomains_discovered
               FROM runs"""
        ))
        rows = await self.pool.fetch(
            """WITH runs AS (
                 SELECT id, 'collection' kind, keyword title, status, progress, total,
                        created_at, started_at, finished_at,
                        CASE WHEN EXISTS(SELECT 1 FROM icp_company_queries q WHERE q.run_id=r.id)
                             THEN 'icp' ELSE 'investment' END phase FROM collection_runs r
                 UNION ALL
                 SELECT id, 'subdomain' kind, title, status, progress, total,
                        created_at, started_at, finished_at, phase FROM subdomain_runs
               ), active AS (
                 SELECT * FROM runs WHERE status IN ('queued','running') ORDER BY created_at DESC LIMIT 100
               ), recent AS (
                 SELECT * FROM runs WHERE status NOT IN ('queued','running') ORDER BY created_at DESC LIMIT 20
               ) SELECT * FROM active UNION ALL SELECT * FROM recent"""
        )
        return counts, [dict(row) for row in rows], await self.scan_pool_health()
