"""Regression tests for Item 111 proxy-pool status machine, routing, sorting, and cleanup."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from app import main
from app.hunter_proxy_pool import HunterProxyPoolService
from app.miit import _icp_verified_routes
from app.proxy_pool import managed_proxy_urls, require_proxy_urls
from app.proxy_sources.base import Candidate
from app.proxy_sources.prober import ProbeResult
from app.proxy_sources.service import ProxySourceService
from app.repository import PROXY_POOL_FILTER_SQL, Repository
from app.scan_telemetry import ScanTelemetryRepository


def test_migration_059_expands_status_check_and_repairs_zombies():
    migrations_dir = Path(__file__).resolve().parents[1] / "migrations"
    sql = (migrations_dir / "059_proxy_pool_health_statuses.sql").read_text(encoding="utf-8")
    sql_052 = (migrations_dir / "052_dynamic_icp_global_capacity.sql").read_text(encoding="utf-8")

    # Idempotent constraint replacement
    assert "pg_constraint" in sql
    assert "DROP CONSTRAINT IF EXISTS" in sql
    assert "CHECK (status IN ('active', 'degraded', 'error', 'probing', 'dead'))" in sql
    # Zombie repair clears stale latency_ms, clears disabled_at on error, and creates tombstones
    assert "last_probe_at IS NOT NULL" in sql
    assert "latency_ms = NULL" in sql
    assert "ELSE NULL" in sql
    assert "INSERT INTO proxy_dead_tombstones" in sql
    assert "ON CONFLICT (endpoint_key) DO NOTHING" in sql

    # P1-1: claim_icp_budget rebuilt in 059 with identical signature/logic to 052, admitting degraded
    fn_start_052 = sql_052.index("CREATE OR REPLACE FUNCTION claim_icp_budget(")
    fn_start_059 = sql.index("CREATE OR REPLACE FUNCTION claim_icp_budget(")
    fn_052 = sql_052[fn_start_052:].strip()
    fn_059 = sql[fn_start_059:].strip()
    assert "status IN ('active', 'degraded') AND approved" in fn_059
    assert fn_059 == fn_052.replace("status='active'", "status IN ('active', 'degraded')")


def test_filter_sql_supports_none_capability_and_new_statuses():
    assert "WHEN $5='none' THEN" in PROXY_POOL_FILTER_SQL
    assert "capabilities->>'global_ok'" in PROXY_POOL_FILTER_SQL
    assert "capabilities->>'icp_ok'" in PROXY_POOL_FILTER_SQL
    assert "capabilities->>'tyc_ok'" in PROXY_POOL_FILTER_SQL


def test_routing_allows_active_and_degraded_but_excludes_error_dead_and_zero_cap():
    config = {
        "manual_proxies": [],
        "proxy_pool_nodes": [
            {
                "id": "n-active",
                "url": "http://active.test:8080",
                "scheme": "http",
                "status": "active",
                "approved": True,
                "latency_ms": 150,
                "capabilities": {"global_ok": True, "icp_ok": True, "tyc_ok": True},
            },
            {
                "id": "n-degraded",
                "url": "http://degraded.test:8080",
                "scheme": "http",
                "status": "degraded",
                "approved": True,
                "latency_ms": 80,
                "capabilities": {"global_ok": False, "icp_ok": True, "tyc_ok": False},
            },
            {
                "id": "n-error",
                "url": "http://error.test:8080",
                "scheme": "http",
                "status": "error",
                "approved": True,
                "latency_ms": 20,
                "capabilities": {"global_ok": True, "icp_ok": True, "tyc_ok": True},
            },
            {
                "id": "n-dead",
                "url": "http://dead.test:8080",
                "scheme": "http",
                "status": "dead",
                "approved": True,
                "latency_ms": 10,
                "capabilities": {"global_ok": True, "icp_ok": True, "tyc_ok": True},
            },
            {
                "id": "n-nocap",
                "url": "http://nocap.test:8080",
                "scheme": "http",
                "status": "active",
                "approved": True,
                "latency_ms": 15,
                "capabilities": {"global_ok": False, "icp_ok": False, "tyc_ok": False},
            },
        ],
    }

    # active sorts ahead of degraded even when degraded has lower latency
    assert managed_proxy_urls(config, "icp_ok") == [
        "http://active.test:8080",
        "http://degraded.test:8080",
    ]
    assert managed_proxy_urls(config, "global_ok") == ["http://active.test:8080"]
    assert require_proxy_urls(config, capability="icp_ok") == [
        "http://degraded.test:8080",
        "http://active.test:8080",
    ]
    assert _icp_verified_routes(config) == {
        "http://active.test:8080",
        "http://degraded.test:8080",
    }


@pytest.mark.asyncio
async def test_repository_sql_contracts_for_state_machine_sorting_and_cleanup():
    captured_queries: list[tuple[str, tuple]] = []

    class FakePool:
        async def fetch(self, sql, *args):
            captured_queries.append((sql, args))
            return []

        async def fetchval(self, sql, *args):
            captured_queries.append((sql, args))
            return 0

        async def fetchrow(self, sql, *args):
            captured_queries.append((sql, args))
            if "proxy_pool_nodes" in sql and "cleanable" in sql:
                return {
                    "total": 10,
                    "active": 3,
                    "degraded": 2,
                    "probing": 1,
                    "error": 2,
                    "dead": 2,
                    "cleanable": 4,
                }
            return None

        async def execute(self, sql, *args):
            captured_queries.append((sql, args))
            return "DELETE 3"

    repo = Repository(FakePool(), None)

    rows, total, counts = await repo.list_proxy_pool_nodes(
        status="error", capability="none", limit=20, offset=0
    )
    assert rows == [] and total == 0
    assert counts["cleanable"] == 4 and counts["degraded"] == 2 and counts["error"] == 2
    list_sql = captured_queries[0][0]
    assert "WHEN 'active' THEN 0" in list_sql
    assert "WHEN 'degraded' THEN 1" in list_sql
    assert "WHEN 'probing' THEN 2" in list_sql
    assert "WHEN 'error' THEN 3" in list_sql
    assert "n.fail_count ASC" in list_sql

    # Probe persistence SQL includes failure_threshold, cn_ok->cn, wipe_stale_caps, latency_ms=NULL
    token = uuid4()
    probe_row = ProbeResult(
        Candidate("http", "198.51.100.1", 8080),
        stage1_ok=False,
        cn_ok=True,
        error="handshake:timeout:TimeoutError",
        capabilities={"global_ok": False, "icp_ok": True, "tyc_ok": False},
    ).row()
    await repo.save_generic_probe_results([probe_row], token, failure_threshold=4)
    generic_sql, generic_args = captured_queries[-1]
    assert generic_args[-1] == 4
    assert "cn_ok bool" in generic_sql
    assert "WHEN COALESCE(e.cn_ok,false) AND (n.region='unknown' OR NOT e.global_ok) THEN 'cn'" in generic_sql
    assert "wipe_stale_caps" in generic_sql
    assert "ELSE 'error'" in generic_sql
    assert "ELSE NULL END" in generic_sql  # latency_ms cleared on total failure
    # P1-3: live_ok drives next_probe_at and tombstone clearing; fresh_ok keeps degraded routable
    assert "next_probe_at=now()+CASE WHEN e.live_ok THEN $3*interval '1 second'" in generic_sql
    assert "RETURNING n.endpoint_key,n.status,e.live_ok" in generic_sql
    assert "WHERE u.live_ok AND t.endpoint_key=u.endpoint_key" in generic_sql
    assert "disabled_at=CASE WHEN e.fresh_ok THEN NULL" in generic_sql
    assert "ELSE n.disabled_at END" not in generic_sql
    # P1-4: wipe_stale_caps checks global_ok (not stage1_ok) + cn_ok
    assert "NOT COALESCE(p.stage1_ok,false)" not in generic_sql
    assert "NOT COALESCE(p.global_ok,false)" in generic_sql
    assert "AND NOT COALESCE(p.cn_ok,false)" in generic_sql
    # Detail 1: last_error only cleared when next_status='active'
    assert "WHEN e.next_status='active' THEN ''" in generic_sql

    await repo.save_verified_proxy_candidates([probe_row], "maximilianfeix", failure_threshold=5)
    verified_sql, verified_args = captured_queries[-1]
    assert verified_args[-1] == 5
    assert "cn_ok bool" in verified_sql
    assert "ELSE 'error'" in verified_sql
    # P1-3: live_ok drives next_probe_at, saved output, and tombstone clearing
    assert "next_probe_at=now()+CASE WHEN e.live_ok THEN $6 * interval '1 second'" in verified_sql
    assert "RETURNING n.*,false AS added,e.live_ok" in verified_sql
    assert "RETURNING *, (xmax=0) AS added,TRUE AS live_ok" in verified_sql
    assert "SELECT * FROM updated WHERE live_ok" in verified_sql
    assert "WHERE e.live_ok AND t.endpoint_key=e.endpoint_key" in verified_sql
    assert "disabled_at=CASE WHEN e.fresh_ok THEN NULL" in verified_sql
    assert "ELSE n.disabled_at END" not in verified_sql
    # P1-4: wipe_stale_caps checks global_ok (not stage1_ok) + cn_ok
    assert "NOT COALESCE(p.stage1_ok,false)" not in verified_sql
    assert "NOT COALESCE(p.global_ok,false)" in verified_sql
    assert "AND NOT COALESCE(p.cn_ok,false)" in verified_sql
    # Detail 1: last_error only cleared when next_status='active'
    assert verified_sql.count("WHEN e.next_status='active' THEN ''") == 2

    deleted_unhealthy = await repo.delete_unhealthy_proxy_pool_nodes(0)
    assert deleted_unhealthy == 3
    unhealthy_sql = captured_queries[-1][0]
    assert "status IN ('dead', 'error')" in unhealthy_sql
    assert "last_probe_at IS NOT NULL" in unhealthy_sql

    deleted_manual = await repo.cleanup_manual_proxies(scope="unhealthy")
    assert deleted_manual == 3
    assert "status=ANY($1::text[])" in captured_queries[-1][0]
    assert captured_queries[-1][1][0] == ["dead", "error"]

    # TYC success clears both standalone '天眼查能力%' and concatenated '；天眼查能力...' suffixes,
    # and restores degraded->active only when global_ok=true and no error remains.
    await repo.set_proxy_pool_tyc_success(uuid4())
    tyc_success_sql = captured_queries[-1][0]
    assert "WHEN last_error LIKE '天眼查能力%' THEN ''" in tyc_success_sql
    assert "WHEN position('；天眼查能力' in last_error) > 0 THEN split_part(last_error, '；天眼查能力', 1)" in tyc_success_sql
    assert "WHEN status='degraded'" in tyc_success_sql
    assert "COALESCE((capabilities->>'global_ok')::boolean,false)" in tyc_success_sql
    assert "THEN 'active'" in tyc_success_sql


@pytest.mark.asyncio
async def test_scan_pool_health_excludes_zero_cap_zombies_and_counts_degraded_and_error():
    queries = []

    class FakePool:
        async def fetchrow(self, sql, *args):
            queries.append(sql)
            return {
                "total": 10,
                "routable": 5,
                "ready": 5,
                "cooling": 0,
                "probing": 1,
                "dead": 1,
                "disabled": 0,
                "cn_ready": 2,
                "icp_ready": 3,
                "tyc_ready": 1,
                "global_ready": 4,
                "manual_total": 0,
                "manual_ready": 0,
                "manual_icp_ok": 0,
                "manual_tyc_ok": 0,
                "pool_total": 10,
                "pool_active": 5,
                "pool_degraded": 2,
                "pool_error": 3,
                "pool_dead": 1,
                "pool_probing": 1,
                "pool_icp_ok": 3,
                "pool_tyc_ok": 1,
            }

    class TelemetryRepo(ScanTelemetryRepository):
        def __init__(self):
            self.pool = FakePool()

    data = await TelemetryRepo().scan_pool_health()
    sql = queries[0]
    assert "status IN ('active','degraded')" in sql
    assert "pool_degraded" in sql and "pool_error" in sql
    # P1-2: dead/error/probing pool nodes and total dead must not filter by enabled (disabled_at IS NULL)
    assert "count(*) FILTER(WHERE (origin='pool' OR enabled) AND status='dead') dead" in sql
    assert "count(*) FILTER(WHERE (origin='pool' OR enabled) AND status IN ('probing','testing')) probing" in sql
    assert "count(*) FILTER(WHERE origin='pool') pool_total" in sql
    assert "count(*) FILTER(WHERE origin='pool' AND status='error') pool_error" in sql
    assert "count(*) FILTER(WHERE origin='pool' AND status='dead') pool_dead" in sql
    assert "count(*) FILTER(WHERE origin='pool' AND status='probing') pool_probing" in sql
    assert data["pool_active"] == 5 and data["pool_dead"] == 1


@pytest.mark.asyncio
async def test_cleanup_endpoints_and_service_pass_scope_and_failure_threshold(monkeypatch):
    calls = []

    class Repo:
        async def get_proxy_pool_settings(self):
            return {"cleanup_days": 7, "failure_threshold": 4, "probe_concurrency": 5, "probe_interval_seconds": 600}

        async def delete_dead_proxy_pool_nodes(self, days):
            calls.append(("pool_dead", days))
            return 2

        async def delete_unhealthy_proxy_pool_nodes(self, days):
            calls.append(("pool_unhealthy", days))
            return 9

        async def cleanup_manual_proxies(self, *, scope="dead"):
            calls.append(("manual", scope))
            return 4 if scope == "unhealthy" else 1

        async def claim_source_probe_nodes(self, node_ids, token, *, force=False):
            return []

        async def proxy_pool_nodes_by_ids(self, node_ids):
            return []

        async def save_generic_probe_results(self, values, token, probe_interval_seconds=1800, failure_threshold=None):
            calls.append(("save_threshold", failure_threshold))

    repo = Repo()
    monkeypatch.setattr(main, "repo", repo)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        r_unhealthy = await client.post("/api/v1/proxy-pool/cleanup", json={"days": 0})
        assert r_unhealthy.status_code == 200
        assert r_unhealthy.json() == {"deleted": 9}

        r_dead = await client.post("/api/v1/proxy-pool/cleanup", json={"days": 0, "scope": "dead"})
        assert r_dead.status_code == 200
        assert r_dead.json() == {"deleted": 2}

        r_manual_default = await client.post("/api/v1/settings/manual-proxies/cleanup", json={})
        assert r_manual_default.status_code == 200
        assert r_manual_default.json() == {"deleted": 1}

        r_manual_unhealthy = await client.post(
            "/api/v1/settings/manual-proxies/cleanup", json={"scope": "unhealthy"}
        )
        assert r_manual_unhealthy.status_code == 200
        assert r_manual_unhealthy.json() == {"deleted": 4}

    assert calls == [
        ("pool_unhealthy", 0),
        ("pool_dead", 0),
        ("manual", "dead"),
        ("manual", "unhealthy"),
    ]
    # Background tick cleanup preserves dead-only scope
    assert await HunterProxyPoolService(repo).cleanup(7) == 2
    assert calls[-1] == ("pool_dead", 7)


@pytest.mark.asyncio
async def test_proxy_source_service_probe_nodes_passes_failure_threshold_when_supported():
    seen = {}

    class Repo:
        async def get_proxy_pool_settings(self):
            return {"probe_concurrency": 4, "probe_interval_seconds": 600, "failure_threshold": 6}

        async def claim_source_probe_nodes(self, node_ids, token, *, force=False):
            return [{
                "id": node_ids[0],
                "url": "http://2.2.2.10:8080",
                "endpoint_key": "http://2.2.2.10:8080",
                "source": "maximilianfeix",
                "scheme": "http",
            }]

        async def proxy_pool_tyc_states(self, endpoints):
            return []

        async def proxy_candidate_id(self, endpoint):
            return uuid4()

        async def save_generic_probe_results(
            self, values, token, probe_interval_seconds=1800, failure_threshold=None
        ):
            seen["threshold"] = failure_threshold
            seen["values"] = values

        async def proxy_pool_nodes_by_ids(self, node_ids):
            return [{"id": node_ids[0], "status": "error"}]

    svc = ProxySourceService(Repo())
    # Force immediate handshake failure by patching probe_candidates
    from app.proxy_sources import service as svc_mod

    async def fake_probe_candidates(candidates, *, on_result=None, **kwargs):
        res = ProbeResult(
            candidates[0],
            stage1_ok=False,
            error="handshake:timeout:TimeoutError",
            connection_failure=False,
        )
        if on_result:
            await on_result(res)
        return [res]

    orig = svc_mod.probe_candidates
    svc_mod.probe_candidates = fake_probe_candidates
    try:
        out = await svc.probe_nodes([{"id": uuid4(), "url": "http://2.2.2.10:8080", "source": "maximilianfeix"}])
    finally:
        svc_mod.probe_candidates = orig

    assert seen["threshold"] == 6
    assert out["items"][0]["status"] == "error"
