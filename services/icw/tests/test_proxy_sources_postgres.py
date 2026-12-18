"""Optional isolated PostgreSQL checks. Set PROXY_SOURCES_TEST_DATABASE_URL.

Each test creates/drops its own random schema; never use a production database.
"""
import asyncio
import os
from pathlib import Path
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

from app.repository import LeaseLost, Repository, _init_connection


@pytest_asyncio.fixture
async def pg_repo():
    dsn = os.environ.get("PROXY_SOURCES_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("isolated PostgreSQL URL not supplied")
    schema = "proxy_test_" + uuid4().hex
    admin = await asyncpg.connect(dsn)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(dsn, min_size=1, max_size=5, init=_init_connection,
                                    server_settings={"search_path": schema + ",public"})
    try:
        repo = Repository(pool, Path(__file__).resolve().parents[1] / "migrations")
        await repo.migrate()
        yield repo
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{schema}" CASCADE')
        await admin.close()


def value(ip="1.1.1.1", port=1080, scheme="socks5"):
    return {"url": f"{scheme}://{ip}:{port}", "scheme": scheme}


@pytest.mark.asyncio
async def test_upsert_preserves_active_health_and_dead_cooldown_and_provenance(pg_repo):
    repo = pg_repo
    first = (await repo.upsert_hunter_proxy_nodes([value()], "query one"))[0]
    assert first["added"] and not first["approved"]
    await repo.pool.execute("""UPDATE proxy_pool_nodes SET status='active',success_count=7,fail_count=1,
          last_error='old error',latency_ms=42,last_seen=now()-interval '1 day' WHERE id=$1""", first["id"])
    before = dict(await repo.get_proxy_pool_node(first["id"]))
    second = (await repo.upsert_hunter_proxy_nodes([value()], "query two"))[0]
    assert not second["added"]
    for key in ("status", "success_count", "fail_count", "last_error", "latency_ms", "disabled_at", "capabilities"):
        assert second[key] == before[key]
    assert second["last_seen"] > before["last_seen"]
    await repo.pool.execute("""UPDATE proxy_pool_nodes SET status='dead',disabled_at=now(),fail_count=5 WHERE id=$1""", first["id"])
    await repo.pool.execute("""INSERT INTO proxy_dead_tombstones(endpoint_key,failures,cooldown_until)
          VALUES($1,3,now()+interval '6 hours')""", first["endpoint_key"])
    tombstone = dict(await repo.pool.fetchrow("SELECT * FROM proxy_dead_tombstones"))
    dead = (await repo.upsert_source_proxy_nodes([value()], "monosans_socks5"))[0]
    assert dead["status"] == "dead" and dead["fail_count"] == 5 and dead["cooldown_skipped"]
    assert dict(await repo.pool.fetchrow("SELECT * FROM proxy_dead_tombstones")) == tombstone
    assert await repo.pool.fetchval("SELECT count(*) FROM proxy_node_sources WHERE node_id=$1", first["id"]) == 3
    assert await repo.claim_source_probe_nodes([first["id"]], uuid4(), force=True) == []


@pytest.mark.asyncio
async def test_tombstone_survives_cleanup_and_protocol_aliases_share_endpoint(pg_repo):
    repo = pg_repo
    initial = (await repo.upsert_hunter_proxy_nodes([value(scheme="socks5h")], "old"))[0]
    again = (await repo.upsert_source_proxy_nodes([value()], "zloi_socks5"))[0]
    assert again["id"] == initial["id"] and not again["added"]
    await repo.pool.execute("INSERT INTO proxy_dead_tombstones(endpoint_key,cooldown_until) VALUES($1,now()+interval '1 hour')", initial["endpoint_key"])
    await repo.delete_proxy_pool_nodes([initial["id"]])
    assert await repo.upsert_hunter_proxy_nodes([value()], "another") == []
    assert await repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 1


@pytest.mark.asyncio
async def test_two_stage_results_are_fenced_and_progressive_tombstones(pg_repo):
    repo = pg_repo
    row = (await repo.upsert_source_proxy_nodes([value()], "monosans_socks5"))[0]
    await repo.pool.execute(
        """UPDATE proxy_pool_nodes SET status='active',approved=TRUE,
           capabilities='{"global_ok":true,"icp_ok":false,"tyc_ok":false}' WHERE id=$1""",
        row["id"],
    )
    failed = {**value(), "endpoint_key": row["endpoint_key"], "stage1_ok": False, "tls_ok": False,
              "global_ok": False, "region": "unknown", "latency_ms": None, "error": "protocol failed",
              "connection_failure": True}
    # First hard connect failure moves the node to error (not dead yet).
    token = uuid4()
    assert len(await repo.claim_source_probe_nodes([row["id"]], token, force=True)) == 1
    assert await repo.claim_source_probe_nodes([row["id"]], uuid4(), force=True) == []
    await repo.save_generic_probe_results([failed], uuid4())
    assert (await repo.get_proxy_pool_node(row["id"]))["probe_token"] == token
    await repo.save_generic_probe_results([failed], token)
    saved = await repo.get_proxy_pool_node(row["id"])
    assert saved["status"] == "error" and saved["fail_count"] == 1
    assert saved["hard_fail_count"] == 1 and saved["disabled_at"] is None
    assert await repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0
    wait = await repo.pool.fetchval("SELECT EXTRACT(EPOCH FROM next_probe_at-now()) FROM proxy_pool_nodes WHERE id=$1", row["id"])
    assert 880 < wait <= 900
    # Second consecutive hard failure marks the node dead. Tombstones
    # start at 15 minutes and are capped at six hours (never 24 hours).
    for attempt, expected in enumerate((900, 3600, 21600, 21600), 1):
        await repo.pool.execute("UPDATE proxy_dead_tombstones SET cooldown_until=now()-interval '1 second'")
        token = uuid4()
        assert len(await repo.claim_source_probe_nodes([row["id"]], token, force=True)) == 1
        await repo.save_generic_probe_results([failed], token)
        tombstone = await repo.pool.fetchrow(
            "SELECT *,EXTRACT(EPOCH FROM cooldown_until-now()) AS wait FROM proxy_dead_tombstones")
        assert tombstone["failures"] == attempt and expected - 2 < tombstone["wait"] <= expected
        dead = await repo.get_proxy_pool_node(row["id"])
        assert dead["status"] == "dead" and dead["disabled_at"] is not None
    await repo.pool.execute("UPDATE proxy_dead_tombstones SET cooldown_until=now()-interval '1 second'")
    token = uuid4()
    await repo.claim_source_probe_nodes([row["id"]], token, force=True)
    await repo.save_generic_probe_results([{**failed, "stage1_ok": True, "tls_ok": True,
        "global_ok": True, "connection_failure": False, "region": "overseas", "latency_ms": 30,
        "error": ""}], token)
    saved = await repo.get_proxy_pool_node(row["id"])
    assert saved["status"] == "active" and saved["capabilities"] == {"global_ok": True, "icp_ok": False, "tyc_ok": False}
    assert saved["approved"] and saved["fail_count"] == saved["hard_fail_count"] == 0
    assert await repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0
    assert await repo.due_proxy_pool_nodes(1) == []  # never enter legacy ICP probes
    # A first timeout on a previously healthy node transitions it to error
    # (never active!) without an immediate dead tombstone.
    token = uuid4()
    await repo.claim_source_probe_nodes([row["id"]], token, force=True)
    await repo.save_generic_probe_results(
        [{**failed, "connection_failure": False}], token)
    transient = await repo.get_proxy_pool_node(row["id"])
    assert transient["status"] == "error" and transient["fail_count"] == 1
    assert transient["hard_fail_count"] == 0 and transient["disabled_at"] is None
    assert transient["latency_ms"] is None
    assert await repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0


@pytest.mark.asyncio
async def test_pagination_and_every_filter_share_correct_denominators(pg_repo):
    repo = pg_repo
    values = [value(port=p, scheme="socks4") for p in range(1000, 1010)]
    await repo.upsert_source_proxy_nodes(values, "monosans_socks4")
    await repo.upsert_source_proxy_nodes(values[:3], "zloi_socks4")
    await repo.pool.execute("""UPDATE proxy_pool_nodes SET status='active',region='overseas',
               capabilities='{"global_ok":true,"icp_ok":false,"tyc_ok":false}'""")
    filters = dict(status="active", source="zloi_socks4", protocol="socks4", region="overseas",
                    capability="global_ok", keyword="1.1.1.1")
    page1, total, counts = await repo.list_proxy_pool_nodes(**filters, limit=2)
    page2, total2, _ = await repo.list_proxy_pool_nodes(**filters, limit=2, offset=2)
    assert total == total2 == 3 and counts["active"] == 10
    assert len(page1) == 2 and len(page2) == 1 and page1[0]["id"] != page2[0]["id"]
    assert page1[0]["sources"] == ["monosans_socks4", "zloi_socks4"]
    assert await repo.filtered_proxy_pool_counts(**filters) == {
        "active": 3, "degraded": 0, "probing": 0, "error": 0, "dead": 0,
    }
    assert (await repo.list_proxy_pool_nodes(keyword="zloi_socks4"))[1] == 3
    assert (await repo.list_proxy_pool_nodes(capability="icp_ok"))[1] == 0


@pytest.mark.asyncio
async def test_source_runs_are_idempotent_claimed_once_and_recoverable(pg_repo):
    repo = pg_repo
    run = await repo.enqueue_proxy_source_run(["maximilianfeix"])
    repeated = await repo.enqueue_proxy_source_run(["maximilianfeix"])
    assert run["id"] == repeated["id"]
    token = uuid4()
    claimed = await repo.claim_proxy_source_run(token)
    assert claimed["id"] == run["id"] and await repo.claim_proxy_source_run(uuid4()) is None
    await repo.pool.execute("UPDATE proxy_source_runs SET lease_until=now()-interval '1 second' WHERE id=$1", run["id"])
    new_token = uuid4()
    assert (await repo.claim_proxy_source_run(new_token))["id"] == run["id"]
    with pytest.raises(LeaseLost):
        await repo.save_proxy_source_run(run["id"], token, phase="done", stats={}, per_source={}, status="succeeded")
    await repo.save_proxy_source_run(run["id"], new_token, phase="done", stats={"added": 1}, per_source={}, status="succeeded")
    await repo.release_proxy_source_run(run["id"], new_token)
    assert (await repo.get_proxy_source_run(run["id"]))["stats"]["added"] == 1
    assert not next(s for s in await repo.list_proxy_sources() if s["id"] == "maximilianfeix")["running_run_id"]


@pytest.mark.asyncio
async def test_authorized_inventory_preserves_boundaries_and_history_in_postgres(pg_repo, monkeypatch):
    from app.proxy_inventory import parse_inventory, sync_inventory
    from app.proxy_sources import service
    from proxy_inventory_fixture import InventoryRepo, inventory_node

    fixture = InventoryRepo()
    monkeypatch.setattr(service, "probe_candidates", fixture.probe_candidates)
    from app.settings import settings
    monkeypatch.setattr(settings, "proxy_allow_private_endpoints", True)
    outside = (await pg_repo.upsert_source_proxy_nodes([value(ip="192.0.2.99")], "legacy-import"))[0]
    original = dict(await pg_repo.get_proxy_pool_node(outside["id"]))
    node = inventory_node("socks5h://operator:fixture-password@192.0.2.11:1080", ["one"])
    alias = {**node, "proxy_url": node["proxy_url"].replace("socks5h:", "socks5:"), "sources": ["two"]}
    first = await sync_inventory(pg_repo, "add", parse_inventory({"nodes": [node, alias]}))
    assert (first["added"], first["duplicate"], first["checked"]) == (1, 1, 1)
    repeat = await sync_inventory(pg_repo, "add", parse_inventory({"nodes": [node]}))
    assert (repeat["existing"], repeat["added"], repeat["checked"]) == (1, 0, 0)
    current, total, _ = await pg_repo.list_proxy_pool_nodes(source="two")
    assert total == 1 and current[0]["sources"] == ["manual", "one", "two"]
    result = await sync_inventory(pg_repo, "recheck", parse_inventory({"nodes": [node]}))
    assert result["skipped"] == 1 and result["checked"] == 0
    await pg_repo.pool.execute("UPDATE proxy_pool_nodes SET next_probe_at=now()-interval '1 second' WHERE id=$1", current[0]["id"])
    result = await sync_inventory(pg_repo, "recheck", parse_inventory({"nodes": [node]}))
    assert result["checked"] == 1 and result["ok"] == 1
    assert dict(await pg_repo.get_proxy_pool_node(outside["id"])) == original
    history = await pg_repo.list_proxy_source_runs(10)
    assert len(history) == 4 and all(row["phase"].startswith("inventory_") for row in history)
    assert all("fixture-password" not in str(dict(row)) for row in history)
    assert await pg_repo.claim_proxy_source_run(uuid4()) is None


@pytest.mark.asyncio
async def test_hunter_budget_and_slots_shared_across_callers_and_persisted(pg_repo):
    repo = pg_repo
    scope = "hunter:testscope"  # test scope, no credential
    slots = await asyncio.gather(*(repo.reserve_hunter_slot(scope, 8) for _ in range(3)))
    assert sorted(round(s) for s in slots) == [0, 8, 16]
    assert not await repo.reserve_hunter_budget(scope, 1)  # unknown is not unlimited
    await repo.hunter_budget_observe(scope, 50)
    reserved = await asyncio.gather(*(repo.reserve_hunter_budget(scope, 10) for _ in range(8)))
    assert sum(day is not None for day in reserved) == 5
    checkpoint = await repo.hunter_budget_checkpoint(scope)
    await repo.hunter_budget_observe(scope, 500, checkpoint=checkpoint)
    assert await repo.hunter_budget_remaining(scope) == 450  # 50 outstanding still protected
    checkpoint = await repo.hunter_budget_checkpoint(scope)
    assert checkpoint.reserved == checkpoint.in_flight == 50 and checkpoint.settlement_adjustment == 0
    assert checkpoint.budget_day in reserved
    await repo.cooldown_hunter(scope, 60)
    assert await repo.reserve_hunter_slot(scope, 8) >= 59


@pytest.mark.asyncio
async def test_precision_query_partitions_and_standby_source_seeds(pg_repo):
    rows = await pg_repo.list_hunter_proxy_queries()
    enabled = [r for r in rows if r["enabled"]]
    assert len(enabled) == 10
    assert all("精准" in r["label"] for r in enabled)
    assert all("start_time" not in r["syntax"] and "end_time" not in r["syntax"] for r in enabled)
    assert all("ip.port!=" in r["syntax"] for r in enabled if "长尾" in r["label"])
    assert all("HTTP/1.0 200 Connection established" in r["syntax"] for r in enabled if "HTTP" in r["label"])
    sources = await pg_repo.list_proxy_sources()
    assert {r["id"] for r in sources} == {"hunter", "maximilianfeix"}


@pytest.mark.asyncio
async def test_multi_source_pipeline_unions_counts_probes_once_and_never_uses_icp(pg_repo, monkeypatch):
    from app.proxy_sources import service as module
    from app.proxy_sources.base import Candidate, ListSource, SourceBatch
    from app.proxy_sources.catalog import ProxySourceRegistry
    from app.proxy_sources.prober import ProbeResult, probe_candidates
    repo = pg_repo
    candidates = [Candidate("socks5", "1.1.1.1", p) for p in range(1080, 1084)]
    icp_budget_before = await repo.pool.fetch("SELECT * FROM icp_egress_budgets")
    existing = (await repo.upsert_source_proxy_nodes([candidates[3].row()], "zloi_socks5"))[0]
    await repo.pool.execute("""UPDATE proxy_pool_nodes SET status='active',next_probe_at=now()+interval '1 hour',
           capabilities='{"global_ok":true,"icp_ok":false,"tyc_ok":false}',
           success_count=8,last_error='preserve me' WHERE id=$1""", existing["id"])
    await repo.pool.execute("INSERT INTO proxy_dead_tombstones(endpoint_key,cooldown_until) VALUES($1,now()+interval '1 hour')", candidates[2].endpoint_key)
    registry = ProxySourceRegistry()
    class Source(ListSource):
        async def fetch(self, client, state):
            rows = candidates if self.id == "maximilianfeix" else candidates[:2]
            return SourceBatch(candidates=rows, raw=len(rows))
    for source_id in ("maximilianfeix", "monosans_socks5"):
        if source_id == "monosans_socks5":
            await repo.pool.execute("""INSERT INTO proxy_sources(id,kind,label,protocols,tier,refresh_seconds)
                VALUES($1,'public_list',$1,'["socks5"]','A',1800)""", source_id)
        registry.register(Source(source_id, source_id, (("https://list.test/", "socks5"),)))
    async def runtime():
        return {"manual_proxies": [{"enabled": True, "status": "ok", "scheme": "http",
                                    "host": "bootstrap.test", "port": 8080}]}
    probed = []
    async def handshake(c):
        probed.append(c.endpoint_key)
        if c.port == 1081:
            raise OSError("simulated dead")
    async def verify(c):
        return ProbeResult(c, stage1_ok=True, tls_ok=True, global_ok=True,
            capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    async def local_probe(candidates, **kwargs):
        return await probe_candidates(candidates, handshake=handshake, verify=verify, **kwargs)
    monkeypatch.setattr(repo, "get_runtime_config", runtime)
    monkeypatch.setattr(module, "probe_candidates", local_probe)
    run = await repo.enqueue_proxy_source_run(["maximilianfeix", "monosans_socks5"])
    assert await module.ProxySourceService(repo, registry).execute_one()
    result = await repo.get_proxy_source_run(run["id"])
    assert result["status"] == "succeeded" and result["phase"] == "done"
    assert result["stats"]["unique"] == 4 and result["stats"]["added"] == 1
    assert result["stats"]["rejected"] == 1
    assert result["stats"]["duplicate"] == result["stats"]["cooldown_skipped"] == 1
    assert result["stats"]["stage1_done"] == 2 and result["stats"]["global_ok"] == 1
    # A transient OSError may be retried once by the S1 policy, but the
    # same endpoint is never double-probed within one pass.
    assert len(set(probed)) == 2 and len(probed) <= 4
    old = await repo.get_proxy_pool_node(existing["id"])
    assert old["status"] == "active" and old["success_count"] == 8 and old["last_error"] == "preserve me"
    assert await repo.pool.fetch("SELECT * FROM icp_egress_budgets") == icp_budget_before


@pytest.mark.asyncio
async def test_mirror_attempts_are_persisted_on_the_source_run(pg_repo, monkeypatch):
    import httpx

    from app.proxy_sources import service as module
    from app.proxy_sources.base import ListSource
    from app.proxy_sources.catalog import ProxySourceRegistry
    from app.proxy_sources.prober import ProbeResult, probe_candidates
    repo = pg_repo
    await repo.pool.execute("UPDATE proxy_sources SET enabled=(id='maximilianfeix')")
    mirrors = ("https://cdn.mirror.test/list.txt", "https://raw.githubusercontent.com/list.txt")

    def handler(request):
        if str(request.url) == mirrors[0]:
            raise httpx.ConnectError("blocked", request=request)
        return httpx.Response(200, text="http://1.1.1.1:8080\nhttp://1.1.1.1:8080\n")

    registry = ProxySourceRegistry()
    registry.register(ListSource("maximilianfeix", "mirror fixture", ((mirrors, "http"),)))

    async def runtime():
        return {"manual_proxies": [{"enabled": True, "status": "ok", "scheme": "http",
                                    "host": "bootstrap.test", "port": 8080}]}

    async def handshake(candidate):
        return None

    async def verify(candidate):
        return ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True, region="overseas",
                           capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})

    async def local_probe(candidates, **kwargs):
        return await probe_candidates(candidates, handshake=handshake, verify=verify, **kwargs)

    monkeypatch.setattr(repo, "get_runtime_config", runtime)
    monkeypatch.setattr(module, "ProxyPoolTransport", lambda _: httpx.MockTransport(handler))
    monkeypatch.setattr(module, "probe_candidates", local_probe)
    run = await repo.enqueue_proxy_source_run(["maximilianfeix"])
    assert await module.ProxySourceService(repo, registry).execute_one()
    result = await repo.get_proxy_source_run(run["id"])
    source = result["per_source"]["maximilianfeix"]
    assert source["status"] == "succeeded" and source["added"] == 1
    assert source["url_attempts"] == {mirrors[0]: "连接失败 ConnectError", mirrors[1]: "HTTP 200"}
    assert result["stats"]["unique"] == 1
    rows = await repo.list_proxy_sources()
    assert next(r for r in rows if r["id"] == "maximilianfeix")["stats"]["url_attempts"] == source["url_attempts"]


@pytest.mark.asyncio
async def test_legacy_dead_results_create_tombstones_and_approval_does_not_grant_icp(pg_repo):
    row = (await pg_repo.insert_manual_proxy_pool_nodes([value()]))[0]
    failed = await pg_repo.set_proxy_pool_probe_result(row["id"], success=False,
        latency_ms=None, error="failed", failure_threshold=1)
    assert failed["status"] == "dead"
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 1
    public = (await pg_repo.upsert_source_proxy_nodes([value("2.2.2.2")], "monosans_socks5"))[0]
    assert await pg_repo.approve_generic_proxy(public["id"], True) is None
    await pg_repo.pool.execute("UPDATE proxy_pool_nodes SET status='active',capabilities=\
        '{\"global_ok\":true,\"icp_ok\":false,\"tyc_ok\":false}' WHERE id=$1", public["id"])
    approved = await pg_repo.approve_generic_proxy(public["id"], True)
    assert approved["approved"] and not approved["capabilities"]["icp_ok"]
