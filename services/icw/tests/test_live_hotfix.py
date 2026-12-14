"""182 incident regressions; fixture HTTP/DNS and isolated PostgreSQL only."""
import asyncio
import json
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from app import subdomains, worker, miit
from app.proxy_pool import require_proxy_urls
from app.proxy_sources import prober, service as sources
from app.proxy_sources.base import Candidate
from app.proxy_sources.prober import ProbeResult
from app.subdomain_engine.catalog import CATALOG, GROUPS
from app.subdomain_engine.dns import ResolvedHost
from app.subdomain_engine.pipeline import CollectionWarnings, StreamingPipeline
from test_proxy_sources_postgres import pg_repo
from test_subdomain_engine import PipelineRepo


@pytest.mark.asyncio
async def test_one_http_bug_does_not_cancel_a_later_passive_source(monkeypatch):
    repo, failed, completed = PipelineRepo(), asyncio.Event(), asyncio.Event()
    async def resolve(host):
        return ResolvedHost(host, ["93.184.216.34"])
    async def wildcard(*args):
        return None
    async def probe(client, resolved, root):
        if resolved.hostname == "bad.example.com":
            failed.set()
            raise AttributeError("transport bug")
        return subdomains.HttpProbe(f"https://{resolved.hostname}/", 200, "OK")
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    pipeline = StreamingPipeline(repo, uuid4(), "example.com", {"brute_force": False}, uuid4(),
                                  resolver=SimpleNamespace(wildcard_reason=wildcard))
    async def first():
        await pipeline.emit(["bad.example.com"], "first")
    async def later():
        await failed.wait()
        await pipeline.emit(["late.example.com"], "later")
        completed.set()
    warnings = await asyncio.wait_for(pipeline.run([first, later]), 2)
    assert completed.is_set() and warnings.incomplete
    assert set(repo.rows) == {"bad.example.com", "late.example.com"}
    assert repo.rows["late.example.com"]["http_status"] == 200
    assert pipeline.stats["http_errors"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("fails,status", [(False, "succeeded"), (True, "partial")])
async def test_worker_terminal_count_is_persisted_even_after_exception(pg_repo, monkeypatch, fails, status):
    await pg_repo.create_subdomain_run(["example.com"], [], {})
    run = await pg_repo.claim_subdomain_run()
    async def collect(repo, run_id, *args, **kwargs):
        await repo.add_subdomain_results(run_id, [dict(root_domain="example.com", hostname=f"p{i}.example.com",
            ips=["1.1.1.1"], canonical_name="", sources=["fixture"], wildcard=False,
            http_url="", http_status=None, title="") for i in range(2)])
        if fails:
            raise RuntimeError("fixture: one root failed after persistence")
        return CollectionWarnings()
    monkeypatch.setattr(worker, "collect_subdomains", collect)
    await worker._handle_subdomain_run(pg_repo, run, worker.LeaseRegistry())
    finished = await pg_repo.get_subdomain_run(run["id"])
    assert finished["status"] == status
    assert finished["discovered"] == await pg_repo.subdomain_result_count(run["id"]) == 2


@pytest.mark.asyncio
async def test_hunter_balance_calibrates_false_zero_without_erasing_concurrent_reservations(pg_repo):
    repo, scope = pg_repo, "hunter:fixture"
    await repo.hunter_budget_observe(scope, 0)
    checkpoint = await repo.hunter_budget_checkpoint(scope)
    await repo.hunter_budget_observe(scope, 500, checkpoint=checkpoint)
    assert await repo.hunter_budget_remaining(scope) == 500
    first_day = await repo.reserve_hunter_budget(scope, 10)
    assert first_day is not None
    checkpoint = await repo.hunter_budget_checkpoint(scope)  # 10 still in flight
    second_day = await repo.reserve_hunter_budget(scope, 20)
    assert second_day is not None
    await repo.settle_hunter_budget(scope, 20, budget_day=second_day)  # may finish before observation arrives
    await repo.hunter_budget_observe(scope, 500, checkpoint=checkpoint)
    assert await repo.hunter_budget_remaining(scope) == 470
    await repo.settle_hunter_budget(scope, 10, budget_day=first_day)
    checkpoint = await repo.hunter_budget_checkpoint(scope)
    await repo.hunter_budget_observe(scope, 500, checkpoint=checkpoint)
    assert await repo.hunter_budget_remaining(scope) == 470  # refresh cannot erase today's reservation ledger
    ledger = await repo.pool.fetchrow("SELECT * FROM hunter_daily_budgets WHERE scope=$1", scope)
    assert ledger["reserved"] == ledger["spent"] == 30 and ledger["in_flight"] == 0


@pytest.mark.asyncio
async def test_only_verified_candidates_enter_pool_and_business_admission_is_separate(pg_repo, monkeypatch):
    candidates = [Candidate("http", "1.1.1.1", 3128), Candidate("socks5", "2.2.2.2", 1080),
                  Candidate("socks4", "3.3.3.3", 1080), Candidate("http", "4.4.4.4", 8080)]
    async def probes(items, *, on_result, **kwargs):
        results = []
        for candidate in items:
            ok = candidate.host != "4.4.4.4"
            result = ProbeResult(candidate, stage1_ok=ok, tls_ok=ok, global_ok=ok, region="cn", latency_ms=100,
                capabilities={"global_ok": ok, "icp_ok": False, "tyc_ok": False})
            await on_result(result)
            results.append(result)
        return results
    async def icp(route):
        return 100
    async def tyc(route):
        return not route.startswith("http://1.1.1.1")  # mainland ICP access alone is insufficient
    monkeypatch.setattr(sources, "probe_candidates", probes)
    monkeypatch.setattr(sources, "probe_icp_proxy", icp)
    monkeypatch.setattr(sources, "verify_tianyancha", tyc)
    saved = await sources.ProxySourceService(pg_repo).ingest_candidates([c.row() for c in candidates], "maximilianfeix")
    assert len(saved) == 3 and all(r["approved"] and r["status"] == "active" for r in saved)
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_pool_nodes WHERE status='dead'") == 0
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 1
    config = {"proxy_pool_nodes": saved}
    assert set(require_proxy_urls(config, "global_ok")) == {c.url for c in candidates[:3]}
    assert set(require_proxy_urls(config, "icp_ok")) == {c.url for c in candidates[:2]}
    assert require_proxy_urls(config, "tyc_ok") == [candidates[1].url]
    assert await pg_repo.eligible_proxy_candidates([candidates[3].row()]) == []
    node_id = await pg_repo.proxy_candidate_id(candidates[0].url)
    assert node_id == next(row["id"] for row in saved if row["url"] == candidates[0].url)
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM icp_egress_budgets WHERE budget_key=$1", f"proxy:{node_id}") == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("status,body,expected", [
    (419, {"errorCode": 301000, "message": "bannedLocation"}, False),
    (200, {"state": "error", "errorCode": 301000, "message": "bannedLocation"}, False),
    (200, {"state": "ok", "errorCode": 301000, "data": {}}, False),
    (418, {}, False), (429, {}, False),
    (200, {"state": "ok", "data": {"companyList": []}}, True),
])
async def test_tyc_admission_rejects_geoblocks_and_interception(monkeypatch, status, body, expected):
    def reply(request):
        assert request.method == "POST" and request.url.path.endswith("searchCompanyV4")
        assert json.loads(request.content)["key"] == "workbench-egress-validation"
        return httpx.Response(status, json=body)
    monkeypatch.setattr(prober, "proxy_http_transport", lambda route: httpx.MockTransport(reply))
    if expected:
        assert await prober.verify_tianyancha("http://fixture.test:8080") is True
    else:
        with pytest.raises(prober.TianyanchaCapabilityError) as caught:
            await prober.verify_tianyancha("http://fixture.test:8080")
        assert caught.value.available is (None if status == 429 else False)


@pytest.mark.asyncio
async def test_global_capacity_follows_verified_pool_and_preserves_global_cooling(pg_repo):
    repo = pg_repo
    await repo.pool.execute("""INSERT INTO manual_proxy_nodes(scheme,host,port,enabled,status,tyc_ok)
        SELECT 'http','proxy'||n||'.test',8080,true,'ok',true FROM generate_series(1,70) n""")
    rows = [await repo.pool.fetchrow("SELECT * FROM claim_icp_budget($1,$2)", f"proxy:{uuid4()}", uuid4()) for _ in range(70)]
    assert all(r["granted"] for r in rows)  # no fixed 40-lane ceiling
    denied = await repo.pool.fetchrow("SELECT * FROM claim_icp_budget($1,$2)", f"proxy:{uuid4()}", uuid4())
    assert not denied["granted"]
    capped = await repo.pool.fetchrow("SELECT * FROM claim_icp_budget($1,$2,120,0.4,8,5,5)", f"proxy:{uuid4()}", uuid4())
    assert not capped["granted"]
    await repo.pool.execute("UPDATE icp_egress_budgets SET cooldown_until=now()+interval '8 seconds' WHERE budget_key='global'")
    denied = await repo.pool.fetchrow("SELECT * FROM claim_icp_budget($1,$2)", f"proxy:{uuid4()}", uuid4())
    assert denied["globally_limited"] and not denied["granted"]


@pytest.mark.asyncio
async def test_repeat_real_429_isolates_only_the_offending_entry():
    scheduler = miit._IcpProxyPoolScheduler(["http://bad.test:8080", "http://ok.test:8080"], 5,
                                           pause_seconds=0, min_interval_seconds=0)
    await scheduler.upstream_rate_limited(0, 8)
    assert not scheduler.rate_limit_isolated
    await scheduler.defer(1, 8)  # innocent shared notification
    await scheduler.upstream_rate_limited(0, 16)
    assert scheduler.rate_limit_isolated == {0}
    assert scheduler.rate_limit_strikes == [2, 0]
    assert not scheduler._ready(0, float("inf"))
    assert scheduler._ready(1, float("inf"))


def test_retired_sources_are_absent_from_catalog_and_groups():
    assert len(CATALOG) == 37
    assert all(spec.availability not in {"retired", "deprecated"} for spec in CATALOG.values())
    assert not any(group["id"] == "retired" for group in GROUPS)
    assert "anubis" not in CATALOG and "web_metadata" in CATALOG


@pytest.mark.asyncio
async def test_verified_rediscovery_reuses_legacy_socks5h_identity(pg_repo):
    row = (await pg_repo.upsert_hunter_proxy_nodes([{"url": "socks5h://1.1.1.1:1080", "scheme": "socks5h"}], "old"))[0]
    candidate = Candidate("socks5", "1.1.1.1", 1080)
    result = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True,
        capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    saved = await pg_repo.save_verified_proxy_candidates([result.row()], "maximilianfeix")
    assert len(saved) == 1 and saved[0]["id"] == row["id"] and not saved[0]["added"]
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_pool_nodes") == 1


def test_only_explicit_manual_configuration_can_carry_proxy_credentials_or_private_host(monkeypatch):
    from app.proxy_sources.service import candidate_for_node
    from app.settings import settings
    monkeypatch.setattr(settings, "proxy_allow_private_endpoints", True)
    row = {"url": "http://user:secret@127.0.0.1:8080"}
    assert candidate_for_node(row, "maximilianfeix") is None
    manual = candidate_for_node(row, "manual")
    assert manual.url == row["url"] and manual.proxy_url and manual.host == "127.0.0.1"


@pytest.mark.asyncio
async def test_very_slow_verified_proxy_is_excluded_from_the_main_pool(monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "proxy_max_latency_ms", 5)
    async def respond(request):
        await asyncio.sleep(.01)
        return httpx.Response(200, text="ip=1.1.1.1\nloc=CN" if "trace" in request.url.path else "Example Domain")
    monkeypatch.setattr(prober, "proxy_http_transport", lambda route: httpx.MockTransport(respond))
    result = await prober.verified_https(Candidate("socks5", "1.1.1.1", 1080))
    assert result.tls_ok and not result.global_ok and not result.capabilities["global_ok"]
    assert "延迟" in result.error


@pytest.mark.asyncio
@pytest.mark.parametrize("rejection, expected_added, expected_failed, expected_deferred, expected_rows", [
    (429, 2, 0, 1, 2),
    (502, 1, 1, 0, 1),
])
async def test_manual_only_healthy_import_deletes_explicit_failure_but_keeps_cooldown(
        pg_repo, monkeypatch, rejection, expected_added, expected_failed, expected_deferred, expected_rows):
    from app import main
    from fastapi import HTTPException
    monkeypatch.setattr(main, "repo", pg_repo)
    async def verify(node_id):
        row = await pg_repo.get_manual_proxy(node_id)
        if row["host"] == "2.2.2.2":
            raise HTTPException(rejection, "fixture: unverified")
        await pg_repo.record_manual_proxy_probe(node_id, success=True, latency_ms=100, error="", disable_after_failures=3)
    monkeypatch.setattr(main, "test_manual_proxy", verify)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        response = await client.post("/api/v1/settings/manual-proxies/batch-import", json={
            "content": "http://1.1.1.1:8080\nhttp://2.2.2.2:8080", "only_healthy": True})
    assert response.status_code == 200
    body = response.json()
    assert (body["added"], body["failed"], body["deferred_cooldown"]) == (
        expected_added, expected_failed, expected_deferred)
    rows = await pg_repo.list_manual_proxies()
    by_host = {row["host"]: row for row in rows}
    assert len(rows) == expected_rows and by_host["1.1.1.1"]["status"] == "ok"
    if rejection == 429:
        assert by_host["2.2.2.2"]["status"] == "configured"
        assert "保留" in body["notice"]


@pytest.mark.asyncio
async def test_candidate_admission_is_fenced_and_failed_rediscovery_keeps_progressive_row(pg_repo):
    token = uuid4()
    await pg_repo.enqueue_proxy_source_run(["maximilianfeix"])
    run = await pg_repo.claim_proxy_source_run(token)
    candidate = Candidate("socks5", "1.1.1.1", 1080)
    good = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True,
        capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False}).row()
    assert await pg_repo.save_verified_proxy_candidates([dict(good)], "maximilianfeix", run_id=run["id"], token=uuid4()) == []
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_pool_nodes") == 0
    saved = await pg_repo.save_verified_proxy_candidates([dict(good)], "maximilianfeix", run_id=run["id"], token=token)
    assert len(saved) == 1
    bad = ProbeResult(candidate).row()
    assert await pg_repo.save_verified_proxy_candidates([dict(bad)], "maximilianfeix", run_id=run["id"], token=uuid4()) == []
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0
    assert await pg_repo.save_verified_proxy_candidates([bad], "maximilianfeix", run_id=run["id"], token=token) == []
    # A single failed rediscovery is not proof of death: keep the row,
    # increment the failure counter and retest in 15 minutes without a
    # tombstone or a 24-hour exclusion.
    kept = await pg_repo.pool.fetchrow("SELECT * FROM proxy_pool_nodes")
    assert kept["status"] == "active" and kept["fail_count"] == 1 and kept["hard_fail_count"] == 0
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("width,requests,pages", [(1, 16, 4), (12, 24, 4), (34, 68, 11), (50, 80, 12)])
async def test_tyc_traversal_and_page_windows_follow_healthy_exit_count(width, requests, pages):
    from app.providers.tianyancha import AnonymousTianyancha
    provider = AnonymousTianyancha("https://fixture.test", proxy=[f"http://fixture{i}.test:8080" for i in range(width)])
    try:
        assert provider.investment_concurrency == requests
        assert provider.page_concurrency == pages
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_icp_hot_set_prefers_fast_verified_route_over_a_recent_slow_success():
    routes = ["http://slow.test:8080", "http://fast.test:8080"]
    scheduler = miit._IcpProxyPoolScheduler(routes, 5, route_latencies={routes[0]: 7000, routes[1]: 100})
    scheduler.hot_capacity = 1
    await scheduler.mark_success(0)
    route, index, _ = await scheduler.acquire()
    assert route == routes[1]
    await scheduler.release(index)
