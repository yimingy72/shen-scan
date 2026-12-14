"""Runtime routes: real async sockets and isolated PG, never upstream traffic."""
import asyncio
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from aiohttp import web
import httpx
import pytest

from app.concurrency import drain_queue
from app.providers import tianyancha as tyc
from app.providers.pagination import IncompletePagination, ProviderError, all_pages
from app.providers.registry import build_providers
from app.proxy_sources.prober import verify_tianyancha
from proxy_helpers import proxy_config
from test_proxy_sources_postgres import pg_repo


@pytest.fixture(autouse=True)
def budgets():
    tyc.configure_investment_budget(None)
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()
    yield
    tyc.configure_investment_budget(None)
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()


@asynccontextmanager
async def endpoint(graph=None, root=None):
    seen = []
    entered, release = asyncio.Event(), asyncio.Event()

    async def respond(request):
        body = await request.json()
        seen.append((request.method, request.raw_path, body))
        if urlsplit(request.raw_path).path == tyc.SEARCH_URL:
            companies = [{"id": root, "name": root}] if root else []
            return web.json_response({"state": "ok", "data": {"companyList": companies}})
        if body["gid"] == "hold":
            entered.set()
            await release.wait()
        children = (graph or {}).get(body["gid"], [])
        page = int(body["pageNum"])
        return web.json_response({"state": "ok", "data": {
            "result": children[(page-1)*100:page*100], "total": len(children)}})

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", respond)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield f"http://127.0.0.1:{runner.addresses[0][1]}", seen, entered, release
    finally:
        release.set()
        await runner.cleanup()


async def register(repo, route, *, verified):
    parts = urlsplit(route)
    row = await repo.create_manual_proxy(scheme="http", host=parts.hostname, port=parts.port,
                                         username="", password="", enabled=True)
    await repo.record_manual_proxy_probe(row["id"], success=True, latency_ms=1,
                                         error="", disable_after_failures=5)
    row = await repo.get_manual_proxy(row["id"])
    if verified:
        assert await verify_tianyancha(route)
        await repo.set_manual_proxy_tyc_result(row["id"], True, row["updated_at"])
    return row


@pytest.mark.asyncio
async def test_real_verified_recovery_wakes_budget_wait_without_reset(pg_repo, monkeypatch):
    monkeypatch.setattr(tyc.settings, "tianyancha_base_url", "http://business.invalid")
    async with endpoint() as (a, seen_a, _, _), endpoint() as (b, seen_b, _, _):
        await register(pg_repo, a, verified=True)
        row_b = await register(pg_repo, b, verified=False)
        reads = 0

        async def load():
            nonlocal reads
            reads += 1
            return await pg_repo.get_proxy_runtime_config()

        source = build_providers(["tianyancha"], await pg_repo.get_runtime_config(), load)[0]
        tyc.configure_investment_budget(pg_repo.pool)
        try:
            await source.investments("before")
            for _ in range(49):
                await tyc.reserve_investment_slot(a, wait=False)
            waiting = asyncio.create_task(source.investments("after"))
            await asyncio.sleep(.05)
            assert not waiting.done() and not seen_b
            assert await verify_tianyancha(b)
            await pg_repo.set_manual_proxy_tyc_result(row_b["id"], True, row_b["updated_at"])
            saved = await pg_repo.get_manual_proxy(row_b["id"])
            assert saved["updated_at"] == row_b["updated_at"]
            assert saved["tyc_checked_at"] is not None
            assert await asyncio.wait_for(waiting, 3) == ([], 0)
            assert source._proxy_routes == [a, b]
            assert reads == 2
            assert [x[2]["gid"] for x in seen_b if "gid" in x[2]] == ["after"]
            assert await pg_repo.pool.fetchval("SELECT used FROM provider_rate_windows WHERE scope=$1",
                                               tyc.investment_scope(a)) == 50
            assert await pg_repo.pool.fetchval("SELECT used FROM provider_rate_windows WHERE scope=$1",
                                               tyc.investment_scope(b)) == 1
            # Concurrent refresh callers share the same snapshot read.
            await asyncio.gather(*(source.refresh_routes() for _ in range(20)))
            assert reads == 2
        finally:
            await source.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("revoke", ["disable", "delete", "capability"])
async def test_revoke_drains_inflight_and_rejects_new_work(pg_repo, monkeypatch, revoke):
    monkeypatch.setattr(tyc.settings, "tianyancha_base_url", "http://business.invalid")
    async with endpoint() as (route, seen, entered, release):
        row = await register(pg_repo, route, verified=True)
        source = build_providers(["tianyancha"], await pg_repo.get_runtime_config(),
                                 pg_repo.get_proxy_runtime_config)[0]
        running = asyncio.create_task(source.investments("hold"))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            client = source._clients[route]
            if revoke == "disable":
                await pg_repo.pool.execute("UPDATE manual_proxy_nodes SET enabled=false,tyc_ok=false,updated_at=clock_timestamp() WHERE id=$1", row["id"])
                # An old capability completion cannot overwrite a new revision.
                await pg_repo.set_manual_proxy_tyc_result(row["id"], True, row["updated_at"])
                assert not (await pg_repo.get_manual_proxy(row["id"]))["tyc_ok"]
            elif revoke == "delete":
                await pg_repo.pool.execute("DELETE FROM manual_proxy_nodes WHERE id=$1", row["id"])
            else:
                await pg_repo.set_manual_proxy_tyc_result(row["id"], False, row["updated_at"])
            await asyncio.sleep(1.01)
            with pytest.raises(ProviderError, match="可用代理"):
                await source.investments("forbidden")
            assert not client.is_closed
            assert client in source._retired_clients
            release.set()
            assert await running == ([], 0)
            assert client.is_closed
            assert not any(x[2].get("gid") == "forbidden" for x in seen)
        finally:
            running.cancel()
            await asyncio.gather(running, return_exceptions=True)
            await source.close()


@pytest.mark.asyncio
async def test_refresh_never_grants_missing_pool_proof_or_resets_cooldown():
    config = proxy_config(1)
    async def load():
        return config
    source = build_providers(["tianyancha"], config, load)[0]
    route = source.current_proxy
    tyc.cool_down_investment_quota(route, 100)
    config["proxy_pool_nodes"] = [{"url": "http://unverified.test:80", "source": "manual", "status": "active"}]
    await source.refresh_routes()
    assert source._proxy_routes == [route]
    assert tyc.investment_cooldown_remaining(route) > 99
    await source.close()


@pytest.mark.asyncio
async def test_cancel_inflight_retired_client_and_budget_wait():
    config = proxy_config(1)
    async def load():
        return config
    source = build_providers(["tianyancha"], config, load)[0]
    entered = asyncio.Event()
    async def respond(request):
        entered.set()
        await asyncio.Event().wait()
    source._transport_factory = lambda _: httpx.MockTransport(respond)
    running = asyncio.create_task(source.investments("hold"))
    await entered.wait()
    client = source.client
    await source.close()
    assert not client.is_closed
    running.cancel()
    await asyncio.gather(running, return_exceptions=True)
    assert client.is_closed and not source._client_users
    assert sum(map(len, tyc._invest_sent.values())) == 1

    waiting_source = build_providers(["tianyancha"], config, load)[0]
    for _ in range(49):
        await tyc.reserve_investment_slot(waiting_source.current_proxy, wait=False)
    waiter = asyncio.create_task(waiting_source.investments("budget wait"))
    await asyncio.sleep(.02)
    assert not waiter.done() and not waiting_source._clients
    waiter.cancel()
    await asyncio.gather(waiter, return_exceptions=True)
    await waiting_source.close()
    assert sum(map(len, tyc._invest_sent.values())) == 50


@pytest.mark.asyncio
async def test_refresh_failure_and_cancel_cannot_authorize_stale_snapshot():
    config = proxy_config(1)
    entered = asyncio.Event()
    mode = ["cancel"]
    async def load():
        if mode[0] == "cancel":
            entered.set()
            await asyncio.Event().wait()
        raise RuntimeError("database unavailable")
    source = build_providers(["tianyancha"], config, load)[0]
    first = asyncio.create_task(source.refresh_routes())
    await entered.wait()
    first.cancel()
    await asyncio.gather(first, return_exceptions=True)
    mode[0] = "error"
    with pytest.raises(ProviderError, match="刷新"):
        await source.investments("must not send")
    with pytest.raises(ProviderError, match="刷新"):
        await source.refresh_routes()
    assert not source._clients
    await source.close()


@pytest.mark.asyncio
async def test_saved_graph_same_results_through_real_http_and_pg(pg_repo, monkeypatch):
    import json
    from pathlib import Path
    from collections import defaultdict
    from app import collector

    data = json.loads((Path(__file__).parent / "fixtures/runtime_routes_graph.json").read_text())
    graph = defaultdict(list)
    for parent, child, percent in data["edges"]:
        graph[parent].append({"id": child, "name": child, "percent": percent})
    monkeypatch.setattr(tyc.settings, "tianyancha_base_url", "http://business.invalid")
    # Scale only the PG budget window for this completeness regression;
    # the separate recovery test above keeps the production 50/min window.
    monkeypatch.setattr(tyc, "INVEST_WINDOW_SECONDS", .2)
    tyc.configure_investment_budget(pg_repo.pool)
    async with endpoint(graph, data["root"]) as (a, seen_a, _, _), endpoint(graph, data["root"]) as (b, seen_b, _, _):
        await register(pg_repo, a, verified=True)
        row_b = await register(pg_repo, b, verified=False)
        results = []
        for dynamic in (False, True):
            source = build_providers(["tianyancha"], await pg_repo.get_runtime_config(),
                                     pg_repo.get_proxy_runtime_config if dynamic else None)[0]
            run_id = await pg_repo.create_run({"keyword": data["root"], "depth": 3,
                "holding_percent": 51, "include_branches": False,
                "fields": ["invest"], "providers": ["tianyancha"]})
            seen_a.clear()
            seen_b.clear()
            running = asyncio.create_task(collector._collect_one(pg_repo, source,
                collector.RunSpec(run_id, data["root"], 3, 51, ["invest"])))
            try:
                if dynamic:
                    while not any("gid" in item[2] for item in seen_a):
                        await asyncio.sleep(.01)
                    assert await verify_tianyancha(b)
                    await pg_repo.set_manual_proxy_tyc_result(row_b["id"], True, row_b["updated_at"])
                assert await asyncio.wait_for(running, 30) == []
                edges = await pg_repo.pool.fetch("""SELECT p.name AS parent,c.name AS child,r.holding_percent
                    FROM relationships r JOIN entities p ON p.id=r.parent_entity_id
                    JOIN entities c ON c.id=r.child_entity_id WHERE r.run_id=$1""", run_id)
                results.append(sorted((r["parent"], r["child"], float(r["holding_percent"])) for r in edges))
                assert results[-1] == sorted(tuple(edge) for edge in data["edges"])
                calls = [item[2] for item in [*seen_a, *seen_b] if "gid" in item[2]]
                assert len(calls) == 591
                assert len({name for edge in results[-1] for name in edge[:2]}) == 1290
                if dynamic:
                    assert any("gid" in item[2] for item in seen_b)
            finally:
                running.cancel()
                await asyncio.gather(running, return_exceptions=True)
                await source.close()
        assert results[0] == results[1]


@pytest.mark.asyncio
async def test_dynamic_frontier_capacity_and_cancel():
    queue = asyncio.Queue()
    for i in range(8):
        queue.put_nowait(i)
    capacity, active = [1], set()
    async def process(i):
        active.add(i)
        try:
            await asyncio.Event().wait()
        finally:
            active.remove(i)
    task = asyncio.create_task(drain_queue(queue, process, lambda: capacity[0]))
    await asyncio.sleep(.02)
    assert len(active) == 1
    capacity[0] = 4
    await asyncio.sleep(1.02)
    assert len(active) == 4
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert not active


@pytest.mark.asyncio
async def test_dynamic_pages_preserve_completeness_and_failure():
    from types import SimpleNamespace
    width, active, peak = [1], 0, 0
    async def fetch(page):
        nonlocal active, peak
        active += 1
        peak = max(active, peak)
        try:
            await asyncio.sleep(.01)
            if page == 2:
                width[0] = 5
            return [SimpleNamespace(external_id=str(page))], 12
        finally:
            active -= 1
    rows = await all_pages(fetch, label="local", page_size=1, concurrency=lambda: width[0])
    assert [r.external_id for r in rows] == list(map(str, range(1, 13)))
    assert peak == 5
    async def failed(page):
        if page == 4:
            raise ProviderError("page failed")
        return await fetch(page)
    with pytest.raises(IncompletePagination, match="page failed") as caught:
        await all_pages(failed, label="local", page_size=1, concurrency=lambda: width[0])
    assert len(caught.value.rows) == 11
