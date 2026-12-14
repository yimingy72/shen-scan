"""048/049/050 integration: real isolated PostgreSQL, fixture-only HTTP/DNS."""
import asyncio
import base64
from pathlib import Path
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

from cryptography.fernet import Fernet
import httpx
import pytest

from app import hunter, main, subdomains, worker
from app.hunter_proxy_pool import HunterProxyPoolBlocked, HunterProxyPoolService
from app.proxy_pool import ProxyPoolError, ProxyPoolTransport, proxy_region, require_proxy_urls
from app.subdomain_engine.catalog import get_spec
from app.subdomain_engine.dns import ResolvedHost
from app.subdomain_engine.pipeline import CollectionWarnings, StreamingPipeline, dynamic_http_concurrency
from app.subdomain_engine.registry import get_collector
from app.subdomain_engine.transport import CollectorContext, proxy_routes
from app.subdomain_sources import SubdomainSourceService
from test_proxy_sources_postgres import pg_repo
from test_subdomain_engine import PipelineRepo


def general_node(**changes):
    return dict(url="socks4://general.invalid:1080", scheme="socks4", source="public_list",
                approved=True, status="active", region="overseas", stage1_ok=True, tls_ok=True,
                capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False}, **changes)


@pytest.mark.parametrize("row, expected", [
    ({"region": "unknown", "region_hint": "cn"}, "cn"),
    ({"region": "overseas", "region_hint": "cn"}, "overseas"),
    ({"region_hint": "overseas"}, "overseas"),
    ({"region": "invalid", "region_hint": "unknown"}, "unknown"),
    ({}, "unknown"),
])
def test_region_and_hint_use_known_value_without_guessing(row, expected):
    assert proxy_region(row) == expected


def test_general_pool_feeds_subdomains_but_never_icp_or_domestic_hunter():
    config = {"proxy_pool_nodes": [general_node()]}
    assert proxy_routes(config, "pool") == proxy_routes(config, "overseas_pool") == [general_node()["url"]]
    assert not proxy_routes(config, "cn_pool")
    with pytest.raises(ProxyPoolError):
        require_proxy_urls(config)
    config["proxy_pool_nodes"][0].update(region="cn")
    assert not proxy_routes(config, "cn_pool")
    # Even an accidentally assigned ICP capability cannot admit SOCKS4 there.
    config["proxy_pool_nodes"][0]["capabilities"]["icp_ok"] = True
    assert not proxy_routes(config, "cn_pool")
    config["proxy_pool_nodes"][0].update(approved=False)
    assert not proxy_routes(config, "pool")


@pytest.mark.asyncio
async def test_all_migrations_run_in_order_and_are_idempotent(pg_repo):
    files = sorted(p.name for p in pg_repo.migration_dir.glob("*.sql"))
    assert [int(name[:3]) for name in files] == list(range(1, len(files) + 1))
    applied = await pg_repo.pool.fetch("SELECT filename FROM schema_migrations ORDER BY filename")
    assert [r["filename"] for r in applied] == files
    await pg_repo.migrate()
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM schema_migrations") == len(list((Path(__file__).parents[1] / "migrations").glob("*.sql")))
    assert await pg_repo.pool.fetchval("SELECT column_default FROM information_schema.columns "
                                      "WHERE table_schema=current_schema() AND table_name='manual_proxy_nodes' "
                                      "AND column_name='region_hint'") == "'unknown'::text"
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_sources") == 2


async def add_node(repo, host, *, status="active", approved=True, region="overseas", global_ok=True, icp_ok=False):
    return await repo.pool.fetchval(
        """INSERT INTO proxy_pool_nodes(url,scheme,source,status,approved,region,capabilities,stage1_ok,tls_ok)
           VALUES($1,'socks5','maximilianfeix',$2,$3,$4,$5::jsonb,true,true) RETURNING id""",
        f"socks5://{host}:1080", status, approved, region,
        {"global_ok": global_ok, "icp_ok": icp_ok, "tyc_ok": False})


@pytest.mark.asyncio
async def test_api_routes_share_encrypted_hunter_truth_and_never_echo_secrets(pg_repo, monkeypatch):
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(main, "repo", pg_repo)
    await add_node(pg_repo, "general.invalid")
    key1, key2 = "fixture-hunter-one-private-tail", "fixture-hunter-two-private-tail"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        patched = await client.patch("/api/v1/settings/subdomain-sources/hunter", json={
            "enabled": True, "credentials": {"api_key": key1}})
        assert patched.status_code == 200
        assert await pg_repo.get_hunter_api_key() == key1
        assert (await HunterProxyPoolService(pg_repo).settings())["hunter_key"] == key1
        stored = await pg_repo.get_subdomain_source_settings("hunter")
        assert key1.encode() not in bytes(stored["credentials_ciphertext"])
        assert await pg_repo.pool.fetchval("SELECT hunter_key FROM subdomain_api_settings WHERE id=1") == ""
        for path in ("/api/v1/overview", "/api/v1/proxy-pool/settings", "/api/v1/proxy-sources",
                     "/api/v1/settings/subdomain-sources"):
            response = await client.get(path)
            assert response.status_code == 200, response.text
            assert all(secret not in response.text for secret in (key1, key2, "private-tail", "ciphertext"))
        # General-only pool allows a subdomain task, never an ICP task.
        created = await client.post("/api/v1/subdomain-runs", json={"domains": ["example.test"],
            "source_selection": {"mode": "custom", "source_ids": ["crtsh"]}})
        assert created.status_code == 201, created.text
        progress = await client.get(f"/api/v1/subdomain-runs/{created.json()['id']}/progress")
        sources = await client.get(f"/api/v1/subdomain-runs/{created.json()['id']}/sources")
        assert progress.status_code == sources.status_code == 200
        blocked = await client.post("/api/v1/collection-runs", json={"keyword": "fixture"})
        assert blocked.status_code == 400
        # Pool settings and source PATCH both read/write the same encrypted row.
        saved = await client.put("/api/v1/proxy-pool/settings", json={"hunter_key": key2})
        assert saved.status_code == 200, saved.text
        assert (await SubdomainSourceService(pg_repo).load("hunter"))[2]["api_key"] == key2
        assert key2 not in saved.text and "private-tail" not in saved.text
        deleted = await client.delete("/api/v1/settings/subdomain-sources/hunter/credentials")
        assert deleted.status_code == 200
        assert not (await client.get("/api/v1/proxy-pool/settings")).json()["has_hunter_key"]
        await client.patch("/api/v1/settings/subdomain-sources/hunter", json={"credentials": {"api_key": key1}})
        assert (await client.put("/api/v1/proxy-pool/settings", json={"hunter_key": ""})).status_code == 200
        assert not (await client.get("/api/v1/settings/subdomain-sources")).json()["items"][0].get("credentials")
        assert await pg_repo.get_hunter_api_key() == ""
        invalid = await client.patch("/api/v1/settings/subdomain-sources/hunter", json={"credentials": key1})
        assert invalid.status_code == 422 and key1 not in invalid.text
        monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_KEY", "invalid-key")
        invalid = await client.patch("/api/v1/settings/subdomain-sources/hunter", json={"credentials": {"api_key": key1}})
        assert invalid.status_code == 503 and key1 not in invalid.text


@pytest.mark.asyncio
async def test_overview_counts_public_general_pool_and_all_health_states(pg_repo, monkeypatch):
    pool = pg_repo.pool
    manual = await pool.fetchval("INSERT INTO manual_proxy_nodes(host,port,status,region_hint) "
                                "VALUES('manual.invalid',8080,'ok','cn') RETURNING id")
    await add_node(pg_repo, "global.invalid")
    cooling = await add_node(pg_repo, "cooling.invalid")
    await pool.execute("INSERT INTO icp_egress_budgets(budget_key,cooldown_until) VALUES($1,now()+interval '60 seconds')",
                       "proxy:" + str(cooling))
    await add_node(pg_repo, "cn.invalid", region="cn", global_ok=False, icp_ok=True)
    await add_node(pg_repo, "probing.invalid", status="probing", approved=False)
    await add_node(pg_repo, "dead.invalid", status="dead")
    await add_node(pg_repo, "unapproved.invalid", approved=False)
    disabled = await add_node(pg_repo, "disabled.invalid")
    await pool.execute("UPDATE proxy_pool_nodes SET disabled_at=now() WHERE id=$1", disabled)
    monkeypatch.setattr(main, "repo", pg_repo)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        response = await client.get("/api/v1/overview")
    assert response.status_code == 200
    data = response.json()["proxies"]
    assert {key: data[key] for key in ("total", "routable", "ready", "cooling", "probing", "dead", "disabled", "cn_ready", "global_ready")} == dict(
        total=8, routable=4, ready=3, cooling=1, probing=1, dead=1, disabled=1, cn_ready=2, global_ready=2)
    routes = proxy_routes(await pg_repo.get_runtime_config(), "pool")
    assert not any(host in route for host in ("cooling.invalid", "unapproved.invalid", "disabled.invalid") for route in routes)
    assert proxy_routes(await pg_repo.get_runtime_config(), "cn_pool") == ["http://manual.invalid:8080", "socks5://cn.invalid:1080"]


@pytest.mark.asyncio
async def test_hunter_collectors_and_pool_share_key_slot_and_urlsafe_query(pg_repo, monkeypatch):
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_KEY", Fernet.generate_key().decode())
    key, scopes, sent = "fixture-unified-key", [], []
    await SubdomainSourceService(pg_repo).patch("hunter", {"credentials": {"api_key": key}})
    async def slot(scope, interval):
        scopes.append(scope)
        assert interval >= 8
        return 0
    monkeypatch.setattr(pg_repo, "reserve_hunter_slot", slot)
    def respond(request):
        sent.append(request)
        if request.url.path.endswith("userInfo"):
            return httpx.Response(200, json={"code": 200, "data": {"rest_free_point": 100}})
        return httpx.Response(200, json={"code": 200, "data": {"total": 1, "arr": [{"domain": "api.example.test"}]}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        ctx = CollectorContext(get_spec("hunter"), client, {"api_key": key}, pg_repo)
        batches = [batch async for batch in get_collector("hunter").collect(ctx, "example.test")]
        service = HunterProxyPoolService(pg_repo)
        @asynccontextmanager
        async def pool_client():
            yield client
        monkeypatch.setattr(service, "_hunter_client", pool_client)
        await service.balance()
    assert batches[0].names == ("api.example.test",)
    assert scopes == [hunter.hunter_key_scope(key)] * 3
    request = next(req for req in sent if req.url.path.endswith("/search"))
    assert base64.urlsafe_b64decode(request.url.params["search"]).decode() == 'domain="example.test"'
    assert "start_time" not in request.url.params and "end_time" not in request.url.params
    assert request.url.params["is_web"] == "3"


@pytest.mark.asyncio
async def test_domestic_hunter_rejects_unknown_and_global_only_even_if_cn():
    class Repo:
        async def get_runtime_config(self):
            return {"manual_proxies": [{"enabled": True, "status": "ok", "host": "unknown.invalid", "port": 8080,
                                        "region": "unknown", "region_hint": "unknown"}],
                    "proxy_pool_nodes": [{**general_node(), "region": "cn"}]}
    with pytest.raises(HunterProxyPoolBlocked):
        async with HunterProxyPoolService(Repo())._hunter_client():
            pytest.fail("must reject before HTTP")


@pytest.mark.parametrize("size, expected", [(0, 1), (1, 4), (5, 20), (10, 40), (40, 160), (100, 160)])
def test_dynamic_worker_capacity_is_derived_from_distinct_tunnels(size, expected):
    routes = [f"http://exit{i}.invalid:8080" for i in range(size)]
    assert dynamic_http_concurrency(routes + routes) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [1, 10, 40])
async def test_streaming_pipeline_uses_scaled_workers_and_drains_all_hosts(size, monkeypatch):
    expected, active, peak = dynamic_http_concurrency(range(size)), 0, 0
    filled, release = asyncio.Event(), asyncio.Event()
    repo = PipelineRepo()
    async def resolve(host):
        return ResolvedHost(host, ["93.184.216.34"])
    async def wildcard(*args):
        return None
    async def probe(client, resolved, root):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        if active == expected:
            filled.set()
        try:
            await release.wait()
            return subdomains.HttpProbe(f"https://{resolved.hostname}/", 200, "OK")
        finally:
            active -= 1
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    pipeline = StreamingPipeline(repo, uuid4(), "example.test", {"brute_force": False}, uuid4(),
                                 resolver=SimpleNamespace(wildcard_reason=wildcard), active_routes=range(size))
    async def source():
        await pipeline.emit([f"h{i}.example.test" for i in range(300)], "crtsh")
    task = asyncio.create_task(pipeline.run([source]))
    try:
        await asyncio.wait_for(filled.wait(), 3)
    finally:
        release.set()
        await asyncio.wait_for(task, 5)
    assert peak == expected
    assert len(repo.rows) == 300 and all(row["http_status"] == 200 for row in repo.rows.values())


@pytest.mark.asyncio
async def test_entry_connection_limit_spans_clients_and_body_lifetime(monkeypatch):
    from app import proxy_pool
    active, peak = 0, 0
    filled, release = asyncio.Event(), asyncio.Event()
    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            await release.wait()
            yield b"ok"
        async def aclose(self):
            nonlocal active
            active -= 1
    async def respond(request):
        nonlocal active, peak
        active += 1
        peak = max(active, peak)
        if active == 8:
            filled.set()
        return httpx.Response(200, stream=Body())
    monkeypatch.setattr(proxy_pool, "proxy_http_transport", lambda *args, **kwargs: httpx.MockTransport(respond))
    async with (httpx.AsyncClient(transport=ProxyPoolTransport(["http://shared.invalid:8080"])) as first,
                httpx.AsyncClient(transport=ProxyPoolTransport(["http://shared.invalid:8080"])) as second):
        tasks = [asyncio.create_task((first if i % 2 else second).get("https://fixture.invalid/")) for i in range(20)]
        try:
            await asyncio.wait_for(filled.wait(), 2)
            await asyncio.sleep(0)
            assert active == peak == 8
        finally:
            release.set()
            await asyncio.gather(*tasks)
    assert active == 0 and peak == 8


@pytest.mark.asyncio
async def test_host_429_is_not_retried_through_another_exit_or_scheme():
    sent = []
    def respond(request):
        sent.append(request)
        return httpx.Response(429, headers={"Retry-After": "120"})
    resolved = ResolvedHost("throttled.example.test", ["93.184.216.34"])
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        assert (await subdomains.probe_http(client, resolved, "example.test")).status == 429
        task = asyncio.create_task(subdomains.probe_http(client, resolved, "example.test"))
        try:
            await asyncio.sleep(0.02)
            assert len(sent) == 1 and not task.done()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_prebuffered_responses_also_return_entry_permits(monkeypatch):
    from app import proxy_pool
    monkeypatch.setattr(proxy_pool, "proxy_http_transport", lambda *args, **kwargs:
                        httpx.MockTransport(lambda req: httpx.Response(200, content=b"already-read")))
    async with httpx.AsyncClient(transport=ProxyPoolTransport(["http://prebuffered.invalid:8080"])) as client:
        for _ in range(20):
            assert (await asyncio.wait_for(client.get("https://fixture.invalid/"), 1)).content == b"already-read"


@pytest.mark.asyncio
@pytest.mark.parametrize("typed, persisted", [(True, False), (False, True)])
async def test_worker_keeps_both_typed_and_persistent_incompleteness(monkeypatch, typed, persisted):
    statuses = []
    class Repo:
        async def subdomain_result_count(self, run):
            return 10
        async def subdomain_run_incomplete(self, run):
            return persisted
        async def finish_subdomain_run(self, run, status, *args, **kwargs):
            statuses.append(status)
    async def collect(*args, **kwargs):
        notes = CollectionWarnings()
        notes.incomplete = typed
        return notes
    monkeypatch.setattr(worker, "collect_subdomains", collect)
    await worker._handle_subdomain_run(Repo(), {"id": uuid4(), "lease_id": uuid4(), "domains": [], "options": {}}, worker.LeaseRegistry())
    assert statuses == ["partial"]
