"""Local source/UDS + isolated PostgreSQL; never send public probes or Hunter searches."""
import asyncio
import re
import ssl
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from app import main, routes_proxy_sources
from app.hunter import encode_hunter_query, hunter_key_scope
from app.hunter_proxy_pool import (
    HunterProxyPoolBlocked, HunterProxyPoolRateLimited, HunterProxyPoolService)
from app.proxy_sources import prober, service
from app.proxy_sources.base import Candidate, ListSource
from app.proxy_sources.catalog import ProxySourceRegistry
from app.settings import settings
from test_proxy_inventory import admin_client
from test_proxy_sources_postgres import pg_repo


def test_source_management_launcher_does_not_require_inventory(monkeypatch, tmp_path):
    from app import proxy_inventory_admin as admin
    import uvicorn
    monkeypatch.setattr(settings, "proxy_inventory_admin_socket", str(tmp_path / "private" / "admin.sock"))
    monkeypatch.setattr(admin, "load_inventory", lambda: pytest.fail("source management read inventory"))
    served = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: served.append(kwargs))
    admin.main(require_inventory=False)
    assert len(served) == 1 and served[0]["proxy_headers"] is False


@pytest.mark.asyncio
async def test_refresh_trigger_requires_real_uds_and_refuses_client_targets(monkeypatch, tmp_path):
    monkeypatch.setattr(routes_proxy_sources, "current_repo", lambda: pytest.fail("rejected request reached DB"))
    path = "/api/v1/proxy-sources/refresh-configured"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://127.0.0.1") as client:
        assert (await client.post(path, headers={"X-Inventory-Admin": "true"})).status_code == 403
    async with admin_client(tmp_path) as (client, _):
        assert (await client.post(path, json={"url": "http://127.0.0.1"})).status_code == 422
        assert (await client.post(path + "?source=hunter")).status_code == 422
        assert (await client.post(path, headers={"Origin": "http://evil.test"})).status_code == 403


@pytest.mark.asyncio
async def test_304_refresh_recovers_expired_failure_without_reprobing_healthy(pg_repo, monkeypatch, tmp_path):
    repo = pg_repo
    await repo.pool.execute("UPDATE proxy_sources SET enabled=(id='maximilianfeix')")
    requests, probed = [], []
    async def list_handler(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        requests.append(request)
        body = b"http://1.1.1.1:8080\nsocks5://8.8.8.8:1080\nhttp://1.1.1.1:8080\n"
        if b'If-None-Match: "v1"' in request:
            writer.write(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n")
        else:
            writer.write(b'HTTP/1.1 200 OK\r\nETag: "v1"\r\nConnection: close\r\nContent-Length: ' + str(len(body)).encode() + b"\r\n\r\n" + body)
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(list_handler, "127.0.0.1", 0)
    registry = ProxySourceRegistry()
    registry.register(ListSource("maximilianfeix", "local fixture", ((f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/list", "mixed"),)))
    original = service.ProxySourceService
    monkeypatch.setattr(routes_proxy_sources, "ProxySourceService", lambda r: original(r, registry))
    monkeypatch.setattr(routes_proxy_sources, "current_repo", lambda: repo)
    async def runtime():
        return {"manual_proxies": [{"host": "127.0.0.1", "port": 8080, "scheme": "http", "status": "ok", "enabled": True}]}
    monkeypatch.setattr(repo, "get_runtime_config", runtime)
    # Test-only list transport and probe outcomes; real tunnel/TLS below.
    monkeypatch.setattr(service, "ProxyPoolTransport", lambda _: httpx.AsyncHTTPTransport())
    async def probe(candidates, *, on_result, **kwargs):
        for candidate in candidates:
            probed.append(candidate.url)
            ok = candidate.scheme == "http" or len(requests) >= 3
            result = prober.ProbeResult(candidate, stage1_ok=True, tls_ok=ok, global_ok=ok,
                region="overseas", capabilities={"global_ok": ok, "icp_ok": False, "tyc_ok": False})
            await on_result(result)
    monkeypatch.setattr(service, "probe_candidates", probe)
    try:
        async with admin_client(tmp_path) as (client, socket_path):
            results = []
            for attempt in range(3):
                if attempt:
                    await repo.pool.execute("UPDATE proxy_sources SET last_run_at=now()-interval '301 seconds'")
                if attempt == 2:
                    await repo.pool.execute("UPDATE proxy_dead_tombstones SET cooldown_until=now()-interval '1 second'")
                response = await client.post("/api/v1/proxy-sources/refresh-configured")
                assert response.status_code == 202
                run_id = UUID(response.json()["run_id"])
                # Duplicate submission reuses the queued run, without refetch.
                assert (await client.post("/api/v1/proxy-sources/refresh-configured")).json()["run_id"] == str(run_id)
                if attempt == 0:
                    from app.proxy_sources_cli import main as cli
                    command = asyncio.create_task(asyncio.to_thread(cli, ["--socket", str(socket_path), "--timeout", "10"]))
                    await asyncio.sleep(.1)
                assert await original(repo, registry).execute_one()
                if attempt == 0:
                    assert await command == 0
                results.append((await client.get(f"/api/v1/proxy-source-runs/{run_id}")).json())
        assert [r["added"] for r in results] == [1, 0, 1]
        assert results[1]["duplicate"] == 1 and results[1]["cooldown_skipped"] == 1
        assert results[2]["per_source"]["maximilianfeix"]["not_modified"]
        assert len(probed) == 3 and len(requests) == 3
        assert await repo.pool.fetchval("SELECT count(*) FROM proxy_pool_nodes") == 2
        assert await repo.pool.fetchval("SELECT count(*) FROM proxy_pool_nodes WHERE status!='active' OR NOT approved") == 0
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_migration_preserves_optout_custom_rows_and_existing_shards(pg_repo):
    repo = pg_repo
    migration = (Path(__file__).parents[1] / "migrations/055_hunter_default_shards.sql").read_text()
    old_syntax = re.search("WHERE syntax='([^']+)'", migration)[1]
    await repo.pool.execute("DELETE FROM hunter_proxy_queries")
    for enabled in (False, True):
        await repo.pool.execute("DELETE FROM hunter_proxy_queries")
        await repo.create_hunter_proxy_query(syntax=old_syntax, label="HTTP CONNECT 精准 常用口", page_size=20, pages=1, enabled=enabled)
        await repo.create_hunter_proxy_query(syntax='protocol=="socks5"', label="custom", page_size=10, pages=1, enabled=False)
        await repo.pool.execute(migration)
        rows = await repo.list_hunter_proxy_queries()
        shards = [r for r in rows if r["label"].startswith("HTTP")]
        assert len(shards) == 3 and all(r["enabled"] == enabled and r["page_size"] == 20 for r in shards)
        ports = [set(re.findall(r'ip.port=="(\d+)"', r["syntax"])) for r in shards]
        assert sum(map(len, ports)) == len(set.union(*ports)) == 7
        for row in rows:
            encode_hunter_query(row["syntax"])
        await repo.pool.execute("UPDATE hunter_proxy_queries SET enabled=false WHERE id=$1", shards[0]["id"])
        await repo.pool.execute(migration)
        assert await repo.pool.fetchval("SELECT count(*) FROM hunter_proxy_queries") == 4
        assert not await repo.pool.fetchval("SELECT enabled FROM hunter_proxy_queries WHERE id=$1", shards[0]["id"])
    await repo.pool.execute("DELETE FROM hunter_proxy_queries")
    custom = await repo.create_hunter_proxy_query(syntax=old_syntax, label="user edited label", page_size=10, pages=1, enabled=True)
    await repo.pool.execute(migration)
    assert dict((await repo.list_hunter_proxy_queries())[0]) == dict(custom)


@pytest.mark.asyncio
async def test_shared_low_budget_atomic_and_schedule_change_keeps_disable(pg_repo, monkeypatch):
    repo = pg_repo
    scope = hunter_key_scope("fixture-key")
    await repo.hunter_budget_observe(scope, 500)
    days = await asyncio.gather(*(repo.reserve_hunter_budget(scope, 10, daily_limit=20) for _ in range(4)))
    assert sum(day is not None for day in days) == 2
    await repo.hunter_budget_observe(scope, 500)
    assert await repo.reserve_hunter_budget(scope, 10, daily_limit=20) is None
    await repo.pool.execute("UPDATE proxy_sources SET enabled=false,last_run_at=now()-interval '1 hour',next_due_at=now()+interval '23 hours' WHERE id='maximilianfeix'")
    row = await repo.patch_proxy_source("maximilianfeix", None, 1800)
    assert not row["enabled"] and row["next_due_at"] <= await repo.pool.fetchval("SELECT clock_timestamp()")
    monkeypatch.setattr(settings, "hunter_source_daily_max_points", 0)
    async def configured():
        return {"hunter_key": "fixture-key"}
    monkeypatch.setattr(repo, "get_proxy_pool_settings", configured)
    batch = await HunterProxyPoolService(repo).fetch_enabled_queries(source_refresh=True)
    assert batch["skipped_reasons"] == ["automatic_budget_disabled"]


@pytest.mark.asyncio
async def test_hunter_source_shared_pipeline_budget_invalid_syntax_and_no_repeat(pg_repo, monkeypatch):
    from app import hunter_proxy_pool as hpp
    repo = pg_repo
    await repo.pool.execute("DELETE FROM hunter_proxy_queries")
    await repo.pool.execute("UPDATE proxy_sources SET enabled=(id='hunter')")
    invalid = '||'.join(['ip.port=="8080"'] * 7)
    await repo.create_hunter_proxy_query(syntax=invalid, label="invalid fixture", page_size=10, pages=1, enabled=True)
    for port in (8080, 8081, 8082):
        await repo.create_hunter_proxy_query(syntax=f'ip.port=="{port}"', label=str(port), page_size=10, pages=1, enabled=True)
    monkeypatch.setattr(settings, "hunter_source_daily_max_points", 20)
    async def configured():
        return {"hunter_key": "fixture-key"}
    monkeypatch.setattr(repo, "get_proxy_pool_settings", configured)
    await repo.hunter_budget_observe(hunter_key_scope("fixture-key"), 100)
    @asynccontextmanager
    async def client(self):
        yield object()
    searches, probes = [], []
    async def search(*args, **kwargs):
        searches.append(kwargs["syntax"])
        assert kwargs["page_size"] == 10 and kwargs["page"] == 1
        return {"total": 1, "consumed_points": 10, "arr": [{"ip": "1.1.1.1", "port": 8080, "protocol": "http"}]}
    async def probe(candidates, *, on_result, **kwargs):
        for c in candidates:
            probes.append(c.url)
            await on_result(prober.ProbeResult(c, stage1_ok=True, tls_ok=True, global_ok=True,
                region="overseas", capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False}))
    monkeypatch.setattr(hpp.HunterProxyPoolService, "_hunter_client", client)
    monkeypatch.setattr(hpp, "hunter_search", search)
    monkeypatch.setattr(service, "probe_candidates", probe)
    async def slot(*args):
        pass  # Slot SQL/concurrency is covered separately; no test sleeps/network.
    monkeypatch.setattr(hpp, "acquire_hunter_slot", slot)
    svc = service.ProxySourceService(repo)
    run = await svc.enqueue(["hunter"])
    await svc.execute_one()
    saved = await repo.get_proxy_source_run(run["run_id"])
    assert saved["status"] == "partial"
    assert saved["stats"]["reserved_points"] == saved["stats"]["confirmed_points"] == 20
    assert saved["stats"]["added"] == 1 and saved["stats"]["unknown_charge_requests"] == 0
    assert len(searches) == 2 and len(probes) == 1
    assert saved["per_source"]["hunter"]["protocols"]["http"]["verified"] == 1
    before = next(dict(row) for row in await repo.list_proxy_sources()
                  if row["id"] == "hunter")["next_due_at"]
    run = await svc.enqueue(["hunter"])
    await svc.execute_one()
    saved = await repo.get_proxy_source_run(run["run_id"])
    assert len(searches) == 2 and saved["stats"]["reserved_points"] == 0
    assert "source_cooldown" in saved["per_source"]["hunter"]["skipped_reasons"]
    after = next(dict(row) for row in await repo.list_proxy_sources()
                 if row["id"] == "hunter")["next_due_at"]
    # The 300 s anti-hot-loop guard must not pull a successful daily schedule forward.
    assert abs((after-before).total_seconds()) < 1
    due = await hpp.HunterProxyPoolService(repo).fetch_enabled_queries(source_refresh=True)
    assert due["skipped_reasons"] == ["query_not_due"] * 4 and len(searches) == 2


async def _hunter_retry_fixture(repo, monkeypatch):
    await repo.pool.execute("DELETE FROM hunter_proxy_queries")
    await repo.pool.execute("UPDATE proxy_sources SET enabled=(id='hunter')")
    await repo.pool.execute(
        """INSERT INTO hunter_proxy_queries(syntax,label,page_size,pages,enabled)
           VALUES('domain=\"retry.fixture.test\"','retry fixture',10,1,true)""")
    monkeypatch.setattr(settings, "hunter_source_daily_max_points", 500)
    async def configured():
        return {"hunter_key": "fixture-key"}
    monkeypatch.setattr(repo, "get_proxy_pool_settings", configured)


async def _hunter_source(repo):
    return next(dict(row) for row in await repo.list_proxy_sources() if row["id"] == "hunter")


async def _ok_fetch(self, query, **kwargs):
    return {"records": 0, "nodes": 0, "pending_nodes": [], "all_nodes": [],
            "candidates": [], "added": 0, "duplicate": 0, "cooldown_skipped": 0,
            "probe_stats": {}, "protocols": {}, "failure_reasons": {},
            "rejected_endpoints": [], "limited": False, "error": ""}


@pytest.mark.asyncio
async def test_hunter_blocked_uses_short_backoff_and_cooldown_advances(pg_repo, monkeypatch):
    repo = pg_repo
    await _hunter_retry_fixture(repo, monkeypatch)
    calls = []
    async def blocked(self, query, **kwargs):
        calls.append("blocked")
        raise HunterProxyPoolBlocked(
            "Hunter 请求需要走国内出口代理：没有检测成功且标注 cn 的国内代理")
    monkeypatch.setattr(HunterProxyPoolService, "fetch_query", blocked)
    svc = service.ProxySourceService(repo)

    first = await svc.enqueue(["hunter"])
    await svc.execute_one()
    source = await _hunter_source(repo)
    saved = await repo.get_proxy_source_run(first["run_id"])
    assert calls == ["blocked"]
    assert source["stats"]["retry_reason"] == "blocked"
    assert source["stats"]["retry_seconds"] == 300
    assert source["stats"]["blocked_streak"] == 1
    assert "国内出口代理" in source["last_error"]
    now = datetime.now(timezone.utc)
    assert 290 <= (source["next_due_at"]-now).total_seconds() <= 310
    assert saved["per_source"]["hunter"]["status"] == "blocked"

    # A refresh inside the window must not call fetch; it advances the stored
    # countdown and keeps the specific error visible at source level.
    second = await svc.enqueue(["hunter"])
    await svc.execute_one()
    source = await _hunter_source(repo)
    saved = await repo.get_proxy_source_run(second["run_id"])
    assert calls == ["blocked"]
    assert saved["per_source"]["hunter"]["skipped_reasons"] == ["source_cooldown"]
    assert 0 < source["stats"]["retry_seconds"] <= 300
    assert "国内出口代理" in source["last_error"]
    assert source["next_due_at"] <= now + timedelta(seconds=300)

    # After the short window, the next scheduler tick must fetch again rather
    # than inherit a day-long retry from the original block. A second block
    # doubles the short window (300 -> 600) without touching the daily refresh.
    await repo.pool.execute(
        "UPDATE proxy_sources SET last_run_at=now()-interval '301 seconds', "
        "next_due_at=now()-interval '1 second', "
        "stats=jsonb_set(stats, '{retry_at}', to_jsonb((now()-interval '1 second')::text), true) "
        "WHERE id='hunter'")
    await svc.tick()
    source = await _hunter_source(repo)
    assert calls == ["blocked", "blocked"]
    assert source["stats"]["retry_seconds"] == 600
    assert source["stats"]["blocked_streak"] == 2
    assert 590 <= (source["next_due_at"]-datetime.now(timezone.utc)).total_seconds() <= 610

    await repo.pool.execute(
        "UPDATE proxy_sources SET last_run_at=now()-interval '601 seconds', "
        "next_due_at=now()-interval '1 second', "
        "stats=jsonb_set(stats, '{retry_at}', to_jsonb((now()-interval '1 second')::text), true) "
        "WHERE id='hunter'")
    async def ok(self, query, **kwargs):
        calls.append("ok")
        return await _ok_fetch(self, query, **kwargs)
    monkeypatch.setattr(HunterProxyPoolService, "fetch_query", ok)
    await svc.tick()
    source = await _hunter_source(repo)
    assert calls == ["blocked", "blocked", "ok"]
    assert source["stats"]["retry_seconds"] == 0
    assert source["stats"]["retry_reason"] == ""
    assert source["stats"]["blocked_streak"] == 0
    assert source["last_error"] == ""
    assert (source["next_due_at"]-datetime.now(timezone.utc)).total_seconds() >= 86000


@pytest.mark.asyncio
async def test_hunter_429_keeps_retry_after_not_short_backoff(pg_repo, monkeypatch):
    repo = pg_repo
    await _hunter_retry_fixture(repo, monkeypatch)
    calls = []
    async def limited(self, query, **kwargs):
        calls.append("rate")
        raise HunterProxyPoolRateLimited(
            "Hunter 接口限流（429）；请保持 8 秒以上请求间隔", retry_after=1200)
    monkeypatch.setattr(HunterProxyPoolService, "fetch_query", limited)
    svc = service.ProxySourceService(repo)

    first = await svc.enqueue(["hunter"])
    await svc.execute_one()
    source = await _hunter_source(repo)
    saved = await repo.get_proxy_source_run(first["run_id"])
    assert calls == ["rate"]
    assert source["stats"]["retry_reason"] == "rate_limited"
    assert source["stats"]["retry_seconds"] == 1200
    assert "429" in source["last_error"]
    now = datetime.now(timezone.utc)
    assert 1190 <= (source["next_due_at"]-now).total_seconds() <= 1210
    assert saved["per_source"]["hunter"]["status"] == "blocked"

    # Even after the generic 300 s guard, a 1200 s Retry-After still blocks.
    await repo.pool.execute(
        "UPDATE proxy_sources SET last_run_at=now()-interval '301 seconds', "
        "next_due_at=now()-interval '1 second' WHERE id='hunter'")
    second = await svc.enqueue(["hunter"])
    await svc.execute_one()
    source = await _hunter_source(repo)
    saved = await repo.get_proxy_source_run(second["run_id"])
    assert calls == ["rate"]
    assert saved["per_source"]["hunter"]["skipped_reasons"] == ["source_cooldown"]
    assert 800 < source["stats"]["retry_seconds"] <= 1200

    # A second skip must keep the absolute retry_at. Recomputing the gap from
    # the already-decremented countdown would silently shorten Retry-After.
    await repo.pool.execute(
        "UPDATE proxy_sources SET last_run_at=now()-interval '600 seconds' WHERE id='hunter'")
    third = await svc.enqueue(["hunter"])
    await svc.execute_one()
    source = await _hunter_source(repo)
    saved = await repo.get_proxy_source_run(third["run_id"])
    assert calls == ["rate"]
    assert saved["per_source"]["hunter"]["skipped_reasons"] == ["source_cooldown"]
    assert (source["next_due_at"]-datetime.now(timezone.utc)).total_seconds() >= 500
    assert 500 < source["stats"]["retry_seconds"] <= 1200

    await repo.pool.execute(
        "UPDATE proxy_sources SET last_run_at=now()-interval '1201 seconds', "
        "next_due_at=now()-interval '1 second', "
        "stats=jsonb_set(stats, '{retry_at}', to_jsonb((now()-interval '1 second')::text), true) "
        "WHERE id='hunter'")
    async def ok(self, query, **kwargs):
        calls.append("ok")
        return await _ok_fetch(self, query, **kwargs)
    monkeypatch.setattr(HunterProxyPoolService, "fetch_query", ok)
    await svc.tick()
    source = await _hunter_source(repo)
    assert calls == ["rate", "ok"]
    assert source["stats"]["retry_seconds"] == 0
    assert source["stats"]["retry_reason"] == ""
    assert source["last_error"] == ""
    assert (source["next_due_at"]-datetime.now(timezone.utc)).total_seconds() >= 86000


@pytest.mark.asyncio
@pytest.mark.parametrize("scheme", ["http", "socks5"])
async def test_real_local_tunnel_and_strict_tls(monkeypatch, tmp_path, scheme):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    async def target(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        body = b"ip=1.1.1.1\nloc=US\n" if b"/trace " in request else b"Example Domain"
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(target, "127.0.0.1", 0, ssl=tls)
    port = server.sockets[0].getsockname()[1]
    async def tunnel(reader, writer):
        upstream = None
        try:
            if scheme == "http":
                request = await reader.readuntil(b"\r\n\r\n")
                assert request.startswith(b"CONNECT ")
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                version, count = await reader.readexactly(2)
                assert version == 5
                await reader.readexactly(count)
                writer.write(b"\x05\x00")
                await writer.drain()
                header = await reader.readexactly(4)
                size = 4 if header[3] == 1 else 16 if header[3] == 4 else (await reader.readexactly(1))[0]
                await reader.readexactly(size + 2)
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb")
            await writer.drain()
            remote, upstream = await asyncio.open_connection("127.0.0.1", port)
            async def copy(src, dst):
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
                dst.close()
            await asyncio.gather(copy(reader, upstream), copy(remote, writer))
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            if upstream:
                upstream.close()
    proxy = await asyncio.start_server(tunnel, "127.0.0.1", 0)
    route = f"{scheme}://127.0.0.1:{proxy.sockets[0].getsockname()[1]}"
    candidate = Candidate(scheme, "127.0.0.1", proxy.sockets[0].getsockname()[1], route)
    monkeypatch.setattr(prober, "S1_TARGET", ("127.0.0.1", port))
    monkeypatch.setattr(prober, "GENERIC_TARGETS", (f"https://localhost:{port}/trace", f"https://localhost:{port}/example"))
    from app import proxy_pool
    trusted = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(proxy_pool, "proxy_tls_context", lambda: trusted)
    try:
        await prober.protocol_handshake(candidate)
        result = await prober.verified_https(candidate)
        assert result.stage1_ok and result.tls_ok and result.global_ok
        monkeypatch.setattr(prober, "GENERIC_TARGETS", (f"https://127.0.0.1:{port}/trace",) * 2)
        wrong_host = await prober.verified_https(candidate)
        assert not wrong_host.tls_ok and not wrong_host.global_ok
        assert wrong_host.error.startswith("https_target_1:connect_or_tls:")
    finally:
        proxy.close()
        server.close()
        await proxy.wait_closed()
        await server.wait_closed()
