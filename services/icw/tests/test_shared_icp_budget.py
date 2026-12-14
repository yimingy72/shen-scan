"""Real PostgreSQL and spawned-process checks; only an explicit *_test database is used."""
import asyncio
import multiprocessing
import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

from app.icp_budget import IcpBudgetError, IcpSharedRateLimited, SharedIcpLimiter, icp_http_request

TEST_PROXY_SCOPE = "proxy:00000000-0000-0000-0000-000000000001"


@pytest_asyncio.fixture
async def database():
    url = os.getenv("WORKBENCH_TEST_DATABASE_URL", "")
    if not url:
        pytest.skip("set WORKBENCH_TEST_DATABASE_URL to an isolated *_test database")
    assert urlsplit(url).path.endswith("_test"), "refusing to modify a non-test database"
    schema = f"egress_test_{uuid4().hex}"
    admin = await asyncpg.connect(url)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(url, min_size=1, max_size=8, server_settings={"search_path": schema})
    migration = (Path(__file__).parents[1] / "migrations/034_shared_icp_egress.sql").read_text()
    await pool.execute(migration[migration.index("CREATE TABLE icp_egress_budgets"):])
    await pool.execute((Path(__file__).parents[1] / "migrations/035_proxy_entry_budgets.sql").read_text())
    await pool.execute((Path(__file__).parents[1] / "migrations/036_icp_proxy_recovery.sql").read_text())
    await pool.execute((Path(__file__).parents[1] / "migrations/037_icp_smooth_starts.sql").read_text())
    await pool.execute((Path(__file__).parents[1] / "migrations/038_icp_http_budget.sql").read_text())
    await pool.execute((Path(__file__).parents[1] / "migrations/039_icp_sustained_pacing.sql").read_text())
    await pool.execute((Path(__file__).parents[1] / "migrations/040_icp_restore_window_rhythm.sql").read_text())
    await pool.execute((Path(__file__).parents[1] / "migrations/052_dynamic_icp_global_capacity.sql").read_text())
    try:
        yield pool, url, schema
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{schema}" CASCADE')
        await admin.close()


async def release(pool, ip, token):
    await pool.execute(
        "UPDATE icp_egress_budgets SET lease_id=NULL, lease_until='-infinity' WHERE budget_key=$1 AND lease_id=$2",
        f"ip:{ip}", token,
    )


def process_request(url, schema, label, results):
    async def run():
        pool = await asyncpg.create_pool(url, min_size=1, max_size=2, server_settings={"search_path": schema})
        limiter = SharedIcpLimiter(pool)
        async def operation():
            async with icp_http_request('POST', 'https://query.test/'):
                ident = await pool.fetchval(
                    "INSERT INTO requests(label, started) VALUES($1, clock_timestamp()) RETURNING id", label,
                )
                await asyncio.sleep(0.03)
                await pool.execute("UPDATE requests SET finished=clock_timestamp() WHERE id=$1", ident)
        try:
            await limiter.run(TEST_PROXY_SCOPE, operation)
            results.put("ok")
        except Exception as exc:
            results.put(type(exc).__name__)
        finally:
            await pool.close()
    asyncio.run(run())


@pytest.mark.asyncio
async def test_different_processes_and_tasks_share_same_entry_budget_without_exit_probes(database):
    pool, url, schema = database
    await pool.execute("CREATE TABLE requests(id SERIAL, label TEXT, started TIMESTAMPTZ, finished TIMESTAMPTZ)")
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    processes = [context.Process(target=process_request, args=(url, schema, name, results))
                 for name in ["api", "worker-1", "worker-2"]]
    try:
        for process in processes:
            process.start()
        await asyncio.gather(*(asyncio.to_thread(process.join, 15) for process in processes))
        assert all(process.exitcode == 0 for process in processes)
        assert [results.get(timeout=2) for _ in processes] == ["ok"] * 3
        rows = await pool.fetch("SELECT * FROM requests ORDER BY started")
        assert len(rows) == 3
        for previous, current in zip(rows, rows[1:]):
            assert current["started"] >= previous["finished"]
            assert (current["started"] - previous["started"]).total_seconds() >= 0.39
        assert await pool.fetchval("SELECT cardinality(request_times) FROM icp_egress_budgets WHERE budget_key=$1", TEST_PROXY_SCOPE) == 3
        assert await pool.fetchval("SELECT cardinality(http_request_times) FROM icp_egress_budgets WHERE budget_key=$1", TEST_PROXY_SCOPE) == 3
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(2)
        results.close()


@pytest.mark.asyncio
async def test_new_limiter_instance_cannot_reset_persisted_window(database):
    pool, url, schema = database
    await pool.execute("""INSERT INTO icp_egress_budgets (budget_key, request_times)
        VALUES ('ip:8.8.8.8', ARRAY[
          clock_timestamp()-interval '7 seconds', clock_timestamp()-interval '6.6 seconds',
          clock_timestamp()-interval '6.2 seconds', clock_timestamp()-interval '5.8 seconds',
          clock_timestamp()-interval '5.4 seconds'])""")
    other = await asyncpg.connect(url, server_settings={"search_path": schema})
    try:
        row = await other.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2)", "8.8.8.8", uuid4())
        assert not row["granted"] and 0.5 < row["wait_seconds"] <= 1
        assert await pool.fetchval("SELECT cardinality(request_times) FROM icp_egress_budgets WHERE budget_key='ip:8.8.8.8'") == 5
    finally:
        await other.close()


@pytest.mark.asyncio
async def test_upgrade_requires_egress_detection_without_losing_proxy_credentials(database):
    pool, _, _ = database
    migrations = Path(__file__).parents[1] / "migrations"
    await pool.execute((migrations / "022_manual_proxy_nodes.sql").read_text())
    await pool.execute("""INSERT INTO manual_proxy_nodes(scheme,host,port,username,password,status)
        VALUES ('http','proxy.test',8080,'user','test-only-password','ready')""")
    upgrade = (migrations / "034_shared_icp_egress.sql").read_text()
    await pool.execute(upgrade[:upgrade.index("CREATE TABLE icp_egress_budgets")])
    row = await pool.fetchrow("SELECT * FROM manual_proxy_nodes")
    assert row["status"] == "configured" and row["egress_ip"] is None
    assert row["password"] == "test-only-password" and row["enabled"]


@pytest.mark.asyncio
async def test_429_cooldown_is_shared_across_different_ips_and_pools(database):
    pool, url, schema = database
    await SharedIcpLimiter(pool).cooldown(None, 60)
    other = await asyncpg.create_pool(url, min_size=1, max_size=2, server_settings={"search_path": schema})
    async def forbidden():
        pytest.fail("global 429 must prevent the upstream operation")
    try:
        with pytest.raises(IcpSharedRateLimited) as error:
            await SharedIcpLimiter(other).run("1.1.1.1", forbidden)
        assert 55 < error.value.delay <= 60
    finally:
        await other.close()


@pytest.mark.asyncio
async def test_waf_cools_only_matching_egress_and_keeps_request_history(database):
    pool, _, _ = database
    token = uuid4()
    assert (await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2)", "8.8.8.8", token))["granted"]
    await release(pool, "8.8.8.8", token)
    await SharedIcpLimiter(pool).cooldown("8.8.8.8", 8)
    row = await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2)", "8.8.8.8", uuid4())
    assert not row["granted"] and row["wait_seconds"] > 7
    row = await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2)", "1.1.1.1", uuid4())
    assert row["granted"]
    assert await pool.fetchval("SELECT cardinality(request_times) FROM icp_egress_budgets WHERE budget_key='ip:8.8.8.8'") == 1


@pytest.mark.asyncio
async def test_expired_owner_cannot_release_new_lease_or_clear_budget(database):
    pool, _, _ = database
    old, current = uuid4(), uuid4()
    row = await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2,0.03,0,8,5)", "8.8.8.8", old)
    assert row["granted"]
    await asyncio.sleep(0.04)
    assert (await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2,120,0,8,5)", "8.8.8.8", current))["granted"]
    await release(pool, "8.8.8.8", old)
    row = await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2,120,0,8,5)", "8.8.8.8", uuid4())
    assert not row["granted"]
    assert await pool.fetchval("SELECT cardinality(request_times) FROM icp_egress_budgets WHERE budget_key='ip:8.8.8.8'") == 2


@pytest.mark.asyncio
async def test_shared_global_concurrency_cannot_exceed_forty(database):
    pool, _, _ = database
    await pool.execute("""INSERT INTO icp_egress_budgets (budget_key, lease_id, lease_until)
        SELECT 'ip:198.18.0.'||n, gen_random_uuid(), clock_timestamp()+interval '30 seconds'
        FROM generate_series(1,40) n""")
    row = await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2)", "8.8.8.8", uuid4())
    assert not row["granted"]
    await pool.execute("UPDATE icp_egress_budgets SET lease_id=NULL WHERE budget_key='ip:198.18.0.1'")
    assert (await pool.fetchrow("SELECT * FROM claim_icp_egress($1::inet,$2)", "8.8.8.8", uuid4()))["granted"]


@pytest.mark.asyncio
async def test_cancellation_releases_inflight_lease_without_refunding_requests(database):
    pool, _, _ = database
    started = asyncio.Event()
    async def operation():
        async with icp_http_request('GET', 'https://query.test/'):
            started.set()
            await asyncio.Event().wait()
    task = asyncio.create_task(SharedIcpLimiter(pool).run("8.8.8.8", operation))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    row = await pool.fetchrow("SELECT lease_id, cardinality(request_times) AS used,cardinality(http_request_times) AS http_used FROM icp_egress_budgets WHERE budget_key='ip:8.8.8.8'")
    assert row["lease_id"] is None and row["used"] == row['http_used'] == 1


@pytest.mark.asyncio
async def test_database_failure_never_falls_back_to_a_local_budget():
    class BrokenPool:
        async def fetchrow(self, *args):
            raise IcpBudgetError("database unavailable")
    async def forbidden():
        pytest.fail("no upstream query is allowed without the database budget")
    with pytest.raises(IcpBudgetError):
        await SharedIcpLimiter(BrokenPool()).run("8.8.8.8", forbidden)


@pytest.mark.asyncio
async def test_lost_heartbeat_cancels_upstream_operation(monkeypatch):
    import app.icp_budget as budget
    original_sleep = asyncio.sleep
    stopped = asyncio.Event()
    async def short_heartbeat(seconds):
        await original_sleep(0.001 if seconds == 20 else seconds)
    class Pool:
        async def fetchrow(self, *args):
            return {"granted": True, "globally_limited": False, "wait_seconds": 0}
        async def fetchval(self, *args):
            return False
        async def execute(self, *args):
            pass
    async def operation():
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()
    monkeypatch.setattr(budget.asyncio, "sleep", short_heartbeat)
    with pytest.raises(IcpBudgetError, match="租约已失效"):
        await SharedIcpLimiter(Pool()).run("8.8.8.8", operation)
    assert stopped.is_set()


@pytest.mark.asyncio
async def test_client_disconnect_keeps_shared_lease_until_ymicp_request_finishes(database, monkeypatch):
    import importlib.util
    import logging
    import sys
    from types import SimpleNamespace
    from aiohttp import ClientSession, web
    from app import icp_budget

    pool, _, _ = database
    limiter = SharedIcpLimiter(pool)
    release_first = asyncio.Event()
    first_started = asyncio.Event()
    calls = []
    async def query(name, *args, **kwargs):
        calls.append(name)
        if name == "first":
            first_started.set()
            await release_first.wait()
        return {"code": 200, "params": {"list": [], "total": 0}}
    async def execute(request, proxy, session_key, operation):
        return await limiter.run("8.8.8.8", operation)
    async def noop(*args):
        pass
    monkeypatch.setitem(sys.modules, "icp_budget", icp_budget)
    monkeypatch.setitem(sys.modules, "ymicp_icp_budget", SimpleNamespace(
        close_budget=noop, start_budget=noop, execute_with_budget=execute))
    monkeypatch.setitem(sys.modules, "load_config", SimpleNamespace(config=SimpleNamespace(
        captcha=SimpleNamespace(retry_times=1),
        risk_avoidance=SimpleNamespace(allow_type=["web"], prohibit_suffix=[]))))
    monkeypatch.setitem(sys.modules, "middlewares", SimpleNamespace(jsondump=lambda fn: fn, wj=web.json_response))
    monkeypatch.setitem(sys.modules, "mlog", SimpleNamespace(logger=logging.getLogger("ymicp-test")))
    path = Path(__file__).parents[2] / "ymicp/query_routes_patched.py"
    spec = importlib.util.spec_from_file_location("ymicp_routes_disconnect_test", path)
    routes = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(routes)
    monkeypatch.setattr(routes, "QUERY_HARD_TIMEOUT_SECONDS", 3)
    app = web.Application()
    app["appth"] = {"web": query}
    app["bappth"] = {}
    app.add_routes(routes.routes)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    base = f"http://127.0.0.1:{port}/query/web?sessionKey=lane&search="
    headers = {"X-Workbench-Proxy-Url": "http://proxy.test:8080",
               "X-Workbench-Proxy-Token": routes.PROXY_CONTROL_TOKEN}
    try:
        async with ClientSession(headers=headers) as client:
            first = asyncio.create_task(client.get(base + "first"))
            await asyncio.wait_for(first_started.wait(), 2)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert await pool.fetchval("SELECT lease_id IS NOT NULL FROM icp_egress_budgets WHERE budget_key='ip:8.8.8.8'")
            second = asyncio.create_task(client.get(base + "second"))
            await asyncio.sleep(0.1)
            assert calls == ["first"]
            release_first.set()
            response = await asyncio.wait_for(second, 2)
            assert (await response.json())["code"] == 200
            response.release()
            assert calls == ["first", "second"]
    finally:
        release_first.set()
        pending = list(routes._INFLIGHT_QUERIES.values())
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        await runner.cleanup()


@pytest.mark.asyncio
async def test_different_proxy_entries_run_concurrently_with_shared_global_cap(database):
    pool, _, _ = database
    both_entered = asyncio.Event()
    entered = set()
    async def run(scope):
        async def operation():
            entered.add(scope)
            if len(entered) == 2:
                both_entered.set()
            await asyncio.wait_for(both_entered.wait(), 1)
        await SharedIcpLimiter(pool).run(scope, operation)
    scopes = [f'proxy:{uuid4()}', f'proxy:{uuid4()}']
    await asyncio.wait_for(asyncio.gather(*(run(scope) for scope in scopes)), 2)
    assert entered == set(scopes)
    assert await pool.fetchval('SELECT count(*) FROM icp_egress_budgets WHERE lease_id IS NOT NULL') == 0


@pytest.mark.asyncio
async def test_proxy_specific_cooldown_does_not_block_other_entries_but_429_does(database):
    pool, _, _ = database
    limiter = SharedIcpLimiter(pool)
    first, second = f'proxy:{uuid4()}', f'proxy:{uuid4()}'
    await limiter.cooldown(first, 8)
    denied = await pool.fetchrow('SELECT * FROM claim_icp_budget($1,$2)', first, uuid4())
    assert not denied['granted'] and denied['wait_seconds'] > 7
    ran = []
    async def operation():
        ran.append(second)
    await limiter.run(second, operation)
    assert ran == [second]
    await limiter.cooldown(None, 60)
    with pytest.raises(IcpSharedRateLimited):
        await limiter.run(second, operation)
    assert ran == [second]


@pytest.mark.asyncio
async def test_entry_cooling_returns_immediately_without_claiming_or_consuming_a_page(database):
    from app.icp_budget import IcpProxyCooling
    pool, _, _ = database
    scope = f'proxy:{uuid4()}'
    limiter = SharedIcpLimiter(pool)
    await limiter.cooldown(scope, 8)
    async def forbidden():
        pytest.fail('cooling route must not issue an upstream request')
    with pytest.raises(IcpProxyCooling) as error:
        await asyncio.wait_for(limiter.run(scope, forbidden), 0.5)
    assert error.value.delay > 7
    row = await pool.fetchrow('SELECT cardinality(request_times) AS used,lease_id FROM icp_egress_budgets WHERE budget_key=$1',scope)
    assert row['used'] == 0 and row['lease_id'] is None


@pytest.mark.asyncio
async def test_waf_recovery_paces_page_starts_without_resetting_window(database):
    pool, _, _ = database
    scope = f'proxy:{uuid4()}'
    await pool.execute("""INSERT INTO icp_egress_budgets(budget_key,pace_seconds,last_started_at,request_times)
        VALUES($1,1.6,clock_timestamp()-interval '1 second',ARRAY[clock_timestamp()-interval '0.8 second'])""",scope)
    row = await pool.fetchrow('SELECT * FROM claim_icp_budget($1,$2)',scope,uuid4())
    assert not row['granted'] and 0.4 < row['wait_seconds'] < 0.7
    assert await pool.fetchval('SELECT cardinality(request_times) FROM icp_egress_budgets WHERE budget_key=$1',scope) == 1


@pytest.mark.asyncio
async def test_bulk_import_preserves_existing_credentials_and_bulk_delete_keeps_budget(database):
    from app.repository import Repository
    from app.proxy_pool import parse_proxy_url
    pool, _, _ = database
    migrations = Path(__file__).parents[1] / 'migrations'
    await pool.execute((migrations/'022_manual_proxy_nodes.sql').read_text())
    await pool.execute((migrations/'033_manual_proxy_pool.sql').read_text().split('-- Retain')[0])
    await pool.execute((migrations/'046_proxy_health_semantics.sql').read_text())
    repo = Repository(pool,migrations)
    first = parse_proxy_url('http://user:test-only-secret@proxy.test:8080')
    second = parse_proxy_url('socks5://other.test:1080')
    assert await repo.import_manual_proxies([first,first,second],True) == 2
    row = await pool.fetchrow("UPDATE manual_proxy_nodes SET status='ok' WHERE host='proxy.test' RETURNING *")
    assert await repo.import_manual_proxies([{**first,'password':'replacement'}],False) == 0
    unchanged = await repo.get_manual_proxy(row['id'])
    # Migration 046 normalized ready -> ok. Duplicate imports must preserve
    # the current healthy status as well as credentials and user intent.
    assert unchanged['password'] == 'test-only-secret' and unchanged['enabled'] and unchanged['status'] == 'ok'
    scope = f"proxy:{row['id']}"
    await pool.execute('INSERT INTO icp_egress_budgets(budget_key) VALUES($1)',scope)
    assert await repo.delete_manual_proxies([row['id'],row['id'],uuid4()]) == 1
    assert await pool.fetchval('SELECT count(*) FROM manual_proxy_nodes') == 1
    assert await pool.fetchval('SELECT count(*) FROM icp_egress_budgets WHERE budget_key=$1',scope) == 1


@pytest.mark.asyncio
async def test_migration_repairs_legacy_429_disabled_rows_and_keeps_user_disables(database):
    from app.proxy_pool import require_proxy_urls

    pool, _, _ = database
    migrations = Path(__file__).parents[1] / 'migrations'
    await pool.execute((migrations/'022_manual_proxy_nodes.sql').read_text())
    await pool.execute((migrations/'033_manual_proxy_pool.sql').read_text().split('-- Retain')[0])
    bug_text = '备案查询受限，入口已隔离；按 8 秒递增冷却后可验证'
    await pool.execute(
        """INSERT INTO manual_proxy_nodes(scheme,host,port,username,password,enabled,status,failure_count,last_error)
           VALUES ('http','bug.test',8080,'','',false,'error',1,$1),
                  ('http','manual.test',8081,'','',false,'configured',0,'')""",
        bug_text,
    )
    await pool.execute((migrations/'046_proxy_health_semantics.sql').read_text())
    rows = {row['host']: row for row in await pool.fetch("SELECT * FROM manual_proxy_nodes")}
    # The 429 signature is repaired: enabled restored, health stays error and
    # therefore still routable.
    assert rows['bug.test']['enabled'] and rows['bug.test']['status'] == 'error'
    # A user-disabled row without that signature stays disabled.
    assert not rows['manual.test']['enabled']
    urls = require_proxy_urls({'manual_proxies': [dict(row) for row in rows.values()]})
    assert urls == ['http://bug.test:8080']


@pytest.mark.asyncio
async def test_proxy_health_degrades_to_dead_only_after_threshold_and_revives(database):
    from app.repository import Repository
    pool, _, _ = database
    migrations = Path(__file__).parents[1] / 'migrations'
    await pool.execute((migrations/'022_manual_proxy_nodes.sql').read_text())
    await pool.execute((migrations/'033_manual_proxy_pool.sql').read_text().split('-- Retain')[0])
    await pool.execute((migrations/'046_proxy_health_semantics.sql').read_text())
    # Minimal health fixture also includes the additive 048 success evidence.
    await pool.execute('ALTER TABLE manual_proxy_nodes ADD COLUMN last_ok_at TIMESTAMPTZ')
    repo = Repository(pool, migrations)
    await repo.create_manual_proxy(
        scheme='http', host='proxy.test', port=8080, username='', password='', enabled=True,
    )
    row = await pool.fetchrow("SELECT * FROM manual_proxy_nodes")
    assert row['status'] == 'configured' and row['enabled'] and row['failure_count'] == 0
    for attempt in range(1, 5):
        row = await repo.record_manual_proxy_probe(
            row['id'], success=False, error=f'timeout {attempt}', disable_after_failures=5,
        )
        assert row['status'] == 'error' and row['failure_count'] == attempt
        assert row['enabled'], 'a probe must never clear the user enabled flag'
    row = await repo.record_manual_proxy_probe(
        row['id'], success=False, error='timeout 5', disable_after_failures=5,
    )
    assert row['status'] == 'dead' and row['failure_count'] == 5 and row['enabled']
    row = await repo.record_manual_proxy_probe(
        row['id'], success=True, latency_ms=12, error='', disable_after_failures=5,
    )
    assert row['status'] == 'ok' and row['failure_count'] == 0 and row['enabled']
    # Rate limits and cooling notes are not failures; the pre-probe status is
    # restored instead of being left at ``testing``.
    row = await repo.set_manual_proxy_result(
        row['id'], status='testing', latency_ms=None, error='',
    )
    row = await repo.set_manual_proxy_result(
        row['id'], status='ok', latency_ms=12, error='HTTP 429 冷却中',
    )
    assert row['status'] == 'ok' and row['failure_count'] == 0 and row['enabled']
    # The informational update can only move status, never enabled/counters.
    row = await repo.set_manual_proxy_result(row['id'], status='testing')
    assert row['status'] == 'testing' and row['failure_count'] == 0 and row['enabled']


@pytest.mark.asyncio
async def test_authentication_and_query_http_requests_share_one_page_budget(database, caplog):
    import logging
    pool, _, _ = database
    limiter = SharedIcpLimiter(pool)
    starts = []
    async def operation():
        for path in ('/auth', '/captcha', '/query'):
            async with icp_http_request('POST', f'https://query.test{path}?token=test-only-secret'):
                starts.append(asyncio.get_running_loop().time())
                await asyncio.sleep(0.01)
    with caplog.at_level(logging.INFO):
        await limiter.run(TEST_PROXY_SCOPE, operation)
    assert len(starts) == 3 and all(b-a >= 0.39 for a, b in zip(starts, starts[1:]))
    row = await pool.fetchrow('SELECT * FROM icp_egress_budgets WHERE budget_key=$1', TEST_PROXY_SCOPE)
    assert len(row['request_times']) == 1 and len(row['http_request_times']) == 3
    assert row['lease_id'] is None
    assert 'test-only-secret' not in caplog.text


@pytest.mark.asyncio
async def test_http_window_survives_another_connection_and_requires_current_lease(database):
    pool, url, schema = database
    lease = uuid4()
    await pool.execute("""INSERT INTO icp_egress_budgets(budget_key,lease_id,lease_until,http_request_times)
        VALUES($1,$2,clock_timestamp()+interval '60 seconds',ARRAY[
          clock_timestamp()-interval '7 seconds',clock_timestamp()-interval '5.4 seconds',
          clock_timestamp()-interval '3.8 seconds',clock_timestamp()-interval '2.2 seconds',
          clock_timestamp()-interval '0.6 second'])""", TEST_PROXY_SCOPE, lease)
    other = await asyncpg.connect(url, server_settings={'search_path': schema})
    try:
        row = await other.fetchrow('SELECT * FROM claim_icp_http_budget($1,$2)', TEST_PROXY_SCOPE, lease)
        assert not row['granted'] and 0.5 < row['wait_seconds'] <= 1.1
        with pytest.raises(asyncpg.RaiseError, match='live page lease'):
            await other.fetchrow('SELECT * FROM claim_icp_http_budget($1,$2)', TEST_PROXY_SCOPE, uuid4())
        assert await pool.fetchval('SELECT cardinality(http_request_times) FROM icp_egress_budgets WHERE budget_key=$1', TEST_PROXY_SCOPE) == 5
    finally:
        await other.close()


@pytest.mark.asyncio
async def test_shared_cooldown_stops_next_authentication_http_request(database):
    pool, _, _ = database
    limiter = SharedIcpLimiter(pool)
    async def operation():
        async with icp_http_request('POST', 'https://query.test/auth'):
            pass
        await limiter.cooldown(None, 60)
        async with icp_http_request('POST', 'https://query.test/query'):
            pytest.fail('global cooldown must also stop later HTTP steps inside a page')
    with pytest.raises(IcpSharedRateLimited):
        await limiter.run(TEST_PROXY_SCOPE, operation)
    row = await pool.fetchrow('SELECT * FROM icp_egress_budgets WHERE budget_key=$1', TEST_PROXY_SCOPE)
    assert len(row['http_request_times']) == 1 and row['lease_id'] is None


@pytest.mark.asyncio
async def test_http_without_parent_lease_cannot_send_a_request():
    with pytest.raises(IcpBudgetError, match='页面租约'):
        async with icp_http_request('GET', 'https://query.test/'):
            pytest.fail('an unbudgeted HTTP call must fail closed')


@pytest.mark.asyncio
@pytest.mark.parametrize('pace,granted', [(0, True), (1.6, False)])
async def test_healthy_http_route_has_no_uniform_wait_but_entry_backoff_remains(database, pace, granted):
    pool, _, _ = database
    lease = uuid4()
    await pool.execute("""INSERT INTO icp_egress_budgets
        (budget_key,lease_id,lease_until,pace_seconds,http_request_times,http_last_finished_at)
        VALUES($1,$2,clock_timestamp()+interval '60 seconds',$3,
               ARRAY[clock_timestamp()-interval '0.6 second'],clock_timestamp()-interval '0.6 second')""",
        TEST_PROXY_SCOPE, lease, pace)
    row = await pool.fetchrow('SELECT * FROM claim_icp_http_budget($1,$2)', TEST_PROXY_SCOPE, lease)
    assert row['granted'] is granted
    if not granted:
        assert 0.8 < row['wait_seconds'] <= 1.1
    assert await pool.fetchval('SELECT cardinality(http_request_times) FROM icp_egress_budgets WHERE budget_key=$1', TEST_PROXY_SCOPE) == (2 if granted else 1)


@pytest.mark.asyncio
async def test_restoring_window_rhythm_preserves_used_budget_and_quarantine(database):
    pool, _, _ = database
    await pool.execute("""INSERT INTO icp_egress_budgets
        (budget_key,pace_seconds,request_times,http_request_times,cooldown_until,lease_id,lease_until)
        VALUES($1,3,ARRAY[clock_timestamp()],ARRAY[clock_timestamp()],
               clock_timestamp()+interval '30 minutes',$2,clock_timestamp()+interval '120 seconds')""",
        TEST_PROXY_SCOPE, uuid4())
    before = dict(await pool.fetchrow('SELECT * FROM icp_egress_budgets WHERE budget_key=$1', TEST_PROXY_SCOPE))
    await pool.execute((Path(__file__).parents[1] / 'migrations/040_icp_restore_window_rhythm.sql').read_text())
    after = dict(await pool.fetchrow('SELECT * FROM icp_egress_budgets WHERE budget_key=$1', TEST_PROXY_SCOPE))
    assert after == {**before, 'pace_seconds': 0}
