"""Runtime ICP capacity refresh and transient activation retry.

These tests drive the real public collection entry point and the real scheduler
dispatch boundary.  Only the adapter HTTP call and the probe callable are
fakes; no network or PostgreSQL is used here.
"""
from __future__ import annotations

import asyncio
import os
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

from app import miit
from app.icp_budget import IcpProxyCooling
from app.proxy_pool import ProxyPoolError
from app.repository import Repository, _init_connection

DB_URL = os.getenv("WORKBENCH_TEST_DATABASE_URL", "")
MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


def _manual(host: str, status: str = "ok") -> dict:
    return {
        "id": str(uuid4()),
        "scheme": "http", "host": host, "port": 8080,
        "username": "", "password": "",
        "enabled": True, "status": status, "tyc_ok": True,
        "latency_ms": 1, "cooldown_seconds": 0.0,
    }


def _config(*rows: dict) -> dict:
    return {"proxy_pool": "manual", "manual_proxies": list(rows), "proxy_pool_nodes": []}


class _Repo:
    def __init__(self, config):
        self.config = config
        self.runtime_calls = 0
        self.proxy_calls = 0
        self.statuses = []
        self.cache_writes = []

    async def get_runtime_config(self):
        self.runtime_calls += 1
        return self.config

    async def get_proxy_runtime_config(self):
        self.proxy_calls += 1
        return self.config

    async def get_icp_company_caches(self, names, version):
        return {}

    async def register_icp_companies(self, run_id, names):
        return None

    async def update_icp_company(self, run_id, name, status, **values):
        self.statuses.append((name, status, values))

    async def upsert_entity(self, *args):
        return uuid4()

    async def add_result(self, *args):
        return None

    async def upsert_icp_company_cache(self, *args):
        self.cache_writes.append(args)
        return None

    async def add_icp_cache_stats(self, *args):
        return None


def _prep(monkeypatch, repo, fetch, *, concurrency=None, probe=None, warmup_enabled=False):
    if probe is None:
        async def probe(route):
            return None

    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: probe)
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", warmup_enabled)
    monkeypatch.setattr(miit, "ICP_RUNTIME_ROUTE_REFRESH_SECONDS", 0.05)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 0.05)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS", 0.2)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    if concurrency is not None:
        monkeypatch.setattr(miit, "ICP_CONCURRENCY", concurrency)
    return asyncio.create_task(
        miit._collect_icp(repo, uuid4(), [f"评审企业{i}" for i in range(3)])
    )


@pytest.mark.asyncio
async def test_new_verified_route_joins_while_old_route_is_in_flight(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    b_dispatched = asyncio.Event()
    routes = []

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == "http://b.test:8080":
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2)
    await asyncio.wait_for(first_started.wait(), 2)
    # A healthy, verified entry appears while A is still in flight and two
    # companies remain queued.
    repo.config["manual_proxies"].append(_manual("b.test"))
    await asyncio.wait_for(b_dispatched.wait(), 2)
    assert not release_first.is_set()
    release_first.set()
    errors = await asyncio.wait_for(task, 3)

    assert errors == []
    assert "http://b.test:8080" in routes
    assert repo.proxy_calls >= 1
    assert any(status == "complete" for _, status, _ in repo.statuses)


@pytest.mark.asyncio
async def test_unverified_activation_retries_after_transient_skip(monkeypatch):
    repo = _Repo(_config(_manual("a.test"), _manual("b.test", "configured")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    b_dispatched = asyncio.Event()
    probe_calls = Counter()
    routes = []
    first_b_failure = asyncio.Event()

    async def probe(route):
        probe_calls[route] += 1
        if route == "http://b.test:8080" and probe_calls[route] == 1:
            first_b_failure.set()
            raise IcpProxyCooling(0.05)
        return None

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == "http://b.test:8080":
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    await asyncio.wait_for(first_started.wait(), 2)
    await asyncio.wait_for(first_b_failure.wait(), 2)
    await asyncio.wait_for(b_dispatched.wait(), 2)
    assert probe_calls["http://b.test:8080"] == 2
    assert "http://b.test:8080" in routes
    release_first.set()
    assert await asyncio.wait_for(task, 3) == []


@pytest.mark.asyncio
async def test_explicit_probe_failure_is_not_retried(monkeypatch):
    repo = _Repo(_config(_manual("a.test"), _manual("c.test", "configured")))
    probe_calls = Counter()
    routes = []

    async def probe(route):
        probe_calls[route] += 1
        if route == "http://c.test:8080":
            raise ProxyPoolError("代理 c.test 访问工信部返回 HTTP 403")

    async def fetch(client, name, page, **kwargs):
        routes.append(kwargs.get("route_proxy"))
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    assert await asyncio.wait_for(task, 3) == []
    assert probe_calls["http://c.test:8080"] == 1
    assert "http://c.test:8080" not in routes


@pytest.mark.asyncio
async def test_activation_retry_is_bounded_and_respects_retry_after(monkeypatch):
    repo = _Repo(_config(_manual("a.test"), _manual("b.test", "configured")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    probe_calls = Counter()
    probe_times = []
    routes = []

    async def probe(route):
        probe_calls[route] += 1
        if route == "http://b.test:8080":
            probe_times.append(asyncio.get_running_loop().time())
            raise ProxyPoolError("代理访问工信部超时")

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    await asyncio.wait_for(first_started.wait(), 2)
    async with asyncio.timeout(2):
        while probe_calls["http://b.test:8080"] < 3:
            await asyncio.sleep(0.01)
    # Three bounded attempts, then no more; the company never runs on B.
    await asyncio.sleep(0.15)
    assert probe_calls["http://b.test:8080"] == 3
    assert len(probe_times) == 3
    assert probe_times[1] - probe_times[0] >= 0.05
    assert "http://b.test:8080" not in routes
    release_first.set()
    assert await asyncio.wait_for(task, 3) == []


@pytest.mark.asyncio
async def test_runtime_config_read_failure_keeps_current_routes(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    routes = []

    async def fetch(client, name, page, **kwargs):
        routes.append(kwargs.get("route_proxy"))
        if not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    async def failing_getter():
        raise RuntimeError("temporary database outage")

    task = _prep(monkeypatch, repo, fetch)
    repo.get_proxy_runtime_config = failing_getter
    await asyncio.wait_for(first_started.wait(), 2)
    await asyncio.sleep(0.2)
    assert repo.proxy_calls == 0
    assert routes and set(routes) <= {"http://a.test:8080"}
    release_first.set()
    assert await asyncio.wait_for(task, 3) == []
    assert repo.runtime_calls == 1


@pytest.mark.asyncio
async def test_scheduler_retirement_and_readd_keep_inflight_indexes():
    from app.miit import _IcpProxyPoolScheduler

    scopes = {"http://a.test:8080": "proxy:old-a",
              "http://b.test:8080": "proxy:b"}
    s = _IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False, route_scopes=scopes,
    )
    a_route, a_index, a_gen = await s.acquire(0)
    assert a_route == "http://a.test:8080"
    report = await s.reconcile_routes(
        ["http://b.test:8080"],
        route_scopes={"http://b.test:8080": "proxy:b"},
    )
    assert report["removed"] == ["http://a.test:8080"]
    assert not s._ready(a_index, asyncio.get_running_loop().time())
    b_route, b_index, _ = await s.acquire()
    assert b_route == "http://b.test:8080" and b_index != a_index
    await s.release(a_index)
    # The in-flight A index still releases A, never B.
    assert s.busy[a_index] is False and s.busy[b_index] is True
    await s.release(b_index)
    await s.reconcile_routes(
        ["http://a.test:8080", "http://b.test:8080"],
        route_scopes=scopes,
    )
    # Re-added A is deliberately not selectable until it is activated again.
    assert not s._ready(a_index, asyncio.get_running_loop().time())
    await s.activate_lane(a_index)
    assert s._ready(a_index, asyncio.get_running_loop().time())


@pytest.mark.asyncio
async def test_same_url_budget_identity_change_is_applied_only_after_release():
    from app.miit import _IcpProxyPoolScheduler

    now = asyncio.get_running_loop().time()
    s = _IcpProxyPoolScheduler(
        ["http://dup.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_scopes={"http://dup.test:8080": "proxy:old"},
    )
    _, index, _ = await s.acquire(0)
    assert s.used[0] == 1
    report = await s.reconcile_routes(
        ["http://dup.test:8080"],
        route_scopes={"http://dup.test:8080": "proxy:new"},
        route_cooldowns={"proxy:new": 0.0},
    )
    assert report["scope_changed"] == ["http://dup.test:8080"]
    assert not s._ready(index, asyncio.get_running_loop().time())
    # The in-flight page still releases its original lane mapping.
    await s.release(index)
    assert s.egress_scopes[0] == "proxy:new"
    assert s.used[0] == 0
    assert s.cooldown_until[0] == 0.0
    assert 0 not in s.retired
    # No page may use the new identity until activation admits it.
    assert not s._ready(index, asyncio.get_running_loop().time())
    await s.activate_lane(index)
    assert s._ready(index, asyncio.get_running_loop().time())


@pytest.mark.asyncio
async def test_new_route_cannot_exceed_icp_concurrency(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    routes = []

    async def fetch(client, name, page, **kwargs):
        routes.append(kwargs.get("route_proxy"))
        if not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=1)
    await asyncio.wait_for(first_started.wait(), 2)
    repo.config = _config(_manual("a.test"), _manual("b.test"))
    await asyncio.sleep(0.2)
    assert routes == ["http://a.test:8080"]  # worker/lane ceiling still 1
    release_first.set()
    assert await asyncio.wait_for(task, 3) == []


@pytest.mark.asyncio
async def test_cancel_stops_refresh_and_does_not_send_extra_pages(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()

    async def fetch(client, name, page, **kwargs):
        if not first_started.is_set():
            first_started.set()
        await asyncio.Event().wait()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch)
    await asyncio.wait_for(first_started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    calls = repo.proxy_calls
    await asyncio.sleep(0.2)
    assert repo.proxy_calls == calls
    assert repo.statuses


@pytest_asyncio.fixture
async def db_runtime():
    if not DB_URL:
        pytest.skip("set WORKBENCH_TEST_DATABASE_URL to an isolated *_test database")
    assert urlsplit(DB_URL).path.endswith("_test")
    schema = "ipc_capacity_test_" + uuid4().hex
    admin = await asyncpg.connect(DB_URL)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(
        DB_URL, min_size=1, max_size=4, init=_init_connection,
        server_settings={"search_path": schema},
    )
    repo = Repository(pool, MIGRATIONS)
    await repo.migrate()
    try:
        yield repo
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{schema}" CASCADE')
        await admin.close()


async def _create_run(repo):
    run_id = await repo.create_run({
        "keyword": "授权企业", "depth": 3, "holding_percent": 100,
        "include_branches": False, "providers": ["tianyancha"], "fields": ["invest"],
    })
    await repo.start_sync(run_id)
    return run_id


@pytest.mark.asyncio
async def test_postgres_runtime_refresh_adds_a_new_verified_manual_route(
    db_runtime, monkeypatch,
):
    repo = db_runtime
    a_id = await repo.pool.fetchval(
        """INSERT INTO manual_proxy_nodes (scheme,host,port,username,password,enabled,status)
           VALUES ('http','pg-a.test',8080,'','',TRUE,'ok') RETURNING id"""
    )
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    b_dispatched = asyncio.Event()
    routes = []

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if "pg-a.test" in route and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if "pg-b.test" in route:
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    async def probe(route):
        return None

    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: probe)
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_RUNTIME_ROUTE_REFRESH_SECONDS", 0.05)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    task = asyncio.create_task(
        miit._collect_icp(repo, await _create_run(repo), ["评审企业0", "评审企业1"])
    )
    await asyncio.wait_for(first_started.wait(), 10)
    await repo.pool.execute(
        """INSERT INTO manual_proxy_nodes (scheme,host,port,username,password,enabled,status)
           VALUES ('http','pg-b.test',8080,'','',TRUE,'ok')"""
    )
    await asyncio.wait_for(b_dispatched.wait(), 10)
    release_first.set()
    assert await asyncio.wait_for(task, 10) == []
    assert any("pg-b.test" in route for route in routes)
    assert await repo.pool.fetchval(
        "SELECT count(*) FROM manual_proxy_nodes WHERE host LIKE 'pg-%.test'"
    ) == 2


@pytest.mark.asyncio
async def test_dynamic_capacity_preserves_the_fixed_load_terminal_set(monkeypatch):
    """The fixed A-only and A+B runs end with the same subjects/states."""
    async def run_case(add_b: bool):
        repo = _Repo(_config(_manual("a.test")))
        first_started = asyncio.Event()
        release_first = asyncio.Event()

        async def fetch(client, name, page, **kwargs):
            if not first_started.is_set():
                first_started.set()
                await release_first.wait()
            return {"rows": [], "pages": 1, "total": 0}

        task = _prep(monkeypatch, repo, fetch, concurrency=2)
        await asyncio.wait_for(first_started.wait(), 2)
        if add_b:
            repo.config = _config(_manual("a.test"))
            repo.config["manual_proxies"].append(_manual("b.test"))
        release_first.set()
        assert await asyncio.wait_for(task, 5) == []
        # Last state per subject can be repeated; compare unique final values.
        last = {}
        for name, status, _ in repo.statuses:
            last[name] = status
        return sorted(last.items()), sorted(name for name, *_ in repo.cache_writes)

    fixed_states, fixed_cached = await run_case(False)
    dynamic_states, dynamic_cached = await run_case(True)
    assert fixed_states == dynamic_states
    assert fixed_cached == dynamic_cached
    assert len(dynamic_states) == 3


@pytest.mark.asyncio
async def test_same_identity_reconcile_does_not_reset_local_budget_state():
    from app.miit import _IcpProxyPoolScheduler

    url = "http://stable.test:8080"
    s = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_scopes={url: "proxy:stable"},
        route_cooldowns={url: 0.0},
    )
    _, index, _ = await s.acquire(0)
    await s.release(index)
    assert s.used[0] == 1
    await s.reconcile_routes(
        [url],
        route_scopes={url: "proxy:stable"},
        route_cooldowns={url: 30.0},
    )
    # Same budget identity: the fresh snapshot must not overwrite local usage
    # or the local request window with a new cooldown.
    assert s.used[0] == 1
    assert s.cooldown_until[0] == 0.0
    assert s.egress_scopes[0] == "proxy:stable"


def test_activation_retry_delay_honours_longer_proxy_retry_after():
    from app.miit import _activation_retry_delay

    assert _activation_retry_delay(IcpProxyCooling(120.0), 1) >= 120.0


@pytest.mark.asyncio
async def test_new_route_joins_after_warmup_when_warmup_is_enabled(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    b_dispatched = asyncio.Event()
    warmed = []
    routes = []

    async def warmup(client, proxies, *, run_id=None, on_lane_ready=None, skip_route=None):
        warmed.extend(proxies)
        if on_lane_ready is not None:
            for index in range(len(proxies)):
                await on_lane_ready(index)
        return {"requested": len(proxies), "warmed": len(proxies),
                "reused": 0, "failed": 0, "skipped": 0}

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == "http://b.test:8080":
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    task = _prep(
        monkeypatch, repo, fetch, concurrency=2, warmup_enabled=True,
    )
    await asyncio.wait_for(first_started.wait(), 2)
    repo.config["manual_proxies"].append(_manual("b.test"))
    await asyncio.wait_for(b_dispatched.wait(), 2)
    assert "http://b.test:8080" in warmed
    release_first.set()
    assert await asyncio.wait_for(task, 3) == []


def _managed(url: str, cooldown: float) -> dict:
    return {
        "id": str(uuid4()), "url": url, "scheme": "http",
        "status": "active", "approved": True, "source": "manual",
        "capabilities": {"icp_ok": True, "tyc_ok": True, "global_ok": True},
        "latency_ms": 1, "cooldown_seconds": cooldown,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["configured", "testing", "error"])
async def test_unverified_manual_duplicate_keeps_one_budget_identity(status):
    """The pre-existing manual/adapter eligibility asymmetry must not clone a URL.

    A manual row that the adapter would skip (never probed) can still be the
    application's budget scope because ``_proxy_budget_scopes`` and
    ``configured_proxy`` use different manual predicates.  Refresh must keep
    one egress and the existing manual scope; it must not add a second managed
    quota or silently switch the in-use identity.
    """
    from app import miit
    from app.miit import _IcpProxyPoolScheduler
    from app.proxy_pool import require_proxy_urls

    url = "http://same-budget.test:8080"
    manual = _manual("same-budget.test", status)
    manual["last_ok_at"] = None
    managed = _managed(url, 30.0)
    config = {"manual_proxies": [manual], "proxy_pool_nodes": [managed]}

    assert require_proxy_urls(config) == [url]
    scopes, cooldowns, latencies = miit._icp_budget_maps(config)
    assert scopes[url] == f"proxy:{manual['id']}"
    assert cooldowns[scopes[url]] == 0.0
    assert cooldowns[f"proxy:{managed['id']}"] == 30.0

    s = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_scopes=scopes,
        route_cooldowns={url: cooldowns[scopes[url]]},
        route_latencies={url: latencies[scopes[url]]},
    )
    report = await s.reconcile_routes(
        [url],
        route_scopes=scopes,
        route_cooldowns={url: cooldowns[scopes[url]]},
        route_latencies={url: latencies[scopes[url]]},
    )
    assert report == {"added": [], "removed": [], "scope_changed": []}
    assert s.egresses == [url]
    assert s.egress_scopes == [f"proxy:{manual['id']}"]
    assert len(s.budget_indices) == 1
