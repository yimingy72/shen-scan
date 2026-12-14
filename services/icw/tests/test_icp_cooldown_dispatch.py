"""Runtime-config -> ICP dispatch regressions for the shared-cooldown seed.

The scheduler constructor test alone cannot protect the production wiring: if
``_collect_icp_from_queue`` stops passing ``route_cooldowns``, it still passes.
These tests drive the real public entry point, the real runtime-config shape,
``require_proxy_urls`` and the acquire/``_fetch_page`` boundary.  Only the
adapter HTTP call is mocked; PostgreSQL cases use an isolated ``*_test`` DSN.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

from app import miit
from app.proxy_pool import require_proxy_urls
from app.repository import Repository, _init_connection


class _FakeLoop:
    """Virtual monotonic clock; no real sleep is needed for the fake cases."""

    def __init__(self):
        self.now = 100.0

    def time(self) -> float:
        return self.now


class _ClockView:
    """Real loop with a controllable ``time`` for cancellation ordering."""

    def __init__(self, real, clock):
        self._real = real
        self._clock = clock

    def time(self) -> float:
        return self._clock.now

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.fixture
def virtual_time(monkeypatch):
    loop = _FakeLoop()

    async def sleep(seconds):
        loop.now += seconds

    monkeypatch.setattr(miit.asyncio, "get_running_loop", lambda: loop)
    monkeypatch.setattr(miit.asyncio, "sleep", sleep)
    return loop


def _manual(host: str, cooldown: float = 0.0, *, status: str = "ok") -> dict:
    return {
        "id": str(uuid4()),
        "scheme": "http", "host": host, "port": 8080,
        "username": "", "password": "",
        "enabled": True, "status": status, "tyc_ok": True,
        "latency_ms": 1, "cooldown_seconds": cooldown,
    }


def _managed(url: str, cooldown: float = 0.0, *, icp_ok: bool = True) -> dict:
    return {
        "id": str(uuid4()),
        "url": url, "scheme": "http", "status": "active", "approved": True,
        "source": "manual",
        "capabilities": {"icp_ok": icp_ok, "tyc_ok": True, "global_ok": True},
        "latency_ms": 1, "cooldown_seconds": cooldown,
    }


class _Repo:
    def __init__(self, config):
        self.config = config
        self.statuses = []

    async def get_runtime_config(self):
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
        return None

    async def add_icp_cache_stats(self, *args):
        return None


async def _collect(monkeypatch, repo, dispatched):
    async def fetch(client, name, page, **kwargs):
        dispatched.append((kwargs.get("route_proxy"), miit.asyncio.get_running_loop().time()))
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    return await miit._collect_icp(repo, uuid4(), ["评审企业"])


@pytest.mark.asyncio
async def test_single_cooling_entry_is_not_dispatched_before_remaining_cooldown(monkeypatch, virtual_time):
    start = virtual_time.now
    dispatched = []
    errors = await _collect(monkeypatch, _Repo({"manual_proxies": [_manual("cooling.test", 30.0)],
                                                "proxy_pool_nodes": []}), dispatched)

    assert errors == []
    assert len(dispatched) == 1
    route, at = dispatched[0]
    assert route == "http://cooling.test:8080"
    assert at - start >= 30.0


@pytest.mark.asyncio
async def test_healthy_entry_is_used_while_another_is_cooling(monkeypatch, virtual_time):
    start = virtual_time.now
    dispatched = []
    errors = await _collect(monkeypatch, _Repo({"manual_proxies": [
        _manual("cooling.test", 30.0), _manual("healthy.test", 0.0),
    ], "proxy_pool_nodes": []}), dispatched)

    assert errors == []
    assert dispatched and dispatched[0][0] == "http://healthy.test:8080"
    assert dispatched[0][1] - start < 1.0


@pytest.mark.asyncio
async def test_all_cooling_waits_for_earliest_deadline(monkeypatch, virtual_time):
    start = virtual_time.now
    dispatched = []
    errors = await _collect(monkeypatch, _Repo({"manual_proxies": [
        _manual("cooling-a.test", 30.0), _manual("cooling-b.test", 10.0),
    ], "proxy_pool_nodes": []}), dispatched)

    assert errors == []
    assert len(dispatched) == 1
    route, at = dispatched[0]
    assert route == "http://cooling-b.test:8080"
    assert at - start >= 10.0


@pytest.mark.asyncio
async def test_cancelling_collection_while_waiting_does_not_dispatch(monkeypatch):
    """Cancel only after acquire reached its cooling wait, with time frozen.

    The real-time sleep-based version raced a loaded host: a 50 ms sleep could
    expire a 30 s cooldown and dispatch before cancellation.  This uses an
    acquire barrier plus a frozen clock/deadline, so the cooldown cannot expire
    regardless of scheduler latency.
    """
    dispatched = []
    entered_wait = asyncio.Event()
    clock = _FakeLoop()
    real_loop = asyncio.get_running_loop()
    original_acquire = miit._IcpProxyPoolScheduler.acquire

    async def fetch(client, name, page, **kwargs):
        dispatched.append((kwargs.get("route_proxy"), 0.0))
        return {"rows": [], "pages": 1, "total": 0}

    async def acquire_with_barrier(self, *args, **kwargs):
        entered_wait.set()
        return await original_acquire(self, *args, **kwargs)

    monkeypatch.setattr(miit.asyncio, "get_running_loop", lambda: _ClockView(real_loop, clock))
    monkeypatch.setattr(miit._IcpProxyPoolScheduler, "acquire", acquire_with_barrier)
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)

    task = asyncio.create_task(_collect(
        monkeypatch,
        _Repo({"manual_proxies": [_manual("cooling.test", 600.0)], "proxy_pool_nodes": []}),
        dispatched,
    ))
    try:
        await asyncio.wait_for(entered_wait.wait(), 1.0)
        await asyncio.sleep(0)
        assert clock.now == 100.0  # frozen: 600 s cooldown deadline is still 700
        assert dispatched == []
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()
        assert dispatched == []
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_manual_budget_wins_over_managed_same_url(monkeypatch, virtual_time):
    url = "http://dup.test:8080"
    config = {"manual_proxies": [_manual("dup.test", 30.0)],
              "proxy_pool_nodes": [_managed(url, 0.0)]}
    assert require_proxy_urls(config) == [url]

    start = virtual_time.now
    dispatched = []
    errors = await _collect(monkeypatch, _Repo(config), dispatched)
    assert errors == []
    assert dispatched[0][0] == url
    assert dispatched[0][1] - start >= 30.0


@pytest.mark.asyncio
async def test_uncooled_manual_budget_wins_over_managed_same_url(monkeypatch, virtual_time):
    url = "http://dup.test:8080"
    config = {"manual_proxies": [_manual("dup.test", 0.0)],
              "proxy_pool_nodes": [_managed(url, 30.0)]}
    assert require_proxy_urls(config) == [url]

    start = virtual_time.now
    dispatched = []
    errors = await _collect(monkeypatch, _Repo(config), dispatched)
    assert errors == []
    assert dispatched[0][0] == url
    assert dispatched[0][1] - start < 1.0


@pytest.mark.asyncio
async def test_ineligible_managed_duplicate_cannot_delay_manual_route(monkeypatch, virtual_time):
    url = "http://dup.test:8080"
    config = {"manual_proxies": [_manual("dup.test", 0.0)],
              "proxy_pool_nodes": [_managed(url, 30.0, icp_ok=False)]}
    assert require_proxy_urls(config) == [url]

    start = virtual_time.now
    dispatched = []
    errors = await _collect(monkeypatch, _Repo(config), dispatched)
    assert errors == []
    assert dispatched[0][0] == url
    assert dispatched[0][1] - start < 1.0


@pytest.mark.asyncio
async def test_remaining_snapshot_only_conservatively_extends_deadline(virtual_time):
    """Accepted F4 boundary: an older remaining-seconds snapshot may extend.

    The application deliberately does not add a repository clock field or a
    migration.  A snapshot taken earlier must never shorten a cooldown; a later
    dynamic cooldown is still enforced by PostgreSQL/the adapter.
    """
    virtual_time.now = 100.0
    snapshot_remaining = 30.0
    virtual_time.now = 105.0
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_cooldowns={"http://a.test:8080": snapshot_remaining},
        probe=lambda route: asyncio.sleep(0),
    )
    assert scheduler.cooldown_until[0] == 135.0
    assert not scheduler._ready(0, 130.0)
    assert scheduler._ready(0, 135.0)


# --- real isolated PostgreSQL: real runtime config rows -> dispatch gate ---

URL = os.getenv("WORKBENCH_TEST_DATABASE_URL", "")
MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


@pytest_asyncio.fixture
async def db_runtime():
    if not URL:
        pytest.skip("set WORKBENCH_TEST_DATABASE_URL to an isolated *_test database")
    assert urlsplit(URL).path.endswith("_test")
    schema = "pr50_dispatch_" + uuid4().hex
    admin = await asyncpg.connect(URL)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(
        URL, min_size=1, max_size=4, init=_init_connection,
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


async def _run_id(repo):
    run_id = await repo.create_run({
        "keyword": "授权企业", "depth": 3, "holding_percent": 100,
        "include_branches": False, "providers": ["tianyancha"], "fields": ["invest"],
    })
    await repo.start_sync(run_id)
    return run_id


async def _pg_collect(monkeypatch, repo, dispatched):
    async def fetch(client, name, page, **kwargs):
        dispatched.append((kwargs.get("route_proxy"), miit.asyncio.get_running_loop().time()))
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    return await miit._collect_icp(repo, await _run_id(repo), ["评审企业"])


@pytest.mark.asyncio
async def test_manual_pg_cooldown_gates_dispatch(db_runtime, monkeypatch, virtual_time):
    node_id = await db_runtime.pool.fetchval(
        """INSERT INTO manual_proxy_nodes (scheme,host,port,username,password,enabled,status)
           VALUES ('socks5','manual-cooling.test',1080,'','',TRUE,'ok') RETURNING id"""
    )
    await db_runtime.pool.execute(
        """INSERT INTO icp_egress_budgets (budget_key, cooldown_until)
           VALUES ($1, clock_timestamp() + interval '30 seconds')
           ON CONFLICT (budget_key) DO UPDATE SET cooldown_until=EXCLUDED.cooldown_until""",
        f"proxy:{node_id}",
    )
    config = await db_runtime.get_proxy_runtime_config()
    row = next(item for item in config["manual_proxies"] if item["id"] == node_id)
    assert 29.0 <= float(row["cooldown_seconds"]) <= 30.5

    start = virtual_time.now
    dispatched = []
    errors = await _pg_collect(monkeypatch, db_runtime, dispatched)
    assert errors == []
    assert len(dispatched) == 1
    route, at = dispatched[0]
    assert route == "socks5://manual-cooling.test:1080"
    assert at - start >= 29.0


@pytest.mark.asyncio
async def test_managed_pg_cooldown_gates_dispatch(db_runtime, monkeypatch, virtual_time):
    node_id = await db_runtime.pool.fetchval(
        """INSERT INTO proxy_pool_nodes
             (url,scheme,endpoint_key,source,hunter_query,status,approved,capabilities)
           VALUES ('socks5://managed-cooling.test:1080','socks5',
                   'socks5://managed-cooling.test:1080','manual','','active',TRUE,
                   '{"icp_ok": true, "tyc_ok": true, "global_ok": true}'::jsonb)
           RETURNING id"""
    )
    await db_runtime.pool.execute(
        """INSERT INTO icp_egress_budgets (budget_key, cooldown_until)
           VALUES ($1, clock_timestamp() + interval '30 seconds')
           ON CONFLICT (budget_key) DO UPDATE SET cooldown_until=EXCLUDED.cooldown_until""",
        f"proxy:{node_id}",
    )
    config = await db_runtime.get_proxy_runtime_config()
    row = next(item for item in config["proxy_pool_nodes"] if item["id"] == node_id)
    assert 29.0 <= float(row["cooldown_seconds"]) <= 30.5

    start = virtual_time.now
    dispatched = []
    errors = await _pg_collect(monkeypatch, db_runtime, dispatched)
    assert errors == []
    assert len(dispatched) == 1
    route, at = dispatched[0]
    assert route == "socks5://managed-cooling.test:1080"
    assert at - start >= 29.0
