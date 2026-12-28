"""Regression tests for Item 115: fast ICP proxy dispatch, fail-fast eviction, and writeback."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest

from app import miit
from app.proxy_pool import recent_icp_probed_routes
from app.repository import Repository
from app.settings import Settings


def _pool_node(
    url: str,
    *,
    status: str = "active",
    icp_ok: bool = True,
    latency_ms: int = 100,
    last_probe_at: datetime | None = None,
    approved: bool = True,
) -> dict:
    return {
        "id": str(uuid4()),
        "url": url,
        "scheme": url.partition("://")[0],
        "source": "hunter",
        "status": status,
        "approved": approved,
        "disabled_at": None,
        "capabilities": {"global_ok": status == "active", "icp_ok": icp_ok, "tyc_ok": False},
        "latency_ms": latency_ms,
        "last_probe_at": last_probe_at,
        "cooldown_seconds": 0.0,
    }


class _PoolRepo:
    def __init__(self, nodes: list[dict], *, fail_writeback: bool = False):
        self.nodes = list(nodes)
        self.statuses: list[tuple[str, str, dict]] = []
        self.cache_writes: list[tuple] = []
        self.failure_writebacks: list[tuple[UUID, dict]] = []
        self.manual_writebacks: list[tuple[UUID, dict]] = []
        self.fail_writeback = fail_writeback

    async def get_runtime_config(self):
        return {"proxy_pool": "manual", "manual_proxies": [], "proxy_pool_nodes": list(self.nodes)}

    async def get_proxy_runtime_config(self):
        return await self.get_runtime_config()

    async def get_icp_company_caches(self, names, version):
        return {}

    async def register_icp_companies(self, run_id, names):
        return None

    async def update_icp_company(self, run_id, name, status, **values):
        self.statuses.append((name, status, dict(values)))

    async def upsert_entity(self, provider, external_id, name, payload):
        return uuid4()

    async def add_result(self, *args):
        return None

    async def upsert_icp_company_cache(self, *args):
        self.cache_writes.append(args)

    async def add_icp_cache_stats(self, *args):
        return None

    async def record_proxy_pool_icp_failure(self, node_id: UUID, **kwargs):
        self.failure_writebacks.append((node_id, dict(kwargs)))
        if self.fail_writeback:
            raise RuntimeError("simulated DB outage during writeback")
        return {"id": node_id, "status": "dead"}

    async def record_manual_proxy_probe(self, proxy_id: UUID, **kwargs):
        self.manual_writebacks.append((proxy_id, dict(kwargs)))
        return {"id": proxy_id, "status": "error"}


def test_defaults_for_concurrency_warmup_and_recent_probe_skip(monkeypatch):
    for key in (
        "ICP_PROXY_CONCURRENCY_PER_NODE",
        "ICP_WARMUP_CONCURRENCY",
        "ICP_RECENT_PROBE_SKIP_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)
    configured = Settings(_env_file=None)
    assert configured.icp_proxy_concurrency_per_node == 1
    assert configured.icp_warmup_concurrency == 16
    assert configured.icp_recent_probe_skip_seconds == 900
    assert miit.ICP_WARMUP_CONCURRENCY == 16

    deploy_sh = (
        Path(__file__).resolve().parents[3] / "deploy" / "deploy-platform.sh"
    ).read_text(encoding="utf-8")
    assert '"ICP_PROXY_CONCURRENCY_PER_NODE=1"' in deploy_sh
    assert '"ICP_WARMUP_CONCURRENCY=16"' in deploy_sh
    assert '"ICP_RECENT_PROBE_SKIP_SECONDS=900"' in deploy_sh


def test_recent_icp_probed_routes_filters_by_status_capability_and_window():
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    config = {
        "manual_proxies": [],
        "proxy_pool_nodes": [
            _pool_node("http://recent-active.test:8080", status="active", icp_ok=True, last_probe_at=now - timedelta(seconds=120)),
            _pool_node("http://recent-degraded.test:8080", status="degraded", icp_ok=True, last_probe_at=now - timedelta(seconds=900)),
            _pool_node("http://expired.test:8080", status="active", icp_ok=True, last_probe_at=now - timedelta(seconds=901)),
            _pool_node("http://unprobed.test:8080", status="active", icp_ok=True, last_probe_at=None),
            _pool_node("http://no-icp.test:8080", status="active", icp_ok=False, last_probe_at=now - timedelta(seconds=30)),
            _pool_node("http://errored.test:8080", status="error", icp_ok=True, last_probe_at=now - timedelta(seconds=30)),
            _pool_node("http://dead.test:8080", status="dead", icp_ok=True, last_probe_at=now - timedelta(seconds=30)),
        ],
    }
    assert recent_icp_probed_routes(config, 900, now=now) == {
        "http://recent-active.test:8080",
        "http://recent-degraded.test:8080",
    }
    assert recent_icp_probed_routes(config, 0, now=now) == set()


@pytest.mark.asyncio
async def test_recent_icp_ok_proxies_skip_probe_and_start_without_blocking_on_stale(monkeypatch):
    now = datetime.now(timezone.utc)
    fast_recent = _pool_node(
        "http://fast-recent.test:8080", status="active", icp_ok=True, latency_ms=40,
        last_probe_at=now - timedelta(seconds=60),
    )
    degraded_recent = _pool_node(
        "http://degraded-recent.test:8080", status="degraded", icp_ok=True, latency_ms=80,
        last_probe_at=now - timedelta(seconds=300),
    )
    stale_node = _pool_node(
        "http://stale.test:8080", status="active", icp_ok=True, latency_ms=500,
        last_probe_at=now - timedelta(seconds=2000),
    )
    repo = _PoolRepo([stale_node, degraded_recent, fast_recent])

    probed: list[str] = []
    stale_probe_started = asyncio.Event()
    release_stale_probe = asyncio.Event()
    dispatched: list[tuple[str, str]] = []
    first_query_done = asyncio.Event()

    async def fake_probe(route: str) -> None:
        probed.append(route)
        if route == "http://stale.test:8080":
            stale_probe_started.set()
            await release_stale_probe.wait()

    async def fake_warmup(client, routes, *, run_id=None, on_lane_ready=None, skip_route=None):
        if on_lane_ready is not None:
            for i in range(len(routes)):
                await on_lane_ready(i)
        return {"requested": len(routes), "warmed": len(routes), "reused": 0, "failed": 0, "skipped": 0}

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        dispatched.append((name, route))
        if len(dispatched) == 1:
            first_query_done.set()
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", fake_warmup)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit.settings, "icp_recent_probe_skip_seconds", 900)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 3)

    task = asyncio.create_task(
        miit.collect_icp(repo, uuid4(), ["企业一", "企业二", "企业三"])
    )
    try:
        # Recent low-latency proxies dispatch immediately while stale probe is blocked.
        await asyncio.wait_for(first_query_done.wait(), 2.0)
        assert "http://fast-recent.test:8080" not in probed
        assert "http://degraded-recent.test:8080" not in probed
        assert dispatched[0][1] == "http://fast-recent.test:8080"
    finally:
        release_stale_probe.set()

    errors = await asyncio.wait_for(task, 3.0)
    assert errors == []
    assert "http://fast-recent.test:8080" not in probed
    assert "http://degraded-recent.test:8080" not in probed
    if stale_probe_started.is_set():
        assert probed == ["http://stale.test:8080"]


@pytest.mark.asyncio
async def test_recent_probe_skip_can_be_disabled_via_zero_window(monkeypatch):
    now = datetime.now(timezone.utc)
    node = _pool_node(
        "http://recent.test:8080", status="active", icp_ok=True, latency_ms=40,
        last_probe_at=now - timedelta(seconds=30),
    )
    repo = _PoolRepo([node])
    probed: list[str] = []

    async def fake_probe(route: str) -> None:
        probed.append(route)

    async def fake_fetch(client, name, page, **kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_recent_probe_skip_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    assert await asyncio.wait_for(miit.collect_icp(repo, uuid4(), ["企业甲"]), 2.0) == []
    assert probed == ["http://recent.test:8080"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: httpx.ProxyError("tunnel failed", request=httpx.Request("GET", "http://ymicp/query/web")),
        lambda: httpx.ConnectError("connection refused", request=httpx.Request("GET", "http://ymicp/query/web")),
        lambda: miit.IcpEgressConnectFailed("代理出口连接失败（HTTP 502）：代理连接失败"),
    ],
)
async def test_hard_proxy_failure_evicts_immediately_writes_back_once_and_fails_over(
    monkeypatch, exc_factory
):
    now = datetime.now(timezone.utc)
    bad = _pool_node(
        "http://bad.test:8080", status="active", icp_ok=True, latency_ms=20,
        last_probe_at=now - timedelta(seconds=30),
    )
    good = _pool_node(
        "http://good.test:8080", status="active", icp_ok=True, latency_ms=50,
        last_probe_at=now - timedelta(seconds=30),
    )
    repo = _PoolRepo([bad, good])
    created_schedulers: list[miit._IcpProxyPoolScheduler] = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created_schedulers.append(self)

    calls: list[tuple[str, str]] = []
    orig_fetch = miit._fetch_page

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        calls.append((name, route))
        if route == "http://bad.test:8080":
            err = exc_factory()
            if isinstance(err, miit.IcpEgressConnectFailed):
                raise err
            # Use the real _fetch_page normalization via Client-style call if raw httpx error
            class FakeClient:
                async def get(self, *_a, **_kw):
                    raise err
            return await orig_fetch(FakeClient(), name, page, **kwargs)
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: None)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_egress_failure_threshold", 3)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(
        miit.collect_icp(repo, uuid4(), ["企业1", "企业2", "企业3"]), 3.0
    )
    assert errors == []
    # Bad proxy tried only once (evicted immediately despite threshold=3), then never used again.
    bad_calls = [c for c in calls if c[1] == "http://bad.test:8080"]
    good_calls = [c for c in calls if c[1] == "http://good.test:8080"]
    assert len(bad_calls) == 1
    assert len(good_calls) == 3

    sched = created_schedulers[0]
    assert sched.health[0].state == "dead"
    assert sched.live_egress_count() == 1

    # DB writeback occurred once for bad node with hard_disconnect=True.
    assert len(repo.failure_writebacks) == 1
    wb_id, wb_kwargs = repo.failure_writebacks[0]
    assert wb_id == UUID(bad["id"])
    assert wb_kwargs["hard_disconnect"] is True
    assert wb_kwargs["failure_threshold"] == 3


@pytest.mark.asyncio
async def test_writeback_exception_never_aborts_scan_and_429_never_evicts_or_writes_dead(monkeypatch):
    now = datetime.now(timezone.utc)
    bad = _pool_node(
        "http://bad.test:8080", status="active", icp_ok=True, latency_ms=20,
        last_probe_at=now - timedelta(seconds=30),
    )
    rate_limited = _pool_node(
        "http://rl.test:8080", status="active", icp_ok=True, latency_ms=40,
        last_probe_at=now - timedelta(seconds=30),
    )
    repo = _PoolRepo([bad, rate_limited], fail_writeback=True)
    created_schedulers: list[miit._IcpProxyPoolScheduler] = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created_schedulers.append(self)

    rl_hits = 0

    async def fake_fetch(client, name, page, **kwargs):
        nonlocal rl_hits
        route = kwargs["route_proxy"]
        if route == "http://bad.test:8080":
            raise miit.IcpEgressConnectFailed("代理出口连接失败（HTTP 502）：代理连接失败")
        rl_hits += 1
        if rl_hits == 1:
            raise miit.IcpRateLimited(0.01, upstream=True)
        if rl_hits == 2:
            raise miit.IcpRateLimited(0.01, upstream=False)
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: None)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    errors = await asyncio.wait_for(miit.collect_icp(repo, uuid4(), ["企业A"]), 3.0)
    assert errors == []
    # Only bad.test wrote back (and raised without crashing scan); rl.test was NEVER written dead.
    assert [wb[0] for wb in repo.failure_writebacks] == [UUID(bad["id"])]
    sched = created_schedulers[0]
    rl_idx = sched.egresses.index("http://rl.test:8080")
    assert sched.health[rl_idx].state != "dead"


@pytest.mark.asyncio
async def test_repository_record_proxy_pool_icp_failure_sql_contract():
    captured: list[tuple[str, tuple]] = []

    class FakePool:
        async def fetchrow(self, sql, *args):
            captured.append((sql, args))
            return {"id": args[0], "status": "dead"}

    repo = Repository(FakePool(), None)
    node_id = uuid4()
    await repo.record_proxy_pool_icp_failure(
        node_id, error="502 bad gateway", hard_disconnect=False, failure_threshold=3
    )
    sql, args = captured[0]
    assert args == (node_id, "502 bad gateway", False, 3)
    assert "fail_count = n.fail_count + 1" in sql
    assert "latency_ms = NULL" in sql
    assert "last_error = $2" in sql
    assert "THEN 'dead'" in sql
    assert "ELSE 'error'" in sql
    assert "INSERT INTO proxy_dead_tombstones" in sql
    assert "COALESCE(n.disabled_at, now())" in sql


@pytest.mark.asyncio
async def test_warmup_and_cold_token_apply_lightweight_first_query_guard(monkeypatch):
    now = datetime.now(timezone.utc)
    recent_node = _pool_node(
        "http://recent.test:8080", status="active", icp_ok=True, latency_ms=20,
        last_probe_at=now - timedelta(seconds=30),
    )
    repo = _PoolRepo([recent_node])
    created: list[miit._IcpProxyPoolScheduler] = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    guard_observations: list[float] = []

    async def fake_fetch(client, name, page, **kwargs):
        return {
            "rows": [],
            "pages": 1,
            "total": 0,
            "diagnostics": {"page_kind": "cold", "auth_renewed": True},
        }

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: None)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.4)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    orig_apply = miit._IcpProxyPoolScheduler.apply_egress_guard

    async def spy_apply(self, index, guard_seconds):
        guard_observations.append(guard_seconds)
        await orig_apply(self, index, guard_seconds)

    monkeypatch.setattr(miit._IcpProxyPoolScheduler, "apply_egress_guard", spy_apply)
    assert await asyncio.wait_for(miit.collect_icp(repo, uuid4(), ["企业1"]), 2.0) == []
    assert guard_observations == [0.4]

    # Fresh warmup passes guard_seconds directly into activate_route via ready() callback.
    unprobed = _pool_node(
        "http://fresh-warm.test:8080", status="active", icp_ok=True, latency_ms=20,
        last_probe_at=None,
    )
    repo2 = _PoolRepo([unprobed])
    activate_guards: list[float] = []
    orig_activate_route = miit._IcpProxyPoolScheduler.activate_route

    async def spy_activate_route(self, route, token, *, guard_seconds: float = 0.0):
        activate_guards.append(guard_seconds)
        return await orig_activate_route(self, route, token, guard_seconds=guard_seconds)

    class WarmClient:
        async def post(self, path, **kwargs):
            return httpx.Response(200, json={"code": 200, "reused": False})

    monkeypatch.setattr(miit._IcpProxyPoolScheduler, "activate_route", spy_activate_route)
    monkeypatch.setattr(miit, "httpx", type("H", (), {
        **httpx.__dict__,
        "AsyncClient": lambda *a, **k: type("C", (), {
            "__aenter__": lambda s: asyncio.sleep(0, result=WarmClient()),
            "__aexit__": lambda s, *args: asyncio.sleep(0),
        })(),
    }))
    assert await asyncio.wait_for(miit.collect_icp(repo2, uuid4(), ["企业2"]), 2.0) == []
    assert activate_guards == [0.4]


@pytest.mark.asyncio
async def test_concurrent_workers_dedup_dead_proxy_writeback_and_warmup_502_evicts(monkeypatch):
    now = datetime.now(timezone.utc)
    bad = _pool_node(
        "http://bad-concurrent.test:8080", status="active", icp_ok=True, latency_ms=10,
        last_probe_at=now - timedelta(seconds=30),
    )
    good1 = _pool_node(
        "http://good1.test:8080", status="active", icp_ok=True, latency_ms=30,
        last_probe_at=now - timedelta(seconds=30),
    )
    good2 = _pool_node(
        "http://good2.test:8080", status="active", icp_ok=True, latency_ms=40,
        last_probe_at=now - timedelta(seconds=30),
    )
    warmup_bad = _pool_node(
        "http://warmup-502.test:8080", status="active", icp_ok=True, latency_ms=80,
        last_probe_at=None,
    )
    repo = _PoolRepo([bad, good1, good2, warmup_bad])

    class FakeWarmupClient:
        async def post(self, path, **kwargs):
            return httpx.Response(
                502,
                json={"code": 502, "proxy_connect_error": True, "message": "代理连接失败"},
            )

    warmup_evicted = asyncio.Event()
    orig_record = repo.record_proxy_pool_icp_failure

    async def tracking_record(node_id: UUID, **kwargs):
        result = await orig_record(node_id, **kwargs)
        if node_id == UUID(warmup_bad["id"]):
            warmup_evicted.set()
        return result

    repo.record_proxy_pool_icp_failure = tracking_record

    async def fake_probe(_route: str) -> None:
        return None

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        if route == "http://bad-concurrent.test:8080":
            raise miit.IcpEgressConnectFailed("代理出口连接失败：ProxyError")
        if name == "企业-5":
            await asyncio.wait_for(warmup_evicted.wait(), 2.0)
        return {"rows": [], "pages": 1, "total": 0}

    # First verify _warmup_ready_proxies flags 502 proxy_connect_error
    summary = await miit._warmup_ready_proxies(
        FakeWarmupClient(), [warmup_bad["url"]],
    )
    assert summary["failed"] == 1
    assert summary.get("proxy_connect_error") is True

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", lambda *a, **k: asyncio.sleep(0, result=summary))
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 4)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(
        miit.collect_icp(repo, uuid4(), [f"企业-{i}" for i in range(6)]), 3.0
    )
    assert errors == []
    # bad-concurrent.test and warmup-502.test each wrote back deterministically and at most once.
    written_ids = [wb[0] for wb in repo.failure_writebacks]
    assert UUID(bad["id"]) in written_ids
    assert UUID(warmup_bad["id"]) in written_ids
    assert len(written_ids) == len(set(written_ids))


@pytest.mark.asyncio
async def test_slot_wait_does_not_deadlock_when_active_route_rate_limit_isolated_and_other_blocked(
    monkeypatch,
):
    """P1-1 regression: r1 in rate_limit_isolated + r2 403-blocked must not hang in slot_wait."""
    now = datetime.now(timezone.utc)
    r1 = _pool_node(
        "http://r1-rl.test:8080", status="active", icp_ok=True, latency_ms=20,
        last_probe_at=now - timedelta(seconds=30),
    )
    r2 = _pool_node(
        "http://r2-403.test:8080", status="active", icp_ok=True, latency_ms=80,
        last_probe_at=None,
    )
    repo = _PoolRepo([r1, r2])
    r2_blocked = asyncio.Event()
    r1_calls = 0

    async def fake_probe(route: str) -> None:
        if route == "http://r2-403.test:8080":
            r2_blocked.set()
            raise miit.ProxyPoolError("代理 r2-403.test 访问工信部返回 HTTP 403")

    async def fake_warmup(client, routes, *, run_id=None, on_lane_ready=None, skip_route=None):
        if on_lane_ready is not None:
            for idx in range(len(routes)):
                await on_lane_ready(idx)
        return {"requested": len(routes), "warmed": len(routes), "reused": 0, "failed": 0, "skipped": 0}

    async def fake_fetch(client, name, page, **kwargs):
        nonlocal r1_calls
        assert kwargs["route_proxy"] == "http://r1-rl.test:8080"
        r1_calls += 1
        # Wait until r2 is 403-blocked, then trigger 2 upstream 429s so r1 enters rate_limit_isolated
        # while active_lanes == 1 < len(routes) == 2 and live_active_lanes == 0.
        if r1_calls <= 2:
            await asyncio.wait_for(r2_blocked.wait(), 2.0)
            raise miit.IcpRateLimited(0.05, upstream=True)
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", fake_warmup)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    errors = await asyncio.wait_for(
        miit.collect_icp(repo, uuid4(), ["企业甲", "企业乙", "企业丙"]),
        timeout=5.0,
    )
    assert errors == []
    assert r1_calls >= 5


@pytest.mark.asyncio
async def test_all_active_routes_dead_at_runtime_runs_recovery_sweep_without_premature_abort(
    monkeypatch,
):
    """P1-2 regression: all active recent routes dying mid-run must recover via acquire() sweep."""
    now = datetime.now(timezone.utc)
    r1 = _pool_node(
        "http://r1-dead.test:8080", status="active", icp_ok=True, latency_ms=20,
        last_probe_at=now - timedelta(seconds=30),
    )
    r2 = _pool_node(
        "http://r2-dead.test:8080", status="active", icp_ok=True, latency_ms=30,
        last_probe_at=now - timedelta(seconds=30),
    )
    repo = _PoolRepo([r1, r2])
    recovery_probes: list[str] = []
    failed_once: set[str] = set()
    both_failed = asyncio.Event()

    async def fake_probe(route: str) -> None:
        recovery_probes.append(route)

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        if route not in failed_once:
            failed_once.add(route)
            if len(failed_once) == 2:
                both_failed.set()
            else:
                # Ensure both concurrent workers hit their respective route's first failure before sweep.
                await asyncio.wait_for(both_failed.wait(), 2.0)
            raise miit.IcpEgressConnectFailed("代理出口连接失败（HTTP 502）：代理连接失败")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(
        miit.collect_icp(repo, uuid4(), ["企业一", "企业二"]),
        timeout=5.0,
    )
    assert errors == []
    assert set(recovery_probes) == {"http://r1-dead.test:8080", "http://r2-dead.test:8080"}
