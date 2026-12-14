from __future__ import annotations

import asyncio
import json
import logging
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid4, uuid5

import httpx
import pytest

from app import miit
from proxy_helpers import proxy_config


class _ConvRepo:
    def __init__(self, proxy_count: int = 2):
        self.proxy_count = proxy_count
        self.statuses: dict[str, list[tuple[str, dict]]] = {}
        self.results: list[tuple[str, dict]] = []
        self.cache_writes: list[tuple[str, list[dict], int | None]] = []

    async def register_icp_companies(self, run_id, names):
        return None

    async def update_icp_company(self, run_id, name, status, **values):
        self.statuses.setdefault(name, []).append((status, dict(values)))

    def final_state(self, name: str) -> tuple[str, dict]:
        return self.statuses[name][-1]

    async def get_icp_company_caches(self, names, version):
        return {}

    async def add_icp_cache_stats(self, run_id, hits, live):
        return None

    async def upsert_entity(self, provider, external_id, name, payload):
        return uuid4()

    async def add_result(self, run_id, entity_id, category, payload, source_url, raw_payload):
        self.results.append((category, payload))

    async def upsert_icp_company_cache(self, name, rows, total, version, ttl_seconds):
        self.cache_writes.append((name, list(rows), total))

    async def get_runtime_config(self):
        return proxy_config(self.proxy_count)


class _DynamicRepo(_ConvRepo):
    def __init__(self, routes: list[str]):
        super().__init__(len(routes))
        self.dynamic_routes = list(routes)

    def _config_payload(self) -> dict:
        rows = []
        for route in self.dynamic_routes:
            parsed = urlsplit(route)
            rows.append({
                "id": str(uuid5(NAMESPACE_URL, route)),
                "scheme": parsed.scheme,
                "host": parsed.hostname,
                "port": parsed.port,
                "username": "",
                "password": "",
                "enabled": True,
                "status": "ok",
                "tyc_ok": True,
            })
        return {"proxy_pool": "manual", "manual_proxies": rows}

    async def get_runtime_config(self):
        return self._config_payload()

    async def get_proxy_runtime_config(self):
        return self._config_payload()


def _row(name: str, index: int = 0) -> dict:
    return {
        "mainId": f"m-{name}-{index}",
        "unitName": name,
        "mainLicence": f"京ICP备{index + 1}号",
        "serviceLicence": f"京ICP备{index + 1}号-{index + 1}",
        "domain": f"{name}-{index}.example.com",
        "natureName": "企业",
    }


def _configure_fast_convergence(
    monkeypatch,
    *,
    concurrency: int = 2,
    max_rounds: int = 10,
    zero_progress_rounds: int = 3,
    max_seconds: float = 60.0,
):
    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: None)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", concurrency)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit, "ICP_CONVERGENCE_MAX_ROUNDS", max_rounds)
    monkeypatch.setattr(
        miit, "ICP_CONVERGENCE_ZERO_PROGRESS_ROUNDS", zero_progress_rounds
    )
    monkeypatch.setattr(miit, "ICP_CONVERGENCE_MAX_SECONDS", max_seconds)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_WAF_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_TIMEOUT_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)


@pytest.mark.asyncio
async def test_post_route_wait_cooldown_never_fakes_http_429_or_wastes_budget(
    monkeypatch, caplog
):
    """Reproduce the 54-company incident: local cooldown hit after route_wait must not report HTTP 429."""
    _configure_fast_convergence(monkeypatch, concurrency=2)
    monkeypatch.setattr(miit, "ICP_COOLDOWN_MAX_REQUEUES", 3)
    created = []
    real_scheduler = miit._IcpProxyPoolScheduler

    def capture(routes, request_limit, **kwargs):
        sched = real_scheduler(routes, request_limit, **kwargs)
        created.append(sched)
        return sched

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", capture)
    b_acquired = asyncio.Event()
    b_release_acquire = asyncio.Event()
    calls: list[str] = []

    orig_acquire = real_scheduler.acquire

    async def wrapped_acquire(self, preferred_index=None, **kwargs):
        result = await orig_acquire(self, preferred_index, **kwargs)
        if not b_acquired.is_set() and len(calls) >= 1:
            b_acquired.set()
            await b_release_acquire.wait()
        return result

    monkeypatch.setattr(real_scheduler, "acquire", wrapped_acquire)

    async def fake_fetch(client, name, page, **kwargs):
        calls.append(name)
        if name == "A" and calls.count("A") == 1:
            # Delay A just enough for B to sit inside route_wait while cooldown arms.
            await asyncio.sleep(0.02)
            loop = asyncio.get_running_loop()
            miit._icp_cooldowns[loop] = loop.time() + 0.05
            b_release_acquire.set()
            raise miit.IcpPageError("HTTP 500 瞬态异常")
        return {"rows": [_row(name)], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    repo = _ConvRepo(2)
    miit._icp_cooldowns.clear()
    try:
        with caplog.at_level(logging.WARNING, logger="app.miit"):
            errors = await asyncio.wait_for(
                miit.collect_icp(repo, uuid4(), ["A", "B"]), 5
            )
    finally:
        b_release_acquire.set()
        miit._icp_cooldowns.clear()

    assert errors == []
    assert "HTTP 429" not in caplog.text
    assert "icp_task_pause=" not in caplog.text
    assert "B" in calls
    assert repo.final_state("B")[0] == "complete"
    assert created[0].burst_started[1] >= 0.0


@pytest.mark.asyncio
async def test_unused_release_restores_scheduler_budget():
    sched = miit._IcpProxyPoolScheduler(
        ["http://p0.test:8080"], request_limit=5, pause_seconds=8.0, min_interval_seconds=0.4
    )
    _, idx, _ = await sched.acquire()
    assert sched.used[0] == 1
    assert sched.next_request_at[0] > 0
    await sched.release(idx, unused=True)
    assert sched.used[0] == 0
    assert sched.burst_started[0] == 0.0
    assert sched.next_request_at[0] == 0.0
    assert not sched.busy[0]


@pytest.mark.asyncio
async def test_local_ymicp_429_does_not_pause_globally_and_tracks_non_429_origin(
    monkeypatch, caplog
):
    _configure_fast_convergence(
        monkeypatch, concurrency=1, max_rounds=2, zero_progress_rounds=2
    )
    monkeypatch.setattr(miit.settings, "miit_api_url", "http://ymicp.test:16181")

    class _Local429Client:
        async def get(self, *_args, **_kwargs):
            return httpx.Response(
                200,
                json={
                    "code": 429,
                    "message": "ICP 本地共享冷却中",
                    "retry_after": 0.01,
                    "upstream_rate_limited": False,
                    "rate_limit_origin": "local_shared_cooldown",
                },
            )

    monkeypatch.setattr(miit.httpx, "AsyncClient", lambda **_kw: type(
        "_Ctx", (), {
            "__aenter__": lambda self: asyncio.sleep(0, result=_Local429Client()),
            "__aexit__": lambda self, *a: asyncio.sleep(0),
        }
    )())

    repo = _ConvRepo(1)
    miit._icp_cooldowns.clear()
    try:
        with caplog.at_level(logging.WARNING, logger="app.miit"):
            errors = await asyncio.wait_for(
                miit.collect_icp(repo, uuid4(), ["仅本地冷却企业"]), 5
            )
    finally:
        miit._icp_cooldowns.clear()

    assert len(errors) == 1
    assert "HTTP 429：" not in errors[0]
    assert "非上游 429" in errors[0]
    failure_logs = [
        json.loads(r.message.split("=", 1)[1])
        for r in caplog.records
        if r.message.startswith("icp_company_failure=")
    ]
    assert failure_logs
    assert failure_logs[-1]["error_origin"] == "local_shared_cooldown"
    assert failure_logs[-1]["upstream_429"] is False
    assert not any(r.message.startswith("icp_task_pause=") for r in caplog.records)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_factory,expected_origin,expected_upstream",
    [
        (lambda: miit.IcpRateLimited(0.01, upstream=True), "upstream_429", True),
        (lambda: miit.IcpRateLimited(0.01, upstream=False), "local_shared_cooldown", False),
        (lambda: miit.IcpWafBlocked("当前访问疑似黑客攻击（创宇盾）"), "waf_blocked", False),
        (lambda: miit.IcpEgressConnectFailed("代理出口连接失败：ProxyError"), "proxy_error", False),
        (lambda: miit.IcpPageTimeout("请求超时（不超过 45 秒）"), "page_timeout", False),
    ],
)
async def test_failure_origin_attribution_is_explicit(
    monkeypatch, caplog, exc_factory, expected_origin, expected_upstream
):
    _configure_fast_convergence(monkeypatch, concurrency=1, max_rounds=1, zero_progress_rounds=1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_RATE_LIMIT_MAX_PAUSES", 0)

    async def fake_fetch(*_a, **_kw):
        raise exc_factory()

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    repo = _ConvRepo(1)
    miit._icp_cooldowns.clear()
    try:
        with caplog.at_level(logging.WARNING, logger="app.miit"):
            errors = await asyncio.wait_for(
                miit.collect_icp(repo, uuid4(), ["归因企业"]), 3
            )
    finally:
        miit._icp_cooldowns.clear()

    assert len(errors) == 1
    logs = [
        json.loads(r.message.split("=", 1)[1])
        for r in caplog.records
        if r.message.startswith("icp_company_failure=")
    ]
    assert len(logs) == 1
    assert logs[0]["error_origin"] == expected_origin
    assert logs[0]["upstream_429"] is expected_upstream


@pytest.mark.asyncio
async def test_route_wait_decoupled_from_80s_active_company_budget_and_timeout_has_distinct_origin(
    monkeypatch, caplog
):
    _configure_fast_convergence(monkeypatch, concurrency=2)
    monkeypatch.setattr(miit, "ICP_COMPANY_TIMEOUT_SECONDS", 0.25)
    monkeypatch.setattr(miit, "ICP_ROUTE_WAIT_TIMEOUT_SECONDS", 1.0)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)

    async def fake_fetch(client, name, page, **kwargs):
        if name == "A":
            await asyncio.sleep(0.18)
            return {"rows": [_row("A")], "pages": 1, "total": 1}
        await asyncio.sleep(0.05)
        return {"rows": [_row("B")], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    real_acq = miit._IcpProxyPoolScheduler.acquire
    b_delayed = False

    async def slow_acq_for_b(self, preferred_index=None, **kwargs):
        nonlocal b_delayed
        if not b_delayed:
            b_delayed = True
        else:
            await asyncio.sleep(0.28)
        return await real_acq(self, preferred_index, **kwargs)

    monkeypatch.setattr(miit._IcpProxyPoolScheduler, "acquire", slow_acq_for_b)
    repo = _ConvRepo(1)
    assert await asyncio.wait_for(miit.collect_icp(repo, uuid4(), ["A", "B"]), 5) == []
    assert repo.final_state("B")[0] == "complete"

    async def stalled_acquire(self, preferred_index=None, **kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(miit._IcpProxyPoolScheduler, "acquire", stalled_acquire)
    monkeypatch.setattr(miit, "ICP_ROUTE_WAIT_TIMEOUT_SECONDS", 0.04)
    monkeypatch.setattr(miit, "ICP_COMPANY_TIMEOUT_SECONDS", 1.0)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="app.miit"):
        errors = await asyncio.wait_for(
            miit.collect_icp(_ConvRepo(1), uuid4(), ["卡路由企业"]), 3
        )
    assert len(errors) == 1
    assert "路由超时" in errors[0]
    assert "HTTP 429" not in errors[0]
    assert "查询总预算" not in errors[0]
    failure_logs = [
        json.loads(r.message.split("=", 1)[1])
        for r in caplog.records
        if r.message.startswith("icp_company_failure=")
    ]
    assert failure_logs[-1]["error_origin"] == "route_wait_timeout"


@pytest.mark.asyncio
async def test_slow_cold_auth_page_does_not_defer_proxy_for_60s(monkeypatch):
    _configure_fast_convergence(monkeypatch, concurrency=1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    calls = []

    async def slow_diag_fetch(client, name, page, **kwargs):
        calls.append((page, kwargs["route_proxy"]))
        return {
            "rows": [_row(name, page - 1)],
            "pages": 2,
            "total": 2,
            "diagnostics": {
                "page_kind": "cold" if page == 1 else "warm",
                "elapsed_seconds": 25.0 if page == 1 else 2.0,
                "timings_ms": {"auth_ms": 18000 if page == 1 else 0},
            },
        }

    monkeypatch.setattr(miit, "_fetch_page", slow_diag_fetch)
    repo = _ConvRepo(1)
    started = asyncio.get_running_loop().time()
    errors = await asyncio.wait_for(miit.collect_icp(repo, uuid4(), ["冷握手多页"]), 2)
    elapsed = asyncio.get_running_loop().time() - started
    assert errors == []
    assert elapsed < 1.0
    assert len(calls) == 2 and calls[0][1] == calls[1][1]


@pytest.mark.asyncio
async def test_warmup_completes_before_query_uses_route(monkeypatch):
    """Warmup must finish or signal on_lane_ready before live /query/web runs on the route."""
    _configure_fast_convergence(monkeypatch, concurrency=2)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    timeline: list[tuple[str, str]] = []

    async def fake_warmup(client, proxies, *, run_id=None, on_lane_ready=None, skip_route=None):
        route = proxies[0]
        timeline.append(("warmup_start", route))
        await asyncio.sleep(0.05)
        timeline.append(("warmup_done", route))
        if on_lane_ready is not None:
            await on_lane_ready(0)
        return {"requested": len(proxies), "warmed": len(proxies), "reused": 0, "failed": 0, "skipped": 0}

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        timeline.append(("query", route))
        return {"rows": [_row(name)], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_warmup_ready_proxies", fake_warmup)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    repo = _ConvRepo(2)
    assert await asyncio.wait_for(miit.collect_icp(repo, uuid4(), ["A", "B"]), 3) == []
    for route in {r for kind, r in timeline if kind == "query"}:
        warm_done_idx = timeline.index(("warmup_done", route))
        first_query_idx = timeline.index(("query", route))
        assert warm_done_idx < first_query_idx


@pytest.mark.asyncio
async def test_adaptive_convergence_completes_100_percent_under_heavy_transient_faults(
    monkeypatch, caplog
):
    """24 companies experiencing waves of 500/122/504/local-cooldown and one 429-isolated exit converge 100%."""
    _configure_fast_convergence(
        monkeypatch, concurrency=4, max_rounds=12, zero_progress_rounds=3
    )
    attempts: dict[str, int] = {}

    async def chaos_fetch(client, name, page, **kwargs):
        idx = int(name.split("-")[1])
        route = kwargs["route_proxy"]
        n = attempts.get(name, 0) + 1
        attempts[name] = n
        required_wave = 1 + (idx % 5)  # needs 1..5 total attempts -> up to 4 retry rounds
        if "proxy0.test" in route and n == 1:
            # Repeated real upstream 429 isolates proxy0; proxies 1..3 keep converging the batch.
            raise miit.IcpRateLimited(0.01, upstream=True)
        if n < required_wave:
            fault = (idx + n) % 4
            if fault == 0:
                raise miit.IcpPageError("HTTP 500 瞬态服务错误")
            if fault == 1:
                raise miit.IcpWafBlocked("当前访问疑似黑客攻击（创宇盾）", delay=0.01)
            if fault == 2:
                raise miit.IcpPageTimeout("请求超时（不超过 45 秒）")
            raise miit.IcpRateLimited(0.01, upstream=False)
        return {"rows": [_row(name)], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_fetch_page", chaos_fetch)
    names = [f"企业-{i}" for i in range(24)]
    repo = _ConvRepo(4)
    miit._icp_cooldowns.clear()
    try:
        with caplog.at_level(logging.INFO, logger="app.miit"):
            errors = await asyncio.wait_for(
                miit.collect_icp(repo, uuid4(), names), 15
            )
    finally:
        miit._icp_cooldowns.clear()

    assert errors == []
    assert all(repo.final_state(name)[0] == "complete" for name in names)
    assert len(repo.cache_writes) == 24
    summary = [
        json.loads(r.message.split("=", 1)[1])
        for r in caplog.records
        if r.message.startswith("icp_convergence_summary=")
    ][-1]
    assert summary["completed"] == 24
    assert summary["failed"] == 0
    assert summary["convergence_rounds"] == 4


@pytest.mark.asyncio
async def test_company_avoids_previously_failed_route_and_absorbs_runtime_route(
    monkeypatch,
):
    _configure_fast_convergence(
        monkeypatch, concurrency=2, max_rounds=8, zero_progress_rounds=5
    )
    monkeypatch.setattr(miit, "ICP_RUNTIME_ROUTE_REFRESH_SECONDS", 0.01)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.005)
    repo = _DynamicRepo(["http://proxy0.test:8080"])
    seen_routes: list[str] = []

    async def route_aware_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        seen_routes.append(route)
        if "proxy0.test" in route:
            if len(seen_routes) >= 2 and len(repo.dynamic_routes) < 2:
                # Publish a new healthy route during convergence; runtime refresh picks it up.
                repo.dynamic_routes = [
                    "http://proxy0.test:8080",
                    "http://proxy1.test:8080",
                ]
                await asyncio.sleep(0.02)
            raise miit.IcpPageError("HTTP 521：旧节点瞬态不可用")
        return {"rows": [_row(name)], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_fetch_page", route_aware_fetch)
    errors = await asyncio.wait_for(
        miit.collect_icp(repo, uuid4(), ["动态扩容企业"]), 5
    )
    assert errors == []
    assert any("proxy1.test" in route for route in seen_routes)
    assert repo.final_state("动态扩容企业")[0] == "complete"


@pytest.mark.asyncio
async def test_scheduler_avoid_budgets_prefers_healthy_alternative_then_falls_back():
    sched = miit._IcpProxyPoolScheduler(
        ["http://p0.test:8080", "http://p1.test:8080"],
        request_limit=5,
        pause_seconds=8.0,
        min_interval_seconds=0.0,
    )
    route, idx, _ = await sched.acquire(avoid_budgets={0})
    assert idx == 1 and route == "http://p1.test:8080"
    await sched.release(idx)

    # Single-route pool with avoid_budgets={0} falls back immediately without stalling
    single = miit._IcpProxyPoolScheduler(
        ["http://p0.test:8080"],
        request_limit=5,
        pause_seconds=8.0,
        min_interval_seconds=0.0,
    )
    route, idx, _ = await asyncio.wait_for(
        single.acquire(avoid_budgets={0}, avoid_wait_seconds=1.0), 0.2
    )
    assert idx == 0 and route == "http://p0.test:8080"


@pytest.mark.asyncio
async def test_circuit_breakers_zero_progress_streak_reset_max_rounds_max_seconds_isolation_and_cancel(
    monkeypatch,
):
    # 1. Zero-progress streak resets when a round makes progress, then stops after 2 zero-progress rounds.
    _configure_fast_convergence(
        monkeypatch, concurrency=1, max_rounds=10, zero_progress_rounds=2
    )
    c_seen = {"n": 0}

    async def progress_then_zero(client, name, page, **kwargs):
        if name == "C":
            c_seen["n"] += 1
            if c_seen["n"] == 2:
                return {"rows": [_row("C")], "pages": 1, "total": 1}
        raise miit.IcpPageError("HTTP 521 持续失败")

    monkeypatch.setattr(miit, "_fetch_page", progress_then_zero)
    errors = await asyncio.wait_for(
        miit.collect_icp(_ConvRepo(1), uuid4(), ["B", "C"]), 5
    )
    assert len(errors) == 1
    assert "企业尝试 4 次" in errors[0]
    assert "连续 2 轮尾部收敛零进展，触发熔断停止" in errors[0]

    # 2. ICP_CONVERGENCE_MAX_ROUNDS stops even while progress keeps happening each round.
    _configure_fast_convergence(
        monkeypatch, concurrency=4, max_rounds=2, zero_progress_rounds=10
    )
    remaining_names = {"E1", "E2", "E3", "E4"}
    seen_counts: dict[str, int] = {}

    async def staggered_fetch(client, name, page, **kwargs):
        seen_counts[name] = seen_counts.get(name, 0) + 1
        threshold = {"E1": 1, "E2": 2, "E3": 3, "E4": 4}[name]
        if seen_counts[name] < threshold:
            raise miit.IcpPageError("HTTP 500 瞬态")
        remaining_names.discard(name)
        return {"rows": [_row(name)], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_fetch_page", staggered_fetch)
    errors = await asyncio.wait_for(
        miit.collect_icp(_ConvRepo(2), uuid4(), ["E1", "E2", "E3", "E4"]), 5
    )
    assert len(errors) == 1
    assert "自适应尾部收敛达到 2 轮安全上限" in errors[0]
    assert remaining_names == {"E4"}

    # 3. ICP_CONVERGENCE_MAX_SECONDS hard wall-time circuit breaker.
    _configure_fast_convergence(
        monkeypatch, concurrency=1, max_rounds=20, zero_progress_rounds=20, max_seconds=0.05
    )

    async def slow_progress(client, name, page, **kwargs):
        await asyncio.sleep(0.04)
        if name == "S1":
            return {"rows": [_row("S1")], "pages": 1, "total": 1}
        raise miit.IcpPageError("HTTP 500 瞬态")

    monkeypatch.setattr(miit, "_fetch_page", slow_progress)
    errors = await asyncio.wait_for(
        miit.collect_icp(_ConvRepo(1), uuid4(), ["S1", "S2"]), 3
    )
    assert len(errors) == 1
    assert "安全上限" in errors[0]

    # 4. All active egresses isolated by repeated real upstream 429s trips isolation breaker cleanly.
    _configure_fast_convergence(
        monkeypatch, concurrency=1, max_rounds=10, zero_progress_rounds=5
    )
    monkeypatch.setattr(miit, "ICP_RATE_LIMIT_MAX_PAUSES", 10)

    async def repeated_real_429(client, name, page, **kwargs):
        raise miit.IcpRateLimited(0.01, upstream=True)

    monkeypatch.setattr(miit, "_fetch_page", repeated_real_429)
    miit._icp_cooldowns.clear()
    try:
        errors = await asyncio.wait_for(
            miit.collect_icp(_ConvRepo(1), uuid4(), ["全429企业"]), 5
        )
    finally:
        miit._icp_cooldowns.clear()
    assert len(errors) == 1
    assert "重复真实 HTTP 429 在本轮被隔离" in errors[0]

    # 5. Cancellation exits cleanly and immediately without hanging.
    _configure_fast_convergence(monkeypatch, concurrency=1, max_rounds=20)
    in_flight = asyncio.Event()

    async def blocked_fetch(client, name, page, **kwargs):
        in_flight.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(miit, "_fetch_page", blocked_fetch)
    task = asyncio.create_task(miit.collect_icp(_ConvRepo(1), uuid4(), ["取消企业"]))
    await asyncio.wait_for(in_flight.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 1)
