"""Regression tests for ICW/YMICP crawl resilience and ICP scheduling fixes."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import aiohttp
import httpcore
import httpx
import pytest
import python_socks
import socksio.exceptions

from app import collector, icp_budget, miit
from app.providers import tianyancha as tyc
from app.proxy_pool import ProxyConnectionError, ProxyPoolError, is_connection_failure
from app.proxy_sources import prober
from app.repository import LeaseLost
from proxy_helpers import proxy_config


@pytest.fixture(autouse=True)
def _reset_tyc_and_icp_state():
    tyc.reset_egress_cooldowns()
    tyc.reset_investment_budget()
    tyc.configure_investment_budget(None)
    miit._icp_cooldowns.clear()
    yield
    tyc.reset_egress_cooldowns()
    tyc.reset_investment_budget()
    tyc.configure_investment_budget(None)
    miit._icp_cooldowns.clear()


# ---------------------------------------------------------------------------
# 1. Tianyancha SOCKS5 / proxy protocol exception handling & rotation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_socks_malformed_reply_rotates_proxy_and_retries_successfully(monkeypatch):
    routes = ["socks5://bad-socks.invalid:1080", "http://healthy.invalid:8080"]
    seen: list[str] = []
    rotations: list[str] = []

    def factory(route: str):
        async def handler(request: httpx.Request) -> httpx.Response:
            seen.append(route)
            if route == routes[0]:
                raise socksio.exceptions.ProtocolError("Malformed reply")
            return httpx.Response(
                200,
                json={
                    "state": "ok",
                    "data": {
                        "result": [{"id": "c-1", "name": "子公司一", "percent": "100%"}],
                        "total": 1,
                    },
                },
            )

        return httpx.MockTransport(handler)

    provider = tyc.AnonymousTianyancha(
        "https://fixture.invalid",
        retries=4,
        proxy=routes,
        transport_factory=factory,
    )
    original_rotate = provider._rotate_proxy

    async def tracking_rotate() -> None:
        rotations.append(provider.current_proxy)
        await original_rotate()

    orig_sleep = asyncio.sleep

    async def fast_sleep(_seconds: float) -> None:
        await orig_sleep(0)

    monkeypatch.setattr(provider, "_rotate_proxy", tracking_rotate)
    monkeypatch.setattr(tyc.asyncio, "sleep", fast_sleep)

    try:
        # Non-investment request rotates and retries on healthy route.
        def search_factory(route: str):
            async def handler(request: httpx.Request) -> httpx.Response:
                seen.append(f"search:{route}")
                if route == routes[0]:
                    raise socksio.exceptions.ProtocolError("Malformed reply")
                return httpx.Response(
                    200,
                    json={"state": "ok", "data": {"companyList": [{"id": "root", "name": "根公司"}]}},
                )

            return httpx.MockTransport(handler)

        search_provider = tyc.AnonymousTianyancha(
            "https://fixture.invalid",
            retries=4,
            proxy=routes,
            transport_factory=search_factory,
        )
        orig_search_rotate = search_provider._rotate_proxy

        async def track_search_rotate() -> None:
            rotations.append(search_provider.current_proxy)
            await orig_search_rotate()

        monkeypatch.setattr(search_provider, "_rotate_proxy", track_search_rotate)
        selected, _ = await search_provider.search("根公司")
        assert selected.external_id == "root"
        assert rotations == [routes[0]]
        assert tyc.egress_cooldown_remaining(routes[0]) > 0
        await search_provider.close()

        # Reset cooldown and verify investment request also rotates, cools, and retries page.
        tyc.reset_egress_cooldowns()
        rotations.clear()
        seen.clear()
        rows, total = await provider.investments("root", page=1)
        assert total == 1 and len(rows) == 1 and rows[0].external_id == "c-1"
        assert seen == [routes[0], routes[1]]
        assert len(rotations) == 1
        assert tyc.egress_cooldown_remaining(routes[0]) > 0

        # Subsequent page skips the cooled broken SOCKS5 node altogether.
        seen.clear()
        rows2, total2 = await provider.investments("root", page=2)
        assert total2 == 1 and len(rows2) == 1
        assert seen == [routes[1]]
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_socks_malformed_reply_redacts_proxy_credentials_in_logs_and_errors(monkeypatch, caplog):
    secret_user = "secret-user-item101"
    secret_pass = "super-secret-pass-item101"
    bad_route = f"socks5://{secret_user}:{secret_pass}@bad-socks.invalid:1080"
    good_route = f"http://{secret_user}:{secret_pass}@healthy.invalid:8080"

    def factory(route: str):
        async def handler(_request: httpx.Request) -> httpx.Response:
            raise socksio.exceptions.ProtocolError(f"Malformed reply from {route}")

        return httpx.MockTransport(handler)

    provider = tyc.AnonymousTianyancha(
        "https://fixture.invalid",
        retries=1,
        proxy=[bad_route, good_route],
        transport_factory=factory,
    )
    orig_sleep = asyncio.sleep
    monkeypatch.setattr(tyc.asyncio, "sleep", lambda _s: orig_sleep(0))

    caplog.set_level(logging.WARNING, logger=tyc.__name__)
    try:
        with pytest.raises(tyc.ProviderError) as caught:
            await provider.search("根公司")
        assert secret_user not in str(caught.value)
        assert secret_pass not in str(caught.value)
        assert secret_user not in caplog.text
        assert secret_pass not in caplog.text
        assert "tyc_proxy_protocol_cooldown" in caplog.text
        assert "****@" in caplog.text
    finally:
        await provider.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: socksio.exceptions.ProtocolError("Malformed reply"),
        lambda: python_socks.ProxyError("SOCKS5 handshake rejected"),
        lambda: httpcore.RemoteProtocolError("Malformed reply"),
    ],
)
async def test_verify_tianyancha_maps_socks_and_protocol_errors_to_capability_error(
    monkeypatch, exc_factory
):
    def failing_handler(_request):
        raise exc_factory()

    monkeypatch.setattr(prober, "proxy_http_transport", lambda _route: httpx.MockTransport(failing_handler))
    with pytest.raises(prober.TianyanchaCapabilityError) as caught:
        await prober.verify_tianyancha("socks5://bad.invalid:1080")
    assert caught.value.available is None
    assert "检查未完成" in str(caught.value)


# ---------------------------------------------------------------------------
# 2. Collector isolates single-company unrecoverable errors without cancelling peers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_single_subsidiary_unrecoverable_error_does_not_cancel_concurrent_peers():
    root = tyc.Company("root", "根企业", {})
    started: set[str] = set()
    completed: set[str] = set()
    cancelled: list[str] = []
    barrier = asyncio.Event()

    class MixedProvider:
        id = "tianyancha"
        label = "天眼查"
        investment_concurrency = 8
        failed_company_retries = 0

        async def search(self, _keyword):
            return root, [root]

        async def all_pages(self, fetch):
            return (await fetch(1))[0]

        async def investments(self, company_id: str, page: int):
            if company_id == "root":
                children = [
                    tyc.Investment(f"子公司{i}", f"sub-{i}", 100.0, {})
                    for i in range(6)
                ]
                return children, len(children)
            started.add(company_id)
            if len(started) >= 6:
                barrier.set()
            await barrier.wait()
            if company_id == "sub-0":
                # Simulate an unrecoverable non-ProviderError exception (e.g. raw protocol error).
                raise socksio.exceptions.ProtocolError("Malformed reply")
            try:
                await asyncio.sleep(0.02)
                completed.add(company_id)
            except asyncio.CancelledError:
                cancelled.append(company_id)
                raise
            return [tyc.Investment(f"孙公司-{company_id}", f"grand-{company_id}", 100.0, {})], 1

    class TelemetryRepo:
        def __init__(self):
            self.entities = {}
            self.relationships = []
            self.results = []
            self.stage_states: dict[tuple[str, str], str] = {}

        async def upsert_entity(self, _provider, external_id, *_args):
            return self.entities.setdefault(external_id, uuid4())

        async def add_result(self, *args):
            self.results.append(args)

        async def add_relationship(self, *args):
            self.relationships.append(args)

        async def heartbeat(self, *args, **kwargs):
            pass

        async def record_scan_work(self, _run_id, _kind, stage, key, state):
            self.stage_states[(stage, key)] = state

    repo = TelemetryRepo()
    spec = collector.RunSpec(uuid4(), "根企业", depth=2, holding_percent=51.0, fields=["invest"])
    errors = await collector._collect_one(repo, MixedProvider(), spec)

    assert cancelled == []
    assert completed == {f"sub-{i}" for i in range(1, 6)}
    assert {f"grand-sub-{i}" for i in range(1, 6)} <= set(repo.entities)
    assert repo.stage_states[("investment", "tianyancha:sub-0:1")] == "failed"
    assert repo.stage_states[("_coverage", "tianyancha:sub-0")] == "failed"
    assert all(
        repo.stage_states[("investment", f"tianyancha:sub-{i}:1")] == "succeeded"
        for i in range(1, 6)
    )
    assert len(errors) == 1
    assert "子公司0" in errors[0] and "Malformed reply" in errors[0]


@pytest.mark.asyncio
async def test_collector_does_not_swallow_lease_lost():
    class LeaseLostProvider:
        id = "tianyancha"
        label = "天眼查"
        failed_company_retries = 0

        async def search(self, _keyword):
            root = tyc.Company("root", "根企业", {})
            return root, [root]

        async def all_pages(self, fetch):
            return (await fetch(1))[0]

        async def investments(self, _company_id, _page):
            raise LeaseLost("lost lease")

    class Repo:
        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def heartbeat(self, *_args, **kwargs):
            pass

        async def record_scan_work(self, *_args):
            pass

    spec = collector.RunSpec(uuid4(), "根企业", depth=1, holding_percent=51.0, fields=["invest"])
    with pytest.raises(LeaseLost):
        await collector._collect_one(Repo(), LeaseLostProvider(), spec)


# ---------------------------------------------------------------------------
# 3. YMICP get_token / solve_clearance & query_routes 502 vs 503 attribution
# ---------------------------------------------------------------------------


def _load_ymicp_modules(monkeypatch, *, solve_clearance_fn):
    monkeypatch.setitem(sys.modules, "ujson", json)
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=SimpleNamespace()))
    monkeypatch.setitem(sys.modules, "cachetools", SimpleNamespace(TTLCache=lambda **kw: {}))
    monkeypatch.setitem(sys.modules, "mlog", SimpleNamespace(logger=logging.getLogger("ymicp-test")))
    monkeypatch.setitem(
        sys.modules,
        "load_config",
        SimpleNamespace(
            config=SimpleNamespace(
                system=SimpleNamespace(detail_concurrency=5),
                captcha=SimpleNamespace(enable=False, retry_times=3, save_failed_img=False),
                risk_avoidance=SimpleNamespace(allow_type=["web"], prohibit_suffix=[]),
                history=SimpleNamespace(save_query_history=False),
            )
        ),
    )
    monkeypatch.setitem(sys.modules, "ymicp_jsl", SimpleNamespace(solve_clearance=solve_clearance_fn))
    monkeypatch.setitem(sys.modules, "icp_budget", icp_budget)
    monkeypatch.setitem(sys.modules, "middlewares", SimpleNamespace(jsondump=lambda fn: fn, wj=lambda v: v))

    async def noop(*_args, **_kwargs):
        pass

    async def passthrough(_request, _proxy, _session_key, fn):
        return await fn()

    monkeypatch.setitem(
        sys.modules,
        "ymicp_icp_budget",
        SimpleNamespace(execute_with_budget=passthrough, close_budget=noop, start_budget=noop),
    )

    ymicp_path = Path(__file__).parents[2] / "ymicp/ymicp_patched.py"
    ymicp_spec = importlib.util.spec_from_file_location("ymicp_patched_test", ymicp_path)
    ymicp_mod = importlib.util.module_from_spec(ymicp_spec)
    ymicp_spec.loader.exec_module(ymicp_mod)

    routes_path = Path(__file__).parents[2] / "ymicp/query_routes_patched.py"
    routes_spec = importlib.util.spec_from_file_location("query_routes_patched_test", routes_path)
    routes_mod = importlib.util.module_from_spec(routes_spec)
    routes_spec.loader.exec_module(routes_mod)
    return ymicp_mod, routes_mod


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: aiohttp.ClientOSError(104, "Connection reset by peer"),
        lambda: aiohttp.ServerDisconnectedError("Server disconnected"),
        lambda: ConnectionResetError("Connection reset by peer"),
        lambda: aiohttp.ConnectionTimeoutError("connect timed out"),
    ],
)
async def test_ymicp_get_token_clearance_connect_error_returns_502_not_122(monkeypatch, exc_factory):
    async def failing_clearance(*_args, **_kwargs):
        raise exc_factory()

    ymicp_mod, routes_mod = _load_ymicp_modules(monkeypatch, solve_clearance_fn=failing_clearance)

    class FakeSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

    client = ymicp_mod.beian.__new__(ymicp_mod.beian)
    client._token_cache = {}
    client.token = ""
    client.token_expire = 0
    client.sign = "sign"
    client.url = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/auth"
    client.queryByCondition = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/icpAbbreviateInfo/queryByCondition"
    client.typj = {0: '{"pageNum":"","pageSize":"","unitName":"","serviceType":1}'}
    client._page_sessions = {}
    client._page_sessions_lock = asyncio.Lock()
    client._page_session_limit = 8
    client._auth_start_lock = asyncio.Lock()
    client._next_auth_start = 0.0
    client.check_img_cache = {}
    client.check_img_lock = asyncio.Lock()
    client.get_session = lambda _proxy="": FakeSession()

    # 1. Direct get_token catches clearance connection exception cleanly with proxy_connect_error tag.
    ok, msg, _ = await client.get_token("http://bad-proxy.invalid:8080", "lane-1")
    assert ok is False
    assert getattr(msg, "proxy_connect_error", False) is True
    assert "代理连接失败" in msg

    # 2. ymWeb returns explicit code=502 / proxy_connect_error=True instead of code=122.
    res = await client.ymWeb("测试企业", 1, 10, proxy="http://bad-proxy.invalid:8080", session_key="lane-1")
    assert res["code"] == 502
    assert res.get("proxy_connect_error") is True
    assert "代理连接失败" in res["message"]

    # 3. query_routes.geturl forwards 502 without masking as 503 DB error.
    request = SimpleNamespace(
        match_info={"path": "web"},
        method="GET",
        query={"search": "测试企业", "sessionKey": "lane-1"},
        headers={
            "X-Workbench-Proxy-Url": "http://bad-proxy.invalid:8080",
            "X-Workbench-Proxy-Token": routes_mod.PROXY_CONTROL_TOKEN,
        },
        app={"appth": {"web": client.ymWeb}, "bappth": {}},
    )
    route_res = await routes_mod.geturl(request)
    assert route_res["code"] == 502
    assert route_res.get("proxy_connect_error") is True

    # 4. Real shared-limiter/DB error in query_routes still returns 503.
    async def failing_budget(*_args, **_kwargs):
        raise icp_budget.IcpBudgetError("数据库不可用")

    monkeypatch.setattr(routes_mod, "execute_with_budget", failing_budget)
    db_err_res = await routes_mod.geturl(request)
    assert db_err_res["code"] == 503
    assert "共享限流" in db_err_res["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: TimeoutError("slow upstream response"),
        lambda: aiohttp.SocketTimeoutError("read timed out"),
    ],
)
async def test_ymicp_bare_read_timeout_is_not_classified_as_502_dead_proxy(monkeypatch, exc_factory):
    async def slow_clearance(*_args, **_kwargs):
        raise exc_factory()

    ymicp_mod, _routes_mod = _load_ymicp_modules(monkeypatch, solve_clearance_fn=slow_clearance)

    class FakeSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

    client = ymicp_mod.beian.__new__(ymicp_mod.beian)
    client._token_cache = {}
    client.token = ""
    client.token_expire = 0
    client.sign = "sign"
    client.url = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/auth"
    client.queryByCondition = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api/icpAbbreviateInfo/queryByCondition"
    client.typj = {0: '{"pageNum":"","pageSize":"","unitName":"","serviceType":1}'}
    client._page_sessions = {}
    client._page_sessions_lock = asyncio.Lock()
    client._page_session_limit = 8
    client._auth_start_lock = asyncio.Lock()
    client._next_auth_start = 0.0
    client.check_img_cache = {}
    client.check_img_lock = asyncio.Lock()
    client.get_session = lambda _proxy="": FakeSession()

    ok, msg, _ = await client.get_token("http://slow-proxy.invalid:8080", "lane-1")
    assert ok is False
    assert getattr(msg, "proxy_connect_error", False) is False

    res = await client.ymWeb("测试企业", 1, 10, proxy="http://slow-proxy.invalid:8080", session_key="lane-1")
    assert res["code"] != 502
    assert res.get("proxy_connect_error") is not True


# ---------------------------------------------------------------------------
# 4. MIIT & proxy_pool: 502 connect isolation, code:122 deprioritization, multi-proxy 429
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_miit_fetch_page_maps_ymicp_502_to_deadly_connect_failure():
    class Client:
        async def get(self, *_args, **_kwargs):
            return httpx.Response(
                200,
                json={"code": 502, "proxy_connect_error": True, "message": "代理连接失败（ClientOSError）"},
            )

    with pytest.raises(miit.IcpEgressConnectFailed) as caught:
        await miit._fetch_page(Client(), "测试企业", 1)
    assert miit.egress_failure_is_connect_level(caught.value) is True
    assert is_connection_failure(caught.value) is True


@pytest.mark.asyncio
async def test_miit_repeated_code_122_deprioritizes_cools_and_isolates_bad_proxy():
    routes = ["http://fast-broken.invalid:8080", "http://slow-healthy.invalid:8080"]
    scheduler = miit._IcpProxyPoolScheduler(
        routes,
        10,
        pause_seconds=8.0,
        min_interval_seconds=0.0,
        route_latencies={routes[0]: 100, routes[1]: 4000},
    )
    await scheduler.mark_success(1)

    # Simulate repeated code:122 failures on the nominally fast route[0].
    for _ in range(3):
        route, idx, gen = await scheduler.acquire(0)
        assert idx == 0 and route == routes[0]
        await scheduler.release(idx)
        await scheduler.rotate(idx, gen, failed=True, deadly=False, count_page_failure=True)

    # After 3 failures without success, route[0] is cooled and deprioritized behind healthy route[1].
    now = asyncio.get_running_loop().time()
    assert scheduler.cooldown_until[0] > now
    chosen_route, chosen_idx, _ = await scheduler.acquire()
    assert chosen_idx == 1 and chosen_route == routes[1]
    await scheduler.release(chosen_idx)

    # After reaching the consecutive failure threshold (6) with 0 successes, route[0] is isolated.
    for _ in range(3):
        scheduler.cooldown_until[0] = 0.0
        _, idx, gen = await scheduler.acquire(0)
        await scheduler.release(idx)
        await scheduler.rotate(idx, gen, failed=True, deadly=False, count_page_failure=True)

    assert 0 in scheduler.page_failure_isolated
    assert scheduler.live_egress_count() == 1


@pytest.mark.asyncio
async def test_miit_single_proxy_429_in_multi_proxy_pool_never_freezes_other_exits(monkeypatch):
    calls: list[tuple[str, str]] = []

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        calls.append((name, route))
        if route == "http://proxy0.test:8080":
            raise miit.IcpRateLimited(30.0, upstream=True)
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(3)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 3)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    miit._icp_cooldowns.clear()
    errors = await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["企业A", "企业B", "企业C"]), 2.0)

    assert errors == []
    loop = asyncio.get_running_loop()
    assert miit._icp_cooldowns.get(loop, 0.0) == 0.0
    assert any(route == "http://proxy0.test:8080" for _, route in calls)
    assert any(route in {"http://proxy1.test:8080", "http://proxy2.test:8080"} for _, route in calls)


# ---------------------------------------------------------------------------
# 5. Pre-probe & warmup only activate healthy routes, not failed bad lanes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_and_warmup_failure_does_not_blindly_activate_bad_lanes(monkeypatch):
    bad_routes = {f"http://proxy{i}.test:8080" for i in range(4)}
    healthy_route = "http://proxy4.test:8080"
    dispatched: list[str] = []
    created_schedulers: list[miit._IcpProxyPoolScheduler] = []

    real_sched = miit._IcpProxyPoolScheduler

    def capture_sched(*args, **kwargs):
        sched = real_sched(*args, **kwargs)
        created_schedulers.append(sched)
        return sched

    async def fake_probe(route: str) -> None:
        if route in {"http://proxy0.test:8080", "http://proxy1.test:8080"}:
            raise ProxyConnectionError("代理 TCP 连接失败或超时")

    async def fake_warmup(client, routes, *, run_id=None, on_lane_ready=None, skip_route=None):
        warmed = 0
        failed = 0
        for idx, route in enumerate(routes):
            if route == healthy_route:
                warmed += 1
                if on_lane_ready is not None:
                    await on_lane_ready(idx)
            else:
                failed += 1
                # With _WARMUP_ACTIVATE_ON_FAILURE=False, failed lanes must not notify ready.
                if miit._WARMUP_ACTIVATE_ON_FAILURE.get() and on_lane_ready is not None:
                    await on_lane_ready(idx)
        return {"requested": len(routes), "egresses": len(routes), "warmed": warmed, "reused": 0, "failed": failed, "skipped": 0}

    async def fake_fetch(client, name, page, **kwargs):
        dispatched.append(kwargs["route_proxy"])
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(5)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", capture_sched)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", fake_warmup)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 5)
    monkeypatch.setattr(miit, "ICP_PROBE_CONCURRENCY", 5)
    monkeypatch.setattr(miit, "ICP_WARMUP_CONCURRENCY", 5)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 10.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["企业1", "企业2", "企业3"]), 3.0)
    assert errors == []
    assert set(dispatched) == {healthy_route}
    assert not (set(dispatched) & bad_routes)
    sched = created_schedulers[0]
    assert sched.active_lanes == 1


@pytest.mark.asyncio
async def test_mixed_page_and_rate_limit_isolated_pool_waits_without_busy_spin(monkeypatch):
    clock = SimpleNamespace(now=100.0, sleeps=[])

    async def fake_sleep(seconds: float) -> None:
        clock.sleeps.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(miit.asyncio, "get_running_loop", lambda: SimpleNamespace(time=lambda: clock.now))
    monkeypatch.setattr(miit.asyncio, "sleep", fake_sleep)

    # 1. All exits in page_failure_isolated | rate_limit_isolated with active cooldowns:
    # must sleep exact earliest cooldown once and recover without busy-looping.
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"],
        5,
        pause_seconds=8.0,
        min_interval_seconds=0.0,
        probe=None,
    )
    scheduler.probe_available = False
    scheduler.page_failure_isolated.add(0)
    scheduler.cooldown_until[0] = clock.now + 5.0
    scheduler.rate_limit_isolated.add(1)
    scheduler.cooldown_until[1] = clock.now + 8.0

    route, idx, _ = await asyncio.wait_for(scheduler.acquire(), 1.0)
    assert route == "http://a.test:8080" and idx == 0
    assert clock.sleeps == [5.0]
    await scheduler.release(idx)

    # 2. Probe-enabled mixed isolation where probe fails once on exit 0:
    # probe runs once (not in a tight loop), extends exit 0's cooldown, and sleeps
    # until exit 1's 8s rate-limit cooldown expires.
    clock2 = SimpleNamespace(now=200.0, sleeps=[])
    monkeypatch.setattr(miit.asyncio, "get_running_loop", lambda: SimpleNamespace(time=lambda: clock2.now))

    async def fake_sleep2(seconds: float) -> None:
        clock2.sleeps.append(seconds)
        clock2.now += seconds

    monkeypatch.setattr(miit.asyncio, "sleep", fake_sleep2)
    probes: list[str] = []

    async def failing_probe(route: str) -> None:
        probes.append(route)
        raise ProxyPoolError("HTTP 500 瞬态")

    scheduler2 = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"],
        5,
        pause_seconds=8.0,
        min_interval_seconds=0.0,
        probe_first_seconds=60.0,
        recovery_seconds=600.0,
        probe=failing_probe,
    )
    scheduler2.page_failure_isolated.add(0)
    scheduler2.cooldown_until[0] = 0.0
    scheduler2.rate_limit_isolated.add(1)
    scheduler2.cooldown_until[1] = clock2.now + 8.0

    route2, idx2, _ = await asyncio.wait_for(scheduler2.acquire(), 1.0)
    assert route2 == "http://b.test:8080" and idx2 == 1
    assert probes == ["http://a.test:8080"]
    assert clock2.sleeps == [8.0]
    await scheduler2.release(idx2)


@pytest.mark.asyncio
async def test_probe_passes_but_all_warmups_fail_falls_back_without_unavailable(monkeypatch):
    dispatched: list[str] = []

    async def passing_probe(_route: str) -> None:
        return None

    async def failing_warmup(client, routes, *, run_id=None, on_lane_ready=None, skip_route=None):
        return {
            "requested": len(routes),
            "egresses": len(routes),
            "warmed": 0,
            "reused": 0,
            "failed": len(routes),
            "skipped": 0,
        }

    async def fake_fetch(client, name, page, **kwargs):
        dispatched.append(kwargs["route_proxy"])
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(3)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: passing_probe)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", failing_warmup)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 3)
    monkeypatch.setattr(miit, "ICP_PROBE_CONCURRENCY", 3)
    monkeypatch.setattr(miit, "ICP_WARMUP_CONCURRENCY", 3)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 10.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["企业甲", "企业乙"]), 2.0)
    assert errors == []
    assert len(dispatched) == 2


@pytest.mark.asyncio
async def test_non_retryable_probe_failure_never_enters_fallback(monkeypatch):
    dispatched: list[str] = []

    async def probe_with_403(route: str) -> None:
        if route == "http://proxy0.test:8080":
            raise ProxyPoolError("代理 proxy0.test 访问工信部返回 HTTP 403")
        raise ProxyConnectionError("代理 TCP 连接失败或超时")

    async def fake_fetch(client, name, page, **kwargs):
        dispatched.append(kwargs["route_proxy"])
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(2)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: probe_with_403)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 10.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["企业甲"]), 2.0)
    assert errors == []
    # Only the retryable proxy1 enters fallback; explicit HTTP 403 proxy0 is excluded.
    assert dispatched == ["http://proxy1.test:8080"]


@pytest.mark.asyncio
async def test_two_proxy_pool_caps_pause_to_earliest_pool_cooldown_not_30s(monkeypatch):
    calls: list[tuple[str, str]] = []

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        calls.append((name, route))
        if len(calls) == 1:
            raise miit.IcpRateLimited(0.05, upstream=True)
        if len(calls) == 2:
            raise miit.IcpRateLimited(30.0, upstream=True)
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(2)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    miit._icp_cooldowns.clear()
    errors = await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["企业甲"]), 1.5)
    assert errors == []
    assert len(calls) == 3


# ---------------------------------------------------------------------------
# 6. Item 105: ICP activation rate-limit immunity, TTL recovery, fallback,
#    and Tianyancha progressive protocol / chronic login_required handling
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_icp_probe_shared_rate_limit_never_exhausts_activation(monkeypatch, caplog):
    probe_counts: dict[str, int] = {}
    dispatched: list[str] = []
    a_started = asyncio.Event()
    release_a = asyncio.Event()
    b_dispatched = asyncio.Event()

    async def probe(route: str) -> None:
        probe_counts[route] = probe_counts.get(route, 0) + 1
        if route == "http://proxy1.test:8080" and probe_counts[route] <= 4:
            if probe_counts[route] % 2 == 1:
                raise icp_budget.IcpSharedRateLimited(0.02, upstream=False)
            raise icp_budget.IcpProxyCooling(0.02)

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        dispatched.append(route)
        if route == "http://proxy0.test:8080" and not a_started.is_set():
            a_started.set()
            await release_a.wait()
        if route == "http://proxy1.test:8080":
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(2)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: probe)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 0.02)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS", 0.05)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    caplog.set_level(logging.INFO, logger=miit.__name__)
    task = asyncio.create_task(miit.collect_icp(Repo(), uuid4(), ["企业1", "企业2", "企业3"]))
    try:
        await asyncio.wait_for(a_started.wait(), 2.0)
        await asyncio.wait_for(b_dispatched.wait(), 5.0)
        release_a.set()
        errors = await asyncio.wait_for(task, 5.0)
        assert errors == []
        assert probe_counts["http://proxy1.test:8080"] == 5
        assert "http://proxy1.test:8080" in dispatched
        assert "icp_activation_dropped" not in caplog.text
    finally:
        release_a.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_icp_warmup_local_rate_limit_never_exhausts_and_recovers(monkeypatch, caplog):
    warmup_counts: dict[str, int] = {}
    dispatched: list[str] = []
    a_started = asyncio.Event()
    release_a = asyncio.Event()
    b_dispatched = asyncio.Event()

    def make_transport_handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        proxy_url = payload["proxy_url"]
        warmup_counts[proxy_url] = warmup_counts.get(proxy_url, 0) + 1
        if proxy_url == "http://proxy1.test:8080":
            attempt = warmup_counts[proxy_url]
            if attempt <= 2:
                return httpx.Response(200, json={
                    "code": 429,
                    "message": "ICP 本地共享冷却等待中（非上游 429）；retry_after=0.02",
                    "retry_after": 0.02,
                    "upstream_rate_limited": False,
                    "rate_limit_origin": "local_shared_cooldown",
                })
            if attempt <= 4:
                return httpx.Response(200, json={
                    "code": 503,
                    "proxy_cooling": True,
                    "retry_after": 0.02,
                    "message": "ICP 本地冷却等待中",
                })
        return httpx.Response(200, json={"code": 200})

    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        miit.httpx,
        "AsyncClient",
        lambda *args, **kwargs: real_async_client(
            *args, **{**kwargs, "transport": httpx.MockTransport(make_transport_handler)}
        ),
    )

    async def fake_probe(_route: str) -> None:
        return None

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        dispatched.append(route)
        if route == "http://proxy0.test:8080" and not a_started.is_set():
            a_started.set()
            await release_a.wait()
        if route == "http://proxy1.test:8080":
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(2)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: fake_probe)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 0.02)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS", 0.05)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    caplog.set_level(logging.INFO, logger=miit.__name__)
    task = asyncio.create_task(miit.collect_icp(Repo(), uuid4(), ["企业1", "企业2", "企业3"]))
    try:
        await asyncio.wait_for(a_started.wait(), 2.0)
        await asyncio.wait_for(b_dispatched.wait(), 5.0)
        release_a.set()
        errors = await asyncio.wait_for(task, 5.0)
        assert errors == []
        assert warmup_counts["http://proxy1.test:8080"] == 5
        assert "http://proxy1.test:8080" in dispatched
        assert "icp_activation_dropped" not in caplog.text
    finally:
        release_a.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_icp_activation_exhausted_expires_after_ttl_on_runtime_refresh(monkeypatch, caplog):
    probe_counts: dict[str, int] = {}
    dispatched: list[str] = []
    a_started = asyncio.Event()
    release_a = asyncio.Event()
    b_recovered = asyncio.Event()
    b_healthy = False

    async def probe(route: str) -> None:
        probe_counts[route] = probe_counts.get(route, 0) + 1
        if route == "http://proxy1.test:8080" and not b_healthy:
            raise ProxyConnectionError("代理 TCP 连接失败或超时")

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        dispatched.append(route)
        if route == "http://proxy0.test:8080" and not a_started.is_set():
            a_started.set()
            await release_a.wait()
        if route == "http://proxy1.test:8080":
            b_recovered.set()
        return {"rows": [], "pages": 1, "total": 0}

    cfg = proxy_config(2)
    for row in cfg["manual_proxies"]:
        row["id"] = str(uuid4())

    class Repo:
        async def get_runtime_config(self):
            return cfg

        async def get_proxy_runtime_config(self):
            return cfg

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: probe)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_RUNTIME_ROUTE_REFRESH_SECONDS", 0.04)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 0.02)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS", 0.04)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_EXHAUSTED_TTL_SECONDS", 0.12)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    caplog.set_level(logging.INFO, logger=miit.__name__)
    task = asyncio.create_task(miit.collect_icp(Repo(), uuid4(), ["企业1", "企业2", "企业3"]))
    try:
        await asyncio.wait_for(a_started.wait(), 2.0)
        async with asyncio.timeout(2.0):
            while probe_counts.get("http://proxy1.test:8080", 0) < 3:
                await asyncio.sleep(0.01)
        assert "icp_activation_dropped" in caplog.text
        b_healthy = True
        await asyncio.wait_for(b_recovered.wait(), 2.0)
        release_a.set()
        errors = await asyncio.wait_for(task, 2.0)
        assert errors == []
        assert "icp_activation_exhausted_expired" in caplog.text
        assert "http://proxy1.test:8080" in dispatched
    finally:
        release_a.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_icp_deferred_fallback_activates_when_all_healthy_routes_rate_limit_isolated(monkeypatch):
    dispatched: list[str] = []

    async def passing_probe(_route: str) -> None:
        return None

    async def warmup(client, routes, *, run_id=None, on_lane_ready=None, skip_route=None):
        warmed = 0
        failed = 0
        for idx, route in enumerate(routes):
            if route == "http://proxy0.test:8080":
                warmed += 1
                if on_lane_ready is not None:
                    await on_lane_ready(idx)
            else:
                failed += 1
        return {
            "requested": len(routes),
            "egresses": len(routes),
            "warmed": warmed,
            "reused": 0,
            "failed": failed,
            "skipped": 0,
        }

    async def fake_fetch(client, name, page, **kwargs):
        route = kwargs["route_proxy"]
        dispatched.append(route)
        if route == "http://proxy0.test:8080":
            # Two upstream 429s put proxy0 into rate_limit_isolated.
            raise miit.IcpRateLimited(0.05, upstream=True)
        return {"rows": [], "pages": 1, "total": 0}

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(3)

        async def upsert_entity(self, *_args):
            return uuid4()

        async def add_result(self, *_args):
            pass

        async def upsert_icp_company_cache(self, *_args):
            pass

        async def update_icp_company(self, *_args, **_kwargs):
            pass

    monkeypatch.setattr(miit, "_build_egress_probe", lambda _repo, _cfg: passing_probe)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_PROBE_CONCURRENCY", 3)
    monkeypatch.setattr(miit, "ICP_WARMUP_CONCURRENCY", 3)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 0.02)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS", 0.04)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0.0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0.0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.0)

    errors = await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["企业甲", "企业乙"]), 2.0)
    assert errors == []
    assert any(route in {"http://proxy1.test:8080", "http://proxy2.test:8080"} for route in dispatched)


@pytest.mark.asyncio
async def test_tyc_protocol_error_uses_progressive_cooldown_and_resets_on_success(monkeypatch):
    bad_route = "socks5://bad-proto.invalid:1080"
    good_route = "http://healthy-proto.invalid:8080"
    fail_bad = True

    def factory(route: str):
        async def handler(_request: httpx.Request) -> httpx.Response:
            if route == bad_route and fail_bad:
                raise socksio.exceptions.ProtocolError("Malformed reply")
            return httpx.Response(200, json={
                "state": "ok",
                "data": {"companyList": [{"id": "c1", "name": "示例公司"}]},
            })

        return httpx.MockTransport(handler)

    provider = tyc.AnonymousTianyancha(
        "https://fixture.invalid",
        retries=1,
        proxy=[bad_route, good_route],
        transport_factory=factory,
    )
    orig_sleep = asyncio.sleep
    monkeypatch.setattr(tyc.asyncio, "sleep", lambda _s: orig_sleep(0))

    try:
        # 1st protocol error -> 30s (never 300s)
        await provider.search("示例公司")
        rem1 = tyc.egress_cooldown_remaining(bad_route)
        assert 20.0 < rem1 <= 30.0
        assert tyc.proxy_protocol_strikes(bad_route) == 1

        # 2nd consecutive protocol error -> 60s
        tyc._EGRESS_COOLDOWNS.clear()
        provider._proxy_index = 0
        await provider.search("示例公司")
        rem2 = tyc.egress_cooldown_remaining(bad_route)
        assert 50.0 < rem2 <= 60.0
        assert tyc.proxy_protocol_strikes(bad_route) == 2

        # 3rd consecutive protocol error -> 180s
        tyc._EGRESS_COOLDOWNS.clear()
        provider._proxy_index = 0
        await provider.search("示例公司")
        rem3 = tyc.egress_cooldown_remaining(bad_route)
        assert 170.0 < rem3 <= 180.0
        assert tyc.proxy_protocol_strikes(bad_route) == 3

        # One clean success resets consecutive protocol strikes back to 0 -> next error is 30s.
        tyc._EGRESS_COOLDOWNS.clear()
        provider._proxy_index = 0
        fail_bad = False
        await provider.search("示例公司")
        assert tyc.proxy_protocol_strikes(bad_route) == 0

        fail_bad = True
        provider._proxy_index = 0
        await provider.search("示例公司")
        rem_after_reset = tyc.egress_cooldown_remaining(bad_route)
        assert 20.0 < rem_after_reset <= 30.0
        assert tyc.proxy_protocol_strikes(bad_route) == 1
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_tyc_chronic_login_required_quarantines_deprioritizes_and_avoids_480s_backoff(
    monkeypatch, caplog
):
    bad_login = "http://mustlogin.invalid:8080"
    healthy = "http://healthy.invalid:8080"
    clock = SimpleNamespace(now=1000.0)
    sleeps: list[float] = []
    sent_routes: list[str] = []
    bad_returns_data = False

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds
        await asyncio.sleep(0)

    monkeypatch.setattr(tyc, "_invest_clock", lambda: clock.now)
    monkeypatch.setattr(tyc, "_invest_sleep", fake_sleep)

    def factory(route: str):
        async def handler(_request: httpx.Request) -> httpx.Response:
            sent_routes.append(route)
            if route == bad_login and not bad_returns_data:
                return httpx.Response(200, json={"state": "mustlogin", "message": "请登录"})
            return httpx.Response(200, json={
                "state": "ok",
                "data": {"result": [], "itemTotal": 0},
            })

        return httpx.MockTransport(handler)

    provider = tyc.AnonymousTianyancha(
        "https://fixture.invalid",
        retries=0,
        proxy=[bad_login, healthy],
        transport_factory=factory,
    )
    caplog.set_level(logging.WARNING, logger=tyc.__name__)

    try:
        # Strikes 1 and 2 cool bad_login for 60s; healthy finishes the page immediately.
        for expected_strike in (1, 2):
            tyc._invest_cooldown_until.clear()
            provider._proxy_index = 0
            # Force bad_login to be tried once on page by cooling healthy briefly on strike 2?
            # On strike 1, strikes==0 so cursor 0 picks bad_login first.
            # On strike 2, put healthy in 5s budget deferral? Even simpler: call _send directly or
            # cool healthy <60s so bad_login is picked, wait — let's test direct page failover too!
            if expected_strike == 2:
                # Cool healthy for 10s (short wait), verify bad_login denial does NOT sleep 60s-480s!
                tyc.cool_down_investment_quota(healthy, 10.0)
                sleeps.clear()
                assert await provider.investments("100") == ([], 0)
                assert sleeps == [10.0]
            else:
                assert await provider.investments("100") == ([], 0)
            assert tyc.investment_login_strikes(bad_login) == expected_strike
            assert 45.0 <= tyc.investment_cooldown_remaining(bad_login) <= 60.0

        # When both routes are uncooled and cursor points to bad_login (strikes=2),
        # healthy (strikes=0) is prioritized ahead of bad_login!
        tyc._invest_cooldown_until.clear()
        provider._proxy_index = 0
        sent_routes.clear()
        assert await provider.investments("100") == ([], 0)
        assert sent_routes == [healthy]

        # 3rd consecutive login_required triggers long quarantine (300s) and warning log.
        tyc._invest_cooldown_until.clear()
        tyc.cool_down_investment_quota(healthy, 5.0)
        sleeps.clear()
        assert await provider.investments("100") == ([], 0)
        assert tyc.investment_login_strikes(bad_login) == 3
        assert 290.0 < tyc.investment_cooldown_remaining(bad_login) <= 300.0
        assert "tyc_login_route_quarantined" in caplog.text
        assert sleeps == [5.0]

        # 4th consecutive strike extends quarantine to 600s.
        tyc._invest_cooldown_until.clear()
        tyc.cool_down_investment_quota(healthy, 5.0)
        assert await provider.investments("100") == ([], 0)
        assert tyc.investment_login_strikes(bad_login) == 4
        assert 590.0 < tyc.investment_cooldown_remaining(bad_login) <= 600.0

        # Once bad_login returns clean data, consecutive login strikes reset to 0.
        tyc._invest_cooldown_until.clear()
        tyc.cool_down_investment_quota(healthy, 5.0)
        bad_returns_data = True
        assert await provider.investments("100") == ([], 0)
        assert tyc.investment_login_strikes(bad_login) == 0
    finally:
        await provider.close()
