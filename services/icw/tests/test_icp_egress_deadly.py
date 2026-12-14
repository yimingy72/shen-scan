"""Which ICP page failure is allowed to quarantine an exit.

Real incident (2026-12, 203.0.113.10:8001, 70 socks5 exits, one run of 2547
companies): a plain ``HTTP 429：ICP 共享冷却中；retry_after=…`` does not contain
创宇盾, so the old ``deadly=not waf_hit`` rule counted it as proof of death.
Together with page timeouts and failure counts left over from the previous run,
all 70 exits were quarantined inside nine minutes; the remaining 2546 companies
then failed in 0.03 s each without sending a single page request.

These tests pin the replacement rule: only a connection-level failure (the exit
itself cannot be reached) may count toward ``dead``. Everything else downgrades
the exit to ``suspect`` and reroutes.
the exit downgrades the exit to ``suspect`` and reroutes.
"""
import asyncio
from uuid import uuid4

import httpx
import pytest

from app import miit
from app.proxy_pool import ProxyConnectionError, ProxyPoolError
from proxy_helpers import proxy_config


class _FakeLoop:
    """Weak-referenceable clock so ``_icp_cooldowns`` can key on it."""

    def __init__(self):
        self.now = 100.0
        self.waits: list[float] = []

    def time(self) -> float:
        return self.now


@pytest.fixture
def virtual_time(monkeypatch):
    loop = _FakeLoop()

    async def sleep(seconds):
        loop.waits.append(seconds)
        loop.now += seconds

    monkeypatch.setattr(miit.asyncio, "get_running_loop", lambda: loop)
    monkeypatch.setattr(miit.asyncio, "sleep", sleep)
    return loop


class _Repo:
    def __init__(self, proxies=1):
        self.proxies = proxies
        self.results = []
        self.cache_writes = []
        self.companies = []

    async def get_runtime_config(self):
        return proxy_config(self.proxies)

    async def upsert_entity(self, provider, external_id, name, payload):
        return uuid4()

    async def add_result(self, *args):
        self.results.append(args)

    async def upsert_icp_company_cache(self, *args):
        self.cache_writes.append(args)

    async def update_icp_company(self, *args, **kwargs):
        self.companies.append((args, kwargs))


# --- the classification table ----------------------------------------------


@pytest.mark.parametrize(
    "error, fatal",
    [
        # Business answers from a reachable exit: reroute, never quarantine.
        (miit.IcpPageError("HTTP 429：ICP 共享冷却中；retry_after=60"), False),
        (miit.IcpPageError("HTTP 429：ICP 请求频率受限，等待共享冷却"), False),
        (miit.IcpRateLimited(8), False),
        (miit.IcpEntryCooling(8), False),
        (miit.IcpWafBlocked("当前访问已被创宇盾拦截"), False),
        (miit.IcpPageError("HTTP 403"), False),
        (miit.IcpPageError("HTTP 500"), False),
        (miit.IcpPageError("HTTP 521：上游 Web 服务不可用"), False),
        (miit.IcpPageError("当前访问已被创宇盾拦截"), False),
        (miit.IcpPageError("请求超时（不超过 90 秒）"), False),
        (miit.IcpPageError("请求硬超时（不超过 20 秒）"), False),
        (miit.IcpPageError("ICP 接口返回非 JSON"), False),
        (miit.IcpEgressUnavailable("全部失效"), False),
        # Connection-level proof: the exit itself is unreachable.
        (miit.IcpEgressConnectFailed("代理出口连接失败：ConnectError"), True),
        (miit.IcpPageError("HTTP 请求异常：ConnectError"), True),
        (miit.IcpPageError("HTTP 请求异常：ConnectTimeout"), True),
        (miit.IcpPageError("HTTP 请求异常：ProxyError"), True),
        (miit.IcpPageError("代理 TCP 连接失败或超时"), True),
    ],
)
def test_only_connection_level_failures_are_deadly(error, fatal):
    assert miit.egress_failure_is_connect_level(error) is fatal


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("connect failed", request=httpx.Request("GET", "http://x")),
        httpx.ConnectTimeout("connect timed out", request=httpx.Request("GET", "http://x")),
        httpx.ProxyError("proxy handshake failed", request=httpx.Request("GET", "http://x")),
    ],
)
async def test_page_transport_failure_becomes_a_typed_connect_failure(error):
    class Client:
        async def get(self, *args, **kwargs):
            raise error

    with pytest.raises(miit.IcpEgressConnectFailed) as raised:
        await miit._fetch_page(Client(), "测试企业", 1)
    assert miit.egress_failure_is_connect_level(raised.value) is True


# --- 1 / 2: throttles and timeouts downgrade instead of killing -------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "detail",
    [
        "HTTP 429：ICP 共享冷却中；retry_after=60",
        "HTTP 429：ICP 请求频率受限，等待共享冷却",
        "请求超时（不超过 20 秒）",
        "HTTP 403",
        "HTTP 500",
    ],
)
async def test_repeated_business_failures_never_quarantine_the_exit(
    monkeypatch, virtual_time, detail,
):
    created = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    page_calls = []

    async def failing_page(client, name, pageno, **kwargs):
        page_calls.append(name)
        raise miit.IcpPageError(detail)

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: None)
    monkeypatch.setattr(miit, "_fetch_page", failing_page)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_TIMEOUT_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_egress_failure_threshold", 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    # Six companies on one exit: six times the old rule's "proof of death".
    errors = await miit.collect_icp(_Repo(1), uuid4(), [f"C{index}" for index in range(6)])

    # Every company was actually attempted (no exit was quarantined) ...
    assert page_calls == [f"C{index}" for index in range(6)]
    assert errors  # each company still reports the page failure
    assert "出口均已失效" not in errors[0]
    scheduler = created[0]
    # ... and the single exit is still selectable, only downgraded.
    assert scheduler.health[0].consecutive_failures == 0
    assert scheduler.health[0].state == "suspect"
    assert scheduler.live_egress_count() == 1


# --- 3: only real connect failures accumulate toward dead -------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        miit.IcpEgressConnectFailed("代理出口连接失败：ConnectError"),
        miit.IcpPageError("HTTP 请求异常：ProxyError"),
        ProxyConnectionError("代理 TCP 连接失败或超时"),
    ],
)
async def test_three_connect_failures_quarantine_that_exit(virtual_time, error):
    async def probe(route):
        raise AssertionError("a failed page must not wait for a probe")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2, probe=probe,
    )
    for _ in range(2):
        _, index, generation = await scheduler.acquire(0)
        await scheduler.release(index)
        await scheduler.rotate(index, generation, failed=True,
                               deadly=miit.egress_failure_is_connect_level(error))
        assert scheduler.health[0].state == "suspect"
        assert scheduler.health[0].consecutive_failures <= 2

    _, index, generation = await scheduler.acquire(0)
    await scheduler.release(index)
    await scheduler.rotate(index, generation, failed=True,
                           deadly=miit.egress_failure_is_connect_level(error))
    assert scheduler.health[0].state == "dead"
    assert scheduler.health[0].consecutive_failures == 3
    assert scheduler.live_egress_count() == 1

    # The quarantine is per exit: the second exit still routes.
    route, index, _ = await scheduler.acquire(0)
    assert route == "http://b.test:8080"
    await scheduler.release(index)


# --- 4: failure counts decay -----------------------------------------------


@pytest.mark.asyncio
async def test_failure_count_decays_after_the_configured_window(virtual_time):
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2,
        failure_decay_seconds=300,
        probe=lambda route: asyncio.sleep(0),
    )

    async def fail_once():
        _, index, generation = await scheduler.acquire(0)
        await scheduler.release(index)
        await scheduler.rotate(index, generation, failed=True)

    await fail_once()
    await fail_once()
    assert scheduler.health[0].consecutive_failures == 2

    # Still inside the window: two failures remain two failures.
    virtual_time.now += 299
    assert scheduler.health_snapshot()[0]["consecutive_failures"] == 2

    # One second later the stale count is forgotten; the next failure is the
    # first of a new window instead of instantly reaching the threshold.
    virtual_time.now += 2
    assert scheduler.health_snapshot()[0]["consecutive_failures"] == 0
    await fail_once()
    assert scheduler.health[0].consecutive_failures == 1
    assert scheduler.health[0].state == "suspect"
    assert scheduler.live_egress_count() == 1


@pytest.mark.asyncio
async def test_a_stale_count_from_the_previous_run_does_not_kill_the_exit(virtual_time):
    """The 03:24 run died one second after its probe finished."""
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2,
        failure_decay_seconds=300,
        probe=lambda route: asyncio.sleep(0),
    )
    for _ in range(2):
        _, index, generation = await scheduler.acquire(0)
        await scheduler.release(index)
        await scheduler.rotate(index, generation, failed=True)
    assert scheduler.health[0].consecutive_failures == 2

    # Next run, five minutes later: the first 429 is failure one, not three.
    virtual_time.now += 300
    _, index, generation = await scheduler.acquire(0)
    await scheduler.release(index)
    await scheduler.rotate(index, generation, failed=True, deadly=False)
    assert scheduler.health[0].consecutive_failures == 0
    assert scheduler.health[0].state == "suspect"
    assert scheduler.live_egress_count() == 1


# --- the incident shape: a 429 storm must not wipe the pool --------------


@pytest.mark.asyncio
async def test_a_429_storm_cannot_wipe_a_70_exit_pool(monkeypatch, virtual_time):
    """Scale model of the 03:24 run: 6 exits, 60 companies, only plain 429s.

    Before the fix the first 3 failures of each exit quarantined it, and every
    company after that failed without a page request. Now all 60 companies are
    attempted and all 6 exits stay selectable.
    """
    created = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    page_calls = []

    async def throttled_page(client, name, pageno, **kwargs):
        page_calls.append(name)
        raise miit.IcpPageError("HTTP 429：ICP 共享冷却中；retry_after=8")

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: None)
    monkeypatch.setattr(miit, "_fetch_page", throttled_page)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 6)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_TIMEOUT_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_COOLDOWN_MAX_REQUEUES", 0)
    monkeypatch.setattr(miit.settings, "icp_egress_failure_threshold", 3)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    names = [f"企业{index:03d}" for index in range(60)]
    errors = await miit.collect_icp(_Repo(6), uuid4(), names)

    assert len(errors) == 1
    assert "出口均已失效" not in errors[0]
    # Every company reached a page attempt, and no exit was ever quarantined.
    assert sorted(page_calls) == sorted(names)
    scheduler = created[0]
    assert scheduler.live_egress_count() == 6
    assert all(health.state != "dead" for health in scheduler.health)
    assert all(health.consecutive_failures == 0 for health in scheduler.health)


# --- 5: an all-dead pool self-heals through one full probe ------------------


@pytest.mark.asyncio
async def test_all_dead_pool_reprobes_every_exit_and_keeps_routing(virtual_time):
    probes = []

    async def probe(route):
        probes.append(route)
        if route == "http://b.test:8080":
            return
        raise ProxyConnectionError("代理 TCP 连接失败或超时")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    for index in (0, 1):
        for _ in range(3):
            _, claimed, generation = await scheduler.acquire(index)
            await scheduler.release(claimed)
            await scheduler.rotate(claimed, generation, failed=True,
                                   deadly=True)
    assert scheduler.live_egress_count() == 0

    # Instead of failing every queued company, the pool is re-probed once and
    # the answering exit goes straight back into routing.
    route, index, _ = await scheduler.acquire()
    assert route == "http://b.test:8080"
    assert sorted(probes) == ["http://a.test:8080", "http://b.test:8080"]
    assert scheduler.live_egress_count() == 1
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_each_new_death_episode_gets_its_own_full_sweep(virtual_time):
    probes = []

    async def probe(route):
        probes.append(route)

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=2, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=1, probe=probe,
    )

    async def kill_all():
        for _ in range(2):
            _, claimed, generation = await scheduler.acquire(0)
            await scheduler.release(claimed)
            await scheduler.rotate(claimed, generation, failed=True, deadly=True)

    await kill_all()
    route, index, _ = await scheduler.acquire()
    assert route == "http://a.test:8080"
    await scheduler.release(index)
    assert len(probes) == 1
    assert scheduler.recovery_swept == 0

    # A later, unrelated mass death is a new episode: it must not inherit the
    # previous sweep's "already probed" verdict.
    await kill_all()
    route, index, _ = await scheduler.acquire()
    assert route == "http://a.test:8080"
    assert len(probes) == 2
    assert scheduler.live_egress_count() == 1
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_all_dead_pool_error_reports_how_many_exits_were_reprobed(virtual_time):
    async def probe(route):
        raise ProxyConnectionError("代理 TCP 连接失败或超时")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=2, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    for index in (0, 1):
        for _ in range(2):
            _, claimed, generation = await scheduler.acquire(index)
            await scheduler.release(claimed)
            await scheduler.rotate(claimed, generation, failed=True, deadly=True)

    with pytest.raises(miit.IcpEgressUnavailable) as raised:
        await scheduler.acquire()
    message = str(raised.value)
    assert "出口均已失效" in message
    assert "已重新探测 2 个出口，均不可用" in message

    # The sweep result is reused for the next queued company instead of
    # probing both exits again.
    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()


@pytest.mark.asyncio
async def test_upfront_probe_failure_reports_the_reprobe_count(monkeypatch):
    probed = []

    async def failing_probe(route):
        probed.append(route)
        raise ProxyConnectionError("代理 TCP 连接失败或超时")

    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: failing_probe)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    # Every exit is dead after its first connection-level probe failure; then
    # the run must give up once with the re-probe count instead of sending
    # thousands of page requests into an empty pool.
    monkeypatch.setattr(miit.settings, "icp_egress_failure_threshold", 1)

    errors = await miit.collect_icp(_Repo(2), uuid4(), ["A", "B"])
    assert len(errors) == 1
    assert "已重新探测 2 个出口，均不可用" in errors[0]
    assert probed  # both exits were probed before the run gave up


# --- probe failures: TCP counts, HTTP layer does not -----------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error, counts",
    [
        (ProxyConnectionError("代理 TCP 连接失败或超时"), True),
        (ProxyPoolError("代理访问工信部超时（8 秒）"), False),
        (ProxyPoolError("代理访问工信部返回 HTTP 403"), False),
    ],
)
async def test_probe_failure_only_counts_at_the_tcp_layer(
    monkeypatch, virtual_time, error, counts,
):
    async def probe(route):
        raise error

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=1, recovery_seconds=600, success_threshold=1,
        probe=probe,
    )
    summary = await scheduler.probe_routes()
    assert summary["failed"] == 1
    assert scheduler.health[0].consecutive_failures == (1 if counts else 0)
    assert scheduler.health[0].state == ("dead" if counts else "suspect")
    assert scheduler.live_egress_count() == (0 if counts else 1)


# --- 6: an upstream 429 cools an exit, it never retires it ----------------


ROUTES_70 = [f"socks5://10.0.0.{index}:1080" for index in range(70)]


async def _kill_every_exit(scheduler, routes):
    for route in routes:
        index = scheduler.routes.index(route)
        for _ in range(scheduler.failure_threshold):
            _, claimed, generation = await scheduler.acquire(index)
            await scheduler.release(claimed)
            await scheduler.rotate(claimed, generation, failed=True, deadly=True)


def _configure_fast_icp_run(monkeypatch, *, concurrency=1, attempts=2, threshold=3):
    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: None)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", concurrency)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", attempts)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_TIMEOUT_RETRIES", 0)
    monkeypatch.setattr(miit, "ICP_COOLDOWN_MAX_REQUEUES", 0)
    monkeypatch.setattr(miit.settings, "icp_egress_failure_threshold", threshold)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)


def _capture_schedulers(monkeypatch):
    created = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    return created


@pytest.mark.asyncio
async def test_upstream_429_defers_one_exit_and_keeps_it_selectable(
    monkeypatch, virtual_time,
):
    """One 429 pushes ``cooldown_until`` by Retry-After; it does not retire."""
    created = _capture_schedulers(monkeypatch)
    calls = []
    throttled = False

    async def page(client, name, pageno, **kwargs):
        nonlocal throttled
        calls.append(name)
        if not throttled:
            throttled = True
            raise miit.IcpRateLimited(8, upstream=True)
        return {"rows": [], "pages": 1, "total": 0}

    _configure_fast_icp_run(monkeypatch, concurrency=1, attempts=2)
    monkeypatch.setattr(miit, "_fetch_page", page)

    errors = await miit.collect_icp(_Repo(1), uuid4(), ["A"])

    assert errors == []
    assert calls == ["A", "A"]
    scheduler = created[0]
    # Virtual clock starts at 100; the advertised Retry-After was 8 seconds.
    assert scheduler.cooldown_until[0] == pytest.approx(108)
    assert scheduler.live_egress_count() == 1
    assert scheduler.health[0].state != "dead"
    assert scheduler.health[0].consecutive_failures == 0
    # The cooldown expired, so the same exit is selectable again.
    route, index, _ = await scheduler.acquire()
    assert route == "http://proxy0.test:8080"
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_a_429_storm_over_70_exits_never_empties_the_pool(monkeypatch, virtual_time):
    """One-off 429s stay live; only repeated real offenders are isolated."""
    created = _capture_schedulers(monkeypatch)
    calls = []
    sent_routes = set()
    sent_at = {}
    per_route = {}

    async def page(client, name, pageno, **kwargs):
        calls.append(name)
        sent_routes.add(kwargs['route_proxy'])
        route = kwargs['route_proxy']
        per_route[route] = per_route.get(route, 0) + 1
        assert virtual_time.time() >= sent_at.get(route, 0) + 8
        sent_at[route] = virtual_time.time()
        raise miit.IcpRateLimited(8, upstream=True)

    _configure_fast_icp_run(monkeypatch, concurrency=10, attempts=1)
    # Lift the separate run-wide cooldown cap so every company really reaches
    # a page and gets its own 429; the egress pool must survive all of them.
    monkeypatch.setattr(miit, "ICP_RATE_LIMIT_MAX_PAUSES", 100)
    monkeypatch.setattr(miit, "_fetch_page", page)
    names = [f"C{index}" for index in range(60)]

    errors = await miit.collect_icp(_Repo(70), uuid4(), names)

    assert sorted(calls) == sorted(names)
    assert errors and "出口均已失效" not in errors[0]
    assert "429" in errors[0]
    scheduler = created[0]
    isolated = {scheduler.budget_indices[scheduler.routes.index(route)] for route, count in per_route.items() if count >= 2}
    assert scheduler.rate_limit_isolated == isolated
    assert scheduler.live_egress_count() == len(ROUTES_70) - len(isolated) > 0
    assert all(health.state != "dead" for health in scheduler.health)
    assert all(health.consecutive_failures == 0 for health in scheduler.health)
    cooled = [until for until in scheduler.cooldown_until if until > 0]
    # The hot session set may legally reuse an entrance after its cooldown;
    # it no longer walks sixty different cold entrances for sixty companies.
    assert len(cooled) == len(sent_routes)
    assert all(until >= 108 for until in cooled)
    # No run-level retirement state survives the 429 wave.
    assert not hasattr(scheduler, "disabled")
    assert not hasattr(scheduler, "retire")


@pytest.mark.asyncio
async def test_repeated_429_cooldowns_never_remove_a_70_exit_pool(virtual_time):
    """Acceptance 2 at scheduler level: 20 throttle rounds, zero deaths."""
    scheduler = miit._IcpProxyPoolScheduler(
        list(ROUTES_70), 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=1, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=lambda route: asyncio.sleep(0),
    )

    for _ in range(20):
        for index in range(len(ROUTES_70)):
            await scheduler.defer(index, 8)
        assert scheduler.live_egress_count() == len(ROUTES_70)
        assert all(health.state != "dead" for health in scheduler.health)
        assert all(
            until == pytest.approx(virtual_time.now + 8)
            for until in scheduler.cooldown_until
        )
        virtual_time.now += 8

    route, index, _ = await scheduler.acquire()
    assert route in ROUTES_70
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_unavailable_error_names_only_connection_level_death(virtual_time):
    """A 429 cannot reach this error path any more: only dead exits can."""
    async def probe(route):
        raise ProxyConnectionError("代理 TCP 连接失败或超时")

    scheduler = miit._IcpProxyPoolScheduler(
        list(ROUTES_70), 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=1, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    await _kill_every_exit(scheduler, ROUTES_70)

    with pytest.raises(miit.IcpEgressUnavailable) as raised:
        await scheduler.acquire()
    message = str(raised.value)
    assert "连续失败达到阈值" in message
    assert "已重新探测 70 个出口，均不可用" in message
    assert "429" not in message
    assert "隔离" not in message


@pytest.mark.asyncio
async def test_sweep_revives_only_the_dead_exit_that_answered(virtual_time):
    async def probe(route):
        if route == "http://b.test:8080":
            # Reachable but a business answer: not death, and not proof either.
            raise ProxyPoolError("代理访问工信部返回 HTTP 403")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=1, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    await _kill_every_exit(scheduler, ["http://a.test:8080", "http://b.test:8080"])
    assert scheduler.live_egress_count() == 0

    route, index, _ = await scheduler.acquire()
    assert route == "http://a.test:8080"
    await scheduler.release(index)
    assert scheduler.health[0].state == "healthy"
    assert scheduler.health[1].state == "dead"
    assert scheduler.live_egress_count() == 1


@pytest.mark.asyncio
async def test_run_keeps_querying_when_a_429_wave_cools_the_pool_mid_sweep(monkeypatch):
    """A 429 wave during the sweep must not fail every queued company.

    Two exits die from connect-level page failures, the sweep probes both and
    both answer, and a 429 wave cools them while that sweep is finishing. The
    run must wait out the short cooldown and keep handing out lanes, not report
    「已重新探测 2 个出口，均不可用」.
    """
    pages: list[str] = []
    cools: list[int] = []

    class CoolingScheduler(miit._IcpProxyPoolScheduler):
        async def _probe_indices(self, indices, **kwargs):
            summary = await super()._probe_indices(indices, **kwargs)
            if self.recovery_sweep_running and not cools:
                # In-flight page requests come back with an upstream 429.
                for index in range(len(self.routes)):
                    cools.append(index)
                    await self.defer(index, 0.01)
            return summary

    async def probe(route):
        return None

    async def page(client, name, pageno, **kwargs):
        pages.append(name)
        if len(pages) <= 2:
            raise miit.IcpPageError("HTTP 请求异常：ConnectError")
        return {"rows": [], "pages": 1, "total": 0}

    _configure_fast_icp_run(monkeypatch, concurrency=2, attempts=2, threshold=1)
    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CoolingScheduler)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: probe)
    monkeypatch.setattr(miit, "_fetch_page", page)

    errors = await miit.collect_icp(_Repo(2), uuid4(), ["A", "B"])

    assert cools, "the 429 wave must have cooled the whole pool"
    assert errors == []
    assert len(pages) > 2
