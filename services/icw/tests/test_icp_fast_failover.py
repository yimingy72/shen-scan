"""Fast egress failover for ICP: dead exits are skipped, sessions rebind at once.

The product rules require the shared PostgreSQL page budget for every business
HTTP request, including proxy detection, so lane probes are exercised through
injected probe callables here instead of real sockets.
"""
import asyncio
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from app import miit, proxy_pool
from app.proxy_pool import ProxyConnectionError, ProxyPoolError
from proxy_helpers import proxy_config


@pytest.fixture
def virtual_time(monkeypatch):
    clock = SimpleNamespace(now=100.0, waits=[])

    async def sleep(seconds):
        clock.waits.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(
        miit.asyncio, "get_running_loop",
        lambda: SimpleNamespace(time=lambda: clock.now),
    )
    monkeypatch.setattr(miit.asyncio, "sleep", sleep)
    return clock


class _Repo:
    def __init__(self, proxies=5):
        self.proxies = proxies
        self.results = []
        self.cache_writes = []

    async def get_runtime_config(self):
        return proxy_config(self.proxies)

    async def upsert_entity(self, provider, external_id, name, payload):
        return uuid4()

    async def add_result(self, *args):
        self.results.append(args)

    async def upsert_icp_company_cache(self, *args):
        self.cache_writes.append(args)

    async def update_icp_company(self, *args, **kwargs):
        pass


async def _fail_times(scheduler, index, times, *, deadly=True):
    for _ in range(times):
        _, claimed, generation = await scheduler.acquire(index)
        await scheduler.release(claimed)
        await scheduler.rotate(claimed, generation, failed=True, deadly=deadly)


# --- egress health state machine -------------------------------------------


@pytest.mark.asyncio
async def test_three_consecutive_failures_quarantine_exit_and_skip_it(virtual_time):
    async def probe(route):  # must not run before the recovery window
        raise AssertionError("probe ran too early")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2, probe=probe,
    )
    await _fail_times(scheduler, 0, 2)
    assert scheduler.health[0].state == "suspect"

    await _fail_times(scheduler, 0, 1)
    assert scheduler.health[0].state == "dead"
    assert scheduler.health[0].consecutive_failures == 3

    # A dead exit is skipped even when the company still prefers it.
    route, index, _ = await scheduler.acquire(0)
    assert route == "http://b.test:8080" and index == 1
    await scheduler.release(index)
    assert scheduler.live_egress_count() == 1


@pytest.mark.asyncio
async def test_one_failed_probe_only_marks_the_exit_suspect(virtual_time):
    async def probe(route):
        raise ProxyPoolError("代理 TCP 连接失败或超时")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    summary = await scheduler.probe_routes()
    assert summary == {"probed": 1, "passed": 0, "failed": 1, "skipped": 0}
    # One blip is not proof of death: the exit stays selectable.
    assert scheduler.health[0].state == "suspect"
    assert scheduler.health[0].consecutive_failures == 1
    route, index, _ = await scheduler.acquire()
    assert route == "http://a.test:8080" and index == 0
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_three_failed_probes_quarantine_only_the_failing_exit(virtual_time):
    async def probe(route):
        if route == "http://a.test:8080":
            raise ProxyPoolError("代理 TCP 连接失败或超时")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    for _ in range(2):
        await scheduler.probe_routes()
    assert scheduler.health[0].state == "suspect"
    assert scheduler.health[1].state == "healthy"

    await scheduler.probe_routes()
    assert scheduler.health[0].state == "dead"
    assert scheduler.health[0].consecutive_failures == 3
    assert scheduler.live_egress_count() == 1
    route, index, _ = await scheduler.acquire()
    assert route == "http://b.test:8080" and index == 1
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_suspect_exit_is_queued_behind_healthy_exits(virtual_time):
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2,
        probe=lambda route: asyncio.sleep(0),
    )
    _, index, generation = await scheduler.acquire(0)
    await scheduler.release(index)
    await scheduler.rotate(0, generation, failed=True)
    assert scheduler.health[0].state == "suspect"

    route, index, _ = await scheduler.acquire()
    assert route == "http://b.test:8080"
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_all_dead_pool_sweeps_every_exit_once_before_failing(virtual_time):
    probes = []

    async def probe(route):
        probes.append((route, virtual_time.now))

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080", "http://b.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    await _fail_times(scheduler, 0, 3)
    await _fail_times(scheduler, 1, 3)
    assert scheduler.live_egress_count() == 0
    assert probes == []

    # Every exit is quarantined: instead of failing the queued companies, the
    # scheduler re-probes the whole pool synchronously and keeps routing when
    # an exit answers again.
    route, index, _ = await scheduler.acquire()
    assert {item[0] for item in probes} == {"http://a.test:8080", "http://b.test:8080"}
    assert scheduler.live_egress_count() == 2
    assert scheduler.health[index].state == "healthy"
    assert scheduler.health[index].consecutive_failures == 0
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_failed_recovery_probe_keeps_exit_dead_and_backs_off(virtual_time):
    calls = []

    async def probe(route):
        calls.append(virtual_time.now)
        raise ProxyConnectionError("代理 TCP 连接失败或超时")

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    await _fail_times(scheduler, 0, 3)

    # The sweep runs immediately and reports that it already re-probed the
    # pool; only then is the run-level error raised.
    with pytest.raises(miit.IcpEgressUnavailable, match="已重新探测 1 个出口，均不可用"):
        await scheduler.acquire()
    assert calls == [100.0]
    assert scheduler.health[0].state == "dead"
    assert scheduler.health[0].probe_failures == 1

    # A second acquire inside the sweep window reuses the result instead of
    # probing the pool again for every queued company.
    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()
    assert calls == [100.0]

    virtual_time.now += 60
    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()
    assert calls == [100.0]
    # The dead exit backs off exponentially (60s * 2 after one failed probe),
    # so the next sweep only happens when it is due again.
    virtual_time.now += 60
    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()
    assert calls == [100.0, 220.0]
    assert scheduler.health[0].probe_failures == 2


@pytest.mark.asyncio
async def test_two_successes_restore_health_after_a_failure(virtual_time):
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2,
        probe=lambda route: asyncio.sleep(0),
    )
    _, index, generation = await scheduler.acquire(0)
    await scheduler.release(index)
    await scheduler.rotate(0, generation, failed=True)
    assert scheduler.health[0].state == "suspect"

    await scheduler.mark_success(0)
    assert scheduler.health[0].consecutive_failures == 0
    assert scheduler.health[0].state == "suspect"

    await scheduler.mark_success(0)
    assert scheduler.health[0].state == "healthy"


@pytest.mark.asyncio
async def test_probe_skips_when_shared_budget_is_cooling(virtual_time):
    from app.icp_budget import IcpProxyCooling

    async def probe(route):
        raise IcpProxyCooling(8)

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5, pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, recovery_seconds=600, success_threshold=2, probe=probe,
    )
    summary = await scheduler.probe_routes(["http://a.test:8080"])
    # A cooling/rate-limited entry is not proof of death and stays selectable.
    assert summary == {"probed": 1, "passed": 0, "failed": 0, "skipped": 1}
    assert scheduler.health[0].state == "healthy"
    route, index, _ = await scheduler.acquire()
    assert route == "http://a.test:8080"
    await scheduler.release(index)


@pytest.mark.asyncio
async def test_skipped_recovery_probe_does_not_hot_loop(virtual_time):
    from app.icp_budget import IcpProxyCooling

    calls = []

    async def probe(route):
        calls.append(route)
        if len(calls) > 5:
            # Fail the test instead of hanging the suite if the loop regresses.
            raise asyncio.CancelledError
        raise IcpProxyCooling(8)

    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5, pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=2, probe=probe,
    )
    await _fail_times(scheduler, 0, 3)

    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()
    assert calls == ["http://a.test:8080"]
    assert scheduler.health[0].last_probe_at == 100.0

    # A skipped probe keeps the exit dead but waits another first-probe window;
    # it must not hot-loop because the probe itself raised.
    virtual_time.now += 59
    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()
    assert calls == ["http://a.test:8080"]

    virtual_time.now += 1
    with pytest.raises(miit.IcpEgressUnavailable):
        await scheduler.acquire()
    assert calls == ["http://a.test:8080", "http://a.test:8080"]


# --- pre-lane probes in the live collect path -------------------------------


@pytest.mark.asyncio
async def test_one_failed_probe_only_downgrades_and_pages_still_run(monkeypatch):
    probed = []

    async def failing_probe(route):
        probed.append(route)
        raise ProxyPoolError("代理 TCP 连接失败或超时")

    async def page(*args, **kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: failing_probe)
    monkeypatch.setattr(miit, "_fetch_page", page)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", lambda *a, **k: asyncio.sleep(0))
    started = time.monotonic()
    errors = await miit.collect_icp(_Repo(1), uuid4(), ["A"])
    elapsed = time.monotonic() - started

    # A single failed probe used to stop the whole run; now it is only a
    # downgrade and the page lane is still used.
    assert errors == []
    assert probed == ["http://proxy0.test:8080"]
    assert elapsed < 1.0


@pytest.mark.asyncio
async def test_failed_probe_keeps_the_run_alive_on_remaining_lanes(monkeypatch):
    routes = []

    async def probe(route):
        if route == "http://proxy0.test:8080":
            raise ProxyPoolError("代理访问工信部超时（8 秒）")

    async def page(client, name, page, **kwargs):
        routes.append(kwargs.get("route_proxy"))
        return {"rows": [], "pages": 1, "total": 0}

    async def warmup(*args, **kwargs):
        return {}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: probe)
    monkeypatch.setattr(miit, "_fetch_page", page)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    assert await miit.collect_icp(_Repo(2), uuid4(), ["A", "B"]) == []
    # A failed probe no longer aborts the run; the healthy lane serves both
    # companies while the suspect exit stays eligible for a retry.
    assert routes
    assert set(routes) <= {"http://proxy0.test:8080", "http://proxy1.test:8080"}
    assert "http://proxy1.test:8080" in routes


# --- fast rebinding after a failed page ------------------------------------


@pytest.mark.asyncio
async def test_retry_uses_ready_lane_while_reserve_warmup_is_pending(monkeypatch):
    reserve_started = asyncio.Event()
    finish_reserve = asyncio.Event()
    other_started = asyncio.Event()
    retried = asyncio.Event()
    calls = []
    reserve_cancelled = asyncio.Event()

    async def warmup(client, routes, **kwargs):
        if routes == ["http://proxy2.test:8080"]:
            reserve_started.set()
            try:
                await finish_reserve.wait()
            finally:
                reserve_cancelled.set()
        await kwargs["on_lane_ready"](0)

    async def page(client, name, page, **kwargs):
        calls.append((name, kwargs["route_proxy"]))
        if name == "A" and sum(item[0] == "A" for item in calls) == 1:
            await other_started.wait()
            raise miit.IcpPageError("fixture failure")
        if name == "B":
            other_started.set()
            await reserve_started.wait()
        else:
            retried.set()
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", True)
    monkeypatch.setattr(miit, "_build_egress_probe", lambda *args: None)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    monkeypatch.setattr(miit, "_fetch_page", page)
    repo = _Repo(3)
    task = asyncio.create_task(miit.collect_icp(repo, uuid4(), ["A", "B"]))
    try:
        await asyncio.wait_for(reserve_started.wait(), 2)
        # The reserve cannot finish, but B's healthy lane can serve A.
        await asyncio.wait_for(retried.wait(), 2)
        assert await asyncio.wait_for(task, 2) == []
        assert [name for name, _ in calls] == ["A", "B", "A"]
        assert calls[-1][1] == calls[1][1]
        assert sorted(row[0] for row in repo.cache_writes) == ["A", "B"]
        assert reserve_cancelled.is_set()
    finally:
        finish_reserve.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_page_failure_unbinds_company_session_and_switches_egress(monkeypatch):
    calls = []

    async def page(client, name, pageno, **kwargs):
        calls.append((kwargs.get("route_proxy"), kwargs.get("session_key")))
        if len(calls) == 1:
            raise miit.IcpPageError("请求超时（不超过 90 秒）")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", page)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    # Warmup streams lanes in the background; wait for all of them here so the
    # retry cannot race a lane that is merely not activated yet.
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    assert await miit.collect_icp(_Repo(2), uuid4(), ["A"]) == []
    assert len(calls) == 2
    # One failed page is enough: a different healthy exit and a brand new
    # YMICP session key (generation rotated), instead of the 180s sticky bind.
    assert calls[0][0] != calls[1][0]
    assert calls[0][1] != calls[1][1]


# --- cold-page failures are not proof of death ------------------------------


def test_failed_page_is_classified_by_elapsed_handshake_time(monkeypatch):
    monkeypatch.setattr(
        miit.asyncio, "get_running_loop",
        lambda: SimpleNamespace(time=lambda: 109.0),
    )
    cold = miit._tag_page_kind(miit.IcpPageError("请求超时"), 100.0)
    warm = miit._tag_page_kind(miit.IcpPageError("请求超时"), 107.0)
    assert cold.page_kind == "cold"
    assert warm.page_kind == "warm"


@pytest.mark.asyncio
@pytest.mark.parametrize("page_kind", ["cold", "warm"])
async def test_page_timeout_never_counts_toward_the_dead_threshold(
    monkeypatch, page_kind,
):
    created = []

    class CapturingScheduler(miit._IcpProxyPoolScheduler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    async def failing_page(client, name, pageno, **kwargs):
        error = miit.IcpPageError("请求超时（不超过 20 秒）")
        error.page_kind = page_kind
        raise error

    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CapturingScheduler)
    monkeypatch.setattr(miit, "_fetch_page", failing_page)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_TIMEOUT_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_egress_failure_threshold", 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    errors = await miit.collect_icp(_Repo(1), uuid4(), ["A"])
    assert errors and "超时" in errors[0]
    assert len(created) == 1
    health = created[0].health[0]
    # A page timeout (cold or warm) is a business-layer failure: the exit is
    # still reachable, so it is only downgraded to suspect. The old rule let a
    # warm timeout quarantine the exit at once (threshold=1).
    assert health.state == "suspect"
    assert health.consecutive_failures == 0


# --- proxy_pool.probe_egress ------------------------------------------------


class _Writer:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def _fake_tcp(monkeypatch):
    writers = []

    async def accept(host, port):
        writer = _Writer()
        writers.append(writer)
        return object(), writer

    monkeypatch.setattr(proxy_pool.asyncio, "open_connection", accept)
    return writers


class _ChallengeClient:
    def __init__(self, status=521, error=None):
        self.status = status
        self.error = error
        self.timeouts = []
        self.calls = 0

    def __call__(self, **kwargs):
        client = self

        class _Context:
            async def __aenter__(self):
                client.timeouts.append(kwargs.get("timeout"))
                return client

            async def __aexit__(self, *args):
                pass

        return _Context()

    async def get(self, url):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return httpx.Response(self.status, request=httpx.Request("GET", url))


@pytest.mark.asyncio
async def test_probe_egress_retries_once_after_a_tcp_blip(monkeypatch):
    connections = []

    async def flaky(host, port):
        connections.append((host, port))
        if len(connections) == 1:
            raise ConnectionRefusedError
        return object(), _Writer()

    monkeypatch.setattr(proxy_pool.asyncio, "open_connection", flaky)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", _ChallengeClient(status=521))
    await proxy_pool.probe_egress(
        "http://proxy.test:8080", connect_timeout=3, http_timeout=8
    )
    assert len(connections) == 2


@pytest.mark.asyncio
async def test_probe_egress_retries_once_after_an_http_blip(monkeypatch):
    _fake_tcp(monkeypatch)

    class Flaky(_ChallengeClient):
        async def get(self, url):
            self.calls += 1
            if self.calls == 1:
                raise httpx.ConnectError(
                    "blip", request=httpx.Request("GET", proxy_pool.ICP_PROBE_URL)
                )
            return httpx.Response(521, request=httpx.Request("GET", url))

    client = Flaky(status=521)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", client)
    await proxy_pool.probe_egress(
        "http://proxy.test:8080", connect_timeout=3, http_timeout=8
    )
    assert client.calls == 2


@pytest.mark.asyncio
async def test_probe_egress_retry_is_budgeted_per_attempt(monkeypatch):
    _fake_tcp(monkeypatch)
    claims = []

    class Flaky(_ChallengeClient):
        async def get(self, url):
            self.calls += 1
            if self.calls == 1:
                raise httpx.ConnectError(
                    "blip", request=httpx.Request("GET", proxy_pool.ICP_PROBE_URL)
                )
            return httpx.Response(521, request=httpx.Request("GET", url))

    @asynccontextmanager
    async def guard():
        claims.append(1)
        yield

    client = Flaky(status=521)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", client)
    await proxy_pool.probe_egress(
        "http://proxy.test:8080",
        connect_timeout=3,
        http_timeout=8,
        http_guard=guard,
    )
    # Proxy detection is business HTTP: the retry must also claim the budget.
    assert client.calls == 2
    assert len(claims) == 2


@pytest.mark.asyncio
async def test_probe_route_retry_success_does_not_count_a_failure(monkeypatch):
    connections = []

    async def flaky(host, port):
        connections.append((host, port))
        if len(connections) == 1:
            raise ConnectionRefusedError
        return object(), _Writer()

    monkeypatch.setattr(proxy_pool.asyncio, "open_connection", flaky)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", _ChallengeClient(status=521))
    scheduler = miit._IcpProxyPoolScheduler(
        ["http://a.test:8080"], 5,
        pause_seconds=0, min_interval_seconds=0,
        failure_threshold=3, probe_first_seconds=60, recovery_seconds=600,
        success_threshold=1, probe=miit._probe_egress_route,
    )
    summary = await scheduler.probe_routes()
    assert summary == {"probed": 1, "passed": 1, "failed": 0, "skipped": 0}
    assert scheduler.health[0].consecutive_failures == 0
    assert scheduler.health[0].state == "healthy"


@pytest.mark.asyncio
async def test_probe_egress_does_not_retry_a_shared_429(monkeypatch):
    _fake_tcp(monkeypatch)
    client = _ChallengeClient(status=429)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", client)
    with pytest.raises(proxy_pool.IcpSharedRateLimited):
        await proxy_pool.probe_egress(
            "http://proxy.test:8080", connect_timeout=3, http_timeout=8
        )
    assert client.calls == 1


@pytest.mark.asyncio
async def test_probe_egress_stops_on_tcp_failure_without_http(monkeypatch):
    attempts = []

    async def refuse(host, port):
        attempts.append((host, port))
        raise ConnectionRefusedError

    def http_must_not_start(**kwargs):
        raise AssertionError("HTTP probe must not start after TCP failure")

    monkeypatch.setattr(proxy_pool.asyncio, "open_connection", refuse)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", http_must_not_start)
    with pytest.raises(ProxyPoolError, match="TCP"):
        await proxy_pool.probe_egress(
            "http://proxy.test:8080", connect_timeout=3, http_timeout=8
        )
    # Both attempts failed at the TCP layer, so no HTTP request was sent.
    assert len(attempts) == 2


@pytest.mark.asyncio
async def test_probe_egress_http_timeout_is_bounded_and_marks_unusable(monkeypatch):
    _fake_tcp(monkeypatch)
    client = _ChallengeClient(
        error=httpx.ReadTimeout(
            "read timed out", request=httpx.Request("GET", proxy_pool.ICP_PROBE_URL)
        )
    )
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", client)
    started = time.monotonic()
    with pytest.raises(ProxyPoolError, match="超时"):
        await proxy_pool.probe_egress(
            "http://proxy.test:8080", connect_timeout=3, http_timeout=8
        )
    assert time.monotonic() - started < 1.0
    # Both probe attempts timed out; only then is the probe reported failed.
    assert len(client.timeouts) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 521])
async def test_probe_egress_accepts_homepage_and_challenge(monkeypatch, status):
    _fake_tcp(monkeypatch)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", _ChallengeClient(status=status))
    await proxy_pool.probe_egress("http://proxy.test:8080", connect_timeout=3, http_timeout=8)


@pytest.mark.asyncio
async def test_probe_egress_can_disable_the_retry(monkeypatch):
    _fake_tcp(monkeypatch)
    client = _ChallengeClient(status=403)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", client)
    with pytest.raises(ProxyPoolError, match="HTTP 403"):
        await proxy_pool.probe_egress(
            "http://proxy.test:8080", connect_timeout=3, http_timeout=8, attempts=1
        )
    assert client.calls == 1


@pytest.mark.asyncio
async def test_probe_egress_rejects_unexpected_status(monkeypatch):
    _fake_tcp(monkeypatch)
    monkeypatch.setattr(proxy_pool.httpx, "AsyncClient", _ChallengeClient(status=403))
    with pytest.raises(ProxyPoolError, match="HTTP 403"):
        await proxy_pool.probe_egress("http://proxy.test:8080", connect_timeout=3, http_timeout=8)


# --- shared-budget wiring ---------------------------------------------------


def test_proxy_budget_scopes_use_the_same_keys_as_ymicp():
    config = {
        "manual_proxies": [
            {"id": "m1", "scheme": "http", "host": "p.test", "port": 8080,
             "username": "", "password": "", "enabled": True, "status": "ok"},
            {"id": "m2", "scheme": "http", "host": "q.test", "port": 8081,
             "username": "", "password": "", "enabled": False, "status": "ok"},
        ],
        "proxy_pool_nodes": [{"id": "n1", "url": "socks5://r.test:1080", "status": "active"}],
    }
    assert miit._proxy_budget_scopes(config) == {
        "http://p.test:8080": "proxy:m1",
        "socks5://r.test:1080": "proxy:n1",
    }


def test_egress_probe_is_skipped_without_a_shared_budget_pool(monkeypatch):
    monkeypatch.setattr(miit.settings, "icp_probe_enabled", True)
    assert miit._build_egress_probe(object(), {}) is None
