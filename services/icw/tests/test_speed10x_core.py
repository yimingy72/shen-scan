import asyncio
from collections import Counter
from uuid import uuid4
from types import SimpleNamespace

import httpx
import pytest

from app import miit
from app.providers import tianyancha as tyc
from app.providers.pagination import all_pages
from proxy_helpers import proxy_config


@pytest.fixture
def budget(monkeypatch):
    tyc.configure_investment_budget(None)
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()
    clock = [1000.0]
    sleeps = []
    monkeypatch.setattr(tyc, "_invest_clock", lambda: clock[0])

    async def sleep(delay):
        sleeps.append(delay)
        clock[0] += delay

    monkeypatch.setattr(tyc, "_invest_sleep", sleep)
    monkeypatch.setattr(tyc, "asyncio", SimpleNamespace(Lock=asyncio.Lock, sleep=lambda _: asyncio.sleep(0)))
    yield clock, sleeps
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()


def provider(routes, sent, fail=False):
    def factory(route):
        def response(request):
            sent.append(route)
            if fail and len(sent) % 3 != 0:
                raise httpx.ConnectError("fixture connection failed", request=request)
            return httpx.Response(200, json={"state": "ok", "data": {"result": [], "total": 0}})
        return httpx.MockTransport(response)
    return tyc.AnonymousTianyancha("https://fixture.test", proxy=routes, transport_factory=factory)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [12, 40])
async def test_healthy_exits_are_fair_on_success_and_each_physical_retry_is_paid(size, budget):
    routes = [f"http://exit{i}.test:8080" for i in range(size)]
    sent = []
    source = provider(routes, sent, fail=True)
    try:
        for _ in range(40):
            await source.investments("root")
        counts = Counter(sent)
        assert set(counts) == set(routes)
        assert max(counts.values()) - min(counts.values()) <= 1
        assert sum(map(len, tyc._invest_sent.values())) == len(sent) == 120
        assert budget[1] == []
        assert source.investment_concurrency == min(max(16, size * 2), tyc.settings.provider_request_concurrency)
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_denied_exit_uses_already_legal_spare_without_waiting(budget):
    routes = ["http://busy.test:8080", "http://free.test:8080"]
    for _ in range(tyc.investment_budget()):
        await tyc.reserve_investment_slot(routes[0])
    sent = []
    source = provider(routes, sent)
    try:
        await source.investments("root")
        assert sent == [routes[1]]
        assert budget[1] == []
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_all_denied_waits_for_earliest_budget_without_allocation_lock(budget, monkeypatch):
    clock, sleeps = budget
    routes = ["http://a.test:8080", "http://b.test:8080"]
    for _ in range(tyc.investment_budget()):
        await tyc.reserve_investment_slot(routes[0])
    clock[0] += 10
    for _ in range(tyc.investment_budget()):
        await tyc.reserve_investment_slot(routes[1])
    clock[0] += 10
    sent = []
    source = provider(routes, sent)

    async def sleep(delay):
        assert not source._allocation_lock.locked()
        sleeps.append(delay)
        clock[0] += delay

    monkeypatch.setattr(tyc, "_invest_sleep", sleep)
    try:
        await source.investments("root")
        assert sleeps == [40]
        assert sent == [routes[0]]
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_budget_wait_releases_physical_request_permit(budget, monkeypatch):
    clock, _ = budget
    route = 'http://busy.test:8080'
    for _ in range(tyc.investment_budget()):
        await tyc.reserve_investment_slot(route)
    sleeping, resume = asyncio.Event(), asyncio.Event()

    async def sleep(delay):
        sleeping.set()
        await resume.wait()
        clock[0] += delay

    monkeypatch.setattr(tyc, '_invest_sleep', sleep)
    monkeypatch.setattr(tyc.settings, 'provider_request_concurrency', 1)
    source = provider([route], [])
    task = asyncio.create_task(source.investments('root'))
    try:
        await asyncio.wait_for(sleeping.wait(), 1)
        # Same provider semaphore, separate non-investment request. This would
        # deadlock if a budget wait retained the sole physical permit.
        assert (await asyncio.wait_for(source._send('GET', '/probe'), 1))['state'] == 'ok'
        resume.set()
        assert await asyncio.wait_for(task, 1) == ([], 0)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await source.close()


@pytest.mark.asyncio
async def test_rolling_pages_refill_before_slow_page_finishes():
    sixth = asyncio.Event()
    active = peak = 0

    async def fetch(page):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            if page == 2:
                await asyncio.wait_for(sixth.wait(), 1)
            if page == 6:
                sixth.set()
            return [tyc.Investment(str(page), str(page), 100, {})], 10
        finally:
            active -= 1

    rows = await all_pages(fetch, label="fixture", page_size=1, concurrency=3)
    assert len(rows) == 10 and peak <= 3


@pytest.mark.asyncio
async def test_icp_first_tested_lane_consumes_and_cancels_unused_probes(monkeypatch):
    probes = []
    cancelled = []

    async def probe(route):
        probes.append(route)
        if "proxy0." not in route:
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled.append(route)
                raise

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(40)

        async def update_icp_company(self, *args, **kwargs):
            pass

    async def page(*args, **kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_build_egress_probe", lambda *_: probe)
    monkeypatch.setattr(miit, "_fetch_page", page)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    assert await asyncio.wait_for(miit.collect_icp(Repo(), uuid4(), ["A", "B"]), 0.8) == []
    assert 1 <= len(probes) <= 2
    assert len(cancelled) == len(probes) - 1


@pytest.mark.asyncio
@pytest.mark.parametrize('reason', ['initial', 'uses', None])
async def test_normal_auth_renewals_do_not_collapse_healthy_capacity(monkeypatch, reason):
    from test_miit import CacheRepo
    captured = []
    controller = miit._IcpLaneController

    class CapturingController(controller):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            captured.append(self)

    async def page(*args, **kwargs):
        await asyncio.sleep(0)
        return {'rows': [], 'pages': 1, 'total': 0,
                'diagnostics': {'page_kind': 'cold', 'auth_reason': reason}}

    monkeypatch.setattr(miit, '_IcpLaneController', CapturingController)
    monkeypatch.setattr(miit, '_fetch_page', page)
    monkeypatch.setattr(miit, 'ICP_WARMUP_ENABLED', False)
    monkeypatch.setattr(miit.settings, 'icp_lane_window', 5)
    monkeypatch.setattr(miit.settings, 'icp_lane_adjust_interval_seconds', 0)
    monkeypatch.setattr(miit.settings, 'icp_proxy_request_gap_seconds', 0)
    monkeypatch.setattr(miit.settings, 'icp_batch_pause_seconds', 0)
    assert await miit.collect_icp(CacheRepo(), uuid4(), [f'company{i}' for i in range(50)]) == []
    assert captured[0].lanes == captured[0].ceiling == 5
    assert captured[0].adjustments == 0
