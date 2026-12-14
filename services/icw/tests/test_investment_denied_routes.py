"""Page-local investment denials and the pre-lock ticket barrier.

The old task-wide route pause is gone: one refused page must not stop every
other investment page on that exit. What remains is the ordering guarantee
from the previous fix: a denial writes its page pause and exit cooldown before
waiting for the allocation lock, so a reservation already queued for a ticket
cannot send after the denial response.
"""
import asyncio
import json

import httpx
import pytest

from app.providers import tianyancha as tyc
from test_investment_attempt_logs import ROUTES, EMPTY, events, provider, setup
from test_shared_investment_budget import budget_database


class TrackingLock(asyncio.Lock):
    """Count reservations queued behind the provider's allocation lock."""

    def __init__(self):
        super().__init__()
        self.waiters = 0
        self.waiting = asyncio.Event()
        self.two_waiters = asyncio.Event()

    async def acquire(self):
        if self.locked():
            self.waiters += 1
            self.waiting.set()
            if self.waiters >= 2:
                self.two_waiters.set()
        return await super().acquire()


class GatedPool:
    """Delegate to the isolated PostgreSQL pool, gating one claim call."""

    def __init__(self, pool, gate_call=2):
        self.pool = pool
        self.gate_call = gate_call
        self.calls = 0
        self.claiming = asyncio.Event()
        self.release = asyncio.Event()

    async def fetchrow(self, sql, *args):
        self.calls += 1
        if self.calls == self.gate_call:
            self.claiming.set()
            await self.release.wait()
        return await self.pool.fetchrow(sql, *args)

    async def execute(self, *args):
        return await self.pool.execute(*args)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def install_clock(monkeypatch):
    clock = FakeClock()
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds
        await asyncio.sleep(0)

    monkeypatch.setattr(tyc, "_invest_clock", clock)
    monkeypatch.setattr(tyc, "_invest_sleep", fake_sleep)
    return clock, sleeps


@pytest.mark.asyncio
async def test_denial_is_page_local_and_other_pages_keep_using_exit(
    setup, monkeypatch
):
    clock, _ = install_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        body = json.loads(request.content)
        if sent[-1][0] == tyc.investment_scope(ROUTES[0]) and body["gid"] == "101":
            return httpx.Response(403)
        return httpx.Response(200, json=EMPTY)

    source = provider(handler, sent)
    try:
        assert await source.investments("101") == ([], 0)
        assert [scope for scope, _ in sent] == [
            tyc.investment_scope(ROUTES[0]),
            tyc.investment_scope(ROUTES[1]),
        ]
        # The denied exit is cooling, but only for a short window and only as
        # a scheduling hint; it is not a task-wide pause.
        clock.now += tyc.INVEST_DENIAL_COOLDOWN_SECONDS + 1
        assert await source.investments("102") == ([], 0)
        assert [scope for scope, _ in sent][2] == tyc.investment_scope(ROUTES[0])
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_denial_is_recorded_before_waiting_for_allocation_lock(
    setup, monkeypatch, caplog
):
    """A reservation queued when the refusal arrives must not buy a ticket."""
    import logging

    caplog.set_level(logging.INFO, logger=tyc.__name__)
    sent: list[tuple[str, dict]] = []
    first_entered, deny, holder_claiming, release_holder = (
        asyncio.Event() for _ in range(4)
    )
    original = setup.fetchrow
    calls = 0

    async def claim(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            # The holder owns the lock and is inside the budget claim.
            holder_claiming.set()
            await release_holder.wait()
        return await original(*args)

    setup.fetchrow = claim

    async def handler(request):
        if json.loads(request.content)["gid"] == "101":
            first_entered.set()
            await deny.wait()
            return httpx.Response(403)
        return httpx.Response(200, json=EMPTY)

    clock = FakeClock()
    sleepers = 0
    both_sleeping = asyncio.Event()
    never = asyncio.Event()

    async def blocking_sleep(seconds: float) -> None:
        nonlocal sleepers
        clock.now += seconds
        sleepers += 1
        if sleepers >= 2:
            both_sleeping.set()
        await never.wait()

    monkeypatch.setattr(tyc, "_invest_clock", clock)
    monkeypatch.setattr(tyc, "_invest_sleep", blocking_sleep)

    source = provider(handler, sent)
    source._proxy_routes = ROUTES[:1]
    allocation = TrackingLock()
    source._allocation_lock = allocation
    first = holder = queued = None
    try:
        first = asyncio.create_task(source.investments("101"))
        await first_entered.wait()
        holder = asyncio.create_task(source.investments("103"))
        await holder_claiming.wait()  # Holder owns the lock and is paying.
        queued = asyncio.create_task(source.investments("102"))
        await allocation.waiting.wait()
        assert allocation.waiters == 1
        deny.set()
        # The refusal writes the cooldown synchronously, then queues for the
        # lock behind the reservation started earlier.
        await allocation.two_waiters.wait()
        assert not first.done()
        release_holder.set()
        # Queued wins the lock first, sees the cooldown, and goes to backoff
        # without a claim or packet. First reaches its own backoff afterwards.
        await asyncio.wait_for(both_sleeping.wait(), timeout=2)
        assert await holder == ([], 0)
        assert calls == len(setup.claims) == len(sent) == 2
        assert [body["gid"] for _, body in sent] == ["101", "103"]
        assert not queued.done() and not first.done()
    finally:
        deny.set()
        release_holder.set()
        for task in (first, holder, queued):
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(
            *(task for task in (first, holder, queued) if task), return_exceptions=True
        )
        await source.close()


@pytest.mark.asyncio
async def test_shared_pg_ticket_barrier_after_denial(
    budget_database, monkeypatch, caplog
):
    """The same pre-lock barrier against the real shared-budget SQL."""
    import logging

    pool, _, _ = budget_database
    caplog.set_level(logging.INFO, logger=tyc.__name__)
    gated = GatedPool(pool)
    tyc.configure_investment_budget(gated)
    sent: list[tuple[str, dict]] = []
    first_entered, deny = asyncio.Event(), asyncio.Event()

    async def handler(request):
        if json.loads(request.content)["gid"] == "101":
            first_entered.set()
            await deny.wait()
            return httpx.Response(403)
        return httpx.Response(200, json=EMPTY)

    clock = FakeClock()
    sleepers = 0
    both_sleeping = asyncio.Event()
    never = asyncio.Event()

    async def blocking_sleep(seconds: float) -> None:
        nonlocal sleepers
        clock.now += seconds
        sleepers += 1
        if sleepers >= 2:
            both_sleeping.set()
        await never.wait()

    monkeypatch.setattr(tyc, "_invest_clock", clock)
    monkeypatch.setattr(tyc, "_invest_sleep", blocking_sleep)

    source = provider(handler, sent)
    source._proxy_routes = ROUTES[:1]
    allocation = TrackingLock()
    source._allocation_lock = allocation
    first = holder = queued = None
    try:
        first = asyncio.create_task(source.investments("101"))
        await first_entered.wait()
        holder = asyncio.create_task(source.investments("103"))
        await gated.claiming.wait()  # Holder owns the lock and is paying.
        queued = asyncio.create_task(source.investments("102"))
        await allocation.waiting.wait()
        assert allocation.waiters == 1
        deny.set()
        await allocation.two_waiters.wait()
        gated.release.set()
        await asyncio.wait_for(both_sleeping.wait(), timeout=2)
        assert await holder == ([], 0)
        assert gated.calls == len(sent) == 2
        assert [body["gid"] for _, body in sent] == ["101", "103"]
        assert await pool.fetchval(
            "SELECT used FROM provider_rate_windows WHERE scope=$1",
            tyc.investment_scope(ROUTES[0]),
        ) == 2
    finally:
        deny.set()
        gated.release.set()
        for task in (first, holder, queued):
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(
            *(task for task in (first, holder, queued) if task), return_exceptions=True
        )
        await source.close()
        tyc.configure_investment_budget(None)


@pytest.mark.asyncio
@pytest.mark.parametrize("status,payload,error,attempts", [
    (429, {}, tyc.ProviderRateLimited, 1),
    (418, {}, tyc.WafBlocked, 1),
    (419, {}, tyc.EgressBanned, 2),
])
async def test_other_refusals_keep_their_old_attempt_shape(
    setup, status, payload, error, attempts
):
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        return httpx.Response(status, json=payload, headers={"Retry-After": "90"})

    source = provider(handler, sent)
    try:
        with pytest.raises(error) as caught:
            await source.investments("101")
        assert len(sent) == attempts
        if status == 429:
            assert caught.value.delay == 90
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_search_denial_does_not_create_investment_page_denial(setup, caplog):
    paths = []

    def handler(request):
        paths.append(request.url.path)
        return httpx.Response(403) if request.url.path == tyc.SEARCH_URL else httpx.Response(200, json=EMPTY)

    source = tyc.AnonymousTianyancha(
        "https://fixture.invalid", retries=0, proxy=ROUTES[:1],
        transport_factory=lambda route: httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(tyc.TianyanchaAccessDenied):
            await source.search("fixture")
        assert await source.investments("101") == ([], 0)
        assert paths == [tyc.SEARCH_URL, tyc.INVEST_URL]
        assert len(setup.claims) == len(events(caplog)) == 1
    finally:
        await source.close()
