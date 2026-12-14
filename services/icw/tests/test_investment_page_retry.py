"""Investment denial retries: per-page failover, backoff, and provable terminal.

No test reaches Tianyancha. Every request goes through an in-memory transport,
and the shared budget is the small fixture pool unless the test opts into the
isolated PostgreSQL database explicitly.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from app.providers import tianyancha as tyc
from test_investment_attempt_logs import ROUTES, EMPTY, events, provider, setup
from test_shared_investment_budget import budget_database

MANY_ROUTES = ROUTES + [
    "http://user:secret@route-c.invalid:80",
    "http://user:secret@route-d.invalid:80",
]

DENY = {"state": "error", "errorCode": 302004, "message": "未取得数据"}
LOGIN = {"errorCode": 302004, "message": "请登录以使用完整功能"}


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def install_fake_clock(monkeypatch, start: float = 1000.0):
    clock = FakeClock(start)
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds
        await asyncio.sleep(0)

    monkeypatch.setattr(tyc, "_invest_clock", clock)
    monkeypatch.setattr(tyc, "_invest_sleep", fake_sleep)
    return clock, sleeps


def terminal_events(caplog):
    return [
        json.loads(record.getMessage().split(" ", 1)[1])
        for record in caplog.records
        if record.name == tyc.__name__
        and record.getMessage().startswith("tyc_investment_page_terminal ")
    ]


def retry_events(caplog):
    return [
        json.loads(record.getMessage().split(" ", 1)[1])
        for record in caplog.records
        if record.name == tyc.__name__
        and record.getMessage().startswith("tyc_investment_page_retry ")
    ]


@pytest.mark.asyncio
async def test_denied_page_retries_another_exit_and_succeeds(setup, caplog):
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        if sent[-1][0] == tyc.investment_scope(ROUTES[0]):
            return httpx.Response(200, json=LOGIN)
        return httpx.Response(200, json=EMPTY)

    source = provider(handler, sent)
    try:
        assert await source.investments("101") == ([], 0)
        assert [scope for scope, _ in sent] == [
            tyc.investment_scope(ROUTES[0]),
            tyc.investment_scope(ROUTES[1]),
        ]
        assert setup.claims == [scope for scope, _ in sent]
        logs = events(caplog)
        assert len(logs) == len(sent) == 2
        assert logs[0]["denial"] == "login"
        assert logs[0]["message_hash"] and logs[0]["response_kind"] == "login_required"
        assert logs[1]["denial"] is None
        # A 302004/login answer for one page never invents a quota strike.
        assert tyc.investment_quota_strikes(ROUTES[0]) == 0
        assert tyc.investment_cooldown_remaining(ROUTES[0]) > 0
    finally:
        await source.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status,payload,kind,error_code", [
    (200, {"errorCode": "302004"}, "302004", "302004"),
    (401, {}, "http_401", None),
    (403, {}, "http_403", None),
])
async def test_each_denial_shape_is_page_local(
    setup, caplog, status, payload, kind, error_code
):
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        if sent[-1][0] == tyc.investment_scope(ROUTES[0]):
            return httpx.Response(status, json=payload)
        return httpx.Response(200, json=EMPTY)

    source = provider(handler, sent)
    try:
        assert await source.investments("101") == ([], 0)
        assert len(sent) == 2
        first = events(caplog)[0]
        assert first["denial"] == kind
        assert (None if error_code is None else str(first["error_code"])) == error_code
        assert first["http_status"] == status
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_all_denied_round_backoff_then_new_exit_succeeds(
    setup, monkeypatch, caplog
):
    clock, sleeps = install_fake_clock(monkeypatch)
    source = provider(lambda request: httpx.Response(403), [])
    sent: list[tuple[str, dict]] = []
    source._proxy_routes = MANY_ROUTES[:3]

    async def handler(request):
        route = sent[-1][0]
        if route == tyc.investment_scope(MANY_ROUTES[3]):
            return httpx.Response(200, json=EMPTY)
        return httpx.Response(403)

    # Reuse the provider but swap its transport handler and keep the same
    # in-memory route factory.
    def factory(route):
        async def send(request):
            sent.append((tyc.investment_scope(route), json.loads(request.content)))
            return await handler(request)
        return httpx.MockTransport(send)

    source._transport_factory = factory

    async def reschedule(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds
        # The main thread adds a newly verified exit while the page is in its
        # backoff, and the cursor starts the next round at that exit.
        if len(source._proxy_routes) == 3:
            source._proxy_routes = MANY_ROUTES[:4]
            source._proxy_index = 3
        await asyncio.sleep(0)

    monkeypatch.setattr(tyc, "_invest_sleep", reschedule)

    try:
        assert await source.investments("101") == ([], 0)
        assert [scope for scope, _ in sent] == [
            tyc.investment_scope(route) for route in MANY_ROUTES[:4]
        ]
        assert sleeps == [tyc.INVEST_PAGE_RETRY_BASE_SECONDS]
        retries = retry_events(caplog)
        assert [event["delay_seconds"] for event in retries] == [60.0]
        assert retries[0]["denied_routes"] == 3
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_persistent_denial_terminates_with_complete_evidence(
    setup, monkeypatch, caplog
):
    _, sleeps = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        return httpx.Response(200, json=DENY)

    source = provider(handler, sent)
    source._proxy_routes = MANY_ROUTES[:3]
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert not error.retryable
        assert error.reason == "denials_persistent"
        assert error.complete is True
        assert error.attempts == 2 * 3 == len(sent)
        assert sleeps == [tyc.INVEST_PAGE_RETRY_BASE_SECONDS]
        assert len(error.evidence) == 3
        assert {item["scope"] for item in error.evidence} == {
            tyc.investment_scope(route) for route in MANY_ROUTES[:3]
        }
        assert all(item["kind"] == "302004" for item in error.evidence)
        assert all(item["denials_in_window"] == 2 for item in error.evidence)
        assert all(item["message_hash"] for item in error.evidence)

        attempts = events(caplog)
        assert len(attempts) == len(sent) == len(setup.claims) == 6
        assert all(event["denial"] == "302004" for event in attempts)
        assert all(event["message_hash"] for event in attempts)
        [terminal] = terminal_events(caplog)
        assert terminal["reason"] == "denials_persistent"
        assert terminal["complete"] is True
        assert terminal["rounds"] == 2
        assert terminal["physical_attempts"] == 6
        assert terminal["current_routes"] == 3
        assert len(terminal["evidence"]) == 3
        assert "route-a" not in json.dumps(terminal)
    finally:
        await source.close()



@pytest.mark.asyncio
async def test_page_retry_keeps_one_packet_in_flight(setup, monkeypatch):
    install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    active = peak = 0

    async def handler(request):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            await asyncio.sleep(0)
            return httpx.Response(403)
        finally:
            active -= 1

    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted):
            await source.investments("101")
        assert peak == 1
        assert len(sent) == 2 * len(ROUTES)
    finally:
        await source.close()



@pytest.mark.asyncio
async def test_egress_banned_exit_is_reported_as_skipped_at_the_cap(
    setup, monkeypatch, caplog
):
    _, sleeps = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    routes = MANY_ROUTES[:3]
    banned = tyc.investment_scope(routes[0])

    async def handler(request):
        if sent[-1][0] == banned:
            return httpx.Response(419)
        return httpx.Response(403)

    source = provider(handler, sent)
    source._proxy_routes = routes
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        # The 419 exit never denied this page, so it cannot be counted as
        # denial evidence. The page still terminates at the hard wall budget
        # and records the skipped exit with its real HTTP status and reason.
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert error.elapsed_seconds >= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        assert error.rounds <= tyc.INVEST_PAGE_RETRY_MAX_ROUNDS
        assert [item["scope"] for item in error.evidence] == [
            tyc.investment_scope(route) for route in routes[1:]
        ]
        [skipped] = error.skipped
        assert skipped["scope"] == banned
        assert skipped["reason"] == "egress_cooldown"
        assert skipped["http_status"] == 419
        assert skipped["asked_before"] is True
        assert sum(sleeps) >= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        [terminal] = terminal_events(caplog)
        assert terminal["reason"] == "retry_budget_exhausted"
        assert terminal["complete"] is False
        assert terminal["skipped"][0]["http_status"] == 419
    finally:
        await source.close()



@pytest.mark.asyncio
async def test_budget_starvation_terminates_at_the_hard_cap(setup, monkeypatch, caplog):
    _, sleeps = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    real_claim = tyc.reserve_investment_slot
    starved = ROUTES[1]

    async def claim(route, *, limit=None, wait=True):
        if route == starved:
            raise tyc.InvestmentBudgetDeferred(60.0)
        return await real_claim(route, limit=limit, wait=wait)

    monkeypatch.setattr(tyc, "reserve_investment_slot", claim)

    async def handler(request):
        return httpx.Response(200, json=DENY)

    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert error.elapsed_seconds >= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        assert error.rounds <= tyc.INVEST_PAGE_RETRY_MAX_ROUNDS
        # Only the asked exit produced denial evidence; the starved exit is
        # reported as skipped, never as a denial.
        assert [item["scope"] for item in error.evidence] == [
            tyc.investment_scope(ROUTES[0])
        ]
        [skipped] = error.skipped
        assert skipped["scope"] == tyc.investment_scope(starved)
        assert skipped["reason"] == "budget_deferred"
        assert skipped["asked_before"] is False
        assert sum(sleeps) >= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        [terminal] = terminal_events(caplog)
        assert terminal["reason"] == "retry_budget_exhausted"
        assert terminal["complete"] is False
        assert terminal["skipped"][0]["reason"] == "budget_deferred"
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_growing_exit_set_terminates_at_the_hard_cap(
    setup, monkeypatch, caplog
):
    clock, sleeps = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    routes = MANY_ROUTES[:1]
    async def handler(request):
        return httpx.Response(200, json=DENY)

    source = provider(handler, sent)
    source._proxy_routes = list(routes)

    async def grow(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds
        candidate = f"http://user:secret@grow-{len(source._proxy_routes)}.invalid:80"
        if candidate not in source._proxy_routes:
            source._proxy_routes.append(candidate)
        await asyncio.sleep(0)

    monkeypatch.setattr(tyc, "_invest_sleep", grow)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert error.elapsed_seconds >= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        assert error.rounds <= tyc.INVEST_PAGE_RETRY_MAX_ROUNDS
        assert len(source._proxy_routes) > len(routes)
        # Every current exit is classified as either denied evidence or an
        # explicit skip. The newest exit was added during the final backoff and
        # is reported as not_asked instead of being silently dropped.
        all_scopes = {tyc.investment_scope(route) for route in source._proxy_routes}
        assert {
            item["scope"] for item in error.evidence
        } | {
            item["scope"] for item in error.skipped
        } == all_scopes
        assert any(
            item["reason"] == "not_asked" and item["asked_before"] is False
            for item in error.skipped
        )
        [terminal] = terminal_events(caplog)
        assert terminal["reason"] == "retry_budget_exhausted"
        assert terminal["complete"] is False
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_recent_window_uses_absolute_time_not_same_round(
    setup, monkeypatch
):
    clock, sleeps = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        return httpx.Response(200, json=DENY)

    source = provider(handler, sent)
    calls = 0

    async def long_first_sleep(seconds: float) -> None:
        nonlocal calls
        # Advance beyond the observation window once, without attempting a
        # round, so the first denial history becomes stale.
        extra = tyc.INVEST_PAGE_DENIAL_RECENT_SECONDS + 100 if calls == 0 else 0.0
        calls += 1
        sleeps.append(seconds + extra)
        clock.now += seconds + extra
        await asyncio.sleep(0)

    monkeypatch.setattr(tyc, "_invest_sleep", long_first_sleep)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        # Old same-round logic terminated after two rounds. The absolute
        # 10-minute window trims the first denials, so a third full round is
        # required before "persistent" is proven.
        assert error.reason == "denials_persistent"
        assert error.complete is True
        assert error.rounds == 3
        assert sleeps[0] > tyc.INVEST_PAGE_DENIAL_RECENT_SECONDS
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_transport_error_is_bounded_without_page_loop(setup, caplog):
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        raise httpx.ConnectError("fixture connection reset", request=request)

    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.ProviderError):
            await source.investments("101")
        # The generic transport retry is bounded by provider.retries; it never
        # enters the denial page loop or the 8-round/30-minute budget.
        assert len(sent) <= source.retries + 1
        attempts = events(caplog)
        assert attempts and all(event["outcome"] == "transport_error" for event in attempts)
        assert not terminal_events(caplog)
    finally:
        await source.close()



@pytest.mark.asyncio
async def test_deadline_after_transport_blocks_new_claim_and_packet(
    setup, monkeypatch, caplog
):
    clock, _ = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        # The in-flight packet crosses the page deadline, then fails at the
        # transport layer. The next send attempt must not claim or transmit.
        clock.now = 1000.0 + tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS + 1
        raise httpx.ConnectError("crossed the page deadline", request=request)

    source = provider(handler, sent)
    source.retries = 4
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert error.elapsed_seconds > tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        # Exactly the in-flight attempt was claimed and sent; the deadline
        # preflight prevented every later claim and packet.
        assert len(setup.claims) == 1
        assert len(sent) == 1
        assert len(events(caplog)) == 1
        assert not any(event.get("denial") for event in events(caplog))
        assert error.evidence == []
        skipped = {item["scope"]: item for item in error.skipped}
        first = tyc.investment_scope(ROUTES[0])
        second = tyc.investment_scope(ROUTES[1])
        assert skipped[first]["reason"] == "sent_without_denial"
        assert skipped[first]["sent"] is True
        assert skipped[second]["reason"] == "not_asked"
        assert skipped[second]["sent"] is False
    finally:
        await source.close()



@pytest.mark.asyncio
async def test_last_generic_retry_crossing_deadline_ends_page(
    setup, monkeypatch, caplog
):
    clock, _ = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    calls = 0

    async def handler(request):
        nonlocal calls
        calls += 1
        if calls == 5:
            clock.now = 1000.0 + tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS + 1
        raise httpx.ConnectError("last attempt crossed the deadline", request=request)

    source = provider(handler, sent)
    source.retries = 4  # Five generic attempts: the fifth crosses the deadline.
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        # The fifth in-flight attempt still completes and is billed; no sixth
        # claim or packet may follow after its transport error.
        assert len(setup.claims) == 5
        assert len(sent) == 5
        assert len(events(caplog)) == 5
        assert not any(event.get("denial") for event in events(caplog))
        assert error.evidence == []
        assert error.in_flight == []
        assert {item["reason"] for item in error.skipped} == {"sent_without_denial"}
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_inflight_302004_after_deadline_is_marked_not_denial_evidence(
    setup, monkeypatch, caplog
):
    clock, _ = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    denied_route = tyc.investment_scope(ROUTES[0])

    async def handler(request):
        # The response was already in flight when the page expired. It is a
        # real 302004, but it must not become "persistent denial" evidence.
        clock.now = 1000.0 + tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS + 1
        return httpx.Response(200, json=DENY)

    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert error.evidence == []
        assert len(error.in_flight) == 1
        item = error.in_flight[0]
        assert item["scope"] == denied_route
        assert item["kind"] == "302004"
        assert item["http_status"] == 200
        assert item["in_flight_before_deadline"] is True
        skipped = {entry["scope"]: entry for entry in error.skipped}
        assert skipped[denied_route]["reason"] == "in_flight_before_deadline"
        assert skipped[denied_route]["sent"] is True
        assert skipped[denied_route]["asked_before"] is True
        [terminal] = terminal_events(caplog)
        assert terminal["reason"] == "retry_budget_exhausted"
        assert terminal["in_flight_count"] == 1
        assert terminal["in_flight"][0]["in_flight_before_deadline"] is True
        assert terminal["evidence"] == []
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_deadline_bounds_allocation_lock_wait(setup, monkeypatch, caplog):
    install_fake_clock(monkeypatch)
    monkeypatch.setattr(tyc, "INVEST_PAGE_RETRY_MAX_WALL_SECONDS", 0.05)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        raise AssertionError("no packet may leave while the lock wait expires")

    source = provider(handler, sent)
    await source._allocation_lock.acquire()
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await asyncio.wait_for(source.investments("101"), timeout=1)
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert setup.claims == []
        assert sent == []
        assert {item["reason"] for item in error.skipped} == {"not_asked"}
    finally:
        source._allocation_lock.release()
        await source.close()


@pytest.mark.asyncio
async def test_deadline_bounds_budget_wait_without_new_packet(
    setup, monkeypatch, caplog
):
    clock, sleeps = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    call_times: list[float] = []

    async def starved(route, *, limit=None, wait=True):
        call_times.append(clock.now)
        raise tyc.InvestmentBudgetDeferred(10_000.0)

    monkeypatch.setattr(tyc, "reserve_investment_slot", starved)

    async def handler(request):
        raise AssertionError("no packet may leave after the budget wait expires")

    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted) as caught:
            await source.investments("101")
        error = caught.value
        assert error.reason == "retry_budget_exhausted"
        assert error.complete is False
        assert error.elapsed_seconds >= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        # Both exits were checked once before the deadline; the long budget
        # wait was truncated to the remaining page time and no claim happened
        # after the deadline.
        assert len(call_times) == len(ROUTES)
        assert all(
            when < 1000.0 + tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
            for when in call_times
        )
        assert sent == []
        assert sleeps[-1] <= tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
        assert clock.now >= 1000.0 + tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS
    finally:
        await source.close()


@pytest.mark.asyncio
async def test_inflight_response_after_deadline_completes_and_stays_billed(
    setup, monkeypatch, caplog
):
    clock, _ = install_fake_clock(monkeypatch)
    sent: list[tuple[str, dict]] = []
    entered, release = asyncio.Event(), asyncio.Event()

    async def handler(request):
        entered.set()
        await release.wait()
        clock.now = 1000.0 + tyc.INVEST_PAGE_RETRY_MAX_WALL_SECONDS + 1
        return httpx.Response(200, json=EMPTY)

    source = provider(handler, sent)
    task = asyncio.create_task(source.investments("101"))
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        release.set()
        assert await asyncio.wait_for(task, timeout=2) == ([], 0)
        assert len(setup.claims) == len(sent) == 1
        assert terminal_events(caplog) == []  # no page terminal was emitted
    finally:
        release.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await source.close()


@pytest.mark.asyncio
async def test_cancellation_during_backoff_is_prompt(setup, monkeypatch, caplog):
    clock = FakeClock()
    sleeping = asyncio.Event()
    never = asyncio.Event()
    sleeps: list[float] = []

    async def blocking_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds
        sleeping.set()
        await never.wait()

    monkeypatch.setattr(tyc, "_invest_clock", clock)
    monkeypatch.setattr(tyc, "_invest_sleep", blocking_sleep)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        return httpx.Response(403)

    source = provider(handler, sent)
    task = asyncio.create_task(source.investments("101"))
    try:
        await asyncio.wait_for(sleeping.wait(), timeout=2)
        assert len(sent) == len(ROUTES)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(sent) == len(ROUTES)
        assert sleeps == [tyc.INVEST_PAGE_RETRY_BASE_SECONDS]
        assert not terminal_events(caplog)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await source.close()


@pytest.mark.asyncio
async def test_page_retry_respects_shared_budget(budget_database, monkeypatch, caplog):
    install_fake_clock(monkeypatch)
    pool, _, _ = budget_database
    tyc.configure_investment_budget(pool)
    sent: list[tuple[str, dict]] = []

    async def handler(request):
        return httpx.Response(403)

    source = provider(handler, sent)
    try:
        with pytest.raises(tyc.TianyanchaInvestmentPageExhausted):
            await asyncio.wait_for(source.investments("101"), timeout=5)
        assert len(sent) == 2 * len(ROUTES)
        for route in ROUTES:
            assert await pool.fetchval(
                "SELECT used FROM provider_rate_windows WHERE scope=$1",
                tyc.investment_scope(route),
            ) == 2
    finally:
        await source.close()
        tyc.configure_investment_budget(None)
