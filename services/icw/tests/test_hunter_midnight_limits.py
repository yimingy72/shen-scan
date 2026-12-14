"""Two Hunter consumers, UTC rollover and shared throttling; fixture HTTP only."""
from contextlib import asynccontextmanager
from datetime import date

import httpx
import pytest

from app.hunter import hunter_key_scope
from app.hunter_proxy_pool import HunterProxyPoolError, HunterProxyPoolRateLimited, HunterProxyPoolService
from app.subdomain_engine.base import SourceFailure
from app.subdomain_engine.catalog import get_spec
from app.subdomain_engine.registry import get_collector
from app.subdomain_engine.transport import CollectorContext
from test_proxy_sources_postgres import pg_repo

OLD_DAY, NEW_DAY = date(2026, 12, 31), date(2027, 1, 1)


async def two_days(repo, monkeypatch, scope):
    clock = [OLD_DAY]
    async def day():
        return clock[0]
    monkeypatch.setattr(repo, "_hunter_budget_day", day)
    await repo.hunter_budget_observe(scope, 500)
    clock[0] = NEW_DAY
    await repo.hunter_budget_observe(scope, 320)
    assert await repo.reserve_hunter_budget(scope, 80) == NEW_DAY
    next_day = dict(await repo.pool.fetchrow(
        "SELECT * FROM hunter_daily_budgets WHERE scope=$1 AND budget_day=$2", scope, NEW_DAY))
    clock[0] = OLD_DAY
    return clock, next_day


@pytest.mark.asyncio
@pytest.mark.parametrize("consumer", ["pool", "subdomain"])
@pytest.mark.parametrize("kind", ["success", "unbilled", "http_429", "business_429"])
async def test_each_consumer_settles_the_reserved_day_and_shares_429(pg_repo, monkeypatch, consumer, kind):
    key, calls = "fixture-midnight-key", []
    scope = hunter_key_scope(key)
    clock, new_before = await two_days(pg_repo, monkeypatch, scope)
    query = await pg_repo.pool.fetchrow("""INSERT INTO hunter_proxy_queries(syntax,label,pages)
        VALUES('domain="example.test"','fixture',2) RETURNING *""")
    def respond(request):
        assert request.url.path.endswith("/search")  # Existing balances, no extra requests.
        calls.append(request)
        clock[0] = NEW_DAY
        if kind == "success":
            return httpx.Response(200, json={"code": 200, "data": {
                "total": 0, "arr": [], "consume_quota": "消耗权益积分：3"}})
        if kind == "unbilled":
            return httpx.Response(200, json={"code": 40201, "message": "语法最大支持5个或连接符"})
        if kind == "business_429":
            return httpx.Response(200, headers={"Retry-After": "120"},
                json={"code": 429, "message": "rate limited", "retry_after": 180})
        return httpx.Response(429, headers={"Retry-After": "120"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        if consumer == "pool":
            service = HunterProxyPoolService(pg_repo)
            async def settings():
                return {"hunter_key": key}
            @asynccontextmanager
            async def connection():
                yield client
            monkeypatch.setattr(service, "settings", settings)
            monkeypatch.setattr(service, "_hunter_client", connection)
            async def run():
                await service.fetch_query(query, probe_inline=False, background_probe=False)
        else:
            ctx = CollectorContext(get_spec("hunter"), client, {"api_key": key}, pg_repo)
            async def run():
                return [batch async for batch in get_collector("hunter").collect(ctx, "example.test")]
        if kind == "success":
            await run()
        else:
            with pytest.raises(HunterProxyPoolError if consumer == "pool" else SourceFailure) as caught:
                await run()
            if consumer == "subdomain" and "429" in kind:
                assert caught.value.code == "RATE_LIMITED"
                assert caught.value.retry_after == (180 if kind == "business_429" else 120)
    assert len(calls) == 1
    rows = await pg_repo.pool.fetch("SELECT * FROM hunter_daily_budgets WHERE scope=$1 ORDER BY budget_day", scope)
    assert len(rows) == 2 and dict(rows[1]) == new_before  # Even its pending 80 is untouched.
    old = rows[0]
    reserved = 10 if consumer == "pool" else 50
    spent = 3 if kind == "success" else 0 if kind == "unbilled" else reserved
    assert old["budget_day"] == OLD_DAY and old["in_flight"] == 0
    assert old["reserved"] == reserved and old["spent"] == spent and old["remaining"] == 500 - spent
    assert old["confirmed_spent"] == (3 if kind == "success" else 0)
    if consumer == "pool":
        finished = await pg_repo.pool.fetchrow("SELECT * FROM hunter_proxy_queries WHERE id=$1", query["id"])
        assert finished["running_at"] is None and finished["last_run_at"] is not None
        assert bool(finished["last_error"]) == (kind != "success")
    if "429" in kind:
        wait = 180 if kind == "business_429" else 120
        # The other consumer reads this same key row; no sleep or second HTTP.
        delay = await pg_repo.reserve_hunter_slot(scope, 8)
        assert wait - 1 < delay <= wait
        if consumer == "subdomain":
            source_delay = await pg_repo.pool.fetchval("""SELECT EXTRACT(EPOCH FROM cooldown_until-clock_timestamp())
                FROM subdomain_source_state WHERE source_id='hunter'""")
            assert wait - 1 < source_delay <= wait


@pytest.mark.asyncio
@pytest.mark.parametrize("create_new_day", [False, True])
async def test_midnight_balance_snapshot_cannot_create_or_modify_the_new_day(pg_repo, monkeypatch, create_new_day):
    scope, clock = "hunter:snapshot-fixture", [OLD_DAY]
    async def day():
        return clock[0]
    monkeypatch.setattr(pg_repo, "_hunter_budget_day", day)
    await pg_repo.hunter_budget_observe(scope, 500)
    assert await pg_repo.reserve_hunter_budget(scope, 10) == OLD_DAY
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    assert checkpoint.budget_day == OLD_DAY
    clock[0] = NEW_DAY
    if create_new_day:
        await pg_repo.hunter_budget_observe(scope, 320)
        assert await pg_repo.reserve_hunter_budget(scope, 80) == NEW_DAY
    before = [dict(row) for row in await pg_repo.pool.fetch("SELECT * FROM hunter_daily_budgets ORDER BY budget_day")]
    assert await pg_repo.hunter_budget_observe(scope, 999, checkpoint=checkpoint) is False
    after = [dict(row) for row in await pg_repo.pool.fetch("SELECT * FROM hunter_daily_budgets ORDER BY budget_day")]
    assert after == before
    assert await pg_repo.hunter_budget_remaining(scope) == (240 if create_new_day else None)


@pytest.mark.asyncio
async def test_missing_old_day_reservation_is_an_error_and_never_touches_new_day(pg_repo, monkeypatch):
    scope = "hunter:missing-fixture"
    clock, new_before = await two_days(pg_repo, monkeypatch, scope)
    receipt = await pg_repo.reserve_hunter_budget(scope, 10)
    assert receipt == OLD_DAY
    await pg_repo.pool.execute("DELETE FROM hunter_daily_budgets WHERE scope=$1 AND budget_day=$2", scope, OLD_DAY)
    clock[0] = NEW_DAY
    with pytest.raises(RuntimeError, match="原日预留账本不存在"):
        await pg_repo.settle_hunter_budget(scope, 10, budget_day=receipt, consumed_points=0)
    after = dict(await pg_repo.pool.fetchrow("SELECT * FROM hunter_daily_budgets WHERE scope=$1", scope))
    assert after == new_before


@pytest.mark.asyncio
@pytest.mark.parametrize("consumer", ["pool", "subdomain"])
@pytest.mark.parametrize("business", [False, True])
async def test_balance_429_also_sets_key_cooldown_without_a_search_or_reservation(pg_repo, monkeypatch, consumer, business):
    key, calls = "fixture-balance-key", []
    scope = hunter_key_scope(key)
    clock, new_before = await two_days(pg_repo, monkeypatch, scope)
    await pg_repo.pool.execute("DELETE FROM hunter_daily_budgets WHERE scope=$1 AND budget_day=$2", scope, OLD_DAY)
    def respond(request):
        calls.append(request)
        assert request.url.path.endswith("/userInfo")
        clock[0] = NEW_DAY
        return httpx.Response(200 if business else 429, headers={"Retry-After": "120"},
            json={"code": 429, "message": "rate limited"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        if consumer == "pool":
            service = HunterProxyPoolService(pg_repo)
            async def settings():
                return {"hunter_key": key}
            @asynccontextmanager
            async def connection():
                yield client
            monkeypatch.setattr(service, "settings", settings)
            monkeypatch.setattr(service, "_hunter_client", connection)
            with pytest.raises(HunterProxyPoolError, match="429"):
                await service.balance()
        else:
            ctx = CollectorContext(get_spec("hunter"), client, {"api_key": key}, pg_repo)
            with pytest.raises(SourceFailure) as caught:
                _ = [batch async for batch in get_collector("hunter").collect(ctx, "example.test")]
            assert caught.value.code == "RATE_LIMITED" and caught.value.retry_after == 120
    assert len(calls) == 1
    assert dict(await pg_repo.pool.fetchrow("SELECT * FROM hunter_daily_budgets WHERE scope=$1", scope)) == new_before
    assert 119 < await pg_repo.reserve_hunter_slot(scope, 8) <= 120


@pytest.mark.asyncio
async def test_pool_batch_stops_on_429_without_starting_the_next_query(pg_repo, monkeypatch):
    key, calls = "fixture-batch-key", []
    scope = hunter_key_scope(key)
    await pg_repo.hunter_budget_observe(scope, 500)
    queries = await pg_repo.pool.fetch("""INSERT INTO hunter_proxy_queries(syntax,label)
        VALUES('domain="first.example.test"','fixture'),('domain="next.example.test"','fixture') RETURNING *""")
    async def settings():
        return {"hunter_key": key}
    async def listed():
        return queries
    def respond(request):
        calls.append(request)
        return httpx.Response(429, headers={"Retry-After": "120"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        @asynccontextmanager
        async def connection():
            yield client
        service = HunterProxyPoolService(pg_repo)
        monkeypatch.setattr(service, "settings", settings)
        monkeypatch.setattr(service, "_hunter_client", connection)
        monkeypatch.setattr(pg_repo, "list_hunter_proxy_queries", listed)
        with pytest.raises(HunterProxyPoolRateLimited):
            await service.fetch_enabled_queries()
    assert len(calls) == 1
    second = await pg_repo.pool.fetchrow("SELECT * FROM hunter_proxy_queries WHERE id=$1", queries[1]["id"])
    assert second["last_run_at"] is None and second["running_at"] is None
    assert 119 < await pg_repo.reserve_hunter_slot(scope, 8) <= 120
