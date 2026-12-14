"""Cross-process and fallback contracts for the Tianyancha investment budget."""
from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

import app.providers.tianyancha as tianyancha
from app.providers.tianyancha import SharedInvestmentBudget, investment_scope

MIGRATION = (
    Path(__file__).parents[1] / "migrations/045_provider_rate_windows.sql"
)
ROUTE = "http://user:secret@egress.test:8080"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def install_fake_clock(monkeypatch, start: float = 1000.0) -> tuple[FakeClock, list[float]]:
    clock = FakeClock(start)
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(tianyancha, "_invest_clock", clock)
    monkeypatch.setattr(tianyancha, "_invest_sleep", fake_sleep)
    return clock, sleeps


@pytest.fixture(autouse=True)
def _reset_budget():
    tianyancha.configure_investment_budget(None)
    tianyancha.reset_investment_budget()
    yield
    tianyancha.configure_investment_budget(None)
    tianyancha.reset_investment_budget()


@pytest_asyncio.fixture
async def budget_database():
    url = os.getenv("WORKBENCH_TEST_DATABASE_URL", "")
    if not url:
        pytest.skip("set WORKBENCH_TEST_DATABASE_URL to an isolated *_test database")
    assert urlsplit(url).path.endswith("_test"), "refusing to modify a non-test database"
    schema = f"invest_budget_test_{uuid4().hex}"
    admin = await asyncpg.connect(url)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(
        url, min_size=1, max_size=8, server_settings={"search_path": schema}
    )
    try:
        await pool.execute(MIGRATION.read_text())
        yield pool, url, schema
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{schema}" CASCADE')
        await admin.close()


def test_scope_hashes_the_proxy_instead_of_storing_it():
    scope = investment_scope("http://user:secret@egress.test:8080")
    assert scope.startswith("tianyancha:invest:")
    assert "secret" not in scope and "user" not in scope and "egress.test" not in scope
    assert scope == investment_scope("http://user:secret@egress.test:8080")
    assert scope != investment_scope("http://user:secret@other.test:8080")


def test_migration_parses_with_pglast():
    pglast = pytest.importorskip("pglast")
    assert len(pglast.parse_sql(MIGRATION.read_text())) == 4


async def claim_until_denied(limiter, limit=50, max_claims=80):
    for count in range(max_claims):
        granted, _ = await limiter.claim(ROUTE, limit=limit)
        if not granted:
            return count
    raise AssertionError(f"budget never closed after {max_claims} claims")


@pytest.mark.asyncio
async def test_two_limiter_instances_share_one_sliding_window(budget_database):
    pool, url, schema = budget_database
    other_pool = await asyncpg.create_pool(
        url, min_size=1, max_size=8, server_settings={"search_path": schema}
    )
    api = SharedInvestmentBudget(pool)
    worker = SharedInvestmentBudget(other_pool)
    limit = 30
    try:
        results = await asyncio.gather(*(
            (api if index % 2 == 0 else worker).claim(ROUTE, limit=limit)
            for index in range(50)
        ))
        granted = [result for result in results if result[0]]
        denied = [result for result in results if not result[0]]
        assert len(granted) == limit
        assert len(denied) == 20
        assert all(wait > 0 for _, wait in denied)
        used = await pool.fetchval(
            "SELECT used FROM provider_rate_windows WHERE scope=$1", investment_scope(ROUTE)
        )
        assert used == limit
        stored = await pool.fetchval("SELECT scope FROM provider_rate_windows")
        assert "secret" not in stored and "egress.test" not in stored
        granted, wait = await api.claim(ROUTE, limit=limit)
        assert not granted and wait > 0
    finally:
        await other_pool.close()


@pytest.mark.asyncio
async def test_two_bucket_window_suppresses_boundary_burst_and_decays(budget_database):
    pool, _, _ = budget_database
    limiter = SharedInvestmentBudget(pool)
    scope = investment_scope(ROUTE)

    # Fill a 50-request bucket close to its end.
    await pool.execute(
        """INSERT INTO provider_rate_windows(scope, window_start, used, prev_used)
           VALUES($1, clock_timestamp() - interval '59 seconds', 0, 0)""",
        scope,
    )
    assert await claim_until_denied(limiter) == 50

    # 0.1 s past the boundary the old bucket becomes prev_used and still
    # blocks: 50 weighted requests already fill the next window.
    await pool.execute(
        """UPDATE provider_rate_windows
              SET window_start=clock_timestamp() - interval '60.1 seconds'
            WHERE scope=$1""",
        scope,
    )
    granted, wait = await limiter.claim(ROUTE, limit=50)
    # Wait for the decayed estimate, not for the whole 60 s bucket.
    assert not granted and 0 < wait < 5
    row = await pool.fetchrow(
        "SELECT used, prev_used FROM provider_rate_windows WHERE scope=$1", scope
    )
    assert row["used"] == 0 and row["prev_used"] == 50

    # 30 s into the new bucket the previous count has decayed to ~25, so
    # roughly 25 slots open, not the whole 50.
    await pool.execute(
        """UPDATE provider_rate_windows
              SET window_start=clock_timestamp() - interval '30 seconds',
                  updated_at=clock_timestamp()
            WHERE scope=$1""",
        scope,
    )
    released = await claim_until_denied(limiter)
    assert 24 <= released <= 26

    # prev_used=50 decays to 0/12/25/37 available slots at 0/15/30/45 s.
    for elapsed, expected in ((0, 0), (15, 12), (30, 25), (45, 37)):
        await pool.execute("DELETE FROM provider_rate_windows WHERE scope=$1", scope)
        await pool.execute(
            """INSERT INTO provider_rate_windows(scope, window_start, used, prev_used)
               VALUES($1, clock_timestamp() - make_interval(secs => $2), 0, 50)""",
            scope, float(elapsed),
        )
        released = await claim_until_denied(limiter)
        assert expected - 1 <= released <= expected + 1, (elapsed, released)

    # Counts older than a full previous window no longer constrain.
    await pool.execute("DELETE FROM provider_rate_windows WHERE scope=$1", scope)
    await pool.execute(
        """INSERT INTO provider_rate_windows(scope, window_start, used, prev_used)
           VALUES($1, clock_timestamp() - interval '121 seconds', 50, 50)""",
        scope,
    )
    granted, wait = await limiter.claim(ROUTE, limit=50)
    assert granted and wait == 0
    row = await pool.fetchrow(
        "SELECT used, prev_used FROM provider_rate_windows WHERE scope=$1", scope
    )
    assert row["used"] == 1 and row["prev_used"] == 0


@pytest.mark.asyncio
async def test_cleanup_removes_only_stale_windows(budget_database):
    pool, _, _ = budget_database
    await pool.execute(
        """INSERT INTO provider_rate_windows(scope, window_start, used, updated_at)
           VALUES('tianyancha:invest:stale', clock_timestamp() - interval '20 minutes', 5,
                  clock_timestamp() - interval '20 minutes')
           ON CONFLICT (scope) DO NOTHING"""
    )
    await pool.execute(
        """INSERT INTO provider_rate_windows(scope, window_start, used)
           VALUES('tianyancha:invest:fresh', clock_timestamp(), 1)"""
    )
    removed = await pool.fetchval("SELECT cleanup_provider_rate_windows($1)", 600.0)
    assert removed == 1
    assert await pool.fetchval("SELECT count(*) FROM provider_rate_windows") == 1


class BrokenPool:
    async def fetchrow(self, *args, **kwargs):
        raise OSError("database offline")


@pytest.mark.asyncio
async def test_database_failure_never_resets_shared_quota(monkeypatch):
    _, sleeps = install_fake_clock(monkeypatch)
    tianyancha.configure_investment_budget(BrokenPool())
    with pytest.raises(tianyancha.ProviderError, match="查询已暂停"):
        await tianyancha.reserve_investment_slot(ROUTE, limit=2)
    assert sleeps == []
    assert tianyancha._invest_sent == {}
