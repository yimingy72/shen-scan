"""Refunds cannot recreate credits rejected by a newer balance snapshot."""
import asyncio
from pathlib import Path

import pytest

from app.settings import settings
from test_proxy_sources_postgres import pg_repo


@pytest.mark.asyncio
@pytest.mark.parametrize("remote", [0, 3, 20])
async def test_reported_low_snapshot_then_zero_charge_refund(pg_repo, remote):
    scope = "hunter:reported-refund"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    assert day is not None
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, remote, checkpoint=checkpoint)
    await pg_repo.settle_hunter_budget(scope, 10, consumed_points=0, budget_day=day)
    assert await pg_repo.hunter_budget_remaining(scope) == remote
    assert bool(await pg_repo.reserve_hunter_budget(scope, 10)) == (remote >= 10)


@pytest.mark.asyncio
@pytest.mark.parametrize("remote", [0, 3, 20])
@pytest.mark.parametrize("consumed", [0, 3, 10, None])
@pytest.mark.parametrize("snapshot_first", [False, True])
async def test_partial_and_unknown_charges_in_both_completion_orders(pg_repo, remote, consumed, snapshot_first):
    scope = "hunter:completion-orders"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    if snapshot_first:
        await pg_repo.hunter_budget_observe(scope, remote, checkpoint=checkpoint)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=consumed)
    if not snapshot_first:
        await pg_repo.hunter_budget_observe(scope, remote, checkpoint=checkpoint)
    charge = 10 if consumed is None else consumed
    assert await pg_repo.hunter_budget_remaining(scope) == max(0, remote - charge)
    row = await pg_repo.pool.fetchrow("SELECT * FROM hunter_daily_budgets WHERE scope=$1", scope)
    assert row["spent"] == charge and row["confirmed_spent"] == (consumed or 0)
    assert row["reserved"] == 10 and row["in_flight"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("remote", [0, 3, 20])
async def test_snapshot_without_checkpoint_still_bounds_refunds(pg_repo, remote):
    scope = "hunter:unpaired-snapshot"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.hunter_budget_observe(scope, remote)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=0)
    assert await pg_repo.hunter_budget_remaining(scope) == remote


@pytest.mark.asyncio
@pytest.mark.parametrize("remote", [0, 3, 20])
async def test_fresh_checkpoint_after_charging_does_not_charge_the_snapshot_twice(pg_repo, remote):
    scope = "hunter:already-charged"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=3)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, remote, checkpoint=checkpoint)
    assert await pg_repo.hunter_budget_remaining(scope) == remote
    assert await pg_repo.pool.fetchval("SELECT confirmed_spent FROM hunter_daily_budgets WHERE scope=$1", scope) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("remote", [0, 3, 20, 40])
@pytest.mark.parametrize("timing", ["before", "middle", "after", "concurrent"])
async def test_multiple_inflight_settlements_preserve_unknown_bill_and_snapshot_cap(pg_repo, remote, timing):
    scope = "hunter:multiple-inflight"
    await pg_repo.hunter_budget_observe(scope, 40)
    days = [await pg_repo.reserve_hunter_budget(scope, points) for points in (10, 20, 10)]
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    async def observe():
        await pg_repo.hunter_budget_observe(scope, remote, checkpoint=checkpoint)
    async def settle(index):
        points, consumed = ((10, 0), (20, 3), (10, None))[index]
        await pg_repo.settle_hunter_budget(scope, points, budget_day=days[index], consumed_points=consumed)
    if timing == "concurrent":
        await asyncio.gather(settle(2), observe(), settle(0), settle(1))
    else:
        if timing == "before":
            await observe()
        await settle(0)
        if timing == "middle":
            await observe()
        await settle(1)
        await settle(2)
        if timing == "after":
            await observe()
    assert await pg_repo.hunter_budget_remaining(scope) == max(0, remote - 13)
    row = await pg_repo.pool.fetchrow("SELECT * FROM hunter_daily_budgets WHERE scope=$1", scope)
    assert row["reserved"] == 40 and row["in_flight"] == 0
    assert row["spent"] == 13 and row["confirmed_spent"] == 3


@pytest.mark.asyncio
async def test_refund_keeps_other_inflight_and_unknown_points_reserved(pg_repo):
    scope = "hunter:pending-stays-reserved"
    await pg_repo.hunter_budget_observe(scope, 40)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.reserve_hunter_budget(scope, 20)
    await pg_repo.reserve_hunter_budget(scope, 10)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, 20, checkpoint=checkpoint)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=0)
    assert await pg_repo.hunter_budget_remaining(scope) == 0  # 30 points still pending.
    await pg_repo.settle_hunter_budget(scope, 20, budget_day=day, consumed_points=3)
    assert await pg_repo.hunter_budget_remaining(scope) == 7  # 10 pending + 3 charged.
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day)
    assert await pg_repo.hunter_budget_remaining(scope) == 7  # Unknown is not refunded.


@pytest.mark.asyncio
@pytest.mark.parametrize("low_balance", [0, 3])
async def test_top_up_recalibrates_without_erasing_pending_or_unknown_charges(pg_repo, low_balance):
    scope = "hunter:top-up"
    await pg_repo.hunter_budget_observe(scope, 40)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.reserve_hunter_budget(scope, 10)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, low_balance, checkpoint=checkpoint)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=0)
    assert await pg_repo.hunter_budget_remaining(scope) == 0
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, 50, checkpoint=checkpoint)
    assert await pg_repo.hunter_budget_remaining(scope) == 40  # Other 10 is pending.
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, 500, checkpoint=checkpoint)
    assert await pg_repo.hunter_budget_remaining(scope) == 490  # Daily unknown bill survives.
    row = await pg_repo.pool.fetchrow("SELECT * FROM hunter_daily_budgets WHERE scope=$1", scope)
    assert row["spent"] == 10 and row["confirmed_spent"] == row["balance_debt"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("remote", [0, 3, 1000])
async def test_refund_and_top_up_cannot_reset_the_daily_limit(pg_repo, monkeypatch, remote):
    monkeypatch.setattr(settings, "hunter_daily_max_points", 20)
    scope = "hunter:daily-limit"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day)  # Unknown 10 consumes today's cap.
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, remote, checkpoint=checkpoint)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=0)
    assert await pg_repo.hunter_budget_remaining(scope) == min(10, remote)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, 1000, checkpoint=checkpoint)
    assert await pg_repo.hunter_budget_remaining(scope) == 10
    assert await pg_repo.reserve_hunter_budget(scope, 11) is None


@pytest.mark.asyncio
async def test_repeated_small_unbilled_requests_do_not_multiply_the_latest_balance(pg_repo):
    scope = "hunter:repeat-refunds"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, 3, checkpoint=checkpoint)
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=0)
    for _ in range(3):
        assert await pg_repo.reserve_hunter_budget(scope, 10) is None
        assert await pg_repo.reserve_hunter_budget(scope, 3) == day
        await pg_repo.settle_hunter_budget(scope, 3, budget_day=day, consumed_points=0)
        assert await pg_repo.hunter_budget_remaining(scope) == 3


@pytest.mark.asyncio
async def test_upgrade_preserves_old_ledger_and_bounds_a_pending_legacy_refund(pg_repo):
    scope = "hunter:legacy-deficit"
    await pg_repo.hunter_budget_observe(scope, 20)
    day = await pg_repo.reserve_hunter_budget(scope, 10)
    await pg_repo.hunter_budget_observe(scope, 0)
    await pg_repo.hunter_budget_observe("hunter:positive-control", 20)
    pool = pg_repo.pool
    await pool.execute("ALTER TABLE hunter_daily_budgets DROP COLUMN balance_debt")
    await pool.execute("DELETE FROM schema_migrations WHERE filename='054_hunter_balance_debt.sql'")
    before = [dict(row) for row in await pool.fetch("SELECT * FROM hunter_daily_budgets ORDER BY scope")]
    await pg_repo.migrate()
    after = [dict(row) for row in await pool.fetch("SELECT * FROM hunter_daily_budgets ORDER BY scope")]
    assert all(all(new[key] == value for key, value in old.items()) for old, new in zip(before, after))
    assert after[0]["balance_debt"] == 10 and after[1]["balance_debt"] == 0
    await pg_repo.settle_hunter_budget(scope, 10, budget_day=day, consumed_points=0)
    assert await pg_repo.hunter_budget_remaining(scope) == 0
    checkpoint = await pg_repo.hunter_budget_checkpoint(scope)
    await pg_repo.hunter_budget_observe(scope, 3, checkpoint=checkpoint)
    assert await pg_repo.hunter_budget_remaining(scope) == 3  # Fresh evidence can restore the real balance.
    await pg_repo.migrate()
    assert await pool.fetchval("SELECT count(*) FROM schema_migrations") == len(list((Path(__file__).parents[1] / "migrations").glob("*.sql")))
