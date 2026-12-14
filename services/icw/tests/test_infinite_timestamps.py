"""Infinite timestamps must never reach the settings endpoint or a writer.

PostgreSQL refuses to subtract an infinite timestamp, so one
``cooldown_until='-infinity'`` row used to fail the whole
``GET /api/v1/settings`` call with ``DatetimeFieldOverflowError``. These tests
use a real PostgreSQL database and skip without WORKBENCH_TEST_DATABASE_URL,
like the other database tests.
"""
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

from app.icp_budget import IcpSharedRateLimited, SharedIcpLimiter, icp_http_request
from app.repository import Repository, _init_connection

MIGRATIONS = Path(__file__).parents[1] / "migrations"
MIGRATION_047 = MIGRATIONS / "047_finite_budget_timestamps.sql"
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
INFINITY = "'infinity'::timestamptz"
NEGATIVE_INFINITY = "'-infinity'::timestamptz"
BUDGET_COLUMNS = ("cooldown_until", "lease_until", "last_started_at", "http_last_finished_at")
INFINITE_ROW = " OR ".join(
    f"{column} IN ({INFINITY}, {NEGATIVE_INFINITY})" for column in BUDGET_COLUMNS
)


@asynccontextmanager
async def schema(*, migrated: bool):
    """An isolated schema, either fully migrated or as it was before 047."""
    url = os.getenv("WORKBENCH_TEST_DATABASE_URL", "")
    if not url:
        pytest.skip("set WORKBENCH_TEST_DATABASE_URL to an isolated *_test database")
    assert urlsplit(url).path.endswith("_test"), "refusing to modify a non-test database"
    name = f"infinite_test_{uuid4().hex}"
    admin = await asyncpg.connect(url)
    await admin.execute(f'CREATE SCHEMA "{name}"')
    pool = await asyncpg.create_pool(
        url, min_size=1, max_size=4, init=_init_connection, server_settings={"search_path": name}
    )
    try:
        if migrated:
            await Repository(pool, MIGRATIONS).migrate()
        else:
            for path in sorted(MIGRATIONS.glob("*.sql")):
                if path.name < MIGRATION_047.name:
                    await pool.execute(path.read_text())
            # Keep pre-047 timestamp storage but provide the current runtime's
            # additive metadata tables, including encrypted source settings.
            for path in sorted(MIGRATIONS.glob("*.sql")):
                if path.name > MIGRATION_047.name:
                    await pool.execute(path.read_text())
        yield pool
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{name}" CASCADE')
        await admin.close()


@pytest_asyncio.fixture
async def database():
    async with schema(migrated=True) as pool:
        yield pool


@pytest_asyncio.fixture
async def legacy_database():
    """Migrations 001-046: what an existing deployment looks like before 047."""
    async with schema(migrated=False) as pool:
        yield pool


async def add_proxy_with_budget(pool, cooldown, lease=NEGATIVE_INFINITY):
    node_id = await pool.fetchval(
        "INSERT INTO manual_proxy_nodes(host,port) VALUES('127.0.0.1',18080) RETURNING id"
    )
    await pool.execute(
        f"""INSERT INTO icp_egress_budgets(budget_key,cooldown_until,lease_until)
            VALUES($1,{cooldown},{lease})""",
        f"proxy:{node_id}",
    )
    return node_id


async def count_infinite_timestamps(pool) -> int:
    return int(await pool.fetchval(f"SELECT count(*) FROM icp_egress_budgets WHERE {INFINITE_ROW}"))


@pytest.mark.asyncio
async def test_negative_infinity_cooldown_keeps_settings_readable(database):
    """The released -infinity sentinel must not break get_runtime_config."""
    pool = database
    node_id = await add_proxy_with_budget(pool, NEGATIVE_INFINITY)
    assert await pool.fetchval(
        "SELECT cooldown_until = '-infinity'::timestamptz FROM icp_egress_budgets "
        "WHERE budget_key=$1", f"proxy:{node_id}",
    )

    config = await Repository(pool, MIGRATIONS).get_runtime_config()

    row = config["manual_proxies"][0]
    assert row["id"] == node_id
    assert row["cooldown_seconds"] == 0


@pytest.mark.asyncio
async def test_positive_infinity_cooldown_is_bounded_not_fatal(legacy_database):
    pool = legacy_database
    node_id = await add_proxy_with_budget(pool, INFINITY, lease=INFINITY)

    config = await Repository(pool, MIGRATIONS).get_runtime_config()

    row = next(item for item in config["manual_proxies"] if item["id"] == node_id)
    # A permanent cooldown is reported as a finite hour, never as 'infinity'.
    assert 0 < row["cooldown_seconds"] <= 3600


@pytest.mark.asyncio
async def test_global_cooldown_reader_tolerates_infinite_sentinels(legacy_database):
    pool = legacy_database
    limiter = SharedIcpLimiter(pool)
    await pool.execute(
        "UPDATE icp_egress_budgets SET cooldown_until='infinity'::timestamptz "
        "WHERE budget_key='global'"
    )
    with pytest.raises(IcpSharedRateLimited) as raised:
        await limiter.check_global()
    # Raised as a rate limit, not as DatetimeFieldOverflowError.
    assert raised.value.delay > 0

    await pool.execute(
        "UPDATE icp_egress_budgets SET cooldown_until='-infinity'::timestamptz "
        "WHERE budget_key='global'"
    )
    assert await limiter.check_global() is None


@pytest.mark.asyncio
async def test_new_budget_rows_and_lease_release_never_store_infinity(database):
    pool = database
    limiter = SharedIcpLimiter(pool)
    scope = f"proxy:{uuid4()}"

    # Column defaults: a freshly inserted row is "never cooled down" as epoch.
    await pool.execute("INSERT INTO icp_egress_budgets(budget_key) VALUES($1)", scope)
    row = await pool.fetchrow("SELECT * FROM icp_egress_budgets WHERE budget_key=$1", scope)
    for column in BUDGET_COLUMNS:
        assert row[column] == EPOCH, f"{column} default must be the epoch"

    # The cooldown writer stores a finite deadline.
    cooling_scope = f"proxy:{uuid4()}"
    await limiter.cooldown(cooling_scope, 8)
    cooldown = await pool.fetchval(
        "SELECT cooldown_until FROM icp_egress_budgets WHERE budget_key=$1", cooling_scope
    )
    assert cooldown > datetime.now(timezone.utc)

    # claim -> HTTP budget -> release, i.e. the former -infinity writer.
    async def operation():
        async with icp_http_request("GET", "https://query.test/"):
            return "done"

    assert await limiter.run(scope, operation) == "done"
    row = await pool.fetchrow("SELECT * FROM icp_egress_budgets WHERE budget_key=$1", scope)
    assert row["lease_id"] is None
    assert row["lease_until"] == EPOCH
    assert row["last_started_at"] > EPOCH
    # claim_icp_http_budget schedules from http_last_finished_at; it must be finite.
    assert row["http_last_finished_at"] > EPOCH
    assert len(row["request_times"]) == 1 and len(row["http_request_times"]) == 1
    assert await count_infinite_timestamps(pool) == 0


@pytest.mark.asyncio
async def test_migration_047_repairs_rows_and_rejects_positive_infinity(legacy_database):
    pool = legacy_database
    node_id = await add_proxy_with_budget(pool, NEGATIVE_INFINITY)
    # The other three sentinel columns, plus a hand-edited positive infinity.
    await pool.execute(
        f"""INSERT INTO icp_egress_budgets(budget_key,cooldown_until,lease_id,lease_until,
                                           last_started_at,http_last_finished_at)
            VALUES('proxy:leaked',{INFINITY},$1,{INFINITY},{NEGATIVE_INFINITY},{INFINITY})""",
        uuid4(),
    )
    # global + the proxy row + proxy:leaked all still carry old sentinels.
    assert await count_infinite_timestamps(pool) == 3

    await pool.execute(MIGRATION_047.read_text())

    assert await count_infinite_timestamps(pool) == 0
    repaired = await pool.fetchrow(
        "SELECT * FROM icp_egress_budgets WHERE budget_key='proxy:leaked'"
    )
    assert repaired["cooldown_until"] > datetime.now(timezone.utc)
    assert repaired["lease_id"] is None
    assert repaired["lease_until"] == EPOCH
    assert repaired["last_started_at"] == EPOCH
    assert repaired["http_last_finished_at"] == EPOCH

    # The epoch sentinel is "not cooling", not a 56-year cooldown.
    config = await Repository(pool, MIGRATIONS).get_runtime_config()
    row = next(item for item in config["manual_proxies"] if item["id"] == node_id)
    assert row["cooldown_seconds"] == 0

    # Defaults are finite, so a new row cannot reintroduce a sentinel.
    defaults = await pool.fetch(
        """SELECT column_name, column_default FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name='icp_egress_budgets'
              AND column_name = ANY($1::text[])""",
        list(BUDGET_COLUMNS),
    )
    assert len(defaults) == len(BUDGET_COLUMNS)
    for column in defaults:
        assert "infinity" not in column["column_default"], column

    # claim_icp_budget would subtract an infinite cooldown and raise the same
    # DatetimeFieldOverflowError, so the storage layer rejects it up front.
    with pytest.raises(asyncpg.exceptions.CheckViolationError):
        await pool.execute("UPDATE icp_egress_budgets SET last_started_at='infinity' "
                           "WHERE budget_key='proxy:leaked'")
