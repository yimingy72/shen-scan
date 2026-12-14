"""Shared with the YMICP image; keep this module independent of app imports."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import os
import re
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Awaitable, Callable, TypeVar
from uuid import uuid4
from urllib.parse import urlsplit

import asyncpg

T = TypeVar("T")
LEASE_SECONDS = 120.0
_http_budget: ContextVar[tuple | None] = ContextVar("icp_http_budget", default=None)
logger = logging.getLogger(__name__)

# "Never cooled down" is a finite past timestamp, never '-infinity' (migration
# 047). PostgreSQL raises "cannot subtract infinite timestamps" for either
# infinity, so the remaining seconds are only computed for finite timestamps:
# an infinite cooldown is reported as one hour instead of crashing the caller.
COOLDOWN_SECONDS_SQL = """
    SELECT CASE
             WHEN cooldown_until > clock_timestamp()
              AND cooldown_until <> 'infinity'::timestamptz
               THEN EXTRACT(EPOCH FROM cooldown_until-clock_timestamp())
             WHEN cooldown_until >= 'infinity'::timestamptz THEN 3600
             ELSE 0 END
      FROM icp_egress_budgets WHERE budget_key=$1
"""


class IcpBudgetError(RuntimeError):
    pass


def budget_key(scope: str) -> str:
    return scope if scope.startswith("proxy:") else f"ip:{scope}"


def retry_after_seconds(value: object) -> float:
    try:
        seconds = float(str(value))
    except (TypeError, ValueError):
        try:
            date = parsedate_to_datetime(str(value))
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
            seconds = (date - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            seconds = 8.0
    return max(1.0, seconds) if math.isfinite(seconds) else 8.0


class IcpSharedRateLimited(IcpBudgetError):
    def __init__(self, delay: float = 8.0, *, upstream: bool = False):
        self.delay = retry_after_seconds(delay)
        self.upstream = upstream
        if upstream:
            message = f"HTTP 429：上游 ICP 共享冷却中；retry_after={self.delay:g}"
        else:
            message = f"ICP 本地共享冷却等待中（非上游 429）；retry_after={self.delay:g}"
        super().__init__(message)


class IcpProxyCooling(IcpBudgetError):
    def __init__(self, delay: float):
        self.delay = max(0.01, float(delay))
        super().__init__(f"代理入口冷却中，约 {self.delay:.1f} 秒后可重试")


def public_egress_ip(body: str) -> str:
    try:
        payload = json.loads(body)
        address = ipaddress.ip_address(payload["ip"])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if not address.is_global:
            raise ValueError("not public")
        return str(address)
    except (ValueError, TypeError, KeyError) as exc:
        raise IcpBudgetError("出口检测未返回有效公网 IP") from exc


async def stable_egress_ip(sample: Callable[[], Awaitable[str]]) -> str:
    first = public_egress_ip(await sample())
    second = public_egress_ip(await sample())
    if first != second:
        raise IcpBudgetError("代理出口不稳定，请使用固定出口或粘性会话后重新检测")
    return first


def rate_limit_delay(result: dict) -> float | None:
    detail = f"{result.get('message', '')} {result.get('msg', '')} {result.get('error', '')}"
    if result.get("code") == 429 or "HTTP 429" in detail:
        match = re.search(r"retry_after=([\d.]+)", detail)
        return retry_after_seconds(result.get("retry_after") or (match[1] if match else 8))
    return None


@asynccontextmanager
async def icp_http_request(method: str, url: object):
    state = _http_budget.get()
    if state is None:
        raise IcpBudgetError("ICP HTTP 请求缺少共享页面租约")
    limiter, key, lease, lock = state
    async with lock:
        while True:
            row = await limiter.pool.fetchrow("SELECT * FROM claim_icp_http_budget($1,$2)", key, lease)
            if row["globally_limited"]:
                raise IcpSharedRateLimited(row["wait_seconds"])
            if row["granted"]:
                break
            await asyncio.sleep(min(0.25, max(0.01, row["wait_seconds"])))
        started_at = time.time()
        try:
            yield
        finally:
            await limiter.pool.execute(
                """UPDATE icp_egress_budgets SET http_last_finished_at=clock_timestamp(),
                           http_request_times[cardinality(http_request_times)]=clock_timestamp()
                    WHERE budget_key=$1 AND lease_id=$2""", key, lease,
            )
            parsed = urlsplit(str(url))
            logger.info("icp_http_request=%s", json.dumps({
                "node": key, "method": str(method), "host": parsed.hostname,
                "path": parsed.path, "started_at": started_at,
                "elapsed_seconds": round(time.time()-started_at, 3),
            }))


class SharedIcpLimiter:
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool

    async def check_global(self) -> None:
        delay = await self.pool.fetchval(COOLDOWN_SECONDS_SQL, "global")
        if delay is None:
            raise IcpBudgetError("ICP 全局共享预算不存在")
        if delay > 0:
            raise IcpSharedRateLimited(float(delay))

    async def cooldown(self, scope: str | None, seconds: float) -> None:
        key = budget_key(scope) if scope else "global"
        await self.pool.execute(
            """INSERT INTO icp_egress_budgets (budget_key, cooldown_until)
               VALUES ($1, clock_timestamp() + $2 * interval '1 second')
               ON CONFLICT (budget_key) DO UPDATE SET
                 cooldown_until=GREATEST(icp_egress_budgets.cooldown_until, EXCLUDED.cooldown_until)""",
            key, seconds,
        )

    async def run(self, scope: str, operation: Callable[[], Awaitable[T]]) -> T:
        key = budget_key(scope)
        token = uuid4()
        while True:
            try:
                capacity = max(0, min(256, int(os.getenv("ICP_GLOBAL_MAX_INFLIGHT", "0"))))
            except ValueError:
                capacity = 0
            row = await self.pool.fetchrow(
                "SELECT * FROM claim_icp_budget($1::text, $2, 120, 0.4, 8, 5, $3::int)", key, token, capacity)
            if row["globally_limited"]:
                raise IcpSharedRateLimited(row["wait_seconds"])
            if row["granted"]:
                break
            cooling = await self.pool.fetchval(COOLDOWN_SECONDS_SQL, key)
            if cooling and cooling > 0:
                raise IcpProxyCooling(float(cooling))
            await asyncio.sleep(min(0.25, max(0.01, row["wait_seconds"])))

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(20)
                renewed = await self.pool.fetchval(
                    """UPDATE icp_egress_budgets
                          SET lease_until=clock_timestamp() + $3 * interval '1 second'
                        WHERE budget_key=$1 AND lease_id=$2 AND lease_until>clock_timestamp()
                        RETURNING TRUE""",
                    key, token, LEASE_SECONDS,
                )
                if not renewed:
                    raise IcpBudgetError("ICP 共享请求租约已失效")

        async def with_http_budget():
            context_token = _http_budget.set((self, key, token, asyncio.Lock()))
            try:
                return await operation()
            finally:
                _http_budget.reset(context_token)

        query = asyncio.create_task(with_http_budget())
        keepalive = asyncio.create_task(heartbeat())
        try:
            done, _ = await asyncio.wait({query, keepalive}, return_when=asyncio.FIRST_COMPLETED)
            if keepalive in done:
                keepalive.result()
                raise IcpBudgetError("ICP 共享请求心跳意外结束")
            return query.result()
        finally:
            query.cancel()
            keepalive.cancel()
            await asyncio.gather(query, keepalive, return_exceptions=True)
            # A lost database connection leaves the lease to expire; it never opens a local fallback.
            await self.pool.execute(
                """UPDATE icp_egress_budgets
                      SET request_times[cardinality(request_times)]=clock_timestamp(),
                          lease_id=NULL, lease_until='epoch'
                    WHERE budget_key=$1 AND lease_id=$2""", key, token,
            )
