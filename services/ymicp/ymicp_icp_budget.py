"""Share each independently configured proxy's budget across tasks and processes."""
import os
import logging
import json
import re
import time
from urllib.parse import unquote, urlsplit

import asyncpg

from icp_budget import IcpBudgetError, IcpSharedRateLimited, rate_limit_delay

logger = logging.getLogger(__name__)
SCHEMA_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def resolve_db_schema() -> str:
    schema = os.getenv("ICW_DB_SCHEMA", "icw").strip()
    if schema in ("", "public"):
        return schema
    if not SCHEMA_NAME_RE.fullmatch(schema):
        raise ValueError(f"invalid ICW_DB_SCHEMA: {schema!r}")
    return schema


async def start_budget(app):
    from icp_budget import SharedIcpLimiter
    database_url = os.getenv("DATABASE_URL", "")
    if database_url:
        schema = resolve_db_schema()
        kwargs = {"min_size": 1, "max_size": 10, "command_timeout": 10}
        if schema == "public":
            kwargs["server_settings"] = {"search_path": "public"}
        elif schema:
            kwargs["server_settings"] = {"search_path": f"{schema},public"}
        pool = await asyncpg.create_pool(database_url, **kwargs)
        app["icp_budget_pool"] = pool
        app["icp_limiter"] = SharedIcpLimiter(pool)


async def close_budget(app):
    pool = app.get("icp_budget_pool")
    if pool:
        await pool.close()


async def configured_proxy(request, proxy):
    pool = request.app.get("icp_budget_pool")
    if pool is None:
        raise IcpBudgetError("ICP 共享限流数据库未配置，禁止发送查询")
    parsed = urlsplit(proxy)
    row = await pool.fetchrow(
        """SELECT id FROM (
            SELECT id, 0 AS priority FROM manual_proxy_nodes
            WHERE scheme=$1 AND host=$2 AND port=$3 AND username=$4 AND password=$5
              AND enabled AND status <> 'dead'
              AND (status IN ('ok','ready') OR last_ok_at IS NOT NULL)
            UNION ALL
            SELECT id, 1 AS priority FROM proxy_pool_nodes
             WHERE url=$6 AND status IN ('active', 'degraded') AND disabled_at IS NULL
            ) configured ORDER BY priority LIMIT 1""",
        parsed.scheme, parsed.hostname, parsed.port,
        unquote(parsed.username or ""), unquote(parsed.password or ""), proxy,
    )
    if row is None:
        raise IcpBudgetError("代理未启用，或连续失败已达到隔离阈值")
    return row["id"]


async def _apply_rate_limit_cooldown(limiter, scope: str | None, delay: float) -> None:
    """Cool only the offending proxy scope in proxy-pool mode; cool global only for direct egress."""
    if scope and scope.startswith("proxy:"):
        await limiter.cooldown(scope, delay)
        return
    await limiter.cooldown(None, delay)
    if scope:
        await limiter.cooldown(scope, delay)


async def execute_with_budget(request, proxy, session_key, operation):
    proxy_id = await configured_proxy(request, proxy)
    scope = f"proxy:{proxy_id}"
    limiter = request.app["icp_limiter"]
    budget_started = time.monotonic()
    started_at = time.time()
    operation_started = None

    async def rate_limited(delay, result=None):
        strikes = await request.app["icp_budget_pool"].fetchval(
            """UPDATE icp_egress_budgets SET rate_limit_strikes=rate_limit_strikes+1
                WHERE budget_key=$1 RETURNING rate_limit_strikes""", scope,
        )
        delay = max(delay, 8 * int(strikes))
        logger.warning("icp_upstream_rate_limit node=%s retry_after=%s", proxy_id, delay)
        detail = " ".join(str((result or {}).get(key) or "") for key in ("message", "msg", "error"))
        detail = re.sub(r"(?i)((?:https?|socks5h?)://)[^\s/]*@", r"\1****@", detail)
        detail = re.sub(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>]*", r"\1?****", detail)
        logger.warning("icp_rate_limit_detail=%s", json.dumps({
            "node": str(proxy_id), "retry_after": delay,
            "origin": "business" if (result or {}).get("code") == 429 else "http",
            "upstream_code": (result or {}).get("code"),
            "upstream_message": " ".join(detail.split())[:300],
        }, ensure_ascii=False))
        await _apply_rate_limit_cooldown(limiter, scope, delay)
        parsed = urlsplit(proxy)
        # A business 429 is an upstream throttle, not a broken proxy: record
        # the cooldown note only. ``enabled``, ``status`` and ``failure_count``
        # are health/user-intent state owned by the health checks.
        await request.app["icp_budget_pool"].execute(
            """UPDATE manual_proxy_nodes
                  SET last_error='备案查询返回 429；入口已冷却，冷却后可重试',
                      updated_at=clock_timestamp()
                WHERE id=$1 AND scheme=$2 AND host=$3 AND port=$4 AND username=$5 AND password=$6""",
            proxy_id, parsed.scheme, parsed.hostname, parsed.port,
            unquote(parsed.username or ""), unquote(parsed.password or ""),
        )
        return delay

    async def guarded():
        nonlocal operation_started
        operation_started = time.monotonic()
        # Configuration can change while another process owns the budget.
        if await configured_proxy(request, proxy) != proxy_id:
            raise IcpBudgetError("等待限流期间代理配置已变化")
        started_at = time.time()
        try:
            result = await operation()
        except IcpSharedRateLimited as exc:
            if exc.upstream:
                exc.delay = await rate_limited(exc.delay)
            raise
        auth = result.pop("_workbench_auth", None)
        elapsed_seconds = round(time.time() - started_at, 3)
        page_kind = (auth or {}).get("page_kind")
        if not page_kind and auth is not None:
            page_kind = "cold" if auth.get("renewed") or auth.get("uses", 0) <= 1 else "warm"
        logger.info("icp_page_result=%s", json.dumps({
            "node": str(proxy_id), "started_at": started_at,
            "elapsed_seconds": elapsed_seconds,
            "page_kind": page_kind,
            "code": result.get("code"), "auth": auth,
            "company": getattr(request, "query", {}).get("search"),
            "page": getattr(request, "query", {}).get("pageNum"),
        }, ensure_ascii=False))
        diagnostics = None
        if auth is not None:
            # Safe diagnostics only (no cookie / token / proxy secrets) for task UI / logs.
            diagnostics = {
                "page_kind": page_kind,
                "auth_mode": auth.get("mode"),
                "auth_age_seconds": auth.get("age_seconds"),
                "auth_remaining_seconds": auth.get("remaining_seconds"),
                "auth_uses": auth.get("uses"),
                "auth_renewed": bool(auth.get("renewed")),
                "auth_reason": auth.get("auth_reason"),
                "elapsed_seconds": elapsed_seconds,
                "timings_ms": auth.get("timings_ms"),
            }
            result["diagnostics"] = diagnostics
        if result.get("code") in (0, 200):
            await request.app["icp_budget_pool"].execute(
                "UPDATE icp_egress_budgets SET consecutive_failures=0,rate_limit_strikes=0,pace_seconds=0 WHERE budget_key=$1", scope,
            )
        delay = rate_limit_delay(result)
        if delay is not None:
            delay = await rate_limited(delay, result)
            limited = {
                "code": 429,
                "message": "上游 HTTP 429：ICP 共享冷却中",
                "retry_after": delay,
                "upstream_rate_limited": True,
                "rate_limit_origin": "upstream_429",
            }
            if diagnostics is not None:
                limited["diagnostics"] = diagnostics
            return limited
        if "创宇盾" in str(result.get("message") or result.get("msg") or ""):
            failures = await request.app["icp_budget_pool"].fetchval(
                """UPDATE icp_egress_budgets
                      SET consecutive_failures=LEAST(10, consecutive_failures+1),
                          pace_seconds=GREATEST(pace_seconds, 1.6)
                    WHERE budget_key=$1 RETURNING consecutive_failures""", scope,
            )
            delay = 8 * failures
            await limiter.cooldown(scope, delay)
            result["proxy_retry_after"] = delay
        return result

    outcome = "ok"
    try:
        return await limiter.run(scope, guarded)
    except BaseException as exc:
        outcome = type(exc).__name__
        raise
    finally:
        ended = time.monotonic()
        logger.info("icp_budget_timing=%s", json.dumps({
            "node": str(proxy_id),
            "started_at": started_at,
            "company": getattr(request, "query", {}).get("search"),
            "page": getattr(request, "query", {}).get("pageNum"),
            "budget_wait_seconds": round((operation_started or ended) - budget_started, 6),
            "operation_entered": operation_started is not None,
            "proxy_scheme": urlsplit(proxy).scheme,
            "operation_and_release_seconds": round(ended - operation_started, 6) if operation_started is not None else None,
            "outcome": outcome,
        }, ensure_ascii=False))
