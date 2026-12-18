from __future__ import annotations

import asyncio
import inspect
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Awaitable, Callable, Iterable
from uuid import uuid4

import httpx

from app.concurrency import sleep_or_stop
from app.hunter import (
    HunterError,
    HunterQuotaError,
    hunter_balance,
    hunter_proxies,
    hunter_search,
    acquire_hunter_slot,
    hunter_key_scope,
    available_hunter_points,
    encode_hunter_query,
)
from app.icp_budget import (
    IcpProxyCooling,
    IcpSharedRateLimited,
    SharedIcpLimiter,
    icp_http_request,
)
from app.proxy_pool import (
    ICP_PROBE_URL,
    ProxyPoolError,
    ProxyPoolTransport,
    probe_icp_proxy,
    redact_proxy_error,
    require_proxy_urls,
    requires_generic_probe,
)
from app.repository import Repository
from app.settings import (
    resolve_hunter_egress_mode,
    resolve_hunter_source_daily_max_points,
    settings,
)

log = logging.getLogger(__name__)

HUNTER_TIMEOUT = httpx.Timeout(25.0, connect=10.0, read=20.0, write=10.0, pool=5.0)
AUTO_TICK_SECONDS = 60.0
HUNTER_QUERY_GAP_SECONDS = 8.0
MAX_PROBE_BATCH = 500
# A syntax that matches millions of ordinary web servers cannot be a proxy
# source. Refuse it before storing any row; one page has already been billed.
HUNTER_MAX_TOTAL = 5000

_direct_egress_logged = False

_background_tasks: set[asyncio.Task[Any]] = set()


class HunterProxyPoolError(RuntimeError):
    """A proxy-pool operation that cannot continue and should be shown to users."""


class HunterProxyPoolBlocked(HunterProxyPoolError):
    """Missing key or proxy egress: retrying on every scheduler tick is useless."""


class HunterProxyPoolQuotaError(HunterProxyPoolError):
    """Hunter refused the request because no billable points are available."""


class HunterProxyPoolRateLimited(HunterProxyPoolError):
    """A shared key cooldown must stop the current batch, too."""

    def __init__(self, message: str, *, retry_after: float = 0) -> None:
        super().__init__(message)
        self.retry_after = max(0.0, float(retry_after))


class HunterProxyPoolTooBroad(HunterProxyPoolError):
    """The syntax matched too many ordinary hosts to be a proxy source."""


def _background_done(task: asyncio.Task[Any]) -> None:
    _background_tasks.discard(task)
    try:
        task.result()
    except asyncio.CancelledError:
        pass
    except Exception:  # noqa: BLE001 - fire-and-forget task has no caller
        log.exception("background proxy probe failed")


def spawn_background(coro: Any) -> asyncio.Task[Any]:
    """Keep a fire-and-forget probe task alive until it finishes."""
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_done)
    return task


def _as_dict(row: Any) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def _safe_error(exc: Exception) -> str:
    return redact_proxy_error(exc)


class HunterProxyPoolService:
    def __init__(self, repo: Repository) -> None:
        self.repo = repo

    @asynccontextmanager
    async def _hunter_client(self) -> AsyncIterator[httpx.AsyncClient]:
        # direct is an explicit deployment opt-in: this host is the domestic
        # egress, so no manual cn proxy is required or consulted. Never fall
        # back to it when the setting is absent.
        getter = getattr(self.repo, "get_proxy_pool_settings", None)
        pool_settings = await getter() if getter is not None else {}
        if resolve_hunter_egress_mode(pool_settings) == "direct":
            global _direct_egress_logged
            if not _direct_egress_logged:
                log.warning(
                    "Hunter 直连出口模式（HUNTER_EGRESS_MODE=direct）："
                    "已跳过国内代理池，由部署方保证本机公网出口位于国内"
                )
                _direct_egress_logged = True
            async with httpx.AsyncClient(
                timeout=HUNTER_TIMEOUT,
                trust_env=False,
                follow_redirects=False,
                limits=httpx.Limits(
                    max_connections=8, max_keepalive_connections=8, keepalive_expiry=60
                ),
                headers={
                    "User-Agent": "asset-workbench-proxy-pool/1.0",
                    "Accept": "application/json",
                },
            ) as client:
                client._hunter_egress_mode = "direct"
                yield client
            return
        config = await self.repo.get_runtime_config()
        # The manual pool is the operator-confirmed domestic bootstrap. Public
        # generic nodes (even region=cn) are never eligible Hunter entrances.
        from app.subdomain_engine.transport import proxy_routes
        try:
            routes = proxy_routes(config, "cn_pool")
            if not routes:
                raise ProxyPoolError("没有检测成功且标注 cn 的国内代理")
        except ProxyPoolError as exc:
            raise HunterProxyPoolBlocked(
                f"Hunter 请求需要走国内出口代理：{exc}"
            ) from exc
        async with httpx.AsyncClient(
            transport=ProxyPoolTransport(routes),
            timeout=HUNTER_TIMEOUT,
            trust_env=False,
            follow_redirects=False,
            headers={
                "User-Agent": "asset-workbench-proxy-pool/1.0",
                "Accept": "application/json",
            },
        ) as client:
            yield client

    async def settings(self) -> dict[str, Any]:
        return await self.repo.get_proxy_pool_settings()

    async def balance(self) -> dict[str, Any]:
        stored = await self.settings()
        egress = resolve_hunter_egress_mode(stored)
        key = str(stored.get("hunter_key") or "").strip()
        if not key:
            return {"configured": False, "rest_free_point": None,
                    "day_free_point": None, "rest_equity_point": None, "egress": egress}
        try:
            async with self._hunter_client() as client:
                await acquire_hunter_slot(self.repo, hunter_key_scope(key))
                checkpoint = await self.repo.hunter_budget_checkpoint(hunter_key_scope(key))
                points = await hunter_balance(client, key=key)
                if (available := available_hunter_points(points)) is not None:
                    await self.repo.hunter_budget_observe(hunter_key_scope(key), available, checkpoint=checkpoint)
        except HunterError as exc:
            if exc.code == 429:
                retry_after = max(60, exc.retry_after)
                await self.repo.cooldown_hunter(hunter_key_scope(key), retry_after)
                raise HunterProxyPoolRateLimited(str(exc), retry_after=retry_after) from exc
            raise HunterProxyPoolError(str(exc)) from exc
        except (httpx.HTTPError, OSError) as exc:
            raise HunterProxyPoolError(_safe_error(exc)) from None
        return {"configured": True, **points, "egress": egress}

    async def fetch_query(
        self,
        query: dict[str, Any],
        *,
        probe_inline: bool = True,
        background_probe: bool = True,
        seen_endpoints: set[str] | None = None,
        daily_limit: int | None = None,
        usage: dict | None = None,
        refresh_seconds: int | None = None,
        run_id=None, token=None,
    ) -> dict[str, Any]:
        settings = await self.settings()
        usage = usage if usage is not None else {"reserved_points": 0, "confirmed_points": 0, "unknown_charge_requests": 0}
        key = str(settings.get("hunter_key") or "").strip()
        if not key:
            raise HunterProxyPoolBlocked("未配置 Hunter API Key，请先在代理池设置中填写")
        query_id = query["id"]
        claimed = await self.repo.claim_hunter_proxy_query(query_id, **(
            {"refresh_seconds": refresh_seconds} if refresh_seconds is not None else {}))
        if claimed is None:
            raise HunterProxyPoolError("该 Hunter 语法正在拉取，请稍后再试")
        current = _as_dict(claimed)
        syntax = str(current.get("syntax") or "")
        page_size = int(current.get("page_size") or 10)
        pages = max(1, int(current.get("pages") or 1))
        threshold = int(settings.get("failure_threshold") or 3)
        records: list[dict[str, Any]] = []
        total = 0
        quota_detail = ""
        probe_stats = dict.fromkeys(("stage1_done", "stage1_ok", "stage2_done", "tls_ok", "global_ok", "cn_ok", "rejected"), 0)
        rejected_endpoints = []
        protocols, failure_reasons = {}, {}
        async def observed(probe):
            probe_stats["stage1_done"] += 1
            probe_stats["stage1_ok"] += probe.stage1_ok
            probe_stats["stage2_done"] += probe.stage1_ok
            probe_stats["tls_ok"] += probe.tls_ok
            probe_stats["global_ok"] += probe.global_ok
            probe_stats["cn_ok"] += probe.global_ok and probe.region == "cn"
            protocol = protocols.setdefault(probe.candidate.scheme, {"tested": 0, "handshake": 0, "tls": 0, "verified": 0,
                                                                   "icp_verified": 0, "icp_latency_total_ms": 0})
            for name, value in (("tested", 1), ("handshake", probe.stage1_ok), ("tls", probe.tls_ok), ("verified", probe.global_ok),
                                ("icp_verified", bool(probe.capabilities.get("icp_ok"))), ("icp_latency_total_ms", probe.icp_latency_ms or 0)):
                protocol[name] += value
            if probe.error:
                failure_reasons[probe.error] = failure_reasons.get(probe.error, 0) + 1
            if not probe.global_ok:
                probe_stats["rejected"] += 1
                rejected_endpoints.append(probe.candidate.endpoint_key)
        try:
            encode_hunter_query(syntax)  # Validate before any request or point reservation.
            async with self._hunter_client() as client:
                scope = hunter_key_scope(key)
                if await self.repo.hunter_budget_remaining(scope) is None:
                    await acquire_hunter_slot(self.repo, scope)
                    checkpoint = await self.repo.hunter_budget_checkpoint(scope)
                    points = await hunter_balance(client, key=key)
                    available = available_hunter_points(points)
                    if available is None:
                        raise HunterQuotaError("Hunter 可用余额未知，已停止采集以保护积分")
                    await self.repo.hunter_budget_observe(scope, available, checkpoint=checkpoint)
                for page in range(1, pages + 1):
                    await acquire_hunter_slot(self.repo, scope)
                    budget_day = await self.repo.reserve_hunter_budget(scope, page_size, **(
                        {"daily_limit": daily_limit} if daily_limit is not None else {}))
                    if not budget_day:
                        raise HunterQuotaError("Hunter 当日共享采集预算不足，已停止采集")
                    usage["reserved_points"] += page_size
                    consumed_points = None
                    try:
                        payload = await hunter_search(
                            client, key=key, syntax=syntax, page=page, page_size=page_size
                        )
                        consumed_points = payload.get("consumed_points")
                    except HunterError as exc:
                        consumed_points = exc.consumed_points
                        raise
                    finally:
                        await self.repo.settle_hunter_budget(scope, page_size, budget_day=budget_day, consumed_points=consumed_points)
                        usage["confirmed_points"] += consumed_points or 0
                        usage["unknown_charge_requests"] += consumed_points is None
                    if page == 1:
                        total = int(payload.get("total") or 0)
                        if total > HUNTER_MAX_TOTAL:
                            raise HunterProxyPoolTooBroad(
                                f"语法过宽，疑似未过滤代理特征：total={total} "
                                f"超过上限 {HUNTER_MAX_TOTAL}，已拒绝拉取"
                            )
                    page_records = payload.get("arr") or []
                    records.extend(page_records)
                    if len(page_records) < page_size:
                        break
                    if total and len(records) >= total:
                        break
            proxies = hunter_proxies(records)
            from app.proxy_sources.service import ProxySourceService
            nodes = await ProxySourceService(self.repo).ingest_candidates(
                [p for p in proxies if seen_endpoints is None or p["url"] not in seen_endpoints], "hunter", syntax,
                on_result=observed, run_id=run_id, token=token)
        except asyncio.CancelledError:
            await self.repo.release_hunter_proxy_query(
                query_id, hit_count=0, total=0, error="拉取被中断"
            )
            raise
        except HunterQuotaError as exc:
            detail = _safe_error(exc)
            if not records:
                await self.repo.release_hunter_proxy_query(
                    query_id, hit_count=0, total=0, error=detail
                )
                raise HunterProxyPoolQuotaError(detail) from exc
            # Earlier pages already consumed points: retain and verify their
            # candidates, while explicitly marking this fetch as quota-limited.
            quota_detail = detail
            proxies = hunter_proxies(records)
            from app.proxy_sources.service import ProxySourceService
            nodes = await ProxySourceService(self.repo).ingest_candidates(
                [p for p in proxies if seen_endpoints is None or p["url"] not in seen_endpoints], "hunter", syntax,
                on_result=observed, run_id=run_id, token=token)
        except Exception as exc:
            detail = _safe_error(exc)
            await self.repo.release_hunter_proxy_query(
                query_id, hit_count=0, total=0, error=detail
            )
            if isinstance(exc, HunterError):
                if exc.code == 429:
                    retry_after = max(60, exc.retry_after)
                    await self.repo.cooldown_hunter(hunter_key_scope(key), retry_after)
                    raise HunterProxyPoolRateLimited(detail, retry_after=retry_after) from exc
                raise HunterProxyPoolError(detail) from exc
            raise
        released = await self.repo.release_hunter_proxy_query(
            query_id, hit_count=len(records), total=total, error=quota_detail
        )
        unique_nodes = []
        seen = seen_endpoints if seen_endpoints is not None else set()
        new_endpoints = {p["url"] for p in proxies if p["url"] not in seen}
        seen.update(p["url"] for p in proxies)
        for node in nodes:
            row = _as_dict(node)
            endpoint = row.get("endpoint_key") or row["url"]
            if endpoint in new_endpoints:
                unique_nodes.append(row)
        added = sum(bool(row.get("added", True)) for row in unique_nodes)
        cooldown_skipped = len(new_endpoints) - len(unique_nodes) - probe_stats["rejected"] + sum(bool(row.get("cooldown_skipped")) for row in unique_nodes)
        pending = [row for row in unique_nodes if not row.get("cooldown_skipped")
                   and row.get("status") not in {"active", "degraded"}]
        result: dict[str, Any] = {
            "query": _as_dict(released) or current,
            "total": total,
            "records": len(records),
            "nodes": unique_nodes,
            "added": added,
            "duplicate": len(new_endpoints) - added - cooldown_skipped - probe_stats["rejected"],
            "cooldown_skipped": cooldown_skipped,
            "pending_nodes": pending,
            "candidates": proxies,
            "probe_stats": probe_stats,
            "protocols": protocols, "failure_reasons": failure_reasons,
            "rejected": probe_stats["rejected"],
            "rejected_endpoints": rejected_endpoints,
            "limited": bool(quota_detail),
            "error": quota_detail,
            "probed": None,
            **usage,
        }
        if probe_inline and pending:
            result["probed"] = await self.probe_nodes(pending, failure_threshold=threshold)
        elif background_probe and pending:
            spawn_background(self.probe_nodes(pending, failure_threshold=threshold))
        return result

    async def run_query(self, query_id: Any, *, background_probe: bool = True) -> dict[str, Any]:
        queries = await self.repo.list_hunter_proxy_queries()
        query = next((dict(row) for row in queries if row["id"] == query_id), None)
        if query is None:
            raise HunterProxyPoolError("Hunter 语法不存在")
        return await self.fetch_query(query, probe_inline=not background_probe)

    async def probe_node(
        self,
        node: dict[str, Any],
        *,
        limiter: SharedIcpLimiter,
        stop: asyncio.Event,
        failure_threshold: int,
    ) -> dict[str, Any]:
        node_id = node["id"]
        url = str(node.get("url") or "")
        if stop.is_set():
            return {"id": node_id, "status": node.get("status"), "latency_ms": None,
                    "error": "共享冷却中，已跳过", "skipped": True, "success": False}

        async def operation() -> int:
            async with icp_http_request("GET", ICP_PROBE_URL):
                try:
                    return await probe_icp_proxy(url)
                except IcpSharedRateLimited as exc:
                    await limiter.cooldown(None, exc.delay)
                    raise

        try:
            latency = await limiter.run(f"proxy:{node_id}", operation)
        except IcpProxyCooling as exc:
            detail = _safe_error(exc)
            await self.repo.mark_proxy_pool_probe_skipped(node_id, detail)
            return {"id": node_id, "status": node.get("status"), "latency_ms": None,
                    "error": detail, "skipped": True, "success": False}
        except IcpSharedRateLimited as exc:
            stop.set()
            return {"id": node_id, "status": node.get("status"), "latency_ms": None,
                    "error": _safe_error(exc), "skipped": True, "success": False}
        except Exception as exc:
            detail = _safe_error(exc)
            saved = await self.repo.set_proxy_pool_probe_result(
                node_id,
                success=False,
                latency_ms=None,
                error=detail,
                failure_threshold=failure_threshold,
            )
            saved = _as_dict(saved)
            return {"id": node_id, "status": saved.get("status", "dead"),
                    "latency_ms": None, "error": detail, "skipped": False,
                    "success": False}
        saved = await self.repo.set_proxy_pool_probe_result(
            node_id,
            success=True,
            latency_ms=latency,
            error="",
            failure_threshold=failure_threshold,
        )
        saved = _as_dict(saved)
        return {"id": node_id, "status": saved.get("status", "active"),
                "latency_ms": latency, "error": "", "skipped": False,
                "success": True}

    async def probe_nodes(
        self,
        nodes: Iterable[Any],
        *,
        concurrency: int | None = None,
        failure_threshold: int | None = None,
        on_item: Callable[[bool, bool], Awaitable[None] | None] | None = None,
    ) -> dict[str, Any]:
        rows = [_as_dict(node) for node in nodes]
        # Discovered public/Hunter candidates use generic verification only.
        # Legacy operator-approved ICP rows keep the exact budgeted path below.
        generic = [row for row in rows if requires_generic_probe(row)]
        if generic:
            from app.proxy_sources.service import ProxySourceService

            async def _on_generic_result(result: Any) -> None:
                if on_item is not None:
                    maybe = on_item(bool(result.usable), False)
                    if inspect.isawaitable(maybe):
                        await maybe

            generic_result = await ProxySourceService(self.repo).probe_nodes(
                generic,
                force=True,
                on_result=_on_generic_result if on_item is not None else None,
            )
            legacy = [row for row in rows if row not in generic]
            if not legacy:
                return generic_result
            old = await self.probe_nodes(
                legacy,
                concurrency=concurrency,
                failure_threshold=failure_threshold,
                on_item=on_item,
            )
            return {
                **old,
                "items": old["items"] + generic_result["items"],
                **{k: old[k] + generic_result[k] for k in ("ok", "failed", "skipped")},
            }
        if not rows:
            return {"items": [], "ok": 0, "failed": 0, "skipped": 0,
                    "limited": False, "message": "没有需要检测的代理"}
        pool_settings = await self.settings()
        depth = int(failure_threshold or pool_settings.get("failure_threshold") or 3)
        requested_width = int(concurrency or pool_settings.get("probe_concurrency") or 20)
        width = max(1, min(settings.proxy_probe_stage1_max_concurrency, requested_width))
        limiter = SharedIcpLimiter(self.repo.pool)
        try:
            await limiter.check_global()
        except IcpSharedRateLimited as exc:
            return {"items": [], "ok": 0, "failed": 0, "skipped": len(rows),
                    "limited": True, "message": _safe_error(exc)}
        except Exception as exc:
            return {"items": [], "ok": 0, "failed": 0, "skipped": len(rows),
                    "limited": False,
                    "message": f"共享限流不可用，暂不能检测代理：{_safe_error(exc)}"}

        semaphore = asyncio.Semaphore(width)
        stop = asyncio.Event()

        async def one(node: dict[str, Any]) -> dict[str, Any]:
            async with semaphore:
                item = await self.probe_node(
                    node, limiter=limiter, stop=stop, failure_threshold=depth
                )
            if on_item is not None:
                maybe = on_item(bool(item["success"]), bool(item["skipped"]))
                if inspect.isawaitable(maybe):
                    await maybe
            return item

        items = await asyncio.gather(*(one(node) for node in rows))
        ok = sum(1 for item in items if item["success"])
        failed = sum(1 for item in items if not item["skipped"] and not item["success"])
        skipped = sum(1 for item in items if item["skipped"])
        message = "检测完成"
        if stop.is_set():
            message = "共享冷却触发，剩余代理已跳过"
        return {"items": list(items), "ok": ok, "failed": failed,
                "skipped": skipped, "limited": stop.is_set(), "message": message}

    async def fetch_enabled_queries(self, *, probe_inline: bool = True, source_refresh: bool = False,
                                    manual: bool = False, run_id=None, token=None) -> dict[str, Any]:
        settings = await self.settings()
        key = str(settings.get("hunter_key") or "").strip()
        if not key:
            raise HunterProxyPoolBlocked("未配置 Hunter API Key，请先在代理池设置中填写")
        queries = [dict(row) for row in await self.repo.list_hunter_proxy_queries()]
        enabled = [query for query in queries if query.get("enabled")]
        skipped = []
        daily_limit = None
        if source_refresh:
            daily_limit = resolve_hunter_source_daily_max_points(settings)
            sources = await self.repo.list_proxy_sources()
            source = next((dict(row) for row in sources if row["id"] == "hunter"), {})
            reason = ("source_disabled" if not source.get("enabled") else
                      "automatic_budget_disabled" if not daily_limit else "")
            if reason:
                return {"queries": 0, "records": 0, "nodes": 0, "errors": [],
                        "skipped_reasons": [reason], "retry_reason": "", "retry_after": 0}
            if not manual:
                now = datetime.now(timezone.utc)
                due = []
                for query in enabled:
                    if query.get("last_run_at") and (now - query["last_run_at"]).total_seconds() < source["refresh_seconds"]:
                        skipped.append("query_not_due")
                    else:
                        due.append(query)
                enabled = due
        if not enabled:
            return {"queries": 0, "records": 0, "nodes": 0, "errors": [],
                    "skipped_reasons": skipped or ["no_enabled_queries"],
                    "retry_reason": "", "retry_after": 0}
        errors: list[str] = []
        records = 0
        pending_nodes: list[dict[str, Any]] = []
        all_nodes: list[dict[str, Any]] = []
        candidates: dict[str, dict] = {}
        seen: set[str] = set()
        added = duplicate = cooldown_skipped = 0
        probe_stats: dict[str, int] = {}
        rejected_endpoints = []
        quota_hit = False
        retry_reason = ""
        retry_after = 0.0
        usage = {"reserved_points": 0, "confirmed_points": 0, "unknown_charge_requests": 0}
        protocols, failure_reasons = {}, {}
        for query in enabled:
            try:
                result = await self.fetch_query(
                    query, probe_inline=False, background_probe=False, seen_endpoints=seen,
                    daily_limit=daily_limit, usage=usage,
                    refresh_seconds=(None if manual else source["refresh_seconds"]) if source_refresh else None,
                    run_id=run_id, token=token
                )
            except HunterProxyPoolQuotaError as exc:
                errors.append(f"{query.get('label') or query.get('syntax')}: {exc}")
                quota_hit = True
                if not records:
                    skipped.append("daily_budget_exhausted")
                break
            except HunterProxyPoolRateLimited as exc:
                # A real 429 carries an upstream Retry-After. Keep that exact
                # interval; the source scheduler must not shorten it.
                if source_refresh:
                    errors.append(f"{query.get('label') or query.get('syntax')}: {exc}")
                    skipped.append("blocked_or_rate_limited")
                    retry_reason = "rate_limited"
                    retry_after = max(60.0, float(exc.retry_after or 0.0))
                    break
                raise
            except HunterProxyPoolBlocked as exc:
                # Missing key/proxy egress is a retryable environment block,
                # not a full refresh-interval failure.
                if source_refresh:
                    errors.append(f"{query.get('label') or query.get('syntax')}: {exc}")
                    skipped.append("blocked_or_rate_limited")
                    retry_reason = "blocked"
                    break
                raise
            except HunterProxyPoolError as exc:
                errors.append(f"{query.get('label') or query.get('syntax')}: {exc}")
                continue
            records += int(result.get("records") or 0)
            for scheme, counts in result.get("protocols", {}).items():
                dest = protocols.setdefault(scheme, {})
                for name, value in counts.items():
                    dest[name] = dest.get(name, 0) + value
            for reason, count in result.get("failure_reasons", {}).items():
                failure_reasons[reason] = failure_reasons.get(reason, 0) + count
            pending_nodes.extend(result.get("pending_nodes") or [])
            all_nodes.extend(result.get("nodes") or [])
            candidates.update({p["url"]: p for p in result.get("candidates", [])})
            added += int(result.get("added") or 0)
            duplicate += int(result.get("duplicate") or 0)
            cooldown_skipped += int(result.get("cooldown_skipped") or 0)
            for key, value in result.get("probe_stats", {}).items():
                probe_stats[key] = probe_stats.get(key, 0) + value
            rejected_endpoints.extend(result.get("rejected_endpoints", []))
            if result.get("limited"):
                errors.append(result["error"])
                quota_hit = True
                break
        if probe_inline and pending_nodes:
            probed = await self.probe_nodes(pending_nodes)
            if probed.get("limited"):
                errors.append(str(probed.get("message") or "共享冷却中"))
        if quota_hit and not records and not source_refresh:
            raise HunterProxyPoolQuotaError("；".join(errors))
        return {"queries": len(enabled), "records": records,
                **probe_stats, "rejected_endpoints": rejected_endpoints,
                "nodes": len(seen), "added": added, "duplicate": duplicate,
                "cooldown_skipped": cooldown_skipped, "pending_nodes": pending_nodes,
                "all_nodes": all_nodes, "candidates": list(candidates.values()), "errors": errors,
                "limited": quota_hit, "skipped_reasons": skipped, **usage,
                "retry_reason": retry_reason, "retry_after": retry_after,
                "protocols": protocols, "failure_reasons": failure_reasons}

    async def fetch_due(self) -> dict[str, Any]:
        settings = await self.settings()
        last = settings.get("last_fetch_at")
        interval = int(settings.get("fetch_interval_seconds") or 86400)
        if last is not None:
            now = datetime.now(timezone.utc)
            if (now - last).total_seconds() < interval:
                return {"skipped": True, "message": "未到拉取间隔"}
        try:
            result = await self.fetch_enabled_queries(probe_inline=True, source_refresh=True)
        except HunterProxyPoolBlocked as exc:
            await self.repo.set_proxy_pool_error(str(exc))
            return {"skipped": False, "error": str(exc), "blocked": True}
        except HunterProxyPoolError as exc:
            await self.repo.mark_proxy_pool_fetch(str(exc)[:1000])
            return {"skipped": False, "error": str(exc)}
        detail = "；".join(result.get("errors") or [])[:1000]
        await self.repo.mark_proxy_pool_fetch(detail)
        return {"skipped": False, **result, "error": detail}

    async def probe_due(self) -> dict[str, Any]:
        settings = await self.settings()
        interval = int(settings.get("probe_interval_seconds") or 21600)
        # The repository checks each node itself; newly discovered probing
        # nodes are due immediately even when the last full pass was recent.
        nodes = await self.repo.due_proxy_pool_nodes(interval, MAX_PROBE_BATCH)
        if not nodes:
            return {"skipped": True, "message": "没有到期代理"}
        result = await self.probe_nodes(nodes)
        error = result.get("message") if result.get("limited") else ""
        await self.repo.mark_proxy_pool_probe(str(error or ""))
        return {"skipped": False, **result}

    async def cleanup(self, days: int | None = None, *, scope: str = "dead") -> int:
        settings = await self.settings()
        value = int(settings.get("cleanup_days") or 7) if days is None else int(days)
        if scope == "unhealthy" and hasattr(self.repo, "delete_unhealthy_proxy_pool_nodes"):
            return await self.repo.delete_unhealthy_proxy_pool_nodes(value)
        return await self.repo.delete_dead_proxy_pool_nodes(value)


async def proxy_pool_tick(repo: Repository, *, fetch_hunter: bool = True) -> None:
    """One scheduler tick: due Hunter fetch, due re-probe, dead-node cleanup.

    Exceptions are intentionally not swallowed here: ``app.worker`` supervises
    the loop, counts consecutive failures and restarts it with a backoff.
    """
    service = HunterProxyPoolService(repo)
    settings = await repo.get_proxy_pool_settings()
    fetch_result = await service.fetch_due() if fetch_hunter else {"skipped": True}
    if not fetch_result.get("skipped"):
        log.info("hunter proxy fetch: %s", fetch_result)
    probe_result = await service.probe_due()
    if not probe_result.get("skipped"):
        log.info("hunter proxy probe: ok=%s failed=%s skipped=%s",
                 probe_result.get("ok"), probe_result.get("failed"),
                 probe_result.get("skipped"))
    deleted = await service.cleanup(int(settings.get("cleanup_days") or 7))
    if deleted:
        log.info("hunter proxy cleanup removed %s dead nodes", deleted)


async def proxy_pool_loop(repo: Repository, stop: asyncio.Event | None = None) -> None:
    """Standalone scheduler loop; the worker supervises the tick instead."""
    stop = stop if stop is not None else asyncio.Event()
    while not stop.is_set():
        try:
            await proxy_pool_tick(repo)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - keep the scheduler alive
            log.exception("hunter proxy pool tick failed")
        if await sleep_or_stop(stop, AUTO_TICK_SECONDS):
            break


PROBE_ALL_BATCH_SIZE = 100


def _empty_probe_status(scope: str) -> dict[str, Any]:
    return {
        "job_id": None,
        "scope": scope,
        "status": "idle",
        "running": False,
        "already_running": False,
        "total": 0,
        "done": 0,
        "healthy": 0,
        "ok": 0,
        "failed": 0,
        "skipped": 0,
        "limited": False,
        "started_at": None,
        "finished_at": None,
        "message": "",
        "filters": {},
    }


class ProxyProbeJobManager:
    """Singleton-per-scope coordinator for asynchronous full-pool probing."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}
        self._jobs: dict[str, dict[str, Any]] = {}
        self._tasks: dict[str, asyncio.Task[Any]] = {}

    def _lock(self, scope: str) -> asyncio.Lock:
        lock = self._locks.get(scope)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[scope] = lock
        return lock

    def status(self, scope: str) -> dict[str, Any]:
        job = self._jobs.get(scope)
        if not job:
            return _empty_probe_status(scope)
        return {**job, "already_running": False, "filters": dict(job.get("filters") or {})}

    def _finalize_job_cancelled(self, job: dict[str, Any], message: str) -> None:
        job["status"] = "cancelled"
        job["running"] = False
        job["finished_at"] = job.get("finished_at") or datetime.now(timezone.utc)
        job["message"] = message

    def _cleanup_task(
        self,
        scope: str,
        job: dict[str, Any],
        current_task: asyncio.Task[Any] | None,
        cancel_message: str,
    ) -> None:
        if current_task is not None and self._tasks.get(scope) is current_task:
            self._tasks.pop(scope, None)
        if job.get("running"):
            job["running"] = False
            job["finished_at"] = job.get("finished_at") or datetime.now(timezone.utc)
            if job.get("status") == "running":
                job["status"] = "cancelled"
                job["message"] = cancel_message

    def reset(self, scope: str | None = None) -> None:
        scopes = [scope] if scope else list(set(self._jobs) | set(self._tasks))
        for item in scopes:
            task = self._tasks.pop(item, None)
            if task is not None and not task.done():
                task.cancel()
            self._jobs.pop(item, None)

    async def shutdown(self) -> None:
        tasks: list[tuple[str, asyncio.Task[Any]]] = []
        for scope, task in list(self._tasks.items()):
            if task is not None and not task.done():
                task.cancel()
                tasks.append((scope, task))
            else:
                self._tasks.pop(scope, None)
        if tasks:
            await asyncio.gather(*(task for _, task in tasks), return_exceptions=True)
        for scope, task in tasks:
            if self._tasks.get(scope) is task:
                self._tasks.pop(scope, None)
            job = self._jobs.get(scope)
            if job and job.get("running"):
                self._finalize_job_cancelled(job, "服务关闭，后台测活已取消")

    async def wait(self, scope: str) -> dict[str, Any]:
        task = self._tasks.get(scope)
        if task is not None and not task.done():
            await task
        return self.status(scope)

    async def start_pool_probe(
        self,
        repo: Repository,
        rows: list[dict[str, Any]],
        *,
        filters: dict[str, Any] | None = None,
        batch_size: int = PROBE_ALL_BATCH_SIZE,
    ) -> dict[str, Any]:
        scope = "pool"
        async with self._lock(scope):
            existing = self._jobs.get(scope)
            task = self._tasks.get(scope)
            if existing and existing.get("running") and task is not None and not task.done():
                return {
                    **existing,
                    "already_running": True,
                    "message": "全量测活任务已在后台运行中",
                    "filters": dict(existing.get("filters") or {}),
                }

            now = datetime.now(timezone.utc)
            if not rows:
                done_job = {
                    **_empty_probe_status(scope),
                    "job_id": str(uuid4()),
                    "status": "succeeded",
                    "running": False,
                    "started_at": now,
                    "finished_at": now,
                    "message": "没有需要检测的代理",
                    "filters": dict(filters or {}),
                }
                self._jobs[scope] = done_job
                return {**done_job, "filters": dict(done_job["filters"])}

            job: dict[str, Any] = {
                "job_id": str(uuid4()),
                "scope": scope,
                "status": "running",
                "running": True,
                "already_running": False,
                "total": len(rows),
                "done": 0,
                "healthy": 0,
                "ok": 0,
                "failed": 0,
                "skipped": 0,
                "limited": False,
                "started_at": now,
                "finished_at": None,
                "message": f"正在后台测活 {len(rows)} 个代理节点...",
                "filters": dict(filters or {}),
            }
            self._jobs[scope] = job
            chunk_size = max(1, int(batch_size))

            async def runner() -> None:
                service = HunterProxyPoolService(repo)
                current_task = asyncio.current_task()
                try:
                    for offset in range(0, len(rows), chunk_size):
                        batch = rows[offset : offset + chunk_size]
                        base_ok = int(job["healthy"])
                        base_failed = int(job["failed"])
                        base_skipped = int(job["skipped"])
                        live_ok = 0
                        live_failed = 0
                        live_skipped = 0

                        def on_item(success: bool, skipped: bool) -> None:
                            nonlocal live_ok, live_failed, live_skipped
                            if skipped:
                                live_skipped += 1
                            elif success:
                                live_ok += 1
                            else:
                                live_failed += 1
                            job["healthy"] = base_ok + live_ok
                            job["ok"] = job["healthy"]
                            job["failed"] = base_failed + live_failed
                            job["skipped"] = base_skipped + live_skipped
                            job["done"] = job["healthy"] + job["failed"] + job["skipped"]
                            job["message"] = (
                                f"测活中 {job['done']} / {job['total']} · 健康 {job['healthy']}"
                            )

                        res = await service.probe_nodes(batch, on_item=on_item)
                        job["healthy"] = base_ok + int(res.get("ok") or 0)
                        job["ok"] = job["healthy"]
                        job["failed"] = base_failed + int(res.get("failed") or 0)
                        job["skipped"] = base_skipped + int(res.get("skipped") or 0)
                        job["done"] = job["healthy"] + job["failed"] + job["skipped"]
                        if res.get("limited"):
                            job["limited"] = True
                    job["status"] = "succeeded"
                    job["running"] = False
                    job["finished_at"] = datetime.now(timezone.utc)
                    job["message"] = (
                        f"全量测活完成：健康 {job['healthy']} · 失败 {job['failed']} · 跳过 {job['skipped']}"
                        if not job["limited"]
                        else f"全量测活结束（触发共享冷却）：健康 {job['healthy']} · 失败 {job['failed']} · 跳过 {job['skipped']}"
                    )
                except asyncio.CancelledError:
                    self._finalize_job_cancelled(job, "全量测活已取消")
                    raise
                except Exception as exc:
                    job["status"] = "failed"
                    job["running"] = False
                    job["finished_at"] = datetime.now(timezone.utc)
                    job["message"] = f"全量测活异常终止：{_safe_error(exc)}"
                    log.exception("full proxy pool probe failed")
                finally:
                    self._cleanup_task(scope, job, current_task, "全量测活已取消")

            self._tasks[scope] = spawn_background(runner())
            return {**job, "filters": dict(job["filters"])}

    async def start_manual_probe(
        self,
        repo: Repository,
        rows: list[dict[str, Any]],
        *,
        probe_fn: Callable[[Any], Awaitable[Any]],
        filters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        scope = "manual"
        async with self._lock(scope):
            existing = self._jobs.get(scope)
            task = self._tasks.get(scope)
            if existing and existing.get("running") and task is not None and not task.done():
                return {
                    **existing,
                    "already_running": True,
                    "message": "手动代理全量测活任务已在后台运行中",
                    "filters": dict(existing.get("filters") or {}),
                }

            now = datetime.now(timezone.utc)
            if not rows:
                done_job = {
                    **_empty_probe_status(scope),
                    "job_id": str(uuid4()),
                    "status": "succeeded",
                    "running": False,
                    "started_at": now,
                    "finished_at": now,
                    "message": "没有需要检测的手动代理",
                    "filters": dict(filters or {}),
                }
                self._jobs[scope] = done_job
                return {**done_job, "filters": dict(done_job["filters"])}

            getter = getattr(repo, "get_proxy_pool_settings", None)
            pool_settings = dict(await getter()) if getter is not None else {}
            requested_width = int(pool_settings.get("probe_concurrency") or 8)
            width = max(
                1,
                min(
                    settings.icp_probe_concurrency,
                    settings.proxy_probe_stage1_max_concurrency,
                    requested_width,
                ),
            )

            job: dict[str, Any] = {
                "job_id": str(uuid4()),
                "scope": scope,
                "status": "running",
                "running": True,
                "already_running": False,
                "total": len(rows),
                "done": 0,
                "healthy": 0,
                "ok": 0,
                "failed": 0,
                "skipped": 0,
                "limited": False,
                "started_at": now,
                "finished_at": None,
                "message": f"正在后台测活 {len(rows)} 个手动代理...",
                "filters": dict(filters or {}),
            }
            self._jobs[scope] = job

            async def runner() -> None:
                from fastapi import HTTPException

                current_task = asyncio.current_task()
                semaphore = asyncio.Semaphore(width)

                async def one(row: dict[str, Any]) -> None:
                    completed = False
                    async with semaphore:
                        try:
                            await probe_fn(row["id"])
                            job["healthy"] += 1
                            job["ok"] = job["healthy"]
                            completed = True
                        except HTTPException as exc:
                            completed = True
                            if exc.status_code in {409, 429}:
                                job["skipped"] += 1
                                detail_text = str(exc.detail or "")
                                if exc.status_code == 429 and (
                                    "icp" in detail_text.lower()
                                    or any(token in detail_text for token in ("工信部", "限流", "429"))
                                ):
                                    job["limited"] = True
                            else:
                                job["failed"] += 1
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            completed = True
                            job["failed"] += 1
                        finally:
                            if completed:
                                job["done"] += 1
                                job["message"] = (
                                    f"测活中 {job['done']} / {job['total']} · 健康 {job['healthy']}"
                                )

                try:
                    await asyncio.gather(*(one(row) for row in rows))
                    job["status"] = "succeeded"
                    job["running"] = False
                    job["finished_at"] = datetime.now(timezone.utc)
                    job["message"] = (
                        f"手动代理测活完成：通过 {job['healthy']} · 冷却跳过 {job['skipped']} · 失败 {job['failed']}"
                    )
                except asyncio.CancelledError:
                    self._finalize_job_cancelled(job, "手动代理测活已取消")
                    raise
                except Exception as exc:
                    job["status"] = "failed"
                    job["running"] = False
                    job["finished_at"] = datetime.now(timezone.utc)
                    job["message"] = f"手动代理测活异常终止：{_safe_error(exc)}"
                    log.exception("manual proxy probe-all failed")
                finally:
                    self._cleanup_task(scope, job, current_task, "手动代理测活已取消")

            self._tasks[scope] = spawn_background(runner())
            return {**job, "filters": dict(job["filters"])}


probe_job_manager = ProxyProbeJobManager()
