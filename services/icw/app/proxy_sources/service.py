from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import httpx

from app.icp_budget import SharedIcpLimiter, IcpSharedRateLimited, icp_http_request, retry_after_seconds
from app.proxy_pool import ICP_PROBE_URL, ProxyPoolTransport, parse_proxy_url, probe_icp_proxy, redact_proxy_error, require_proxy_urls
from app.proxy_sources.base import Candidate, SourceHttpError, parse_candidate
from app.proxy_sources.catalog import ProxySourceRegistry, default_registry
from app.proxy_sources.prober import (
    ProbeResult, TianyanchaCapabilityError, domestic_reachable, probe_candidates, tianyancha_retry_after,
    verify_tianyancha,
)
from app.settings import settings

BLOCKED_RETRY_BASE_SECONDS = 300
BLOCKED_RETRY_MAX_SECONDS = 3600
MIN_SOURCE_GAP_SECONDS = 300
DEFAULT_PROBE_INTERVAL_SECONDS = 1800
PROBE_LEASE_HEARTBEAT_SECONDS = 30.0


def _source_retry_at(stats: dict, last_run_at: datetime | None) -> datetime | None:
    """Return the absolute end of a source cooldown.

    New rows persist ``retry_at`` so a countdown can be advanced without
    moving the original attempt time. Rows written before that field existed
    fall back to the historical ``last_run_at + retry_seconds`` calculation.
    """
    raw = stats.get("retry_at")
    if isinstance(raw, str) and raw:
        try:
            value = datetime.fromisoformat(raw)
        except ValueError:
            value = None
        if value is not None:
            return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if last_run_at is None:
        return None
    retry_seconds = max(0, int(stats.get("retry_seconds") or 0))
    return last_run_at + timedelta(seconds=max(MIN_SOURCE_GAP_SECONDS, retry_seconds))


def counters() -> dict[str, Any]:
    return dict.fromkeys((
        "raw", "fetched", "unique", "added", "duplicate", "cooldown_skipped",
        "stage1_done", "stage1_ok", "stage2_done", "tls_ok", "global_ok", "cn_ok",
        "cn_candidates", "icp_attempted", "icp_verified", "tyc_attempted", "tyc_verified",
        "tyc_rejected", "on_result_error", "errors", "rejected",
    ), 0)


def _probe_widths(pool_settings: dict) -> tuple[int, int]:
    """Bounds come from the UI's probe_concurrency, never hardcoded bursts."""
    base = max(1, int(pool_settings.get("probe_concurrency") or 20))
    stage1 = max(1, min(settings.proxy_probe_stage1_max_concurrency, base))
    stage2 = max(1, min(settings.proxy_probe_stage2_max_concurrency, (base + 1) // 2))
    return stage1, stage2


def _probe_interval(pool_settings: dict) -> int:
    return max(60, int(pool_settings.get("probe_interval_seconds") or DEFAULT_PROBE_INTERVAL_SECONDS))


def _cleanup_days(pool_settings: dict) -> int:
    return max(1, int(pool_settings.get("cleanup_days") or 7))


def _tyc_recheck_seconds(entry_id: Any) -> int:
    """Six-hour baseline plus deterministic per-entry jitter.

    Jitter is stable for one row, so repeated ticks cannot accidentally turn
    over one real Tianyancha search per minute across the manual pool.
    """
    base = max(60, int(settings.manual_tyc_recheck_seconds))
    jitter = max(0, int(settings.manual_tyc_recheck_jitter_seconds))
    if not jitter:
        return base
    offset = int.from_bytes(hashlib.sha256(str(entry_id).encode()).digest()[:4], "big") % (jitter + 1)
    return base + offset


def _manual_tyc_due(row: dict, now: datetime) -> bool:
    checked = row.get("tyc_checked_at")
    if not checked:
        return True
    if tianyancha_retry_after(row, now):
        return False
    return (now - checked).total_seconds() >= _tyc_recheck_seconds(row.get("id"))


def _merge_numeric_dicts(per_source: dict[str, dict], key: str) -> dict[str, int]:
    merged: dict[str, int] = {}
    for source in per_source.values():
        if not isinstance(source, dict):
            continue
        values = source.get(key)
        if not isinstance(values, dict):
            continue
        for name, count in values.items():
            if isinstance(count, (int, float)):
                merged[name] = merged.get(name, 0) + int(count)
    return merged


def _http_status(source: dict) -> int | None:
    """Current HTTP status for one list fetch, never a previous run's value."""
    attempts = source.get("url_attempts")
    if isinstance(attempts, dict):
        for detail in reversed(list(attempts.values())):
            match = re.search(r"HTTP\s+(\d{3})", str(detail))
            if match:
                return int(match.group(1))
    value = source.get("http_status")
    return int(value) if isinstance(value, (int, float)) else None


def _weighted_p50(values: list[tuple[int, int]]) -> int | None:
    weighted = [(int(latency), max(1, int(weight))) for latency, weight in values
                if isinstance(latency, (int, float))]
    if not weighted:
        return None
    total = sum(weight for _, weight in weighted)
    target = (total + 1) // 2
    consumed = 0
    for latency, weight in sorted(weighted):
        consumed += weight
        if consumed >= target:
            return latency
    return weighted[-1][0]


def aggregate_run_stats(per_source: dict[str, dict], union_counts: dict | None = None,
                        retired: int = 0) -> dict[str, Any]:
    """Build the top-level run.stats from *this* run's per-source results only.

    Never inherit ``proxy_sources.stats``: terminal status, retry/backoff and
    HTTP-cache fields from a previous run used to leak into a later successful
    run and made the top-level projection contradict per_source.
    """
    data = counters()
    exact = union_counts or {}
    for key in counters():
        if key in exact:
            data[key] = int(exact[key] or 0)
        else:
            data[key] = sum(int(v.get(key) or 0) for v in per_source.values()
                            if isinstance(v, dict) and isinstance(v.get(key), (int, float)))
    data["retired"] = int(retired)
    data["protocols"] = _merge_numeric_dicts(per_source, "protocols")
    data["failure_reasons"] = _merge_numeric_dicts(per_source, "failure_reasons")
    for name in ("reserved_points", "confirmed_points", "unknown_charge_requests"):
        data[name] = sum(int(v.get(name) or 0) for v in per_source.values() if isinstance(v, dict))
    data["survival_rate"] = data["global_ok"] / data["stage1_done"] if data["stage1_done"] else 0
    data["p50_ms"] = _weighted_p50([
        (v.get("p50_ms"), v.get("stage1_done") or v.get("fetched") or 1)
        for v in per_source.values() if isinstance(v, dict)
    ])

    reasons = []
    retry_seconds = 0
    failure_streak = 0
    blocked_streak = 0
    retry_reasons = set()
    retry_ats = set()
    for source in per_source.values():
        if not isinstance(source, dict):
            continue
        if source.get("error"):
            reasons.append(str(source["error"]))
        retry_seconds = max(retry_seconds, int(source.get("retry_seconds") or 0))
        failure_streak = max(failure_streak, int(source.get("failure_streak") or 0))
        blocked_streak = max(blocked_streak, int(source.get("blocked_streak") or 0))
        if source.get("retry_reason"):
            retry_reasons.add(str(source["retry_reason"]))
        if source.get("retry_at"):
            retry_ats.add(str(source["retry_at"]))
    data["error"] = "；".join(dict.fromkeys(reasons))[:1000]
    data["retry_seconds"] = retry_seconds
    data["failure_streak"] = failure_streak
    data["blocked_streak"] = blocked_streak
    data["retry_reason"] = (next(iter(retry_reasons)) if len(retry_reasons) == 1 else
                            "mixed" if retry_reasons else "")
    data["retry_at"] = next(iter(retry_ats)) if len(per_source) == 1 and len(retry_ats) == 1 else ""

    lists = [(sid, v) for sid, v in per_source.items()
             if isinstance(v, dict) and "not_modified" in v]
    if lists:
        data["not_modified"] = all(bool(v.get("not_modified")) for _, v in lists)
        data["coverage_complete"] = all(v.get("coverage_complete", True) for _, v in lists)
        data["coverage_note"] = "；".join(dict.fromkeys(
            str(v.get("coverage_note") or "") for _, v in lists if v.get("coverage_note")))
        attempts: dict[str, str] = {}
        for _, source in lists:
            values = source.get("url_attempts")
            if isinstance(values, dict):
                attempts.update({str(key): str(value) for key, value in values.items()})
        data["url_attempts"] = attempts
        statuses = {_http_status(v) for _, v in lists}
        if len(lists) == 1:
            status_value = next(iter(statuses))
            if status_value is not None:
                data["http_status"] = status_value
        elif len(statuses) == 1 and None not in statuses:
            data["http_status"] = next(iter(statuses))
    return data


def candidate_for_node(row, source_id):
    candidate = parse_candidate(row["url"])
    if candidate is None and source_id == "manual":
        parsed = parse_proxy_url(row["url"])
        candidate = Candidate(parsed["scheme"], parsed["host"], parsed["port"], row["url"])
    return candidate


def run_view(row: Any) -> dict:
    data = dict(row)
    stats = {**counters(), **(data.pop("stats", None) or {})}
    # Database fencing tokens are internal, not public execution identifiers.
    data.pop("worker_token", None)
    data.pop("lease_until", None)
    # Inventory summaries carry safe error messages; retain the legacy numeric
    # top-level error counter for consumers of the shared run-history API.
    errors = stats["errors"]
    return {**stats, **data, "errors": len(errors) if isinstance(errors, list) else errors, "summary": stats}


class ProxySourceService:
    def __init__(self, repo, registry: ProxySourceRegistry | None = None) -> None:
        self.repo = repo
        self.registry = registry or default_registry()

    async def _pool_settings(self) -> dict:
        getter = getattr(self.repo, "get_proxy_pool_settings", None)
        return dict(await getter()) if getter is not None else {}

    async def _tyc_cooldowns(self, endpoints: list[str]) -> dict[str, float]:
        reader = getattr(self.repo, "proxy_pool_tyc_states", None)
        if reader is None or not endpoints:
            return {}
        rows = await reader(endpoints)
        return {row["endpoint_key"]: tianyancha_retry_after(dict(row)) for row in rows}

    async def _record_tyc_failure(self, node_id, error: str) -> None:
        try:
            await self.repo.set_proxy_pool_tyc_failure(node_id, error=error)
        except asyncio.CancelledError:
            raise
        except Exception:
            # The result row still persists tyc_checked_at/last_error below,
            # so an as-yet-unwritten node is not silently forgotten.
            return

    async def _record_tyc_success(self, node_id) -> None:
        setter = getattr(self.repo, "set_proxy_pool_tyc_success", None)
        if setter is None:
            return
        try:
            await setter(node_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    async def admit_business(self, result: ProbeResult, *, tyc_block: asyncio.Event | None = None,
                             tyc_semaphore: asyncio.Semaphore | None = None,
                             tyc_cooldown: float = 0.0) -> None:
        """Verify ICP/TYC independently of the overseas generic target.

        A failed TYC check only clears ``tyc_ok``; it never aborts the batch.
        A 429/Retry-After sets ``tyc_block`` so the remaining candidates in this
        batch keep their global/ICP results without hammering the provider.
        """
        candidate = result.candidate
        if candidate.scheme == "socks4":
            # SOCKS4 has no remote DNS and is excluded from ICP/TYC routing.
            return
        if result.connection_failure:
            # The proxy listener itself is unreachable. A second CONNECT to a
            # mainland target would only repeat the same hard failure; a
            # timeout stays eligible because it may be an overseas-only block.
            return
        if not (result.global_ok and result.region == "cn"):
            if not settings.proxy_probe_domestic_fallback:
                return
            try:
                await domestic_reachable(candidate)
            except asyncio.CancelledError:
                raise
            except Exception:
                return
            result.cn_ok = True
        # Candidate identity remains the same after admission, so ICP probes,
        # authentication and pages share this entry's database lease/budget.
        node_id = await self.repo.proxy_candidate_id(candidate.endpoint_key)
        limiter = SharedIcpLimiter(self.repo.pool)

        async def operation():
            async with icp_http_request("GET", ICP_PROBE_URL):
                return await probe_icp_proxy(candidate.url)

        result.icp_attempted = True
        try:
            result.icp_latency_ms = await limiter.run(f"proxy:{node_id}", operation)
            result.capabilities["icp_ok"] = True
            if result.latency_ms is None and result.icp_latency_ms is not None:
                result.latency_ms = result.icp_latency_ms
        except IcpSharedRateLimited as exc:
            if exc.upstream:
                await limiter.cooldown(None, exc.delay)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        if not result.capabilities["icp_ok"]:
            return
        if tyc_cooldown > 0:
            result.tyc_error = f"天眼查能力冷却中：{tyc_cooldown:g} 秒后重试"
            return
        if tyc_block is not None and tyc_block.is_set():
            result.tyc_error = "天眼查本批已触发限流，跳过后续能力检测"
            return
        result.tyc_attempted = True

        async def check() -> bool:
            return await verify_tianyancha(candidate.url)

        try:
            if tyc_semaphore is None:
                ok = await check()
            else:
                async with tyc_semaphore:
                    ok = await check()
            result.capabilities["tyc_ok"] = ok
            await self._record_tyc_success(node_id)
        except TianyanchaCapabilityError as exc:
            result.capabilities["tyc_ok"] = False
            result.tyc_error = str(exc)
            await self._record_tyc_failure(node_id, str(exc))
            if exc.http_status == 429 or exc.retry_after:
                if tyc_block is not None:
                    tyc_block.set()

    async def ingest_candidates(self, values: list[dict], source_id: str, query_id: str = "",
                                *, on_result=None, run_id=None, token=None,
                                on_result_error=None) -> list[dict]:
        pool_settings = await self._pool_settings()
        stage1_width, stage2_width = _probe_widths(pool_settings)
        interval = _probe_interval(pool_settings)
        eligible = await self.repo.eligible_proxy_candidates(values)
        candidates = [c for row in eligible if (c := candidate_for_node(row, source_id))]
        saved = [dict(row) for row in await self.repo.verified_proxy_candidates(values)]
        if saved:
            await self.repo.link_verified_proxy_candidates([row["endpoint_key"] for row in saved], source_id, query_id)
        cooldowns = await self._tyc_cooldowns([c.endpoint_key for c in candidates])
        tyc_block = asyncio.Event()
        tyc_semaphore = asyncio.Semaphore(max(1, settings.proxy_probe_tyc_concurrency))
        admit_semaphore = asyncio.Semaphore(max(2, stage2_width))

        async def observed(result):
            async with admit_semaphore:
                await self.admit_business(
                    result, tyc_block=tyc_block, tyc_semaphore=tyc_semaphore,
                    tyc_cooldown=cooldowns.get(result.candidate.endpoint_key, 0.0))
            rows = await self.repo.save_verified_proxy_candidates(
                [result.row()], source_id, query_id, run_id=run_id, token=token,
                probe_interval_seconds=interval)
            saved.extend(dict(row) for row in rows)
            if on_result:
                await on_result(result)

        await probe_candidates(
            candidates, stage1_concurrency=stage1_width, stage2_concurrency=stage2_width,
            on_result=observed, on_result_error=on_result_error)
        return saved

    async def sources(self) -> list[dict]:
        settings = await self.repo.get_proxy_pool_settings()
        rows = await self.repo.list_proxy_sources()
        items = []
        for row in rows:
            data = dict(row)
            items.append({key: data[key] for key in
                          ("id", "kind", "label", "protocols", "enabled", "tier", "refresh_seconds",
                           "last_run_at", "next_due_at", "last_error", "stats")})
            items[-1].update(configured=data["kind"] != "hunter" or bool(settings.get("hunter_key")),
                             running=bool(data.get("running_run_id")), last_run_id=data.get("last_run_id"))
            items[-1]["last_error"] = redact_proxy_error(ValueError(data["last_error"])) if data["last_error"] else ""
        return items

    async def enqueue(self, source_ids: list[str] | None = None) -> dict:
        if source_ids is None:
            source_ids = [row["id"] for row in await self.repo.list_proxy_sources() if row["enabled"]]
        for source_id in source_ids:
            if source_id not in self.registry.sources:
                raise ValueError("代理来源不存在")
        run = await self.repo.enqueue_proxy_source_run(sorted(set(source_ids)))
        return {"run_id": run["id"], "status": run["status"], "source_ids": run["source_ids"],
                "message": "已启动后台采集与两级测活"}

    async def probe_nodes(self, nodes: list[dict], *, force: bool = False,
                          token=None, on_result=None, on_result_error=None) -> dict:
        token = token or uuid4()
        pool_settings = await self._pool_settings()
        stage1_width, stage2_width = _probe_widths(pool_settings)
        interval = _probe_interval(pool_settings)
        claimed = await self.repo.claim_source_probe_nodes([n["id"] for n in nodes], token, force=force)
        by_endpoint = {n["endpoint_key"]: n for n in claimed}
        candidates = [c for n in claimed if (c := candidate_for_node(n, n["source"])) is not None]
        cooldowns = await self._tyc_cooldowns([c.endpoint_key for c in candidates])
        tyc_block = asyncio.Event()
        tyc_semaphore = asyncio.Semaphore(max(1, settings.proxy_probe_tyc_concurrency))
        admit_semaphore = asyncio.Semaphore(max(2, stage2_width))
        pending: list[dict] = []
        last_flush = asyncio.get_running_loop().time()

        async def flush(batch: list[dict]) -> None:
            await self.repo.save_generic_probe_results(
                batch, token, probe_interval_seconds=interval)

        async def save(result: ProbeResult) -> None:
            nonlocal last_flush
            async with admit_semaphore:
                await self.admit_business(
                    result, tyc_block=tyc_block, tyc_semaphore=tyc_semaphore,
                    tyc_cooldown=cooldowns.get(result.candidate.endpoint_key, 0.0))
            pending.append(result.row())
            if len(pending) >= 100 or asyncio.get_running_loop().time() - last_flush >= .5:
                batch, pending[:] = list(pending), []
                last_flush = asyncio.get_running_loop().time()
                await flush(batch)
            if on_result:
                await on_result(result)

        renew = getattr(self.repo, "renew_source_probe_leases", None)

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(PROBE_LEASE_HEARTBEAT_SECONDS)
                with contextlib.suppress(Exception):
                    await renew(token)

        heartbeat_task = asyncio.create_task(heartbeat()) if renew is not None else None
        try:
            results = await probe_candidates(
                candidates, stage1_concurrency=stage1_width, stage2_concurrency=stage2_width,
                on_result=save, on_result_error=on_result_error)
            await flush(pending)
        finally:
            if heartbeat_task is not None:
                heartbeat_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await heartbeat_task
        saved = {n["id"]: dict(n) for n in await self.repo.proxy_pool_nodes_by_ids([n["id"] for n in claimed])}
        items = [{"id": by_endpoint[r.candidate.endpoint_key]["id"],
                  "status": saved.get(by_endpoint[r.candidate.endpoint_key]["id"], {}).get("status", "dead"),
                  "latency_ms": r.latency_ms,
                  "error": r.error or r.tyc_error, "skipped": False, "success": r.usable} for r in results]
        ok = sum(r.usable for r in results)
        return {"items": items, "ok": ok, "failed": len(results) - ok,
                "skipped": len(nodes) - len(results), "limited": False, "message": "通用两级检测完成"}

    async def _heartbeat(self, run_id, token) -> None:
        while True:
            await asyncio.sleep(25)
            await self.repo.heartbeat_proxy_source_run(run_id, token)

    async def execute_one(self) -> bool:
        token = uuid4()
        run = await self.repo.claim_proxy_source_run(token)
        if run is None:
            return False
        run_id = run["id"]
        pool_settings = await self._pool_settings()
        cleanup_days = _cleanup_days(pool_settings)
        run_union: dict[str, int] = {}
        per_source = dict(run["per_source"] or {})
        seen: set[str] = set()
        heartbeat = asyncio.create_task(self._heartbeat(run_id, token))
        last_save = 0.0
        progress_lock = asyncio.Lock()

        async def snapshot(phase="probing"):
            # Rebuild from current per_source + the run's union table every
            # time; a previous source or run must not leak status/HTTP fields.
            await self.repo.save_proxy_source_run(
                run_id, token, phase=phase,
                stats=aggregate_run_stats(per_source, run_union), per_source=per_source)

        try:
            states = {r["id"]: dict(r) for r in await self.repo.list_proxy_sources()}
            # Prefer the unbilled source before any explicitly budgeted search.
            for source_id in sorted(run["source_ids"], key=lambda sid: self.registry.get(sid).kind == "hunter"):
                if per_source.get(source_id, {}).get("status") in {"succeeded", "failed", "blocked"}:
                    continue
                source = self.registry.get(source_id)
                local = {**counters(), "status": "running", "coverage_complete": True}
                per_source[source_id] = local
                cache: dict = {}
                membership: dict[str, dict] = {}
                latencies = []
                error = ""
                retry = 0
                retry_reason = ""
                retry_after = 0.0
                next_due_seconds = None
                values = []
                union_counts = {}
                previous: dict = {}
                try:
                    await snapshot("fetching")
                    if not states[source_id]["enabled"]:
                        local.update(status="blocked", skipped_reasons=["source_disabled"])
                        continue
                    state = states[source_id]
                    previous = state.get("stats") or {}
                    last_run_at = state.get("last_run_at")
                    now = datetime.now(timezone.utc)
                    retry_until = _source_retry_at(previous, last_run_at)
                    if retry_until is not None and now < retry_until:
                        # Advance the countdown and the next allowed time before
                        # skipping. Leaving the old retry_seconds untouched is
                        # what let a fixed source stay pinned for a whole day.
                        remaining = max(1, int((retry_until-now).total_seconds() + .999))
                        cooldown_reason = str(previous.get("retry_reason") or "cooldown")
                        explicit_retry = bool(previous.get("retry_at")) or int(previous.get("retry_seconds") or 0) > 0
                        local.update(status="blocked", skipped_reasons=["source_cooldown"],
                                     retry_seconds=remaining, retry_at=retry_until.isoformat(),
                                     retry_reason=cooldown_reason)
                        if explicit_retry:
                            recent_error = str(state.get("last_error") or "").strip()
                            await self.repo.defer_proxy_source(
                                source_id, run_id, token, next_due_at=retry_until,
                                retry_seconds=remaining,
                                error=recent_error or f"代理源冷却中，下次允许 {retry_until.isoformat()}",
                            )
                        continue
                    if source.kind == "hunter":
                        from app.hunter_proxy_pool import (
                            HunterProxyPoolBlocked, HunterProxyPoolRateLimited, HunterProxyPoolService)
                        try:
                            fetched = await HunterProxyPoolService(self.repo).fetch_enabled_queries(
                                probe_inline=False, source_refresh=True, run_id=run_id, token=token)
                        except HunterProxyPoolBlocked as exc:
                            fetched = {"queries": 0, "records": 0, "nodes": 0, "errors": [str(exc)],
                                       "skipped_reasons": ["blocked_or_rate_limited"],
                                       "retry_reason": "blocked", "retry_after": 0}
                        except HunterProxyPoolRateLimited as exc:
                            fetched = {"queries": 0, "records": 0, "nodes": 0, "errors": [str(exc)],
                                       "skipped_reasons": ["blocked_or_rate_limited"],
                                       "retry_reason": "rate_limited", "retry_after": exc.retry_after}
                        retry_reason = str(fetched.get("retry_reason") or "")
                        retry_after = float(fetched.get("retry_after") or 0)
                        for key in ("reserved_points", "confirmed_points", "unknown_charge_requests", "skipped_reasons", "protocols", "failure_reasons"):
                            local[key] = fetched.get(key, [] if key == "skipped_reasons" else {} if key in {"protocols", "failure_reasons"} else 0)
                        local.update({k: fetched.get(k, 0) for k in counters() if k != "errors"})
                        local["raw"] = local["fetched"] = fetched.get("records", 0)
                        local["unique"] = fetched.get("nodes", 0)
                        nodes = fetched.get("pending_nodes", [])
                        membership = {p["url"]: {"endpoint_key": p["url"], "added": False, "cooldown_skipped": True}
                                      for p in fetched.get("candidates", [])}
                        for endpoint in fetched.get("rejected_endpoints", []):
                            membership[endpoint].update(rejected=True, cooldown_skipped=False)
                        for node in fetched.get("all_nodes", []):
                            endpoint = node.get("endpoint_key") or node["url"]
                            membership[endpoint] = {"endpoint_key": endpoint, "added": bool(node.get("added")),
                                                    "cooldown_skipped": bool(node.get("cooldown_skipped"))}
                        if fetched.get("errors"):
                            local["errors"] += len(fetched["errors"])
                            error = "；".join(str(item) for item in fetched["errors"])[:1000]
                            local["error"] = error
                        await self.repo.mark_proxy_pool_fetch(error)
                    else:
                        config = await self.repo.get_runtime_config()
                        # All list HTTP traffic uses the configured, healthy pool.
                        # This path never falls back to a direct HTTP connection.
                        config = {**config, "manual_proxies": [row for row in config.get("manual_proxies", [])
                                    if row.get("status") in {"ok", "ready"}]}
                        routes = require_proxy_urls(config, capability="global_ok")
                        async with httpx.AsyncClient(transport=ProxyPoolTransport(routes), timeout=10,
                                                     trust_env=False, follow_redirects=False) as client:
                            batch = await source.fetch(client, states[source_id])
                        local["raw"] = local["fetched"] = batch.raw
                        local["unique"] = len(batch.candidates)
                        local["not_modified"] = batch.not_modified
                        local["coverage_complete"] = batch.coverage_complete
                        local["coverage_note"] = batch.coverage_note
                        # Mirror order and every attempt stay visible on the
                        # run row, so a blocked address is diagnosed from
                        # data instead of a single redacted message.
                        local["url_attempts"] = dict(batch.attempts)
                        cache = batch.cache
                        nodes = []
                        membership = {row["endpoint_key"]: dict(row) for row in
                                      await self.repo.proxy_candidate_membership([c.row() for c in batch.candidates])}
                        values = [c.row() for c in batch.candidates if c.endpoint_key not in seen]
                        seen.update(c.endpoint_key for c in batch.candidates)

                    # A repeated endpoint in another source still gains its
                    # provenance relation, but never another probe in this run.
                    unique_nodes = []
                    for node in nodes:
                        endpoint = node.get("endpoint_key") or node["url"]
                        if endpoint not in seen:
                            seen.add(endpoint)
                            unique_nodes.append(node)

                    def note_result_error(_exc: Exception) -> None:
                        local["on_result_error"] += 1

                    async def observed(result: ProbeResult):
                        nonlocal last_save
                        local["stage1_done"] += 1
                        local["stage1_ok"] += result.stage1_ok
                        local["stage2_done"] += result.stage1_ok
                        local["tls_ok"] += result.tls_ok
                        local["global_ok"] += result.global_ok
                        local["cn_ok"] += result.global_ok and result.region == "cn"
                        local["cn_candidates"] += bool(result.cn_ok or result.region == "cn")
                        local["icp_attempted"] += result.icp_attempted
                        local["icp_verified"] += bool(result.capabilities.get("icp_ok"))
                        local["tyc_attempted"] += result.tyc_attempted
                        local["tyc_verified"] += bool(result.capabilities.get("tyc_ok"))
                        local["tyc_rejected"] += bool(result.tyc_attempted and not result.capabilities.get("tyc_ok"))
                        protocol = local.setdefault("protocols", {}).setdefault(result.candidate.scheme,
                            {"tested": 0, "handshake": 0, "tls": 0, "verified": 0, "icp_verified": 0,
                             "tyc_attempted": 0, "tyc_verified": 0, "icp_latency_total_ms": 0})
                        for name, value in (("tested", 1), ("handshake", result.stage1_ok),
                                            ("tls", result.tls_ok), ("verified", result.global_ok),
                                            ("icp_verified", bool(result.capabilities.get("icp_ok"))),
                                            ("tyc_attempted", result.tyc_attempted),
                                            ("tyc_verified", bool(result.capabilities.get("tyc_ok"))),
                                            ("icp_latency_total_ms", result.icp_latency_ms or 0)):
                            protocol[name] += value
                        if result.error:
                            reasons = local.setdefault("failure_reasons", {})
                            reasons[result.error] = reasons.get(result.error, 0) + 1
                        if result.tyc_error:
                            reasons = local.setdefault("failure_reasons", {})
                            reasons[result.tyc_error] = reasons.get(result.tyc_error, 0) + 1
                        if not result.usable:
                            membership[result.candidate.endpoint_key]["rejected"] = True
                            local["rejected"] += 1
                        if result.latency_ms is not None:
                            latencies.append(result.latency_ms)
                        now = asyncio.get_running_loop().time()
                        if now - last_save >= .5:
                            async with progress_lock:
                                if now - last_save >= .5:
                                    last_save = now
                                    await snapshot()

                    if values:
                        admitted = await self.ingest_candidates(
                            values, source_id, on_result=observed, run_id=run_id, token=token,
                            on_result_error=note_result_error)
                        for row in admitted:
                            membership[row["endpoint_key"]] = {"endpoint_key": row["endpoint_key"],
                                "added": row["added"], "cooldown_skipped": False}
                        local["added"] = sum(row["added"] for row in admitted)
                        local["duplicate"] = sum(not row["added"] for row in admitted)
                    local["cooldown_skipped"] = sum(row["cooldown_skipped"] for row in membership.values())
                    # Include already verified duplicates in provenance without
                    # a second network probe, even across aggregate channels.
                    await self.repo.link_verified_proxy_candidates(list(membership), source_id)
                    union_counts = await self.repo.record_proxy_run_endpoints(run_id, token, list(membership.values()))
                    run_union.clear()
                    run_union.update(union_counts)
                    if unique_nodes:
                        await self.probe_nodes(unique_nodes, token=token, on_result=observed,
                                               on_result_error=note_result_error)
                    local["status"] = (("blocked" if retry_reason in {"blocked", "rate_limited"}
                                        and not local.get("fetched") else "partial")
                                       if error else "succeeded")
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    error = redact_proxy_error(exc)
                    local["status"] = "failed"
                    local["errors"] += 1
                    attempts = getattr(exc, "attempts", None)
                    if attempts:
                        local["url_attempts"] = dict(attempts)
                    if isinstance(exc, SourceHttpError) and exc.status == 429:
                        retry = max(60, int(retry_after_seconds(exc.retry_after or "60")))
                    local["error"] = error
                local["p50_ms"] = int(statistics.median(latencies)) if latencies else None
                local["survival_rate"] = local["global_ok"] / local["stage1_done"] if local["stage1_done"] else 0
                # Bound generic failures by the configured interval and at most
                # one day. A missing key/proxy block is an environment issue, so
                # it retries on a short exponential window instead of a full
                # refresh interval; a real 429 keeps its upstream Retry-After.
                prior_failure_streak = int(previous.get("failure_streak") or 0)
                prior_blocked_streak = int(previous.get("blocked_streak") or 0)
                if error:
                    local["failure_streak"] = min(8, prior_failure_streak + 1)
                    if retry_reason == "blocked":
                        blocked_streak = min(8, prior_blocked_streak + 1)
                        local["blocked_streak"] = blocked_streak
                        retry = min(BLOCKED_RETRY_MAX_SECONDS,
                                    BLOCKED_RETRY_BASE_SECONDS * 2 ** (blocked_streak - 1))
                        next_due_seconds = retry
                        local["retry_reason"] = "blocked"
                    elif retry_reason == "rate_limited":
                        retry = max(60, int(retry_after or 0))
                        next_due_seconds = retry
                        local["blocked_streak"] = 0
                        local["retry_reason"] = "rate_limited"
                    else:
                        retry = max(retry, min(86400, states[source_id]["refresh_seconds"] * 2 ** local["failure_streak"]))
                        local["blocked_streak"] = 0
                        local["retry_reason"] = "failure"
                else:
                    local["failure_streak"] = 0
                    local["blocked_streak"] = 0
                    local["retry_reason"] = ""
                    retry = 0
                local["retry_seconds"] = int(retry)
                local["retry_at"] = (datetime.now(timezone.utc) + timedelta(seconds=int(retry))).isoformat() if retry else ""
                await self.repo.finish_proxy_source(source_id, run_id, token, stats=local, cache=cache,
                                                     error=error, retry_seconds=int(retry),
                                                     next_due_seconds=next_due_seconds)
                await snapshot("source_done")
            statuses = {v["status"] for v in per_source.values()}
            retired = await self.repo.delete_dead_proxy_pool_nodes(cleanup_days)
            status = "failed" if statuses == {"failed"} else "partial" if statuses & {"failed", "partial"} else "succeeded"
            final_stats = aggregate_run_stats(per_source, run_union, retired)
            final_stats["status"] = status
            await self.repo.save_proxy_source_run(run_id, token, phase="done", stats=final_stats,
                                                   per_source=per_source, status=status)
            await self.repo.release_proxy_source_run(run_id, token)
        finally:
            heartbeat.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat
        return True

    async def tick(self) -> None:
        pool_settings = await self._pool_settings()
        cleanup_days = _cleanup_days(pool_settings)
        await self.repo.cleanup_proxy_source_runs()
        await self.repo.delete_dead_proxy_pool_nodes(cleanup_days)
        now = datetime.now(timezone.utc)
        # Legacy manual entries must also prove mainland access before the
        # provider can use them; successful ICP tests alone are insufficient.
        config = await self.repo.get_runtime_config()
        pending = [row for row in config.get("manual_proxies", [])
                   if row.get("enabled") and row.get("status") in {"ok", "ready"}
                   and _manual_tyc_due(row, now)]
        from app.proxy_pool import manual_proxy_url
        # One scheduled entry, never an in-call fallback to another exit.
        # Persisted errors cannot lock the pool forever; the attempt timestamp
        # and this entry's Retry-After determine when it is eligible again.
        for row in pending[:1]:
            try:
                ok = await verify_tianyancha(manual_proxy_url(row))
            except TianyanchaCapabilityError as exc:
                await self.repo.set_manual_proxy_tyc_result(
                    row["id"], exc.available, row["updated_at"], error=str(exc))
                # Capability failure must not starve independent source refresh.
                continue
            await self.repo.set_manual_proxy_tyc_result(row["id"], ok, row["updated_at"])
        due = [r["id"] for r in await self.repo.list_proxy_sources()
               if r["enabled"] and not r["running_run_id"] and r["next_due_at"] <= now
               and (r["id"] != "hunter" or pool_settings.get("hunter_key"))]
        if due:
            await self.enqueue(due)
        # Source errors are isolated per source; a dead Hunter bootstrap cannot
        # prevent already queued public sources from being processed.
        await self.execute_one()
        rows = await self.repo.due_generic_proxy_nodes(_probe_interval(pool_settings))
        if rows:
            await self.probe_nodes([dict(row) for row in rows])
        await self.repo.delete_dead_proxy_pool_nodes(cleanup_days)
