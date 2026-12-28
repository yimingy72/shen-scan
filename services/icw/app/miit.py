from __future__ import annotations

import asyncio
import hashlib
import logging
import json
import os
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
from weakref import WeakKeyDictionary
from uuid import UUID, uuid4

import httpx

from app.icp_budget import (
    IcpBudgetError,
    IcpProxyCooling,
    IcpSharedRateLimited,
    SharedIcpLimiter,
    icp_http_request,
)
from app.repository import Repository
from app.scan_telemetry import record_work
from app.proxy_pool import (
    ICP_PROBE_URL,
    PROXY_PROTOCOL_ERRORS,
    PROXY_STATUS_DEAD,
    ProxyConnectionError,
    ProxyPoolError,
    _row_capabilities,
    is_connection_failure,
    manual_proxy_url,
    probe_egress,
    recent_icp_probed_routes,
    redact_proxy_error,
    redact_proxy_url,
    require_proxy_urls,
)
from app.settings import settings

log = logging.getLogger(__name__)


@contextmanager
def _icp_phase(run_id: UUID, phase: str, **fields):
    """Monotonic, overlapping spans; never interpret their sum as wall time."""
    started = _loop_time()
    started_at = time.time()
    outcome = "ok"
    error_origin: str | None = None
    upstream: bool | None = None
    try:
        yield
    except BaseException as exc:
        outcome = type(exc).__name__
        error_origin = getattr(exc, "error_origin", None)
        if isinstance(exc, IcpRateLimited):
            upstream = exc.upstream
        raise
    finally:
        payload = {
            "run_id": str(run_id), "phase": phase, **fields,
            "started_at": started_at,
            "elapsed_seconds": round(_loop_time() - started, 6),
            "outcome": outcome,
        }
        if error_origin is not None:
            payload["error_origin"] = error_origin
        if upstream is not None:
            payload["upstream"] = upstream
        log.info("icp_phase=%s", json.dumps(payload, ensure_ascii=False))


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    """Read a bounded integer override without failing module import."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        log.warning("ignoring invalid %s=%r; using %s", name, raw, default)
        return default
    return max(minimum, min(maximum, value))


def _env_float(name: str, default: float, *, minimum: float, maximum: float) -> float:
    """Read a bounded float override without failing module import."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        log.warning("ignoring invalid %s=%r; using %s", name, raw, default)
        return default
    return max(minimum, min(maximum, value))


# YMICP's own implementation documents 26 as the maximum reliable page size.
# Larger values are silently normalized upstream and can destabilize pagination.
PAGE_SIZE = 26
ICP_PAGINATION_RECOVERY_PASSES = 1
# A positive upstream total with an empty page is a transient/route anomaly,
# not a normal multi-page pagination case. Give it one alternate page session
# before returning to the company-level retry loop; repeating three complete
# passes per attempt made a single bad response cost 9 requests.
ICP_EMPTY_RESULT_RECOVERY_PASSES = 1


# Local scheduling safety cap; PostgreSQL computes the shared capacity from
# verified entries (or a smaller configured limit). Per-entry budgets stay fixed.
ICP_CONCURRENCY = _env_int("ICP_CONCURRENCY", settings.icp_global_max_inflight or 256, minimum=1, maximum=256)
# Per-lane throttle values are environment-backed:
# settings.icp_proxy_request_gap_seconds and settings.icp_batch_pause_seconds.
# The defaults preserve the original 0.4s gap and 8s post-burst pause. The
# PostgreSQL shared budget still caps every egress at 5 pages / 8s.
# Drop slow cold handshakes before they pin a lane for almost a minute.
# The adapter has the same bounded lifetime; hot pages retain a smaller timeout.
ICP_PAGE_TIMEOUT_SECONDS = settings.icp_page_timeout_seconds
ICP_WARM_PAGE_TIMEOUT_SECONDS = 30
# YMICP labels a page cold when the session still pays JSL + captcha + 创宇盾;
# those pages routinely take 18-43s. Without upstream diagnostics we use the
# same elapsed-time fallback for both successes and failures.
ICP_COLD_PAGE_SECONDS = 8.0
ICP_COMPANY_TIMEOUT_SECONDS = 80
ICP_COMPANY_MAX_ATTEMPTS = max(1, settings.icp_company_max_attempts)
ICP_COMPANY_RETRY_BACKOFF_SECONDS = max(0.0, settings.icp_company_retry_backoff_seconds)
# 0 disables post-queue convergence retry rounds; >= 1 enables bounded
# adaptive tail convergence until all subjects settle or a circuit breaker trips.
ICP_COMPANY_RETRY_ROUNDS = max(0, int(settings.icp_company_retry_rounds))
ICP_CONVERGENCE_MAX_ROUNDS = _env_int(
    "ICP_CONVERGENCE_MAX_ROUNDS", settings.icp_convergence_max_rounds, minimum=1, maximum=50
)
ICP_CONVERGENCE_ZERO_PROGRESS_ROUNDS = _env_int(
    "ICP_CONVERGENCE_ZERO_PROGRESS_ROUNDS",
    settings.icp_convergence_zero_progress_rounds,
    minimum=1,
    maximum=10,
)
ICP_CONVERGENCE_MAX_SECONDS = _env_float(
    "ICP_CONVERGENCE_MAX_SECONDS", settings.icp_convergence_max_seconds, minimum=10.0, maximum=7200.0
)
ICP_ROUTE_WAIT_TIMEOUT_SECONDS = _env_float(
    "ICP_ROUTE_WAIT_TIMEOUT_SECONDS", settings.icp_route_wait_timeout_seconds, minimum=5.0, maximum=600.0
)
ICP_RATE_LIMIT_MAX_PAUSES = settings.icp_rate_limit_max_pauses
# Bounded re-entry for enterprises that only met the run-wide cooldown.
# Without this a 429 wave permanently dropped every queued enterprise that
# happened to be between two awaits when the cooldown was armed.
ICP_COOLDOWN_MAX_REQUEUES = max(0, int(settings.icp_cooldown_max_requeues))
# Five queries share one warm YMICP session (one egress IP) by default;
# settings.icp_proxy_request_limit controls the per-lane burst. Rebuild only
# happens after a WAF/transport failure.
# A WAF response should not discard the current page immediately. Retry it a
# bounded number of times after the route generation has been rotated.
ICP_PROXY_WAF_RETRIES = 2
# A failed proxy gets one immediate page retry before company-level recovery;
# returning straight to the company retry would waste the page context.
# further recovery is handled by the company-level retry with a fresh session.
# Keeping two page retries here multiplied a single bad company into 9 slow
# requests before the final failure was reported.
ICP_PROXY_ERROR_RETRIES = 1
# Cold JSL/captcha on a still-warming lane should be retried on the same
# session instead of burning the 80s company budget. One extra wait is
# enough to pick up the shielded handshake; four 90s retries parked the
# whole lane for minutes.
ICP_PROXY_TIMEOUT_RETRIES = 2
# Bump this whenever pagination, completeness, or record identity semantics
# change. Old cache rows remain available for audit but can no longer suppress
# a live query after the algorithm changes.
ICP_CACHE_VERSION = "miit-web-page26-record-key-v1"
# The pre-lane liveness probe is one cheap TCP + homepage round trip per exit
# and must not queue behind the expensive JSL/captcha warmup. Sharing the
# warmup slots (4) made 73 exits spend ~100 s probing before the first live
# query was even sent, so the probe gets its own, wider budget. Recovery
# probes reuse the same knob.
ICP_PROBE_CONCURRENCY = _env_int(
    "ICP_PROBE_CONCURRENCY", settings.icp_probe_concurrency, minimum=1, maximum=64
)
# Soft-fail entry warmup before live queries; respects YMICP SharedIcpLimiter.
# Lanes are activated one by one as they warm, so a big pool never blocks the
# first query behind ceil(proxies / concurrency) cold handshakes.
ICP_WARMUP_ENABLED = True
ICP_WARMUP_CONCURRENCY = _env_int(
    "ICP_WARMUP_CONCURRENCY", settings.icp_warmup_concurrency, minimum=1, maximum=32
)
ICP_WARMUP_TIMEOUT_SECONDS = _env_float(
    "ICP_WARMUP_TIMEOUT_SECONDS", 45.0, minimum=5.0, maximum=300.0
)
# Runtime-capacity refresh is deliberately coarse: one lightweight proxy query
# per interval at most, never one per page. The activation retry is bounded per
# entry and uses the adapter's Retry-After/shared-cooldown delay when present.
ICP_RUNTIME_ROUTE_REFRESH_SECONDS = _env_float(
    "ICP_RUNTIME_ROUTE_REFRESH_SECONDS", 30.0, minimum=1.0, maximum=300.0
)
ICP_EGRESS_ACTIVATION_MAX_ATTEMPTS = 3
ICP_EGRESS_ACTIVATION_RETRY_SECONDS = 15.0
ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS = 60.0
ICP_EGRESS_ACTIVATION_EXHAUSTED_TTL_SECONDS = 180.0
# Repeated business/page failures (e.g. YMICP code:122) with zero successes
# deprioritize, locally cool, and isolate bad exits when healthy exits remain.
ICP_PAGE_FAILURE_COOLDOWN_THRESHOLD = 3
ICP_PAGE_FAILURE_ISOLATE_THRESHOLD = 6
ICP_PAGE_FAILURE_COOLDOWN_MAX_SECONDS = 60.0
_WARMUP_ACTIVATE_ON_FAILURE: ContextVar[bool] = ContextVar(
    "icp_warmup_activate_on_failure", default=True
)
_WARMUP_LANE_WARMED: ContextVar[bool] = ContextVar(
    "icp_warmup_lane_warmed", default=False
)

class IcpPageError(RuntimeError):
    """An ICP page request failed.

    ``page_kind`` mirrors YMICP's cold/warm session diagnostics. A cold page
    pays the JSL + captcha + 创宇盾 handshake and is slow by design. It is a
    diagnostic label only: quarantining an exit is decided by the failure
    class (``egress_failure_is_connect_level``), not by the page kind.
    ``page_observed`` marks errors that were raised by a real page request:
    local rejections (a cooldown armed before the request) never reach the
    upstream and must not be counted as cold/warm evidence.
    """

    page_kind: str = "warm"
    page_observed: bool = False
    error_origin: str = "page_error"


class IcpRateLimited(IcpPageError):
    def __init__(
        self,
        delay: float | None = None,
        *,
        upstream: bool = False,
        origin: str | None = None,
    ) -> None:
        from app.icp_budget import retry_after_seconds
        if delay is None:
            delay = settings.icp_batch_pause_seconds
        self.upstream = bool(upstream)
        self.delay = retry_after_seconds(delay)
        self.error_origin = origin or (
            "upstream_429" if self.upstream else "local_shared_cooldown"
        )
        if self.upstream:
            message = "上游 HTTP 429：ICP 请求频率受限，等待共享冷却"
        else:
            message = f"本地共享冷却等待中（非上游 429，约 {self.delay:g} 秒后可重试）"
        super().__init__(message)


class IcpEntryCooling(IcpPageError):
    error_origin: str = "entry_cooling"

    def __init__(self, delay: float):
        self.delay = max(0.01, float(delay))
        super().__init__(f"代理入口暂时冷却（约 {self.delay:.1f} 秒后可重试）")


class IcpRouteWaitTimeout(IcpPageError):
    error_origin: str = "route_wait_timeout"


class IcpPageTimeout(IcpPageError):
    error_origin: str = "page_timeout"


class IcpWafBlocked(IcpPageError):
    error_origin: str = "waf_blocked"

    def __init__(self, message: str, delay: float | None = None):
        minimum = settings.icp_batch_pause_seconds
        self.delay = max(minimum, float(minimum if delay is None else delay))
        super().__init__(message)


class IcpEgressConnectFailed(IcpPageError):
    """The exit could not be reached at the connection layer.

    Only this class (and text that carries connection-level evidence) may
    count toward an exit being dead. A rate limit, a WAF block, an HTTP status
    answer, a page timeout or a malformed payload all come from an exit that
    is still reachable.
    """

    error_origin: str = "proxy_error"


class IcpEgressUnavailable(IcpPageError):
    """Every configured exit is dead; an immediate retry cannot succeed."""

    error_origin: str = "proxy_error"


# A 429 is a throttle, not proof of death. The 2026-12 incident: a page failure
# whose text was "HTTP 429：ICP 共享冷却中；retry_after=…" contains no 创宇盾, so
# it was classified deadly, and 70 exits were quarantined within nine minutes.
# The 2546 remaining companies then failed in 0.03 s each without sending a
# single page request. Classification is now positive-evidence only.
_EGRESS_NON_FATAL_MARKERS = ("创宇盾", "429")
_EGRESS_HTTP_ANSWER = re.compile(r"\bhttp [45]\d\d")


def egress_failure_is_connect_level(error: BaseException | None) -> bool:
    """Only a connection-level failure counts toward an exit being dead.

    Non-fatal (downgrade to ``suspect``, reroute, keep the exit in the pool):
    HTTP 429 of any wording, HTTP 403 / 5xx, 创宇盾 / WAF, page timeouts, JSON
    / payload problems, and anything the exit answered at all.
    Fatal (increments ``consecutive_failures``): TCP refused / timed out,
    ``ConnectError`` / ``ConnectTimeout`` / ``ProxyError``.
    """
    if isinstance(
        error,
        (
            IcpRateLimited,
            IcpEntryCooling,
            IcpWafBlocked,
            IcpEgressUnavailable,
            IcpRouteWaitTimeout,
            IcpPageTimeout,
        ),
    ):
        return False
    if isinstance(error, IcpEgressConnectFailed):
        return True
    if error is None:
        return False
    if getattr(error, "proxy_connect_error", False):
        return True
    detail = str(error).casefold()
    if any(marker in detail for marker in _EGRESS_NON_FATAL_MARKERS):
        return False
    if "proxy_connect_error" in detail or "代理连接失败" in detail or "代理出口连接失败" in detail:
        return True
    if _EGRESS_HTTP_ANSWER.search(detail):
        return False
    return is_connection_failure(error)


_icp_cooldowns: WeakKeyDictionary = WeakKeyDictionary()


@dataclass
class _EgressHealth:
    """Liveness of one de-duplicated exit (proxy URL), not one lane slot."""

    state: str = "healthy"
    consecutive_failures: int = 0
    consecutive_page_failures: int = 0
    successes: int = 0
    last_ok_at: float = 0.0
    last_fail_at: float = 0.0
    last_probe_at: float = 0.0
    # Consecutive recovery-probe failures after this exit became dead; drives
    # the exponential probe backoff. Reset when the exit is revived.
    probe_failures: int = 0

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "consecutive_failures": self.consecutive_failures,
            "consecutive_page_failures": self.consecutive_page_failures,
            "successes": self.successes,
            "probe_failures": self.probe_failures,
            "last_ok_at": round(self.last_ok_at, 3) if self.last_ok_at else None,
            "last_fail_at": round(self.last_fail_at, 3) if self.last_fail_at else None,
            "last_probe_at": round(self.last_probe_at, 3) if self.last_probe_at else None,
        }


async def _probe_egress_route(
    route: str,
    *,
    http_guard: Callable[[], AbstractAsyncContextManager[None]] | None = None,
) -> None:
    """Cheap TCP + MIIT homepage probe with an immediate in-probe retry."""
    await probe_egress(
        route,
        connect_timeout=settings.icp_probe_connect_timeout_seconds,
        http_timeout=settings.icp_probe_http_timeout_seconds,
        http_guard=http_guard,
    )


async def _skip_egress_probe(route: str) -> None:
    """Leave health untouched when shared-budget probing is unavailable."""
    raise IcpBudgetError("ICP 出口存活探测未启用或缺少共享预算")


def _proxy_budget_scopes(config: dict[str, Any]) -> dict[str, str]:
    """Map a route URL to the same shared-budget key YMICP uses for it."""
    scopes: dict[str, str] = {}
    for row in config.get("manual_proxies") or []:
        # Mirror routing: enabled by the user and not quarantined. A transient
        # ``error`` entry still routes and therefore still needs a budget scope.
        if not row.get("enabled") or row.get("status") == PROXY_STATUS_DEAD \
                or not row.get("id"):
            continue
        url = manual_proxy_url(row)
        if url:
            scopes.setdefault(url, f"proxy:{row['id']}")
    for row in config.get("proxy_pool_nodes") or []:
        url = str(row.get("url") or "").strip()
        if url and row.get("id"):
            scopes.setdefault(url, f"proxy:{row['id']}")
    return scopes


def _icp_verified_routes(config: dict[str, Any]) -> set[str]:
    """Routes whose configured row has passed an existing probe."""
    return {
        manual_proxy_url(row) for row in config.get("manual_proxies", [])
        if row.get("enabled") and (row.get("status") in {"ok", "ready"} or row.get("last_ok_at"))
        and row.get("status") != PROXY_STATUS_DEAD
    } | {row["url"] for row in config.get("proxy_pool_nodes", [])
         if row.get("status") in {"active", "degraded"} and row.get("url")
         and (not row.get("capabilities") or any(bool(v) for v in _row_capabilities(row).values()))}


def _proxy_scope_targets(config: dict[str, Any]) -> dict[str, tuple[str, UUID]]:
    """Map shared-budget scope keys (``proxy:<id>``) to ``('manual'|'pool', UUID)``."""
    targets: dict[str, tuple[str, UUID]] = {}
    for kind, key in (("manual", "manual_proxies"), ("pool", "proxy_pool_nodes")):
        for row in config.get(key) or []:
            row_id = row.get("id")
            if not row_id:
                continue
            try:
                parsed_id = row_id if isinstance(row_id, UUID) else UUID(str(row_id))
            except (ValueError, TypeError):
                continue
            targets.setdefault(f"proxy:{parsed_id}", (kind, parsed_id))
    return targets


def _first_query_guard_seconds() -> float:
    """Lightweight post-warmup / post-token gap to avoid immediate 0.4s 429s."""
    gap = float(getattr(settings, "icp_proxy_request_gap_seconds", 0.0) or 0.0)
    if gap <= 0:
        return 0.0
    return min(1.0, max(0.4, gap))


def _icp_budget_maps(
    config: dict[str, Any],
) -> tuple[dict[str, str], dict[str, float], dict[str, int]]:
    """Return route->scope, scope->cooldown and scope->latency.

    Scope precedence is manual over managed.  The caller only projects these
    maps onto routes that are actually eligible for ICP, so an ineligible
    managed duplicate cannot delay or reset a manual route.
    """
    scopes = _proxy_budget_scopes(config)
    cooldowns: dict[str, float] = {}
    latencies: dict[str, int] = {}
    for row in (
        list(config.get("manual_proxies") or [])
        + list(config.get("proxy_pool_nodes") or [])
    ):
        row_id = row.get("id")
        if not row_id:
            continue
        scope = f"proxy:{row_id}"
        cooldowns[scope] = float(row.get("cooldown_seconds") or 0.0)
        latencies[scope] = row.get("latency_ms") or 999999
    return scopes, cooldowns, latencies


_LOCAL_RATE_LIMIT_MARKERS = (
    "ICP 本地共享冷却等待中",
    "ICP 本地冷却",
    "代理入口冷却中",
)


def _is_local_rate_limit_failure(error: BaseException | None, detail: str = "") -> bool:
    """Return True when the error represents local rate-limit/cooldown waiting, not a proxy fault."""
    if error is not None:
        if isinstance(error, (IcpSharedRateLimited, IcpProxyCooling)):
            return True
        text = str(error)
        if any(marker in text for marker in _LOCAL_RATE_LIMIT_MARKERS):
            return True
    return bool(detail and any(marker in detail for marker in _LOCAL_RATE_LIMIT_MARKERS))


def _activation_failure_is_retryable(error: BaseException | None) -> bool:
    """Only transient probe/budget failures may be retried.

    Explicit permission/validation/invalid-configuration answers are terminal
    for this run.  A probe that never ran because the entry has no authoritative
    shared budget must not be turned into an endless probe loop either.
    """
    if error is None:
        return False
    if isinstance(error, (IcpSharedRateLimited, IcpProxyCooling)):
        return True
    if isinstance(error, IcpBudgetError):
        detail = str(error)
        if "不在已配置的共享预算" in detail or "缺少共享预算" in detail:
            return False
        return True
    if isinstance(error, ProxyPoolError):
        detail = str(error)
        if "SOCKS4" in detail:
            return False
        match = re.search(r"HTTP\s+(\d{3})", detail)
        if match and int(match.group(1)) in {400, 401, 403, 404, 407, 410}:
            return False
        if any(marker in detail for marker in ("无效", "验证失败", "不允许", "权限")):
            return False
        return True
    if isinstance(error, (asyncio.TimeoutError, TimeoutError, OSError)):
        return True
    return False


def _activation_retry_delay(error: BaseException | None, attempt: int) -> float:
    base = ICP_EGRESS_ACTIVATION_RETRY_SECONDS * (2 ** max(0, attempt - 1))
    base = min(ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS, max(0.05, base))
    if isinstance(error, (IcpSharedRateLimited, IcpProxyCooling)):
        # Respect the adapter's explicit Retry-After/shared cooldown; it may
        # legitimately be longer than this local retry cap.
        return max(base, float(getattr(error, "delay", 0.0) or 0.0))
    return base


def _build_egress_probe(
    repo: Repository, runtime_config: dict[str, Any],
) -> Callable[[str], Awaitable[None]] | None:
    """Budgeted lane probe, or None when the shared budget is unavailable."""
    pool = getattr(repo, "pool", None)
    if not settings.icp_probe_enabled or pool is None:
        return None
    scopes = _proxy_budget_scopes(runtime_config)
    limiter = SharedIcpLimiter(pool)

    async def probe(route: str) -> None:
        scope = scopes.get(route)
        if scope is None:
            raise IcpBudgetError("代理入口不在已配置的共享预算中，跳过存活探测")

        async def operation() -> None:
            # Proxy detection is business HTTP: hold a real page lease and
            # consume one request from the entry's shared 5 pages / 8 seconds.
            # The guard wraps each attempt, including the in-probe retry.
            await _probe_egress_route(
                route,
                http_guard=lambda: icp_http_request("GET", ICP_PROBE_URL),
            )

        await limiter.run(scope, operation)
        # Persist successful admission before YMICP checks this route. A later
        # transient error retains that evidence without rewriting user intent.
        record = getattr(repo, "record_manual_proxy_probe", None)
        if record is not None:
            await record(UUID(scope.removeprefix("proxy:")), success=True)

    return probe


def _loop_time() -> float:
    """Monotonic clock for the lane controller and its gate."""
    return asyncio.get_running_loop().time()


@dataclass(frozen=True)
class _IcpLaneAdjustment:
    """One accepted lane-count change with the evidence that caused it."""

    previous: int
    current: int
    cold_ratio: float
    window: int
    pending: int


class _IcpLaneController:
    """Live lanes follow avoidable TTL expiry pressure, not raw cold pages.

    The caller maps only explicit auth_reason=ttl to a pressure sample. Normal
    initial / use renewal and unknown slow pages contribute zero pressure.
    Above HIGH shrink x0.8; below LOW with saturated backlog grow x1.25.
    Decisions require a full window, are debounced, and stay within the pool.
    """

    def __init__(
        self,
        ceiling: int,
        *,
        enabled: bool = True,
        cold_ratio_high: float = 0.30,
        cold_ratio_low: float = 0.10,
        adjust_interval_seconds: float = 30.0,
        window: int = 50,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.ceiling = max(1, int(ceiling))
        self.enabled = bool(enabled)
        self.cold_ratio_high = float(cold_ratio_high)
        self.cold_ratio_low = float(cold_ratio_low)
        self.adjust_interval_seconds = max(0.0, float(adjust_interval_seconds))
        self.window_size = max(1, int(window))
        self.samples: deque[str] = deque(maxlen=self.window_size)
        self.lanes = self.ceiling
        self.adjustments = 0
        self._clock = clock or _loop_time
        self._last_adjust_at: float | None = None

    @property
    def cold_ratio(self) -> float:
        """Cold share of the observed pages; 0.0 until the window fills."""
        if not self.samples:
            return 0.0
        return sum(1 for kind in self.samples if kind == "cold") / len(self.samples)

    @property
    def window_full(self) -> bool:
        """A decision needs a full window; a partial one misreads a burst."""
        return len(self.samples) >= self.window_size

    def record(self, page_kind: str | None) -> None:
        """Remember one page observation. Unknown kinds are ignored."""
        if page_kind in {"cold", "warm"}:
            self.samples.append(page_kind)

    def observe(
        self, page_kind: str | None, *, pending: int, saturated: bool,
    ) -> _IcpLaneAdjustment | None:
        """Record one page and return the accepted adjustment, if any."""
        self.record(page_kind)
        return self.evaluate(pending=pending, saturated=saturated)

    def evaluate(
        self, *, pending: int, saturated: bool, now: float | None = None,
    ) -> _IcpLaneAdjustment | None:
        """Decide whether the lane count changes right now.

        ``pending`` is the number of companies still waiting for a lane and
        ``saturated`` says no lane was idle recently. Both are only used to
        grow: shrinking is always allowed when the cold evidence says so.
        """
        if not self.enabled or not self.window_full:
            return None
        moment = self._clock() if now is None else float(now)
        if (
            self._last_adjust_at is not None
            and moment - self._last_adjust_at < self.adjust_interval_seconds
        ):
            # Debounce: one change per interval, never per page.
            return None
        previous = self.lanes
        ratio = self.cold_ratio
        if ratio > self.cold_ratio_high:
            # int() floors for positive values; never below one lane.
            lanes = max(1, previous * 4 // 5)
        elif ratio < self.cold_ratio_low and pending > previous and saturated:
            # Guarantee real growth: 1.25 x of a tiny count would round back
            # to the same number and stall the ramp-up.
            lanes = max(previous + 1, previous * 5 // 4)
        else:
            return None
        lanes = max(1, min(self.ceiling, lanes))
        if lanes == previous:
            # Already at a bound: not an adjustment, so it must not restart
            # the debounce window either.
            return None
        self.lanes = lanes
        self._last_adjust_at = moment
        self.adjustments += 1
        return _IcpLaneAdjustment(
            previous=previous,
            current=lanes,
            cold_ratio=round(ratio, 4),
            window=len(self.samples),
            pending=max(0, int(pending)),
        )

    def set_ceiling(self, ceiling: int) -> None:
        """Raise the pool width; keep a deliberate shrink, lift a capped pool."""
        previous = self.ceiling
        target = max(1, int(ceiling))
        if target <= previous:
            return
        self.ceiling = target
        if self.lanes >= previous:
            self.lanes = target


class _IcpLaneGate:
    """Dynamic concurrency limit inside a fixed pool of workers.

    ``asyncio.Semaphore`` cannot be shrunk, and creating one worker per lane
    count would rebuild the queue on every adjustment. The worker count stays
    at the ceiling instead: a worker only runs a company while it holds a
    permit, and the permit count follows the adaptive lane count. ``waiting``
    counts workers parked without a permit, which is also the evidence that no
    lane was idle (demand exceeded capacity).

    ``capacity`` is the worker pool size. While ``lanes >= capacity`` the pool
    already limits concurrency, so acquiring a permit is a plain counter bump:
    the adaptive path or a disabled controller costs literally nothing
    compared with the pre-controller code.
    """

    def __init__(self, lanes: int, *, capacity: int | None = None) -> None:
        self.lanes = max(1, int(lanes))
        self.capacity = max(self.lanes, int(capacity if capacity is not None else lanes))
        self.in_use = 0
        self.waiting = 0
        self.last_saturated_at: float | None = None
        self.condition = asyncio.Condition()

    @property
    def limited(self) -> bool:
        """True only while fewer permits than workers are allowed."""
        return self.lanes < self.capacity

    async def acquire(self) -> None:
        if not self.limited:
            # Single-threaded event loop, no await between read and write.
            self.in_use += 1
            return
        async with self.condition:
            while self.in_use >= self.lanes:
                self.waiting += 1
                self.last_saturated_at = _loop_time()
                try:
                    await self.condition.wait()
                finally:
                    self.waiting -= 1
            self.in_use += 1

    async def release(self) -> None:
        if not self.limited:
            self.in_use = max(0, self.in_use - 1)
            return
        async with self.condition:
            self.in_use = max(0, self.in_use - 1)
            self.condition.notify_all()

    async def set_lanes(self, lanes: int) -> None:
        """Change the permit count; in-flight permits are never revoked."""
        target = max(1, int(lanes))
        async with self.condition:
            if target == self.lanes:
                return
            self.lanes = target
            self.condition.notify_all()

    async def set_capacity(self, capacity: int) -> None:
        """Raise the worker ceiling without shrinking active permits."""
        target = max(1, int(capacity))
        async with self.condition:
            if target <= self.capacity:
                return
            self.capacity = target
            self.condition.notify_all()

    def saturated_recently(self, within: float) -> bool:
        """True when a worker is parked now or was parked within ``within`` s."""
        if self.waiting > 0:
            return True
        if self.last_saturated_at is None:
            return False
        return _loop_time() - self.last_saturated_at <= max(0.0, float(within))


class _IcpProxyPoolScheduler:
    """Exclusive sessions sharing one budget and one health state per egress URL.

    ``routes`` is lane-expanded: one proxy configured with N lanes appears N
    times and every lane owns an independent session slot (``busy``,
    ``generations``, ``lane_ready``). The request window (``request_limit``
    pages), the minimum gap, the cooldown and the health state stay keyed by
    the *egress URL*, so repeating a route can never multiply the 5 pages / 8 s
    allowance. The PostgreSQL budget
    (``claim_icp_http_budget``) enforces the same per-egress limit across tasks
    and processes.

    ``lane_ready`` gates a lane until its warmup attempt ends; ``busy`` only
    means the lane currently holds a page session.
    """

    def __init__(
        self,
        routes: list[str],
        request_limit: int,
        pause_seconds: float = 0.0,
        min_interval_seconds: float = 0.0,
        *,
        failure_threshold: int | None = None,
        recovery_seconds: float | None = None,
        success_threshold: int | None = None,
        probe_first_seconds: float | None = None,
        failure_decay_seconds: float | None = None,
        probe: Callable[[str], Awaitable[None]] | None = None,
        wait_for_activation: bool = False,
        route_latencies: dict[str, int] | None = None,
        route_cooldowns: dict[str, float] | None = None,
        route_scopes: dict[str, str] | None = None,
    ) -> None:
        self.routes = [route for route in routes if route]
        self.route_latencies = [(route_latencies or {}).get(route, 999999) for route in self.routes]
        self.egresses = list(dict.fromkeys(self.routes))
        # One shared PostgreSQL budget identity per distinct egress URL. The
        # scope is supplied by the caller from the same manual/managed
        # precedence YMICP uses; it is never inferred from a route's shape.
        self.egress_scopes = [(route_scopes or {}).get(egress, "") for egress in self.egresses]
        self.egress_lifecycles = [0 for _ in self.egresses]
        egress_index = {egress: index for index, egress in enumerate(self.egresses)}
        self.budget_indices = [egress_index[route] for route in self.routes]
        lane_slots: dict[str, int] = {}
        self.lane_slots: list[int] = []
        for route in self.routes:
            self.lane_slots.append(lane_slots.get(route, 0))
            lane_slots[route] = self.lane_slots[-1] + 1
        self.request_limit = max(1, request_limit)
        self.pause_seconds = max(0.0, float(pause_seconds))
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self.failure_threshold = max(
            1, int(failure_threshold or settings.icp_egress_failure_threshold)
        )
        self.recovery_seconds = max(
            1.0,
            float(
                recovery_seconds
                if recovery_seconds is not None
                else settings.icp_egress_recovery_seconds
            ),
        )
        first_probe = (
            probe_first_seconds
            if probe_first_seconds is not None
            else settings.icp_egress_probe_first_seconds
        )
        # The first recovery probe is deliberately quick (60s by default);
        # later failures back off exponentially up to recovery_seconds.
        self.probe_first_seconds = min(
            self.recovery_seconds, max(1.0, float(first_probe))
        )
        self.success_threshold = max(
            1, int(success_threshold or settings.icp_egress_success_threshold)
        )
        # Consecutive-failure counts expire. 70 exits serve tens of thousands
        # of pages per run, so an occasional blip is normal; a count left over
        # from the previous run made the first 429 of the next run quarantine
        # an exit one second after its probe finished.
        self.failure_decay_seconds = max(
            1.0,
            float(
                failure_decay_seconds
                if failure_decay_seconds is not None
                else settings.icp_egress_failure_decay_seconds
            ),
        )
        self.probe = probe or _probe_egress_route
        # ``probe`` is replaced when the runtime pool snapshot changes.  The
        # flag keeps the live path distinct from the no-shared-budget fallback.
        self.probe_available = probe is not None
        self.wait_for_activation = bool(wait_for_activation)
        self.last_probe_errors: dict[str, BaseException] = {}
        # Reconcile state.  Arrays are append-only for egresses/lanes so an
        # in-flight page's budget/lane index can never be re-pointed to another
        # entry.  Retired lanes stay allocated until their in-flight page ends.
        self.retired: set[int] = set()
        self.scope_change_pending: dict[int, tuple[str, float, int]] = {}
        # Lane readiness captured before a scope change. If the latest snapshot
        # flips back to the still-current old scope while a page is busy, this
        # restores only the old identity's admission state.
        self.scope_change_ready: dict[int, list[bool]] = {}
        # The PostgreSQL budget is shared across tasks and processes.  A new
        # process should restore an entry that is still inside its shared
        # cooldown from the configuration snapshot instead of selecting it:
        # SharedIcpLimiter would immediately reject the page with
        # IcpProxyCooling, and the application would only defer/retry after a
        # local adapter round trip.  Later/new cooldowns remain authoritative
        # in PostgreSQL and the adapter; this seed only closes the startup
        # snapshot.
        try:
            loop_now = asyncio.get_running_loop().time()
        except RuntimeError:
            loop_now = time.monotonic()
        cooldowns = route_cooldowns or {}
        # Per-egress request window + health. Indexed by ``budget_indices[lane]``.
        self.used = [0 for _ in self.egresses]
        self.cooldown_until = []
        for egress in self.egresses:
            remaining = max(0.0, float(cooldowns.get(egress, 0.0)))
            self.cooldown_until.append(loop_now + remaining if remaining > 0 else 0.0)
        self.burst_started = [0.0 for _ in self.egresses]
        self.next_request_at = [0.0 for _ in self.egresses]
        self.successful = [False for _ in self.egresses]
        self.health = [_EgressHealth() for _ in self.egresses]
        self.rate_limit_strikes = [0 for _ in self.egresses]
        self.rate_limit_isolated = set()
        self.page_failure_isolated = set()
        self.probe_locks = [asyncio.Lock() for _ in self.egresses]
        # Per-lane state.
        self.generations = [0 for _ in self.routes]
        self.busy = [False for _ in self.routes]
        self.lane_ready = [not wait_for_activation for _ in self.routes]
        self.cursor = 0
        self.active = 0
        # Pool-wide recovery sweep: when every exit is quarantined, one caller
        # re-probes the whole pool synchronously instead of failing every
        # queued company. ``recovery_swept`` counts the exits of the last sweep
        # so the error can say what was retried, ``recovery_swept_passed`` how
        # many of those probes actually answered.
        self.recovery_sweep_running = False
        self.recovery_swept = 0
        self.recovery_swept_passed = 0
        self.condition = asyncio.Condition()
        self.changed = asyncio.Event()
        self.activate_reserve: Callable[[], Awaitable[None]] | None = None
        self.on_idle: Callable[[], None] | None = None
        self.hot_capacity: int | None = None

    def _budgets(self) -> list[int]:
        return list(range(len(self.egresses)))

    def live_egress_count(self) -> int:
        """Exits that may still receive a new page."""
        return sum(
            1 for budget in self._budgets()
            if budget not in self.retired
            and self.health[budget].state != "dead"
            and budget not in self.rate_limit_isolated
            and budget not in self.page_failure_isolated
        )

    def has_route(self, route: str) -> bool:
        return route in self.egresses

    def route_token(self, route: str) -> tuple[str, int] | None:
        """Return the current budget identity + lifecycle for a route."""
        try:
            index = self.routes.index(route)
        except ValueError:
            return None
        budget = self.budget_indices[index]
        return self.egress_scopes[budget], self.egress_lifecycles[budget]

    def route_scope(self, route: str) -> str:
        token = self.route_token(route)
        return token[0] if token else ""

    def token_is_current(self, route: str, token: tuple[str, int]) -> bool:
        if not self.has_route(route):
            return False
        if self.route_token(route) != token:
            return False
        index = self.routes.index(route)
        return self.budget_indices[index] not in self.retired

    def is_live_route(self, route: str) -> bool:
        try:
            index = self.routes.index(route)
        except ValueError:
            return False
        budget = self.budget_indices[index]
        return (
            budget not in self.retired
            and self.health[budget].state != "dead"
            and budget not in self.rate_limit_isolated
            and budget not in self.page_failure_isolated
        )

    def revive_expired_activation(self, route: str) -> None:
        """Allow an activation-exhausted route whose TTL expired to be re-probed."""
        try:
            index = self.routes.index(route)
        except ValueError:
            return
        budget = self.budget_indices[index]
        if (
            budget in self.retired
            or budget in self.rate_limit_isolated
            or budget in self.page_failure_isolated
        ):
            return
        health = self.health[budget]
        if health.state == "dead":
            health.state = "suspect"
            health.consecutive_failures = 0

    def _decay_failures(self, health: _EgressHealth, now: float) -> None:
        """Forget failures older than the decay window; keep dead exits dead.

        A dead exit is only revived by a probe, so its counter is left alone
        and the probe cadence keeps driving recovery.
        """
        if health.state == "dead" or health.consecutive_failures <= 0:
            return
        if health.last_fail_at and now - health.last_fail_at >= self.failure_decay_seconds:
            health.consecutive_failures = 0

    def health_snapshot(self) -> list[dict[str, Any]]:
        try:
            now = asyncio.get_running_loop().time()
        except RuntimeError:  # sync callers see the raw counters
            now = None
        snapshot = []
        for budget in self._budgets():
            health = self.health[budget]
            if now is not None:
                self._decay_failures(health, now)
            snapshot.append(
                {"route": redact_proxy_url(self.egresses[budget]), **health.snapshot()}
            )
        return snapshot

    def _ready(self, index: int, now: float) -> bool:
        budget = self.budget_indices[index]
        self._decay_failures(self.health[budget], now)
        return (
            self.lane_ready[index]
            and not self.busy[index]
            and self.health[budget].state != "dead"
            and budget not in self.rate_limit_isolated
            and budget not in self.page_failure_isolated
            and budget not in self.retired
            and self.used[budget] < self.request_limit
            and max(self.cooldown_until[budget], self.next_request_at[budget]) <= now
        )

    def _recovery_delay(self, health: _EgressHealth) -> float:
        """Delay before the next recovery probe: first 60s, then 120/240/..."""
        delay = self.probe_first_seconds * float(2 ** min(max(0, health.probe_failures), 16))
        return min(self.recovery_seconds, delay)

    def _probe_due(self, index: int, now: float) -> bool:
        budget = self.budget_indices[index]
        if (
            self.busy[index]
            or budget in self.retired
            or budget in self.rate_limit_isolated
            or budget in self.page_failure_isolated
        ):
            return False
        health = self.health[budget]
        # A skipped probe (shared cooling / DB unavailable) must not hot-loop:
        # the last attempt also resets the recovery cadence.
        return (
            health.state == "dead"
            and now - max(health.last_fail_at, health.last_probe_at) >= self._recovery_delay(health)
        )

    def _record_success(self, budget: int) -> None:
        now = asyncio.get_running_loop().time()
        health = self.health[budget]
        if health.state == "dead":
            # Only the scheduled cheap probe may revive a quarantined exit.
            return
        health.successes += 1
        health.consecutive_failures = 0
        health.consecutive_page_failures = 0
        self.page_failure_isolated.discard(budget)
        health.last_ok_at = now
        if health.successes >= self.success_threshold:
            health.state = "healthy"
        elif health.state != "healthy":
            health.state = "suspect"

    def _record_failure(
        self,
        budget: int,
        *,
        deadly: bool = True,
        counts_toward_dead: bool = True,
        count_page_failure: bool = True,
        evict: bool = False,
    ) -> None:
        now = asyncio.get_running_loop().time()
        health = self.health[budget]
        if health.state == "dead":
            return
        health.successes = 0
        self._decay_failures(health, now)
        counts = deadly and counts_toward_dead
        if counts:
            health.consecutive_failures += 1
        if count_page_failure:
            health.consecutive_page_failures += 1
        health.last_fail_at = now
        if counts and (evict or health.consecutive_failures >= self.failure_threshold):
            health.state = "dead"
            health.probe_failures = 0
            log.warning("icp_egress_dead=%s", json.dumps({
                "route": redact_proxy_url(self.egresses[budget]),
                "consecutive_failures": health.consecutive_failures,
                "evicted": bool(evict),
                "probe_in_seconds": self._recovery_delay(health),
            }, ensure_ascii=False))
        else:
            health.state = "suspect"

    def _record_probe_success(self, budget: int) -> None:
        now = asyncio.get_running_loop().time()
        health = self.health[budget]
        health.state = "healthy"
        health.consecutive_failures = 0
        health.consecutive_page_failures = 0
        health.probe_failures = 0
        health.successes = max(health.successes, self.success_threshold)
        health.last_ok_at = now
        self.successful[budget] = True
        self.page_failure_isolated.discard(budget)
        # A probe that answered (TCP connect + MIIT homepage inside the shared
        # page budget) is proof the exit is reachable *now*, so it revives a
        # ``dead`` exit. A 429 no longer isolates an exit at all: it only sets a
        # cooldown, which expires on its own.

    def _record_probe_failure(self, budget: int, error: BaseException | None = None) -> None:
        now = asyncio.get_running_loop().time()
        health = self.health[budget]
        self.successful[budget] = False
        if health.state == "dead":
            # Still dead: only extend the exponential recovery backoff.
            health.probe_failures += 1
            health.last_fail_at = now
            log.warning("icp_egress_probe_failed=%s", json.dumps({
                "route": redact_proxy_url(self.egresses[budget]),
                "probe_failures": health.probe_failures,
                "next_probe_in_seconds": self._recovery_delay(health),
            }, ensure_ascii=False))
            return
        # One failed probe is evidence, not proof: public proxies blip. Only a
        # connection-level failure (TCP refused / timed out, failed tunnel) may
        # count toward death; an HTTP-layer timeout or a non-200/521 answer is
        # a business failure and only downgrades the exit to suspect.
        fatal = is_connection_failure(error)
        self._record_failure(budget, deadly=fatal, counts_toward_dead=fatal)

    async def activate_lane(self, index: int) -> None:
        """Make one warmed lane eligible; budgets and cooldowns are untouched."""
        if not 0 <= index < len(self.routes):
            return
        async with self.condition:
            self.lane_ready[index] = True
            self.condition.notify_all()
            self.changed.set()

    async def activate_route(
        self,
        route: str,
        token: tuple[str, int],
        *,
        guard_seconds: float = 0.0,
    ) -> bool:
        """Atomically activate a route only if its identity is still current."""
        async with self.condition:
            if not self.token_is_current(route, token):
                return False
            now = _loop_time()
            applied_guard = max(0.0, float(guard_seconds or 0.0))
            for index, value in enumerate(self.routes):
                if value == route:
                    self.lane_ready[index] = True
                    if applied_guard > 0:
                        budget = self.budget_indices[index]
                        self.next_request_at[budget] = max(
                            self.next_request_at[budget], now + applied_guard
                        )
            self.condition.notify_all()
            self.changed.set()
            return True

    async def apply_egress_guard(
        self, index: int | None, guard_seconds: float,
    ) -> None:
        """Apply a short spacing guard on an egress after Token/slider solve."""
        guard = max(0.0, float(guard_seconds or 0.0))
        if index is None or guard <= 0 or not 0 <= index < len(self.routes):
            return
        async with self.condition:
            budget = self.budget_indices[index]
            self.next_request_at[budget] = max(
                self.next_request_at[budget], _loop_time() + guard
            )
            self.condition.notify_all()
            self.changed.set()

    async def evict_route(self, route: str, token: tuple[str, int]) -> bool:
        """Immediately quarantine an active route after a proxy-level connect failure."""
        async with self.condition:
            if not self.token_is_current(route, token):
                return False
            try:
                index = self.routes.index(route)
            except ValueError:
                return False
            budget = self.budget_indices[index]
            self._record_failure(
                budget,
                deadly=True,
                counts_toward_dead=True,
                count_page_failure=True,
                evict=True,
            )
            for idx, value in enumerate(self.routes):
                if value == route:
                    self.generations[idx] += 1
            self.condition.notify_all()
            self.changed.set()
            return True

    async def activate_all(self) -> None:
        """Safety net: never leave query workers waiting on warmup forever."""
        async with self.condition:
            self.lane_ready = [True for _ in self.routes]
            self.condition.notify_all()
            self.changed.set()

    @property
    def active_lanes(self) -> int:
        return sum(
            1 for index, ready in enumerate(self.lane_ready)
            if ready and self.budget_indices[index] not in self.retired
        )

    def is_live_lane(self, index: int) -> bool:
        budget = self.budget_indices[index]
        return (
            budget not in self.retired
            and self.health[budget].state != "dead"
            and budget not in self.rate_limit_isolated
            and budget not in self.page_failure_isolated
        )

    @property
    def live_active_lanes(self) -> int:
        return sum(
            1 for index, ready in enumerate(self.lane_ready)
            if ready and self.is_live_lane(index)
        )

    async def _probe_indices(
        self, indices: list[int], *, run_id: UUID | None = None, only_due: bool = False,
    ) -> dict[str, int]:
        """Best-effort concurrent probes; never raises into the run.

        Probes are cheap and get ``ICP_PROBE_CONCURRENCY`` instead of the
        expensive warmup budget; each distinct exit is still probed once and
        keeps the normal health state machine.
        """
        targets = list(dict.fromkeys(indices))
        summary = {"probed": len(targets), "passed": 0, "failed": 0, "skipped": 0}
        concurrency = max(1, ICP_PROBE_CONCURRENCY)
        semaphore = asyncio.Semaphore(concurrency)

        async def probe_one(index: int) -> None:
            budget = self.budget_indices[index]
            route = self.routes[index]
            async with semaphore:
                async with self.probe_locks[budget]:
                    now = asyncio.get_running_loop().time()
                    if only_due and not self._probe_due(index, now):
                        # Another waiter already probed this exit.
                        summary["skipped"] += 1
                        self.last_probe_errors[route] = IcpBudgetError("probe already due/skipped")
                        return
                    self.health[budget].last_probe_at = now
                    try:
                        await self.probe(route)
                    except ProxyPoolError as exc:
                        summary["failed"] += 1
                        self.last_probe_errors[route] = exc
                        async with self.condition:
                            self._record_probe_failure(budget, exc)
                            self.condition.notify_all()
                            self.changed.set()
                        log.warning("icp_egress_probe=%s", json.dumps({
                            "run_id": str(run_id) if run_id else None,
                            "route": redact_proxy_url(self.routes[index]),
                            "ok": False,
                            "reason": redact_proxy_error(exc) or type(exc).__name__,
                        }, ensure_ascii=False))
                    except Exception as exc:  # noqa: BLE001 - probe must never block ICP
                        summary["skipped"] += 1
                        self.last_probe_errors[route] = exc
                        log.info("icp_egress_probe=%s", json.dumps({
                            "run_id": str(run_id) if run_id else None,
                            "route": redact_proxy_url(route),
                            "ok": None,
                            "skipped": True,
                            "reason": redact_proxy_error(exc) or type(exc).__name__,
                        }, ensure_ascii=False))
                    else:
                        summary["passed"] += 1
                        self.last_probe_errors.pop(route, None)
                        async with self.condition:
                            self._record_probe_success(budget)
                            self.condition.notify_all()
                            self.changed.set()
                        log.info("icp_egress_probe=%s", json.dumps({
                            "run_id": str(run_id) if run_id else None,
                            "route": redact_proxy_url(route),
                            "ok": True,
                        }, ensure_ascii=False))

        await asyncio.gather(*(probe_one(index) for index in targets))
        log.info("icp_egress_probe_summary=%s", json.dumps({
            "run_id": str(run_id) if run_id else None,
            "concurrency": concurrency,
            **summary,
        }, ensure_ascii=False))
        return summary

    async def probe_routes(
        self, routes: list[str] | None = None, *, run_id: UUID | None = None,
    ) -> dict[str, int]:
        """Probe exits before they are handed a page lane."""
        targets = list(dict.fromkeys(routes if routes is not None else self.routes))
        indices: list[int] = []
        for route in targets:
            try:
                indices.append(self.routes.index(route))
            except ValueError:
                continue
        return await self._probe_indices(indices, run_id=run_id)

    async def probe_route(
        self, route: str, *, run_id: UUID | None = None,
    ) -> tuple[bool, BaseException | None]:
        """Probe one route once and return why it did not pass."""
        try:
            index = self.routes.index(route)
        except ValueError:
            return False, None
        summary = await self._probe_indices([index], run_id=run_id)
        if summary["passed"]:
            return True, None
        return False, self.last_probe_errors.get(route)

    def _retire_egress(self, budget: int) -> None:
        """Stop new pages for one egress without touching existing indexes."""
        self.retired.add(budget)
        for index, value in enumerate(self.budget_indices):
            if value == budget:
                self.lane_ready[index] = False

    def _apply_scope_change_if_idle(self, budget: int, now: float) -> bool:
        """Apply a changed budget identity only after its in-flight pages end."""
        pending = self.scope_change_pending.get(budget)
        if pending is None:
            return False
        if any(
            self.busy[index]
            for index, value in enumerate(self.budget_indices)
            if value == budget
        ):
            return False
        scope, cooldown, latency = pending
        self.scope_change_pending.pop(budget, None)
        self.scope_change_ready.pop(budget, None)
        self.egress_scopes[budget] = scope
        # The old local window belonged to another PostgreSQL node. A new
        # identity starts its own local bookkeeping; PostgreSQL remains the
        # authority for the actual budget.
        self.used[budget] = 0
        self.burst_started[budget] = 0.0
        self.next_request_at[budget] = 0.0
        remaining = max(0.0, float(cooldown))
        self.cooldown_until[budget] = now + remaining if remaining > 0 else 0.0
        self.rate_limit_strikes[budget] = 0
        self.rate_limit_isolated.discard(budget)
        self.page_failure_isolated.discard(budget)
        for index, value in enumerate(self.budget_indices):
            if value == budget:
                self.route_latencies[index] = latency
                # Re-probe before admitting this route under its new identity.
                self.lane_ready[index] = False
        self.retired.discard(budget)
        return True

    async def reconcile_routes(
        self,
        routes: list[str],
        *,
        route_latencies: dict[str, int] | None = None,
        route_cooldowns: dict[str, float] | None = None,
        route_scopes: dict[str, str] | None = None,
        wait_for_activation: bool | None = None,
    ) -> dict[str, list[str]]:
        """Reconcile a fresh runtime snapshot without re-indexing old lanes.

        New egresses/lanes are appended; removed/disabled egresses are marked
        retired but their arrays and in-flight indexes stay intact. A changed
        URL->budget scope is applied only after all pages on that URL finished,
        so old local counters are never inherited by a different node.
        """
        now = _loop_time()
        scopes = route_scopes or {}
        latencies = route_latencies or {}
        cooldowns = route_cooldowns or {}
        incoming: list[str] = []
        counts: dict[str, int] = {}
        for route in routes:
            if not route:
                continue
            if route not in counts:
                incoming.append(route)
            counts[route] = counts.get(route, 0) + 1
        desired = set(incoming)
        added: list[str] = []
        removed: list[str] = []
        changed: list[str] = []
        if wait_for_activation is not None:
            self.wait_for_activation = bool(wait_for_activation)
        async with self.condition:
            for budget, egress in enumerate(list(self.egresses)):
                if egress not in desired:
                    if budget not in self.retired:
                        removed.append(egress)
                        self.egress_lifecycles[budget] += 1
                    self._retire_egress(budget)
                    self.scope_change_pending.pop(budget, None)
                    self.scope_change_ready.pop(budget, None)
                    continue
                new_scope = scopes.get(egress, "")
                old_scope = self.egress_scopes[budget]
                if not new_scope:
                    # A route without an authoritative shared-budget identity
                    # must not dispatch under an old/unknown budget.
                    if budget not in self.retired:
                        removed.append(egress)
                        self.egress_lifecycles[budget] += 1
                    self._retire_egress(budget)
                    self.scope_change_pending.pop(budget, None)
                    self.scope_change_ready.pop(budget, None)
                    continue
                if new_scope != old_scope:
                    changed.append(egress)
                    pending = self.scope_change_pending.get(budget)
                    if pending is None or pending[0] != new_scope:
                        # Invalidate any activation/probe that captured the
                        # old identity. Repeated snapshots of the same pending
                        # scope do not churn the generation.
                        self.egress_lifecycles[budget] += 1
                        self.scope_change_ready[budget] = [
                            self.lane_ready[index]
                            for index, value in enumerate(self.budget_indices)
                            if value == budget
                        ]
                    self.scope_change_pending[budget] = (
                        new_scope,
                        float(cooldowns.get(new_scope, 0.0)),
                        int(latencies.get(new_scope, 999999)),
                    )
                    self._retire_egress(budget)
                    self._apply_scope_change_if_idle(budget, now)
                else:
                    # The latest snapshot is back at the still-current old
                    # scope. A delayed new-scope pending is stale and must not
                    # be applied on release.
                    pending = self.scope_change_pending.pop(budget, None)
                    if pending is not None:
                        ready_snapshot = self.scope_change_ready.pop(budget, None)
                        if ready_snapshot is not None:
                            positions = [
                                index for index, value in enumerate(self.budget_indices)
                                if value == budget
                            ]
                            for position, ready in zip(positions, ready_snapshot):
                                self.lane_ready[position] = ready
                    if budget in self.retired:
                        self.egress_lifecycles[budget] += 1
                        self.retired.discard(budget)
                    for index, value in enumerate(self.budget_indices):
                        if value == budget:
                            self.route_latencies[index] = int(
                                latencies.get(new_scope, 999999)
                            )
            for egress in incoming:
                if egress not in self.egresses:
                    scope = scopes.get(egress, "")
                    if not scope:
                        continue
                    count = max(1, int(counts.get(egress, 1)))
                    self._add_egress(
                        egress,
                        scope,
                        float(cooldowns.get(scope, 0.0)),
                        int(latencies.get(scope, 999999)),
                        count,
                        self.wait_for_activation,
                    )
                    added.append(egress)
                else:
                    budget = self.egresses.index(egress)
                    desired_count = max(1, int(counts.get(egress, 1)))
                    current_count = sum(
                        1 for value in self.budget_indices if value == budget
                    )
                    if desired_count > current_count:
                        scope = scopes.get(egress, "")
                        if not scope:
                            continue
                        for lane in range(current_count, desired_count):
                            self._add_lane(
                                egress,
                                budget,
                                lane,
                                int(latencies.get(scope, 999999)),
                                self.wait_for_activation,
                            )
            self.condition.notify_all()
            self.changed.set()
        return {"added": added, "removed": removed, "scope_changed": changed}

    def _add_lane(
        self,
        egress: str,
        budget: int,
        lane: int,
        latency: int,
        wait_for_activation: bool,
    ) -> None:
        self.routes.append(egress)
        self.budget_indices.append(budget)
        self.lane_slots.append(lane)
        self.route_latencies.append(latency)
        self.generations.append(0)
        self.busy.append(False)
        self.lane_ready.append(not wait_for_activation)

    def _add_egress(
        self,
        egress: str,
        scope: str,
        cooldown: float,
        latency: int,
        lane_count: int,
        wait_for_activation: bool,
    ) -> None:
        now = _loop_time()
        budget = len(self.egresses)
        self.egresses.append(egress)
        self.egress_scopes.append(scope)
        self.egress_lifecycles.append(0)
        self.used.append(0)
        remaining = max(0.0, float(cooldown))
        self.cooldown_until.append(now + remaining if remaining > 0 else 0.0)
        self.burst_started.append(0.0)
        self.next_request_at.append(0.0)
        self.successful.append(False)
        self.health.append(_EgressHealth())
        self.rate_limit_strikes.append(0)
        self.probe_locks.append(asyncio.Lock())
        self.last_probe_errors.pop(egress, None)
        for lane in range(max(1, int(lane_count))):
            self._add_lane(
                egress, budget, lane, latency, wait_for_activation
            )

    def _remaining_pause(self, index: int, now: float) -> float:
        if self.pause_seconds <= 0 or self.burst_started[index] <= 0:
            return self.pause_seconds
        return max(0.0, self.pause_seconds - (now - self.burst_started[index]))

    def _recycle_exhausted(self, now: float) -> None:
        for egress, used in enumerate(self.used):
            if used >= self.request_limit and self.cooldown_until[egress] <= now:
                remaining = self._remaining_pause(egress, now)
                self.used[egress] = 0
                self.burst_started[egress] = 0.0
                self.cooldown_until[egress] = now + remaining if remaining else 0.0

    def _claim(self, index: int, now: float) -> tuple[str, int, int]:
        budget = self.budget_indices[index]
        if self.used[budget] == 0:
            self.burst_started[budget] = now
        self.used[budget] += 1
        self.next_request_at[budget] = now + self.min_interval_seconds
        self.active += 1
        self.busy[index] = True
        return self.routes[index], index, self.generations[index]

    def _one_lane_per_egress(self) -> list[int]:
        """Lane indices covering every distinct exit exactly once.

        Used by the pool-wide recovery sweep: when nothing is routable, every
        ``dead`` exit gets one probe attempt, because a passing probe is the
        only way back into routing.
        """
        first_lane: dict[int, int] = {}
        for index, budget in enumerate(self.budget_indices):
            if (
                budget not in self.retired
                and budget not in self.rate_limit_isolated
                and budget not in self.page_failure_isolated
            ):
                first_lane.setdefault(budget, index)
        return list(first_lane.values())

    def _begin_recovery_sweep(self) -> bool:
        """Claim the pool-wide recovery probe.

        Returns ``False`` when another caller already owns it; that caller
        waits for the result instead of probing the same 70 exits again.
        """
        if self.recovery_sweep_running:
            return False
        self.recovery_sweep_running = True
        return True

    def _finish_recovery_sweep(self, probed: int, passed: int = 0) -> None:
        self.recovery_sweep_running = False
        # A sweep that left a routable exit ends this death episode, so the next
        # one gets its own free full probe. While nothing is routable, remember
        # what the sweep saw so the error can report it and the next queued
        # company does not re-probe the pool.
        if self.live_egress_count():
            self.recovery_swept = 0
            self.recovery_swept_passed = 0
            return
        self.recovery_swept = max(0, int(probed))
        self.recovery_swept_passed = max(0, int(passed))

    def _unavailable_error(self) -> IcpEgressUnavailable:
        if self.recovery_swept_passed:
            swept = (
                f"已重新探测 {self.recovery_swept} 个出口，"
                f"其中 {self.recovery_swept_passed} 个探活通过但没能留住；"
            )
        elif self.recovery_swept:
            swept = f"已重新探测 {self.recovery_swept} 个出口，均不可用；"
        else:
            swept = ""
        isolated = f"另有 {len(self.rate_limit_isolated)} 个入口因重复真实 429 在本轮隔离；" if self.rate_limit_isolated else ""
        return IcpEgressUnavailable(
            f"ICP 代理出口均已失效（连续失败达到阈值），已停止选路；"
            f"{isolated}"
            f"{swept}"
            f"{self.probe_first_seconds:g} 秒后开始恢复探测，"
            f"失败按指数退避至 {self.recovery_seconds:g} 秒"
        )

    def next_cooling_wait(self) -> float:
        """Shortest cooldown across live routes when every live exit is cooling."""
        now = _loop_time()
        active = [
            budget
            for budget in self._budgets()
            if budget not in self.retired
            and self.health[budget].state != "dead"
            and budget not in self.rate_limit_isolated
            and budget not in self.page_failure_isolated
        ]
        if not active:
            return 0.0
        waits = [max(0.0, self.cooldown_until[budget] - now) for budget in active]
        return min(waits) if all(wait > 0 for wait in waits) else 0.0

    async def acquire(
        self,
        preferred_index: int | None = None,
        *,
        avoid_budgets: set[int] | None = None,
        avoid_wait_seconds: float = 0.0,
    ) -> tuple[str, int, int]:
        if not self.routes:
            raise IcpPageError("暂无可用 HTTP / SOCKS5 代理")
        avoid = avoid_budgets or set()
        avoid_deadline: float | None = None
        while True:
            delay = 0.0
            recovery: list[int] = []
            sweep = False
            mixed_probe_lanes: list[int] = []
            async with self.condition:
                now = asyncio.get_running_loop().time()
                active_egresses = [
                    budget for budget in self._budgets() if budget not in self.retired
                ]
                if not active_egresses:
                    raise IcpEgressUnavailable("ICP 入口均已停用或撤销，已停止新页面派发")
                if all(budget in self.rate_limit_isolated for budget in active_egresses):
                    raise IcpPageError("所有 ICP 入口均因重复真实 429 在本轮隔离，请等待上游恢复")
                self._recycle_exhausted(now)
                if preferred_index is not None and 0 <= preferred_index < len(self.routes):
                    if (
                        self.budget_indices[preferred_index] not in avoid
                        and self._ready(preferred_index, now)
                    ):
                        return self._claim(preferred_index, now)
                candidates = [i for i in range(len(self.routes)) if self._ready(i, now)]
                if candidates:
                    non_avoided = (
                        [i for i in candidates if self.budget_indices[i] not in avoid]
                        if avoid
                        else candidates
                    )
                    avoid_delay: float | None = None
                    if non_avoided:
                        candidates = non_avoided
                    elif avoid and avoid_wait_seconds > 0:
                        if avoid_deadline is None:
                            avoid_deadline = now + avoid_wait_seconds
                        remaining_avoid = avoid_deadline - now
                        if remaining_avoid > 0:
                            alt_waits: list[float] = []
                            for idx, (budget, ready) in enumerate(
                                zip(self.budget_indices, self.lane_ready)
                            ):
                                if (
                                    not ready
                                    or budget in avoid
                                    or budget in self.retired
                                    or budget in self.rate_limit_isolated
                                    or budget in self.page_failure_isolated
                                    or self.health[budget].state == "dead"
                                ):
                                    continue
                                wait_alt = max(
                                    0.0,
                                    max(self.cooldown_until[budget], self.next_request_at[budget]) - now,
                                )
                                if wait_alt <= remaining_avoid:
                                    alt_waits.append(
                                        remaining_avoid if self.busy[idx] else wait_alt
                                    )
                            if alt_waits:
                                avoid_delay = min(remaining_avoid, min(alt_waits))
                    if avoid_delay is not None and avoid_delay > 0:
                        delay = avoid_delay
                        self.changed.clear()
                    else:
                        if self.hot_capacity is not None:
                            # A reduced worker gate must also reuse a reduced hot
                            # session set, rather than round-robin all 40+ sessions
                            # until their auth expires. Legal spares remain eligible
                            # when the hot set is busy, cooling or out of quota.
                            hot = sorted(
                                (
                                    i for i in range(len(self.routes))
                                    if self.lane_ready[i]
                                    and self.budget_indices[i] not in self.retired
                                    and self.health[self.budget_indices[i]].state != "dead"
                                    and self.budget_indices[i] not in self.rate_limit_isolated
                                    and self.budget_indices[i] not in self.page_failure_isolated
                                    and (not non_avoided or self.budget_indices[i] not in avoid)
                                ),
                                key=lambda i: (
                                    self.health[self.budget_indices[i]].state != "healthy",
                                    self.health[self.budget_indices[i]].consecutive_page_failures >= 2,
                                    self.health[self.budget_indices[i]].consecutive_page_failures,
                                    self.route_latencies[i],
                                    not self.successful[self.budget_indices[i]],
                                    -self.health[self.budget_indices[i]].last_ok_at,
                                    i,
                                ),
                            )[:max(1, self.hot_capacity)]
                            candidates = [i for i in candidates if i in hot] or candidates
                        index = min(candidates, key=lambda i: (
                            self.health[self.budget_indices[i]].state != "healthy",
                            self.health[self.budget_indices[i]].consecutive_failures,
                            self.health[self.budget_indices[i]].consecutive_page_failures >= 2,
                            self.health[self.budget_indices[i]].consecutive_page_failures,
                            self.route_latencies[i],
                            not self.successful[self.budget_indices[i]],
                            (i - self.cursor) % len(self.routes),
                        ))
                        self.cursor = (index + 1) % len(self.routes)
                        return self._claim(index, now)
                if delay <= 0:
                    recovery = [i for i in range(len(self.routes)) if self._probe_due(i, now)]
                    if self.live_egress_count() == 0:
                        dead_lanes = self._one_lane_per_egress()
                        if dead_lanes:
                            # No exit is routable: every one is dead from connection-
                            # level failures. A pool-wide "dead" is still far more
                            # often a transient (an adapter blip, a network outage)
                            # than 70 broken proxies, so re-probe the whole pool
                            # synchronously once before failing the run.
                            if self.recovery_swept and not recovery:
                                raise self._unavailable_error()
                            if self._begin_recovery_sweep():
                                sweep = True
                            else:
                                await self.condition.wait()
                                continue
                        else:
                            # All active exits are in page_failure_isolated | rate_limit_isolated.
                            # Never busy-loop on an empty dead_lanes list: probe due
                            # page-isolated exits, release expired exits, or sleep until
                            # the earliest cooldown expires.
                            ready_page_isolated = [
                                b for b in active_egresses
                                if b in self.page_failure_isolated
                                and max(self.cooldown_until[b], self.next_request_at[b]) <= now
                            ]
                            if ready_page_isolated:
                                if self.probe_available:
                                    if self._begin_recovery_sweep():
                                        target_budgets = set(ready_page_isolated)
                                        seen_budgets: set[int] = set()
                                        for idx, b in enumerate(self.budget_indices):
                                            if b in target_budgets and b not in seen_budgets:
                                                seen_budgets.add(b)
                                                mixed_probe_lanes.append(idx)
                                    else:
                                        await self.condition.wait()
                                        continue
                                else:
                                    budget = ready_page_isolated[0]
                                    self.page_failure_isolated.discard(budget)
                                    self.health[budget].consecutive_page_failures = 0
                                    self.health[budget].state = "suspect"
                                    continue
                            else:
                                ready_rate_isolated = [
                                    b for b in active_egresses
                                    if b in self.rate_limit_isolated
                                    and max(self.cooldown_until[b], self.next_request_at[b]) <= now
                                ]
                                if ready_rate_isolated:
                                    budget = ready_rate_isolated[0]
                                    self.rate_limit_isolated.discard(budget)
                                    self.rate_limit_strikes[budget] = 0
                                    continue
                                delay = min(
                                    max(self.cooldown_until[b], self.next_request_at[b]) - now
                                    for b in active_egresses
                                )
                                self.changed.clear()
                    if not recovery and not sweep and not mixed_probe_lanes and delay <= 0:
                        ready_rate_isolated = [
                            b for b in active_egresses
                            if b in self.rate_limit_isolated
                            and max(self.cooldown_until[b], self.next_request_at[b]) <= now
                        ]
                        if self.live_active_lanes == 0 and ready_rate_isolated:
                            budget = ready_rate_isolated[0]
                            self.rate_limit_isolated.discard(budget)
                            self.rate_limit_strikes[budget] = 0
                            continue
                        wait_for = min(
                            (
                                ready_at - now
                                for idx, (budget, ready) in enumerate(
                                    zip(self.budget_indices, self.lane_ready)
                                )
                                if ready
                                and budget not in self.retired
                                and self.health[budget].state != "dead"
                                and budget not in self.rate_limit_isolated
                                and budget not in self.page_failure_isolated
                                and (ready_at := max(self.cooldown_until[budget], self.next_request_at[budget])) > now
                            ),
                            default=None,
                        )
                        if wait_for is None and self.live_active_lanes == 0:
                            ready_page_isolated = [
                                b for b in active_egresses
                                if b in self.page_failure_isolated
                                and max(self.cooldown_until[b], self.next_request_at[b]) <= now
                            ]
                            if ready_page_isolated:
                                if self.probe_available:
                                    if self._begin_recovery_sweep():
                                        target_budgets = set(ready_page_isolated)
                                        seen_budgets: set[int] = set()
                                        for idx, b in enumerate(self.budget_indices):
                                            if b in target_budgets and b not in seen_budgets:
                                                seen_budgets.add(b)
                                                mixed_probe_lanes.append(idx)
                                    else:
                                        await self.condition.wait()
                                        continue
                                else:
                                    budget = ready_page_isolated[0]
                                    self.page_failure_isolated.discard(budget)
                                    self.health[budget].consecutive_page_failures = 0
                                    self.health[budget].state = "suspect"
                                    continue
                            else:
                                wait_for = min(
                                    (
                                        max(self.cooldown_until[b], self.next_request_at[b]) - now
                                        for b in active_egresses
                                        if b in self.rate_limit_isolated or b in self.page_failure_isolated
                                    ),
                                    default=None,
                                )
                        if not mixed_probe_lanes:
                            if wait_for is None:
                                await self.condition.wait()
                                continue
                            delay = max(0.0, wait_for)
                            self.changed.clear()
            if mixed_probe_lanes:
                probed_budgets = {self.budget_indices[idx] for idx in mixed_probe_lanes}
                try:
                    await self._probe_indices(mixed_probe_lanes)
                finally:
                    async with self.condition:
                        after_now = asyncio.get_running_loop().time()
                        for budget in probed_budgets:
                            if (
                                budget in self.page_failure_isolated
                                and self.health[budget].state != "dead"
                            ):
                                self.health[budget].probe_failures += 1
                                self.cooldown_until[budget] = max(
                                    self.cooldown_until[budget],
                                    after_now + self._recovery_delay(self.health[budget]),
                                )
                        self.recovery_sweep_running = False
                        self.condition.notify_all()
                        self.changed.set()
                continue
            if sweep:
                # Probing performs network I/O; never hold the condition lock.
                probed = 0
                passed = 0
                try:
                    # Every exit is unroutable: probe them all, a passing
                    # probe is the only way back for a dead one.
                    summary = await self._probe_indices(
                        self._one_lane_per_egress()
                    )
                    probed = int(summary.get("probed", 0))
                    passed = int(summary.get("passed", 0))
                finally:
                    # A cancelled sweep must not strand waiters on the flag.
                    async with self.condition:
                        self._finish_recovery_sweep(probed, passed)
                        self.condition.notify_all()
                        self.changed.set()
                continue
            if recovery:
                # Probing performs network I/O; never hold the timer wait.
                await self._probe_indices(recovery, only_due=True)
                continue
            if delay > 0:
                timer = asyncio.create_task(asyncio.sleep(delay))
                released = asyncio.create_task(self.changed.wait())
                try:
                    await asyncio.wait({timer, released}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    timer.cancel()
                    released.cancel()
                    await asyncio.gather(timer, released, return_exceptions=True)

    async def release(self, index: int | None = None, *, unused: bool = False) -> None:
        async with self.condition:
            if index is None:
                index = next((i for i, busy in enumerate(self.busy) if busy), None)
            if index is not None and self.busy[index]:
                self.busy[index] = False
                self.active = max(0, self.active - 1)
                budget = self.budget_indices[index]
                if unused:
                    self.used[budget] = max(0, self.used[budget] - 1)
                    if self.used[budget] == 0:
                        self.burst_started[budget] = 0.0
                    if not any(
                        self.busy[i] and self.budget_indices[i] == budget
                        for i in range(len(self.routes))
                    ):
                        self.next_request_at[budget] = 0.0
                self._apply_scope_change_if_idle(
                    budget, asyncio.get_running_loop().time()
                )
            became_idle = self.active == 0
            self.condition.notify_all()
            self.changed.set()
        if became_idle and self.on_idle is not None:
            self.on_idle()

    async def mark_success(self, index: int | None) -> None:
        if index is None:
            return
        async with self.condition:
            budget = self.budget_indices[index]
            self.successful[budget] = True
            self._record_success(budget)
            self.condition.notify_all()
            self.changed.set()

    async def defer(self, index: int, delay: float) -> None:
        async with self.condition:
            budget = self.budget_indices[index]
            self.cooldown_until[budget] = max(self.cooldown_until[budget], asyncio.get_running_loop().time() + delay)
            self.condition.notify_all()
            self.changed.set()

    async def upstream_rate_limited(self, index: int, delay: float) -> None:
        # Only real upstream 429s count. A shared-cooldown notification must
        # never isolate an innocent entry. Retain all database budgets.
        async with self.condition:
            budget = self.budget_indices[index]
            self.rate_limit_strikes[budget] += 1
            if self.rate_limit_strikes[budget] >= 2:
                self.rate_limit_isolated.add(budget)
            self.cooldown_until[budget] = max(self.cooldown_until[budget], asyncio.get_running_loop().time() + delay)
            self.condition.notify_all()
            self.changed.set()
        if self.activate_reserve is not None:
            await self.activate_reserve()
        if self.on_idle is not None:
            self.on_idle()

    async def rotate(
        self,
        index: int,
        generation: int,
        *,
        cooldown_seconds: float = 0.0,
        failed: bool = False,
        deadly: bool = True,
        counts_toward_dead: bool = True,
        count_page_failure: bool = True,
        evict: bool = False,
    ) -> None:
        async with self.condition:
            if 0 <= index < len(self.routes):
                now = asyncio.get_running_loop().time()
                budget = self.budget_indices[index]
                if failed:
                    self._record_failure(
                        budget,
                        deadly=deadly,
                        counts_toward_dead=counts_toward_dead,
                        count_page_failure=count_page_failure,
                        evict=evict,
                    )
                    if not deadly and count_page_failure and cooldown_seconds <= 0 and not self.successful[budget]:
                        page_failures = self.health[budget].consecutive_page_failures
                        if (
                            page_failures >= ICP_PAGE_FAILURE_ISOLATE_THRESHOLD
                            and self.live_egress_count() > 1
                        ):
                            self.page_failure_isolated.add(budget)
                            if self.pause_seconds > 0:
                                isolate_cool = min(
                                    ICP_PAGE_FAILURE_COOLDOWN_MAX_SECONDS,
                                    self.pause_seconds * 2,
                                )
                                self.cooldown_until[budget] = max(
                                    self.cooldown_until[budget], now + isolate_cool
                                )
                            log.warning("icp_egress_page_isolated=%s", json.dumps({
                                "route": redact_proxy_url(self.egresses[budget]),
                                "consecutive_page_failures": page_failures,
                            }, ensure_ascii=False))
                        elif (
                            page_failures >= ICP_PAGE_FAILURE_COOLDOWN_THRESHOLD
                            and self.live_egress_count() > 1
                            and self.pause_seconds > 0
                            and any(
                                b != budget
                                and b not in self.retired
                                and self.health[b].state != "dead"
                                and b not in self.rate_limit_isolated
                                and b not in self.page_failure_isolated
                                and self.cooldown_until[b] <= now
                                for b in self._budgets()
                            )
                        ):
                            cooldown_seconds = min(
                                ICP_PAGE_FAILURE_COOLDOWN_MAX_SECONDS,
                                self.pause_seconds * (2 ** min(page_failures - ICP_PAGE_FAILURE_COOLDOWN_THRESHOLD, 3)),
                            )
                if self.generations[index] == generation:
                    self.generations[index] += 1
                # New authentication does not prove that the egress IP changed.
                if cooldown_seconds > 0:
                    self.cooldown_until[budget] = max(
                        self.cooldown_until[budget],
                        now + cooldown_seconds,
                    )
            self.condition.notify_all()
            self.changed.set()
        if failed and self.activate_reserve is not None:
            await self.activate_reserve()


_ICP_PROXY_POOL_SCHEDULER_CLS = _IcpProxyPoolScheduler


@dataclass(frozen=True)
class CompanyFailure:
    name: str
    attempted_pages: int
    error: str
    elapsed_seconds: float
    company_attempts: int = 1
    retryable: bool = True
    error_origin: str = "page_error"
    upstream_429: bool = False


@dataclass(frozen=True)
class CooldownDeferral:
    """An enterprise pushed back into the queue by the shared ICP cooldown.

    No page was requested, so this is not a result failure: the lane hit the
    run-wide 429 cooldown (usually set by another lane a moment earlier) in the
    window between ``_record_company('running')`` and the first page request.
    """

    name: str
    error: str
    requeues: int = 1


def _clean(value: Any) -> str:
    return " ".join(str(value or "").split())


def _icp_reason(data: Any, fallback: str = "ICP 接口异常") -> str:
    if isinstance(data, dict):
        return _clean(data.get("message") or data.get("msg") or data.get("detail")) or fallback
    return fallback


def _http_error(response: httpx.Response) -> IcpPageError:
    status = response.status_code
    if status == 429:
        from app.icp_budget import retry_after_seconds
        delay = retry_after_seconds(
            response.headers.get("retry-after", str(settings.icp_batch_pause_seconds))
        )
        upstream = response.headers.get("x-icp-upstream-429", "1") == "1"
        origin = response.headers.get("x-icp-rate-limit-origin") or (
            "upstream_429" if upstream else "local_shared_cooldown"
        )
        return IcpRateLimited(delay, upstream=upstream, origin=origin)
    if status == 521:
        return IcpPageError("HTTP 521：上游 Web 服务不可用")
    return IcpPageError(f"HTTP {status}")


def _proxy_session_key(route_proxy: str, generation: int = 0, lane: int = 0) -> str:
    """One YMICP page session per egress lane.

    Two lanes on the same egress must never share a session key. YMICP
    serialises requests on one session behind an ``asyncio.Lock`` and
    de-duplicates in-flight work by (proxy, session, path, app, page), so a
    shared key would both kill lane parallelism and let two companies querying
    page 1 receive the first company's payload.
    """
    route_key = hashlib.sha256(route_proxy.encode()).hexdigest()[:24]
    return f"pool_{route_key}_{int(lane)}_{int(generation)}"


async def _warmup_ready_proxies(
    client: httpx.AsyncClient,
    route_proxies: list[str],
    *,
    run_id: UUID | None = None,
    on_lane_ready: Callable[[int], Awaitable[None] | None] | None = None,
    skip_route: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Best-effort JSL/captcha warmup that streams lanes as they become warm.

    ``route_proxies`` is lane-expanded (one entry per configured session). Each
    egress is warmed sequentially because YMICP hands out a single page lease
    per egress; different egresses run in parallel up to
    ``ICP_WARMUP_CONCURRENCY``. ``on_lane_ready`` fires for every lane as soon
    as its warmup attempt ends (success *or* failure) so live queries can start
    before the remaining proxies finish warming. ``skip_route`` omits egresses
    that the pre-lane liveness probe already quarantined.
    """
    routes = [proxy for proxy in route_proxies if proxy]
    lane_indices: dict[str, list[int]] = {}
    for index, proxy in enumerate(routes):
        lane_indices.setdefault(proxy, []).append(index)
    live_proxies = [
        proxy for proxy in lane_indices
        if skip_route is None or not skip_route(proxy)
    ]
    scheduled = [index for proxy in live_proxies for index in lane_indices[proxy]]
    summary: dict[str, Any] = {
        "requested": len(scheduled),
        "egresses": len(live_proxies),
        "warmed": 0,
        "reused": 0,
        "failed": 0,
        "skipped": 0,
    }
    if not ICP_WARMUP_ENABLED or not scheduled:
        summary["skipped"] = len(scheduled)
        return summary

    semaphore = asyncio.Semaphore(max(1, ICP_WARMUP_CONCURRENCY))

    async def notify(index: int) -> None:
        if on_lane_ready is None:
            return
        outcome = on_lane_ready(index)
        if asyncio.iscoroutine(outcome) or isinstance(outcome, asyncio.Future):
            await outcome

    activate_on_failure = _WARMUP_ACTIVATE_ON_FAILURE.get()
    failure_errors: list[BaseException] = []

    def _warmup_failure_error(
        data: Any, status_code: int, exc: BaseException | None = None,
    ) -> BaseException:
        if exc is not None:
            if _is_local_rate_limit_failure(exc):
                return exc
            if isinstance(exc, ProxyConnectionError):
                return exc
            return ProxyPoolError(redact_proxy_error(exc) or type(exc).__name__)
        if isinstance(data, dict):
            msg = str(data.get("message") or data.get("msg") or status_code)
            origin = str(data.get("rate_limit_origin") or "")
            raw_delay = data.get("retry_after")
            try:
                delay = float(raw_delay) if raw_delay is not None else 0.0
            except (TypeError, ValueError):
                delay = 0.0
            if data.get("proxy_connect_error") or data.get("code") == 502 or status_code == 502:
                return ProxyConnectionError(msg or "代理连接失败")
            if (
                data.get("proxy_cooling") is True
                or "代理入口冷却中" in msg
                or "ICP 本地冷却" in msg
            ):
                return IcpProxyCooling(delay if delay > 0 else ICP_EGRESS_ACTIVATION_RETRY_SECONDS)
            if (
                origin == "local_shared_cooldown"
                or "ICP 本地共享冷却等待中" in msg
                or (data.get("code") == 429 and data.get("upstream_rate_limited") is False)
            ):
                return IcpSharedRateLimited(delay if delay > 0 else 8.0, upstream=False)
            if data.get("code") == 429 or data.get("upstream_rate_limited") is True:
                return IcpSharedRateLimited(
                    delay if delay > 0 else 8.0,
                    upstream=bool(data.get("upstream_rate_limited", True)),
                )
        return ProxyPoolError("ICP 入口预热失败")

    async def warm_one(proxy: str, lane: int, lane_index: int) -> None:
        session_key = _proxy_session_key(proxy, 0, lane)
        started = asyncio.get_running_loop().time()
        succeeded = False
        warmed_fresh = False
        try:
            async with asyncio.timeout(ICP_WARMUP_TIMEOUT_SECONDS):
                response = await client.post(
                    "/internal/warmup",
                    json={"proxy_url": proxy, "session_key": session_key},
                    headers={
                        "X-Workbench-Proxy-Token": settings.icp_proxy_control_token,
                        "X-Workbench-Proxy-Url": proxy,
                    },
                    timeout=ICP_WARMUP_TIMEOUT_SECONDS,
                )
            data = response.json() if response.content else {}
            elapsed = round(asyncio.get_running_loop().time() - started, 3)
            if response.status_code >= 400 or not isinstance(data, dict) or data.get("code") not in (0, 200):
                summary["failed"] += 1
                failure_errors.append(_warmup_failure_error(data, response.status_code))
                log.info("icp_warmup_entry=%s", json.dumps({
                    "run_id": str(run_id) if run_id else None,
                    "ok": False,
                    "lane": lane,
                    "elapsed_seconds": elapsed,
                    "code": data.get("code") if isinstance(data, dict) else response.status_code,
                    "message": redact_proxy_error(
                        ValueError(str((data or {}).get("message") or (data or {}).get("msg") or response.status_code))
                    ),
                    "diagnostics": data.get("diagnostics") if isinstance(data, dict) else None,
                }, ensure_ascii=False))
                return
            succeeded = True
            if data.get("reused"):
                summary["reused"] += 1
            else:
                summary["warmed"] += 1
                warmed_fresh = True
            log.info("icp_warmup_entry=%s", json.dumps({
                "run_id": str(run_id) if run_id else None,
                "ok": True,
                "lane": lane,
                "reused": bool(data.get("reused")),
                "elapsed_seconds": elapsed,
                "session_key": session_key,
                "auth_remaining_seconds": data.get("remaining_seconds"),
                "auth_uses": data.get("uses"),
                "diagnostics": data.get("diagnostics"),
            }, ensure_ascii=False))
        except Exception as exc:  # noqa: BLE001 - warmup must not block ICP
            summary["failed"] += 1
            failure_errors.append(_warmup_failure_error(None, 0, exc))
            log.info("icp_warmup_entry=%s", json.dumps({
                "run_id": str(run_id) if run_id else None,
                "ok": False,
                "lane": lane,
                "elapsed_seconds": round(asyncio.get_running_loop().time() - started, 3),
                "message": redact_proxy_error(exc) or type(exc).__name__,
            }, ensure_ascii=False))
        finally:
            if succeeded or activate_on_failure:
                warmed_tok = _WARMUP_LANE_WARMED.set(warmed_fresh)
                try:
                    await notify(lane_index)
                finally:
                    _WARMUP_LANE_WARMED.reset(warmed_tok)

    async def warm_proxy(proxy: str) -> None:
        # One page lease per egress: warm its lanes sequentially.
        async with semaphore:
            for lane, lane_index in enumerate(lane_indices[proxy]):
                await warm_one(proxy, lane, lane_index)

    await asyncio.gather(*(warm_proxy(proxy) for proxy in live_proxies))
    if failure_errors:
        rate_limit_error = next(
            (err for err in failure_errors if _is_local_rate_limit_failure(err)),
            None,
        )
        chosen = rate_limit_error or failure_errors[0]
        if isinstance(chosen, IcpProxyCooling):
            summary["failure_kind"] = "proxy_cooling"
            summary["retry_after"] = float(chosen.delay)
        elif isinstance(chosen, IcpSharedRateLimited):
            summary["failure_kind"] = "rate_limited"
            summary["retry_after"] = float(chosen.delay)
            summary["upstream_rate_limited"] = bool(chosen.upstream)
        elif any(isinstance(err, ProxyConnectionError) for err in failure_errors):
            summary["failure_kind"] = "proxy_connect_error"
            summary["proxy_connect_error"] = True
        else:
            summary["failure_kind"] = "error"
        summary["failure_message"] = redact_proxy_error(chosen) or type(chosen).__name__
    log.info("icp_warmup_summary=%s", json.dumps({
        "run_id": str(run_id) if run_id else None, **summary,
    }, ensure_ascii=False))
    return summary


def _tag_page_kind(error: IcpPageError, started: float) -> IcpPageError:
    """Record cold/warm for diagnostics; death is decided by failure class."""
    elapsed = asyncio.get_running_loop().time() - started
    error.page_kind = "cold" if elapsed >= ICP_COLD_PAGE_SECONDS else "warm"
    # Only a failure raised by the page request itself carries usable
    # cold/warm evidence; a cooldown rejected before the request does not.
    error.page_observed = True
    return error


async def _fetch_page(
    client: httpx.AsyncClient,
    keyword: str,
    page: int,
    timeout_seconds: float = ICP_PAGE_TIMEOUT_SECONDS,
    route_proxy: str = "",
    session_key: str = "",
) -> dict[str, Any]:
    """Fetch one ICP page through the authenticated internal proxy adapter."""
    timeout_seconds = max(0.01, min(float(timeout_seconds), ICP_PAGE_TIMEOUT_SECONDS))
    params = {"search": keyword, "pageNum": page, "pageSize": PAGE_SIZE}
    if session_key:
        params["sessionKey"] = session_key
    timeout = httpx.Timeout(
        timeout_seconds,
        connect=timeout_seconds,
        read=timeout_seconds,
        write=timeout_seconds,
        pool=timeout_seconds,
    )
    fetch_started = asyncio.get_running_loop().time()

    try:
        async with asyncio.timeout(timeout_seconds):
            headers = (
                {"X-Workbench-Proxy-Token": settings.icp_proxy_control_token,
                 "X-Workbench-Proxy-Url": route_proxy}
                if route_proxy
                else None
            )
            response = await client.get(
                "/query/web", params=params, timeout=timeout, headers=headers
            )
            if response.status_code == 502 and response.content:
                try:
                    err_data = response.json()
                except ValueError:
                    err_data = None
                if isinstance(err_data, dict) and (
                    err_data.get("proxy_connect_error") or err_data.get("code") == 502
                ):
                    raise IcpEgressConnectFailed(
                        f"代理出口连接失败（HTTP 502）：{_icp_reason(err_data, '代理连接失败')}"
                    )
            if response.status_code >= 400:
                raise _http_error(response)
            text = response.text.strip()
            if not text:
                raise IcpPageError("ICP 接口返回空响应")
            try:
                data = response.json()
            except ValueError as exc:
                raise IcpPageError("ICP 接口返回非 JSON") from exc
            if isinstance(data, dict) and (data.get("proxy_connect_error") or data.get("code") == 502):
                raise IcpEgressConnectFailed(
                    f"代理出口连接失败：{_icp_reason(data, '代理连接失败')}"
                )
            if isinstance(data, dict) and data.get("code") == 429:
                from app.icp_budget import retry_after_seconds
                upstream = bool(data.get("upstream_rate_limited"))
                origin = str(
                    data.get("rate_limit_origin")
                    or ("upstream_429" if upstream else "local_shared_cooldown")
                )
                raise IcpRateLimited(
                    retry_after_seconds(
                        data.get("retry_after", settings.icp_batch_pause_seconds)
                    ),
                    upstream=upstream,
                    origin=origin,
                )
            if isinstance(data, dict) and data.get("proxy_cooling"):
                raise IcpEntryCooling(
                    float(data.get("retry_after") or settings.icp_batch_pause_seconds)
                )
            if isinstance(data, dict) and data.get("code") == 504:
                raise IcpPageTimeout(_icp_reason(data, "ICP 页面请求超时"))
            if not isinstance(data, dict) or data.get("code") not in (200, 0):
                detail = _icp_reason(data, "ICP JSON 业务状态未成功")
                if "创宇盾" in detail:
                    raise IcpWafBlocked(
                        detail,
                        data.get("proxy_retry_after", settings.icp_batch_pause_seconds),
                    )
                err = IcpPageError(detail)
                if isinstance(data, dict) and data.get("code") == 122:
                    err.error_origin = "upstream_code_122"
                raise err
            payload = data.get("params")
            if not isinstance(payload, dict):
                raise IcpPageError("ICP JSON 业务响应无效")
            rows = payload.get("list")
            if rows is None:
                rows = []
            if not isinstance(rows, list):
                raise IcpPageError("ICP JSON 列表字段无效")
            try:
                pages = max(1, int(payload.get("pages") or 1))
            except (TypeError, ValueError) as exc:
                raise IcpPageError("ICP JSON 分页字段无效") from exc
            total_value = payload.get("total")
            try:
                total = int(total_value) if total_value is not None else None
                if total is not None and total < 0:
                    raise ValueError("negative total")
            except (TypeError, ValueError) as exc:
                raise IcpPageError("ICP JSON 总数字段无效") from exc
            elapsed_seconds = round(asyncio.get_running_loop().time() - fetch_started, 3)
            diagnostics = data.get("diagnostics") if isinstance(data.get("diagnostics"), dict) else {}
            page_kind = diagnostics.get("page_kind")
            if page_kind not in {"cold", "warm"}:
                # Client-side fallback when YMICP omitted kind: warm pages are
                # typically 3-4s, cold handshakes take 18-43s.
                page_kind = "cold" if elapsed_seconds >= ICP_COLD_PAGE_SECONDS else "warm"
            log.info("icp_page_fetch=%s", json.dumps({
                "company": keyword,
                "page": page,
                "page_kind": page_kind,
                "elapsed_seconds": elapsed_seconds,
                "timeout_seconds": timeout_seconds,
                "session_key": session_key or None,
                "auth_age_seconds": diagnostics.get("auth_age_seconds"),
                "auth_remaining_seconds": diagnostics.get("auth_remaining_seconds"),
                "auth_uses": diagnostics.get("auth_uses"),
                "auth_renewed": diagnostics.get("auth_renewed"),
                "auth_reason": diagnostics.get("auth_reason"),
                "proxy_scheme": route_proxy.partition("://")[0],
                "timings_ms": diagnostics.get("timings_ms"),
            }, ensure_ascii=False))
            return {
                "rows": rows,
                "pages": pages,
                "total": total,
                "diagnostics": {
                    **diagnostics,
                    "page_kind": page_kind,
                    "elapsed_seconds": elapsed_seconds,
                },
            }
    except IcpPageError as exc:
        raise _tag_page_kind(exc, fetch_started)
    except (*PROXY_PROTOCOL_ERRORS, httpx.ConnectError, httpx.ConnectTimeout, ConnectionError) as exc:
        # Positive evidence that the exit could not be reached. This is the
        # only page failure allowed to count toward an exit being dead.
        raise _tag_page_kind(
            IcpEgressConnectFailed(
                f"代理出口连接失败：{redact_proxy_error(exc) or type(exc).__name__}"
            ),
            fetch_started,
        ) from exc
    except httpx.TimeoutException as exc:
        raise _tag_page_kind(
            IcpPageTimeout(f"请求超时（不超过 {timeout_seconds:g} 秒）"), fetch_started
        ) from exc
    except TimeoutError as exc:
        raise _tag_page_kind(
            IcpPageTimeout(f"请求硬超时（不超过 {timeout_seconds:g} 秒）"), fetch_started
        ) from exc
    except httpx.HTTPError as exc:
        raise _tag_page_kind(
            IcpPageError(f"HTTP 请求异常：{redact_proxy_error(exc)}"), fetch_started
        ) from exc
    except Exception as exc:  # noqa: BLE001 - normalize upstream failures
        raise _tag_page_kind(
            IcpPageError(
                f"ICP 查询接口异常：{redact_proxy_error(exc) or type(exc).__name__}"
            ),
            fetch_started,
        ) from exc


async def _save_icp_pages(
    repo: Repository,
    run_id: UUID,
    companies: list[tuple[str, list[Any]]],
) -> None:
    pending = []
    seen: set[tuple[str, ...]] = set()
    for requested_name, rows in companies:
        local_seen: set[tuple[str, ...]] = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            domain = _clean(row.get("domain"))
            service_licence = _clean(row.get("serviceLicence"))
            key = _icp_row_key(row, requested_name)
            if key is None or key in local_seen:
                continue
            local_seen.add(key)
            company_key = (requested_name, *key)
            if company_key in seen:
                continue
            seen.add(company_key)
            unit_name = _clean(row.get("unitName")) or requested_name
            main_licence = _clean(row.get("mainLicence"))
            external_id = str(row.get("mainId") or f"{unit_name}:{main_licence}")
            pending.append((key, unit_name, main_licence, domain, service_licence, row, external_id, requested_name))
    if not pending:
        return
    upsert_entities = getattr(repo, "upsert_entities", None)
    entity_rows = [
        ("miit", external_id, unit_name, {"main_licence": main_licence})
        for _, unit_name, main_licence, _, _, _, external_id, _ in pending
    ]
    if upsert_entities is not None:
        entity_ids = await upsert_entities(entity_rows)
    else:
        entity_ids = [
            await repo.upsert_entity(*item)
            for item in entity_rows
        ]
    result_rows = []
    for item, entity_id in zip(pending, entity_ids, strict=True):
        _, unit_name, main_licence, domain, service_licence, row, _, requested_name = item
        payload = {
            "requested_company_name": requested_name,
            "unit_name": unit_name,
            "main_licence": main_licence,
            "service_licence": service_licence,
            "domain": domain,
            "nature_name": _clean(row.get("natureName")),
            "update_time": _clean(row.get("updateRecordTime")),
            "source": "ICP备案",
        }
        result_rows.append((
            run_id, entity_id, "icp", payload, f"{settings.miit_api_url}/query/web", row,
        ))
    add_results = getattr(repo, "add_results", None)
    if add_results is not None:
        await add_results(result_rows)
    else:
        for item in result_rows:
            await repo.add_result(*item)


async def _save_icp_page(
    repo: Repository,
    run_id: UUID,
    requested_name: str,
    rows: list[Any],
    seen: set[tuple[str, ...]],
) -> None:
    pending: list[tuple[tuple[str, ...], str, str, str, str, dict[str, Any], str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        domain = _clean(row.get("domain"))
        service_licence = _clean(row.get("serviceLicence"))
        key = _icp_row_key(row, requested_name)
        if key is None or key in seen:
            continue
        seen.add(key)
        unit_name = _clean(row.get("unitName")) or requested_name
        main_licence = _clean(row.get("mainLicence"))
        external_id = str(row.get("mainId") or f"{unit_name}:{main_licence}")
        pending.append((key, unit_name, main_licence, domain, service_licence, row, external_id))
    if not pending:
        return
    upsert_entities = getattr(repo, "upsert_entities", None)
    entity_rows = [
        ("miit", external_id, unit_name, {"main_licence": main_licence})
        for _, unit_name, main_licence, _, _, _, external_id in pending
    ]
    if upsert_entities is not None:
        entity_ids = await upsert_entities(entity_rows)
    else:
        entity_ids = [
            await repo.upsert_entity(*item)
            for item in entity_rows
        ]
    result_rows = []
    for item, entity_id in zip(pending, entity_ids, strict=True):
        _, unit_name, main_licence, domain, service_licence, row, _ = item
        payload = {
            "requested_company_name": requested_name,
            "unit_name": unit_name,
            "main_licence": main_licence,
            "service_licence": service_licence,
            "domain": domain,
            "nature_name": _clean(row.get("natureName")),
            "update_time": _clean(row.get("updateRecordTime")),
            "source": "ICP备案",
        }
        result_rows.append((
            run_id, entity_id, "icp", payload, f"{settings.miit_api_url}/query/web", row,
        ))
    add_results = getattr(repo, "add_results", None)
    if add_results is not None:
        await add_results(result_rows)
    else:
        for item in result_rows:
            await repo.add_result(*item)


def _icp_row_key(row: dict[str, Any], requested_name: str = "") -> tuple[str, ...] | None:
    """Build a stable ICP identity even when the upstream domain is blank.

    MIIT legitimately returns备案 records whose ``domain`` is empty (for
    example, a record identified only by ``mainLicence``). Treating those rows
    as absent made a successful ``total=1, list=[...]`` response look like an
    incomplete ``0/1`` response and needlessly consumed all retry attempts.
    """
    domain = _clean(row.get("domain"))
    service_licence = _clean(row.get("serviceLicence"))
    if domain or service_licence:
        return ("domain", domain, service_licence)
    main_licence = _clean(row.get("mainLicence"))
    if main_licence:
        return ("mainLicence", main_licence)
    main_id = _clean(row.get("mainId"))
    if main_id:
        return ("mainId", main_id)
    unit_name = _clean(row.get("unitName")) or _clean(requested_name)
    return ("unitName", unit_name) if unit_name else None


def _validated_cached_rows(
    cache: Any, requested_name: str
) -> list[dict[str, Any]] | None:
    """Return a cache snapshot only when its completeness proof still holds."""
    try:
        value = dict(cache)
        if not value.get("complete") or value.get("query_version") != ICP_CACHE_VERSION:
            return None
        reported_total = int(value["reported_total"])
        saved_total = int(value["saved_total"])
        raw_rows = value.get("rows")
    except (KeyError, TypeError, ValueError):
        return None
    if (
        reported_total < 0
        or saved_total != reported_total
        or not isinstance(raw_rows, list)
        or len(raw_rows) != saved_total
    ):
        return None

    unique_rows: dict[tuple[str, ...], dict[str, Any]] = {}
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        key = _icp_row_key(row, requested_name)
        if key is not None:
            unique_rows.setdefault(key, row)
    if len(unique_rows) != reported_total:
        return None
    return list(unique_rows.values())


async def _restore_icp_cache(
    repo: Repository, run_id: UUID, names: list[str]
) -> tuple[list[str], list[str]]:
    """Copy fresh complete snapshots into this run and return hits/misses.

    Cache access is deliberately best-effort: an unavailable or malformed
    cache falls back to the authoritative live query instead of losing data.
    """
    if not settings.icp_cache_enabled:
        return [], names
    get_caches = getattr(repo, "get_icp_company_caches", None)
    if get_caches is None:
        return [], names
    try:
        caches = await get_caches(names, ICP_CACHE_VERSION)
    except Exception:  # noqa: BLE001 - cache failure must not block live ICP
        return [], names

    hits: list[str] = []
    misses: list[str] = []
    pending: list[tuple[str, list[dict[str, Any]]]] = []
    for name in names:
        cached_rows = _validated_cached_rows(caches.get(name), name) if caches.get(name) else None
        if cached_rows is None:
            misses.append(name)
            continue
        pending.append((name, cached_rows))
    if not pending:
        return hits, misses
    try:
        await _save_icp_pages(repo, run_id, pending)
        hits.extend(name for name, _rows in pending)
    except Exception:  # noqa: BLE001 - isolate one company rather than drop the batch
        for name, cached_rows in pending:
            try:
                await _save_icp_page(repo, run_id, name, cached_rows, set())
                hits.append(name)
            except Exception:
                misses.append(name)
    hit_names = set(hits)
    completed = [(name, len(rows)) for name, rows in pending if name in hit_names]
    record_cached = getattr(repo, "complete_cached_icp_companies", None)
    if record_cached is not None:
        try:
            await record_cached(run_id, completed)
            return hits, misses
        except Exception:  # noqa: BLE001 - retain per-company isolation on batch failure
            pass
    for name, count in completed:
        await _record_company(repo, run_id, name, 'complete', record_count=count,
                              reported_total=count, from_cache=True)
    return hits, misses


async def _store_icp_cache(
    repo: Repository,
    company_name: str,
    rows: list[dict[str, Any]],
    reported_total: int | None,
) -> None:
    """Persist only an authoritative, exactly complete company snapshot."""
    if not settings.icp_cache_enabled or reported_total is None:
        return
    if reported_total < 0 or len(rows) != reported_total:
        return
    upsert_cache = getattr(repo, "upsert_icp_company_cache", None)
    if upsert_cache is None:
        return
    ttl_hours = (
        settings.icp_zero_cache_ttl_hours
        if reported_total == 0
        else settings.icp_cache_ttl_hours
    )
    try:
        await upsert_cache(
            company_name,
            rows,
            reported_total,
            ICP_CACHE_VERSION,
            max(1, int(ttl_hours * 3600)),
        )
    except Exception:  # noqa: BLE001 - a completed query must survive cache failure
        return


async def _record_icp_cache_stats(
    repo: Repository, run_id: UUID, cache_hits: int, live_queries: int
) -> None:
    add_stats = getattr(repo, "add_icp_cache_stats", None)
    if add_stats is None:
        return
    try:
        await add_stats(run_id, cache_hits, live_queries)
    except Exception:  # noqa: BLE001 - metrics must never affect collection
        return


def _failure(
    name: str,
    started: float,
    attempted_pages: int,
    error: str,
    *,
    retryable: bool = True,
    error_origin: str = "page_error",
    upstream_429: bool = False,
) -> CompanyFailure:
    elapsed = max(0.0, asyncio.get_running_loop().time() - started)
    return CompanyFailure(
        name,
        attempted_pages,
        error,
        elapsed,
        retryable=retryable,
        error_origin=error_origin,
        upstream_429=upstream_429,
    )


async def _run_company_round(
    names: list[str],
    concurrency: int,
    collect: Callable[[str], Awaitable[CompanyFailure | None]],
) -> list[tuple[str, CompanyFailure | None]]:
    """Run a rolling company queue without fixed-wave head-of-line blocking."""
    semaphore = asyncio.Semaphore(max(1, int(concurrency)))

    async def run_one(name: str) -> tuple[str, CompanyFailure | None]:
        async with semaphore:
            return name, await collect(name)

    return list(await asyncio.gather(*(run_one(name) for name in names)))


async def _collect_icp(repo: Repository, run_id: UUID, names: list[str]) -> list[str]:
    cleaned = list(dict.fromkeys(_clean(item) for item in names if _clean(item)))
    if not cleaned:
        return []
    incoming: asyncio.Queue[str | None] = asyncio.Queue()
    for name in cleaned:
        incoming.put_nowait(name)
    incoming.put_nowait(None)
    return await _collect_icp_from_queue(repo, run_id, incoming)


async def _record_company(repo, run_id, name, status, **values):
    record = getattr(repo, "update_icp_company", None)
    if record is not None:
        await record(run_id, name, status, **values)


async def _collect_icp_from_queue(
    repo: Repository,
    run_id: UUID,
    incoming: asyncio.Queue[str | None],
    *, force_live: bool = False,
) -> list[str]:
    if not settings.miit_api_url:
        while True:
            item = await incoming.get()
            if item is None:
                return []
        return []
    get_runtime_config = getattr(repo, "get_runtime_config", None)
    runtime_config = await get_runtime_config() if get_runtime_config else {}
    route_proxies = require_proxy_urls(runtime_config)
    egress_probe = _build_egress_probe(repo, runtime_config)
    verified_routes = _icp_verified_routes(runtime_config)
    if egress_probe is None:
        route_proxies = [route for route in route_proxies if route in verified_routes]
        if not route_proxies:
            return ["ICP 没有检测成功的代理入口，禁止发送查询"]
    initial_route_set = set(route_proxies)
    recent_probe_routes = recent_icp_probed_routes(
        runtime_config,
        float(getattr(settings, "icp_recent_probe_skip_seconds", 900) or 0),
    )
    strict_warmup_routes: set[str] = set()
    route_proxy = ""
    route_label = "代理池"
    routes = [route for route in route_proxies for _ in range(settings.icp_proxy_concurrency_per_node)]
    batch_size = min(max(1, ICP_CONCURRENCY), len(routes))
    worker_target = [batch_size]
    phase_spawn: Callable[[int], None] | None = None
    # The worker pool stays at the ceiling; the adaptive gate decides how many
    # of those workers may hold a lane. Starting at the ceiling keeps a warm
    # pool (measured: 62% warm pages) at today's throughput and only pulls the
    # lane count down when the observations prove pages are going cold.
    lane_controller = _IcpLaneController(
        batch_size,
        enabled=settings.icp_lane_adaptive,
        cold_ratio_high=settings.icp_lane_cold_ratio_high,
        cold_ratio_low=settings.icp_lane_cold_ratio_low,
        adjust_interval_seconds=settings.icp_lane_adjust_interval_seconds,
        window=settings.icp_lane_window,
    )
    lane_gate = _IcpLaneGate(lane_controller.lanes, capacity=batch_size)
    # Resolve cooldown/latency by the same shared-budget scope YMICP uses.
    # Manual rows have priority over managed rows for the same URL, and only
    # route URLs are kept; a managed row that is not eligible for the route
    # cannot override a manual budget, nor can a raw unstripped URL miss it.
    route_scopes, cooldown_by_scope, latency_by_scope = _icp_budget_maps(runtime_config)
    scope_targets = _proxy_scope_targets(runtime_config)
    proxy_pool_scheduler = _IcpProxyPoolScheduler(
        routes, settings.icp_proxy_request_limit,
        pause_seconds=settings.icp_batch_pause_seconds,
        min_interval_seconds=settings.icp_proxy_request_gap_seconds,
        # Lanes become usable one by one as warmup finishes; queries no longer
        # wait for the slowest proxy before leaving the queue.
        wait_for_activation=ICP_WARMUP_ENABLED or egress_probe is not None,
        route_latencies={
            route: latency_by_scope.get(route_scopes.get(route, ""), 999999)
            for route in route_proxies
        },
        route_cooldowns={
            route: cooldown_by_scope.get(route_scopes.get(route, ""), 0.0)
            for route in route_proxies
        },
        route_scopes=route_scopes,
    )
    if recent_probe_routes:
        for idx, value in enumerate(proxy_pool_scheduler.routes):
            if value in recent_probe_routes:
                proxy_pool_scheduler.lane_ready[idx] = True
    # Probing is best effort and shares the PostgreSQL page budget. Without a
    # shared-budget pool it is skipped instead of sending unaccounted requests.
    proxy_pool_scheduler.probe = egress_probe or _skip_egress_probe
    proxy_pool_scheduler.probe_available = egress_probe is not None
    proxy_pool_scheduler.hot_capacity = batch_size
    writeback_recorded: set[tuple[str, int]] = set()
    writeback_tasks: set[asyncio.Task[Any]] = set()
    writeback_semaphore = asyncio.Semaphore(8)

    def schedule_proxy_failure_writeback(
        route: str,
        scope_override: str,
        lifecycle: int,
        error: BaseException,
        *,
        hard_disconnect: bool = True,
    ) -> None:
        scope = scope_override or route_scopes.get(route, "")
        target = scope_targets.get(scope)
        if target is None:
            return
        dedup_key = (scope, int(lifecycle))
        if dedup_key in writeback_recorded:
            return
        writeback_recorded.add(dedup_key)
        kind, node_id = target
        safe_error = redact_proxy_error(error) or type(error).__name__

        async def _persist() -> None:
            async with writeback_semaphore:
                try:
                    if kind == "pool":
                        writer = getattr(repo, "record_proxy_pool_icp_failure", None)
                        if writer is not None:
                            await asyncio.wait_for(
                                writer(
                                    node_id,
                                    error=safe_error,
                                    hard_disconnect=hard_disconnect,
                                    failure_threshold=settings.icp_egress_failure_threshold,
                                ),
                                timeout=5.0,
                            )
                    elif kind == "manual":
                        writer = getattr(repo, "record_manual_proxy_probe", None)
                        if writer is not None:
                            await asyncio.wait_for(
                                writer(
                                    node_id,
                                    success=False,
                                    error=safe_error,
                                    disable_after_failures=settings.proxy_disable_after_failures,
                                ),
                                timeout=5.0,
                            )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - writeback must never break scan
                    log.warning("icp_proxy_writeback_failed=%s", json.dumps({
                        "run_id": str(run_id),
                        "scope": scope,
                        "kind": kind,
                        "error": redact_proxy_error(exc) or type(exc).__name__,
                    }, ensure_ascii=False))

        task = asyncio.create_task(_persist())
        writeback_tasks.add(task)
        task.add_done_callback(writeback_tasks.discard)
    pause_count = 0
    pause_until = 0.0
    pause_exhausted = False
    # Unique record keys persisted per company across every attempt. The final
    # subject state reports this instead of a stale single-attempt count.
    saved_rows: dict[str, set[tuple[str, ...]]] = {}
    expected_totals: dict[str, int | None] = {}
    auth_reasons = dict.fromkeys(("initial", "ttl", "uses", "route_change", "upstream_reject"), 0)
    observed_page_kinds: deque[str] = deque(maxlen=lane_controller.window_size)

    async def observe_page_kind(
        page_kind: str | None, pending: Callable[[], int], auth_reason: str | None = None,
    ) -> None:
        """Feed one page observation to the lane controller and apply it.

        The lane count changes at most once per ``adjust_interval_seconds``;
        the JSON log is the only observability surface (the run statistics
        table has no lane column and adding one needs a migration).
        """
        # Normal initial/use renewal is paid work, not evidence that fewer
        # exits would help. Treating it as avoidable cold pressure collapsed a
        # healthy pool to one lane and made the remaining sessions expire.
        if page_kind in {"cold", "warm"}:
            observed_page_kinds.append(page_kind)
        # Unknown/slow/initial/normal use renewal is not avoidable TTL expiry.
        # Only an explicit TTL reason can shrink a healthy pool.
        pressure_kind = "cold" if auth_reason == "ttl" else "warm"
        adjustment = lane_controller.observe(
            pressure_kind,
            pending=pending(),
            saturated=lane_gate.saturated_recently(
                lane_controller.adjust_interval_seconds
            ),
        )
        if adjustment is None:
            return
        await lane_gate.set_lanes(adjustment.current)
        proxy_pool_scheduler.hot_capacity = adjustment.current
        log.info("icp_lane_adjust=%s", json.dumps({
            "event": "icp_lane_adjust",
            "run_id": str(run_id),
            "from": adjustment.previous,
            "to": adjustment.current,
            "cold_ratio": adjustment.cold_ratio,
            "avoidable_ttl_expiry_ratio": adjustment.cold_ratio,
            "window": adjustment.window,
            "pending": adjustment.pending,
            "ceiling": lane_controller.ceiling,
        }, ensure_ascii=False))

    async def collect_company_once(
        name: str,
        client: httpx.AsyncClient,
        *,
        requeues: int = 0,
        pending: Callable[[], int] | None = None,
    ) -> CompanyFailure | CooldownDeferral | None:
        nonlocal pause_count, pause_until, pause_exhausted
        started = asyncio.get_running_loop().time()
        backlog = pending or (lambda: 0)
        scheduler_is_pool = isinstance(
            proxy_pool_scheduler, _ICP_PROXY_POOL_SCHEDULER_CLS
        )

        def cooling_hold(
            reason: str,
            *,
            error_origin: str = "local_shared_cooldown",
            upstream_429: bool = False,
        ) -> CompanyFailure | CooldownDeferral:
            """Hand the enterprise back instead of killing it on a throttle."""
            if requeues >= ICP_COOLDOWN_MAX_REQUEUES:
                return _failure(
                    name,
                    started,
                    0,
                    f"全局冷却重试 {ICP_COOLDOWN_MAX_REQUEUES} 次后仍失败：{reason}",
                    retryable=False,
                    error_origin=error_origin,
                    upstream_429=upstream_429,
                )
            return CooldownDeferral(name=name, error=reason, requeues=requeues + 1)

        if pause_exhausted:
            return cooling_hold(
                f"上游 HTTP 429：共享冷却恢复已达到 {ICP_RATE_LIMIT_MAX_PAUSES} 次上限",
                error_origin="upstream_429",
                upstream_429=True,
            )
        if _icp_cooldowns.get(asyncio.get_running_loop(), 0.0) > started:
            # The lane already waited out the cooldown it saw in worker(), but
            # another lane armed a new one while this enterprise was being
            # marked running. That is not this enterprise's fault.
            return cooling_hold(
                "本地共享冷却等待中（非上游 429，重新入队等待冷却结束）",
                error_origin="local_shared_cooldown",
                upstream_429=False,
            )
        budget_started: float | None = None
        active_elapsed = 0.0
        attempted_pages = 0
        expected_total: int | None = None
        aggregate_rows: dict[tuple[str, ...], dict[str, Any]] = {}
        last_incomplete_reason = ""
        saved_complete = False
        rate_limited = False
        session_invalidated = False
        local_cooldown_waits = 0
        local_cooldown_switches = 0
        dead_proxy_switches = 0
        request_route_index: int | None = None
        request_generation: int | None = None

        def remaining_active() -> float:
            return max(0.0, ICP_COMPANY_TIMEOUT_SECONDS - active_elapsed)

        def mark_company_failed_route(route_idx: int | None) -> None:
            if (
                scheduler_is_pool
                and route_idx is not None
                and 0 <= route_idx < len(proxy_pool_scheduler.budget_indices)
            ):
                company_avoid_egresses.setdefault(name, set()).add(
                    proxy_pool_scheduler.budget_indices[route_idx]
                )

        async def save_complete_result() -> None:
            nonlocal saved_complete
            complete_rows = list(aggregate_rows.values())
            saved_rows[name] = set(aggregate_rows)
            expected_totals[name] = expected_total
            with _icp_phase(run_id, "persist_complete", company=name):
                await _save_icp_page(repo, run_id, name, complete_rows, set())
                await _store_icp_cache(repo, name, complete_rows, expected_total)
                await _record_company(repo, run_id, name, 'complete', record_count=len(complete_rows),
                                      reported_total=expected_total, page_requests=attempted_pages)
            saved_complete = True

        try:
            for pagination_pass in range(ICP_PAGINATION_RECOVERY_PASSES + 1):
                # Pages inside one pass keep one proxy session. The
                # MIIT endpoint occasionally overlaps valid pages even in a
                # stable session, so bounded passes are unioned by record key
                # until the authoritative total is reached.
                session_key = uuid4().hex
                page = 1
                total_pages = 1
                pass_pages: int | None = None
                pass_total: int | None = None
                inconsistent = False
                page_proxy_retries = 0
                company_route_index: int | None = None
                while page <= total_pages:
                    fetch_options: dict[str, Any] = {
                        "timeout_seconds": ICP_PAGE_TIMEOUT_SECONDS,
                        "session_key": session_key,
                    }
                    request_generation = None
                    request_route_proxy = route_proxy
                    request_route_index = None
                    proxy_request_claimed = False
                    session_invalidated = False
                    try:
                        preferred = company_route_index
                        avoid_budgets = (
                            company_avoid_egresses.get(name) if scheduler_is_pool else None
                        )
                        try:
                            async with asyncio.timeout(ICP_ROUTE_WAIT_TIMEOUT_SECONDS):
                                with _icp_phase(run_id, "route_wait", company=name, page=page):
                                    if scheduler_is_pool:
                                        request_route_proxy, request_route_index, request_generation = (
                                            await proxy_pool_scheduler.acquire(
                                                preferred,
                                                avoid_budgets=avoid_budgets,
                                                avoid_wait_seconds=min(
                                                    1.0, ICP_ROUTE_WAIT_TIMEOUT_SECONDS
                                                ),
                                            )
                                        )
                                    else:
                                        request_route_proxy, request_route_index, request_generation = (
                                            await proxy_pool_scheduler.acquire(preferred)
                                        )
                        except TimeoutError:
                            return _failure(
                                name,
                                started,
                                attempted_pages,
                                f"等待可用{route_label}路由超时（超过 {ICP_ROUTE_WAIT_TIMEOUT_SECONDS:g} 秒）",
                                error_origin="route_wait_timeout",
                            )
                        company_route_index = request_route_index
                        proxy_request_claimed = True
                        loop = asyncio.get_running_loop()
                        remaining_cooldown = _icp_cooldowns.get(loop, 0.0) - loop.time()
                        if remaining_cooldown > 0:
                            if request_route_index is not None:
                                if scheduler_is_pool:
                                    await proxy_pool_scheduler.release(
                                        request_route_index, unused=True
                                    )
                                else:
                                    await proxy_pool_scheduler.release(request_route_index)
                                proxy_request_claimed = False
                            company_route_index = None
                            if (
                                attempted_pages == 0
                                and not aggregate_rows
                                and requeues < ICP_COOLDOWN_MAX_REQUEUES
                            ):
                                return cooling_hold(
                                    "本地共享冷却等待中（非上游 429，重新入队等待冷却结束）",
                                    error_origin="local_shared_cooldown",
                                )
                            if local_cooldown_waits < max(3, ICP_COOLDOWN_MAX_REQUEUES):
                                local_cooldown_waits += 1
                                with _icp_phase(
                                    run_id, "cooldown_wait", company=name, page=page
                                ):
                                    await asyncio.sleep(remaining_cooldown)
                                continue
                            return _failure(
                                name,
                                started,
                                attempted_pages,
                                f"本地共享冷却等待超过上限（非上游 429，最近约 {remaining_cooldown:g} 秒）",
                                error_origin="local_shared_cooldown",
                            )
                        remaining = (
                            remaining_active()
                            if budget_started is not None
                            else ICP_COMPANY_TIMEOUT_SECONDS
                        )
                        if remaining <= 0:
                            return _failure(
                                name,
                                started,
                                attempted_pages,
                                f"单企业{route_label}查询总预算达到 {ICP_COMPANY_TIMEOUT_SECONDS:g} 秒",
                                error_origin="active_budget_timeout",
                            )
                        if budget_started is None and not page_proxy_retries:
                            page_timeout = ICP_PAGE_TIMEOUT_SECONDS
                        elif budget_started is None:
                            page_timeout = ICP_WARM_PAGE_TIMEOUT_SECONDS
                        else:
                            page_timeout = min(ICP_WARM_PAGE_TIMEOUT_SECONDS, remaining)
                        fetch_options["timeout_seconds"] = page_timeout
                        if request_route_proxy:
                            fetch_options["route_proxy"] = request_route_proxy
                            if request_generation is not None:
                                # Reuse authentication and TCP connections on the
                                # same fixed proxy lane. The lane slot keeps
                                # sessions on one egress apart so YMICP cannot
                                # coalesce two companies into one payload.
                                fetch_options["session_key"] = _proxy_session_key(
                                    request_route_proxy,
                                    request_generation,
                                    proxy_pool_scheduler.lane_slots[request_route_index],
                                )
                        attempted_pages += 1
                        budget_capped = remaining <= (page_timeout + 0.5)
                        op_timeout = max(
                            0.001, remaining if budget_capped else (page_timeout + 0.5)
                        )
                        req_started = _loop_time()
                        try:
                            async with asyncio.timeout(op_timeout):
                                with _icp_phase(
                                    run_id,
                                    "adapter_request",
                                    company=name,
                                    page=page,
                                    proxy_scheme=request_route_proxy.partition("://")[0],
                                    route_index=request_route_index,
                                    generation=request_generation,
                                ):
                                    chunk = await _fetch_page(
                                        client, name, page, **fetch_options
                                    )
                        except TimeoutError as exc:
                            if budget_capped:
                                raise
                            raise _tag_page_kind(
                                IcpPageTimeout(
                                    f"请求硬超时（不超过 {page_timeout:g} 秒）"
                                ),
                                req_started,
                            ) from exc
                        finally:
                            active_elapsed += max(0.0, _loop_time() - req_started)
                        await proxy_pool_scheduler.mark_success(request_route_index)
                        if budget_started is None:
                            budget_started = _loop_time()
                        diagnostics = chunk.get("diagnostics")
                        if (
                            scheduler_is_pool
                            and request_route_index is not None
                            and isinstance(diagnostics, dict)
                            and (
                                diagnostics.get("auth_renewed")
                                or diagnostics.get("page_kind") == "cold"
                            )
                        ):
                            guard = _first_query_guard_seconds()
                            if guard > 0:
                                await proxy_pool_scheduler.apply_egress_guard(
                                    request_route_index, guard
                                )
                        reason = (
                            diagnostics.get("auth_reason")
                            if isinstance(diagnostics, dict)
                            else None
                        )
                        if reason in auth_reasons:
                            auth_reasons[reason] += 1
                        await observe_page_kind(
                            diagnostics.get("page_kind")
                            if isinstance(diagnostics, dict) else None,
                            backlog,
                            auth_reason=reason,
                        )
                    except IcpPageError as exc:
                        if isinstance(exc, IcpEgressUnavailable):
                            raise
                        if isinstance(exc, IcpEntryCooling):
                            # The adapter rejected this page locally: no
                            # upstream page ran, so it is not cold/warm
                            # evidence for the lane controller.
                            attempted_pages = max(0, attempted_pages - 1)
                            if request_route_index is not None:
                                await proxy_pool_scheduler.defer(
                                    request_route_index, exc.delay
                                )
                            company_route_index = None
                            continue
                        if getattr(exc, "page_observed", False):
                            # The page really ran (and paid the handshake
                            # when cold), so it is lane-count evidence even
                            # though the request failed.
                            await observe_page_kind(exc.page_kind, backlog)
                        if isinstance(exc, IcpRateLimited):
                            if exc.upstream:
                                rate_limited = True
                                if request_route_index is not None:
                                    # Keep one-off throttles eligible after the
                                    # full global wait; isolate repeat offenders.
                                    await proxy_pool_scheduler.upstream_rate_limited(
                                        request_route_index, exc.delay
                                    )
                                mark_company_failed_route(request_route_index)
                                active_non_dead = (
                                    [
                                        b for b in proxy_pool_scheduler._budgets()
                                        if b not in proxy_pool_scheduler.retired
                                        and proxy_pool_scheduler.health[b].state != "dead"
                                    ]
                                    if scheduler_is_pool
                                    else []
                                )
                                cooling_wait = (
                                    proxy_pool_scheduler.next_cooling_wait()
                                    if scheduler_is_pool
                                    else 0.0
                                )
                                if scheduler_is_pool and len(active_non_dead) > 1:
                                    if cooling_wait <= 0 and proxy_pool_scheduler.live_egress_count() > 0:
                                        company_route_index = None
                                        if (
                                            page_proxy_retries < ICP_PROXY_ERROR_RETRIES
                                            and any(
                                                proxy_pool_scheduler._ready(i, _loop_time())
                                                for i in range(len(proxy_pool_scheduler.routes))
                                            )
                                        ):
                                            page_proxy_retries += 1
                                            continue
                                        return _failure(
                                            name,
                                            started,
                                            attempted_pages,
                                            str(exc),
                                            retryable=True,
                                            error_origin=exc.error_origin,
                                            upstream_429=True,
                                        )
                                    pause_delay = (
                                        min(exc.delay, cooling_wait)
                                        if cooling_wait > 0
                                        else exc.delay
                                    )
                                else:
                                    pause_delay = exc.delay
                                loop = asyncio.get_running_loop()
                                if loop.time() >= pause_until:
                                    pause_count += 1
                                pause_until = max(pause_until, loop.time() + pause_delay)
                                pause_exhausted = pause_count > ICP_RATE_LIMIT_MAX_PAUSES
                                _icp_cooldowns[loop] = max(
                                    _icp_cooldowns.get(loop, 0.0), loop.time() + pause_delay
                                )
                                log.warning("icp_task_pause=%s", json.dumps({
                                    "run_id": str(run_id),
                                    "company": name,
                                    "pause_count": pause_count,
                                    "retry_after": pause_delay,
                                    "resume": not pause_exhausted,
                                    "error_origin": exc.error_origin,
                                    "upstream": True,
                                }, ensure_ascii=False))
                                return _failure(
                                    name,
                                    started,
                                    attempted_pages,
                                    str(exc),
                                    retryable=not pause_exhausted,
                                    error_origin=exc.error_origin,
                                    upstream_429=True,
                                )
                            # Local / per-egress shared budget notification: never
                            # pause the whole pool globally, never count toward
                            # pause_exhausted, and never mask as upstream HTTP 429.
                            if request_route_index is not None:
                                await proxy_pool_scheduler.defer(
                                    request_route_index, exc.delay
                                )
                            mark_company_failed_route(request_route_index)
                            company_route_index = None
                            if (
                                scheduler_is_pool
                                and local_cooldown_switches < 2
                                and any(
                                    proxy_pool_scheduler._ready(i, _loop_time())
                                    for i in range(len(proxy_pool_scheduler.routes))
                                )
                            ):
                                local_cooldown_switches += 1
                                continue
                            return _failure(
                                name,
                                started,
                                attempted_pages,
                                str(exc),
                                retryable=True,
                                error_origin=exc.error_origin,
                                upstream_429=False,
                            )
                        detail = str(exc)
                        waf_hit = isinstance(exc, IcpWafBlocked) or "创宇盾" in detail
                        timeout_hit = isinstance(exc, IcpPageTimeout) or "超时" in detail
                        # Only a connection-level failure is proof that this
                        # exit is gone. A shared 429, a WAF block, an HTTP
                        # 403 / 5xx answer, a page timeout or a malformed
                        # payload means "reachable but no data": reroute and
                        # downgrade the exit to suspect, never count it
                        # toward death. Counting a plain 429 quarantined 70
                        # exits in nine minutes and failed all 2546 queued
                        # companies without a single page request.
                        deadly = egress_failure_is_connect_level(exc)
                        mark_company_failed_route(request_route_index)
                        # Drop this company's page-session binding at once:
                        # rotate the generation (a new YMICP session key)
                        # and stop preferring the lane. Waiting for the
                        # 180s _page_sessions TTL would keep retrying a
                        # dead exit for up to three minutes.
                        count_page_failure = (
                            not isinstance(exc, IcpRateLimited)
                            and "429" not in detail
                        )
                        if request_route_index is not None and request_generation is not None:
                            failed_scope = ""
                            failed_lifecycle = 0
                            if scheduler_is_pool and 0 <= request_route_index < len(proxy_pool_scheduler.budget_indices):
                                failed_budget = proxy_pool_scheduler.budget_indices[request_route_index]
                                failed_scope = proxy_pool_scheduler.egress_scopes[failed_budget]
                                failed_lifecycle = proxy_pool_scheduler.egress_lifecycles[failed_budget]
                            rotate_kwargs: dict[str, Any] = {
                                "cooldown_seconds": (
                                    getattr(exc, "delay", settings.icp_batch_pause_seconds)
                                    if waf_hit else 0.0
                                ),
                                "failed": True,
                                "deadly": deadly,
                                "counts_toward_dead": deadly,
                                "count_page_failure": count_page_failure,
                            }
                            if scheduler_is_pool and deadly:
                                rotate_kwargs["evict"] = True
                            await proxy_pool_scheduler.rotate(
                                request_route_index, request_generation,
                                **rotate_kwargs,
                            )
                            session_invalidated = True
                            if deadly and request_route_proxy:
                                schedule_proxy_failure_writeback(
                                    request_route_proxy,
                                    failed_scope,
                                    failed_lifecycle,
                                    exc,
                                    hard_disconnect=True,
                                )
                        company_route_index = None
                        if (
                            deadly
                            and scheduler_is_pool
                            and proxy_pool_scheduler.live_egress_count() > 0
                        ):
                            max_dead_switches = min(
                                max(1, len(proxy_pool_scheduler.egresses)), 5
                            )
                            if dead_proxy_switches < max_dead_switches:
                                dead_proxy_switches += 1
                                continue
                        retry_limit = (
                            ICP_PROXY_WAF_RETRIES
                            if waf_hit
                            else ICP_PROXY_TIMEOUT_RETRIES
                            if timeout_hit
                            else ICP_PROXY_ERROR_RETRIES
                        )
                        if (
                            proxy_pool_scheduler is not None
                            and request_generation is not None
                            and page_proxy_retries < retry_limit
                        ):
                            page_proxy_retries += 1
                            continue
                        if expected_total is not None and len(aggregate_rows) == expected_total:
                            await save_complete_result()
                            return None
                        detail = str(exc) or "ICP 页面请求失败"
                        origin = getattr(exc, "error_origin", "page_error")
                        if waf_hit:
                            origin = "waf_blocked"
                        elif origin == "page_error" and deadly:
                            origin = "proxy_error"
                        elif timeout_hit and origin == "page_error":
                            origin = "page_timeout"
                        if page_proxy_retries:
                            action = "已重建隧道" if waf_hit else "已切换代理"
                            detail = f"{detail}（{action} {page_proxy_retries} 次）"
                        return _failure(
                            name, started, attempted_pages, detail, error_origin=origin
                        )
                    finally:
                        if proxy_request_claimed:
                            if request_route_index is not None:
                                await proxy_pool_scheduler.release(request_route_index)

                    page_proxy_retries = 0
                    reported_pages = max(1, int(chunk["pages"] or 1))
                    reported_total = chunk.get("total")
                    if reported_total is not None:
                        reported_total = int(reported_total)
                        if expected_total is None:
                            expected_total = reported_total
                        elif reported_total != expected_total:
                            inconsistent = True
                            last_incomplete_reason = (
                                f"不同分页返回的总数不一致（{expected_total} / {reported_total}）"
                            )
                            break
                        if pass_total is None:
                            pass_total = reported_total
                        elif reported_total != pass_total:
                            inconsistent = True
                            last_incomplete_reason = (
                                f"同一次分页返回的总数不一致（{pass_total} / {reported_total}）"
                            )
                            break

                    if pass_pages is None:
                        pass_pages = reported_pages
                        total_pages = reported_pages
                    elif reported_pages != pass_pages:
                        inconsistent = True
                        last_incomplete_reason = (
                            f"同一次分页返回的页数不一致（{pass_pages} / {reported_pages}）"
                        )
                        break

                    page_rows = chunk["rows"]
                    for row in page_rows:
                        if not isinstance(row, dict):
                            continue
                        key = _icp_row_key(row, name)
                        if key is None:
                            continue
                        aggregate_rows.setdefault(key, row)

                    if expected_total is not None:
                        if len(aggregate_rows) == expected_total:
                            await save_complete_result()
                            return None
                        if len(aggregate_rows) > expected_total:
                            return _failure(
                                name,
                                started,
                                attempted_pages,
                                f"上游报告 {expected_total} 条，但分页合并得到 "
                                f"{len(aggregate_rows)} 条，结果不一致",
                                error_origin="page_error",
                            )

                    if page >= total_pages:
                        break
                    page += 1

                if not inconsistent and expected_total is None:
                    return _failure(
                        name,
                        started,
                        attempted_pages,
                        "上游未返回 total，无法确认结果完整",
                        error_origin="page_error",
                    )

                if not last_incomplete_reason:
                    last_incomplete_reason = (
                        f"上游报告 {expected_total} 条，分页合并后仅获取 "
                        f"{len(aggregate_rows)} 条"
                    )
                recovery_passes = ICP_PAGINATION_RECOVERY_PASSES
                if expected_total and not aggregate_rows:
                    recovery_passes = min(
                        recovery_passes,
                        ICP_EMPTY_RESULT_RECOVERY_PASSES,
                    )
                if pagination_pass >= recovery_passes:
                    break
                mark_company_failed_route(company_route_index)
                if company_route_index is not None and request_generation is not None:
                    await proxy_pool_scheduler.rotate(company_route_index, request_generation)

            if expected_total is not None:
                detail = (
                    f"上游报告 {expected_total} 条，分页合并后仅获取 "
                    f"{len(aggregate_rows)} 条，结果不完整"
                )
            else:
                detail = last_incomplete_reason or "分页结果不完整"
            return _failure(name, started, attempted_pages, detail, error_origin="page_error")
        except TimeoutError:
            return _failure(
                name,
                started,
                attempted_pages,
                f"单企业{route_label}查询总预算达到 {ICP_COMPANY_TIMEOUT_SECONDS:g} 秒",
                error_origin="active_budget_timeout",
            )
        except Exception as exc:  # noqa: BLE001 - isolate one enterprise
            return _failure(
                name, started, attempted_pages, str(exc) or "ICP 查询失败",
                retryable=not isinstance(exc, IcpEgressUnavailable),
                error_origin="proxy_error" if isinstance(exc, IcpEgressUnavailable) else "page_error",
            )
        finally:
            if (
                not saved_complete
                and not rate_limited
                and not session_invalidated
                and request_route_index is not None
                and request_generation is not None
            ):
                # Remember which egress lost this company so a retry round
                # prefers a proven entry instead of the same bad exit. An
                # incomplete payload is a ranking signal, not proof of death.
                mark_company_failed_route(request_route_index)
                await proxy_pool_scheduler.rotate(
                    request_route_index, request_generation, failed=True, deadly=False,
                    count_page_failure=False,
                )
            if aggregate_rows and not saved_complete:
                # Partial rows remain visible, but never enter the complete
                # company cache. Database uniqueness makes retries idempotent.
                saved_rows.setdefault(name, set()).update(aggregate_rows)
                expected_totals[name] = expected_total
                await _save_icp_page(repo, run_id, name, list(aggregate_rows.values()), set())
                await _record_company(repo, run_id, name, 'incomplete', record_count=len(aggregate_rows),
                                      reported_total=expected_total)

    try:
        async with httpx.AsyncClient(
            base_url=settings.miit_api_url,
            timeout=ICP_PAGE_TIMEOUT_SECONDS,
            follow_redirects=True,
            trust_env=False,
        ) as client:
            # Each fixed proxy lane reuses its authenticated YMICP session;
            # independent request windows let the remaining nodes continue.
            last_failures: dict[str, CompanyFailure] = {}
            attempt_counts: dict[str, int] = {}
            cooldown_requeues: dict[str, int] = {}
            # Names put back in a queue by the global cooldown. Their next take
            # is still the same round, so it must not count as a retry round.
            requeued_takes: set[str] = set()
            attempted_pages: dict[str, int] = {}
            elapsed_seconds: dict[str, float] = {}
            retry_rounds: dict[str, int] = {}
            live_names: list[str] = []
            seen_names: set[str] = set()
            warmup_task: asyncio.Task | None = None
            activation_changed = asyncio.Event()
            activation_has_work: Callable[[], bool] = lambda: True
            pending_names: set[str] = set()
            queued_at: dict[str, float] = {}
            company_avoid_egresses: dict[str, set[int]] = {}
            slot_event = asyncio.Event()
            in_flight_companies = 0
            request_runtime_refresh: Callable[[], None] = lambda: None

            queue: asyncio.Queue[str | None] = asyncio.Queue()

            async def ensure_egress_probe() -> None:
                # Probing belongs to each activation, never a whole-pool barrier.
                ensure_warmup()

            async def run_warmup() -> None:
                nonlocal request_runtime_refresh, activation_has_work
                tested: set[str] = set(recent_probe_routes)
                activation_running: set[str] = set()
                probe_passed_routes: set[str] = set()
                healthy_activated_routes: set[str] = set(recent_probe_routes)
                probe_failed_routes: dict[str, BaseException | None] = {}
                deferred_fallback_routes: dict[str, tuple[str, int]] = {}
                # Keyed by (route, budget scope): a normal refresh/remove/readd
                # of the same identity must not erase an explicit stop or reset
                # the finite transient attempt budget.
                activation_attempts: dict[tuple[str, str], int] = {}
                activation_next_at: dict[tuple[str, str], float] = {}
                # Explicit permission/validation stops are route-level: a
                # remove/re-add or a scope snapshot must not turn 401/403/407
                # into another probe. Transient exhaustion is identity-level.
                activation_blocked: dict[str, str] = {}
                activation_exhausted: dict[tuple[str, str], float] = {}
                tasks: set[asyncio.Task] = set()
                warm_slots = asyncio.Semaphore(max(1, ICP_WARMUP_CONCURRENCY))
                refresh_wake = asyncio.Event()
                request_runtime_refresh = refresh_wake.set
                refresh_failures = 0
                last_refresh_at = _loop_time()
                last_refresh_request_at = 0.0

                def activation_key(route: str) -> tuple[str, str]:
                    # Empty scope is still a valid key for legacy/manual test
                    # rows without an id; the route/lifecycle token remains the
                    # authority for identity changes.
                    return (route, proxy_pool_scheduler.route_scope(route))

                def expire_activation_exhausted(now: float) -> int:
                    expired = [
                        key for key, until in activation_exhausted.items()
                        if now >= until
                    ]
                    for key in expired:
                        activation_exhausted.pop(key, None)
                        activation_attempts.pop(key, None)
                        activation_next_at.pop(key, None)
                        route = key[0]
                        if route not in tested and route not in activation_blocked:
                            proxy_pool_scheduler.revive_expired_activation(route)
                    return len(expired)

                def is_activation_exhausted(key: tuple[str, str], now: float) -> bool:
                    until = activation_exhausted.get(key)
                    if until is None:
                        return False
                    if now < until:
                        return True
                    activation_exhausted.pop(key, None)
                    activation_attempts.pop(key, None)
                    route = key[0]
                    if route not in tested and route not in activation_blocked:
                        proxy_pool_scheduler.revive_expired_activation(route)
                    return False

                def activation_due(route: str, now: float) -> bool:
                    key = activation_key(route)
                    if key is None or route in activation_blocked:
                        return False
                    if is_activation_exhausted(key, now):
                        return False
                    if not proxy_pool_scheduler.is_live_route(route):
                        return False
                    return (
                        route not in tested
                        and route not in activation_running
                        and activation_next_at.get(key, 0.0) <= now
                    )

                def activation_terminal(route: str) -> bool:
                    key = activation_key(route)
                    return (
                        route in tested
                        or route in activation_blocked
                        or is_activation_exhausted(key, _loop_time())
                        or not proxy_pool_scheduler.is_live_route(route)
                    )

                def _has_pending_activation() -> bool:
                    if tasks or activation_running:
                        return True
                    now = _loop_time()
                    return any(
                        not activation_terminal(route)
                        or (
                            route not in tested
                            and route not in activation_blocked
                            and activation_next_at.get(activation_key(route), 0.0) > now
                        )
                        for route in route_proxies
                    )

                activation_has_work = _has_pending_activation

                def note_activation_failure(
                    route: str,
                    token: tuple[str, int],
                    failure: BaseException | None,
                ) -> bool:
                    """Record a failure for the captured identity; return retry?"""
                    key = (route, token[0])
                    if _is_local_rate_limit_failure(failure):
                        delay = _activation_retry_delay(failure, 1)
                        activation_next_at[key] = _loop_time() + delay
                        log.info("icp_activation_rate_limit_wait=%s", json.dumps({
                            "run_id": str(run_id),
                            "route": redact_proxy_url(route),
                            "scope": token[0],
                            "retry_in_seconds": delay,
                            "reason": redact_proxy_error(failure) if failure else None,
                        }, ensure_ascii=False))
                        return True
                    if not _activation_failure_is_retryable(failure):
                        reason = redact_proxy_error(failure) if failure else "probe failed"
                        activation_blocked[route] = reason
                        activation_next_at.pop(key, None)
                        log.warning("icp_activation_blocked=%s", json.dumps({
                            "run_id": str(run_id),
                            "route": redact_proxy_url(route),
                            "scope": token[0],
                            "reason": reason,
                        }, ensure_ascii=False))
                        return False
                    attempts = activation_attempts.get(key, 0) + 1
                    activation_attempts[key] = attempts
                    if attempts >= ICP_EGRESS_ACTIVATION_MAX_ATTEMPTS:
                        reason = (
                            f"transient attempts exhausted: {redact_proxy_error(failure) if failure else 'probe failed'}"
                        )
                        activation_exhausted[key] = _loop_time() + ICP_EGRESS_ACTIVATION_EXHAUSTED_TTL_SECONDS
                        activation_next_at.pop(key, None)
                        log.warning("icp_activation_dropped=%s", json.dumps({
                            "run_id": str(run_id),
                            "route": redact_proxy_url(route),
                            "scope": token[0],
                            "attempts": attempts,
                            "ttl_seconds": ICP_EGRESS_ACTIVATION_EXHAUSTED_TTL_SECONDS,
                            "reason": reason,
                        }, ensure_ascii=False))
                        return False
                    delay = _activation_retry_delay(failure, attempts)
                    activation_next_at[key] = _loop_time() + delay
                    log.warning("icp_activation_retry=%s", json.dumps({
                        "run_id": str(run_id),
                        "route": redact_proxy_url(route),
                        "scope": token[0],
                        "attempt": attempts,
                        "retry_in_seconds": delay,
                        "reason": redact_proxy_error(failure) if failure else None,
                    }, ensure_ascii=False))
                    return True

                async def refresh_runtime_routes() -> None:
                    nonlocal last_refresh_at
                    repo_dict = getattr(repo, "__dict__", {})
                    if (
                        "get_runtime_config" in repo_dict
                        and "get_proxy_runtime_config" not in repo_dict
                    ):
                        return
                    getter = getattr(repo, "get_proxy_runtime_config", None)
                    if getter is None:
                        return
                    now = _loop_time()
                    if now - last_refresh_at < ICP_RUNTIME_ROUTE_REFRESH_SECONDS:
                        return
                    last_refresh_at = now
                    fresh = await getter()
                    if not isinstance(fresh, dict):
                        raise ValueError("runtime proxy config is not a mapping")
                    try:
                        fresh_proxies = require_proxy_urls(fresh)
                    except ProxyPoolError:
                        # A successful empty/disabled snapshot is a real
                        # revocation, unlike a DB read failure (which raises
                        # before this point and keeps the current routes).
                        fresh_proxies = []
                    fresh_verified = _icp_verified_routes(fresh)
                    fresh_probe = _build_egress_probe(repo, fresh)
                    if fresh_probe is None:
                        fresh_proxies = [
                            route for route in fresh_proxies if route in fresh_verified
                        ]
                    scopes, cooldowns, latencies = _icp_budget_maps(fresh)
                    lane_count = max(1, int(settings.icp_proxy_concurrency_per_node))
                    expanded = [
                        route for route in fresh_proxies for _ in range(lane_count)
                    ]
                    report = await proxy_pool_scheduler.reconcile_routes(
                        expanded,
                        route_latencies={
                            route: latencies.get(scopes.get(route, ""), 999999)
                            for route in fresh_proxies
                        },
                        route_cooldowns={
                            route: cooldowns.get(scopes.get(route, ""), 0.0)
                            for route in fresh_proxies
                        },
                        route_scopes=scopes,
                        wait_for_activation=ICP_WARMUP_ENABLED or fresh_probe is not None,
                    )
                    route_proxies[:] = fresh_proxies
                    verified_routes.clear()
                    verified_routes.update(fresh_verified)
                    route_scopes.clear()
                    route_scopes.update(scopes)
                    scope_targets.clear()
                    scope_targets.update(_proxy_scope_targets(fresh))
                    cooldown_by_scope.clear()
                    cooldown_by_scope.update(cooldowns)
                    latency_by_scope.clear()
                    latency_by_scope.update(latencies)
                    proxy_pool_scheduler.probe = fresh_probe or _skip_egress_probe
                    proxy_pool_scheduler.probe_available = fresh_probe is not None
                    fresh_recent = recent_icp_probed_routes(
                        fresh,
                        float(getattr(settings, "icp_recent_probe_skip_seconds", 900) or 0),
                    )
                    active = set(fresh_proxies)
                    tested.intersection_update(active)
                    healthy_activated_routes.intersection_update(active)
                    for route in report["added"]:
                        strict_warmup_routes.add(route)
                        tested.discard(route)
                    for route in report["removed"]:
                        strict_warmup_routes.add(route)
                        tested.discard(route)
                    for route in report["scope_changed"]:
                        strict_warmup_routes.add(route)
                        tested.discard(route)
                    for route in (*report["added"], *report["scope_changed"]):
                        if route in fresh_recent and proxy_pool_scheduler.is_live_route(route):
                            tok = proxy_pool_scheduler.route_token(route)
                            if tok is not None and await proxy_pool_scheduler.activate_route(route, tok):
                                tested.add(route)
                                healthy_activated_routes.add(route)
                                strict_warmup_routes.discard(route)
                    # activation_attempts/next_at/blocked are keyed by
                    # (route, scope). They intentionally survive ordinary
                    # refresh, removal and same-scope re-add; a changed scope
                    # gets a new key and may be probed as a new identity.
                    # Exhausted entries expire after their finite TTL so
                    # transiently failing routes can re-enter probing.
                    expired_exhausted = expire_activation_exhausted(now)
                    if expired_exhausted:
                        log.info("icp_activation_exhausted_expired=%s", json.dumps({
                            "run_id": str(run_id),
                            "count": expired_exhausted,
                        }, ensure_ascii=False))
                    desired = min(
                        ICP_CONCURRENCY,
                        max(1, len(fresh_proxies) * lane_count),
                    )
                    if desired > worker_target[0]:
                        worker_target[0] = desired
                        lane_controller.set_ceiling(desired)
                        await lane_gate.set_capacity(desired)
                        await lane_gate.set_lanes(lane_controller.lanes)
                        if phase_spawn is not None:
                            phase_spawn(desired)
                    proxy_pool_scheduler.hot_capacity = lane_gate.lanes
                    activation_changed.set()
                    slot_event.set()
                    log.info("icp_runtime_routes=%s", json.dumps({
                        "run_id": str(run_id),
                        "added": len(report["added"]),
                        "removed": len(report["removed"]),
                        "scope_changed": len(report["scope_changed"]),
                        "active": len(fresh_proxies),
                        "target_workers": worker_target[0],
                    }, ensure_ascii=False))

                async def refresh_loop() -> None:
                    nonlocal refresh_failures
                    while True:
                        delay = ICP_RUNTIME_ROUTE_REFRESH_SECONDS * (
                            2 ** min(refresh_failures, 3)
                        )
                        delay = min(
                            ICP_RUNTIME_ROUTE_REFRESH_SECONDS * 8,
                            max(ICP_RUNTIME_ROUTE_REFRESH_SECONDS, delay),
                        )
                        try:
                            await asyncio.wait_for(refresh_wake.wait(), timeout=delay)
                        except TimeoutError:
                            pass
                        refresh_wake.clear()
                        if not pending_names:
                            continue
                        try:
                            await refresh_runtime_routes()
                            refresh_failures = 0
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:  # noqa: BLE001 - keep safe old routes
                            refresh_failures += 1
                            log.warning("icp_runtime_routes_failed=%s", json.dumps({
                                "run_id": str(run_id),
                                "failures": refresh_failures,
                                "error": redact_proxy_error(exc) or type(exc).__name__,
                            }, ensure_ascii=False))

                async def activate(route: str, *, preactivate: bool = True) -> None:
                    try:
                        token = proxy_pool_scheduler.route_token(route)
                        if token is None or not proxy_pool_scheduler.token_is_current(route, token):
                            return
                        if proxy_pool_scheduler.probe_available:
                            passed, failure = await proxy_pool_scheduler.probe_route(
                                route, run_id=run_id
                            )
                            current = proxy_pool_scheduler.token_is_current(route, token)
                            if not passed:
                                # A failure belongs to the identity captured
                                # before the probe. If the route was removed or
                                # its scope changed meanwhile, retain the
                                # terminal/transient state for the old key; a
                                # new identity gets its own key and probe.
                                if not current:
                                    note_activation_failure(route, token, failure)
                                    return
                                known = route in verified_routes
                                if not known:
                                    note_activation_failure(route, token, failure)
                                    return
                                if _is_local_rate_limit_failure(failure):
                                    note_activation_failure(route, token, failure)
                                    return
                                probe_failed_routes[route] = failure
                                if _activation_failure_is_retryable(failure):
                                    deferred_fallback_routes[route] = token
                                if len(route_proxies) > 1 or not _activation_failure_is_retryable(failure):
                                    note_activation_failure(route, token, failure)
                                    return
                                # Single-route fallback: keep the verified exit
                                # selectable when it is the only route in the pool.
                            elif not current:
                                # The old probe may not admit the new identity.
                                return
                            else:
                                probe_passed_routes.add(route)
                                probe_failed_routes.pop(route, None)
                                deferred_fallback_routes.pop(route, None)
                                if ICP_WARMUP_ENABLED and settings.icp_proxy_request_gap_seconds > 0:
                                    await asyncio.sleep(min(0.5, float(settings.icp_proxy_request_gap_seconds)))
                        if (
                            not proxy_pool_scheduler.token_is_current(route, token)
                            or not proxy_pool_scheduler.is_live_route(route)
                        ):
                            return
                        ready_activated = False
                        if ICP_WARMUP_ENABLED:
                            # New/readded/scope-changed entries only become
                            # selectable through warmup completion. Initial
                            # entries keep the pre-existing pipelined behavior.
                            async with warm_slots:
                                if not pending_names:
                                    return
                                indices = [
                                    i for i, value in enumerate(proxy_pool_scheduler.routes)
                                    if value == route
                                ]

                                async def ready(index, indices=indices, token=token):
                                    nonlocal ready_activated
                                    if index < len(indices):
                                        guard = _first_query_guard_seconds() if _WARMUP_LANE_WARMED.get() else 0.0
                                        if await proxy_pool_scheduler.activate_route(
                                            route,
                                            token,
                                            guard_seconds=guard,
                                        ):
                                            ready_activated = True
                                            healthy_activated_routes.add(route)
                                            slot_event.set()

                                skip_route = lambda value: not proxy_pool_scheduler.is_live_route(value)
                                # Activate lanes only after warmup's explicit
                                # per-lane callback or full completion so live
                                # queries never collide with /internal/warmup on
                                # the same PostgreSQL egress lease.
                                ctx_token = _WARMUP_ACTIVATE_ON_FAILURE.set(False)
                                try:
                                    warmup_summary = await _warmup_ready_proxies(
                                        client,
                                        [proxy_pool_scheduler.routes[i] for i in indices],
                                        run_id=run_id,
                                        on_lane_ready=ready,
                                        skip_route=skip_route,
                                    )
                                finally:
                                    _WARMUP_ACTIVATE_ON_FAILURE.reset(ctx_token)
                                if (
                                    isinstance(warmup_summary, dict)
                                    and (warmup_summary.get("warmed", 0) + warmup_summary.get("reused", 0)) == 0
                                    and warmup_summary.get("failed", 0) > 0
                                ):
                                    failure = warmup_summary.get("failure_error")
                                    if failure is None:
                                        kind = str(warmup_summary.get("failure_kind") or "")
                                        msg = str(
                                            warmup_summary.get("failure_message")
                                            or warmup_summary.get("message")
                                            or ""
                                        )
                                        try:
                                            retry_after = float(warmup_summary.get("retry_after") or 0.0)
                                        except (TypeError, ValueError):
                                            retry_after = 0.0
                                        if kind == "proxy_cooling":
                                            failure = IcpProxyCooling(
                                                retry_after if retry_after > 0 else ICP_EGRESS_ACTIVATION_RETRY_SECONDS
                                            )
                                        elif kind == "rate_limited" or _is_local_rate_limit_failure(None, msg):
                                            failure = IcpSharedRateLimited(
                                                retry_after if retry_after > 0 else 8.0,
                                                upstream=bool(warmup_summary.get("upstream_rate_limited", False)),
                                            )
                                        elif kind == "proxy_connect_error" or warmup_summary.get("proxy_connect_error"):
                                            failure = ProxyConnectionError(msg or "代理连接失败")
                                        else:
                                            failure = ProxyPoolError("ICP 入口预热失败")
                                    probe_passed_routes.discard(route)
                                    healthy_activated_routes.discard(route)
                                    if _is_local_rate_limit_failure(failure):
                                        note_activation_failure(route, token, failure)
                                        return
                                    if isinstance(failure, ProxyConnectionError) and len(route_proxies) > 1:
                                        schedule_proxy_failure_writeback(
                                            route,
                                            token[0],
                                            token[1],
                                            failure,
                                            hard_disconnect=True,
                                        )
                                        await proxy_pool_scheduler.evict_route(route, token)
                                        activation_changed.set()
                                        return
                                    probe_failed_routes[route] = failure
                                    deferred_fallback_routes[route] = token
                                    if len(route_proxies) > 1:
                                        note_activation_failure(route, token, failure)
                                        return
                        if (
                            not proxy_pool_scheduler.token_is_current(route, token)
                            or not proxy_pool_scheduler.is_live_route(route)
                        ):
                            return
                        if not ready_activated:
                            if not await proxy_pool_scheduler.activate_route(route, token):
                                return
                        healthy_activated_routes.add(route)
                        deferred_fallback_routes.pop(route, None)
                        slot_event.set()
                        tested.add(route)
                        key = (route, token[0])
                        activation_next_at.pop(key, None)
                        activation_attempts.pop(key, None)
                        activation_exhausted.pop(key, None)
                        activation_blocked.pop(route, None)
                    finally:
                        activation_running.discard(route)
                        activation_changed.set()

                async def activate_reserve() -> None:
                    # A failed hot entry must not pin its retry just because
                    # the spare entry has not yet been needed by this run.
                    now = _loop_time()
                    for route in route_proxies:
                        if activation_due(route, now):
                            activation_running.add(route)
                            tasks.add(asyncio.create_task(activate(route, preactivate=False)))
                            break
                    activation_changed.set()

                proxy_pool_scheduler.activate_reserve = activate_reserve
                proxy_pool_scheduler.on_idle = activation_changed.set
                refresh_task = asyncio.create_task(refresh_loop())
                try:
                    while True:
                        activation_changed.clear()
                        demand = min(worker_target[0], len(pending_names))
                        # Reuse the hot set; activate reserves only when backlog
                        # grows beyond it. Never allocate N tasks for N proxies.
                        needed = max(
                            0,
                            demand
                            - proxy_pool_scheduler.live_active_lanes
                            - len(tasks),
                        )
                        now = _loop_time()
                        for route in route_proxies:
                            if needed <= 0 or len(tasks) >= ICP_PROBE_CONCURRENCY:
                                break
                            if not activation_due(route, now):
                                continue
                            activation_running.add(route)
                            preactivate = (
                                route in initial_route_set
                                and route not in strict_warmup_routes
                            )
                            tasks.add(asyncio.create_task(
                                activate(route, preactivate=preactivate)
                            ))
                            needed -= 1
                        if not tasks:
                            if (
                                needed > 0
                                and now - last_refresh_request_at
                                >= ICP_RUNTIME_ROUTE_REFRESH_SECONDS
                            ):
                                last_refresh_request_at = now
                                refresh_wake.set()
                            live_healthy = any(
                                proxy_pool_scheduler.is_live_route(r)
                                for r in healthy_activated_routes
                            )
                            live_probe_passed = any(
                                proxy_pool_scheduler.is_live_route(r)
                                for r in probe_passed_routes
                            )
                            if (
                                demand
                                and not proxy_pool_scheduler.live_active_lanes
                                and proxy_pool_scheduler.active == 0
                                and not live_healthy
                                and not live_probe_passed
                                and deferred_fallback_routes
                                and all(
                                    r in probe_failed_routes or activation_terminal(r)
                                    for r in route_proxies
                                    if proxy_pool_scheduler.is_live_route(r)
                                )
                            ):
                                activated_any = False
                                for fb_route, fb_token in list(deferred_fallback_routes.items()):
                                    if (
                                        proxy_pool_scheduler.token_is_current(fb_route, fb_token)
                                        and proxy_pool_scheduler.is_live_route(fb_route)
                                        and await proxy_pool_scheduler.activate_route(fb_route, fb_token)
                                    ):
                                        tested.add(fb_route)
                                        activation_next_at.pop((fb_route, fb_token[0]), None)
                                        activation_exhausted.pop((fb_route, fb_token[0]), None)
                                        activated_any = True
                                    deferred_fallback_routes.pop(fb_route, None)
                                if activated_any:
                                    slot_event.set()
                                    continue
                            if (
                                demand
                                and not proxy_pool_scheduler.active_lanes
                                and proxy_pool_scheduler.active == 0
                                and all(activation_terminal(route) for route in route_proxies)
                            ):
                                terminal_count = sum(
                                    1 for route in route_proxies
                                    if activation_terminal(route)
                                )
                                raise IcpEgressUnavailable(f"ICP 已重新探测 {terminal_count} 个出口，均不可用；未发送查询")
                            if not _has_pending_activation():
                                slot_event.set()
                            next_retry = min(
                                (
                                    at - now
                                    for (route, scope), at in activation_next_at.items()
                                    if activation_key(route) == (route, scope)
                                    and route not in tested
                                    and route not in activation_running
                                    and at > now
                                ),
                                default=None,
                            )
                            if next_retry is not None:
                                wake = asyncio.create_task(activation_changed.wait())
                                timer = asyncio.create_task(asyncio.sleep(max(0.0, next_retry)))
                                try:
                                    await asyncio.wait(
                                        {wake, timer},
                                        return_when=asyncio.FIRST_COMPLETED,
                                    )
                                finally:
                                    wake.cancel()
                                    timer.cancel()
                                    await asyncio.gather(wake, timer, return_exceptions=True)
                                continue
                            await activation_changed.wait()
                            continue
                        wake = asyncio.create_task(activation_changed.wait())
                        try:
                            done, _ = await asyncio.wait({*tasks, wake}, return_when=asyncio.FIRST_COMPLETED)
                            for task in done - {wake}:
                                tasks.remove(task)
                                task.result()
                        finally:
                            wake.cancel()
                            await asyncio.gather(wake, return_exceptions=True)
                finally:
                    activation_has_work = lambda: False
                    proxy_pool_scheduler.activate_reserve = None
                    proxy_pool_scheduler.on_idle = None
                    slot_event.set()
                    refresh_task.cancel()
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(refresh_task, *tasks, return_exceptions=True)

            def ensure_warmup() -> None:
                nonlocal warmup_task
                if warmup_task is None:
                    warmup_task = asyncio.create_task(run_warmup())

            def make_worker(
                target: asyncio.Queue[str | None], *, allow_inline_retry: bool,
                retry_round: bool = False,
            ) -> Callable[[], Awaitable[None]]:
                async def worker() -> None:
                    nonlocal in_flight_companies, pause_count
                    scheduler_is_pool = isinstance(
                        proxy_pool_scheduler, _ICP_PROXY_POOL_SCHEDULER_CLS
                    )
                    while True:
                        name = await target.get()
                        if name is None:
                            # A cooldown requeue lands behind the sentinel. If
                            # work is still queued, hand the sentinel to the
                            # tail and keep draining instead of exiting and
                            # stranding that name in an unjoined queue.
                            target.task_done()
                            if not target.empty():
                                await target.put(None)
                                continue
                            return
                        try:
                            log.info("icp_queue_take=%s", json.dumps({
                                "run_id": str(run_id), "company": name,
                                "at": time.time(),
                                "queue_seconds": round(_loop_time() - queued_at.pop(name, _loop_time()), 6),
                                "pending": target.qsize(), "retry_round": retry_round,
                            }, ensure_ascii=False))
                            # A cooldown requeue is still the same round, so it
                            # must not inflate the retry-round counter.
                            requeued_take = name in requeued_takes
                            requeued_takes.discard(name)
                            if retry_round and not requeued_take:
                                retry_rounds[name] = retry_rounds.get(name, 0) + 1
                            # Pause outside the company timeout; pending names remain queued.
                            while not pause_exhausted:
                                loop = asyncio.get_running_loop()
                                remaining = _icp_cooldowns.get(loop, 0.0) - loop.time()
                                if remaining <= 0:
                                    break
                                with _icp_phase(run_id, "cooldown_wait", company=name):
                                    await asyncio.sleep(remaining)
                            def _should_slot_wait() -> bool:
                                if not (
                                    scheduler_is_pool
                                    and proxy_pool_scheduler.wait_for_activation
                                    and len(proxy_pool_scheduler.routes) > 0
                                    and proxy_pool_scheduler.active_lanes < len(proxy_pool_scheduler.routes)
                                ):
                                    return False
                                if warmup_task is not None and warmup_task.done():
                                    return False
                                if (
                                    proxy_pool_scheduler.rate_limit_isolated
                                    or proxy_pool_scheduler.page_failure_isolated
                                ):
                                    return False
                                if proxy_pool_scheduler.active_lanes > 0 and not activation_has_work():
                                    return False
                                return (
                                    proxy_pool_scheduler.live_active_lanes == 0
                                    or in_flight_companies >= proxy_pool_scheduler.live_active_lanes
                                )

                            while _should_slot_wait():
                                slot_event.clear()
                                if not _should_slot_wait():
                                    break
                                with _icp_phase(run_id, "slot_wait", company=name):
                                    await slot_event.wait()
                            if (
                                warmup_task is not None
                                and warmup_task.done()
                                and not warmup_task.cancelled()
                                and warmup_task.exception() is not None
                            ):
                                warmup_task.result()
                            in_flight_companies += 1
                            try:
                                # One permit == one live ICP lane. The worker count is
                                # the ceiling, so an adjustment never creates or
                                # destroys tasks; parked workers are the backlog.
                                with _icp_phase(run_id, "lane_wait", company=name):
                                    await lane_gate.acquire()
                                try:
                                    with _icp_phase(run_id, "company_attempt", company=name,
                                                    retry_round=retry_round,
                                                    attempt=attempt_counts.get(name, 0) + 1):
                                        await _record_company(repo, run_id, name, 'running', attempts=1)
                                        outcome = await collect_company_once(
                                            name, client, requeues=cooldown_requeues.get(name, 0),
                                            pending=lambda: target.qsize() + lane_gate.waiting,
                                        )
                                finally:
                                    await lane_gate.release()
                            finally:
                                in_flight_companies = max(0, in_flight_companies - 1)
                                slot_event.set()
                            if isinstance(outcome, CooldownDeferral):
                                # The run-wide cooldown is a throttle, not this
                                # enterprise's fault: put it back in the same
                                # queue and keep it pending, without spending an
                                # attempt. Bounded by ICP_COOLDOWN_MAX_REQUEUES so
                                # a broken cooldown cannot loop forever.
                                cooldown_requeues[name] = outcome.requeues
                                requeued_takes.add(name)
                                log.warning("icp_cooldown_requeue=%s", json.dumps({
                                    "run_id": str(run_id), "name": name,
                                    "requeues": outcome.requeues,
                                    "retry_round": retry_round,
                                }, ensure_ascii=False))
                                await _record_company(
                                    repo, run_id, name, 'pending',
                                    reason=redact_proxy_error(ValueError(outcome.error)),
                                )
                                queued_at[name] = _loop_time()
                                await target.put(name)
                                continue
                            attempt_counts[name] = attempt_counts.get(name, 0) + 1
                            if outcome is None:
                                last_failures.pop(name, None)
                                company_avoid_egresses.pop(name, None)
                                pending_names.discard(name)
                                activation_changed.set()
                                if not pause_exhausted and _loop_time() >= pause_until:
                                    pause_count = 0
                                continue
                            attempted_pages[name] = attempted_pages.get(name, 0) + outcome.attempted_pages
                            elapsed_seconds[name] = elapsed_seconds.get(name, 0.0) + outcome.elapsed_seconds
                            last_failures[name] = outcome
                            # Overwrite the previous attempt's counters: the
                            # subject list must never show a stale record count
                            # or total after a later attempt.
                            await _record_company(repo, run_id, name,
                                                  'incomplete' if outcome.attempted_pages else 'pending',
                                                  record_count=len(saved_rows.get(name, ())),
                                                  reported_total=expected_totals.get(name),
                                                  page_requests=outcome.attempted_pages,
                                                  reason=redact_proxy_error(ValueError(outcome.error)))
                            if (
                                allow_inline_retry
                                and outcome.retryable
                                and not pause_exhausted
                                and attempt_counts[name] < ICP_COMPANY_MAX_ATTEMPTS
                            ):
                                delay = ICP_COMPANY_RETRY_BACKOFF_SECONDS * attempt_counts[name]
                                if delay:
                                    with _icp_phase(run_id, "retry_backoff", company=name):
                                        await asyncio.sleep(delay)
                                queued_at[name] = _loop_time()
                                await target.put(name)
                        finally:
                            target.task_done()

                return worker

            async def run_phase(
                producer: Awaitable[None],
                target_queue: asyncio.Queue[str | None],
                *,
                initial_workers: int,
                allow_inline_retry: bool,
                retry_round: bool = False,
            ) -> None:
                """Run one producer/worker phase with a growable worker set.

                Every dynamically spawned worker stays in ``workers`` and is
                added to the next wait set.  Worker exceptions are surfaced with
                ``task.result()``; a producer that finishes while workers are
                still running waits for them instead of hiding them in a
                ``gather(return_exceptions=True)``.
                """
                nonlocal phase_spawn
                workers: set[asyncio.Task] = set()
                worker_changed = asyncio.Event()

                def spawn_to(desired: int) -> None:
                    desired = max(1, min(ICP_CONCURRENCY, int(desired)))
                    live = sum(1 for task in workers if not task.done())
                    for _ in range(max(0, desired - live)):
                        workers.add(asyncio.create_task(
                            make_worker(
                                target_queue,
                                allow_inline_retry=allow_inline_retry,
                                retry_round=retry_round,
                            )()
                        ))
                    if workers:
                        worker_changed.set()

                phase_spawn = spawn_to
                spawn_to(initial_workers)
                driver = asyncio.create_task(producer)
                changed: asyncio.Task | None = None
                try:
                    while True:
                        changed = asyncio.create_task(worker_changed.wait())
                        pending = {driver, *workers, changed}
                        done, _ = await asyncio.wait(
                            pending, return_when=asyncio.FIRST_COMPLETED
                        )
                        changed.cancel()
                        await asyncio.gather(changed, return_exceptions=True)
                        changed = None
                        worker_changed.clear()
                        for task in done:
                            if task is not changed:
                                task.result()
                        for task in list(workers):
                            if task.done():
                                if task not in done:
                                    # A worker spawned while asyncio.wait was
                                    # watching the previous set may already have
                                    # failed. Surface it before dropping it.
                                    task.result()
                                workers.discard(task)
                        if driver in done:
                            # No more dynamic workers may be spawned after the
                            # producer is sealed. Surface an exception already
                            # recorded by a worker; cancel the idle workers that
                            # are parked on an empty queue (only one sentinel is
                            # produced per phase).
                            phase_spawn = None
                            for task in list(workers):
                                if task.done():
                                    task.result()
                                else:
                                    task.cancel()
                            await asyncio.gather(*workers, return_exceptions=True)
                            return
                finally:
                    phase_spawn = None
                    cleanup = [driver, *workers]
                    if changed is not None:
                        cleanup.append(changed)
                    for task in cleanup:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*cleanup, return_exceptions=True)

            async def ingest() -> None:
                sentinel = False
                while not sentinel:
                    with _icp_phase(run_id, "input_wait", pending=len(pending_names)):
                        item = await incoming.get()
                    batch: list[str] = []
                    while True:
                        if item is None:
                            sentinel = True
                            break
                        cleaned = _clean(item)
                        if cleaned and cleaned not in seen_names:
                            seen_names.add(cleaned)
                            batch.append(cleaned)
                        try:
                            item = incoming.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                    if not batch:
                        continue
                    register = getattr(repo, 'register_icp_companies', None)
                    if register is not None:
                        with _icp_phase(run_id, "register", companies=len(batch)):
                            await register(run_id, batch)
                    with _icp_phase(run_id, "cache_restore", companies=len(batch)):
                        cache_hits, misses = ([], batch) if force_live else await _restore_icp_cache(repo, run_id, batch)
                    log.info("icp_input_batch=%s", json.dumps({
                        "run_id": str(run_id), "companies": len(batch),
                        "at": time.time(),
                        "cache_hits": len(cache_hits), "live": len(misses),
                        "pending": len(pending_names), "force_live": force_live,
                    }))
                    await _record_icp_cache_stats(repo, run_id, len(cache_hits), len(misses))
                    for name in misses:
                        live_names.append(name)
                        pending_names.add(name)
                        attempt_counts.setdefault(name, 0)
                        attempted_pages.setdefault(name, 0)
                        elapsed_seconds.setdefault(name, 0.0)
                        queued_at[name] = _loop_time()
                        await queue.put(name)
                    if misses:
                        await ensure_egress_probe()
                        activation_changed.set()
                join = asyncio.create_task(queue.join())
                try:
                    watched = {join, warmup_task} if warmup_task else {join}
                    done, _ = await asyncio.wait(watched, return_when=asyncio.FIRST_COMPLETED)
                    if warmup_task in done:
                        warmup_task.result()
                    await join
                finally:
                    join.cancel()
                    await asyncio.gather(join, return_exceptions=True)

            try:
                await run_phase(
                    ingest(),
                    queue,
                    initial_workers=max(1, worker_target[0]),
                    allow_inline_retry=True,
                )

                convergence_started = _loop_time()
                convergence_rounds = 0
                consecutive_zero_progress = 0
                breaker_reason = ""
                max_convergence_rounds = max(1, ICP_CONVERGENCE_MAX_ROUNDS)

                if ICP_COMPANY_RETRY_ROUNDS > 0:
                    while True:
                        if pause_exhausted:
                            breaker_reason = f"上游 HTTP 429 连续恢复达到 {ICP_RATE_LIMIT_MAX_PAUSES} 次上限"
                            break
                        retry_names = [
                            name for name in live_names
                            if (failure := last_failures.get(name)) is not None and failure.retryable
                        ]
                        if not retry_names:
                            break
                        if convergence_rounds >= max_convergence_rounds:
                            breaker_reason = f"自适应尾部收敛达到 {max_convergence_rounds} 轮安全上限"
                            break
                        elapsed_conv = _loop_time() - convergence_started
                        if ICP_CONVERGENCE_MAX_SECONDS > 0 and elapsed_conv >= ICP_CONVERGENCE_MAX_SECONDS:
                            breaker_reason = (
                                f"自适应尾部收敛总时长达到 {ICP_CONVERGENCE_MAX_SECONDS:g} 秒安全上限"
                            )
                            break
                        zero_limit = max(1, ICP_CONVERGENCE_ZERO_PROGRESS_ROUNDS)
                        if consecutive_zero_progress >= zero_limit:
                            breaker_reason = (
                                f"连续 {consecutive_zero_progress} 轮尾部收敛零进展，触发熔断停止"
                            )
                            break
                        if isinstance(proxy_pool_scheduler, _ICP_PROXY_POOL_SCHEDULER_CLS):
                            active_egresses = [
                                budget
                                for budget in proxy_pool_scheduler._budgets()
                                if budget not in proxy_pool_scheduler.retired
                            ]
                            if active_egresses and all(
                                budget in proxy_pool_scheduler.rate_limit_isolated
                                for budget in active_egresses
                            ):
                                breaker_reason = "所有可用 ICP 入口因重复真实 HTTP 429 在本轮被隔离"
                                break
                        try:
                            if warmup_task is not None and warmup_task.done():
                                warmup_task.result()

                            if consecutive_zero_progress > 0:
                                request_runtime_refresh()

                            loop = asyncio.get_running_loop()
                            global_wait = max(0.0, _icp_cooldowns.get(loop, 0.0) - loop.time())
                            sched_wait = (
                                proxy_pool_scheduler.next_cooling_wait()
                                if isinstance(
                                    proxy_pool_scheduler, _ICP_PROXY_POOL_SCHEDULER_CLS
                                )
                                else 0.0
                            )
                            cooling_wait = max(global_wait, sched_wait)
                            if consecutive_zero_progress > 0:
                                backoff_base = min(
                                    20.0,
                                    ICP_COMPANY_RETRY_BACKOFF_SECONDS
                                    * 4.0
                                    * consecutive_zero_progress,
                                )
                                wait_seconds = max(backoff_base, min(cooling_wait, 20.0))
                            else:
                                wait_seconds = min(cooling_wait, 20.0)
                            if wait_seconds > 0:
                                with _icp_phase(
                                    run_id,
                                    "cooldown_wait",
                                    company=f"_convergence_round_{convergence_rounds + 1}",
                                ):
                                    await asyncio.sleep(wait_seconds)

                            convergence_rounds += 1
                            log.info("icp_company_retry_round=%s", json.dumps({
                                "run_id": str(run_id),
                                "round": convergence_rounds,
                                "companies": len(retry_names),
                                "zero_progress_streak": consecutive_zero_progress,
                                "active_lanes": proxy_pool_scheduler.active_lanes,
                                "adaptive_lanes": lane_gate.lanes,
                            }, ensure_ascii=False))
                            round_queue: asyncio.Queue[str | None] = asyncio.Queue()
                            for name in retry_names:
                                cooldown_requeues[name] = 0
                                queued_at[name] = _loop_time()
                                await round_queue.put(name)
                            await round_queue.put(None)

                            async def round_driver(q: asyncio.Queue[str | None] = round_queue) -> None:
                                join = asyncio.create_task(q.join())
                                try:
                                    watched = (
                                        {join, warmup_task}
                                        if warmup_task is not None and not warmup_task.done()
                                        else {join}
                                    )
                                    done, _ = await asyncio.wait(
                                        watched, return_when=asyncio.FIRST_COMPLETED
                                    )
                                    if warmup_task in done:
                                        warmup_task.result()
                                    await join
                                finally:
                                    join.cancel()
                                    await asyncio.gather(join, return_exceptions=True)

                            await run_phase(
                                round_driver(),
                                round_queue,
                                initial_workers=max(
                                    1, min(worker_target[0], len(retry_names))
                                ),
                                allow_inline_retry=False,
                                retry_round=True,
                            )
                        except IcpEgressUnavailable as exc:
                            breaker_reason = redact_proxy_error(exc) or str(exc)
                            break
                        progressed = sum(
                            1 for name in retry_names if name not in last_failures
                        )
                        if progressed > 0:
                            consecutive_zero_progress = 0
                        else:
                            consecutive_zero_progress += 1
            except BaseException:
                raise
            finally:
                if warmup_task is not None:
                    # The producer is sealed and every queue/retry phase is
                    # over: no refresh or activation task may outlive this.
                    warmup_task.cancel()
                    warmup_error = (await asyncio.gather(
                        warmup_task, return_exceptions=True))[0]
                    if isinstance(warmup_error, BaseException) and not isinstance(
                        warmup_error, asyncio.CancelledError
                    ):
                        log.warning("icp_warmup_crashed=%s", json.dumps({
                            "run_id": str(run_id),
                            "error": redact_proxy_error(warmup_error) or type(warmup_error).__name__,
                        }, ensure_ascii=False))
                if writeback_tasks:
                    pending_wb = list(writeback_tasks)
                    try:
                        await asyncio.wait_for(
                            asyncio.gather(*pending_wb, return_exceptions=True),
                            timeout=5.0,
                        )
                    except TimeoutError:
                        for wb_task in pending_wb:
                            if not wb_task.done():
                                wb_task.cancel()
                        await asyncio.gather(*pending_wb, return_exceptions=True)
                    except asyncio.CancelledError:
                        for wb_task in pending_wb:
                            if not wb_task.done():
                                wb_task.cancel()
                        await asyncio.gather(*pending_wb, return_exceptions=True)
                        raise

            log.info("icp_lane_summary=%s", json.dumps({
                "run_id": str(run_id),
                "ceiling": lane_controller.ceiling,
                "lanes": lane_gate.lanes,
                "adjustments": lane_controller.adjustments,
                "cold_ratio": round(sum(kind == "cold" for kind in observed_page_kinds) / len(observed_page_kinds), 4) if observed_page_kinds else 0,
                "avoidable_ttl_expiry_ratio": round(lane_controller.cold_ratio, 4),
                "window": len(lane_controller.samples),
                "auth_reasons": auth_reasons,
            }, ensure_ascii=False))

            failed: list[CompanyFailure] = []
            for name in live_names:
                last_failure = last_failures.get(name)
                if last_failure is None:
                    continue
                attempts = attempt_counts[name]
                retries = max(0, attempts - 1)
                detail = last_failure.error
                round_count = retry_rounds.get(name, 0)
                if round_count == 1:
                    detail = f"{detail}（二轮重试仍失败）"
                elif round_count > 1:
                    detail = f"{detail}（自适应收敛重试 {round_count} 轮仍失败）"
                elif retries:
                    detail = f"{detail}（企业级自动重试 {retries} 次后仍失败）"
                if cooldown_requeues.get(name):
                    detail = f"{detail}（因全局冷却重新入队 {cooldown_requeues[name]} 次）"
                failure = CompanyFailure(
                    name=name,
                    attempted_pages=attempted_pages[name],
                    error=detail,
                    elapsed_seconds=elapsed_seconds[name],
                    company_attempts=attempts,
                    retryable=last_failure.retryable,
                    error_origin=last_failure.error_origin,
                    upstream_429=last_failure.upstream_429,
                )
                failed.append(failure)
                # Final subject state: never leave a previous attempt's status,
                # reason or count behind after the last retry round.
                await _record_company(
                    repo, run_id, name, 'incomplete',
                    record_count=len(saved_rows.get(name, ())),
                    reported_total=expected_totals.get(name),
                    reason=redact_proxy_error(ValueError(detail)),
                )
                log.warning("icp_company_failure=%s", json.dumps({
                    "run_id": str(run_id), "name": name, "attempts": attempts,
                    "retry_rounds": retry_rounds.get(name, 0),
                    "page_requests": attempted_pages[name],
                    "saved_rows": len(saved_rows.get(name, ())),
                    "error_origin": last_failure.error_origin,
                    "upstream_429": last_failure.upstream_429,
                    "error": redact_proxy_error(ValueError(detail)),
                }, ensure_ascii=False))
            log.info("icp_convergence_summary=%s", json.dumps({
                "run_id": str(run_id),
                "convergence_rounds": convergence_rounds,
                "zero_progress_streak": consecutive_zero_progress,
                "breaker_reason": breaker_reason or None,
                "completed": len(live_names) - len(failed),
                "failed": len(failed),
                "elapsed_seconds": round(_loop_time() - convergence_started, 3),
            }, ensure_ascii=False))
    except Exception as exc:  # noqa: BLE001 - ICP is best effort
        return [f"ICP备案查询失败：{redact_proxy_error(exc) or type(exc).__name__}"]

    if not failed:
        return []

    ok = len(live_names) - len(failed)
    details = "；".join(
        f"{item.name}：企业尝试 {item.company_attempts} 次，"
        f"请求页面 {item.attempted_pages} 次，"
        f"最终错误：{item.error}，实际耗时：{item.elapsed_seconds:.2f} 秒"
        for item in failed[:3]
    )
    if len(failed) > 3:
        details += f"；其余 {len(failed) - 3} 家失败详情见主体列表"
    suffix = f"；中断原因：{breaker_reason}" if breaker_reason else ""
    if ok:
        return [f"ICP备案：{ok} 家查询完成，{len(failed)} 家失败；{details}{suffix}"]
    return [f"ICP备案：{len(failed)} 家企业查询失败；{details}{suffix}"]


async def collect_icp(repo: Repository, run_id: UUID, names: list[str], *, force_live: bool = False) -> list[str]:
    """Collect ICP records with one process-wide route schedule per loop."""
    incoming: asyncio.Queue[str | None] = asyncio.Queue()
    for name in names:
        incoming.put_nowait(name)
    incoming.put_nowait(None)
    return await collect_icp_from_queue(repo, run_id, incoming, force_live=force_live)


async def collect_icp_from_queue(
    repo: Repository,
    run_id: UUID,
    incoming: asyncio.Queue[str | None],
    *, force_live: bool = False,
) -> list[str]:
    """Collect rolling tasks; YMICP applies authoritative shared PostgreSQL budgets."""
    await record_work(repo, run_id, "_icp_span", "companies", "running")
    try:
        return await _collect_icp_from_queue(repo, run_id, incoming, force_live=force_live)
    finally:
        await record_work(repo, run_id, "_icp_span", "companies", "succeeded")
