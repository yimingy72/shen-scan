from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import ssl
from contextlib import AbstractAsyncContextManager
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx
import certifi

try:
    import httpcore as _httpcore
except ImportError:  # pragma: no cover - optional runtime dependency
    _httpcore = None

try:
    from socksio import exceptions as _socksio_exceptions
except ImportError:  # pragma: no cover - optional runtime dependency
    _socksio_exceptions = None

try:
    import python_socks as _python_socks
except ImportError:  # pragma: no cover - optional runtime dependency
    _python_socks = None

from app.icp_budget import IcpSharedRateLimited, retry_after_seconds
from app.concurrency import shared_semaphore
from app.settings import settings as app_settings

ICP_PROBE_URL = "https://beian.miit.gov.cn/"
logger = logging.getLogger(__name__)

# Manual proxy health states. ``enabled`` is the user's intent (only explicit
# user actions change it); ``status`` is health and only probes change it.
PROXY_STATUS_CONFIGURED = "configured"
PROXY_STATUS_TESTING = "testing"
PROXY_STATUS_OK = "ok"
PROXY_STATUS_ERROR = "error"
PROXY_STATUS_DEAD = "dead"
# Once a proxy is quarantined it is excluded from routing until a probe
# succeeds; this shared cooldown is the soonest a re-test is accepted and is
# what the "all proxies are dead" error reports as the recovery time.
PROXY_DEAD_RECOVERY_SECONDS = 60.0
_HEALTH_RANK = {
    PROXY_STATUS_OK: 0,
    "ready": 0,  # legacy rows before migration 046
    PROXY_STATUS_CONFIGURED: 1,
    PROXY_STATUS_TESTING: 2,
    PROXY_STATUS_ERROR: 3,
}


class ProxyPoolError(RuntimeError):
    pass


def _unique_exc_types(*candidates: type[BaseException] | None) -> tuple[type[BaseException], ...]:
    seen: list[type[BaseException]] = []
    for exc_type in candidates:
        if exc_type is not None and exc_type not in seen:
            seen.append(exc_type)
    return tuple(seen)


# Raw SOCKS5/HTTP proxy protocol exceptions (e.g. socksio.exceptions.ProtocolError)
# are not subclasses of httpx.HTTPError or OSError and must be caught explicitly.
PROXY_PROTOCOL_ERRORS: tuple[type[BaseException], ...] = _unique_exc_types(
    httpx.ProxyError,
    getattr(_httpcore, "ProtocolError", None),
    getattr(_httpcore, "ProxyError", None),
    getattr(_socksio_exceptions, "ProtocolError", None),
    getattr(_socksio_exceptions, "SOCKSError", None),
    getattr(_python_socks, "ProxyError", None),
    getattr(_python_socks, "ProxyConnectionError", None),
    getattr(_python_socks, "ProxyTimeoutError", None),
)

RETRYABLE_TRANSPORT_ERRORS: tuple[type[BaseException], ...] = _unique_exc_types(
    httpx.HTTPError,
    *PROXY_PROTOCOL_ERRORS,
    getattr(_httpcore, "NetworkError", None),
    getattr(_httpcore, "TimeoutException", None),
    OSError,
    TimeoutError,
)


class ProxyConnectionError(ProxyPoolError):
    """The exit listener itself is unreachable (TCP refused / timed out)."""


# A failure only proves an exit dead when the exit could not be *reached*.
# Anything the upstream answered (429, 403, 5xx, WAF challenge, HTTP-layer
# timeout, malformed payload) means "connected, but no data for me right now":
# reroute this request, never quarantine the exit. Counting a plain 429 was
# what killed all 70 exits of a 2547-company run inside nine minutes.
_CONNECT_FAILURE_MARKERS = (
    "connecterror",
    "connecttimeout",
    "proxyerror",
    "connect call failed",
    "cannot connect",
    "connection refused",
    "connection reset",
    "connection aborted",
    "connection timeout",
    "network is unreachable",
    "proxy connection failed",
    "clientoserror",
    "proxyconnectionerror",
    "clientproxyconnectionerror",
    "clienthttpproxyerror",
    "serverdisconnectederror",
    "server disconnected",
    "proxytimeout",
    "proxy timeout",
    "handshake timeout",
    "socks timeout",
    "sockserror",
    "socksconnectionerror",
    "malformed reply",
    "proxy_connect_error",
    "代理出口连接失败",
    "代理连接失败",
    "代理隧道连接失败",
    "tcp 连接失败",
    "隧道建立失败",
    "隧道连接失败",
    "代理握手失败",
    "socks5 连接失败",
)


def is_connection_failure(error: BaseException | None) -> bool:
    """True only when the exit itself could not be reached.

    Every other failure class is a business answer from an exit that is still
    reachable, so callers may downgrade it to ``suspect`` but must not count it
    toward the dead threshold.
    """
    if isinstance(error, ProxyConnectionError):
        return True
    if error is None:
        return False
    detail = str(error).casefold()
    return any(marker in detail for marker in _CONNECT_FAILURE_MARKERS)


_METADATA_HOSTNAMES = {
    "localhost", "localhost.localdomain", "metadata", "metadata.google.internal",
    "instance-data", "instance-data.ec2.internal",
}


def _reject_unsafe_proxy_host(host: str) -> None:
    """Keep the manual proxy dial target out of the local/metadata network.

    The manual proxy list is writable from the API, and the server later dials
    the stored address. Allowing loopback or link-local targets would turn that
    entry into a generic SSRF primitive against the host and cloud metadata.
    Operators with a legitimate private-network proxy can opt in explicitly.
    """
    if app_settings.proxy_allow_private_endpoints:
        return
    name = str(host or "").strip().rstrip(".").casefold()
    if name in _METADATA_HOSTNAMES or name.endswith(".localhost"):
        raise ValueError("代理地址不能使用环回、链路本地或云元数据主机名；如确需内网代理，请设置 PROXY_ALLOW_PRIVATE_ENDPOINTS=true")
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return
    if not address.is_global:
        raise ValueError("代理地址不能使用环回、链路本地、内网或云元数据地址；如确需内网代理，请设置 PROXY_ALLOW_PRIVATE_ENDPOINTS=true")


def parse_proxy_url(value: str) -> dict[str, Any]:
    raw = str(value or "").strip()
    if any(character.isspace() for character in raw):
        raise ValueError("代理地址不能包含空白字符，请对用户名密码中的特殊字符进行 URL 编码")
    try:
        parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
        scheme = parsed.scheme.lower()
        if scheme == "socks":
            scheme = "socks5"
        if scheme not in {"http", "https", "socks4", "socks5", "socks5h"} or not parsed.hostname:
            raise ValueError("代理地址必须是 HTTP(S) 或 SOCKS4/5://[用户名:密码@]主机:端口")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("代理地址不能包含路径、查询参数或片段")
        port = parsed.port
        if not port:
            raise ValueError("代理地址必须包含有效端口")
        host = parsed.hostname
        if ":" not in host:
            host = host.encode("idna").decode("ascii")
        _reject_unsafe_proxy_host(host)
        return {
            "scheme": scheme,
            "host": host,
            "port": port,
            "username": unquote(parsed.username or ""),
            "password": unquote(parsed.password or ""),
        }
    except ValueError as exc:
        # urllib errors may contain the original credential-bearing URL.
        if str(exc).startswith("代理"):
            raise
        raise ValueError("代理地址或端口无效") from None


def manual_proxy_url(row: dict[str, Any]) -> str:
    host = str(row.get("host") or "").strip()
    port = int(row.get("port") or 0)
    if not host or not port:
        return ""
    if ":" in host:
        host = f"[{host}]"
    username = str(row.get("username") or "")
    password = str(row.get("password") or "")
    auth = f"{quote(username, safe='')}:{quote(password, safe='')}@" if username or password else ""
    return urlunsplit((str(row.get("scheme") or "http"), f"{auth}{host}:{port}", "", "", ""))


def parse_proxy_batch(content: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw = content.lstrip("\ufeff").strip()
    if raw.startswith(("[", "{")):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON 格式错误：第 {exc.lineno} 行，第 {exc.colno} 列") from None
        entries = data.get("proxies") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise ValueError("JSON 需为代理数组或包含 proxies 数组的对象")
        numbered = list(enumerate(entries, 1))
    else:
        numbered = [(n, line.strip()) for n, line in enumerate(raw.splitlines(), 1)
                    if line.strip() and not line.lstrip().startswith("#")]
    if not numbered:
        raise ValueError("没有可导入的代理地址")
    if len(numbered) > 1000:
        raise ValueError("每批最多导入 1000 个代理")
    values, errors = [], []
    for line, item in numbered:
        if isinstance(item, dict):
            item = next((item[key] for key in ("proxy_url", "socks4", "socks5", "http", "https", "addr")
                         if isinstance(item.get(key), str) and item[key].strip()), "")
        try:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("未找到代理地址")
            values.append(parse_proxy_url(item))
        except ValueError as exc:
            errors.append({"line": line, "detail": str(exc)})
    return values, errors


def _proxy_status(row: dict[str, Any]) -> str:
    return str(row.get("status") or PROXY_STATUS_CONFIGURED).strip().lower()


def _cooldown_seconds(row: dict[str, Any]) -> float:
    try:
        return max(0.0, float(row.get("cooldown_seconds") or 0.0))
    except (TypeError, ValueError):
        return 0.0


def routable_manual_proxy_rows(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Rows a query may use: user-enabled and not quarantined.

    ``status == "error"`` stays routable on purpose. A single timeout or
    connection reset is a blip, not a broken proxy; dropping it (or clearing
    ``enabled``) is what turned one transient 429 into an empty pool.
    """
    rows = [
        row for row in config.get("manual_proxies") or []
        if row.get("enabled") and _proxy_status(row) != PROXY_STATUS_DEAD
    ]
    # Healthy entries first, then untested, then entries with consecutive
    # failures (still routable, but at the tail). Stable for equal ranks.
    rows.sort(key=lambda row: (_HEALTH_RANK.get(_proxy_status(row), 2), row.get("latency_ms") or 999999))
    return rows


def manual_proxy_urls(config: dict[str, Any]) -> list[str]:
    return list(dict.fromkeys(
        url for row in routable_manual_proxy_rows(config)
        if (url := manual_proxy_url(row))
    ))


def proxy_region(row: dict[str, Any]) -> str:
    """Prefer a known canonical region, then the operator's legacy hint."""
    return next((row[key] for key in ("region", "region_hint")
                 if row.get(key) in {"cn", "overseas"}), "unknown")


def _row_capabilities(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize persisted capabilities JSONB/dict safely."""
    caps = row.get("capabilities")
    if isinstance(caps, str):
        try:
            caps = json.loads(caps)
        except ValueError:
            return {}
    return dict(caps) if isinstance(caps, dict) else {}


def _parse_probe_timestamp(value: Any) -> datetime | None:
    """Parse a DB/JSON timestamp into an aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
    return None


def recent_icp_probed_routes(
    config: dict[str, Any],
    skip_seconds: float,
    *,
    now: datetime | None = None,
) -> set[str]:
    """Return proxy_pool_nodes URLs verified icp_ok within ``skip_seconds``.

    Only ``active`` / ``degraded`` approved rows with ``capabilities.icp_ok``
    explicitly true and a ``last_probe_at`` age <= ``skip_seconds`` qualify.
    Routes shadowed by an unverified enabled manual entry stay unskipped.
    """
    window = float(skip_seconds or 0.0)
    if window <= 0:
        return set()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    unverified_manual = {
        url
        for row in (config.get("manual_proxies") or [])
        if row.get("enabled")
        and _proxy_status(row) != PROXY_STATUS_DEAD
        and _proxy_status(row) not in {PROXY_STATUS_OK, "ready"}
        and (url := manual_proxy_url(row))
    }
    routes: set[str] = set()
    for row in config.get("proxy_pool_nodes") or []:
        url = str(row.get("url") or "").strip()
        if not url or url.startswith("socks4:") or url in unverified_manual:
            continue
        status = str(row.get("status") or "").strip().lower()
        if status not in {"active", "degraded"}:
            continue
        if row.get("disabled_at") or not row.get("approved", True):
            continue
        caps = _row_capabilities(row)
        if caps.get("icp_ok") is not True:
            continue
        probed_at = _parse_probe_timestamp(row.get("last_probe_at"))
        if probed_at is None:
            continue
        if (current - probed_at).total_seconds() <= window:
            routes.add(url)
    return routes


def managed_proxy_urls(config: dict[str, Any], capability: str = "icp_ok") -> list[str]:
    """Active or degraded routable nodes from the persisted proxy pool."""
    return list(dict.fromkeys(
        url for row in sorted(
            config.get("proxy_pool_nodes") or [],
            key=lambda r: (0 if r.get("status", "active") == "active" else 1, r.get("latency_ms") or 999999),
        )
        if row.get("status", "active") in {"active", "degraded"}
        if not row.get("disabled_at")
        if row.get("approved", True)
        if capability != "global_ok" or not _cooldown_seconds(row)
        if _row_capabilities(row).get(capability, row.get("source", "hunter") in {"hunter", "manual"})
        if capability == "global_ok" or not str(row.get("url") or "").startswith("socks4:")
        if (url := str(row.get("url") or "").strip())
    ))


def _dead_retry_seconds(rows: list[dict[str, Any]]) -> int:
    """Soonest moment a quarantined entry accepts a re-test, in seconds."""
    values = [_cooldown_seconds(row) for row in rows]
    positive = [value for value in values if value > 0]
    return int(round(min(positive))) if positive else 0


def proxy_pool_notice(config: dict[str, Any]) -> str:
    """Diagnose an unusable manual pool, with a recovery time when one exists.

    Cooling is reported here but never filters routing: a proxy that is in a
    shared cooldown still belongs to the pool, and the ICP scheduler waits it
    out instead of failing the run.
    """
    rows = list(config.get("manual_proxies") or [])
    if not rows:
        return ""
    enabled = [row for row in rows if row.get("enabled")]
    if not enabled:
        return "所有代理已手动停用，请在基础配置中启用后再查询"
    routable = [row for row in enabled if _proxy_status(row) != PROXY_STATUS_DEAD]
    if not routable:
        retry = _dead_retry_seconds(enabled)
        if retry > 0:
            return (
                f"所有代理连续失败已隔离（{len(enabled)} 个），"
                f"最近一次 {retry} 秒后可重试"
            )
        return (
            f"所有代理连续失败已隔离（{len(enabled)} 个），"
            "可立即在基础配置中重新检测"
        )
    cooling = [row for row in routable if _cooldown_seconds(row) > 0]
    if len(cooling) == len(routable):
        return f"所有代理正在冷却，{_dead_retry_seconds(cooling)} 秒后恢复"
    return ""


def requires_generic_probe(row: dict[str, Any]) -> bool:
    return (row.get("scheme") == "socks4"
            or row.get("source", "hunter") not in {"hunter", "manual"}
            or ("capabilities" in row and not row["capabilities"].get("icp_ok", False))
            or ("approved" in row and not row["approved"]))


def require_proxy_urls(config: dict[str, Any], capability: str = "icp_ok") -> list[str]:
    if capability == "tyc_ok":
        config = {**config, "manual_proxies": [row for row in config.get("manual_proxies") or []
                    if row.get("tyc_ok", False)]}
    if capability == "global_ok":
        config = {**config, "manual_proxies": [row for row in config.get("manual_proxies") or []
                    if _proxy_status(row) in {"ok", "ready"} and not _cooldown_seconds(row)]}
    urls = list(dict.fromkeys([*manual_proxy_urls(config), *managed_proxy_urls(config, capability)]))
    if capability != "global_ok":
        urls = [url for url in urls if not url.startswith("socks4:")]
    if not urls:
        if capability == "tyc_ok":
            raise ProxyPoolError("没有通过天眼查大陆地域验证的代理，请重新检测入口；ICP 官网可达不代表天眼查可用")
        raise ProxyPoolError(
            proxy_pool_notice(config)
            or "没有可用代理，请在基础配置中添加并检测 HTTP / SOCKS5 代理"
        )
    latency = {manual_proxy_url(row): row.get("latency_ms") or 999999 for row in config.get("manual_proxies", [])}
    latency.update({row.get("url"): row.get("latency_ms") or 999999 for row in config.get("proxy_pool_nodes", [])})
    return sorted(urls, key=lambda url: latency.get(url, 999999))


def redact_proxy_url(url: str) -> str:
    """Hide credentials while keeping the host/port visible in API responses."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "****"
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    auth = "****@" if parsed.username or parsed.password else ""
    if not host:
        return "****"
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{auth}{host}{port}"


def redact_proxy_error(exc: Exception) -> str:
    text = " ".join(str(exc).split())
    text = re.sub(r"(?i)((?:https?|socks[45]h?)://)[^\s/]*@", r"\1****@", text)
    text = re.sub(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>]*", r"\1?****", text)
    return text[:500] or type(exc).__name__


async def _tcp_reachable(host: str, port: int, timeout: float) -> None:
    """Prove the proxy listener accepts a TCP connection within ``timeout``.

    Raises :class:`ProxyConnectionError`, the only probe failure that may count
    toward an exit being dead: the listener did not accept a connection at all.
    """
    writer = None
    try:
        async with asyncio.timeout(timeout):
            _reader, writer = await asyncio.open_connection(host, port)
    except (OSError, TimeoutError) as exc:
        raise ProxyConnectionError("TCP 连接失败或超时") from exc
    finally:
        if writer is not None:
            writer.close()
            try:
                async with asyncio.timeout(1):
                    await writer.wait_closed()
            except (OSError, TimeoutError):
                pass


async def _fetch_homepage(proxy: str, http_timeout: float) -> httpx.Response:
    """One budgeted HTTP layer of the liveness probe."""
    label = redact_proxy_url(proxy)
    try:
        async with asyncio.timeout(http_timeout):
            async with httpx.AsyncClient(
                proxy=proxy,
                timeout=httpx.Timeout(http_timeout),
                trust_env=False,
                follow_redirects=False,
            ) as client:
                return await client.get(ICP_PROBE_URL)
    except httpx.TimeoutException as exc:
        # The exit accepted TCP but did not answer: a business-layer timeout,
        # not proof of death.
        raise ProxyPoolError(f"代理 {label} 访问工信部超时（{http_timeout:g} 秒）") from exc
    except TimeoutError as exc:
        raise ProxyPoolError(f"代理 {label} 访问工信部硬超时（{http_timeout:g} 秒）") from exc
    except (*PROXY_PROTOCOL_ERRORS, httpx.ConnectError) as exc:
        # TCP accepted, but the proxy handshake / tunnel never came up.
        raise ProxyConnectionError(
            f"代理 {label} 无法建立隧道：{redact_proxy_error(exc)}"
        ) from exc
    except (*RETRYABLE_TRANSPORT_ERRORS,) as exc:
        raise ProxyPoolError(
            f"代理 {label} 访问工信部失败：{redact_proxy_error(exc)}"
        ) from exc


async def _probe_egress_once(
    proxy: str,
    parsed: dict[str, Any],
    *,
    connect_timeout: float,
    http_timeout: float,
    http_guard: Callable[[], AbstractAsyncContextManager[None]] | None,
) -> None:
    label = redact_proxy_url(proxy)
    try:
        await _tcp_reachable(parsed["host"], int(parsed["port"]), connect_timeout)
    except ProxyPoolError as exc:
        raise ProxyConnectionError(f"代理 {label} {exc}") from None

    # The shared page budget must wrap the HTTP request itself, not the TCP
    # check, and every retry gets its own budget slot instead of bypassing it.
    if http_guard is None:
        response = await _fetch_homepage(proxy, http_timeout)
    else:
        async with http_guard():
            response = await _fetch_homepage(proxy, http_timeout)
    if response.status_code == 429:
        raise IcpSharedRateLimited(
            retry_after_seconds(response.headers.get("Retry-After", "8")), upstream=True
        )
    if response.status_code not in (200, 521):
        # An HTTP answer proves the exit is reachable: business failure only.
        raise ProxyPoolError(f"代理 {label} 访问工信部返回 HTTP {response.status_code}")


async def probe_egress(
    proxy: str,
    *,
    connect_timeout: float = 3.0,
    http_timeout: float = 8.0,
    attempts: int = 2,
    http_guard: Callable[[], AbstractAsyncContextManager[None]] | None = None,
) -> None:
    """Cheap lane probe before a proxy is handed a full ICP page session.

    A hung exit accepts TCP but never answers MIIT, so a connect-only check
    would still burn the 90s page timeout. Probe both layers: TCP first, then
    one homepage request. 200 and 521 are both healthy (521 is the JS-cookie
    challenge). 429 is reported as shared rate limiting instead of a dead
    exit so a rate-limited but working proxy is not quarantined.

    Failures carry their severity: :class:`ProxyConnectionError` (TCP refused /
    timed out, tunnel handshake failed) is the only one that may count toward
    an exit being dead. An HTTP-layer timeout or a non-200/521 answer means the
    exit is reachable, so it only downgrades the exit to ``suspect``.

    Public proxies blip constantly, so a failed probe is retried once
    immediately (``attempts=2``); only two consecutive failures count as this
    probe failing. ``http_guard`` lets the caller put each HTTP attempt under
    its shared page budget, so retries are never unaccounted requests.
    """
    parsed = parse_proxy_url(proxy)
    if parsed["scheme"] == "socks4":
        raise ProxyPoolError("SOCKS4 仅支持通用业务，不能用于 ICP/YMICP")
    connect_timeout = max(0.5, min(float(connect_timeout), 15.0))
    http_timeout = max(0.5, min(float(http_timeout), 60.0))
    attempt_count = max(1, min(int(attempts), 3))
    last_error: ProxyPoolError | None = None
    for attempt in range(attempt_count):
        try:
            await _probe_egress_once(
                proxy,
                parsed,
                connect_timeout=connect_timeout,
                http_timeout=http_timeout,
                http_guard=http_guard,
            )
            return
        except ProxyPoolError as exc:
            last_error = exc
            if attempt + 1 < attempt_count:
                logger.info("icp_egress_probe_retry=%s", json.dumps({
                    "route": redact_proxy_url(proxy),
                    "attempt": attempt + 1,
                    "reason": redact_proxy_error(exc),
                }, ensure_ascii=False))
    if last_error is not None:
        raise last_error


async def probe_icp_proxy(proxy: str) -> int:
    if parse_proxy_url(proxy)["scheme"] == "socks4":
        raise ProxyPoolError("SOCKS4 仅支持通用业务，不能用于 ICP/YMICP")
    started = asyncio.get_running_loop().time()
    async with asyncio.timeout(10):
        async with httpx.AsyncClient(proxy=proxy, timeout=8, trust_env=False, follow_redirects=False) as client:
            response = await client.get(ICP_PROBE_URL)
    if response.status_code == 429:
        raise IcpSharedRateLimited(retry_after_seconds(response.headers.get("Retry-After", "8")), upstream=True)
    # The official homepage normally returns this JS cookie challenge first.
    challenge = response.status_code == 521 and "document.cookie" in response.text
    if response.status_code >= 400 and not challenge:
        raise ProxyPoolError(f"工信部接口返回 HTTP {response.status_code}")
    return max(0, round((asyncio.get_running_loop().time() - started) * 1000))


@lru_cache(maxsize=1)
def proxy_tls_context() -> ssl.SSLContext:
    # Loading the CA bundle for every candidate/client is expensive. Contexts
    # are shared read-only; CA and hostname validation remain mandatory.
    return ssl.create_default_context(cafile=certifi.where())


def proxy_http_transport(route: str, **kwargs: Any) -> httpx.AsyncBaseTransport:
    """Generic transport; certificates and hostnames are always verified."""
    from app.pinned_http import PinnedProxyTransport
    if route.startswith("socks4://"):
        from httpx_socks import AsyncProxyTransport
        ordinary = AsyncProxyTransport.from_url(route, verify=proxy_tls_context(), trust_env=False, **kwargs)
    else:
        ordinary = httpx.AsyncHTTPTransport(proxy=route, verify=proxy_tls_context(), trust_env=False, **kwargs)
    return PinnedProxyTransport(route, ordinary, proxy_tls_context())


class _PermitStream(httpx.AsyncByteStream):
    """Retain the entry permit until the caller closes the response body."""

    def __init__(self, stream, permit):
        self.stream, self.permit = stream, permit
        self.closed = False

    async def __aiter__(self):
        async for chunk in self.stream:
            yield chunk

    async def aclose(self):
        if not self.closed:
            self.closed = True
            try:
                await self.stream.aclose()
            finally:
                self.permit.release()


class ProxyPoolTransport(httpx.AsyncBaseTransport):
    """Round-robin persistent proxy connections; retry only connection failures."""

    def __init__(self, routes: list[str]) -> None:
        if not routes:
            raise ProxyPoolError("代理池没有可用入口")
        limits = httpx.Limits(max_connections=8, max_keepalive_connections=8, keepalive_expiry=60)
        self.transports = [
            proxy_http_transport(route, limits=limits)
            for route in dict.fromkeys(routes)
        ]
        # Shared across clients and simultaneous runs, not eight per client.
        self.route_keys = ["proxy:http:" + hashlib.sha256(route.encode()).hexdigest() for route in dict.fromkeys(routes)]
        self.cooldown_until = [0.0] * len(self.transports)
        self.cursor = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        loop = asyncio.get_running_loop()
        start = self.cursor
        self.cursor = (start + 1) % len(self.transports)
        for offset in range(len(self.transports)):
            index = (start + offset) % len(self.transports)
            if self.cooldown_until[index] > loop.time():
                continue
            permit = shared_semaphore(self.route_keys[index], 8)
            await permit.acquire()
            try:
                response = await self.transports[index].handle_async_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout, *PROXY_PROTOCOL_ERRORS):
                permit.release()
                self.cooldown_until[index] = loop.time() + 15
            except BaseException:
                permit.release()
                raise
            else:
                if response.is_closed:
                    permit.release()
                else:
                    response.stream = _PermitStream(response.stream, permit)
                return response
        raise httpx.ProxyError("代理池入口均连接失败或暂时冷却，请检查代理状态", request=request)

    async def aclose(self) -> None:
        await asyncio.gather(*(transport.aclose() for transport in self.transports))
