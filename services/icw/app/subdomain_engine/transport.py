"""Verified general HTTP routes; domestic sources keep a separate strict pool."""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import logging
import time
from contextlib import asynccontextmanager
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary, WeakValueDictionary

import httpx

from app.proxy_pool import ProxyPoolError, ProxyPoolTransport, proxy_region, require_proxy_urls
from app.concurrency import shared_semaphore
from .base import SourceFailure


# ``httpx`` emits one INFO line per request with the full URL, including auth
# query strings. The filter below keeps the status line but removes the URL.
# A scope marker identifies subdomain-source traffic only while that collector
# is actually issuing a request; proxy-source and Hunter traffic keeps a
# neutral label instead of being misreported as a subdomain request.
_http_log_scope: contextvars.ContextVar[str | None] = contextvars.ContextVar("http_log_scope", default=None)


class _SafeHTTPLog(logging.Filter):
    def filter(self, record):
        scope = _http_log_scope.get()
        label = f"{scope} HTTP 请求" if scope else "HTTP 请求"
        record.msg, record.args = f"{label}（URL 与认证信息已隐藏）", ()
        return True


for _logger in ("httpx", "httpcore", "httpcore.http11", "httpcore.http2"):
    logging.getLogger(_logger).addFilter(_SafeHTTPLog())
logging.getLogger("httpcore").setLevel(logging.WARNING)


_host_next_at = WeakKeyDictionary()
_host_locks = WeakKeyDictionary()


def cool_http_host(host: str, seconds: float):
    loop = asyncio.get_running_loop()
    deadlines = _host_next_at.setdefault(loop, {})
    deadlines[host] = max(deadlines.get(host, 0), loop.time() + seconds)


@asynccontextmanager
async def http_host_slot(host: str):
    """Serialize the same target across roots/runs and keep 429 on that host."""
    loop = asyncio.get_running_loop()
    deadlines = _host_next_at.setdefault(loop, {})
    locks = _host_locks.setdefault(loop, WeakValueDictionary())
    slot = locks.setdefault(host, asyncio.Semaphore(1))
    async with slot:
        await asyncio.sleep(max(0, deadlines.get(host, 0) - loop.time()))
        try:
            yield
        finally:
            cool_http_host(host, 0.4)
            # Expire old host entries so repeated scans do not grow this map.
            if len(deadlines) > 1024:
                for name, until in list(deadlines.items()):
                    if until <= loop.time():
                        deadlines.pop(name, None)


def proxy_routes(config: dict, mode: str) -> list[str]:
    if mode not in {"pool", "cn_pool", "overseas_pool"}:
        return []
    region = "cn" if mode == "cn_pool" else "overseas" if mode == "overseas_pool" else None
    config = {**config,
              "manual_proxies": [r for r in config.get("manual_proxies") or []
                  if r.get("enabled") and r.get("status") in {"ok", "ready"}
                  and (region is None or proxy_region(r) == region)],
              "proxy_pool_nodes": [r for r in config.get("proxy_pool_nodes") or []
                  if region is None or proxy_region(r) == region]}
    try:
        return require_proxy_urls(config, capability="icp_ok" if mode == "cn_pool" else "global_ok")
    except ProxyPoolError:
        return []


def auth_scope(credentials: dict) -> str:
    return hashlib.sha256(json.dumps(credentials, sort_keys=True).encode()).hexdigest() if credentials else "anonymous"


def retry_seconds(response: httpx.Response) -> float:
    waits = [60.0]
    for name in ("retry-after", "x-limited-for"):
        value = response.headers.get(name, "")
        try:
            waits.append(float(value))
        except ValueError:
            try:
                waits.append((parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds())
            except (ValueError, TypeError, OverflowError):
                pass
    return max(waits)


class CollectorContext:
    def __init__(self, spec, client, credentials=None, repo=None, resolver=None):
        self.spec, self.client, self.repo = spec, client, repo
        self.credentials = credentials or {}
        self.resolver = resolver
        self.requests = 0
        self.http_status = None
        self._next_at = 0.0
        self.allowed_hosts = {urlsplit(spec.homepage).hostname}

    async def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        async with shared_semaphore("subdomain:source:" + self.spec.id, self.spec.max_concurrency):
            return await self._request(method, url, **kwargs)

    async def _request(self, method: str, url: str, **kwargs) -> httpx.Response:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None, 443):
            raise SourceFailure("UNSAFE_URL", "来源返回不安全的分页地址")
        # Endpoint origins are fixed by the adapter; pagination must stay on
        # the first request's origin, never forward credentials to another host.
        if not hasattr(self, "origin"):
            self.origin = parsed.netloc
        elif parsed.netloc != self.origin:
            raise SourceFailure("UNSAFE_URL", "来源分页地址跨域，已阻止认证转发")
        if self.repo is not None and hasattr(self.repo, "acquire_subdomain_source_slot"):
            if self.spec.id == "hunter":
                from app import hunter
                shared_slot = getattr(hunter, "acquire_hunter_slot", None)
                if shared_slot is not None:
                    await shared_slot(self.repo, hunter.hunter_key_scope(self.credentials.get("api_key", "")), min_interval_seconds=8.0)
            await self.repo.acquire_subdomain_source_slot(self.spec.id, self.spec.min_interval_seconds)
        else:
            await asyncio.sleep(max(0, self._next_at - time.monotonic()))
            self._next_at = time.monotonic() + self.spec.min_interval_seconds
        self.requests += 1
        scope_token = _http_log_scope.set("子域名来源")
        try:
            async with asyncio.timeout(10):
                async with self.client.stream(method, url, **kwargs) as response:
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)
                        if len(body) > 16 * 1024 * 1024:
                            raise SourceFailure("RESPONSE_TOO_LARGE", "来源单页响应超过安全读取上限，结果不完整")
                    response = httpx.Response(response.status_code, headers=response.headers,
                                              content=bytes(body), request=response.request,
                                              extensions=response.extensions)
        except (TimeoutError, httpx.TimeoutException):
            raise SourceFailure("TIMEOUT", "来源请求超时") from None
        except (httpx.HTTPError, OSError):
            raise SourceFailure("NETWORK_ERROR", "来源网络连接失败") from None
        finally:
            _http_log_scope.reset(scope_token)
        self.http_status = response.status_code
        if response.status_code == 429:
            wait = retry_seconds(response)
            if self.spec.id == "hunter" and self.repo is not None:
                from app.hunter import hunter_key_scope
                await self.repo.cooldown_hunter(hunter_key_scope(self.credentials.get("api_key", "")), wait)
            if self.repo is not None and hasattr(self.repo, "cool_subdomain_source"):
                await self.repo.cool_subdomain_source(self.spec.id, wait)
            raise SourceFailure("RATE_LIMITED", "来源限流，已执行共享冷却", retry_after=wait, http_status=429)
        if response.status_code >= 400:
            code = "AUTH_FAILED" if response.status_code in {401, 403, 431} else "UPSTREAM_ERROR"
            raise SourceFailure(code, f"来源返回 HTTP {response.status_code}", http_status=response.status_code)
        if response.is_redirect:
            raise SourceFailure("CHALLENGE", "来源重定向，未自动追随登录或验证")
        return response

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def post(self, url, **kwargs):
        return await self.request("POST", url, **kwargs)


@asynccontextmanager
async def source_context(spec, config, credentials, repo=None, resolver=None, proxy_mode=None):
    if spec.network_transport == "system_dns":
        yield CollectorContext(spec, None, credentials, repo, resolver)
        return
    mode = proxy_mode or spec.proxy_mode
    if mode not in spec.allowed_proxy_modes:
        raise SourceFailure("PROXY_MODE_INVALID", "此来源不允许该代理模式")
    urls = proxy_routes(config, mode)
    if not urls:
        raise SourceFailure("PROXY_UNAVAILABLE", "没有检测成功且符合区域和能力要求的代理")
    async with httpx.AsyncClient(transport=ProxyPoolTransport(urls), timeout=10,
                                 trust_env=False, follow_redirects=False,
                                 headers={"User-Agent": "AssetWorkbench/2026.12", "Accept": "application/json"}) as client:
        yield CollectorContext(spec, client, credentials, repo, resolver)
