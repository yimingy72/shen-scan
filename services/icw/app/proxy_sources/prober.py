"""Bounded generic probes; deliberately independent of SharedIcpLimiter."""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import re
import socket
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable, Iterable
from urllib.parse import urlsplit, unquote

import httpx
from python_socks.async_.asyncio import Proxy

from app.icp_budget import retry_after_seconds
from app.providers.tianyancha import (
    AnonymousTianyancha, ProviderError, SEARCH_URL, TianyanchaLoginRequired, TianyanchaAccessUnconfirmed,
    parse_search_response, search_payload,
)
from app.proxy_pool import RETRYABLE_TRANSPORT_ERRORS, proxy_http_transport, proxy_tls_context
from app.proxy_sources.base import Candidate
from app.settings import settings

# The overseas target is a stable, numeric IPv4 so SOCKS4 never needs DNS.
# Timing and concurrency defaults come from settings; the module constants
# remain patchable for local/timeout tests.
S1_TARGET = ("1.1.1.1", 443)  # numeric IPv4, including for SOCKS4 (not SOCKS4a)
GENERIC_TARGETS = ("https://www.cloudflare.com/cdn-cgi/trace", "https://example.com/")
S1_TIMEOUT = settings.proxy_probe_s1_timeout_seconds
S2_TIMEOUT = settings.proxy_probe_s2_timeout_seconds
DEFAULT_STAGE1_CONCURRENCY = 20
DEFAULT_STAGE2_CONCURRENCY = 8
TYC_PROBE_KEYWORD = "workbench-egress-validation"
log = logging.getLogger(__name__)


class TianyanchaCapabilityError(RuntimeError):
    """A failed check is not necessarily evidence of an unusable connection."""

    def __init__(self, reason: str, *, available: bool | None = None,
                 http_status: int | None = None, retry_after: float | None = None):
        self.available = available
        self.http_status = http_status
        self.retry_after = retry_after
        state = "未通过" if available is False else "未知"
        super().__init__(f"天眼查能力{state}：{reason}；本次检查已停止")


def tianyancha_retry_after(row: dict, now: datetime | None = None) -> float:
    """Honor this entry's persisted 429, including across API/worker processes."""
    error = str(row.get("tyc_error") or row.get("last_error") or "")
    # Manual rows persist last_tested_at; pool rows have last_probe_at and,
    # after migration 057, tyc_checked_at. Falling back to last_probe_at is
    # what makes a 429 on a persistent pool node actually suppress the next
    # capability check.
    checked = (row.get("tyc_checked_at") or row.get("last_probe_at")
               or row.get("last_tested_at"))
    match = re.search(r"retry_after=([0-9.e+\-]+)", error)
    if not error.startswith("天眼查能力") or "HTTP 429" not in error or not match or not checked:
        return 0.0
    elapsed = ((now or datetime.now(timezone.utc)) - checked).total_seconds()
    return max(0.0, retry_after_seconds(match[1]) - elapsed)


async def verify_tianyancha(route: str) -> bool:
    """One small V4 POST, with the provider's headers, payload and parser.

    Bypass the business retry/rotation loop: a denial ends this check, never
    falling back to another method, redirect, credential or connection.
    """
    provider = AnonymousTianyancha(settings.tianyancha_base_url, timeout=5, retries=0, proxy=route,
                                   transport_factory=proxy_http_transport)
    response = None
    try:
        async with asyncio.timeout(5):
            response = await provider.client.post(SEARCH_URL, follow_redirects=False,
                                                  json=search_payload(TYC_PROBE_KEYWORD, page_size=1))
        status = response.status_code
        if status == 405:
            raise TianyanchaCapabilityError(
                f"检查请求方法或端点配置错误（HTTP 405，POST {SEARCH_URL}）", http_status=status)
        if status == 429:
            delay = retry_after_seconds(response.headers.get("Retry-After", "60"))
            raise TianyanchaCapabilityError(
                f"上游限流（HTTP 429），retry_after={delay:g} 秒", http_status=status, retry_after=delay)
        if status == 419 or "bannedlocation" in response.text.casefold():
            raise TianyanchaCapabilityError("地域受限（HTTP 419 / bannedLocation）",
                                           available=False, http_status=status)
        if status == 418:
            raise TianyanchaCapabilityError("WAF 拦截（HTTP 418）", available=False, http_status=status)
        if status in {401, 403}:
            raise TianyanchaCapabilityError(f"登录或访问限制（HTTP {status}）", available=False, http_status=status)
        if status != 200:
            raise TianyanchaCapabilityError(f"上游返回 HTTP {status}", http_status=status)
        data = response.json()
        code = str(data.get("errorCode")) if isinstance(data, dict) else ""
        if code == "301000":
            raise TianyanchaCapabilityError("地域受限（业务码 301000）", available=False, http_status=status)
        try:
            if not isinstance(data, dict):
                raise ProviderError("Invalid envelope")
            parse_search_response(data)
        except TianyanchaLoginRequired:
            reason = "明确登录限制（业务码 302004）" if code == "302004" else "明确登录限制"
            raise TianyanchaCapabilityError(reason, available=False, http_status=status) from None
        except TianyanchaAccessUnconfirmed:
            raise TianyanchaCapabilityError("未取得业务数据（业务码 302004），具体原因未确认",
                                           http_status=status) from None
        except ProviderError:
            raise TianyanchaCapabilityError("响应缺少成功业务证据", http_status=status) from None
        return True
    except (*RETRYABLE_TRANSPORT_ERRORS, ValueError) as exc:
        # Fixed diagnostics only: upstream text/exception URLs can contain secrets.
        error = TianyanchaCapabilityError(f"检查未完成（{type(exc).__name__}）",
                                         http_status=response.status_code if response is not None else None)
        log.warning("%s", error)
        raise error from None
    except TianyanchaCapabilityError as exc:
        log.warning("%s", exc)
        raise
    finally:
        await provider.close()


@dataclass
class ProbeResult:
    candidate: Candidate
    stage1_ok: bool = False
    tls_ok: bool = False
    global_ok: bool = False
    region: str = "unknown"
    latency_ms: int | None = None
    icp_latency_ms: int | None = None
    error: str = ""
    # A timeout is not proof that the listener is gone; only a refused/reset
    # connection is a hard failure eligible for the dead threshold.
    connection_failure: bool = False
    cn_ok: bool = False
    icp_attempted: bool = False
    tyc_attempted: bool = False
    tyc_error: str = ""
    capabilities: dict[str, bool] = field(default_factory=lambda: {
        "global_ok": False, "icp_ok": False, "tyc_ok": False})

    @property
    def usable(self) -> bool:
        """Any independently verified business capability, not only global."""
        return bool(self.global_ok or self.capabilities.get("icp_ok") or self.capabilities.get("tyc_ok"))

    def row(self) -> dict:
        return {**self.candidate.row(), "stage1_ok": self.stage1_ok, "tls_ok": self.tls_ok,
                "global_ok": self.global_ok, "region": self.region,
                "latency_ms": self.latency_ms if self.latency_ms is not None else self.icp_latency_ms,
                "error": self.error, "capabilities": self.capabilities,
                "connection_failure": self.connection_failure, "cn_ok": self.cn_ok,
                "icp_attempted": self.icp_attempted, "tyc_attempted": self.tyc_attempted,
                "tyc_error": self.tyc_error}


async def _numeric_ipv4(host: str) -> str:
    """SOCKS4 cannot carry a hostname; resolve it with the system resolver."""
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        pass
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET,
                                                        type=socket.SOCK_STREAM)
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if address.is_global and not address.is_multicast:
            return str(address)
    raise ValueError("代理探测目标没有可用的公网 IPv4 地址")


async def _tunnel_handshake(candidate: Candidate, target: tuple[str, int], timeout: float) -> None:
    """Check a real proxy tunnel to exactly one numeric/host target."""
    # Defense in depth: callers cannot send a crafted hostname/private target
    # past the list parser by constructing a Candidate directly.
    if not candidate.proxy_url:
        address = ipaddress.ip_address(candidate.host)
        if not address.is_global or address.is_multicast or "%" in candidate.host:
            raise ValueError("候选必须为公网 IP")
    host, port = target
    async with asyncio.timeout(timeout):
        if candidate.scheme in {"socks4", "socks5"}:
            dest_host = host
            if candidate.scheme == "socks4":
                # SOCKS4 is IPv4-only and has no remote DNS (no SOCKS4a here).
                dest_host = await _numeric_ipv4(host)
            sock = await Proxy.from_url(candidate.url, rdns=False).connect(
                dest_host=dest_host, dest_port=port, timeout=timeout)
            sock.close()
            return
        if candidate.scheme not in {"http", "https"}:
            raise ValueError("不支持的代理协议")
        writer = None
        try:
            reader, writer = await asyncio.open_connection(
                candidate.host, candidate.port, limit=8192,
                ssl=proxy_tls_context() if candidate.scheme == "https" else None)
            authority = f"{host}:{port}"
            auth = ""
            parsed = urlsplit(candidate.url)
            if parsed.username:
                credentials = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}"
                auth = "Proxy-Authorization: Basic " + base64.b64encode(credentials.encode()).decode() + "\r\n"
            writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}\r\n".encode("ascii"))
            await writer.drain()
            header = await reader.readuntil(b"\r\n\r\n")
            line = header.split(b"\r\n", 1)[0]
            if len(header) > 8192 or not re.fullmatch(rb"HTTP/1\.[01] 2[0-9]{2}(?: [\x20-\x7e]*)?", line):
                raise ValueError("HTTP CONNECT 未返回合法 2xx 隧道")
            for field in header.split(b"\r\n")[1:-2]:
                name, separator, value = field.partition(b":")
                if not separator or not name.strip():
                    raise ValueError("HTTP CONNECT 响应头无效")
                # A CONNECT success switches to a tunnel; HTML bodies / chunked
                # ordinary website responses are not a successful proxy.
                if name.lower() == b"transfer-encoding" or (
                    name.lower() == b"content-length" and value.strip() != b"0"
                ):
                    raise ValueError("HTTP CONNECT 返回普通响应体而非隧道")
        finally:
            if writer is not None:
                writer.close()
                # Do not let a hostile TLS shutdown extend the probe budget.


async def protocol_handshake(candidate: Candidate) -> None:
    """Check the actual proxy protocol against the generic overseas target."""
    await _tunnel_handshake(candidate, S1_TARGET, S1_TIMEOUT)


async def domestic_handshake(candidate: Candidate) -> None:
    """Independent mainland branch: prove a tunnel to the ICP homepage host."""
    await _tunnel_handshake(
        candidate,
        (settings.proxy_probe_domestic_target_host, settings.proxy_probe_domestic_target_port),
        S1_TIMEOUT,
    )


async def with_s1_retry(operation: Callable[[], Awaitable[None]]) -> None:
    """Retry once only for a transient connect-level failure.

    A protocol answer (HTTP 407, malformed CONNECT banner, SOCKS auth reply)
    is evidence about the entry and must not be retried as if it were a blip.
    """
    attempts = max(0, int(settings.proxy_probe_s1_retries)) + 1
    for attempt in range(attempts):
        try:
            await operation()
            return
        except asyncio.CancelledError:
            raise
        except (TimeoutError, OSError):
            if attempt + 1 >= attempts:
                raise
            await asyncio.sleep(.15)


async def domestic_reachable(candidate: Candidate) -> None:
    await with_s1_retry(lambda: domestic_handshake(candidate))


async def verified_https(candidate: Candidate) -> ProbeResult:
    result = ProbeResult(candidate, stage1_ok=True)
    started = asyncio.get_running_loop().time()
    target = 0
    try:
        async with httpx.AsyncClient(
            transport=proxy_http_transport(candidate.url), timeout=S2_TIMEOUT,
            trust_env=False, follow_redirects=False,
        ) as client:
            texts = []
            for target, url in enumerate(GENERIC_TARGETS, 1):
                async with asyncio.timeout(S2_TIMEOUT):
                    async with client.stream("GET", url) as response:
                        # A response from an HTTPS target proves the TLS session
                        # passed CA + hostname validation, even if HTTP fails.
                        result.tls_ok = True
                        if response.status_code != 200:
                            raise ValueError("通用验真目标未返回 200")
                        body = bytearray()
                        async for chunk in response.aiter_bytes():
                            body.extend(chunk)
                            if len(body) > 65536:
                                raise ValueError("通用验真响应过大")
                        texts.append(body.decode("utf-8"))
            trace = dict(line.split("=", 1) for line in texts[0].splitlines() if "=" in line)
            exit_ip = ipaddress.ip_address(trace.get("ip", ""))
            if not exit_ip.is_global or "Example Domain" not in texts[1]:
                raise ValueError("双目标内容验真失败")
            country = trace.get("loc", "")
            result.region = ("cn" if country == "CN" else "overseas") if re.fullmatch("[A-Z]{2}", country) else "unknown"
            result.global_ok = True
            result.capabilities["global_ok"] = True
            result.latency_ms = round((asyncio.get_running_loop().time() - started) * 1000)
            if result.latency_ms > settings.proxy_max_latency_ms:
                result.global_ok = result.capabilities["global_ok"] = False
                result.error = "代理延迟超过主池准入上限"
    except Exception as exc:
        # Never persist upstream URLs, credentials or reflected response bodies.
        reason = ("timeout" if isinstance(exc, (TimeoutError, httpx.TimeoutException)) else
                  "connect_or_tls" if isinstance(exc, (httpx.ConnectError, OSError)) else
                  "http_or_content" if isinstance(exc, (ValueError, UnicodeError)) else "transport")
        result.error = f"https_target_{target}:{reason}:{type(exc).__name__}"
    return result


async def probe_candidates(
    candidates: Iterable[Candidate], *,
    stage1_concurrency: int = DEFAULT_STAGE1_CONCURRENCY,
    stage2_concurrency: int = DEFAULT_STAGE2_CONCURRENCY,
    handshake: Callable[[Candidate], Awaitable[None]] = protocol_handshake,
    verify: Callable[[Candidate], Awaitable[ProbeResult]] = verified_https,
    on_result: Callable[[ProbeResult], Awaitable[None]] | None = None,
    on_result_error: Callable[[Exception], None] | None = None,
    stats: dict[str, int] | None = None,
) -> list[ProbeResult]:
    """Finite queues and fixed workers: never create one task per dead proxy."""
    width1 = max(1, min(settings.proxy_probe_stage1_max_concurrency, int(stage1_concurrency)))
    width2 = max(1, min(settings.proxy_probe_stage2_max_concurrency, int(stage2_concurrency)))
    queue1: asyncio.Queue[Candidate | None] = asyncio.Queue(2000)
    queue2: asyncio.Queue[Candidate | None] = asyncio.Queue(2000)
    per_ip: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(2))
    results: list[ProbeResult] = []

    async def emit(result: ProbeResult) -> None:
        results.append(result)
        if on_result:
            try:
                await on_result(result)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # a callback bug must never kill the batch
                if stats is not None:
                    stats["on_result_error"] = stats.get("on_result_error", 0) + 1
                log.warning("代理探测结果回调失败（%s）", type(exc).__name__)
                if on_result_error is not None:
                    on_result_error(exc)

    async def stage1() -> None:
        while (candidate := await queue1.get()) is not None:
            try:
                async with per_ip[candidate.host]:
                    async def attempt() -> None:
                        async with asyncio.timeout(S1_TIMEOUT):
                            await handshake(candidate)
                    await with_s1_retry(attempt)
            except Exception as exc:
                reason = "timeout" if isinstance(exc, TimeoutError) else "protocol_or_connect"
                await emit(ProbeResult(
                    candidate, error=f"handshake:{reason}:{type(exc).__name__}",
                    connection_failure=(
                        not isinstance(exc, TimeoutError) and isinstance(exc, OSError)),
                ))
            else:
                await queue2.put(candidate)

    async def stage2() -> None:
        while (candidate := await queue2.get()) is not None:
            async with per_ip[candidate.host]:
                try:
                    async with asyncio.timeout(2 * S2_TIMEOUT + 1):
                        result = await verify(candidate)
                except Exception:
                    result = ProbeResult(candidate, stage1_ok=True, error="通用验真超时或失败")
            await emit(result)

    async with asyncio.TaskGroup() as group:
        workers1 = [group.create_task(stage1()) for _ in range(width1)]
        workers2 = [group.create_task(stage2()) for _ in range(width2)]
        seen = set()
        for candidate in candidates:
            if candidate.endpoint_key not in seen:
                seen.add(candidate.endpoint_key)
                await queue1.put(candidate)
        for _ in workers1:
            await queue1.put(None)
        await asyncio.gather(*workers1)
        for _ in workers2:
            await queue2.put(None)
        await asyncio.gather(*workers2)
    return results
