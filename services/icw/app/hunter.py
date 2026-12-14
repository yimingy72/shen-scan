"""Hunter (qianxin) OpenAPI helpers for the managed proxy pool.

Requests omit time ranges, but Hunter chooses the billing bucket: omission
does not guarantee free billing. 40204 reports insufficient equity points,
independently of the daily free balance returned by userInfo.
"""
from __future__ import annotations

import base64
import asyncio
import hashlib
import ipaddress
import logging
import re
from typing import Any
from urllib.parse import quote

import httpx

from app.proxy_pool import redact_proxy_error
from app.icp_budget import retry_after_seconds

HUNTER_SEARCH_URL = "https://hunter.qianxin.com/openApi/search"
HUNTER_USER_INFO_URL = "https://hunter.qianxin.com/openApi/userInfo"
HUNTER_DEFAULT_PAGE_SIZE = 10
HUNTER_MAX_PAGE_SIZE = 50


class _HunterLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if "hunter.qianxin.com/openApi/" in message:
            record.msg = re.sub(r"(https://hunter\.qianxin\.com/openApi/[^?\s]+)\?\S+", r"\1?****", message)
            record.args = ()
        return True


# httpx logs request URLs at INFO, which would otherwise persist API keys.
logging.getLogger("httpx").addFilter(_HunterLogFilter())


class HunterError(RuntimeError):
    """Readable Hunter failure that can be shown in the UI."""

    def __init__(self, message: str, *, code: int | None = None,
                 consumed_points: int | None = None, retry_after: float = 0) -> None:
        super().__init__(message)
        self.code = code
        self.consumed_points = consumed_points
        self.retry_after = retry_after


class HunterQuotaError(HunterError):
    """Hunter reported 40204: the paid equity points are exhausted."""


def available_hunter_points(points: dict) -> int | None:
    free, equity = points.get("rest_free_point"), points.get("rest_equity_point")
    if free is None and equity is None:
        return None
    return max(0, free or 0) + max(0, equity or 0)


def hunter_key_scope(api_key: str) -> str:
    return "hunter:" + hashlib.sha256(api_key.encode()).hexdigest()


async def acquire_hunter_slot(repo: Any, api_key_scope: str,
                              min_interval_seconds: float = 8.0) -> None:
    """Reserve a durable send slot shared by all consumers of this credential.

    Pass hunter_key_scope(key) (or the raw key for backward compatibility).
    A process crash may waste a slot, but can never erase the shared budget.
    """
    scope = api_key_scope if re.fullmatch(r"hunter:[a-f0-9]{64}", api_key_scope) else hunter_key_scope(api_key_scope)
    delay = await repo.reserve_hunter_slot(scope, max(8.0, float(min_interval_seconds)))
    if delay > 0:
        await asyncio.sleep(delay)


def encode_hunter_query(syntax: str) -> str:
    """Return the URL-safe base64 value, URL encoded exactly once."""
    value = str(syntax or "").strip()
    if not value:
        raise HunterError("Hunter 查询语法不能为空")
    # Hunter 40201: at most five OR operators, excluding quoted banner text.
    if re.sub(r'"(?:\\.|[^"\\])*"', '""', value).count("||") > 5:
        raise HunterError("Hunter 查询语法最多支持 5 个或连接符（||），请拆分为互斥查询")
    encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")
    return quote(encoded, safe="")


def decode_hunter_query(value: str) -> str:
    return base64.urlsafe_b64decode(value.encode("ascii")).decode("utf-8")


def mask_hunter_key(key: str) -> str:
    key = str(key or "").strip()
    if not key:
        return ""
    return f"****{key[-4:]}" if len(key) > 4 else "****"


def _client_egress_mode(client: httpx.AsyncClient) -> str:
    """Read the opt-in marker set by HunterProxyPoolService._hunter_client."""
    return "direct" if getattr(client, "_hunter_egress_mode", "proxy") == "direct" else "proxy"


def _forbidden_http_error(client: httpx.AsyncClient) -> HunterError:
    if _client_egress_mode(client) == "direct":
        return HunterError(
            "Hunter 拒绝访问（HTTP 403）：当前为 HUNTER_EGRESS_MODE=direct 直连出口模式，"
            "请确认本机公网出口 IP 位于国内；这是出口/配置问题，不是 API Key 问题"
        )
    return HunterError("Hunter 拒绝访问（HTTP 403）：请检查出口 IP 是否在国内")


def _check_code(payload: dict[str, Any], *, api_key: str = "", retry_after: str = "60",
                egress_mode: str = "proxy") -> None:
    try:
        code = int(payload.get("code"))
    except (TypeError, ValueError):
        return
    if code == 200:
        return
    message = str(payload.get("message") or "")
    if api_key:
        for secret in {api_key, quote(api_key, safe="")}:
            message = message.replace(secret, "****")
    message = redact_proxy_error(ValueError(message)) if message else ""
    detail = f"：{message}" if message else ""
    # The reported 40201 response is explicitly unbilled. For other failures,
    # absence of a consumption field means unknown, never confirmed spending.
    consumed = hunter_consumed_points(payload)
    billing = {"code": code, "consumed_points": 0 if code == 40201 and consumed is None else consumed}
    if code == 40204:
        raise HunterQuotaError(
            "Hunter 权益积分不足（40204）：当前搜索被上游按权益积分计费；"
            "每日免费余额不代表此请求可用，未执行免费回退，请核对账号 API 权益" + detail, **billing
        )
    if code in {401, 403}:
        if egress_mode == "direct" and code == 403:
            message = (
                "Hunter 拒绝访问（403）：当前为 HUNTER_EGRESS_MODE=direct 直连出口模式，"
                "请确认本机公网出口 IP 位于国内；这是出口/配置问题，不是 API Key 问题"
            )
        elif egress_mode == "direct":
            message = "Hunter 鉴权失败（401）：请检查 API Key（直连出口模式不影响 Key 校验）"
        else:
            message = f"Hunter 鉴权失败（{code}）：请检查 API Key，且请求必须走国内出口代理"
        raise HunterError(message + detail, **billing)
    if code == 429:
        raise HunterError("Hunter 接口限流（429）；请保持 8 秒以上请求间隔" + detail,
                          retry_after=max(60, retry_after_seconds(retry_after),
                                          retry_after_seconds(payload.get("retry_after") or "60")), **billing)
    raise HunterError(f"Hunter 查询失败（{code}）{detail}", **billing)


def hunter_consumed_points(payload: dict[str, Any]) -> int | None:
    """Read an explicit charge; requested page size is not billing evidence."""
    data = payload.get("data")
    value = (data if isinstance(data, dict) else payload).get("consume_quota")
    if type(value) is int and value >= 0:
        return value
    match = re.fullmatch(r"消耗(?:权益|免费)?积分[：:]\s*(\d+)", str(value or "").strip())
    return int(match[1]) if match else None


async def hunter_search(
    client: httpx.AsyncClient,
    api_key: str = "",
    syntax: str = "",
    page: int = 1,
    page_size: int = HUNTER_DEFAULT_PAGE_SIZE,
    is_web: int = 3,
    *, key: str | None = None,
) -> dict[str, Any]:
    key = str(key if key is not None else api_key).strip()
    if not key:
        raise HunterError("未配置 Hunter API Key")
    page = max(1, int(page))
    page_size = min(HUNTER_MAX_PAGE_SIZE, max(1, int(page_size)))
    # Build the query string manually: Hunter requires URL-safe base64 whose
    # value is then URL encoded, and httpx would otherwise encode it twice.
    url = (
        f"{HUNTER_SEARCH_URL}?api-key={quote(key, safe='')}"
        f"&search={encode_hunter_query(syntax)}"
        f"&page={page}&page_size={page_size}&is_web={int(is_web)}"
    )
    response = await client.get(url)
    if response.status_code == 403:
        raise _forbidden_http_error(client)
    if response.status_code == 429:
        raise HunterError("Hunter 接口限流（HTTP 429），请稍后再试", code=429,
                          retry_after=retry_after_seconds(response.headers.get("Retry-After", "60")))
    if response.status_code >= 400:
        raise HunterError(f"Hunter 接口返回 HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise HunterError("Hunter 返回格式异常") from exc
    if not isinstance(payload, dict):
        raise HunterError("Hunter 返回格式异常")
    _check_code(payload, api_key=key, retry_after=response.headers.get("Retry-After", "60"),
                egress_mode=_client_egress_mode(client))
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    records = data.get("arr") if isinstance(data, dict) else None
    if not isinstance(records, list):
        records = payload.get("arr") if isinstance(payload.get("arr"), list) else []
    try:
        total = int(data.get("total") or payload.get("total") or 0)
    except (TypeError, ValueError):
        total = 0
    return {"total": total, "arr": records, "raw": payload,
            "consumed_points": hunter_consumed_points(payload)}


async def hunter_balance(client: httpx.AsyncClient, api_key: str = "", *, key: str | None = None) -> dict[str, Any]:
    key = str(key if key is not None else api_key).strip()
    if not key:
        raise HunterError("未配置 Hunter API Key")
    response = await client.get(
        f"{HUNTER_USER_INFO_URL}?api-key={quote(key, safe='')}"
    )
    if response.status_code == 403:
        raise _forbidden_http_error(client)
    if response.status_code == 429:
        raise HunterError("Hunter 接口限流（HTTP 429），请稍后再试", code=429,
                          retry_after=retry_after_seconds(response.headers.get("Retry-After", "60")))
    if response.status_code >= 400:
        raise HunterError(f"Hunter 接口返回 HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise HunterError("Hunter 返回格式异常") from exc
    if not isinstance(payload, dict):
        raise HunterError("Hunter 返回格式异常")
    _check_code(payload, api_key=key, retry_after=response.headers.get("Retry-After", "60"),
                egress_mode=_client_egress_mode(client))
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload

    def points(name: str) -> int | None:
        value = data.get(name) if isinstance(data, dict) else None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    return {
        "rest_free_point": points("rest_free_point"),
        "day_free_point": points("day_free_point"),
        "rest_equity_point": points("rest_equity_point"),
    }


def _scheme_from_record(record: dict[str, Any]) -> str:
    protocol = str(record.get("protocol") or "").strip().lower()
    base_protocol = str(record.get("base_protocol") or "").strip().lower()
    banner = str(record.get("banner") or "").lower()
    for value in (base_protocol, protocol, banner):
        if "socks5" in value:
            return "socks5"
    if protocol == "https" or base_protocol == "https":
        return "https"
    for value in (base_protocol, protocol, banner):
        if value.startswith("http") or "http" in value:
            return "http"
    return ""


def hunter_proxies(records: list[Any]) -> list[dict[str, str]]:
    """Convert Hunter records to deduplicated ``scheme`` / ``url`` rows."""
    values: dict[str, dict[str, str]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        host = str(record.get("ip") or "").strip()
        try:
            address = ipaddress.ip_address(host)
            port = int(record.get("port"))
        except (ValueError, TypeError):
            continue
        if not 1 <= port <= 65535:
            continue
        if not address.is_global or address.is_multicast:
            continue
        scheme = _scheme_from_record(record)
        if not scheme:
            continue
        host_text = f"[{address}]" if address.version == 6 else str(address)
        url = f"{scheme}://{host_text}:{port}"
        values.setdefault(url, {"scheme": scheme, "url": url})
    return list(values.values())
