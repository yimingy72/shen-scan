# -*- coding: utf-8 -*-
"""Single-query routes accepting only authenticated backend proxy routes."""
import asyncio
import hashlib
import os
import re
from urllib.parse import urlsplit

from aiohttp import (
    ClientHttpProxyError,
    ClientOSError,
    ConnectionTimeoutError,
    ServerDisconnectedError,
    web,
)

try:
    import aiohttp_socks as _aiohttp_socks
except ImportError:
    _aiohttp_socks = None

try:
    import python_socks as _python_socks
except ImportError:
    _python_socks = None

from load_config import config
from middlewares import jsondump, wj
from mlog import logger
from icp_budget import IcpProxyCooling, IcpSharedRateLimited
from ymicp_icp_budget import close_budget, execute_with_budget, start_budget


routes = web.RouteTableDef()
PROXY_CONTROL_TOKEN = os.getenv("ICP_PROXY_CONTROL_TOKEN", "asset-workbench-local").strip()
SESSION_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
# Bound the adapter too: a backend timeout must not leave a 90s handshake
# holding the old entry lease while its company moves to a healthy route.
_PAGE_TIMEOUT = max(1, float(os.getenv("ICP_PAGE_TIMEOUT_SECONDS", "45")) - 2)
QUERY_HARD_TIMEOUT_SECONDS = min(_PAGE_TIMEOUT, float(os.getenv("YMICP_QUERY_HARD_TIMEOUT_SECONDS", "43")))
WARMUP_HARD_TIMEOUT_SECONDS = min(_PAGE_TIMEOUT, float(os.getenv("YMICP_WARMUP_HARD_TIMEOUT_SECONDS", "40")))
_INFLIGHT_QUERIES: dict[tuple[str, str, str, str, int], asyncio.Task] = {}
_INFLIGHT_LOCK = asyncio.Lock()
_INFLIGHT_WARMUPS: dict[tuple[str, str], asyncio.Task] = {}
_INFLIGHT_WARMUP_LOCK = asyncio.Lock()


def _valid_proxy_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    try:
        return (parsed.scheme.lower() in {"http", "https", "socks5", "socks5h"}
                and bool(parsed.hostname) and bool(parsed.port)
                and parsed.path in {"", "/"} and not parsed.query and not parsed.fragment)
    except ValueError:
        return False


def _build_proxy_transport_errors():
    # Exclude bare TimeoutError / SocketTimeoutError so slow upstream reads
    # map to timeout/page errors rather than dead-proxy 502 eviction.
    candidates = [
        ClientOSError,
        ClientHttpProxyError,
        ServerDisconnectedError,
        ConnectionTimeoutError,
        ConnectionError,
    ]
    for mod, names in (
        (_aiohttp_socks, ("ProxyError", "ProxyConnectionError", "ProxyTimeoutError", "SocksError", "SocksConnectionError")),
        (_python_socks, ("ProxyError", "ProxyConnectionError", "ProxyTimeoutError")),
    ):
        if mod is None:
            continue
        for name in names:
            cls = getattr(mod, name, None)
            if isinstance(cls, type) and issubclass(cls, BaseException) and cls not in candidates:
                candidates.append(cls)
    return tuple(candidates)


_PROXY_TRANSPORT_ERRORS = _build_proxy_transport_errors()


def _is_proxy_transport_error(exc: BaseException) -> bool:
    return bool(
        isinstance(exc, _PROXY_TRANSPORT_ERRORS)
        or getattr(exc, "proxy_connect_error", False)
    )


def _proxy_error_detail(exc: BaseException) -> str:
    detail = " ".join(str(exc or "").split())
    detail = re.sub(r"(?i)((?:https?|socks5h?|socks4)://)[^\s/]*@", r"\1****@", detail)
    detail = re.sub(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>]*", r"\1?****", detail)
    if detail.startswith("代理连接失败"):
        return detail[:240]
    return f"代理连接失败（{type(exc).__name__}）：{detail}"[:240] if detail else f"代理连接失败（{type(exc).__name__}）"


def _beian_client(request):
    web_handler = request.app.get("appth", {}).get("web")
    client = getattr(web_handler, "__self__", None)
    if client is None or not hasattr(client, "warmup_session"):
        raise RuntimeError("YMICP 预热客户端不可用")
    return client


def _default_warmup_session_key(proxy: str) -> str:
    route_key = hashlib.sha256(proxy.encode()).hexdigest()[:24]
    return f"pool_{route_key}_0"


@jsondump
@routes.view(r"/internal/warmup")
async def warmup_proxy(request):
    """Pre-solve JSL + captcha for a ready proxy into the existing session pool.

    Respects SharedIcpLimiter page + HTTP budgets when upstream work is needed.
    Already-warm sessions return immediately without claiming a page lease.
    """
    if request.method != "POST":
        return wj({"code": 101, "msg": "预热仅支持 POST"})

    try:
        data = await request.json()
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}

    proxy = (
        request.headers.get("X-Workbench-Proxy-Url")
        or data.get("proxy_url")
        or data.get("proxy")
        or ""
    ).strip()
    session_key = str(data.get("session_key") or data.get("sessionKey") or "").strip()
    if not session_key:
        session_key = _default_warmup_session_key(proxy) if proxy else ""

    if not proxy or not _valid_proxy_url(proxy):
        return wj({"code": 101, "msg": "必须指定有效的 HTTP / SOCKS5 代理"})
    if not PROXY_CONTROL_TOKEN or request.headers.get("X-Workbench-Proxy-Token", "") != PROXY_CONTROL_TOKEN:
        return wj({"code": 101, "msg": "不允许的代理请求"})
    if not session_key or not SESSION_KEY_RE.fullmatch(session_key):
        return wj({"code": 101, "msg": "分页会话标识无效"})

    try:
        client = _beian_client(request)
    except RuntimeError as exc:
        return wj({"code": 503, "message": str(exc)})

    async def run_warmup():
        async def operation():
            # Warm reuse returns inside the page lease without upstream HTTP when
            # auth is still within the renew lead; otherwise JSL/captcha runs
            # under the same SharedIcpLimiter / HTTP budget as live queries.
            return await client.warmup_session(proxy=proxy, session_key=session_key)

        try:
            async with asyncio.timeout(max(0.1, WARMUP_HARD_TIMEOUT_SECONDS)):
                return await execute_with_budget(request, proxy, session_key, operation)
        except IcpSharedRateLimited as exc:
            return {
                "code": 429,
                "message": str(exc),
                "retry_after": exc.delay,
                "upstream_rate_limited": exc.upstream,
                "rate_limit_origin": "upstream_429" if exc.upstream else "local_shared_cooldown",
            }
        except IcpProxyCooling as exc:
            return {
                "code": 503,
                "proxy_cooling": True,
                "retry_after": exc.delay,
                "message": str(exc),
            }
        except TimeoutError:
            return {"code": 504, "message": "ICP 入口预热超时"}
        except Exception as exc:
            if _is_proxy_transport_error(exc):
                logger.warning("ICP 入口预热代理连接失败: %s", type(exc).__name__)
                return {"code": 502, "proxy_connect_error": True, "message": _proxy_error_detail(exc)}
            logger.exception("ICP 入口预热失败")
            return {"code": 503, "message": "代理配置或共享限流不可用，请检查代理和数据库"}

    inflight_key = (proxy, session_key)
    async with _INFLIGHT_WARMUP_LOCK:
        task = _INFLIGHT_WARMUPS.get(inflight_key)
        if task is None or task.done():
            task = asyncio.create_task(run_warmup())
            _INFLIGHT_WARMUPS[inflight_key] = task
    try:
        result = await asyncio.wait_for(
            asyncio.shield(task), timeout=max(0.1, WARMUP_HARD_TIMEOUT_SECONDS)
        )
    except TimeoutError:
        return wj({"code": 504, "message": "ICP 入口预热超时"})
    finally:
        async with _INFLIGHT_WARMUP_LOCK:
            current = _INFLIGHT_WARMUPS.get(inflight_key)
            if current is task and task.done():
                _INFLIGHT_WARMUPS.pop(inflight_key, None)
    return wj(result)


@jsondump
@routes.view(r'/query/{path}')
async def geturl(request):
    path = request.match_info['path']
    appth = request.app.get('appth', {})
    bappth = request.app.get('bappth', {})

    if path not in appth and path not in bappth:
        return wj({"code": 102, "msg": "不是支持的查询类型"})
    if path not in config.risk_avoidance.allow_type:
        return wj({"code": 102, "msg": "不是支持的查询类型"})

    if request.method == "GET":
        appname = request.query.get("search")
        page_num = request.query.get("pageNum")
        page_size = request.query.get("pageSize")
        session_key = request.query.get("sessionKey", "").strip()
    else:
        data = await request.json()
        appname = data.get("search")
        page_num = data.get("pageNum")
        page_size = data.get("pageSize")
        session_key = str(data.get("sessionKey") or "").strip()

    if not appname:
        return wj({"code": 101, "msg": "参数错误,请指定search参数"})
    if path in appth:
        try:
            page_num = max(1, int(page_num or 1))
            page_size = max(1, min(26, int(page_size or 10)))
        except (TypeError, ValueError):
            return wj({"code": 101, "msg": "分页参数无效"})
    if any(appname.endswith(suffix) for suffix in config.risk_avoidance.prohibit_suffix):
        return wj({"code": 405, "message": "不允许的查询内容"})
    if session_key and not SESSION_KEY_RE.fullmatch(session_key):
        return wj({"code": 101, "msg": "分页会话标识无效"})

    proxy = (request.headers.get("X-Workbench-Proxy-Url") or request.query.get("proxy", "")).strip()
    if not proxy or not _valid_proxy_url(proxy):
        return wj({"code": 101, "msg": "必须指定有效的 HTTP / SOCKS5 代理"})
    if not PROXY_CONTROL_TOKEN or request.headers.get("X-Workbench-Proxy-Token", "") != PROXY_CONTROL_TOKEN:
        return wj({"code": 101, "msg": "不允许的代理请求"})

    async def run_query_attempts():
        result = None
        for _ in range(config.captcha.retry_times):
            async def operation():
                if path in appth:
                    kwargs = {"proxy": proxy}
                    if path == "web" and session_key:
                        kwargs["session_key"] = session_key
                    return await appth[path](appname, page_num, page_size, **kwargs)
                return await bappth[path](appname, proxy=proxy)

            try:
                result = await execute_with_budget(request, proxy, session_key, operation)
            except IcpSharedRateLimited as exc:
                return {
                    "code": 429,
                    "message": str(exc),
                    "retry_after": exc.delay,
                    "upstream_rate_limited": exc.upstream,
                    "rate_limit_origin": "upstream_429" if exc.upstream else "local_shared_cooldown",
                }
            except IcpProxyCooling as exc:
                return {"code": 503, "proxy_cooling": True, "retry_after": exc.delay, "message": str(exc)}
            except Exception as exc:
                if _is_proxy_transport_error(exc) or (
                    isinstance(exc, OSError) and not isinstance(exc, TimeoutError)
                ):
                    logger.warning("ICP 代理连接传输失败: %s", type(exc).__name__)
                    return {"code": 502, "proxy_connect_error": True, "message": _proxy_error_detail(exc)}
                logger.exception("ICP 代理配置或共享限流失败")
                return {"code": 503, "message": "代理配置或共享限流不可用，请检查代理和数据库"}
            if result.get("code") in (429, 502) or result.get("proxy_connect_error"):
                return result

            if result.get("code", 500) == 200:
                save_history = (
                    getattr(config, 'history', None)
                    and getattr(config.history, 'save_query_history', True)
                )
                if save_history:
                    db = request.app.get("db")
                    if db:
                        result_count = (
                            len(result.get("params", {}).get("list", []))
                            if path in appth
                            else len(result.get("params", []))
                        )
                        db.add_history(path, appname, result_count, result.get("params"))
                return result
            if result.get("message", "") == "当前访问已被创宇盾拦截":
                logger.warning("当前访问已被创宇盾拦截")
                return result
            message = str(result.get("message") or result.get("msg") or "").casefold()
            network_error = any(word in message for word in ("连接", "超时", "timeout", "connect", "proxy", "ssl", "断开"))
            if network_error or not any(word in message for word in ("验证码", "captcha", "打码")):
                # Route/network recovery belongs to the backend scheduler.
                return result
            await asyncio.sleep(1)
        return result

    async def run_query():
        async with asyncio.timeout(max(0.1, QUERY_HARD_TIMEOUT_SECONDS)):
            return await run_query_attempts()

    # Do not cancel an in-flight JSL/captcha handshake just because the HTTP
    # caller hit 34s. A later retry for the same lane/company/page waits on
    # that task instead of starting a second query that trips 创宇盾.
    inflight_key = (proxy, session_key or "", path, str(appname), int(page_num or 1) if path in appth else 1)
    async with _INFLIGHT_LOCK:
        task = _INFLIGHT_QUERIES.get(inflight_key)
        if task is None or task.done():
            task = asyncio.create_task(run_query())
            _INFLIGHT_QUERIES[inflight_key] = task
    try:
        result = await asyncio.wait_for(asyncio.shield(task), timeout=max(0.1, QUERY_HARD_TIMEOUT_SECONDS))
    except TimeoutError:
        logger.warning(
            "ICP page budget exhausted after %.1fs: %s page=%s; request cleanup on %s",
            QUERY_HARD_TIMEOUT_SECONDS,
            appname,
            page_num,
            session_key or "no-session",
        )
        return wj({"code": 504, "message": "ICP 页面请求超时"})
    except Exception:
        if not task.done():
            task.cancel()
        raise
    finally:
        async with _INFLIGHT_LOCK:
            current = _INFLIGHT_QUERIES.get(inflight_key)
            if current is task and task.done():
                _INFLIGHT_QUERIES.pop(inflight_key, None)
    return wj(result)


def setup_query_routes(app):
    app.add_routes(routes)
    app.on_startup.append(start_budget)

    async def cleanup(application):
        tasks = list(_INFLIGHT_QUERIES.values()) + list(_INFLIGHT_WARMUPS.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        _INFLIGHT_QUERIES.clear()
        _INFLIGHT_WARMUPS.clear()
        await close_budget(application)

    app.on_cleanup.append(cleanup)
