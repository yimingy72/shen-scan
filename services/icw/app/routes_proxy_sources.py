from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.responses import JSONResponse

from app.proxy_inventory import InvalidInventory, load_inventory, sync_inventory
from app.proxy_inventory_access import is_inventory_admin
from app.proxy_sources.service import ProxySourceService, run_view
from app.repository import ProxySourceBusy

class SourceRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        async def safe_handler(request):
            try:
                return await handler(request)
            except RequestValidationError:
                return failure(422, "INVALID_REQUEST", "请求参数无效")
            except HTTPException as exc:
                return failure(exc.status_code, "SERVICE_UNAVAILABLE", "数据库尚未就绪")
        return safe_handler


router = APIRouter(prefix="/api/v1", tags=["proxy-sources"], route_class=SourceRoute)


def current_repo():
    # Lazy import avoids a main -> router -> main import cycle and preserves
    # the existing app lifecycle and test repository override.
    from app.main import current_repo as get_repo
    return get_repo()


def failure(status: int, code: str, message: str, field: str | None = None):
    return JSONResponse(status_code=status, content={"detail": message, "error": {
        "code": code, "message": message, "field": field,
        "retryable": status in {409, 503}, "retry_after_ms": None}})


@router.get("/proxy-sources")
async def list_sources():
    items = await ProxySourceService(current_repo()).sources()
    return {"items": items, "total": len(items)}


@router.get("/proxy-pool/inventory")
async def inventory_status(request: Request):
    if not is_inventory_admin(request):
        return {"enabled": False, "count": None,
                "message": "清单同步仅开放给受文件权限保护的本地管理通道；请通过 SSH 本地转发访问管理页面"}
    try:
        inventory = load_inventory()
    except InvalidInventory as exc:
        return {"enabled": False, "count": None, "message": str(exc)}
    return {"enabled": True, "count": len(inventory.nodes),
            "message": "运维预配置的服务端只读授权清单；日常操作无需填写节点或凭证"}


@router.post("/proxy-pool/sync")
async def sync_authorized_inventory(request: Request):
    # Authentication precedes request-body parsing, file reads, repository
    # acquisition and all network activity. Public TCP never gains this gate.
    if not is_inventory_admin(request):
        return failure(403, "ADMIN_CHANNEL_REQUIRED", "仅允许受保护的本地管理通道触发清单同步")
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return failure(415, "JSON_REQUIRED", "请求必须使用 application/json")
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 512:
            return failure(413, "INVALID_TRIGGER", "触发请求只允许 mode 字段")
    try:
        import json
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        return failure(422, "INVALID_TRIGGER", "触发请求须为有效 JSON")
    if not isinstance(data, dict) or set(data) != {"mode"} or data["mode"] not in ("add", "recheck"):
        return failure(422, "INVALID_TRIGGER", "仅允许 mode=add 或 recheck，客户端不能提交节点或探测目标")
    try:
        inventory = load_inventory()
    except InvalidInventory as exc:
        return failure(503, "INVENTORY_DISABLED", str(exc))
    try:
        result = await sync_inventory(current_repo() if inventory.nodes else None, data["mode"], inventory)
    except InvalidInventory as exc:
        return failure(422, "INVALID_INVENTORY", str(exc))
    except Exception:
        return failure(503, "INVENTORY_UNAVAILABLE", "更新服务或记录保存不可用；请刷新列表后重试同一清单")
    if result["status"] == "failed":
        return JSONResponse(status_code=503, content={**result, "detail": result["errors"][0]})
    return result


@router.patch("/proxy-sources/{source_id}")
async def patch_source(source_id: str, request: Request):
    # Validate manually so Pydantic 422 cannot reflect a submitted key/password
    # (including in forbidden extra fields) back into an error response.
    try:
        data = await request.json()
    except ValueError:
        return failure(422, "INVALID_BODY", "请求必须是 JSON 对象")
    if not isinstance(data, dict) or set(data) - {"enabled", "refresh_seconds"}:
        return failure(422, "INVALID_FIELD", "仅允许 enabled 与 refresh_seconds 字段")
    if "enabled" in data and type(data["enabled"]) is not bool:
        return failure(422, "INVALID_FIELD", "enabled 必须是布尔值", "enabled")
    if "refresh_seconds" in data and (type(data["refresh_seconds"]) is not int
                                       or not 300 <= data["refresh_seconds"] <= 604800):
        return failure(422, "INVALID_FIELD", "刷新间隔须为 300–604800 秒的整数", "refresh_seconds")
    repo = current_repo()
    row = await repo.patch_proxy_source(source_id, data.get("enabled"), data.get("refresh_seconds"))
    if row is None:
        return failure(404, "NOT_FOUND", "代理来源不存在")
    return next(s for s in await ProxySourceService(repo).sources() if s["id"] == source_id)


async def enqueue(source_ids=None, *, trigger: str = "manual"):
    try:
        result = await ProxySourceService(current_repo()).enqueue(source_ids, trigger=trigger)
    except ProxySourceBusy:
        return failure(409, "SOURCE_BUSY", "部分来源已有采集任务，请等待后重试")
    except ValueError:
        return failure(404, "NOT_FOUND", "代理来源不存在或没有已启用来源")
    # No upstream traffic in API processes; the durable run is picked up by
    # the worker even if this process disconnects or restarts immediately.
    return JSONResponse(status_code=202, content={**result, "run_id": str(result["run_id"])})


@router.post("/proxy-sources/refresh-all")
async def refresh_all():
    return await enqueue(trigger="manual")


@router.post("/proxy-sources/refresh-configured")
async def refresh_configured(request: Request):
    # Reuse the protected UDS management channel; client input cannot select
    # endpoints, credentials, queries, or override a source's enable switch.
    if not is_inventory_admin(request):
        return failure(403, "ADMIN_CHANNEL_REQUIRED", "仅允许受保护的本地管理通道刷新已配置来源")
    async for chunk in request.stream():
        if chunk:
            return failure(422, "INVALID_TRIGGER", "刷新已配置来源不接受请求参数")
    if request.query_params:
        return failure(422, "INVALID_TRIGGER", "刷新已配置来源不接受请求参数")
    return await enqueue(trigger="manual")


@router.post("/proxy-sources/{source_id}/refresh")
async def refresh_source(source_id: str):
    return await enqueue([source_id], trigger="manual")


@router.get("/proxy-source-runs")
async def list_runs(request: Request):
    try:
        limit = int(request.query_params.get("limit", "20"))
        if not 1 <= limit <= 100:
            raise ValueError
    except ValueError:
        return failure(422, "INVALID_LIMIT", "limit 须为 1–100 的整数", "limit")
    rows = await current_repo().list_proxy_source_runs(limit)
    return {"items": [run_view(r) for r in rows], "total": len(rows)}


@router.get("/proxy-source-runs/{run_id}")
async def get_run(run_id: str):
    try:
        marker = UUID(run_id)
    except ValueError:
        return failure(422, "INVALID_RUN_ID", "任务标识无效", "run_id")
    row = await current_repo().get_proxy_source_run(marker)
    if row is None:
        return failure(404, "NOT_FOUND", "代理来源任务不存在")
    return run_view(row)


@router.patch("/proxy-pool/{node_id}")
async def approve_generic_proxy(node_id: str, request: Request):
    try:
        marker = UUID(node_id)
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {"approved"} or type(body["approved"]) is not bool:
            raise ValueError
    except ValueError:
        return failure(422, "INVALID_REQUEST", "仅允许 approved 布尔值与有效节点标识")
    repo = current_repo()
    row = await repo.approve_generic_proxy(marker, body["approved"])
    if row is None:
        return failure(409, "NOT_READY", "节点不存在或尚未通过通用检测")
    from app.main import _proxy_pool_node_view
    return _proxy_pool_node_view(dict(row))
