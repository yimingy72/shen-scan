"""Frozen Phase-2 source API; validation never echoes credential input."""
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field

from app.subdomain_engine.base import SourceFailure
from app.subdomain_sources import SubdomainSourceService


def error_response(exc):
    code = exc.code
    status = 404 if code == "SOURCE_NOT_FOUND" else 412 if code == "REVISION_CONFLICT" else (
        422 if code == "VALIDATION_ERROR" else 409 if code == "SOURCE_RETIRED" else 503)
    return JSONResponse(status_code=status, content={"detail": exc.message, "error": exc.as_dict()})


async def safe_validation_error(request, exc):
    return error_response(SourceFailure("VALIDATION_ERROR", "请求字段格式无效，请检查字段类型和必填项"))


class SafeRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        async def safe(request):
            try:
                return await handler(request)
            except RequestValidationError as exc:
                return await safe_validation_error(request, exc)
            except SourceFailure as exc:
                return error_response(exc)
        return safe


router = APIRouter(route_class=SafeRoute)


def store():
    from app.main import current_repo
    return current_repo()


class SourcePatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool | None = None
    proxy_mode: str | None = None
    credentials: dict[str, Any] | None = None


class TestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    mode: Literal["connectivity", "credentials"] = "connectivity"
    credentials: dict[str, Any] | None = None
    proxy_mode: str | None = None
    allow_quota_consumption: bool = False


class BatchTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source_ids: list[str] = Field(min_length=1, max_length=100)
    mode: Literal["connectivity", "credentials"] = "connectivity"


@router.get("/api/v1/settings/subdomain-sources")
async def list_sources():
    return await SubdomainSourceService(store()).list()


@router.patch("/api/v1/settings/subdomain-sources/{source_id}")
async def patch_source(source_id: str, request: SourcePatch, if_match: str | None = Header(None)):
    return await SubdomainSourceService(store()).patch(source_id, request.model_dump(exclude_unset=True), if_match)


@router.delete("/api/v1/settings/subdomain-sources/{source_id}/credentials")
async def delete_credentials(source_id: str, if_match: str | None = Header(None), include_public: bool = Query(False)):
    return await SubdomainSourceService(store()).clear(source_id, if_match, include_public)


@router.post("/api/v1/settings/subdomain-sources/test-batch")
async def test_batch(request: BatchTestRequest):
    return await SubdomainSourceService(store()).test_batch(request.model_dump())


@router.post("/api/v1/settings/subdomain-sources/{source_id}/test")
async def test_source(source_id: str, request: TestRequest, if_match: str | None = Header(None)):
    return await SubdomainSourceService(store()).test(source_id, request.model_dump(exclude_unset=True), if_match)


ALLOWED_SOURCE_EXECUTION_STATUSES = frozenset({
    "pending", "queued", "running", "complete", "succeeded", "partial", "failed", "skipped", "cancelled",
})


def _matches_status(row_status: str, filter_status: str) -> bool:
    if filter_status in {"complete", "succeeded"}:
        return row_status in {"complete", "succeeded"}
    if filter_status in {"pending", "queued"}:
        return row_status in {"pending", "queued"}
    return row_status == filter_status


def _filter_and_summarize_source_rows(
    all_rows: list[dict[str, Any]],
    *,
    limit: int,
    offset: int,
    status: str | None,
    source_id: str | None,
    q: str | None,
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    summary = {
        "total_rows": len(all_rows),
        "succeeded": 0,
        "partial": 0,
        "failed": 0,
        "running": 0,
        "skipped": 0,
        "queued": 0,
        "cancelled": 0,
    }
    q_lower = q.lower() if q else None
    matched: list[dict[str, Any]] = []
    for row in all_rows:
        row_status = str(row.get("status") or "").lower()
        if row_status in {"complete", "succeeded"}:
            summary["succeeded"] += 1
        elif row_status == "partial":
            summary["partial"] += 1
        elif row_status == "failed":
            summary["failed"] += 1
        elif row_status == "running":
            summary["running"] += 1
        elif row_status == "skipped":
            summary["skipped"] += 1
        elif row_status in {"pending", "queued"}:
            summary["queued"] += 1
        elif row_status == "cancelled":
            summary["cancelled"] += 1

        if status and not _matches_status(row_status, status):
            continue
        if source_id and str(row.get("source_id") or "") != source_id:
            continue
        if q_lower:
            root_val = str(row.get("root_domain") or "").lower()
            src_val = str(row.get("source_id") or "").lower()
            if q_lower not in root_val and q_lower not in src_val:
                continue
        matched.append(row)
    matched.sort(key=lambda r: (str(r.get("root_domain") or ""), str(r.get("source_id") or "")))
    return matched[offset:offset + limit], len(matched), summary


@router.get("/api/v1/subdomain-runs/{run_id}/sources")
async def run_sources(
    run_id: UUID,
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    status: str | None = Query(default=None),
    source_id: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=253),
):
    repo = store()
    if not await repo.get_subdomain_run(run_id):
        return JSONResponse(status_code=404, content={"detail": "子域名查询记录不存在", "error": {
            "code": "RUN_NOT_FOUND", "message": "子域名查询记录不存在", "field": None,
            "retryable": False, "retry_after_ms": None}})
    normalized_status = status.strip().lower() if isinstance(status, str) and status.strip() else None
    if normalized_status is not None and normalized_status not in ALLOWED_SOURCE_EXECUTION_STATUSES:
        raise SourceFailure("VALIDATION_ERROR", f"无效的来源执行状态：{normalized_status}")
    normalized_source = source_id.strip() if isinstance(source_id, str) and source_id.strip() else None
    normalized_q = q.strip() if isinstance(q, str) and q.strip() else None
    if hasattr(repo, "subdomain_run_sources_page"):
        rows, total, summary = await repo.subdomain_run_sources_page(
            run_id,
            limit=limit,
            offset=offset,
            status=normalized_status,
            source_id=normalized_source,
            q=normalized_q,
        )
    else:
        all_rows = [dict(row) for row in await repo.subdomain_run_sources(run_id)]
        rows, total, summary = _filter_and_summarize_source_rows(
            all_rows,
            limit=limit,
            offset=offset,
            status=normalized_status,
            source_id=normalized_source,
            q=normalized_q,
        )
    return {
        "run_id": str(run_id),
        "items": [dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "summary": summary,
    }
