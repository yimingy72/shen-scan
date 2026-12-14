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


@router.get("/api/v1/subdomain-runs/{run_id}/sources")
async def run_sources(run_id: UUID):
    repo = store()
    if not await repo.get_subdomain_run(run_id):
        return JSONResponse(status_code=404, content={"detail": "子域名查询记录不存在", "error": {
            "code": "RUN_NOT_FOUND", "message": "子域名查询记录不存在", "field": None,
            "retryable": False, "retry_after_ms": None}})
    return {"run_id": str(run_id), "items": [dict(row) for row in await repo.subdomain_run_sources(run_id)]}
