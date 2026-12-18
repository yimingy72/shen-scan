from __future__ import annotations

import asyncio
import hmac
import json
import logging
import math
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, AsyncIterator
from urllib.parse import urlsplit
from uuid import UUID

import httpx

import asyncpg
from fastapi import FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles

from app.collector import RunSpec, collect_run, format_run_error
from app.routes_overview import overview_router, api_error
from app.event_hub import (
    COLLECTION_EVENTS_CHANNEL,
    SUBDOMAIN_EVENTS_CHANNEL,
    EventSubscription,
    PostgresEventHub,
)
from app.models import (
    CollectionRequest,
    IcpDomainRun,
    HistoryListResponse,
    HistoryItem,
    IcpDomainRunListResponse,
    IcpRow,
    IcpRetryRequest,
    IcpCompaniesResponse,
    ManualProxyRequest,
    ManualProxyCleanupRequest,
    ManualProxyDeleteRequest,
    ManualProxyImportRequest,
    ManualProxyImportResponse,
    ManualProxyProbeAllRequest,
    ManualProxyTestResponse,
    ManualProxyView,
    HunterBalanceView,
    HunterQueryList,
    HunterQueryRequest,
    HunterQueryRunResponse,
    HunterQueryView,
    ProxyPoolBatchDeleteRequest,
    ProxyPoolCleanupRequest,
    ProxyPoolManualRequest,
    ProxyPoolManualResponse,
    ProxyPoolNodeList,
    ProxyPoolNodeTestResponse,
    ProxyPoolNodeView,
    ProxyPoolProbeAllRequest,
    ProxyPoolProbeRequest,
    ProxyPoolProbeResponse,
    ProxyPoolSettingsRequest,
    ProxyPoolSettingsView,
    ProxyPoolSummaryResponse,
    ProxyProbeStatusResponse,
    InvestmentRow,
    QueryResponse,
    RelationshipItem,
    ResultItem,
    ResultsResponse,
    RunDetail,
    RunListResponse,
    RunSummary,
    SettingsResponse,
    SubdomainApiSettingsRequest,
    SubdomainApiSettingsView,
    SubdomainResultItem,
    SubdomainResultsResponse,
    SubdomainRunListResponse,
    SubdomainRunRequest,
    SubdomainRunSummary,
    SUBDOMAIN_DOMAINS_PREVIEW_LIMIT,
    ShareholderRow,
)
from app.providers.names import normalize_providers, provider_label
from app.providers.registry import build_providers
from app.providers.tianyancha import configure_investment_budget
from app.repository import Repository, create_pool
from app.proxy_pool import (
    ProxyPoolError, manual_proxy_url, parse_proxy_batch, parse_proxy_url, redact_proxy_error,
    redact_proxy_url, require_proxy_urls, proxy_pool_notice,
    requires_generic_probe,
    ICP_PROBE_URL,
    PROXY_DEAD_RECOVERY_SECONDS,
    PROXY_STATUS_DEAD,
    probe_icp_proxy,
)
from app.hunter import mask_hunter_key
from app.hunter_proxy_pool import (
    HunterProxyPoolError,
    HunterProxyPoolService,
    probe_job_manager,
    spawn_background,
)
from app.icp_budget import IcpProxyCooling, IcpSharedRateLimited, SharedIcpLimiter, icp_http_request
from app.settings import settings
from app.subdomains import normalize_domains, registrable_domain
from app import routes_proxy_sources
from app.routes_subdomain_sources import router as subdomain_sources_router, error_response, safe_validation_error
from app.subdomain_engine.base import SourceFailure

logger = logging.getLogger(__name__)


def _collection_resume_cursors(
    last_event_id: str | None,
    relationship_cursor: int,
    result_cursor: int,
) -> tuple[int, int]:
    if not last_event_id:
        return relationship_cursor, result_cursor
    try:
        relationship, result = last_event_id.split(":", 1)
        return (
            max(relationship_cursor, int(relationship), 0),
            max(result_cursor, int(result), 0),
        )
    except (TypeError, ValueError):
        return relationship_cursor, result_cursor


def _resume_cursor(last_event_id: str | None, cursor: int) -> int:
    if not last_event_id:
        return cursor
    try:
        return max(cursor, int(last_event_id), 0)
    except (TypeError, ValueError):
        return cursor


class DeleteRunsRequest(BaseModel):
    ids: list[UUID] = Field(min_length=1)


class HistoryDeleteItem(BaseModel):
    id: UUID
    kind: str


class DeleteHistoryRequest(BaseModel):
    items: list[HistoryDeleteItem] = Field(min_length=1)


def _manual_proxy_view(row: dict) -> ManualProxyView:
    return ManualProxyView(
        id=row["id"],
        scheme=str(row.get("scheme") or "http"),
        host=str(row.get("host") or ""),
        region_hint=str(row.get("region_hint") or "unknown"),
        tyc_ok=bool(row.get("tyc_ok")),
        tyc_checked_at=row.get("tyc_checked_at"),
        port=int(row.get("port") or 0),
        username=str(row.get("username") or ""),
        has_password=bool(str(row.get("password") or "")),
        egress_ip=str(row["egress_ip"]) if row.get("egress_ip") else None,
        egress_checked_at=row.get("egress_checked_at"),
        enabled=bool(row.get("enabled")),
        status=str(row.get("status") or "configured"),
        latency_ms=int(row["latency_ms"]) if row.get("latency_ms") is not None else None,
        failure_count=int(row.get("failure_count") or 0),
        cooldown_seconds=float(row.get("cooldown_seconds") or 0.0),
        last_error=redact_proxy_error(ValueError(str(row.get("last_error") or ""))) if row.get("last_error") else "",
        last_tested_at=row.get("last_tested_at"),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _proxy_url_has_username(value: str) -> bool:
    """Whether the submitted URL explicitly carries userinfo (even empty)."""
    raw = str(value or "").strip()
    try:
        parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
    except ValueError:
        return False
    return parsed.username is not None


def _parse_manual_proxy(value: str) -> dict[str, object]:
    try:
        parsed = parse_proxy_url(value)
        if parsed["scheme"] == "socks4":
            raise ValueError("SOCKS4 请添加到通用代理池，不支持 ICP/YMICP 手动入口")
        return parsed
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


# A temporary inability to prove health (shared 429, entry cooldown, limiter
# outage) must never delete a just-imported proxy. Only an explicit business
# failure is grounds for removing a new node.
_IMPORT_DELETE_STATUSES = {400, 404, 502}
_IMPORT_DEFER_STATUSES = {409, 429, 503}


def _manual_proxy_error(exc: Exception) -> str:
    return redact_proxy_error(exc)


def _require_query_proxies(config: dict) -> None:
    try:
        require_proxy_urls(config)
    except ProxyPoolError as exc:
        raise HTTPException(400, str(exc)) from exc


def settings_view(config: dict) -> SettingsResponse:
    from app.scan_telemetry import proxy_summary
    api = config.get("subdomain_api") or {}
    return SettingsResponse(
        manual_proxies=[_manual_proxy_view(row) for row in config.get("manual_proxies") or []],
        proxy_pool="manual",
        proxy_pool_notice=proxy_pool_notice(config),
        proxy_summary=proxy_summary(config),
        subdomain_api=SubdomainApiSettingsView(
            fofa_email=str(api.get("fofa_email") or ""),
            has_fofa_key=bool(str(api.get("fofa_key") or "").strip()),
            has_hunter_key=bool(str(api.get("hunter_key") or "").strip()),
            updated_at=api.get("updated_at"),
        ),
    )


def _proxy_pool_node_view(row: dict) -> ProxyPoolNodeView:
    raw_url = str(row.get("url") or "")
    return ProxyPoolNodeView(
        id=row["id"],
        url=redact_proxy_url(raw_url),
        scheme=str(row.get("scheme") or "http"),
        source=str(row.get("source") or "hunter"),
        hunter_query=str(row.get("hunter_query") or ""),
        status=str(row.get("status") or "probing"),
        latency_ms=int(row["latency_ms"]) if row.get("latency_ms") is not None else None,
        success_count=int(row.get("success_count") or 0),
        fail_count=int(row.get("fail_count") or 0),
        last_probe_at=row.get("last_probe_at"),
        last_ok_at=row.get("last_ok_at"),
        last_error=redact_proxy_error(ValueError(str(row.get("last_error") or ""))) if row.get("last_error") else "",
        created_at=row["created_at"],
        disabled_at=row.get("disabled_at"),
        has_credentials=("@" in raw_url),
        sources=list(row.get("sources") or [row.get("source") or "hunter"]),
        region=row.get("region") or "unknown",
        capabilities=row.get("capabilities") or {},
        stage1_ok=row.get("stage1_ok"),
        tls_ok=row.get("tls_ok"),
        approved=row.get("approved", False),
    )


def _hunter_query_view(row: dict) -> HunterQueryView:
    running_at = row.get("running_at")
    running = bool(
        isinstance(running_at, datetime)
        and (datetime.now(timezone.utc) - running_at).total_seconds() < 15 * 60
    )
    return HunterQueryView(
        id=row["id"],
        syntax=str(row.get("syntax") or ""),
        label=str(row.get("label") or ""),
        page_size=int(row.get("page_size") or 10),
        pages=int(row.get("pages") or 1),
        enabled=bool(row.get("enabled")),
        running=running,
        last_run_at=row.get("last_run_at"),
        last_hit_count=int(row.get("last_hit_count") or 0),
        last_total=int(row.get("last_total") or 0),
        last_error=str(row.get("last_error") or ""),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _proxy_pool_settings_view(data: dict) -> ProxyPoolSettingsView:
    from app.settings import (
        resolve_allow_direct_bootstrap,
        resolve_hunter_egress_mode,
        resolve_hunter_source_daily_max_points,
    )

    key = str(data.get("hunter_key") or "")
    return ProxyPoolSettingsView(
        hunter_key_masked="",
        has_hunter_key=bool(key.strip()),
        fetch_interval_seconds=int(data.get("fetch_interval_seconds") or 86400),
        probe_interval_seconds=int(data.get("probe_interval_seconds") or 21600),
        probe_concurrency=int(data.get("probe_concurrency") or 20),
        failure_threshold=int(data.get("failure_threshold") or 3),
        cleanup_days=int(data.get("cleanup_days") or 7),
        hunter_source_daily_max_points=resolve_hunter_source_daily_max_points(data),
        hunter_egress_mode=resolve_hunter_egress_mode(data),
        allow_direct_bootstrap=resolve_allow_direct_bootstrap(data),
        last_fetch_at=data.get("last_fetch_at"),
        last_probe_at=data.get("last_probe_at"),
        last_error=str(data.get("last_error") or ""),
        updated_at=data.get("updated_at"),
    )


SSE_NOTIFICATION_TIMEOUT_SECONDS = 15.0
SSE_POLL_FALLBACK_SECONDS = 0.75

pool: asyncpg.Pool | None = None
repo: Repository | None = None
event_hub: PostgresEventHub | None = None


@asynccontextmanager
async def _subscribe_run_events(
    channel: str, run_id: UUID
) -> AsyncIterator[EventSubscription | None]:
    hub = event_hub
    if hub is None:
        yield None
        return
    async with hub.subscribe(channel, run_id) as subscription:
        yield subscription


async def _wait_for_run_event(subscription: EventSubscription | None) -> None:
    if subscription is None:
        await asyncio.sleep(SSE_POLL_FALLBACK_SECONDS)
        return
    await subscription.wait(SSE_NOTIFICATION_TIMEOUT_SECONDS)


def current_repo() -> Repository:
    if repo is None:
        raise HTTPException(503, "database is not ready")
    return repo


def _providers_of(row: asyncpg.Record) -> list[str]:
    values = row.get("providers") if "providers" in row.keys() else None
    if isinstance(values, list):
        return normalize_providers(values)
    return normalize_providers([row["provider"]])


def run_summary(row: asyncpg.Record) -> RunSummary:
    providers = _providers_of(row)
    return RunSummary(
        id=row["id"], keyword=row["keyword"],
        provider=providers[0] if providers else row["provider"],
        providers=providers,
        depth=row["depth"], holding_percent=row["holding_percent"], include_branches=row["include_branches"],
        fields=row["fields"], status=row["status"], attempts=row["attempts"],
        progress=row["progress"], total=row["total"],
        icp_cache_hits=(row["icp_cache_hits"] if "icp_cache_hits" in row.keys() else 0),
        icp_live_queries=(row["icp_live_queries"] if "icp_live_queries" in row.keys() else 0),
        icp_retry_of=row.get('icp_retry_of'),
        error=row["error"],
        created_at=row["created_at"], started_at=row["started_at"], finished_at=row["finished_at"],
    )


def _source_from(payload) -> str:
    if isinstance(payload, dict) and payload.get("source"):
        return provider_label(str(payload["source"]))
    return "天眼查"


SOURCE_ORDER = ("天眼查",)


def _merge_sources(*values: str) -> str:
    names: list[str] = []
    for value in values:
        for part in str(value).replace(",", "、").split("、"):
            label = provider_label(part.strip()) if part.strip() else ""
            if label and label not in names:
                names.append(label)
    return "、".join(sorted(names, key=lambda name: SOURCE_ORDER.index(name) if name in SOURCE_ORDER else len(SOURCE_ORDER)))


def _merge_investments(rows: list[InvestmentRow]) -> list[InvestmentRow]:
    grouped: dict[tuple, InvestmentRow] = {}
    for item in rows:
        key = (item.parent_name, item.child_name, item.depth, item.holding_percent)
        current = grouped.get(key)
        if current is None:
            grouped[key] = item.model_copy(update={"source": provider_label(item.source)})
        else:
            grouped[key] = current.model_copy(update={"source": _merge_sources(current.source, item.source)})
    return list(grouped.values())


def relationship_item(row: asyncpg.Record) -> RelationshipItem:
    payload = row["raw_payload"] if "raw_payload" in row.keys() else {}
    data = dict(row)
    data.pop("raw_payload", None)
    data["source"] = _source_from(payload)
    data["holding_unknown"] = data.get("holding_percent") is None
    return RelationshipItem(**data)


def subdomain_run_summary(
    row: asyncpg.Record,
    *,
    domains_preview_limit: int | None = None,
) -> SubdomainRunSummary:
    title = str(row["title"] if "title" in row.keys() else "").strip()
    full_domains = list(row["domains"] or [])
    domain_count = len(full_domains)
    domains = (
        full_domains[:domains_preview_limit]
        if domains_preview_limit is not None
        else full_domains
    )
    if not title:
        title = full_domains[0] if full_domains else "子域名查询"
    return SubdomainRunSummary(
        id=row["id"],
        title=title,
        domains=domains,
        domain_count=domain_count,
        source_run_ids=list(row["source_run_ids"] or []),
        options=dict(row["options"] or {}),
        status=row["status"],
        phase=row["phase"],
        attempts=row["attempts"],
        progress=row["progress"],
        total=row["total"],
        discovered=row["discovered"],
        warnings=list(row["warnings"] or []),
        error=row["error"],
        created_at=row["created_at"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        selected_sources=list(row.get("selected_sources") or []),
        skipped_sources=list(row.get("skipped_sources") or []),
    )


def subdomain_result_item(row: asyncpg.Record) -> SubdomainResultItem:
    return SubdomainResultItem(
        id=row["id"], run_id=row["run_id"],
        stream_seq=int(row["stream_seq"]) if "stream_seq" in row else 0,
        root_domain=row["root_domain"], hostname=row["hostname"],
        ips=list(row["ips"] or []),
        canonical_name=row["canonical_name"], dns_status=row["dns_status"],
        wildcard=row["wildcard"], http_url=row["http_url"],
        http_status=row["http_status"], title=row["title"],
        sources=list(row["sources"] or []), discovered_at=row["discovered_at"],
        cdn=row.get("cdn"), wildcard_reason=row.get("wildcard_reason"),
    )


def parse_stored_request(raw: dict) -> CollectionRequest:
    payload = dict(raw)
    if payload.get("provider") == "tianyancha-anonymous":
        payload["provider"] = "tianyancha"
    if "providers" not in payload:
        payload["providers"] = normalize_providers([payload.get("provider") or "tianyancha"])
    payload.setdefault("fields", ["invest"])
    payload.setdefault("kind", "enterprise")
    return CollectionRequest.model_validate(payload)


def frontend_dir() -> Path:
    here = Path(__file__).resolve()
    for candidate in (
        here.parent.parent / "frontend" / "dist",
        here.parent.parent.parent / "frontend" / "dist",
    ):
        if candidate.exists():
            return candidate
    return here.parent.parent / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_: FastAPI):
    global pool, repo, event_hub
    pool = await create_pool(
        settings.database_url,
        min_size=settings.database_pool_min_size,
        max_size=settings.database_pool_max_size,
    )
    repo = Repository(pool, Path(__file__).parent.parent / "migrations")
    await repo.migrate()
    # The investment quota is charged per exit IP, so API and worker must
    # share one PostgreSQL window instead of each owning 50/minute.
    configure_investment_budget(pool)
    event_hub = PostgresEventHub(pool)
    try:
        await event_hub.start()
    except Exception:  # noqa: BLE001 - SSE retains a polling fallback
        logger.exception("PostgreSQL 事件监听启动失败，SSE 将回退为短轮询")
        event_hub = None
    try:
        yield
    finally:
        await probe_job_manager.shutdown()
        hub = event_hub
        event_hub = None
        if hub is not None:
            await hub.close()
        configure_investment_budget(None)
        await pool.close()
        pool = None
        repo = None


app = FastAPI(title="信息收集工作台 API", version="0.1.0", lifespan=lifespan)
app.include_router(overview_router)
app.include_router(routes_proxy_sources.router)
app.include_router(subdomain_sources_router)
app.add_exception_handler(RequestValidationError, safe_validation_error)


@app.exception_handler(SourceFailure)
async def source_failure_handler(request, exc):
    return error_response(exc)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _internal_proxy_secret() -> str:
    if "ICW_INTERNAL_PROXY_SECRET" in os.environ:
        return os.environ["ICW_INTERNAL_PROXY_SECRET"].strip()
    return settings.icw_internal_proxy_secret.strip()


@app.middleware("http")
async def enforce_internal_proxy_auth(request: Request, call_next):
    from app.proxy_inventory_access import is_inventory_admin

    if is_inventory_admin(request):
        return await call_next(request)
    secret = _internal_proxy_secret()
    if secret:
        path = request.url.path
        provided = request.headers.get("X-Shen-Internal-Auth", "")
        authorized = bool(provided) and hmac.compare_digest(
            provided.encode("utf-8"),
            secret.encode("utf-8"),
        )
        if path == "/api/health":
            client_host = request.client.host if request.client else ""
            if not authorized and client_host not in {"127.0.0.1", "::1"}:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "internal proxy authentication required"},
                )
        elif path == "/api/v1" or path.startswith("/api/v1/"):
            if not authorized:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "internal proxy authentication required"},
                )
    return await call_next(request)


@app.get("/api/health")
async def health() -> dict[str, object]:
    if pool is None:
        raise HTTPException(503, "database is not ready")
    await pool.fetchval("SELECT 1")
    # Read-only availability probe: never decrypt stored ciphertext and never
    # return any key material. A missing optional credential key is not a
    # process failure; it only disables FOFA/Hunter source configuration.
    from app.subdomain_sources import credentials_key_available
    return {"status": "ok", "credentials_key_ok": credentials_key_available()}


@app.post("/api/v1/collection-runs", response_model=RunSummary, status_code=201)
async def create_run(request: CollectionRequest) -> RunSummary:
    _require_query_proxies(await current_repo().get_runtime_config())
    created = await current_repo().create_run(json.loads(request.model_dump_json()))
    row = await current_repo().get_run(created)
    return run_summary(row)


@app.post("/api/v1/queries", response_model=QueryResponse)
async def run_query(request: CollectionRequest) -> QueryResponse:
    store = current_repo()
    config = await store.get_runtime_config()
    _require_query_proxies(config)
    providers = build_providers(request.providers, config, store.get_proxy_runtime_config)
    payload = json.loads(request.model_dump_json())
    run_id = await store.create_run(payload)
    await store.start_sync(run_id)
    errors: list[str] = []
    try:
        spec = RunSpec(
            id=run_id, keyword=request.keyword, depth=request.depth,
            holding_percent=float(request.holding_percent), fields=request.fields,
            providers=list(request.providers),
        )
        errors.extend(await collect_run(store, providers, spec))
        status = "partial" if errors else "succeeded"
        await store.finish(run_id, status, format_run_error(errors))
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        has_results = await store.has_results(run_id)
        await store.finish(run_id, "partial" if has_results else "failed", format_run_error([str(exc)]))
        if not has_results:
            raise HTTPException(502, str(exc)) from exc
    finally:
        for provider in providers:
            close = getattr(provider, "close", None)
            if close:
                await close()
    return await query_view(run_id)


async def query_view(run_id: UUID, extra_errors: list[str] | None = None) -> QueryResponse:
    row = await current_repo().get_run(run_id)
    if row is None:
        raise HTTPException(404, "run not found")
    # Capture cursors before loading the snapshot. Rows committed after this
    # point may appear in both the snapshot and the event stream, which the
    # frontend safely deduplicates. Capturing them afterwards could skip a row
    # committed between the snapshot queries and the cursor query.
    store = current_repo()
    relationship_cursor, result_cursor = await store.collection_event_cursors(run_id)
    # Historical/query detail pages must not silently truncate investments or
    # ICP rows. The results endpoint remains paginated; this view is the
    # complete payload used by the detail screen and export action.
    if getattr(store, "all_collection_rows", None) is not None:
        rels, icp_rows = await store.all_collection_rows(run_id)
    else:
        _, rels, _, _ = await store.results(run_id, None, 0, 0, None, 0)
        icp_rows, _, _, _ = await store.results(run_id, "icp", 0, 0, 0, 0)
    investments = _merge_investments([
        InvestmentRow(
            parent_name=item["parent_name"], child_name=item["child_name"],
            holding_percent=item["holding_percent"],
            holding_unknown=item["holding_percent"] is None,
            depth=item["depth"],
            source=_source_from(item["raw_payload"] if "raw_payload" in item.keys() else {}),
        )
        for item in rels
    ])
    icp_records = [
        IcpRow(
            unit_name=item["payload"].get("unit_name") or item["entity_name"],
            main_licence=item["payload"].get("main_licence") or "",
            service_licence=item["payload"].get("service_licence") or "",
            domain=item["payload"].get("domain") or "",
            nature_name=item["payload"].get("nature_name") or "",
            update_time=item["payload"].get("update_time") or "",
            source=item["payload"].get("source") or "ICP备案",
        )
        for item in icp_rows
    ]
    shareholders: list[ShareholderRow] = []
    errors: list[str] = []
    for part in extra_errors or []:
        if part and part not in errors:
            errors.append(part)
    if row["error"]:
        # Per-company ICP outcomes have their own complete, paginated list.
        for part in str(row["error"]).split("ICP备案",1)[0].strip('；').split("；"):
            if part and part not in errors:
                errors.append(part)
    unknown_holding_percent_count = sum(
        1 for item in investments if item.holding_percent is None
    )
    return QueryResponse(
        run=run_summary(row),
        investments=investments,
        shareholders=shareholders,
        icp_records=icp_records,
        source_errors=errors,
        unknown_holding_percent_count=unknown_holding_percent_count,
        relationship_cursor=relationship_cursor,
        result_cursor=result_cursor,
    )


@app.get("/api/v1/queries/{run_id}", response_model=QueryResponse)
async def get_query(run_id: UUID) -> QueryResponse:
    return await query_view(run_id)


@app.get('/api/v1/collection-runs/{run_id}/icp-companies',response_model=IcpCompaniesResponse)
async def list_icp_companies(
    run_id: UUID, view: str = Query('missing',pattern='^(all|missing|pending|empty)$'),
    limit: int = Query(50,ge=1,le=200), offset: int = Query(0,ge=0),
) -> IcpCompaniesResponse:
    store = current_repo()
    if await store.get_run(run_id) is None:
        raise HTTPException(404,'任务不存在')
    return IcpCompaniesResponse(**await store.icp_companies(run_id,view,limit,offset))


@app.post('/api/v1/collection-runs/{run_id}/retry-icp',response_model=RunSummary,status_code=201)
async def retry_icp(run_id: UUID, request: IcpRetryRequest) -> RunSummary:
    store = current_repo()
    _require_query_proxies(await store.get_runtime_config())
    if await store.get_run(run_id) is None:
        raise HTTPException(404,'任务不存在')
    await store.icp_companies(run_id,'all',1,0)
    try:
        child_id = await store.create_icp_retry(run_id,request.company_names)
    except ValueError as exc:
        raise HTTPException(409,str(exc)) from exc
    return run_summary(await store.get_run(child_id))


@app.get("/api/v1/history", response_model=HistoryListResponse)
async def list_history(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    keyword: str = Query("", max_length=200),
    status: str = Query("", max_length=32),
    kind: str = Query("", max_length=32),
) -> HistoryListResponse:
    if kind and kind not in {"collection", "subdomain"}:
        raise HTTPException(400, "kind 仅支持 collection 或 subdomain")
    rows, total = await current_repo().list_history(limit, offset, keyword, status, kind)
    return HistoryListResponse(
        items=[
            HistoryItem(
                id=row["id"],
                kind=row["kind"],
                title=row["title"],
                status=row["status"],
                created_at=row["created_at"],
                started_at=row["started_at"],
                finished_at=row["finished_at"],
                summary=dict(row["summary"] or {}),
            )
            for row in rows
        ],
        total=total,
    )


@app.post("/api/v1/history/batch-delete")
async def delete_history(request: DeleteHistoryRequest) -> dict[str, int]:
    items: list[tuple[str, UUID]] = []
    for item in request.items:
        if item.kind not in {"collection", "subdomain"}:
            raise HTTPException(400, "kind 仅支持 collection 或 subdomain")
        items.append((item.kind, item.id))
    deleted = await current_repo().delete_history(items)
    return {"deleted": deleted}


@app.get("/api/v1/collection-runs", response_model=RunListResponse)
async def list_runs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    keyword: str = Query("", max_length=200),
    status: str = Query("", max_length=32),
) -> RunListResponse:
    rows, total = await current_repo().list_runs(limit, offset, keyword, status)
    return RunListResponse(items=[run_summary(row) for row in rows], total=total)



@app.post("/api/v1/collection-runs/batch-delete")
async def delete_runs(request: DeleteRunsRequest) -> dict[str, int]:
    deleted = await current_repo().delete_runs(request.ids)
    return {"deleted": deleted}


@app.post("/api/v1/collection-runs/{run_id}/cancel", response_model=RunSummary)
async def cancel_collection_run(run_id: UUID) -> RunSummary:
    store = current_repo()
    row = await store.cancel_run(run_id)
    if row is not None:
        return run_summary(row)
    existing = await store.get_run(run_id)
    if existing is None:
        raise HTTPException(404, "run not found")
    return run_summary(existing)


@app.delete("/api/v1/collection-runs/{run_id}")
async def delete_run(run_id: UUID) -> dict[str, int]:
    deleted = await current_repo().delete_runs([run_id])
    if not deleted:
        raise HTTPException(404, "run not found")
    return {"deleted": deleted}


@app.get("/api/v1/collection-runs/{run_id}", response_model=RunDetail)
async def get_run(run_id: UUID) -> RunDetail:
    row = await current_repo().get_run(run_id)
    if row is None:
        raise HTTPException(404, "run not found")
    summary = run_summary(row)
    request = parse_stored_request(row["request"] if isinstance(row["request"], dict) else {"keyword": row["keyword"]})
    return RunDetail(**summary.model_dump(), request=request)


@app.get("/api/v1/collection-runs/{run_id}/results", response_model=ResultsResponse)
async def get_results(
    run_id: UUID,
    category: str | None = Query(None, pattern="^(company_selection|invest|partner|icp)$"),
    limit: int = Query(20, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    relationship_limit: int = Query(20, ge=1, le=1000),
    relationship_offset: int = Query(0, ge=0),
) -> ResultsResponse:
    if await current_repo().get_run(run_id) is None:
        raise HTTPException(404, "run not found")
    rows, rels, result_count, rel_count = await current_repo().results(
        run_id, category, limit, offset, relationship_limit, relationship_offset
    )
    return ResultsResponse(
        run_id=run_id,
        results=[ResultItem(**dict(row)) for row in rows],
        relationships=[relationship_item(row) for row in rels],
        total_results=result_count,
        total_relationships=rel_count,
    )


@app.get("/api/v1/collection-runs/{run_id}/events")
async def stream_collection_results(
    run_id: UUID,
    relationship_cursor: int = Query(0, ge=0),
    result_cursor: int = Query(0, ge=0),
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> StreamingResponse:
    store = current_repo()
    initial_run = await store.get_run(run_id)
    if initial_run is None:
        raise HTTPException(404, "run not found")
    resume_relationship_cursor, resume_result_cursor = _collection_resume_cursors(
        last_event_id, relationship_cursor, result_cursor
    )

    async def events():
        rel_cursor = resume_relationship_cursor
        icp_cursor = resume_result_cursor
        last_progress = ""
        terminal_snapshot = initial_run["status"] in {"succeeded", "partial", "failed", "cancelled"}
        # Subscribe before the first event query. A commit racing with that read
        # either lands in the cursor query or leaves a queued wake-up signal.
        async with _subscribe_run_events(
            COLLECTION_EVENTS_CHANNEL, run_id
        ) as subscription:
            while True:
                relationships, icp_results = await store.collection_events_after(
                    run_id, rel_cursor, icp_cursor, 1000
                )
                investments: list[dict[str, Any]] = []
                icp_records: list[dict[str, Any]] = []
                for item in relationships:
                    rel_cursor = max(rel_cursor, int(item["stream_seq"] or 0))
                    investments.append(
                        InvestmentRow(
                            parent_name=item["parent_name"],
                            child_name=item["child_name"],
                            holding_percent=item["holding_percent"],
                            holding_unknown=item["holding_percent"] is None,
                            depth=item["depth"],
                            source=_source_from(item["raw_payload"]),
                        ).model_dump(mode="json")
                    )
                for item in icp_results:
                    icp_cursor = max(icp_cursor, int(item["stream_seq"] or 0))
                    payload = item["payload"] or {}
                    icp_records.append(
                        IcpRow(
                            unit_name=payload.get("unit_name") or item["entity_name"],
                            main_licence=payload.get("main_licence") or "",
                            service_licence=payload.get("service_licence") or "",
                            domain=payload.get("domain") or "",
                            nature_name=payload.get("nature_name") or "",
                            update_time=payload.get("update_time") or "",
                            source=payload.get("source") or "ICP备案",
                        ).model_dump(mode="json")
                    )
                if investments or icp_records:
                    payload = json.dumps(
                        {
                            "relationship_cursor": rel_cursor,
                            "result_cursor": icp_cursor,
                            "investments": investments,
                            "icp_records": icp_records,
                        },
                        ensure_ascii=False,
                    )
                    yield f"id: {rel_cursor}:{icp_cursor}\nevent: delta\ndata: {payload}\n\n"

                run = await store.get_run(run_id)
                if run is None:
                    yield 'event: error\ndata: {"detail":"记录已删除"}\n\n'
                    return
                summary = run_summary(run)
                progress = summary.model_dump_json()
                if progress != last_progress:
                    yield f"id: {rel_cursor}:{icp_cursor}\nevent: progress\ndata: {progress}\n\n"
                    last_progress = progress
                if summary.status in {"succeeded", "partial", "failed", "cancelled"}:
                    if not terminal_snapshot:
                        # Sequence allocation precedes commit. Reconcile the
                        # authoritative terminal snapshot for late low IDs.
                        rel_cursor = icp_cursor = 0
                        terminal_snapshot = True
                        continue
                    if relationships or icp_results:
                        continue
                    final = summary.model_dump(mode="json")
                    final["final_watermark"] = {"relationship_cursor": rel_cursor, "result_cursor": icp_cursor}
                    yield f"id: {rel_cursor}:{icp_cursor}\nevent: done\ndata: {json.dumps(final, ensure_ascii=False)}\n\n"
                    return
                if len(relationships) == 1000 or len(icp_results) == 1000:
                    continue
                yield ": keepalive\n\n"
                await _wait_for_run_event(subscription)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/v1/subdomain-runs", response_model=SubdomainRunSummary, status_code=201)
async def create_subdomain_run(request: SubdomainRunRequest) -> SubdomainRunSummary:
    store = current_repo()
    config = await store.get_runtime_config()
    from app.subdomain_engine.transport import proxy_routes
    if not proxy_routes(config, "pool"):
        raise HTTPException(400, "没有可用代理，请先配置并检测成功至少一个通用代理")
    source_run_ids = list(dict.fromkeys(request.source_run_ids))
    values = list(request.domains)
    if not values and source_run_ids:
        # API callers may submit only an ICP run id. Ignore malformed legacy
        # domain values instead of making every valid domain in that record fail.
        seen_values: set[str] = set()
        for value in await store.icp_domains_for_runs(source_run_ids):
            try:
                domain = registrable_domain(value)
            except ValueError:
                continue
            if domain not in seen_values:
                seen_values.add(domain)
                values.append(domain)
    try:
        # Preserve explicit child-domain scope instead of silently broadening
        # it to the registrable parent; keep normalize_domains export intact.
        from app.subdomains import normalize_domain
        domains = list(dict.fromkeys(normalize_domain(v) for v in values))
        if not domains:
            raise ValueError("请至少输入一个有效域名")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    title = ""
    if source_run_ids:
        source_runs = [
            await store.get_run(run_id)
            for run_id in source_run_ids
        ]
        keywords = []
        for source in source_runs:
            if source is None:
                continue
            keyword = str(source["keyword"] or "").strip()
            if keyword and keyword not in keywords:
                keywords.append(keyword)
        if len(keywords) == 1:
            title = f"{keywords[0]} {len(domains)} 个主域名"
        elif keywords:
            title = f"{keywords[0]} 等 {len(keywords)} 家企业 {len(domains)} 个主域名"
    if not title:
        title = domains[0] if len(domains) == 1 else f"{domains[0]} 等 {len(domains)} 个主域名"
    row = await store.create_subdomain_run(
        domains, source_run_ids, request.options.model_dump(), title=title
    )
    if hasattr(store, "get_subdomain_source_settings"):
        from app.subdomain_sources import SubdomainSourceService
        selected, skipped = await SubdomainSourceService(store).select(request.options.model_dump())
        await store.set_subdomain_source_selection(row["id"], selected, skipped)
        row = {**dict(row), "selected_sources": selected, "skipped_sources": skipped}
    return subdomain_run_summary(row)


@app.get("/api/v1/subdomain-runs", response_model=SubdomainRunListResponse)
async def list_subdomain_runs(
    limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)
) -> SubdomainRunListResponse:
    rows, total = await current_repo().list_subdomain_runs(limit, offset)
    return SubdomainRunListResponse(
        items=[
            subdomain_run_summary(row, domains_preview_limit=SUBDOMAIN_DOMAINS_PREVIEW_LIMIT)
            for row in rows
        ],
        total=total,
    )


@app.get("/api/v1/subdomain-runs/{run_id}", response_model=SubdomainRunSummary)
async def get_subdomain_run(run_id: UUID) -> SubdomainRunSummary:
    row = await current_repo().get_subdomain_run(run_id)
    if row is None:
        raise HTTPException(404, "子域名查询记录不存在")
    return subdomain_run_summary(row)


@app.post("/api/v1/subdomain-runs/{run_id}/cancel", response_model=SubdomainRunSummary)
async def cancel_subdomain_run(run_id: UUID) -> SubdomainRunSummary:
    store = current_repo()
    row = await store.cancel_subdomain_run(run_id)
    if row is not None:
        return subdomain_run_summary(row)
    existing = await store.get_subdomain_run(run_id)
    if existing is None:
        raise HTTPException(404, "子域名查询记录不存在")
    return subdomain_run_summary(existing)


@app.get(
    "/api/v1/subdomain-runs/{run_id}/results", response_model=SubdomainResultsResponse
)
async def get_subdomain_results(
    run_id: UUID,
    limit: int = Query(200, ge=1, le=2000),
    offset: int = Query(0, ge=0),
    after_id: int | None = Query(None, ge=0),
    keyword: str = Query("", max_length=253),
    view: str = Query("all", pattern="^(all|web|wildcard)$"),
    source: str = "",
    http_alive: str = Query("all", pattern="^(all|alive|dead)$"),
) -> SubdomainResultsResponse:
    if await current_repo().get_subdomain_run(run_id) is None:
        raise HTTPException(404, "子域名查询记录不存在")
    filters = {}
    if source:
        filters["source"] = source
    if isinstance(http_alive, str) and http_alive != "all":
        filters["http_alive"] = http_alive
    rows, total, counts = await current_repo().subdomain_results(
        run_id, limit, offset, after_id, keyword, view, **filters)
    return SubdomainResultsResponse(
        run_id=run_id,
        items=[subdomain_result_item(row) for row in rows],
        total=total,
        counts=counts,
    )


@app.get("/api/v1/subdomain-runs/{run_id}/events")
async def stream_subdomain_results(
    run_id: UUID,
    after_seq: int = Query(0, ge=0),
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> StreamingResponse:
    store = current_repo()
    initial_run = await store.get_subdomain_run(run_id)
    if initial_run is None:
        raise HTTPException(404, "子域名查询记录不存在")
    resume_seq = _resume_cursor(last_event_id, after_seq)

    async def events():
        # stream_seq advances for both inserts and enrichment updates. Using the
        # row id here would miss the second write when HTTP probing fills in a
        # DNS-only result that was already sent to the browser.
        cursor = resume_seq
        last_progress = ""
        terminal_snapshot = initial_run["status"] in {"succeeded", "partial", "failed", "cancelled"}
        async with _subscribe_run_events(
            SUBDOMAIN_EVENTS_CHANNEL, run_id
        ) as subscription:
            while True:
                rows = await store.subdomain_events_after(run_id, cursor, 500)
                for row in rows:
                    item = subdomain_result_item(row)
                    cursor = max(cursor, item.stream_seq)
                    yield f"id: {cursor}\nevent: result\ndata: {item.model_dump_json()}\n\n"
                run = await store.get_subdomain_run(run_id)
                if run is None:
                    yield "event: error\ndata: {\"detail\":\"记录已删除\"}\n\n"
                    return
                summary = subdomain_run_summary(
                    run, domains_preview_limit=SUBDOMAIN_DOMAINS_PREVIEW_LIMIT
                )
                progress = summary.model_dump_json()
                if progress != last_progress:
                    yield f"id: {cursor}\nevent: progress\ndata: {progress}\n\n"
                    last_progress = progress
                if summary.status in {"succeeded", "partial", "failed", "cancelled"}:
                    if not terminal_snapshot:
                        cursor = 0
                        terminal_snapshot = True
                        continue
                    if rows:
                        continue
                    final = summary.model_dump(mode="json")
                    final["final_watermark"] = cursor
                    yield f"id: {cursor}\nevent: done\ndata: {json.dumps(final, ensure_ascii=False)}\n\n"
                    return
                if len(rows) == 500:
                    continue
                yield ": keepalive\n\n"
                await _wait_for_run_event(subscription)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.delete("/api/v1/subdomain-runs/{run_id}")
async def delete_subdomain_run(run_id: UUID) -> dict[str, int]:
    deleted = await current_repo().delete_subdomain_run(run_id)
    if not deleted:
        raise HTTPException(404, "子域名查询记录不存在")
    return {"deleted": deleted}


@app.get("/api/v1/icp-domain-runs", response_model=IcpDomainRunListResponse)
async def list_icp_domain_runs(limit: int = Query(100, ge=1, le=200)) -> IcpDomainRunListResponse:
    items: list[IcpDomainRun] = []
    for row in await current_repo().icp_domain_runs(limit):
        domains: list[str] = []
        for value in row["domains"] or []:
            try:
                domain = registrable_domain(str(value))
            except ValueError:
                continue
            if domain not in domains:
                domains.append(domain)
        if domains:
            items.append(IcpDomainRun(
                id=row["id"], keyword=row["keyword"], created_at=row["created_at"], domains=domains
            ))
    return IcpDomainRunListResponse(items=items)


@app.get("/api/v1/settings", response_model=SettingsResponse)
async def get_settings() -> SettingsResponse:
    return settings_view(await current_repo().get_runtime_config())


@app.post("/api/v1/settings/manual-proxies", response_model=ManualProxyView)
async def create_manual_proxy(request: ManualProxyRequest) -> ManualProxyView:
    values = _parse_manual_proxy(request.proxy_url)
    try:
        row = await current_repo().create_manual_proxy(**values, enabled=request.enabled)
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(409, "相同代理已经存在") from exc
    if request.region_hint is not None:
        await current_repo().set_manual_proxy_region(row["id"], request.region_hint)
        row = {**dict(row), "region_hint": request.region_hint}
    return _manual_proxy_view(dict(row))


@app.put("/api/v1/settings/manual-proxies/{proxy_id}", response_model=ManualProxyView)
async def update_manual_proxy(proxy_id: UUID, request: ManualProxyRequest) -> ManualProxyView:
    values = _parse_manual_proxy(request.proxy_url)
    row = await current_repo().get_manual_proxy(proxy_id)
    if row is None:
        raise HTTPException(404, "代理不存在")
    # Never infer a credential wipe from a URL that omits userinfo. The old
    # full-replacement contract turned a routine edit (or a port-only change)
    # into an empty password and took every dependent query down with it.
    new_password = str(values["password"])
    if request.clear_password:
        password: str | None = ""
    elif new_password:
        password = new_password
    elif request.keep_password:
        password = None
    else:
        password = ""
    username = str(values["username"])
    # The URL may only change host/port. Replacing the stored username with an
    # empty string would pair the preserved password with no user and build an
    # invalid ``:secret@host`` route. Preserve userinfo only when the caller did
    # not explicitly clear credentials or supply a new username.
    if (not request.clear_password and not _proxy_url_has_username(request.proxy_url)
            and (request.keep_password or new_password)):
        username = str(row.get("username") or "")
    try:
        updated = await current_repo().update_manual_proxy(
            proxy_id,
            scheme=str(values["scheme"]),
            host=str(values["host"]),
            port=int(values["port"]),
            username=username,
            password=password,
            enabled=request.enabled,
        )
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(409, "相同代理已经存在") from exc
    if updated is None:
        raise HTTPException(404, "代理不存在")
    if request.region_hint is not None:
        await current_repo().set_manual_proxy_region(proxy_id, request.region_hint)
        updated = {**dict(updated), "region_hint": request.region_hint}
    return _manual_proxy_view(dict(updated))


@app.post("/api/v1/settings/manual-proxies/batch-import", response_model=ManualProxyImportResponse)
async def import_manual_proxies(request: ManualProxyImportRequest) -> ManualProxyImportResponse:
    try:
        values, errors = parse_proxy_batch(request.content)
        if any(row["scheme"] == "socks4" for row in values):
            raise ValueError("SOCKS4 请添加到通用代理池，不支持 ICP/YMICP 手动入口")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    store = current_repo()
    before = {row["id"] for row in await store.list_manual_proxies()} if request.only_healthy else set()
    added = await store.import_manual_proxies(values, request.enabled)
    duplicates, failed_count, deferred = len(values) - added, 0, 0
    if request.only_healthy:
        urls = {manual_proxy_url(row) for row in values}
        rows = [row for row in await store.list_manual_proxies() if manual_proxy_url(dict(row)) in urls]
        semaphore = asyncio.Semaphore(8)
        async def verify(row):
            async with semaphore:
                try:
                    await test_manual_proxy(row["id"])
                    return "ok"
                except HTTPException as exc:
                    # An inconclusive test never removes or overwrites an
                    # existing operator entry.
                    if row["id"] in before:
                        return "existing"
                    if exc.status_code in _IMPORT_DEFER_STATUSES:
                        return "deferred"
                    if exc.status_code in _IMPORT_DELETE_STATUSES:
                        return "delete"
                    return "deferred"
        outcomes = await asyncio.gather(*(verify(row) for row in rows))
        failed = [row["id"] for row, outcome in zip(rows, outcomes) if outcome == "delete"]
        deferred = sum(outcome == "deferred" for outcome in outcomes)
        await store.delete_manual_proxies(failed)
        failed_count = len(failed)
        added = max(0, added - len(failed))
    notice = ""
    if deferred:
        notice = (f"{deferred} 个新代理因共享冷却或限流暂未完成测活，已保留为 configured，"
                  "请在冷却结束后重新检测（未按失败删除）。")
    return ManualProxyImportResponse(
        added=added, duplicates=duplicates, invalid=len(errors), errors=errors, failed=failed_count,
        deferred_cooldown=deferred, notice=notice,
    )


@app.post("/api/v1/settings/manual-proxies/batch-delete")
async def delete_manual_proxies(request: ManualProxyDeleteRequest) -> dict[str, int]:
    return {"deleted": await current_repo().delete_manual_proxies(list(dict.fromkeys(request.ids)))}


@app.post("/api/v1/settings/manual-proxies/cleanup")
async def cleanup_manual_proxies(request: ManualProxyCleanupRequest | None = None) -> dict[str, int]:
    req = request or ManualProxyCleanupRequest()
    return {"deleted": await current_repo().cleanup_manual_proxies(scope=req.scope)}


@app.post("/api/v1/settings/manual-proxies/probe-all", response_model=ProxyProbeStatusResponse, status_code=202)
async def probe_all_manual_proxies(request: ManualProxyProbeAllRequest | None = None) -> ProxyProbeStatusResponse:
    req = request or ManualProxyProbeAllRequest()
    store = current_repo()
    rows = [dict(row) for row in await store.list_manual_proxies()]
    effective_ids = list(dict.fromkeys(req.ids))
    keyword = (req.keyword if req.keyword is not None else req.q) or ""
    keyword = keyword.strip()
    if effective_ids:
        wanted = set(effective_ids)
        rows = [row for row in rows if row["id"] in wanted]
    else:
        if req.protocol:
            rows = [row for row in rows if str(row.get("scheme") or "") == req.protocol]
        if req.status:
            rows = [row for row in rows if str(row.get("status") or "") == req.status]
        if keyword:
            term = keyword.lower()
            rows = [
                row
                for row in rows
                if term in f"{row.get('scheme', '')} {row.get('host', '')}:{row.get('port', '')} {row.get('username', '')}".lower()
            ]
    filters = {
        key: val
        for key, val in {
            "status": req.status or None,
            "protocol": req.protocol or None,
            "keyword": keyword or None,
            "ids_count": len(effective_ids) if effective_ids else None,
        }.items()
        if val is not None
    }
    status = await probe_job_manager.start_manual_probe(
        store,
        rows,
        probe_fn=test_manual_proxy,
        filters=filters,
    )
    return ProxyProbeStatusResponse(**status)


@app.get("/api/v1/settings/manual-proxies/probe-status", response_model=ProxyProbeStatusResponse)
async def get_manual_proxy_probe_status() -> ProxyProbeStatusResponse:
    return ProxyProbeStatusResponse(**probe_job_manager.status("manual"))


@app.post("/api/v1/settings/manual-proxies/{proxy_id}/toggle", response_model=ManualProxyView)
async def toggle_manual_proxy(proxy_id: UUID) -> ManualProxyView:
    store = current_repo()
    row = await store.get_manual_proxy(proxy_id)
    if row is None:
        raise HTTPException(404, "代理不存在")
    updated = await store.update_manual_proxy(
        proxy_id,
        scheme=str(row["scheme"]),
        host=str(row["host"]),
        port=int(row["port"]),
        username=str(row["username"] or ""),
        password=str(row["password"] or ""),
        enabled=not bool(row["enabled"]),
    )
    if updated is None:
        raise HTTPException(404, "代理不存在")
    return _manual_proxy_view(dict(updated))


@app.delete("/api/v1/settings/manual-proxies/{proxy_id}")
async def delete_manual_proxy(proxy_id: UUID) -> dict[str, int]:
    deleted = await current_repo().delete_manual_proxy(proxy_id)
    if not deleted:
        raise HTTPException(404, "代理不存在")
    return {"deleted": deleted}


@app.post("/api/v1/settings/manual-proxies/{proxy_id}/test", response_model=ManualProxyTestResponse)
async def test_manual_proxy(proxy_id: UUID) -> ManualProxyTestResponse:
    store = current_repo()
    row = await store.get_manual_proxy(proxy_id)
    if row is None:
        raise HTTPException(404, "代理不存在")
    values = dict(row)
    proxy = manual_proxy_url(values)
    if not proxy:
        raise HTTPException(400, "代理配置不完整")
    from app.proxy_sources.prober import tianyancha_retry_after
    remaining = tianyancha_retry_after(values)
    if remaining:
        raise HTTPException(429, "天眼查入口仍在上游冷却中，请等待 Retry-After 后重新检测",
                            headers={"Retry-After": str(math.ceil(remaining))})
    limiter = SharedIcpLimiter(store.pool)
    try:
        await limiter.check_global()
    except IcpSharedRateLimited as exc:
        raise HTTPException(429, str(exc)) from exc
    except IcpProxyCooling as exc:
        raise HTTPException(409, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(503, "共享限流不可用，暂不能检测代理") from exc
    # A quarantined entry must stay out of routing while it is re-tested: do
    # not replace ``dead`` with the ``testing`` marker. Its current revision
    # still guards the outcome write.
    if str(values.get("status")) == PROXY_STATUS_DEAD:
        revision = values["updated_at"]
    else:
        testing = await store.set_manual_proxy_result(
            proxy_id, status="testing", latency_ms=None, error="",
        )
        if testing is None:
            raise HTTPException(404, "代理不存在")
        revision = testing["updated_at"]

    async def probe() -> int:
        async with icp_http_request("GET", ICP_PROBE_URL):
            return await probe_icp_proxy(proxy)

    try:
        elapsed = await limiter.run(f"proxy:{proxy_id}", probe)
    except IcpProxyCooling as exc:
        # Entry cooldown (shared budget or dead quarantine): restore the
        # pre-probe status and never count this as a failure.
        await store.set_manual_proxy_result(
            proxy_id,
            status=str(values.get("status") or "configured"),
            latency_ms=values.get("latency_ms"),
            error=str(exc),
            expected_updated_at=revision,
        )
        raise HTTPException(409, str(exc)) from exc
    except IcpSharedRateLimited as exc:
        # A shared 429 is an upstream throttle, not a broken proxy: restore the
        # pre-probe status and never touch enabled or failure_count. Only a
        # fresh upstream 429 may push the shared cooldown further; a passive
        # cooldown notice from another process/run must not extend it.
        if exc.upstream:
            await limiter.cooldown(None, exc.delay)
        await store.set_manual_proxy_result(
            proxy_id,
            status=str(values.get("status") or "configured"),
            latency_ms=values.get("latency_ms"),
            error="工信部接口限流，本次检测未计入失败，请等待共享冷却结束",
            expected_updated_at=revision,
        )
        raise HTTPException(429, str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        detail = _manual_proxy_error(exc)
        threshold = max(1, int(settings.proxy_disable_after_failures))
        saved = await store.record_manual_proxy_probe(
            proxy_id,
            success=False,
            latency_ms=None,
            error=detail,
            disable_after_failures=threshold,
            expected_updated_at=revision,
        )
        if saved is None:
            raise HTTPException(409, "检测期间代理配置已变更，请重新检测") from exc
        if str(saved.get("status")) == PROXY_STATUS_DEAD:
            # Quarantined: excluded from routing, but enabled stays as the user
            # set it. A successful re-test (after the cooldown) revives it.
            await limiter.cooldown(f"proxy:{proxy_id}", PROXY_DEAD_RECOVERY_SECONDS)
            raise HTTPException(
                502,
                f"代理测试失败：连续 {int(saved.get('failure_count') or threshold)} 次失败，"
                f"已达上限 {threshold} 次，已隔离 {PROXY_DEAD_RECOVERY_SECONDS:g} 秒；"
                f"启用状态未改变。{detail}",
            ) from exc
        raise HTTPException(
            502,
            f"代理测试失败（连续 {int(saved.get('failure_count') or 1)} / {threshold} 次，"
            f"仍参与选路）：{detail}",
        ) from exc
    saved = await store.record_manual_proxy_probe(
        proxy_id,
        success=True,
        latency_ms=elapsed,
        error="",
        disable_after_failures=max(1, int(settings.proxy_disable_after_failures)),
        expected_updated_at=revision,
    )
    if saved is None:
        raise HTTPException(409, "检测期间代理配置已变更，请重新检测")
    from app.proxy_sources.prober import TianyanchaCapabilityError, verify_tianyancha
    try:
        tyc_ok = await verify_tianyancha(proxy)
    except TianyanchaCapabilityError as exc:
        await store.set_manual_proxy_tyc_result(
            proxy_id, exc.available, saved["updated_at"], error=str(exc))
        headers = {"Retry-After": str(math.ceil(exc.retry_after))} if exc.retry_after is not None else None
        raise HTTPException(429 if exc.http_status == 429 else 502, str(exc), headers=headers) from exc
    await store.set_manual_proxy_tyc_result(proxy_id, tyc_ok, saved["updated_at"])
    return ManualProxyTestResponse(
        proxy_id=proxy_id, latency_ms=elapsed, target=ICP_PROBE_URL,
    )


@app.put("/api/v1/settings/subdomain-api", response_model=SettingsResponse)
async def save_subdomain_api(request: SubdomainApiSettingsRequest) -> SettingsResponse:
    store = current_repo()
    current = (await store.get_runtime_config()).get("subdomain_api") or {}
    fofa_key = request.fofa_key
    hunter_key = request.hunter_key
    if request.fofa_key == "":
        fofa_key = ""
    if request.hunter_key == "":
        hunter_key = ""
    if request.fofa_email and not (fofa_key or str(current.get("fofa_key") or "").strip()):
        raise HTTPException(400, "配置 FOFA 时需要填写 API Key")
    await store.update_subdomain_api_settings(
        fofa_email=request.fofa_email,
        fofa_key=fofa_key,
        hunter_key=hunter_key,
    )
    return settings_view(await store.get_runtime_config())


def _validate_proxy_pool_filters(
    *,
    status: str | None = None,
    protocol: str | None = None,
    region: str | None = None,
    capability: str | None = None,
) -> JSONResponse | None:
    if status and status not in {"active", "degraded", "probing", "error", "dead"}:
        raise HTTPException(400, "状态必须是 active / degraded / probing / error / dead")
    if protocol and protocol not in {"http", "https", "socks4", "socks5", "socks5h"}:
        return routes_proxy_sources.failure(400, "INVALID_FILTER", "代理协议无效", "protocol")
    if region and region not in {"cn", "overseas", "unknown"}:
        return routes_proxy_sources.failure(400, "INVALID_FILTER", "地区无效", "region")
    if capability and capability not in {"global_ok", "icp_ok", "tyc_ok", "none"}:
        return routes_proxy_sources.failure(400, "INVALID_FILTER", "能力无效", "capability")
    return None


async def _collect_proxy_pool_rows_for_probe(
    store: Any,
    *,
    ids: list[UUID] | None = None,
    status: str | None = None,
    source: str | None = None,
    protocol: str | None = None,
    region: str | None = None,
    capability: str | None = None,
    keyword: str | None = None,
    include_dead: bool = False,
) -> list[dict[str, Any]]:
    effective_ids = list(dict.fromkeys(ids or []))
    if effective_ids:
        rows = await store.proxy_pool_nodes_by_ids(effective_ids)
        return [dict(row) for row in rows]
    filters = dict(
        status=status or None,
        source=source or None,
        protocol=protocol or None,
        region=region or None,
        capability=capability or None,
        keyword=(keyword or "").strip() or None,
    )
    rows: list[Any] = []
    offset = 0
    while True:
        page, total, _ = await store.list_proxy_pool_nodes(**filters, limit=1000, offset=offset)
        rows.extend(page)
        offset += len(page)
        if offset >= total or not page:
            break
    if not include_dead and filters["status"] != "dead":
        rows = [row for row in rows if row["status"] != "dead"]
    return [dict(row) for row in rows]


@app.get("/api/v1/proxy-pool", response_model=ProxyPoolNodeList)
async def list_proxy_pool_nodes(
    status: str | None = Query(default=None),
    source: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    protocol: str | None = Query(default=None),
    region: str | None = Query(default=None),
    capability: str | None = Query(default=None),
    keyword: str | None = Query(default=None, max_length=200),
) -> ProxyPoolNodeList:
    invalid = _validate_proxy_pool_filters(
        status=status, protocol=protocol, region=region, capability=capability
    )
    if invalid is not None:
        return invalid
    filters = dict(status=status, source=source, protocol=protocol, region=region, capability=capability, keyword=keyword)
    rows, total, counts = await current_repo().list_proxy_pool_nodes(
        **filters, limit=limit, offset=offset
    )
    return ProxyPoolNodeList(
        items=[_proxy_pool_node_view(dict(row)) for row in rows],
        total=total,
        counts=counts,
        filtered_counts=await current_repo().filtered_proxy_pool_counts(**filters),
    )


@app.get("/api/v1/proxy-pool/summary", response_model=ProxyPoolSummaryResponse)
async def get_proxy_pool_summary() -> ProxyPoolSummaryResponse:
    store = current_repo()
    if hasattr(store, "scan_pool_health"):
        data = await store.scan_pool_health()
        return ProxyPoolSummaryResponse(
            total=int(data.get("total") or 0),
            routable=int(data.get("routable") or 0),
            ready=int(data.get("ready") or 0),
            cooling=int(data.get("cooling") or 0),
            probing=int(data.get("probing") or 0),
            dead=int(data.get("dead") or 0),
            disabled=int(data.get("disabled") or 0),
            icp_ok=int(data.get("icp_ready") or 0),
            cn_ok=int(data.get("cn_ready") or 0),
            tyc_ok=int(data.get("tyc_ready") or 0),
            global_ok=int(data.get("global_ready") or 0),
            manual_total=int(data.get("manual_total") or 0),
            manual_ready=int(data.get("manual_ready") or 0),
            manual_icp_ok=int(data.get("manual_icp_ok") or 0),
            manual_tyc_ok=int(data.get("manual_tyc_ok") or 0),
            pool_total=int(data.get("pool_total") or 0),
            pool_active=int(data.get("pool_active") or 0),
            pool_degraded=int(data.get("pool_degraded") or 0),
            pool_error=int(data.get("pool_error") or 0),
            pool_dead=int(data.get("pool_dead") or 0),
            pool_probing=int(data.get("pool_probing") or 0),
            pool_icp_ok=int(data.get("pool_icp_ok") or 0),
            pool_tyc_ok=int(data.get("pool_tyc_ok") or 0),
        )
    config = await store.get_runtime_config()
    manual = config.get("manual_proxies") or []
    pool_nodes = config.get("proxy_pool_nodes") or []
    manual_icp = [
        r for r in manual
        if r.get("enabled") and str(r.get("status") or "").lower() in {"ok", "ready"}
        and not (float(r.get("cooldown_seconds") or 0) > 0)
        and str(r.get("scheme") or "") != "socks4"
    ]
    manual_cn = [r for r in manual_icp if r.get("region_hint") == "cn"]
    manual_tyc = [r for r in manual_icp if r.get("tyc_ok")]
    def _has_any_cap(row: dict[str, Any]) -> bool:
        caps = row.get("capabilities") or {}
        return bool(caps.get("global_ok") or caps.get("icp_ok") or caps.get("tyc_ok"))
    pool_active = [
        r for r in pool_nodes
        if r.get("status") in {"active", "degraded"}
        and not r.get("disabled_at")
        and _has_any_cap(r)
    ]
    pool_degraded = [r for r in pool_active if r.get("status") == "degraded"]
    pool_error = [r for r in pool_nodes if r.get("status") == "error"]
    pool_dead = [r for r in pool_nodes if r.get("status") == "dead"]
    pool_probing = [r for r in pool_nodes if r.get("status") == "probing"]
    pool_ready = [
        r for r in pool_active
        if r.get("approved", True) and not (float(r.get("cooldown_seconds") or 0) > 0)
    ]
    pool_icp = [
        r for r in pool_ready
        if str(r.get("scheme") or "") != "socks4" and (r.get("capabilities") or {}).get("icp_ok")
    ]
    pool_cn = [r for r in pool_icp if (r.get("region") or r.get("region_hint")) == "cn"]
    pool_tyc = [
        r for r in pool_ready
        if str(r.get("scheme") or "") != "socks4" and (r.get("capabilities") or {}).get("tyc_ok")
    ]
    pool_global = [r for r in pool_ready if (r.get("capabilities") or {}).get("global_ok")]
    return ProxyPoolSummaryResponse(
        total=len(manual) + len(pool_nodes),
        routable=len(manual_icp) + len(pool_ready),
        ready=len(manual_icp) + len(pool_ready),
        icp_ok=len(manual_icp) + len(pool_icp),
        cn_ok=len(manual_cn) + len(pool_cn),
        tyc_ok=len(manual_tyc) + len(pool_tyc),
        global_ok=len(manual_icp) + len(pool_global),
        manual_total=len(manual),
        manual_ready=len(manual_icp),
        manual_icp_ok=len(manual_icp),
        manual_tyc_ok=len(manual_tyc),
        pool_total=len(pool_nodes),
        pool_active=len(pool_active),
        pool_degraded=len(pool_degraded),
        pool_error=len(pool_error),
        pool_dead=len(pool_dead),
        pool_probing=len(pool_probing),
        pool_icp_ok=len(pool_icp),
        pool_tyc_ok=len(pool_tyc),
    )


@app.post("/api/v1/proxy-pool/manual", response_model=ProxyPoolManualResponse)
async def add_manual_proxy_pool_nodes(request: ProxyPoolManualRequest) -> ProxyPoolManualResponse:
    try:
        parsed, errors = parse_proxy_batch(request.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    normalized: dict[str, dict[str, str]] = {}
    for values in parsed:
        url = manual_proxy_url(values)
        if url:
            normalized[url] = {"url": url, "scheme": str(values["scheme"])}
    if request.only_healthy:
        from app.proxy_sources.service import ProxySourceService
        rows = await ProxySourceService(current_repo()).ingest_candidates(list(normalized.values()), "manual")
        return ProxyPoolManualResponse(added=sum(row["added"] for row in rows),
            duplicates=sum(not row["added"] for row in rows), invalid=len(errors), errors=errors,
            failed=len(normalized)-len(rows))
    rows = await current_repo().insert_manual_proxy_pool_nodes(list(normalized.values()))
    if request.probe and rows:
        service = HunterProxyPoolService(current_repo())
        spawn_background(service.probe_nodes([dict(row) for row in rows]))
    return ProxyPoolManualResponse(
        added=len(rows),
        duplicates=len(normalized) - len(rows),
        invalid=len(errors),
        errors=errors,
        probing=len(rows) if request.probe else 0,
    )


@app.post("/api/v1/proxy-pool/batch-delete")
async def delete_proxy_pool_nodes(request: ProxyPoolBatchDeleteRequest) -> dict[str, int]:
    ids = list(dict.fromkeys(request.ids))
    return {"deleted": await current_repo().delete_proxy_pool_nodes(ids)}


@app.post("/api/v1/proxy-pool/cleanup")
async def cleanup_proxy_pool(request: ProxyPoolCleanupRequest | None = None) -> dict[str, int]:
    req = request or ProxyPoolCleanupRequest()
    store = current_repo()
    if req.ids:
        return {"deleted": await store.delete_proxy_pool_nodes(list(dict.fromkeys(req.ids)))}
    service = HunterProxyPoolService(store)
    return {"deleted": await service.cleanup(req.days, scope=req.scope)}


async def _start_pool_probe_job(req: ProxyPoolProbeAllRequest | ProxyPoolProbeRequest) -> ProxyProbeStatusResponse | JSONResponse:
    invalid = _validate_proxy_pool_filters(
        status=req.status,
        protocol=req.protocol,
        region=req.region,
        capability=req.capability,
    )
    if invalid is not None:
        return invalid
    store = current_repo()
    effective_ids = list(dict.fromkeys(req.ids or req.node_ids))
    effective_keyword = (req.keyword if req.keyword is not None else req.q) or ""
    rows = await _collect_proxy_pool_rows_for_probe(
        store,
        ids=effective_ids,
        status=req.status,
        source=req.source,
        protocol=req.protocol,
        region=req.region,
        capability=req.capability,
        keyword=effective_keyword,
        include_dead=req.include_dead,
    )
    filters = {
        key: val
        for key, val in {
            "status": req.status or None,
            "source": req.source or None,
            "protocol": req.protocol or None,
            "region": req.region or None,
            "capability": req.capability or None,
            "keyword": effective_keyword.strip() or None,
            "include_dead": True if req.include_dead else None,
            "ids_count": len(effective_ids) if effective_ids else None,
        }.items()
        if val is not None
    }
    status = await probe_job_manager.start_pool_probe(store, rows, filters=filters)
    return ProxyProbeStatusResponse(**status)


@app.post("/api/v1/proxy-pool/probe-all", response_model=ProxyProbeStatusResponse, status_code=202)
async def probe_all_proxy_pool(request: ProxyPoolProbeAllRequest | None = None) -> ProxyProbeStatusResponse | JSONResponse:
    return await _start_pool_probe_job(request or ProxyPoolProbeAllRequest())


@app.get("/api/v1/proxy-pool/probe-status", response_model=ProxyProbeStatusResponse)
async def get_proxy_pool_probe_status() -> ProxyProbeStatusResponse:
    return ProxyProbeStatusResponse(**probe_job_manager.status("pool"))


@app.post("/api/v1/proxy-pool/probe", response_model=ProxyPoolProbeResponse)
async def probe_proxy_pool(request: ProxyPoolProbeRequest) -> ProxyPoolProbeResponse | JSONResponse:
    if request.probe_all or request.async_mode:
        started = await _start_pool_probe_job(request)
        if isinstance(started, JSONResponse):
            return started
        return JSONResponse(status_code=202, content=started.model_dump(mode="json"))
    invalid = _validate_proxy_pool_filters(
        status=request.status,
        protocol=request.protocol,
        region=request.region,
        capability=request.capability,
    )
    if invalid is not None:
        return invalid
    store = current_repo()
    effective_ids = list(dict.fromkeys(request.ids or request.node_ids))
    effective_keyword = (request.keyword if request.keyword is not None else request.q) or ""
    rows = await _collect_proxy_pool_rows_for_probe(
        store,
        ids=effective_ids,
        status=request.status,
        source=request.source,
        protocol=request.protocol,
        region=request.region,
        capability=request.capability,
        keyword=effective_keyword,
        include_dead=request.include_dead,
    )
    if not rows:
        return ProxyPoolProbeResponse(message="没有需要检测的代理")
    result = await HunterProxyPoolService(store).probe_nodes(rows)
    if result["limited"] and not result["items"]:
        raise HTTPException(429, str(result.get("message") or "ICP 共享冷却中"))
    return ProxyPoolProbeResponse(**result)


@app.get("/api/v1/proxy-pool/queries", response_model=HunterQueryList)
async def list_hunter_queries() -> HunterQueryList:
    rows = await current_repo().list_hunter_proxy_queries()
    return HunterQueryList(
        items=[_hunter_query_view(dict(row)) for row in rows],
        total=len(rows),
    )


@app.post("/api/v1/proxy-pool/queries", response_model=HunterQueryView)
async def create_hunter_query(request: HunterQueryRequest) -> HunterQueryView:
    try:
        row = await current_repo().create_hunter_proxy_query(
            syntax=request.syntax, label=request.label, page_size=request.page_size,
            pages=request.pages, enabled=request.enabled,
        )
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(409, "相同 Hunter 语法已经存在") from exc
    return _hunter_query_view(dict(row))


@app.put("/api/v1/proxy-pool/queries/{query_id}", response_model=HunterQueryView)
async def update_hunter_query(query_id: UUID, request: HunterQueryRequest) -> HunterQueryView:
    try:
        row = await current_repo().update_hunter_proxy_query(
            query_id, syntax=request.syntax, label=request.label,
            page_size=request.page_size, pages=request.pages, enabled=request.enabled,
        )
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(409, "相同 Hunter 语法已经存在") from exc
    if row is None:
        raise HTTPException(404, "Hunter 语法不存在")
    return _hunter_query_view(dict(row))


@app.delete("/api/v1/proxy-pool/queries/{query_id}")
async def delete_hunter_query(query_id: UUID) -> dict[str, int]:
    deleted = await current_repo().delete_hunter_proxy_query(query_id)
    if not deleted:
        raise HTTPException(404, "Hunter 语法不存在")
    return {"deleted": deleted}


@app.post("/api/v1/proxy-pool/queries/{query_id}/run", response_model=HunterQueryRunResponse)
async def run_hunter_query(query_id: UUID) -> HunterQueryRunResponse:
    store = current_repo()
    service = HunterProxyPoolService(store)
    try:
        result = await service.run_query(query_id, background_probe=True)
    except HunterProxyPoolError as exc:
        raise HTTPException(400, str(exc)) from exc
    nodes = result.get("nodes") or []
    if not result.get("records"):
        message = "该语法本次未返回结果"
    elif not nodes:
        message = (f"返回 {result['records']} 条；测活未通过 {result.get('rejected', 0)} 个，"
                   f"冷却跳过 {result.get('cooldown_skipped', 0)} 个；没有可准入候选")
    else:
        message = (f"新增 {result.get('added', 0)} 个，重复 {result.get('duplicate', 0)} 个，"
                   f"冷却跳过 {result.get('cooldown_skipped', 0)} 个，未通过 {result.get('rejected', 0)} 个；"
                   "测通节点已自动准入")
    return HunterQueryRunResponse(
        query=_hunter_query_view(result["query"]),
        total=int(result.get("total") or 0),
        records=int(result.get("records") or 0),
        added=int(result.get("added") or 0),
        duplicate=int(result.get("duplicate") or 0),
        cooldown_skipped=int(result.get("cooldown_skipped") or 0),
        rejected=int(result.get("rejected") or 0),
        probing=len(result.get("pending_nodes") or []),
        message=message,
    )


@app.get("/api/v1/proxy-pool/hunter/balance", response_model=HunterBalanceView)
async def get_hunter_balance() -> HunterBalanceView:
    store = current_repo()
    settings = await store.get_proxy_pool_settings()
    service = HunterProxyPoolService(store)
    try:
        data = await service.balance()
    except HunterProxyPoolError as exc:
        raise HTTPException(502, str(exc)) from exc
    return HunterBalanceView(
        **data,
        masked_key="",
    )


@app.get("/api/v1/proxy-pool/settings", response_model=ProxyPoolSettingsView)
async def get_proxy_pool_settings() -> ProxyPoolSettingsView | JSONResponse:
    try:
        return _proxy_pool_settings_view(await current_repo().get_proxy_pool_settings())
    except SourceFailure as exc:
        # Keep the actionable credential code (for example
        # CREDENTIALS_KEY_UNAVAILABLE); the generic 503 hides the only reason
        # an operator can act on. No ciphertext or key fragment crosses here.
        return error_response(exc)
    except Exception:
        return api_error(503, "SETTINGS_UNAVAILABLE", "代理池设置暂不可用，请稍后重试", retryable=True)


@app.put("/api/v1/proxy-pool/settings", response_model=ProxyPoolSettingsView)
async def save_proxy_pool_settings(request: ProxyPoolSettingsRequest) -> ProxyPoolSettingsView:
    hunter_key = request.hunter_key
    if hunter_key == "":
        hunter_key = ""
    data = await current_repo().update_proxy_pool_settings(
        hunter_key=hunter_key,
        fetch_interval_seconds=request.fetch_interval_seconds,
        probe_interval_seconds=request.probe_interval_seconds,
        probe_concurrency=request.probe_concurrency,
        failure_threshold=request.failure_threshold,
        cleanup_days=request.cleanup_days,
        hunter_source_daily_max_points=request.hunter_source_daily_max_points,
        hunter_egress_mode=request.hunter_egress_mode,
        allow_direct_bootstrap=request.allow_direct_bootstrap,
    )
    return _proxy_pool_settings_view(data)


@app.delete("/api/v1/proxy-pool/{node_id}")
async def delete_proxy_pool_node(node_id: UUID) -> dict[str, int]:
    deleted = await current_repo().delete_proxy_pool_nodes([node_id])
    if not deleted:
        raise HTTPException(404, "代理不存在")
    return {"deleted": deleted}


@app.post("/api/v1/proxy-pool/{node_id}/probe", response_model=ProxyPoolNodeTestResponse)
async def probe_proxy_pool_node(node_id: UUID) -> ProxyPoolNodeTestResponse:
    store = current_repo()
    row = await store.get_proxy_pool_node(node_id)
    if row is None:
        raise HTTPException(404, "代理不存在")
    result = await HunterProxyPoolService(store).probe_nodes([dict(row)])
    if result["limited"] and not result["items"]:
        raise HTTPException(429, str(result.get("message") or "ICP 共享冷却中"))
    if not result["items"]:
        raise HTTPException(409, "代理暂时无法检测")
    item = result["items"][0]
    if item["skipped"]:
        raise HTTPException(409, item["error"] or "代理暂时无法检测")
    if not item["success"]:
        raise HTTPException(502, f"代理检测失败：{item['error']}")
    return ProxyPoolNodeTestResponse(
        node_id=node_id, latency_ms=int(item["latency_ms"] or 0),
        target="双目标可信 HTTPS" if requires_generic_probe(dict(row)) else ICP_PROBE_URL,
    )


_frontend = frontend_dir()
if _frontend.exists():
    app.mount("/assets", StaticFiles(directory=_frontend / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404, "接口不存在")
        requested = (_frontend / path).resolve()
        if path and requested.is_file() and _frontend.resolve() in requested.parents:
            return FileResponse(requested)
        return FileResponse(_frontend / "index.html")
