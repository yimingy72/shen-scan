from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any, Literal
from urllib.parse import unquote, urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.providers.names import ProviderId, normalize_providers


class CollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["enterprise"] = "enterprise"
    keyword: str = Field(min_length=2, max_length=200)
    providers: list[ProviderId] = Field(default_factory=lambda: ["tianyancha"], min_length=1)
    provider: str | None = None
    depth: int = Field(default=1, ge=1, le=5)
    holding_percent: Decimal = Field(default=Decimal("100"), ge=0, le=100, max_digits=5, decimal_places=2)
    include_branches: bool = False
    fields: list[Literal["invest", "partner"]] = Field(default_factory=lambda: ["invest"], min_length=1)

    @field_validator("keyword")
    @classmethod
    def normalize_keyword(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("keyword must not be blank")
        return value

    @field_validator("providers")
    @classmethod
    def unique_providers(cls, value: list[str]) -> list[str]:
        ids = normalize_providers(list(value))
        if not ids:
            raise ValueError("请至少选择一个数据源")
        return ids  # type: ignore[return-value]

    @field_validator("provider")
    @classmethod
    def legacy_provider(cls, value: str | None) -> str | None:
        if value in {None, "tianyancha-anonymous"}:
            return "tianyancha"
        return value

    @field_validator("fields")
    @classmethod
    def unique_fields(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(value)) or ["invest"]

    @field_validator("include_branches")
    @classmethod
    def branches_unsupported(cls, value: bool) -> bool:
        if value:
            raise ValueError("分支机构暂不支持")
        return value


class RunSummary(BaseModel):
    id: UUID
    keyword: str
    provider: str
    providers: list[str]
    depth: int
    holding_percent: Decimal
    include_branches: bool
    fields: list[str]
    status: str
    attempts: int
    progress: int
    total: int | None
    icp_cache_hits: int = 0
    icp_live_queries: int = 0
    icp_retry_of: UUID | None = None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class RunListResponse(BaseModel):
    items: list[RunSummary]
    total: int


class HistoryItem(BaseModel):
    id: UUID
    kind: Literal["collection", "subdomain"]
    title: str
    status: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    summary: dict = Field(default_factory=dict)


class HistoryListResponse(BaseModel):
    items: list[HistoryItem]
    total: int


class RunDetail(RunSummary):
    request: CollectionRequest


class ResultItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    category: str
    entity_id: UUID
    entity_name: str
    payload: dict
    source_url: str
    captured_at: datetime


class RelationshipItem(BaseModel):
    id: UUID
    parent_entity_id: UUID
    parent_name: str
    child_entity_id: UUID
    child_name: str
    relation_type: str
    holding_percent: Decimal | None
    holding_unknown: bool = False
    depth: int
    reference: str
    source_url: str
    source: str
    captured_at: datetime


class ShareholderRow(BaseModel):
    name: str
    company: str
    holding_percent: float | None
    source: str


class InvestmentRow(BaseModel):
    parent_name: str
    child_name: str
    holding_percent: Decimal | None
    holding_unknown: bool = False
    depth: int
    source: str


class IcpRow(BaseModel):
    unit_name: str
    main_licence: str
    service_licence: str
    domain: str
    nature_name: str
    update_time: str
    source: str = "ICP备案"


class QueryResponse(BaseModel):
    run: RunSummary
    investments: list[InvestmentRow]
    shareholders: list[ShareholderRow]
    icp_records: list[IcpRow]
    source_errors: list[str]
    unknown_holding_percent_count: int = 0
    relationship_cursor: int = 0
    result_cursor: int = 0


class IcpRetryRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    company_names: list[str] | None = Field(default=None, min_length=1, max_length=50000)


class IcpCompanyRow(BaseModel):
    company_name: str
    status: Literal['unknown','pending','running','complete','incomplete']
    record_count: int
    reported_total: int | None
    attempts: int
    page_requests: int
    from_cache: bool
    reason: str
    updated_at: datetime


class IcpCompaniesResponse(BaseModel):
    items: list[IcpCompanyRow]
    total: int
    counts: dict[str,int]


class ResultsResponse(BaseModel):
    run_id: UUID
    results: list[ResultItem]
    relationships: list[RelationshipItem]
    total_results: int
    total_relationships: int


class SubdomainSourceSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["all_enabled", "free_only", "custom"] = "all_enabled"
    source_ids: list[str] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def validate_sources(self):
        from app.subdomain_engine.catalog import CATALOG
        if self.mode == "custom" and not self.source_ids:
            raise ValueError("自定义模式请至少选择一个来源")
        if any(s not in CATALOG or CATALOG[s].availability == "retired" for s in self.source_ids):
            raise ValueError("来源不存在或已经退役")
        return self


class SubdomainOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passive: bool = True
    brute_force: bool = True
    deep_scan: bool = True
    http_probe: bool = True
    source_selection: SubdomainSourceSelection = Field(default_factory=SubdomainSourceSelection)
    dictionary: Literal["small", "medium", "large"] = "small"
    checks: Literal["dns_only", "web_metadata"] = "dns_only"

    @model_validator(mode="before")
    @classmethod
    def explicit_source_defaults(cls, value):
        if isinstance(value, dict) and "source_selection" in value:
            return {"brute_force": False, "deep_scan": False, "http_probe": False, **value}
        return value

    @model_validator(mode="after")
    def require_discovery_method(self):
        if not self.passive and not self.brute_force:
            raise ValueError("被动数据源和 DNS 字典至少启用一项")
        return self


class SubdomainRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[str] = Field(default_factory=list)
    source_run_ids: list[UUID] = Field(default_factory=list)
    options: SubdomainOptions = Field(default_factory=SubdomainOptions)
    source_selection: SubdomainSourceSelection | None = None
    dictionary: Literal["small", "medium", "large"] | None = None
    checks: Literal["dns_only", "web_metadata"] | None = None

    @model_validator(mode="before")
    @classmethod
    def expanded_options(cls, value):
        if isinstance(value, dict):
            extra = {k: value[k] for k in ("source_selection", "dictionary", "checks") if value.get(k) is not None}
            if extra:
                options = value.get("options") or {}
                if isinstance(options, SubdomainOptions):
                    options = options.model_dump(exclude_unset=True)
                if isinstance(options, dict):
                    value = {**value, "options": {**options, **extra}}
        return value

    @field_validator("domains")
    @classmethod
    def strip_domains(cls, values: list[str]) -> list[str]:
        return [str(value or "").strip() for value in values if str(value or "").strip()]

    @model_validator(mode="after")
    def require_source(self):
        if not self.domains and not self.source_run_ids:
            raise ValueError("请至少输入域名或选择一条 ICP 查询记录")
        for name in ("source_selection", "dictionary", "checks"):
            if getattr(self, name) is not None:
                setattr(self.options, name, getattr(self, name))
        return self


SUBDOMAIN_DOMAINS_PREVIEW_LIMIT = 20


class SubdomainRunSummary(BaseModel):
    id: UUID
    title: str = ""
    domains: list[str]
    domain_count: int = 0
    source_run_ids: list[UUID]
    options: SubdomainOptions
    status: str
    phase: str
    attempts: int
    progress: int
    total: int | None
    discovered: int
    warnings: list[str]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    selected_sources: list[str] = Field(default_factory=list)
    skipped_sources: list[dict[str, Any]] = Field(default_factory=list)


class SubdomainRunListResponse(BaseModel):
    items: list[SubdomainRunSummary]
    total: int


class SubdomainResultItem(BaseModel):
    id: int
    run_id: UUID
    # Monotonic server cursor used by the SSE stream. It is intentionally
    # exposed so a refreshed page can resume after the latest row/update.
    stream_seq: int = 0
    root_domain: str
    hostname: str
    ips: list[str]
    canonical_name: str
    dns_status: str
    wildcard: bool
    http_url: str
    http_status: int | None
    title: str
    sources: list[str]
    discovered_at: datetime
    cdn: dict[str, Any] | None = None
    wildcard_reason: str | None = None


class SubdomainResultsResponse(BaseModel):
    run_id: UUID
    items: list[SubdomainResultItem]
    total: int
    counts: dict[Literal["all", "web", "wildcard"], int] = Field(default_factory=dict)


class IcpDomainRun(BaseModel):
    id: UUID
    keyword: str
    created_at: datetime
    domains: list[str]


class IcpDomainRunListResponse(BaseModel):
    items: list[IcpDomainRun]


class ManualProxyView(BaseModel):
    id: UUID
    scheme: Literal["http", "https", "socks5", "socks5h"]
    host: str
    region_hint: Literal["cn", "overseas", "unknown"] = "unknown"
    tyc_ok: bool = False
    tyc_checked_at: datetime | None = None
    port: int
    username: str
    has_password: bool
    egress_ip: str | None = None
    egress_checked_at: datetime | None = None
    enabled: bool
    status: str
    latency_ms: int | None = None
    failure_count: int = 0
    cooldown_seconds: float = 0.0
    last_error: str
    last_tested_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class SubdomainApiSettingsView(BaseModel):
    fofa_email: str = ""
    has_fofa_key: bool = False
    has_hunter_key: bool = False
    updated_at: datetime | None = None


class SubdomainApiSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fofa_email: str = Field(default="", max_length=320)
    fofa_key: str | None = Field(default=None, max_length=2000)
    hunter_key: str | None = Field(default=None, max_length=2000)

    @field_validator("fofa_email")
    @classmethod
    def strip_email(cls, value: str) -> str:
        return str(value or "").strip()

    @field_validator("fofa_key", "hunter_key")
    @classmethod
    def strip_secret(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(value).strip()


class SettingsResponse(BaseModel):
    manual_proxies: list[ManualProxyView] = Field(default_factory=list)
    proxy_pool: Literal["manual"] = "manual"
    proxy_pool_notice: str = ""
    subdomain_api: SubdomainApiSettingsView = Field(default_factory=SubdomainApiSettingsView)
    proxy_summary: dict[str, int] | None = None


class ManualProxyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proxy_url: str = Field(min_length=1, max_length=2000)
    enabled: bool = True
    region_hint: Literal["cn", "overseas", "unknown"] | None = None
    # Editing an existing entry must not silently drop the stored password when
    # the operator resubmits an address without userinfo. Only an explicit
    # replacement (password present) or clear_password=True changes it.
    keep_password: bool = True
    clear_password: bool = False

    @field_validator("proxy_url")
    @classmethod
    def strip_proxy_url(cls, value: str) -> str:
        return str(value or "").strip()

    @model_validator(mode="after")
    def reject_clear_with_new_password(self):
        # ``clear_password=true`` is compatible with either keep_password value;
        # both mean "clear". The only real conflict is an explicit clear that
        # simultaneously supplies a non-empty replacement password in the URL.
        if not self.clear_password:
            return self
        raw = self.proxy_url
        try:
            parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
            password = unquote(parsed.password or "")
        except (ValueError, UnicodeError):
            return self
        if password:
            raise ValueError("clear_password=true 时不能再在 proxy_url 中提供新密码")
        return self


class ManualProxyImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: str = Field(min_length=1, max_length=1_000_000)
    enabled: bool = True
    only_healthy: bool = False


class ManualProxyImportError(BaseModel):
    line: int
    detail: str


class ManualProxyImportResponse(BaseModel):
    added: int
    duplicates: int
    invalid: int
    errors: list[ManualProxyImportError]
    failed: int = 0
    # New nodes whose health could not be proven right now (shared 429, entry
    # cooldown or a temporary limiter outage). They stay configured for a later
    # recheck instead of being deleted as if they were broken.
    deferred_cooldown: int = 0
    notice: str = ""


class ManualProxyDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[UUID] = Field(min_length=1, max_length=1000)


class ManualProxyCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["dead", "unhealthy"] = "dead"


class ManualProxyTestResponse(BaseModel):
    status: Literal["ok"] = "ok"
    proxy_id: UUID
    latency_ms: int
    target: str


class ProxyPoolNodeView(BaseModel):
    id: UUID
    url: str
    scheme: Literal["http", "https", "socks4", "socks5", "socks5h"]
    source: str
    hunter_query: str
    status: Literal["active", "degraded", "error", "probing", "dead"]
    latency_ms: int | None = None
    success_count: int = 0
    fail_count: int = 0
    last_probe_at: datetime | None = None
    last_ok_at: datetime | None = None
    last_error: str = ""
    created_at: datetime
    disabled_at: datetime | None = None
    has_credentials: bool = False
    sources: list[str] = Field(default_factory=list)
    region: Literal["cn", "overseas", "unknown"] = "unknown"
    capabilities: dict[str, bool] = Field(default_factory=dict)
    stage1_ok: bool | None = None
    tls_ok: bool | None = None
    approved: bool = False


class ProxyPoolNodeList(BaseModel):
    items: list[ProxyPoolNodeView] = Field(default_factory=list)
    total: int = 0
    counts: dict[str, int] = Field(default_factory=dict)
    filtered_counts: dict[str, int] = Field(default_factory=dict)


class ProxyPoolManualRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=1_000_000)
    probe: bool = True
    only_healthy: bool = False

    @field_validator("content")
    @classmethod
    def strip_content(cls, value: str) -> str:
        return str(value or "").strip()


class ProxyPoolManualResponse(BaseModel):
    added: int
    duplicates: int
    invalid: int
    errors: list[ManualProxyImportError] = Field(default_factory=list)
    probing: int = 0
    failed: int = 0


class ProxyPoolProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[UUID] = Field(default_factory=list, max_length=500)
    node_ids: list[UUID] = Field(default_factory=list, max_length=2000)
    include_dead: bool = False
    probe_all: bool = False
    async_mode: bool = False
    status: str | None = None
    source: str | None = None
    protocol: str | None = None
    region: str | None = None
    capability: str | None = None
    keyword: str | None = Field(default=None, max_length=200)
    q: str | None = Field(default=None, max_length=200)


class ProxyPoolProbeAllRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[UUID] = Field(default_factory=list, max_length=2000)
    node_ids: list[UUID] = Field(default_factory=list, max_length=2000)
    status: str | None = None
    source: str | None = None
    protocol: str | None = None
    region: str | None = None
    capability: str | None = None
    keyword: str | None = Field(default=None, max_length=200)
    q: str | None = Field(default=None, max_length=200)
    include_dead: bool = False


class ManualProxyProbeAllRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[UUID] = Field(default_factory=list, max_length=2000)
    status: str | None = None
    protocol: str | None = None
    keyword: str | None = Field(default=None, max_length=200)
    q: str | None = Field(default=None, max_length=200)


class ProxyProbeStatusResponse(BaseModel):
    job_id: str | None = None
    scope: Literal["pool", "manual"] = "pool"
    status: Literal["idle", "running", "succeeded", "failed", "cancelled"] = "idle"
    running: bool = False
    already_running: bool = False
    total: int = 0
    done: int = 0
    healthy: int = 0
    ok: int = 0
    failed: int = 0
    skipped: int = 0
    limited: bool = False
    started_at: datetime | None = None
    finished_at: datetime | None = None
    message: str = ""
    filters: dict[str, Any] = Field(default_factory=dict)


class ProxyPoolSummaryResponse(BaseModel):
    total: int = 0
    routable: int = 0
    ready: int = 0
    cooling: int = 0
    probing: int = 0
    dead: int = 0
    disabled: int = 0
    icp_ok: int = 0
    cn_ok: int = 0
    tyc_ok: int = 0
    global_ok: int = 0
    manual_total: int = 0
    manual_ready: int = 0
    manual_icp_ok: int = 0
    manual_tyc_ok: int = 0
    pool_total: int = 0
    pool_active: int = 0
    pool_degraded: int = 0
    pool_error: int = 0
    pool_dead: int = 0
    pool_probing: int = 0
    pool_icp_ok: int = 0
    pool_tyc_ok: int = 0


class ProxyPoolProbeItem(BaseModel):
    id: UUID
    status: str
    latency_ms: int | None = None
    error: str = ""
    skipped: bool = False
    success: bool = False


class ProxyPoolProbeResponse(BaseModel):
    items: list[ProxyPoolProbeItem] = Field(default_factory=list)
    ok: int = 0
    failed: int = 0
    skipped: int = 0
    limited: bool = False
    message: str = ""


class ProxyPoolNodeTestResponse(BaseModel):
    status: Literal["ok"] = "ok"
    node_id: UUID
    latency_ms: int
    target: str


class ProxyPoolBatchDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[UUID] = Field(min_length=1, max_length=1000)


class ProxyPoolCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[UUID] = Field(default_factory=list, max_length=1000)
    days: int | None = Field(default=None, ge=0, le=3650)
    scope: Literal["dead", "unhealthy"] = "unhealthy"


class HunterQueryView(BaseModel):
    id: UUID
    syntax: str
    label: str = ""
    page_size: int = 10
    pages: int = 1
    enabled: bool = True
    running: bool = False
    last_run_at: datetime | None = None
    last_hit_count: int = 0
    last_total: int = 0
    last_error: str = ""
    created_at: datetime
    updated_at: datetime


class HunterQueryList(BaseModel):
    items: list[HunterQueryView] = Field(default_factory=list)
    total: int = 0


class HunterQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    syntax: str = Field(min_length=1, max_length=4000)
    label: str = Field(default="", max_length=120)
    page_size: int = Field(default=10, ge=1, le=50)
    pages: int = Field(default=1, ge=1, le=5)
    enabled: bool = True

    @field_validator("syntax", "label")
    @classmethod
    def strip_hunter_text(cls, value: str) -> str:
        return str(value or "").strip()


class HunterQueryRunResponse(BaseModel):
    query: HunterQueryView
    total: int = 0
    records: int = 0
    added: int = 0
    duplicate: int = 0
    cooldown_skipped: int = 0
    rejected: int = 0
    probing: int = 0
    message: str = ""


class HunterBalanceView(BaseModel):
    configured: bool = False
    rest_free_point: int | None = None
    day_free_point: int | None = None
    rest_equity_point: int | None = None
    masked_key: str = ""
    egress: str = "proxy"


class ProxyPoolSettingsView(BaseModel):
    hunter_key_masked: str = ""
    has_hunter_key: bool = False
    fetch_interval_seconds: int = 86400
    probe_interval_seconds: int = 21600
    probe_concurrency: int = 20
    failure_threshold: int = 3
    cleanup_days: int = 7
    hunter_source_daily_max_points: int = 0
    hunter_egress_mode: Literal["proxy", "direct"] = "proxy"
    allow_direct_bootstrap: bool = True
    last_fetch_at: datetime | None = None
    last_probe_at: datetime | None = None
    last_error: str = ""
    updated_at: datetime | None = None


class ProxyPoolSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hunter_key: str | None = Field(default=None, max_length=2000)
    fetch_interval_seconds: int | None = Field(default=None, ge=3600, le=7 * 86400)
    probe_interval_seconds: int | None = Field(default=None, ge=300, le=30 * 86400)
    probe_concurrency: int | None = Field(default=None, ge=1, le=20)
    failure_threshold: int | None = Field(default=None, ge=1, le=20)
    cleanup_days: int | None = Field(default=None, ge=1, le=365)
    hunter_source_daily_max_points: int | None = Field(default=None, ge=0, le=500)
    hunter_egress_mode: Literal["proxy", "direct"] | None = None
    allow_direct_bootstrap: bool | None = None

    @field_validator("hunter_key")
    @classmethod
    def strip_hunter_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(value).strip()


class PipelineStage(BaseModel):
    id: Literal['discovery', 'investment', 'icp', 'subdomain_sources', 'dns', 'http', 'persist']
    label: str
    status: str
    unit: str
    discovered: int = 0
    completed: int = 0
    succeeded: int = 0
    zero: int = 0
    failed: int = 0
    queued: int = 0
    inflight: int = 0
    total: int | None = None
    total_known: bool = False
    rate_per_sec: float = 0
    elapsed_ms: int = 0
    wait_reason: str | None = None
    retry_at: datetime | None = None
    source_counts: dict[str, int] = Field(default_factory=dict)


class PipelineCompletenessDetail(BaseModel):
    id: str
    label: str
    unit: str
    pending_items: int = 0
    incomplete_items: int = 0


class PipelineCompleteness(BaseModel):
    complete: bool
    pending_items: int
    incomplete_items: int
    # Different units (and warning evidence) must not be summed as companies.
    details: list[PipelineCompletenessDetail] = Field(default_factory=list)


class PipelinePool(BaseModel):
    routable: int
    healthy: int
    cooling: int
    dead: int
    active_lanes: int


class PipelineProgress(BaseModel):
    schema_version: Literal[1] = 1
    run_id: UUID
    run_kind: Literal['collection', 'subdomain']
    status: str
    observed_at: datetime
    elapsed_ms: int
    producer_sealed: bool
    stages: list[PipelineStage]
    completeness: PipelineCompleteness
    pool: PipelinePool
    unknown_holding_percent_count: int = 0


class OverviewRuns(BaseModel):
    running: int
    queued: int
    succeeded_today: int
    partial_today: int
    failed_today: int
    total_companies_verified: int
    total_subdomains_discovered: int


class OverviewProxies(BaseModel):
    total: int
    routable: int
    ready: int
    cooling: int
    probing: int
    dead: int
    disabled: int
    cn_ready: int
    global_ready: int
    icp_ready: int = 0
    tyc_ready: int = 0
    manual_total: int = 0
    manual_ready: int = 0
    manual_icp_ok: int = 0
    manual_tyc_ok: int = 0
    pool_total: int = 0
    pool_active: int = 0
    pool_degraded: int = 0
    pool_error: int = 0
    pool_dead: int = 0
    pool_probing: int = 0
    pool_icp_ok: int = 0
    pool_tyc_ok: int = 0
    global_cooldown_until: datetime | None = None
    last_probe_at: datetime | None = None


class OverviewActiveRun(BaseModel):
    id: UUID
    kind: Literal['collection', 'subdomain']
    title: str
    status: str
    phase: str
    progress: int
    total: int | None
    elapsed_ms: int
    rate_per_min: float
    started_at: datetime | None


class OverviewRecentRun(BaseModel):
    id: UUID
    kind: Literal['collection', 'subdomain']
    title: str
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    summary: dict = Field(default_factory=dict)


class OverviewResponse(BaseModel):
    schema_version: Literal[1] = 1
    server_time: datetime
    runs: OverviewRuns
    proxies: OverviewProxies
    active_runs: list[OverviewActiveRun]
    recent_runs: list[OverviewRecentRun]
