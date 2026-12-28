from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Opt-in only. No HTTP token or browser secret enables inventory writes.
    proxy_inventory_file: str = ""
    proxy_inventory_admin_socket: str = "/run/asset-workbench/proxy-inventory-admin.sock"
    database_url: str = "postgresql://workbench:workbench@localhost:5432/workbench"
    tianyancha_base_url: str = "https://capi.tianyancha.com"
    miit_api_url: str = "http://127.0.0.1:16181"
    icp_proxy_control_token: str = "asset-workbench-local"
    icp_proxy_concurrency_per_node: int = Field(default=1, ge=1, le=8)
    icp_proxy_request_limit: int = Field(default=5, ge=1, le=50)
    icp_proxy_request_gap_seconds: float = Field(default=1.0, ge=0.05, le=10.0)
    icp_batch_pause_seconds: float = Field(default=8.0, ge=0.5, le=120.0)
    # Per-egress health: 3 consecutive failures quarantine an exit. A single
    # failed probe only marks it suspect because public proxies blip. The first
    # recovery probe runs after icp_egress_probe_first_seconds, then doubles up
    # to icp_egress_recovery_seconds; one successful probe revives the exit.
    icp_egress_failure_threshold: int = Field(default=3, ge=1, le=10)
    icp_egress_probe_first_seconds: float = Field(default=60.0, ge=10.0, le=600.0)
    icp_egress_recovery_seconds: float = Field(default=600.0, ge=30.0, le=3600.0)
    icp_egress_success_threshold: int = Field(default=2, ge=1, le=5)
    # A consecutive-failure count older than this is forgotten before the next
    # failure is counted. 70 exits serve tens of thousands of pages per run, so
    # occasional blips are normal; carrying a stale count across runs turned
    # the first 429 of the next run into an immediate quarantine.
    icp_egress_failure_decay_seconds: float = Field(default=300.0, ge=30.0, le=3600.0)
    # Cheap TCP + MIIT homepage probe before handing an exit a page lane. Each
    # probe retries once immediately; disabled probes never quarantine an exit.
    # Skip the redundant pre-scan MIIT homepage probe for proxy_pool_nodes
    # verified with icp_ok=true within this window (seconds). 0 disables it.
    icp_recent_probe_skip_seconds: int = Field(default=900, ge=0, le=86400)
    icp_probe_enabled: bool = True
    icp_probe_connect_timeout_seconds: float = Field(default=3.0, ge=1.0, le=15.0)
    icp_probe_http_timeout_seconds: float = Field(default=8.0, ge=1.0, le=60.0)
    # Probing is one cheap TCP + homepage request per exit, so it must not
    # share the heavy JSL/captcha warmup budget: 73 exits on 4 warmup slots
    # spent ~100 s probing before the first live query. Warming itself keeps
    # using ICP_WARMUP_CONCURRENCY.
    icp_probe_concurrency: int = Field(default=20, ge=1, le=64)
    # A probe failure is transient: the proxy keeps routing until this many
    # *consecutive* failures quarantine it (status=dead). ``enabled`` is the
    # user's intent and is never changed by a probe.
    proxy_disable_after_failures: int = Field(default=5, ge=1, le=20)
    icp_company_max_attempts: int = Field(default=2, ge=1, le=10)
    icp_company_retry_backoff_seconds: float = Field(default=0.5, ge=0.0, le=60.0)
    # Adaptive lane count. YMICP authentication lives 20 seconds / 5 uses, so a
    # pool that runs every lane constantly lets sessions expire between turns:
    # the measured 40-lane / 70-exit run reused a lane every 19.3 s and 38% of
    # its pages paid JSL + captcha again. The controller shrinks the lane count
    # when the recent cold-page ratio is high and grows it again when pages are
    # warm and the queue is backed up. Disable to pin the old fixed behaviour.
    icp_lane_adaptive: bool = True
    icp_lane_cold_ratio_high: float = Field(default=0.30, ge=0.05, le=0.9)
    icp_lane_cold_ratio_low: float = Field(default=0.10, ge=0.01, le=0.5)
    icp_lane_adjust_interval_seconds: float = Field(default=30.0, ge=5.0, le=300.0)
    icp_lane_window: int = Field(default=50, ge=10, le=500)
    # Extra full retry rounds for companies that still failed after the rolling
    # queue (and its in-round retries) drained. 0 disables the second pass.
    icp_company_retry_rounds: int = Field(default=1, ge=0, le=3)
    icp_convergence_max_rounds: int = Field(default=15, ge=1, le=50)
    icp_convergence_zero_progress_rounds: int = Field(default=3, ge=1, le=10)
    icp_convergence_max_seconds: float = Field(default=1800.0, ge=10.0, le=7200.0)
    icp_route_wait_timeout_seconds: float = Field(default=120.0, ge=5.0, le=600.0)
    icp_warmup_concurrency: int = Field(default=16, ge=1, le=32)
    # A global (shared) ICP cooldown is a throttle, not an enterprise failure.
    # One enterprise may be pushed back into the queue this many times within
    # the same round before the deferred attempt is reported as a real failure.
    icp_cooldown_max_requeues: int = Field(default=3, ge=0, le=10)
    icp_rate_limit_max_pauses: int = Field(default=6, ge=0, le=30)
    # 0 follows the verified pool width; a positive value is an operator cap.
    icp_global_max_inflight: int = Field(default=0, ge=0, le=256)
    icp_page_timeout_seconds: float = Field(default=45.0, ge=10.0, le=90.0)
    proxy_max_latency_ms: int = Field(default=8000, ge=500, le=30000)
    # Two-stage generic probing. A public proxy on a consumer line needs more
    # than the former two seconds to complete a CONNECT/SOCKS handshake, and a
    # fixed 250-way burst on a 2-vCPU host caused mostly self-inflicted
    # timeouts. These values are process defaults; the pool UI's
    # probe_concurrency narrows the worker widths further.
    proxy_probe_s1_timeout_seconds: float = Field(default=4.0, ge=1.0, le=20.0)
    proxy_probe_s2_timeout_seconds: float = Field(default=6.0, ge=1.0, le=30.0)
    # One immediate retry only for a transient connect-level failure. A real
    # protocol answer (HTTP 407, bad CONNECT banner) is never retried.
    proxy_probe_s1_retries: int = Field(default=1, ge=0, le=3)
    proxy_probe_stage1_max_concurrency: int = Field(default=40, ge=1, le=64)
    proxy_probe_stage2_max_concurrency: int = Field(default=16, ge=1, le=32)
    # A TYC capability check is a real provider search: keep the batch burst
    # tiny and independent from generic connectivity concurrency.
    proxy_probe_tyc_concurrency: int = Field(default=3, ge=1, le=8)
    # Independent mainland reachability branch. A proxy that cannot reach
    # Cloudflare's overseas targets can still reach beian.miit.gov.cn and be
    # useful for ICP/TYC; this branch is what breaks the region=='cn' deadlock.
    proxy_probe_domestic_fallback: bool = True
    proxy_probe_domestic_target_host: str = "beian.miit.gov.cn"
    proxy_probe_domestic_target_port: int = Field(default=443, ge=1, le=65535)
    # TYC capability rechecks were one real search per minute across the
    # manual pool. Six hours plus per-entry jitter keeps the same keyword from
    # looking like a scraper while still bounding staleness.
    manual_tyc_recheck_seconds: int = Field(default=21600, ge=900, le=86400)
    manual_tyc_recheck_jitter_seconds: int = Field(default=1800, ge=0, le=7200)
    # Manual proxy entries are server-side dial targets. Loopback, link-local,
    # cloud metadata and private ranges are rejected unless an operator has a
    # legitimate private-network proxy and opts in explicitly.
    proxy_allow_private_endpoints: bool = False
    hunter_daily_max_points: int = Field(default=500, ge=10, le=5000)
    # proxy requires a verified cn manual proxy. direct is an explicit opt-in
    # for a host whose own public egress is already in China; it never falls
    # back to direct implicitly.
    hunter_egress_mode: Literal["proxy", "direct"] = "proxy"
    # Source refresh requires explicit opt-in in addition to source/query switches.
    hunter_source_daily_max_points: int = Field(default=0, ge=0, le=500)
    icp_cache_enabled: bool = True
    icp_cache_ttl_hours: int = 24
    icp_zero_cache_ttl_hours: int = 6
    icp_target_seconds: int = 300
    worker_poll_seconds: float = 1.0
    worker_lease_seconds: int = 120
    worker_concurrency: int = 2
    # Graceful shutdown: stop claiming, let in-flight runs finish for at most
    # this long, then cancel them and hand their leases back to the queue.
    # Keep docker-compose stop_grace_period above this value.
    worker_shutdown_timeout_seconds: float = Field(default=30.0, ge=1.0, le=600.0)
    # A crashing background loop is restarted after a short backoff; only this
    # many consecutive crashes make the process give up and exit.
    worker_loop_max_failures: int = Field(default=10, ge=1, le=100)
    worker_loop_restart_seconds: float = Field(default=2.0, ge=0.1, le=60.0)
    provider_request_concurrency: int = Field(default=80, ge=1, le=128)
    provider_page_concurrency: int = Field(default=12, ge=1, le=16)
    # Absolute page ceiling for one Tianyancha traversal; hitting it is
    # reported as an explicitly incomplete result.
    tianyancha_max_pages: int = Field(default=50, ge=1, le=500)
    # Investment interface allows 60 responses/minute/exit IP. Keep a reserve.
    tianyancha_invest_max_per_minute: int = Field(default=60, ge=1, le=60)
    tianyancha_invest_budget_per_minute: int = Field(default=50, ge=1, le=60)
    # 302004 is charged to one exit. Rotate to another uncooled exit up to this
    # many times before reporting that every exit's investment quota is gone.
    tianyancha_invest_quota_retries: int = Field(default=3, ge=1, le=10)
    subdomain_worker_concurrency: int = 2
    icw_db_schema: str = "icw"
    icw_internal_proxy_secret: str = ""
    database_pool_min_size: int = 2
    database_pool_max_size: int = 20
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()


def resolve_hunter_egress_mode(pool_settings: dict | None = None) -> Literal["proxy", "direct"]:
    raw = (pool_settings or {}).get("hunter_egress_mode")
    if raw in ("proxy", "direct"):
        return raw
    return settings.hunter_egress_mode


def resolve_hunter_source_daily_max_points(pool_settings: dict | None = None) -> int:
    raw = (pool_settings or {}).get("hunter_source_daily_max_points")
    if raw is not None:
        return max(0, min(500, int(raw)))
    return settings.hunter_source_daily_max_points


def resolve_allow_direct_bootstrap(pool_settings: dict | None = None) -> bool:
    raw = (pool_settings or {}).get("allow_direct_bootstrap")
    if raw is not None:
        return bool(raw)
    return True
