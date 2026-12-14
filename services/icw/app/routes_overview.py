"""Read-only dashboard and observed pipeline telemetry, with no upstream I/O."""
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.models import OverviewResponse, PipelineProgress, PipelineStage
from app.scan_telemetry import TERMINAL, incomplete_warnings

overview_router = APIRouter(prefix="/api/v1")
LABELS = {
    "discovery": ("企业发现", "source"), "investment": ("企业股权穿透", "page"),
    "icp": ("ICP备案", "company"), "subdomain_sources": ("根域来源收集", "root"),
    "dns": ("DNS 验证", "host"), "http": ("站点探测", "host"), "persist": ("结果落库", "row"),
}


def _repo():
    from app.main import current_repo
    return current_repo()


def elapsed_ms(start, end):
    return max(0, int((end - start).total_seconds() * 1000)) if start else 0


def build_progress(run, kind, work, counts, pool, now=None):
    now = now or datetime.now(timezone.utc)
    terminal = run["status"] in TERMINAL
    end = run.get("finished_at") or now
    elapsed = elapsed_ms(run.get("started_at"), end)
    observed = {row["stage"]: row for row in work}
    unrecorded_history = not work and (run.get("progress", 0) > 0 or counts.get("persisted", 0) > 0)
    retry = kind == "collection" and bool(run.get("icp_retry_of"))
    producer = observed.get("_producer", {})
    sealed = (terminal if kind == "subdomain" else
              retry or bool(producer.get("succeeded")) or run["status"] == "succeeded" and not producer)
    stages = []
    details = []

    def detail(identifier, label, unit, *, pending=0, incomplete=0):
        if pending or incomplete:
            details.append(dict(id=identifier, label=label, unit=unit,
                                pending_items=pending, incomplete_items=incomplete))

    def stage(stage_id, values, *, total=None, known=False, has_gaps=False, done=False, begun=False, status=None):
        label, unit = LABELS[stage_id]
        values = dict(values)
        started = values.pop("started_at", None)
        updated = values.pop("updated_at", None)
        values.pop("stage", None)
        # No fabricated whole-run duration for an uninstrumented stage.
        duration = elapsed_ms(started, updated if terminal and updated else end) if started else 0
        executed = begun or any(values.get(key) for key in ("completed", "succeeded", "zero", "failed", "inflight"))
        waiting = values.get("queued", 0) + values.get("inflight", 0)
        failures = values.get("failed", 0)
        unfinished = (has_gaps or failures or waiting
                      or values.get("completed", 0) < values.get("discovered", 0)
                      or known and values.get("completed", 0) < (total or 0))
        if done and not unfinished:
            state = "complete"
        elif terminal:
            if not executed and not has_gaps:
                # Missing historical telemetry cannot prove a successful stage.
                state = "unknown" if run["status"] == "succeeded" or unrecorded_history else "not_started"
            elif failures and failures == values.get("completed") and not waiting and not has_gaps:
                state = "failed"
            elif run["status"] == "cancelled" and not failures and not has_gaps:
                state = "cancelled"
            else:
                state = "incomplete"
        else:
            state = "running" if executed and run["status"] != "queued" else "pending"
        state = status or state
        if (stage_id == "icp" and state in {"pending", "running"} and run["status"] == "running"
                and waiting and pool.get("global_cooldown_until")):
            state = "cooling"
        stages.append(PipelineStage(
            id=stage_id, label=label, unit=unit, status=state, total=total,
            total_known=known, elapsed_ms=duration,
            wait_reason="shared_cooldown" if state == "cooling" else None,
            retry_at=pool.get("global_cooldown_until") if state == "cooling" else None,
            **values,
        ))

    if kind == "collection":
        discovery = observed.get("discovery", {})
        total_providers = len(run.get("providers") or [run.get("provider", "tianyancha")])
        discovery_done = discovery.get("completed", 0) >= total_providers and not discovery.get("failed")
        stage("discovery", discovery, total=total_providers, known=True, done=discovery_done,
              status="skipped" if retry else None)
        detail("discovery", "企业发现", "source", pending=discovery.get("queued", 0) + discovery.get("inflight", 0),
               incomplete=discovery.get("failed", 0))
        investment = observed.get("investment", {})
        coverage_gaps = observed.get("_coverage", {}).get("failed", 0)
        investment_applicable = not retry and "invest" in (run.get("fields") or ["invest"])
        known = (bool(investment) and sealed and discovery_done and not coverage_gaps
                 and not any(investment.get(key) for key in ("failed", "queued", "inflight")))
        stage("investment", investment, total=investment.get("discovered", 0) if known else None, known=known,
              has_gaps=bool(coverage_gaps), done=known,
              status="skipped" if not investment_applicable else None)
        detail("investment", "投资分页", "page", pending=investment.get("queued", 0) + investment.get("inflight", 0),
               incomplete=investment.get("failed", 0))
        detail("investment_coverage", "投资总量核验（不含已计失败页）", "company", incomplete=coverage_gaps)
        total = counts.get("total", 0)
        complete = counts.get("complete", 0) + counts.get("zero", 0)
        stage("icp", dict(discovered=total, completed=complete + counts.get("failed", 0),
                          started_at=observed.get("_icp_span", {}).get("started_at"),
                          updated_at=observed.get("_icp_span", {}).get("updated_at"),
                          succeeded=counts.get("complete", 0), zero=counts.get("zero", 0),
                          failed=counts.get("failed", 0), queued=counts.get("queued", counts.get("pending", 0)),
                          inflight=counts.get("inflight", 0), rate_per_sec=counts.get("recent_completed", 0) / 30),
              total=total if sealed else None, known=sealed, has_gaps=bool(counts.get("unknown")),
              begun=bool(observed.get("_icp_span")),
              done=sealed and (total > 0 or run["status"] == "succeeded"))
        icp = stages[-1]
        detail("icp", "ICP备案", "company", pending=icp.queued + icp.inflight, incomplete=icp.failed)
        detail("icp_unknown", "ICP 历史待核验", "company", incomplete=counts.get("unknown", 0))
        persisted = counts.get("persisted", 0)
    else:
        roots = len(run.get("domains") or [])
        processed = run.get("progress", 0)
        remaining = max(0, roots - processed)
        source_counts = counts.get("source_counts") or {}
        source_incomplete = sum(source_counts.get(state, 0) for state in ("partial", "failed", "cancelled"))
        source_pending = sum(source_counts.get(state, 0) for state in ("pending", "running", "missing"))
        incomplete_roots = counts.get("source_incomplete_roots", 0)
        source_unverified = processed > 0 and not source_counts and (run.get("options") or {}).get("passive", True)
        problem_roots = counts.get("source_problem_roots", roots if source_incomplete or source_pending else 0)
        verified_roots = max(0, roots - problem_roots) if terminal and not remaining and not source_unverified else 0
        stage("subdomain_sources", dict(discovered=roots, completed=run.get("progress", 0),
                                        succeeded=verified_roots,
                                        failed=incomplete_roots, queued=remaining, source_counts=source_counts),
              total=roots, known=True,
              has_gaps=bool(source_incomplete or source_pending or run["status"] == "succeeded" and remaining),
              done=terminal and not remaining,
              status="unknown" if terminal and source_unverified and not remaining else
                     "incomplete" if terminal and (source_incomplete or source_pending) else None)
        detail("subdomain_roots", "根域处理", "root", pending=remaining)
        detail("subdomain_sources", "来源执行", "source_execution", pending=source_pending, incomplete=source_incomplete)
        if terminal and source_unverified:
            detail("source_unknown", "来源覆盖待核验", "item", incomplete=1)
        # Legacy text has no stable source/root identity. Show warning evidence
        # separately; it can describe the same failed execution or a DNS gap.
        warning_count = incomplete_warnings(run.get("warnings") or [])
        detail("warnings", "覆盖警告（可能与来源重叠）", "warning", incomplete=warning_count)
        persisted = counts.get("persisted", 0)
        known = terminal and run["status"] == "succeeded"
        stage("dns", dict(discovered=persisted, completed=persisted, succeeded=persisted),
              total=persisted if known else None, known=known, done=terminal and (persisted > 0 or known))
        if (run.get("options") or {}).get("http_probe", True):
            http_known = known and counts.get("http_completed", 0) == persisted
            stage("http", dict(discovered=persisted, completed=counts.get("http_completed", 0),
                               succeeded=counts.get("http_succeeded", 0)),
                  total=persisted if http_known else None, known=http_known, done=terminal and (persisted > 0 or known))
    persist_done = terminal and (persisted > 0 or run["status"] == "succeeded" and sealed)
    stage("persist", dict(discovered=persisted, completed=persisted, succeeded=persisted),
          total=persisted if persist_done else None, known=persist_done, done=persist_done)
    pending = sum(item.queued + item.inflight for item in stages)
    incomplete = sum(item.failed for item in stages)
    incomplete += observed.get("_coverage", {}).get("failed", 0)
    incomplete += counts.get("unknown", 0)
    if kind == "subdomain":
        # Compatibility counters are conservative signals, not a sum of roots,
        # source executions and warning lines. Prefer the unit-bearing details.
        incomplete = max(incomplete, source_incomplete, warning_count, int(terminal and source_unverified))
        pending = max(pending, source_pending)
    if terminal and run["status"] != "succeeded":
        incomplete = max(1, incomplete)
        if not details:
            detail("run", "任务异常（见任务记录）", "item", incomplete=1)
    return PipelineProgress(
        run_id=run["id"], run_kind=kind, status=run["status"], observed_at=now,
        elapsed_ms=elapsed, producer_sealed=sealed, stages=stages,
        completeness=dict(complete=terminal and run["status"] == "succeeded" and not pending and not incomplete
                          and all(item.status in {"complete", "skipped"} for item in stages),
                          pending_items=pending, incomplete_items=incomplete, details=details),
        pool=dict(routable=pool["routable"], healthy=pool["ready"], cooling=pool["cooling"],
                  dead=pool["dead"], active_lanes=pool["active_lanes"]),
        unknown_holding_percent_count=int(counts.get("unknown_holding_percent_count") or 0) if kind == "collection" else 0,
    )


def api_error(status, code, message, field=None, retryable=False):
    return JSONResponse(status_code=status, content={"detail": message, "error": {
        "code": code, "message": message, "field": field, "retryable": retryable, "retry_after_ms": None,
    }})


async def _progress(run_id, kind):
    try:
        identifier = UUID(run_id)
    except ValueError:
        return api_error(422, "INVALID_RUN_ID", "任务标识无效", "run_id")
    try:
        data = await _repo().scan_progress_data(identifier, kind)
    except Exception:
        return api_error(503, "TELEMETRY_UNAVAILABLE", "阶段进度暂不可用，请稍后重试", retryable=True)
    if data is None:
        return api_error(404, "RUN_NOT_FOUND", "查询记录不存在")
    return build_progress(data[0], kind, *data[1:])


@overview_router.get("/collection-runs/{run_id}/progress", response_model=PipelineProgress)
async def collection_progress(run_id: str):
    return await _progress(run_id, "collection")


@overview_router.get("/subdomain-runs/{run_id}/progress", response_model=PipelineProgress)
async def subdomain_progress(run_id: str):
    return await _progress(run_id, "subdomain")


@overview_router.get("/overview", response_model=OverviewResponse)
async def overview():
    try:
        counts, rows, pool = await _repo().scan_overview_data()
    except Exception:
        return api_error(503, "TELEMETRY_UNAVAILABLE", "总览暂不可用，请稍后重试", retryable=True)
    now = datetime.now(timezone.utc)
    active, recent = [], []
    for row in rows:
        if row["status"] in {"running", "queued"}:
            # Counts are snapshots, not a guessed completion percentage.
            duration = elapsed_ms(row.get("started_at"), now)
            active.append(dict(id=row["id"], kind=row["kind"], title=row["title"], status=row["status"],
                               phase=row.get("phase") or row["status"], progress=row["progress"],
                               total=None, elapsed_ms=duration,
                               rate_per_min=row["progress"] * 60000 / duration if duration else 0,
                               started_at=row["started_at"]))
        else:
            recent.append({**row, "summary": {}})
    return OverviewResponse(server_time=now, runs=counts, proxies=pool, active_runs=active, recent_runs=recent)
