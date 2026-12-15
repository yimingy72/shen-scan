from __future__ import annotations

from uuid import uuid4
import asyncio
import json
import logging

import httpx
import pytest

from app import miit
from proxy_helpers import proxy_config


@pytest.mark.asyncio
async def test_phase_telemetry_preserves_cancellation_and_error(caplog):
    run_id = uuid4()
    caplog.set_level(logging.INFO, logger="app.miit")
    for error in (asyncio.CancelledError(), miit.IcpPageError("private diagnostic")):
        with pytest.raises(type(error)):
            with miit._icp_phase(run_id, "adapter_request", company="fixture"):
                raise error
    events = [json.loads(record.message.split("=", 1)[1]) for record in caplog.records]
    assert [event["outcome"] for event in events] == ["CancelledError", "IcpPageError"]
    assert all(event["run_id"] == str(run_id) and event["elapsed_seconds"] >= 0
               and event["started_at"] > 0 for event in events)
    assert "private diagnostic" not in caplog.text


@pytest.mark.asyncio
async def test_collection_telemetry_covers_zero_and_queue_without_changing_result(monkeypatch, caplog):
    async def fetch(*args, **kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    caplog.set_level(logging.INFO, logger="app.miit")
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    repo = CacheRepo()
    assert await miit._collect_icp(repo, uuid4(), ["fixture"]) == []
    events = [json.loads(record.message.split("=", 1)[1]) for record in caplog.records
              if record.message.startswith("icp_phase=")]
    assert {event["phase"] for event in events} >= {
        "input_wait", "cache_restore", "lane_wait", "route_wait",
        "adapter_request", "persist_complete", "company_attempt",
    }
    assert len(repo.cache_writes) == 1 and repo.cache_writes[0][2] == 0
    queue = [json.loads(record.message.split("=", 1)[1]) for record in caplog.records
             if record.message.startswith("icp_queue_take=")]
    assert len(queue) == 1 and queue[0]["queue_seconds"] >= 0


@pytest.mark.asyncio
async def test_missing_total_keeps_rows_but_never_succeeds_or_caches(monkeypatch):
    async def fetch(*args, **kwargs):
        return {"rows": [icp_row()], "pages": 1, "total": None}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    repo = CacheRepo()
    errors = await miit._collect_icp(repo, uuid4(), ["示例公司"])
    assert "未返回 total" in errors[0]
    assert len(repo.results) == 1
    assert not repo.cache_writes


@pytest.mark.asyncio
async def test_icp_reads_beyond_fifty_pages_within_existing_budget(monkeypatch):
    async def fetch(client, name, page, **kwargs):
        return {"rows": [icp_row(f"p{page}.example.com", str(page))], "pages": 51, "total": 51}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    repo = CacheRepo()
    assert await miit._collect_icp(repo, uuid4(), ["示例公司"]) == []
    assert len(repo.results) == 51
    assert repo.cache_writes[0][2] == 51


@pytest.mark.asyncio
async def test_icp_cancellation_stops_all_page_workers(monkeypatch):
    started = asyncio.Event()
    active = 0

    async def fetch(*args, **kwargs):
        nonlocal active
        active += 1
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            active -= 1

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    task = asyncio.create_task(miit._collect_icp(CacheRepo(), uuid4(), ["示例公司"]))
    await asyncio.wait_for(started.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert active == 0


@pytest.mark.asyncio
async def test_icp_429_stops_without_rotating_when_pause_budget_is_exhausted(monkeypatch):
    calls = []

    class Repo(CacheRepo):
        async def get_runtime_config(self):
            return proxy_config(1)

    async def fetch(client, keyword, page, **kwargs):
        calls.append(keyword)
        raise miit.IcpRateLimited(upstream=True)

    async def rotate(*args, **kwargs):
        raise AssertionError("ICP 429 must not rotate sessions")

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_RATE_LIMIT_MAX_PAUSES", 0)
    monkeypatch.setattr(miit._IcpProxyPoolScheduler, "rotate", rotate)
    errors = await asyncio.wait_for(miit._collect_icp(Repo(), uuid4(), ["A", "B"]), 1)
    assert calls == ["A"]
    assert "HTTP 429" in errors[0]
    assert "企业尝试 1 次" in errors[0]


@pytest.mark.asyncio
async def test_icp_preserves_pending_companies_and_resumes_only_after_shared_cooldown(monkeypatch):
    calls = []
    class Repo(CacheRepo):
        async def get_runtime_config(self):
            return proxy_config(1)
    async def fetch(client, keyword, page, **kwargs):
        calls.append((keyword, kwargs['route_proxy'], asyncio.get_running_loop().time()))
        if len(calls) == 1:
            raise miit.IcpRateLimited(1, upstream=True)
        return {'rows': [], 'pages': 1, 'total': 0}
    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit, 'ICP_CONCURRENCY', 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, 'ICP_COMPANY_RETRY_BACKOFF_SECONDS', 0)
    errors = await asyncio.wait_for(miit._collect_icp(Repo(), uuid4(), ['A', 'B', 'C']), 4)
    assert errors == []
    assert sorted(row[0] for row in calls) == ['A', 'A', 'B', 'C']
    assert all(row[2]-calls[0][2] >= 0.99 for row in calls[1:])
    # A cooled entry is eligible again after the shared delay; warming the
    # whole spare pool is unnecessary when this hot set can serve the backlog.
    assert {row[1] for row in calls} <= {"http://proxy0.test:8080", "http://proxy1.test:8080"}


@pytest.mark.asyncio
async def test_icp_repeated_rate_limits_have_bounded_task_resumption(monkeypatch):
    calls = []
    class Repo(CacheRepo):
        async def get_runtime_config(self):
            return proxy_config(1)
    async def fetch(*args, **kwargs):
        calls.append(asyncio.get_running_loop().time())
        raise miit.IcpRateLimited(1, upstream=True)
    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit, 'ICP_CONCURRENCY', 1)
    monkeypatch.setattr(miit, 'ICP_RATE_LIMIT_MAX_PAUSES', 1)
    monkeypatch.setattr(miit, 'ICP_COMPANY_RETRY_BACKOFF_SECONDS', 0)
    errors = await asyncio.wait_for(miit._collect_icp(Repo(), uuid4(), ['A', 'B', 'C']), 6)
    assert len(calls) == 2 and calls[1]-calls[0] >= 0.99
    assert '上限' in errors[0] and '429' in errors[0]


@pytest.mark.asyncio
async def test_global_cooldown_race_requeues_instead_of_failing_the_enterprise(monkeypatch):
    """P0-2: a 429 armed between two awaits must not kill a queued company."""
    calls: list[str] = []
    armed = False
    original_record = miit._record_company

    async def record(repo, run_id, name, status, **values):
        nonlocal armed
        await original_record(repo, run_id, name, status, **values)
        if status == 'running' and not armed:
            # Another lane hits 429 while this enterprise is already marked
            # running: exactly the window that used to fail it for good.
            armed = True
            loop = asyncio.get_running_loop()
            miit._icp_cooldowns[loop] = loop.time() + 0.05

    async def fetch(client, keyword, page, **kwargs):
        calls.append(keyword)
        return {'rows': [], 'pages': 1, 'total': 0}

    monkeypatch.setattr(miit, '_record_company', record)
    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit, 'ICP_CONCURRENCY', 1)
    monkeypatch.setattr(miit, 'ICP_COOLDOWN_MAX_REQUEUES', 3)
    monkeypatch.setattr(miit.settings, 'icp_proxy_request_gap_seconds', 0)
    monkeypatch.setattr(miit.settings, 'icp_batch_pause_seconds', 0)
    miit._icp_cooldowns.clear()
    try:
        errors = await asyncio.wait_for(miit._collect_icp(CacheRepo(), uuid4(), ['A']), 4)
    finally:
        miit._icp_cooldowns.clear()

    assert armed
    assert calls == ['A']
    assert errors == []


@pytest.mark.asyncio
async def test_enterprise_fails_only_after_the_cooldown_requeue_limit(monkeypatch):
    calls: list[str] = []
    statuses: list[str] = []
    original_record = miit._record_company

    async def record(repo, run_id, name, status, **values):
        await original_record(repo, run_id, name, status, **values)
        statuses.append(status)
        if status == 'running':
            # The run-wide cooldown is re-armed before every first page.
            loop = asyncio.get_running_loop()
            miit._icp_cooldowns[loop] = loop.time() + 0.01

    async def fetch(client, keyword, page, **kwargs):
        calls.append(keyword)
        return {'rows': [], 'pages': 1, 'total': 0}

    monkeypatch.setattr(miit, '_record_company', record)
    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit, 'ICP_CONCURRENCY', 1)
    monkeypatch.setattr(miit, 'ICP_COOLDOWN_MAX_REQUEUES', 2)
    monkeypatch.setattr(miit.settings, 'icp_proxy_request_gap_seconds', 0)
    monkeypatch.setattr(miit.settings, 'icp_batch_pause_seconds', 0)
    miit._icp_cooldowns.clear()
    try:
        errors = await asyncio.wait_for(miit._collect_icp(CacheRepo(), uuid4(), ['A']), 4)
    finally:
        miit._icp_cooldowns.clear()

    # Two requeues, then an explicit failure that names the reason. No page
    # was ever requested, so the enterprise stays pending for a later retry.
    assert calls == []
    assert statuses.count('running') == 3
    assert 'pending' in statuses
    assert '全局冷却重试 2 次后仍失败' in errors[0]


@pytest.mark.asyncio
async def test_cooldown_requeue_inside_a_retry_round_is_still_the_same_round(monkeypatch, caplog):
    """A deferral must not turn one retry round into two.

    Round 0 fails A, the retry round arms the run-wide cooldown before A's
    first page, and the requeue puts A back in the *same* round queue. The
    final report therefore still says one retry round, not two.
    """
    calls: list[str] = []
    round_takes: list[bool] = []
    retry_round_started = False
    original_record = miit._record_company

    async def record(repo, run_id, name, status, **values):
        nonlocal retry_round_started
        await original_record(repo, run_id, name, status, **values)
        if status == 'running' and len(calls) == 1:
            # Round 0 already failed once: this is the retry-round take.
            retry_round_started = True
            round_takes.append(True)
            loop = asyncio.get_running_loop()
            miit._icp_cooldowns[loop] = loop.time() + 0.01

    async def fetch(client, keyword, page, **kwargs):
        calls.append(keyword)
        raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")

    monkeypatch.setattr(miit, '_record_company', record)
    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit, 'ICP_CONCURRENCY', 1)
    monkeypatch.setattr(miit, 'ICP_COMPANY_MAX_ATTEMPTS', 1)
    monkeypatch.setattr(miit, 'ICP_COMPANY_RETRY_ROUNDS', 1)
    monkeypatch.setattr(miit, 'ICP_PROXY_ERROR_RETRIES', 0)
    monkeypatch.setattr(miit, 'ICP_COOLDOWN_MAX_REQUEUES', 2)
    monkeypatch.setattr(miit.settings, 'icp_proxy_request_gap_seconds', 0)
    monkeypatch.setattr(miit.settings, 'icp_batch_pause_seconds', 0)
    miit._icp_cooldowns.clear()
    try:
        with caplog.at_level('WARNING', logger='app.miit'):
            errors = await asyncio.wait_for(miit._collect_icp(CacheRepo(), uuid4(), ['A']), 6)
    finally:
        miit._icp_cooldowns.clear()

    assert retry_round_started
    # Round 0 spent the only page request; every retry-round take met the armed
    # cooldown, so the requeues sent nothing and ended in the requeue cap.
    assert calls == ['A']
    assert '全局冷却重试 2 次后仍失败' in errors[0]
    assert '二轮重试仍失败' in errors[0]
    assert '因全局冷却重新入队 2 次' in errors[0]
    failure_log = [item for item in caplog.text.splitlines() if 'icp_company_failure' in item]
    # The deferral must not turn one retry round into two.
    assert failure_log and '"retry_rounds": 1' in failure_log[-1]


def icp_row(domain: str = "example.com", licence: str = "京ICP备1号") -> dict:
    return {
        "mainId": "main-1",
        "unitName": "示例公司",
        "mainLicence": "京ICP备1号",
        "serviceLicence": licence,
        "domain": domain,
        "natureName": "企业",
        "updateRecordTime": "2026-09-03",
    }


class CacheRepo:
    def __init__(self, caches=None):
        self.caches = caches or {}
        self.results = []
        self.stats = []
        self.cache_writes = []
        self.registered = []
        self.statuses = {}

    async def register_icp_companies(self, run_id, names):
        self.registered.extend(names)

    async def update_icp_company(self, run_id, name, status, **values):
        self.statuses.setdefault(name, []).append((status, values))

    def final_state(self, name):
        return self.statuses[name][-1]

    async def get_icp_company_caches(self, names, version):
        assert version == miit.ICP_CACHE_VERSION
        return {name: self.caches[name] for name in names if name in self.caches}

    async def add_icp_cache_stats(self, run_id, hits, live):
        self.stats.append((run_id, hits, live))

    async def upsert_entity(self, provider, external_id, name, payload):
        return uuid4()

    async def add_result(self, run_id, entity_id, category, payload, source_url, raw_payload):
        self.results.append((run_id, category, payload, raw_payload))

    async def upsert_icp_company_cache(self, name, rows, total, version, ttl_seconds):
        self.cache_writes.append((name, rows, total, version, ttl_seconds))

    async def get_runtime_config(self):
        return proxy_config()


@pytest.mark.asyncio
async def test_fresh_complete_cache_skips_live_request(monkeypatch):
    row = icp_row()
    repo = CacheRepo(
        {
            "示例公司": {
                "company_name": "示例公司",
                "rows": [row],
                "reported_total": 1,
                "saved_total": 1,
                "complete": True,
                "query_version": miit.ICP_CACHE_VERSION,
            }
        }
    )
    run_id = uuid4()

    async def should_not_fetch(*_args, **_kwargs):
        raise AssertionError("完整缓存命中后不应请求 ICP 接口")

    async def should_not_warmup(*_args, **_kwargs):
        raise AssertionError("完整缓存命中后不应预热 ICP 入口")

    monkeypatch.setattr(miit, "_fetch_page", should_not_fetch)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", should_not_warmup)
    errors = await miit._collect_icp(repo, run_id, [" 示例公司 "])

    assert errors == []
    assert repo.stats == [(run_id, 1, 0)]
    assert len(repo.results) == 1
    assert repo.results[0][2]["domain"] == "example.com"
    assert repo.cache_writes == []


@pytest.mark.asyncio
async def test_live_icp_warms_ready_proxies_before_queries(monkeypatch):
    warmups = []

    async def warmup(client, proxies, *, run_id=None, on_lane_ready=None, skip_route=None):
        warmups.append((list(proxies), run_id))
        if on_lane_ready is not None:
            for index in range(len(proxies)):
                await on_lane_ready(index)
        return {"requested": len(proxies), "warmed": len(proxies), "reused": 0, "failed": 0, "skipped": 0}

    async def fetch(*_args, **_kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    run_id = uuid4()
    errors = await miit._collect_icp(CacheRepo(), run_id, ["示例公司"])
    assert errors == []
    assert len(warmups) == 1
    assert warmups[0][1] == run_id
    assert warmups[0][0]


@pytest.mark.asyncio
async def test_fetch_page_surfaces_cold_warm_diagnostics(caplog):
    class Client:
        async def get(self, *_args, **_kwargs):
            import httpx
            return httpx.Response(200, json={
                "code": 200,
                "params": {"list": [], "pages": 1, "total": 0},
                "diagnostics": {
                    "page_kind": "warm",
                    "auth_age_seconds": 1.5,
                    "auth_remaining_seconds": 18.2,
                    "auth_uses": 2,
                    "auth_renewed": False,
                    "timings_ms": {"auth_ms": 0, "query_ms": 900, "total_ms": 900},
                },
            })

    with caplog.at_level("INFO"):
        result = await miit._fetch_page(Client(), "示例公司", 1, session_key="pool_x_0")
    assert result["diagnostics"]["page_kind"] == "warm"
    assert result["diagnostics"]["auth_uses"] == 2
    payload = next(
        record.message.split("=", 1)[1]
        for record in caplog.records
        if record.message.startswith("icp_page_fetch=")
    )
    import json
    body = json.loads(payload)
    assert body["page_kind"] == "warm" and body["auth_uses"] == 2


def test_cache_requires_exact_complete_deduplicated_snapshot():
    row = icp_row()
    base = {
        "rows": [row],
        "reported_total": 1,
        "saved_total": 1,
        "complete": True,
        "query_version": miit.ICP_CACHE_VERSION,
    }
    assert miit._validated_cached_rows(base, "示例公司") == [row]
    assert miit._validated_cached_rows({**base, "complete": False}, "示例公司") is None
    assert miit._validated_cached_rows({**base, "saved_total": 2}, "示例公司") is None
    assert miit._validated_cached_rows({**base, "reported_total": 2}, "示例公司") is None
    assert miit._validated_cached_rows(
        {**base, "query_version": "old-version"}, "示例公司"
    ) is None
    assert miit._validated_cached_rows(
        {**base, "rows": [row, dict(row)]}, "示例公司"
    ) is None


@pytest.mark.asyncio
async def test_invalid_cache_falls_back_to_live_and_replaces_it(monkeypatch):
    row = icp_row()
    repo = CacheRepo(
        {
            "示例公司": {
                "rows": [row],
                "reported_total": 2,
                "saved_total": 1,
                "complete": True,
                "query_version": miit.ICP_CACHE_VERSION,
            }
        }
    )
    calls = []

    async def fetch(_client, keyword, page, **_kwargs):
        calls.append((keyword, page))
        return {"rows": [row], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit.settings, "miit_api_url", "http://icp.test")
    errors = await miit._collect_icp(repo, uuid4(), ["示例公司"])

    assert errors == []
    assert calls == [("示例公司", 1)]
    assert repo.stats[0][1:] == (0, 1)
    assert len(repo.results) == 1
    assert repo.cache_writes[0][0:4] == (
        "示例公司",
        [row],
        1,
        miit.ICP_CACHE_VERSION,
    )


@pytest.mark.asyncio
async def test_zero_result_uses_shorter_cache_ttl(monkeypatch):
    repo = CacheRepo()

    async def fetch(_client, _keyword, _page, **_kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit.settings, "miit_api_url", "http://icp.test")
    monkeypatch.setattr(miit.settings, "icp_cache_ttl_hours", 24)
    monkeypatch.setattr(miit.settings, "icp_zero_cache_ttl_hours", 6)
    errors = await miit._collect_icp(repo, uuid4(), ["无备案公司"])

    assert errors == []
    assert repo.results == []
    assert repo.cache_writes == [
        ("无备案公司", [], 0, miit.ICP_CACHE_VERSION, 6 * 3600)
    ]


@pytest.mark.asyncio
async def test_incomplete_result_is_never_cached():
    repo = CacheRepo()
    await miit._store_icp_cache(repo, "示例公司", [icp_row()], reported_total=2)
    assert repo.cache_writes == []


@pytest.mark.asyncio
async def test_company_round_reuses_slot_without_waiting_for_slowest_company():
    import asyncio

    release_slow = asyncio.Event()
    next_started = asyncio.Event()
    started = []

    async def collect(name):
        started.append(name)
        if name == "slow":
            await release_slow.wait()
        if name == "next":
            next_started.set()
        return None

    task = asyncio.create_task(
        miit._run_company_round(["slow", "fast", "next"], 2, collect)
    )
    await asyncio.wait_for(next_started.wait(), timeout=1)
    assert started == ["slow", "fast", "next"]
    assert not task.done()
    release_slow.set()
    assert await task == [("slow", None), ("fast", None), ("next", None)]


@pytest.mark.asyncio
async def test_cache_restore_writes_multiple_companies_in_one_batch(monkeypatch):
    first = icp_row("a.example.com", "京ICP备1号")
    second = icp_row("b.example.com", "京ICP备2号")
    second["unitName"] = "另一家公司"
    second["mainId"] = "main-2"
    repo = CacheRepo(
        {
            "示例公司": {
                "company_name": "示例公司",
                "rows": [first],
                "reported_total": 1,
                "saved_total": 1,
                "complete": True,
                "query_version": miit.ICP_CACHE_VERSION,
            },
            "另一家公司": {
                "company_name": "另一家公司",
                "rows": [second],
                "reported_total": 1,
                "saved_total": 1,
                "complete": True,
                "query_version": miit.ICP_CACHE_VERSION,
            },
        }
    )
    writes = []

    async def capture(repo, run_id, companies):
        writes.append(companies)

    monkeypatch.setattr(miit, "_save_icp_pages", capture)
    monkeypatch.setattr(miit, "_fetch_page", lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("不应实时查询")))
    errors = await miit._collect_icp(repo, uuid4(), ["示例公司", "另一家公司"])
    assert errors == []
    assert len(writes) == 1
    assert [name for name, _rows in writes[0]] == ["示例公司", "另一家公司"]


def test_concurrency_env_overrides_are_bounded(monkeypatch):
    monkeypatch.setenv("ICP_CONCURRENCY", "999")
    monkeypatch.setenv("ICP_WARMUP_CONCURRENCY", "0")
    monkeypatch.setenv("ICP_PROBE_CONCURRENCY", "999")
    monkeypatch.setenv("ICP_WARMUP_TIMEOUT_SECONDS", "nope")
    assert miit._env_int("ICP_CONCURRENCY", 40, minimum=1, maximum=40) == 40
    assert miit._env_int("ICP_WARMUP_CONCURRENCY", 2, minimum=1, maximum=32) == 1
    assert miit._env_int("ICP_PROBE_CONCURRENCY", 20, minimum=1, maximum=64) == 64
    assert miit._env_float("ICP_WARMUP_TIMEOUT_SECONDS", 60.0, minimum=5.0, maximum=300.0) == 60.0


def test_concurrency_env_overrides_apply_at_import(monkeypatch):
    import importlib

    monkeypatch.setenv("ICP_CONCURRENCY", "3")
    monkeypatch.setenv("ICP_WARMUP_CONCURRENCY", "4")
    monkeypatch.setenv("ICP_PROBE_CONCURRENCY", "7")
    monkeypatch.setenv("ICP_WARMUP_TIMEOUT_SECONDS", "45")
    module = importlib.reload(miit)
    try:
        assert module.ICP_CONCURRENCY == 3
        assert module.ICP_WARMUP_CONCURRENCY == 4
        assert module.ICP_PROBE_CONCURRENCY == 7
        assert module.ICP_WARMUP_TIMEOUT_SECONDS == 45.0
    finally:
        monkeypatch.delenv("ICP_CONCURRENCY")
        monkeypatch.delenv("ICP_WARMUP_CONCURRENCY")
        monkeypatch.delenv("ICP_PROBE_CONCURRENCY")
        monkeypatch.delenv("ICP_WARMUP_TIMEOUT_SECONDS")
        importlib.reload(miit)


def test_probe_concurrency_defaults_to_twenty(monkeypatch):
    import importlib

    monkeypatch.delenv("ICP_PROBE_CONCURRENCY", raising=False)
    module = importlib.reload(miit)
    try:
        assert module.settings.icp_probe_concurrency == 20
        assert module.ICP_PROBE_CONCURRENCY == 20
    finally:
        importlib.reload(miit)


def test_icp_cooldown_classes_use_configured_pause(monkeypatch):
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 12.5)
    assert miit.IcpRateLimited().delay == 12.5
    assert miit.IcpWafBlocked("测试").delay == 12.5
    assert miit.IcpRateLimited(3).delay == 3
    assert miit.IcpWafBlocked("测试", 3).delay == 12.5


@pytest.mark.asyncio
async def test_live_icp_uses_configured_lane_throttle(monkeypatch):
    captured = {}
    real_scheduler = miit._IcpProxyPoolScheduler

    def capture_scheduler(routes, request_limit, pause_seconds=0.0, min_interval_seconds=0.0, **kwargs):
        captured.update(
            routes=list(routes),
            request_limit=request_limit,
            pause_seconds=pause_seconds,
            min_interval_seconds=min_interval_seconds,
        )
        return real_scheduler(
            routes, request_limit,
            pause_seconds=pause_seconds, min_interval_seconds=min_interval_seconds,
            **kwargs,
        )

    async def noop_warmup(*_args, **_kwargs):
        return {}

    async def fetch(*_args, **_kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit.settings, "icp_proxy_request_limit", 3)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 1.25)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 9.5)
    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", capture_scheduler)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", noop_warmup)
    monkeypatch.setattr(miit, "_fetch_page", fetch)

    assert await miit._collect_icp(CacheRepo(), uuid4(), ["示例公司"]) == []
    assert captured["request_limit"] == 3
    assert captured["pause_seconds"] == 9.5
    assert captured["min_interval_seconds"] == 1.25
    assert captured["routes"]


@pytest.mark.asyncio
async def test_queries_start_before_every_proxy_finishes_warmup(monkeypatch):
    """A warm lane serves while the rest of the pool is still warming."""
    warmup_started = asyncio.Event()
    release_warmup = asyncio.Event()
    queried = asyncio.Event()

    async def warmup(client, routes, *, run_id=None, on_lane_ready=None, skip_route=None):
        warmup_started.set()
        await on_lane_ready(0)
        await release_warmup.wait()
        for index in range(1, len(routes)):
            await on_lane_ready(index)
        return {"requested": len(routes), "warmed": len(routes),
                "reused": 0, "failed": 0, "skipped": 0}

    async def fetch(*_args, **_kwargs):
        queried.set()
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)

    task = asyncio.create_task(miit._collect_icp(CacheRepo(), uuid4(), ["示例公司"]))
    await asyncio.wait_for(warmup_started.wait(), 1)
    await asyncio.wait_for(queried.wait(), 1)
    assert not release_warmup.is_set()
    release_warmup.set()
    assert await asyncio.wait_for(task, 2) == []


@pytest.mark.asyncio
async def test_warmup_activates_lane_when_upstream_fails(monkeypatch):
    ready = []

    class Client:
        async def post(self, *_args, **_kwargs):
            raise RuntimeError("connection refused")

    summary = await miit._warmup_ready_proxies(
        Client(), ["http://proxy.test:8080"], on_lane_ready=ready.append,
    )
    assert summary["failed"] == 1
    assert ready == [0]


@pytest.mark.asyncio
async def test_warmup_uses_one_session_per_lane(monkeypatch):
    sessions = []
    ready = []

    class Client:
        async def post(self, _path, **kwargs):
            import httpx
            sessions.append(kwargs["json"]["session_key"])
            return httpx.Response(200, json={"code": 200})

    summary = await miit._warmup_ready_proxies(
        Client(), ["http://proxy.test:8080", "http://proxy.test:8080"],
        on_lane_ready=ready.append,
    )
    assert summary["warmed"] == 2
    assert len(set(sessions)) == 2
    assert ready == [0, 1]


@pytest.mark.asyncio
async def test_second_round_recovers_a_failed_company(monkeypatch):
    calls = {}

    async def fetch(_client, name, _page, **_kwargs):
        calls[name] = calls.get(name, 0) + 1
        if name == "偶发失败" and calls[name] == 1:
            raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    repo = CacheRepo()

    errors = await miit._collect_icp(repo, uuid4(), ["健康公司", "偶发失败"])

    assert errors == []
    assert calls == {"健康公司": 1, "偶发失败": 2}
    assert repo.final_state("偶发失败")[0] == "complete"
    assert repo.final_state("偶发失败")[1]["record_count"] == 0
    assert repo.final_state("偶发失败")[1]["reported_total"] == 0


@pytest.mark.asyncio
async def test_second_round_exhaustion_marks_the_final_failure(monkeypatch):
    async def fetch(*_args, **_kwargs):
        raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    repo = CacheRepo()

    errors = await miit._collect_icp(repo, uuid4(), ["坏公司"])

    assert len(errors) == 1 and "自适应收敛重试 3 轮仍失败" in errors[0]
    assert "连续 3 轮尾部收敛零进展，触发熔断停止" in errors[0]
    status, values = repo.final_state("坏公司")
    assert status == "incomplete"
    assert "自适应收敛重试 3 轮仍失败" in values["reason"]
    assert values["record_count"] == 0
    # The first-round failure reason must not survive the final write.
    assert len(repo.statuses["坏公司"]) >= 3


@pytest.mark.asyncio
async def test_retry_rounds_zero_disables_the_second_pass(monkeypatch):
    calls = []

    async def fetch(_client, name, _page, **_kwargs):
        calls.append(name)
        raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)

    errors = await miit._collect_icp(CacheRepo(), uuid4(), ["坏公司"])

    assert len(errors) == 1
    assert calls == ["坏公司"]


@pytest.mark.asyncio
async def test_each_company_persists_its_final_state(monkeypatch):
    async def fetch(_client, name, _page, **_kwargs):
        if name == "有备案":
            return {"rows": [icp_row()], "pages": 1, "total": 1}
        if name == "无备案":
            return {"rows": [], "pages": 1, "total": 0}
        raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    repo = CacheRepo()

    errors = await miit._collect_icp(repo, uuid4(), ["有备案", "无备案", "失败"])

    assert len(errors) == 1 and "失败" in errors[0]
    status, values = repo.final_state("有备案")
    assert status == "complete" and values["record_count"] == 1
    assert values["reported_total"] == 1
    status, values = repo.final_state("无备案")
    assert status == "complete" and values["record_count"] == 0
    assert values["reported_total"] == 0
    status, values = repo.final_state("失败")
    assert status == "incomplete" and values["reason"]


@pytest.mark.asyncio
async def test_lane_expansion_keeps_one_budget_per_egress(monkeypatch):
    """Configuring two lanes per proxy must not create two 5-page buckets."""
    captured = {}
    real_scheduler = miit._IcpProxyPoolScheduler

    def capture_scheduler(routes, request_limit, pause_seconds=0.0, min_interval_seconds=0.0, **kwargs):
        scheduler = real_scheduler(
            routes, request_limit,
            pause_seconds=pause_seconds, min_interval_seconds=min_interval_seconds, **kwargs,
        )
        captured["routes"] = list(routes)
        captured["scheduler"] = scheduler
        return scheduler

    class Repo(CacheRepo):
        async def get_runtime_config(self):
            return proxy_config(1)

    async def warmup(*_args, on_lane_ready=None, **_kwargs):
        if on_lane_ready is not None:
            await on_lane_ready(0)
            await on_lane_ready(1)
        return {}

    async def fetch(*_args, **_kwargs):
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit.settings, "icp_proxy_concurrency_per_node", 2)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", capture_scheduler)
    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    monkeypatch.setattr(miit, "_fetch_page", fetch)

    assert await miit._collect_icp(Repo(), uuid4(), ["示例公司"]) == []

    scheduler = captured["scheduler"]
    assert captured["routes"] == ["http://proxy0.test:8080", "http://proxy0.test:8080"]
    assert scheduler.egresses == ["http://proxy0.test:8080"]
    assert len(scheduler.used) == 1
    assert len(scheduler.busy) == 2


@pytest.mark.asyncio
async def test_second_round_prefers_a_surviving_egress(monkeypatch):
    """The retry round must not be pinned to the egress that just failed."""
    seen = []

    async def fetch(_client, name, _page, route_proxy="", **_kwargs):
        seen.append((name, route_proxy))
        failed_before = sum(1 for item_name, _proxy in seen[:-1] if item_name == "偶发失败")
        if name == "偶发失败" and not failed_before:
            raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")
        return {"rows": [], "pages": 1, "total": 0}

    class Repo(CacheRepo):
        async def get_runtime_config(self):
            return proxy_config(2)

    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 1)
    monkeypatch.setattr(miit, "ICP_PROXY_ERROR_RETRIES", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)

    assert await miit._collect_icp(Repo(), uuid4(), ["偶发失败", "健康公司"]) == []

    attempts = [proxy for name, proxy in seen if name == "偶发失败"]
    assert len(attempts) == 2
    assert attempts[0] != attempts[1]


@pytest.mark.asyncio
async def test_warmup_skips_dead_egress_without_shifting_lane_indices(monkeypatch):
    """Dead exits are skipped by URL; warm callbacks keep scheduler lane indices."""
    ready = []
    sessions = []

    class Client:
        async def post(self, _path, **kwargs):
            import httpx
            sessions.append(kwargs["json"]["session_key"])
            return httpx.Response(200, json={"code": 200})

    summary = await miit._warmup_ready_proxies(
        Client(), ["http://a", "http://a", "http://b", "http://b"],
        on_lane_ready=ready.append,
        skip_route=lambda route: route == "http://a",
    )

    assert ready == [2, 3]
    assert summary["requested"] == 2 and summary["egresses"] == 1
    assert len(set(sessions)) == 2


@pytest.mark.asyncio
async def test_probe_stage_uses_its_own_wider_concurrency(monkeypatch):
    """73 exits probe in parallel instead of queueing behind warmup slots."""
    active = 0
    peak = 0

    async def probe(_route):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1

    monkeypatch.setattr(miit, "ICP_PROBE_CONCURRENCY", 20)
    monkeypatch.setattr(miit, "ICP_WARMUP_CONCURRENCY", 1)
    routes = [f"http://exit{index}.test:1080" for index in range(73)]
    scheduler = miit._IcpProxyPoolScheduler(routes, 5, probe=probe)

    summary = await scheduler.probe_routes()

    assert summary == {"probed": 73, "passed": 73, "failed": 0, "skipped": 0}
    assert peak == 20
    assert all(item["state"] == "healthy" for item in scheduler.health_snapshot())


@pytest.mark.asyncio
async def test_probe_concurrency_keeps_the_health_state_machine(monkeypatch):
    """More parallel probes must not turn one failed probe into a dead exit."""
    failed = {
        "http://exit1.test:1080",
        "http://exit2.test:1080",
        "http://exit3.test:1080",
    }

    async def probe(route):
        if route in failed:
            raise miit.ProxyPoolError("connection refused")
        await asyncio.sleep(0)

    monkeypatch.setattr(miit, "ICP_PROBE_CONCURRENCY", 20)
    routes = [f"http://exit{index}.test:1080" for index in range(73)]
    scheduler = miit._IcpProxyPoolScheduler(routes, 5, probe=probe)

    summary = await scheduler.probe_routes()

    assert summary == {"probed": 73, "passed": 70, "failed": 3, "skipped": 0}
    for index, route in enumerate(scheduler.routes):
        health = scheduler.health[scheduler.budget_indices[index]]
        assert health.state == ("suspect" if route in failed else "healthy")
        assert health.consecutive_failures == (1 if route in failed else 0)


@pytest.mark.asyncio
async def test_warmup_stage_keeps_its_own_narrow_concurrency(monkeypatch):
    """Raising the probe budget must not widen the JSL/captcha warmup."""
    active = 0
    peak = 0

    class Client:
        async def post(self, _path, **_kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            try:
                await asyncio.sleep(0.02)
            finally:
                active -= 1
            return httpx.Response(200, json={"code": 200})

    monkeypatch.setattr(miit, "ICP_PROBE_CONCURRENCY", 20)
    monkeypatch.setattr(miit, "ICP_WARMUP_CONCURRENCY", 3)
    routes = [f"http://exit{index}.test:1080" for index in range(73)]

    summary = await miit._warmup_ready_proxies(Client(), routes)

    assert summary["warmed"] == 73
    assert peak == 3
