"""Event barriers for dynamic ICP capacity and activation identity."""
from __future__ import annotations

import asyncio
from collections import Counter
from uuid import uuid4

import pytest

from app import miit
from app.icp_budget import IcpProxyCooling, IcpSharedRateLimited
from app.proxy_pool import ProxyPoolError


def _manual(host: str, status: str = "ok") -> dict:
    return {
        "id": str(uuid4()), "scheme": "http", "host": host, "port": 8080,
        "username": "", "password": "", "enabled": True, "status": status,
        "tyc_ok": True, "latency_ms": 1, "cooldown_seconds": 0.0,
    }


def _managed(url: str) -> dict:
    return {
        "id": str(uuid4()), "url": url, "scheme": "http", "status": "active",
        "approved": True, "source": "manual",
        "capabilities": {"icp_ok": True, "tyc_ok": True, "global_ok": True},
        "latency_ms": 1, "cooldown_seconds": 0.0,
    }


def _config(*rows: dict, managed: list[dict] | None = None) -> dict:
    return {"proxy_pool": "manual", "manual_proxies": list(rows),
            "proxy_pool_nodes": list(managed or [])}


class _Repo:
    def __init__(self, config):
        self.config = config
        self.statuses = []
        self.proxy_calls = 0

    async def get_runtime_config(self):
        return self.config

    async def get_proxy_runtime_config(self):
        self.proxy_calls += 1
        return self.config

    async def get_icp_company_caches(self, names, version):
        return {}

    async def register_icp_companies(self, run_id, names):
        return None

    async def update_icp_company(self, run_id, name, status, **values):
        self.statuses.append((name, status, values))

    async def upsert_entity(self, *args):
        return uuid4()

    async def add_result(self, *args):
        return None

    async def upsert_icp_company_cache(self, *args):
        return None

    async def add_icp_cache_stats(self, *args):
        return None


def _prep(monkeypatch, repo, fetch, *, concurrency=2, probe=None,
          warmup_enabled=False):
    if probe is None:
        async def probe(route):
            return None
    monkeypatch.setattr(miit, "_build_egress_probe", lambda repo, config: probe)
    monkeypatch.setattr(miit, "_fetch_page", fetch)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", warmup_enabled)
    monkeypatch.setattr(miit, "ICP_RUNTIME_ROUTE_REFRESH_SECONDS", 0.05)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_SECONDS", 0.05)
    monkeypatch.setattr(miit, "ICP_EGRESS_ACTIVATION_RETRY_MAX_SECONDS", 0.2)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", concurrency)
    return asyncio.create_task(
        miit._collect_icp(repo, uuid4(), [f"评审企业{i}" for i in range(3)])
    )


async def _finish(task, release):
    release.set()
    return await asyncio.wait_for(task, 5)


@pytest.mark.asyncio
async def test_dynamic_worker_exception_fails_without_success_or_final_running(monkeypatch):
    """A dynamically appended worker's pre-page DB error must not be swallowed.

    ``running`` is a legitimate historical transition for completed subjects;
    the final per-subject state must not remain running and the collection must
    not report success. The failed worker's subject has no writable terminal
    state (the DB write itself failed), which is propagated as the run error.
    """
    class BoomRepo(_Repo):
        def __init__(self, config):
            super().__init__(config)
            self.boom = asyncio.Event()

        async def update_icp_company(self, run_id, name, status, **values):
            if name == "评审企业1" and status == "running":
                self.boom.set()
                raise RuntimeError("dynamic worker DB boom")
            await super().update_icp_company(run_id, name, status, **values)

    repo = BoomRepo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    seen = []

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        seen.append((name, route))
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        repo.config["manual_proxies"].append(_manual("b.test"))
        await asyncio.wait_for(repo.boom.wait(), 2)
        release_first.set()
        result = await asyncio.wait_for(task, 5)
        final = {}
        for name, status, _ in repo.statuses:
            final[name] = status
        assert result, "dynamic worker exception was swallowed; collection returned success"
        assert final.get("评审企业0") == "complete"
        assert final.get("评审企业2") == "complete"
        assert final.get("评审企业1") is None
        assert "running" not in final.values()
        assert [name for name, _ in seen] == ["评审企业0", "评审企业2"]
    finally:
        release_first.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_new_route_waits_for_warmup_callback_or_completion(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    b_warmup_started = asyncio.Event()
    release_b_warmup = asyncio.Event()
    b_dispatched = asyncio.Event()
    routes = []

    async def warmup(client, proxies, *, run_id=None, on_lane_ready=None, skip_route=None):
        if any("b.test" in proxy for proxy in proxies):
            b_warmup_started.set()
            await release_b_warmup.wait()
        if on_lane_ready is not None:
            for index in range(len(proxies)):
                await on_lane_ready(index)
        return {"requested": len(proxies), "warmed": len(proxies),
                "reused": 0, "failed": 0, "skipped": 0}

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == "http://b.test:8080":
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    task = _prep(monkeypatch, repo, fetch, concurrency=2, warmup_enabled=True)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        repo.config["manual_proxies"].append(_manual("b.test"))
        await asyncio.wait_for(b_warmup_started.wait(), 2)
        await asyncio.sleep(0.2)
        assert not b_dispatched.is_set(), f"B dispatched before warmup; routes={routes}"
    finally:
        release_b_warmup.set()
        release_first.set()
        await asyncio.wait_for(task, 5)


@pytest.mark.asyncio
async def test_explicit_403_stop_survives_remove_readd(monkeypatch):
    url = "http://c.test:8080"
    repo = _Repo(_config(_manual("a.test"), _manual("c.test", "configured")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    calls = 0

    async def probe(route):
        nonlocal calls
        if route == url:
            calls += 1
            raise ProxyPoolError("代理 c.test 访问工信部返回 HTTP 403")

    async def fetch(client, name, page, **kwargs):
        if not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        await asyncio.sleep(0.15)
        assert calls == 1
        repo.config["manual_proxies"] = [
            row for row in repo.config["manual_proxies"] if row["host"] != "c.test"
        ]
        await asyncio.sleep(0.15)
        repo.config["manual_proxies"].append(_manual("c.test", "configured"))
        await asyncio.sleep(0.2)
        assert calls == 1, f"explicit 403 was retried after remove/readd: {calls}"
    finally:
        await _finish(task, release_first)


@pytest.mark.asyncio
async def test_transient_attempt_budget_survives_same_identity_remove_readd(monkeypatch):
    url = "http://t.test:8080"
    transient = _manual("t.test", "configured")
    repo = _Repo(_config(_manual("a.test"), transient))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    first_probe = asyncio.Event()
    calls = 0

    async def probe(route):
        nonlocal calls
        if route == url:
            calls += 1
            if calls == 1:
                first_probe.set()
            raise ProxyPoolError("代理连接超时")

    async def fetch(client, name, page, **kwargs):
        if not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        await asyncio.wait_for(first_probe.wait(), 2)
        assert calls == 1
        # Remove and re-add the same row object: same URL + same budget scope.
        repo.config["manual_proxies"] = [
            row for row in repo.config["manual_proxies"] if row["host"] != "t.test"
        ]
        await asyncio.sleep(0.08)
        repo.config["manual_proxies"].append(transient)
        async with asyncio.timeout(2):
            while calls < 3:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.15)
        assert calls == 3, f"transient attempts reset after same-identity readd: {calls}"
    finally:
        await _finish(task, release_first)


@pytest.mark.asyncio
async def test_scope_change_old_probe_cannot_activate_new_identity(monkeypatch):
    url = "http://b.test:8080"
    b_manual = _manual("b.test", "configured")
    repo = _Repo(_config(_manual("a.test"), b_manual))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    first_probe_started = asyncio.Event()
    release_first_probe = asyncio.Event()
    second_probe_started = asyncio.Event()
    release_second_probe = asyncio.Event()
    b_dispatched = asyncio.Event()
    routes = []
    probes = Counter()
    pages_after_second = []

    async def probe(route):
        probes[route] += 1
        if route == url:
            if probes[route] == 1:
                first_probe_started.set()
                await release_first_probe.wait()
            elif probes[route] == 2:
                second_probe_started.set()
                await release_second_probe.wait()

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == url:
            pages_after_second.append(route)
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        await asyncio.wait_for(first_probe_started.wait(), 2)
        repo.config["manual_proxies"] = [
            row for row in repo.config["manual_proxies"] if row["host"] != "b.test"
        ]
        repo.config["proxy_pool_nodes"] = [_managed(url)]
        await asyncio.sleep(0.2)
        release_first_probe.set()
        await asyncio.wait_for(second_probe_started.wait(), 2)
        assert not b_dispatched.is_set(), f"old probe admitted new identity: {routes}"
        release_second_probe.set()
        await asyncio.wait_for(b_dispatched.wait(), 2)
        assert probes[url] == 2
        assert pages_after_second and pages_after_second[0] == url
    finally:
        release_first_probe.set()
        release_second_probe.set()
        await _finish(task, release_first)


@pytest.mark.asyncio
async def test_removal_during_warmup_cannot_activate(monkeypatch):
    url = "http://b.test:8080"
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    warmup_started = asyncio.Event()
    release_warmup = asyncio.Event()
    b_dispatched = asyncio.Event()

    async def warmup(client, proxies, *, run_id=None, on_lane_ready=None, skip_route=None):
        if any("b.test" in proxy for proxy in proxies):
            warmup_started.set()
            await release_warmup.wait()
        if on_lane_ready is not None:
            for index in range(len(proxies)):
                await on_lane_ready(index)
        return {"requested": len(proxies), "warmed": len(proxies),
                "reused": 0, "failed": 0, "skipped": 0}

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == url:
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    async def probe(route):
        return None

    monkeypatch.setattr(miit, "_warmup_ready_proxies", warmup)
    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe,
                 warmup_enabled=True)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        repo.config["manual_proxies"].append(_manual("b.test", "configured"))
        await asyncio.wait_for(warmup_started.wait(), 2)
        repo.config["manual_proxies"] = [
            row for row in repo.config["manual_proxies"] if row["host"] != "b.test"
        ]
        await asyncio.sleep(0.1)
        release_warmup.set()
        await asyncio.sleep(0.2)
        assert not b_dispatched.is_set(), "removed route dispatched from warmup callback"
    finally:
        release_warmup.set()
        await _finish(task, release_first)


@pytest.mark.asyncio
async def test_removal_readd_during_probe_requires_new_probe(monkeypatch):
    url = "http://r.test:8080"
    row = _manual("r.test", "configured")
    repo = _Repo(_config(_manual("a.test"), row))
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    first_probe_started = asyncio.Event()
    release_first_probe = asyncio.Event()
    second_probe_started = asyncio.Event()
    release_second_probe = asyncio.Event()
    b_dispatched = asyncio.Event()
    probes = Counter()
    routes = []

    async def probe(route):
        probes[route] += 1
        if route == url and probes[route] == 1:
            first_probe_started.set()
            await release_first_probe.wait()
        if route == url and probes[route] == 2:
            second_probe_started.set()
            await release_second_probe.wait()

    async def fetch(client, name, page, **kwargs):
        route = kwargs.get("route_proxy")
        routes.append(route)
        if route == "http://a.test:8080" and not first_started.is_set():
            first_started.set()
            await release_first.wait()
        if route == url:
            b_dispatched.set()
        return {"rows": [], "pages": 1, "total": 0}

    task = _prep(monkeypatch, repo, fetch, concurrency=2, probe=probe)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        await asyncio.wait_for(first_probe_started.wait(), 2)
        repo.config["manual_proxies"] = [
            item for item in repo.config["manual_proxies"] if item["host"] != "r.test"
        ]
        await asyncio.sleep(0.15)
        release_first_probe.set()
        await asyncio.sleep(0.15)
        assert not b_dispatched.is_set()
        repo.config["manual_proxies"].append(row)
        await asyncio.wait_for(second_probe_started.wait(), 2)
        assert not b_dispatched.is_set()
        release_second_probe.set()
        await asyncio.wait_for(b_dispatched.wait(), 2)
        assert probes[url] == 2
        assert routes[-1] == url
    finally:
        release_first_probe.set()
        release_second_probe.set()
        await _finish(task, release_first)


@pytest.mark.asyncio
async def test_dead_health_is_url_level_and_readd_does_not_revive_by_design():
    """Accepted N1 boundary: scope change/readd preserves URL-level dead health."""
    from app.miit import _IcpProxyPoolScheduler

    url = "http://dead-capacity.test:8080"
    s = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False, route_scopes={url: "proxy:old"},
    )
    s.health[0].state = "dead"
    s.health[0].consecutive_failures = 3
    await s.reconcile_routes([url], route_scopes={url: "proxy:new"})
    await s.activate_lane(0)
    now = asyncio.get_running_loop().time()
    assert not s._ready(0, now)

    s2 = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False, route_scopes={url: "proxy:stable"},
    )
    s2.health[0].state = "dead"
    s2.health[0].consecutive_failures = 3
    await s2.reconcile_routes([], route_scopes={})
    await s2.reconcile_routes([url], route_scopes={url: "proxy:stable"})
    await s2.activate_lane(0)
    assert not s2._ready(0, asyncio.get_running_loop().time())


def _created_event_wait_leaks(baseline: set[asyncio.Task]) -> list[asyncio.Task]:
    """Only tasks created after the baseline, never other tests' loop tasks."""
    leaks = []
    current = asyncio.current_task()
    for task in asyncio.all_tasks():
        if task in baseline or task is current or task.done():
            continue
        coro = task.get_coro()
        if getattr(coro, "__qualname__", "") == "Event.wait":
            leaks.append(task)
        elif getattr(coro, "cr_code", None) is not None and coro.cr_code.co_name == "wait":
            leaks.append(task)
    return leaks


@pytest.mark.asyncio
async def test_cancel_cleans_run_phase_notification_task(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release = asyncio.Event()

    async def fetch(client, name, page, **kwargs):
        if not first_started.is_set():
            first_started.set()
            await release.wait()
        return {"rows": [], "pages": 1, "total": 0}

    baseline = set(asyncio.all_tasks())
    task = _prep(monkeypatch, repo, fetch, concurrency=2)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0)
        assert not _created_event_wait_leaks(baseline)
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_normal_completion_cleans_run_phase_notification_task(monkeypatch):
    repo = _Repo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release = asyncio.Event()

    async def fetch(client, name, page, **kwargs):
        if not first_started.is_set():
            first_started.set()
            await release.wait()
        return {"rows": [], "pages": 1, "total": 0}

    baseline = set(asyncio.all_tasks())
    task = _prep(monkeypatch, repo, fetch, concurrency=2)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        release.set()
        assert await asyncio.wait_for(task, 5) == []
        assert not _created_event_wait_leaks(baseline)
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_error_exit_cleans_run_phase_notification_task(monkeypatch):
    class BoomRepo(_Repo):
        def __init__(self, config):
            super().__init__(config)
            self.boom = asyncio.Event()

        async def update_icp_company(self, run_id, name, status, **values):
            if name == "评审企业1" and status == "running":
                self.boom.set()
                raise RuntimeError("dynamic worker DB boom")
            await super().update_icp_company(run_id, name, status, **values)

    repo = BoomRepo(_config(_manual("a.test")))
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def fetch(client, name, page, **kwargs):
        if not first_started.is_set():
            first_started.set()
            await release_first.wait()
        return {"rows": [], "pages": 1, "total": 0}

    baseline = set(asyncio.all_tasks())
    task = _prep(monkeypatch, repo, fetch, concurrency=2)
    try:
        await asyncio.wait_for(first_started.wait(), 2)
        repo.config["manual_proxies"].append(_manual("b.test"))
        await asyncio.wait_for(repo.boom.wait(), 2)
        release_first.set()
        result = await asyncio.wait_for(task, 5)
        assert result
        await asyncio.sleep(0)
        assert not _created_event_wait_leaks(baseline)
    finally:
        release_first.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_scope_flip_back_while_busy_discards_stale_pending_and_keeps_old_state():
    from app.miit import _IcpProxyPoolScheduler

    url = "http://flip-state.test:8080"
    s = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_scopes={url: "proxy:old"},
        route_cooldowns={url: 0.0},
        route_latencies={url: 1},
    )
    await s.activate_lane(0)
    _, index, _ = await s.acquire(0)
    now = asyncio.get_running_loop().time()
    s.used[0] = 3
    s.next_request_at[0] = now + 5.0
    s.cooldown_until[0] = now + 30.0
    s.burst_started[0] = now - 1.0
    used, next_at, cooldown, burst = (
        s.used[0], s.next_request_at[0], s.cooldown_until[0], s.burst_started[0],
    )

    report_new = await s.reconcile_routes(
        [url], route_scopes={url: "proxy:new"},
        route_cooldowns={url: 0.0}, route_latencies={url: 1},
    )
    assert report_new["scope_changed"] == [url]
    assert 0 in s.retired and s.egress_scopes[0] == "proxy:old"
    report_back = await s.reconcile_routes(
        [url], route_scopes={url: "proxy:old"},
        route_cooldowns={url: 0.0}, route_latencies={url: 1},
    )
    assert report_back["scope_changed"] == []
    assert 0 not in s.retired
    assert 0 not in s.scope_change_pending
    assert s.lane_ready[index] is True
    assert (s.used[0], s.next_request_at[0], s.cooldown_until[0], s.burst_started[0]) == (
        used, next_at, cooldown, burst,
    )
    await s.release(index)
    assert s.egress_scopes[0] == "proxy:old"
    assert 0 not in s.scope_change_pending
    assert s.used[0] == used and s.cooldown_until[0] == cooldown


@pytest.mark.asyncio
async def test_scope_flip_to_third_while_busy_applies_latest_identity_on_release():
    from app.miit import _IcpProxyPoolScheduler

    url = "http://flip-third.test:8080"
    s = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_scopes={url: "proxy:old"}, route_cooldowns={url: 0.0},
    )
    _, index, _ = await s.acquire(0)
    await s.reconcile_routes([url], route_scopes={url: "proxy:new"})
    await s.reconcile_routes([url], route_scopes={url: "proxy:third"},
                             route_cooldowns={"proxy:third": 0.0})
    assert s.scope_change_pending[0][0] == "proxy:third"
    await s.release(index)
    assert s.egress_scopes[0] == "proxy:third"
    assert 0 not in s.scope_change_pending
    assert 0 not in s.retired
    assert s.used[0] == 0


@pytest.mark.asyncio
async def test_pending_scope_removed_while_busy_is_not_applied_on_release():
    from app.miit import _IcpProxyPoolScheduler

    url = "http://flip-remove.test:8080"
    s = _IcpProxyPoolScheduler(
        [url], 5, pause_seconds=0, min_interval_seconds=0,
        wait_for_activation=False,
        route_scopes={url: "proxy:old"}, route_cooldowns={url: 0.0},
    )
    _, index, _ = await s.acquire(0)
    await s.reconcile_routes([url], route_scopes={url: "proxy:new"})
    assert 0 in s.scope_change_pending
    await s.reconcile_routes([])
    assert 0 not in s.scope_change_pending
    assert 0 in s.retired
    await s.release(index)
    assert s.egress_scopes[0] == "proxy:old"
    assert 0 not in s.scope_change_pending
    assert 0 in s.retired
