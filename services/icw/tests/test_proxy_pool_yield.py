"""Proxy-pool yield and stability regressions (no live upstream traffic)."""
import asyncio
from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_URL, uuid4, uuid5

import pytest

from app.proxy_sources import prober, service
from app.proxy_sources.base import Candidate
from app.proxy_sources.prober import ProbeResult, TianyanchaCapabilityError, tianyancha_retry_after
from app.settings import settings
from test_proxy_sources_postgres import pg_repo


class IngestRepo:
    pool = object()

    def __init__(self):
        self.nodes = {}
        self.saved = []
        self.failures = []
        self.successes = []
        self.writes = 0

    def _id(self, endpoint):
        return self.nodes.get(endpoint, {}).get(
            "id", uuid5(NAMESPACE_URL, "icw-proxy:" + endpoint))

    async def proxy_candidate_id(self, endpoint):
        return self._id(endpoint)

    async def set_proxy_pool_tyc_failure(self, proxy_id, *, error):
        self.failures.append((proxy_id, error))
        return True

    async def set_proxy_pool_tyc_success(self, proxy_id):
        self.successes.append(proxy_id)
        return True

    async def get_proxy_pool_settings(self):
        return {"probe_concurrency": 20, "probe_interval_seconds": 600,
                "failure_threshold": 3, "cleanup_days": 7}

    async def proxy_pool_tyc_states(self, endpoints):
        return []

    async def eligible_proxy_candidates(self, values):
        return values

    async def verified_proxy_candidates(self, values):
        return []

    async def link_verified_proxy_candidates(self, endpoints, source_id, query_id=""):
        return None

    async def save_verified_proxy_candidates(self, values, source_id, query_id="", **kwargs):
        self.writes += 1
        rows = []
        for value in values:
            added = value["endpoint_key"] not in self.nodes
            self.nodes[value["endpoint_key"]] = {**value, "id": self._id(value["endpoint_key"])}
            self.saved.append(value)
            rows.append({**value, "added": added, "approved": value["global_ok"]})
        return rows


class IcpStub:
    def __init__(self, pool):
        self.pool = pool
        self.calls = 0

    async def run(self, scope, operation):
        self.calls += 1
        return 12

    async def cooldown(self, scope, delay):
        return None


def result(host="2.2.2.2", port=8080, *, global_ok=False, region="overseas"):
    candidate = Candidate("http", host, port)
    return ProbeResult(candidate, stage1_ok=global_ok, tls_ok=global_ok, global_ok=global_ok,
                       region=region,
                       capabilities={"global_ok": global_ok, "icp_ok": False, "tyc_ok": False})


@pytest.mark.asyncio
async def test_tyc_rate_limit_does_not_raise_and_blocks_only_later_tyc_checks(monkeypatch):
    monkeypatch.setattr(service, "SharedIcpLimiter", IcpStub)
    checked = []

    async def limited(route):
        checked.append(route)
        raise TianyanchaCapabilityError("上游限流（HTTP 429），retry_after=60 秒",
                                        http_status=429, retry_after=60)

    monkeypatch.setattr(service, "verify_tianyancha", limited)
    repo = IngestRepo()
    svc = service.ProxySourceService(repo)
    first = result(global_ok=True, region="cn")
    await svc.admit_business(first)
    assert checked == [first.candidate.url]
    assert first.icp_attempted and first.tyc_attempted
    assert first.capabilities["icp_ok"] and not first.capabilities["tyc_ok"]
    assert "429" in first.tyc_error and len(repo.failures) == 1

    block = asyncio.Event()
    block.set()
    second = result(host="3.3.3.3", global_ok=True, region="cn")
    await svc.admit_business(second, tyc_block=block)
    assert checked == [first.candidate.url]  # the shared 429 event skipped the rest
    assert second.icp_attempted and not second.tyc_attempted
    assert second.capabilities["icp_ok"] and "限流" in second.tyc_error


@pytest.mark.asyncio
async def test_domestic_branch_grants_icp_and_tyc_without_overseas_global(monkeypatch):
    monkeypatch.setattr(settings, "proxy_probe_domestic_fallback", True)
    calls = []

    async def domestic(candidate):
        calls.append(candidate.url)

    async def icp(route):
        return 18

    async def tyc(route):
        return True

    monkeypatch.setattr(service, "SharedIcpLimiter", IcpStub)
    monkeypatch.setattr(service, "domestic_reachable", domestic)
    monkeypatch.setattr(service, "probe_icp_proxy", icp)
    monkeypatch.setattr(service, "verify_tianyancha", tyc)
    repo = IngestRepo()
    item = result(global_ok=False, region="overseas")
    await service.ProxySourceService(repo).admit_business(item)
    assert calls == [item.candidate.url]
    assert item.cn_ok and item.icp_attempted and item.tyc_attempted
    assert item.capabilities["icp_ok"] and item.capabilities["tyc_ok"]
    assert not item.global_ok  # overseas capability stays honestly false
    assert item.latency_ms == 12 and item.row()["latency_ms"] == 12
    assert repo.successes == [repo._id(item.candidate.endpoint_key)]


@pytest.mark.asyncio
async def test_hard_connection_failure_skips_domestic_retry(monkeypatch):
    monkeypatch.setattr(settings, "proxy_probe_domestic_fallback", True)
    calls = []

    async def domestic(candidate):
        calls.append(candidate.url)

    monkeypatch.setattr(service, "domestic_reachable", domestic)
    repo = IngestRepo()
    dead = result(global_ok=False, region="overseas")
    dead.connection_failure = True
    dead.error = "handshake:protocol_or_connect:ConnectionRefusedError"
    await service.ProxySourceService(repo).admit_business(dead)
    assert calls == [] and not dead.icp_attempted and not dead.tyc_attempted

    # A timeout is not a hard listener failure and still gets the mainland
    # fallback, so a domestic-only proxy blocked from 1.1.1.1 is not lost.
    timed_out = result(host="4.4.4.4", global_ok=False, region="overseas")
    timed_out.error = "handshake:timeout:TimeoutError"

    async def reachable(candidate):
        calls.append(candidate.url)

    monkeypatch.setattr(service, "domestic_reachable", reachable)
    monkeypatch.setattr(service, "SharedIcpLimiter", IcpStub)

    async def icp(route):
        return 9

    monkeypatch.setattr(service, "probe_icp_proxy", icp)
    await service.ProxySourceService(repo).admit_business(timed_out)
    assert calls == [timed_out.candidate.url]


@pytest.mark.asyncio
async def test_probe_result_callback_error_is_isolated_and_counted():
    calls = 0
    errors = []
    stats = {}
    candidates = [Candidate("http", "1.1.1.1", p) for p in range(8080, 8084)]

    async def handshake(candidate):
        return None

    async def verify(candidate):
        nonlocal calls
        calls += 1
        return ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True)

    async def broken(result):
        raise RuntimeError("callback bug should stay local")

    results = await prober.probe_candidates(
        candidates, handshake=handshake, verify=verify, on_result=broken,
        stats=stats, on_result_error=errors.append,
        stage1_concurrency=2, stage2_concurrency=2)
    assert len(results) == len(candidates) == calls
    assert stats["on_result_error"] == len(candidates) == len(errors)
    assert all(item.global_ok for item in results)


@pytest.mark.asyncio
async def test_stage1_retries_only_transient_connection_errors(monkeypatch):
    monkeypatch.setattr(settings, "proxy_probe_s1_retries", 1)
    candidate = Candidate("http", "1.1.1.1", 8080)
    attempts = []

    async def flaky(c):
        attempts.append(c.port)
        if len(attempts) == 1:
            raise OSError("temporary reset")
        return None

    async def verify(c):
        return ProbeResult(c, stage1_ok=True, tls_ok=True, global_ok=True)

    results = await prober.probe_candidates([candidate], handshake=flaky, verify=verify)
    assert len(attempts) == 2 and results[0].global_ok

    protocol_answer = []

    async def malformed(c):
        protocol_answer.append(c.port)
        raise ValueError("HTTP CONNECT 未返回合法 2xx 隧道")

    results = await prober.probe_candidates([candidate], handshake=malformed, verify=verify)
    assert len(protocol_answer) == 1 and not results[0].global_ok
    assert results[0].error.startswith("handshake:protocol_or_connect:ValueError")
    assert not results[0].connection_failure


@pytest.mark.asyncio
async def test_ingest_uses_settings_widths_and_limits_tyc_concurrency(monkeypatch):
    monkeypatch.setattr(service, "SharedIcpLimiter", IcpStub)
    active = maximum = 0
    saved_values = []

    async def tyc(route):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await asyncio.sleep(.02)
        active -= 1
        return True

    async def probe(candidates, *, on_result, **kwargs):
        async def one(candidate):
            await on_result(ProbeResult(
                candidate, stage1_ok=True, tls_ok=True, global_ok=True, region="cn",
                capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False}))
        await asyncio.gather(*(one(c) for c in candidates))
        return []

    monkeypatch.setattr(service, "verify_tianyancha", tyc)
    monkeypatch.setattr(service, "probe_candidates", probe)
    repo = IngestRepo()
    values = [Candidate("http", f"2.2.2.{index}", 8080).row() for index in range(1, 9)]
    await service.ProxySourceService(repo).ingest_candidates(values, "maximilianfeix")
    assert len(repo.saved) == 8
    assert maximum == settings.proxy_probe_tyc_concurrency == 3
    assert service._probe_widths({"probe_concurrency": 100}) == (
        settings.proxy_probe_stage1_max_concurrency, settings.proxy_probe_stage2_max_concurrency)
    assert service._probe_widths({"probe_concurrency": 7}) == (7, 4)


def test_manual_tyc_due_uses_six_hours_and_retry_after_falls_back_to_last_probe():
    now = datetime.now(timezone.utc)
    row = {"id": uuid4(), "tyc_checked_at": now - timedelta(hours=2)}
    assert not service._manual_tyc_due(row, now)
    row["tyc_checked_at"] = now - timedelta(hours=8)
    assert service._manual_tyc_due(row, now)
    limited = {"last_error": "天眼查能力未知：上游限流（HTTP 429），retry_after=3600 秒；本次检查已停止",
               "last_probe_at": now - timedelta(seconds=60)}
    assert 3500 < tianyancha_retry_after(limited, now) <= 3600


class CleanupRepo:
    def __init__(self):
        self.days = []
        self.intervals = []

    async def get_proxy_pool_settings(self):
        return {"cleanup_days": 7, "probe_interval_seconds": 600, "hunter_key": ""}

    async def cleanup_proxy_source_runs(self):
        return None

    async def delete_dead_proxy_pool_nodes(self, days):
        self.days.append(days)
        return 0

    async def get_runtime_config(self):
        return {"manual_proxies": []}

    async def list_proxy_sources(self):
        return []

    async def claim_proxy_source_run(self, token):
        return None

    async def due_generic_proxy_nodes(self, interval_seconds=1800, limit=500):
        self.intervals.append(interval_seconds)
        return []


@pytest.mark.asyncio
async def test_tick_honors_cleanup_days_and_probe_interval():
    repo = CleanupRepo()
    await service.ProxySourceService(repo).tick()
    assert repo.days == [7, 7]
    assert repo.intervals == [600]


@pytest.mark.asyncio
async def test_save_verified_keeps_existing_node_on_first_timeout(pg_repo):
    candidate = Candidate("http", "2.2.2.2", 8080)
    good = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True, region="cn",
                       capabilities={"global_ok": True, "icp_ok": True, "tyc_ok": True})
    saved = await pg_repo.save_verified_proxy_candidates([good.row()], "maximilianfeix")
    assert len(saved) == 1 and saved[0]["approved"]
    node_id = saved[0]["id"]
    timeout = ProbeResult(candidate, stage1_ok=False, error="handshake:timeout:TimeoutError")
    rows = await pg_repo.save_verified_proxy_candidates([timeout.row()], "maximilianfeix")
    assert rows == []
    kept = await pg_repo.get_proxy_pool_node(node_id)
    assert kept["status"] == "degraded" and kept["fail_count"] == 1
    assert kept["hard_fail_count"] == 0 and kept["disabled_at"] is None
    assert kept["capabilities"]["icp_ok"] and kept["capabilities"]["tyc_ok"]
    assert not kept["capabilities"]["global_ok"]
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0
    wait = await pg_repo.pool.fetchval(
        "SELECT EXTRACT(EPOCH FROM next_probe_at-now()) FROM proxy_pool_nodes WHERE id=$1", node_id)
    assert 880 < wait <= 900


@pytest.mark.asyncio
async def test_save_verified_persists_tyc_failure_for_a_new_candidate(pg_repo):
    candidate = Candidate("http", "2.2.2.10", 8080)
    item = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True, region="cn",
                       icp_attempted=True, tyc_attempted=True,
                       tyc_error="天眼查能力未知：上游限流（HTTP 429），retry_after=3600 秒；本次检查已停止",
                       capabilities={"global_ok": True, "icp_ok": True, "tyc_ok": False})
    saved = await pg_repo.save_verified_proxy_candidates([item.row()], "maximilianfeix")
    assert len(saved) == 1
    node = await pg_repo.get_proxy_pool_node(saved[0]["id"])
    assert node["capabilities"]["icp_ok"] and not node["capabilities"]["tyc_ok"]
    assert node["tyc_checked_at"] is not None and "429" in node["tyc_error"]
    assert "429" in node["last_error"]
    states = await pg_repo.proxy_pool_tyc_states([node["endpoint_key"]])
    assert len(states) == 1 and tianyancha_retry_after(dict(states[0])) > 3500


@pytest.mark.asyncio
async def test_icp_only_insert_preserves_overseas_error_and_uses_icp_latency(pg_repo):
    candidate = Candidate("http", "2.2.2.9", 8080)
    item = ProbeResult(candidate, stage1_ok=False, global_ok=False, region="unknown",
                       latency_ms=None, icp_latency_ms=37, icp_attempted=True,
                       error="handshake:timeout:TimeoutError",
                       capabilities={"global_ok": False, "icp_ok": True, "tyc_ok": False})
    assert item.row()["latency_ms"] == 37
    saved = await pg_repo.save_verified_proxy_candidates([item.row()], "maximilianfeix")
    assert len(saved) == 1
    node = await pg_repo.get_proxy_pool_node(saved[0]["id"])
    assert node["status"] == "degraded" and node["approved"]
    assert node["capabilities"] == {"global_ok": False, "icp_ok": True, "tyc_ok": False}
    assert node["latency_ms"] == 37 and node["last_error"] == "handshake:timeout:TimeoutError"


@pytest.mark.asyncio
async def test_wipe_stale_caps_clears_stage1_only_zombie_without_killing_cn_degraded(pg_repo):
    zombie_cand = Candidate("http", "2.2.2.11", 8080)
    zombie_init = ProbeResult(zombie_cand, stage1_ok=True, tls_ok=True, global_ok=True, region="cn",
                              icp_attempted=True,
                              capabilities={"global_ok": True, "icp_ok": True, "tyc_ok": False})
    zombie_id = (await pg_repo.save_verified_proxy_candidates([zombie_init.row()], "maximilianfeix"))[0]["id"]

    # Stage1 succeeds (e.g., captive portal) while Stage2 & domestic fallback both fail.
    zombie_fail = ProbeResult(zombie_cand, stage1_ok=True, global_ok=False, cn_ok=False,
                              error="stage2:timeout:TimeoutError",
                              capabilities={"global_ok": False, "icp_ok": False, "tyc_ok": False})
    assert await pg_repo.save_verified_proxy_candidates([zombie_fail.row()], "maximilianfeix") == []
    first = await pg_repo.get_proxy_pool_node(zombie_id)
    assert first["status"] == "degraded" and first["fail_count"] == 1
    assert first["capabilities"]["icp_ok"]

    # Second consecutive Stage2+CN failure wipes stale icp_ok and moves zombie out of degraded.
    assert await pg_repo.save_verified_proxy_candidates([zombie_fail.row()], "maximilianfeix") == []
    second = await pg_repo.get_proxy_pool_node(zombie_id)
    assert second["status"] == "error" and second["fail_count"] == 2
    assert second["capabilities"] == {"global_ok": False, "icp_ok": False, "tyc_ok": False}
    assert second["disabled_at"] is None

    # Domestic-only proxy with cn_ok=True and icp_ok=True stays degraded and keeps overseas last_error.
    cn_cand = Candidate("http", "2.2.2.12", 8080)
    cn_ok = ProbeResult(cn_cand, stage1_ok=False, global_ok=False, cn_ok=True, icp_attempted=True,
                        icp_latency_ms=42, error="handshake:timeout:TimeoutError",
                        capabilities={"global_ok": False, "icp_ok": True, "tyc_ok": False})
    cn_saved = await pg_repo.save_verified_proxy_candidates([cn_ok.row()], "maximilianfeix")
    assert len(cn_saved) == 1
    cn_node = await pg_repo.get_proxy_pool_node(cn_saved[0]["id"])
    assert cn_node["status"] == "degraded" and cn_node["capabilities"]["icp_ok"]
    assert cn_node["last_error"] == "handshake:timeout:TimeoutError"

    # claim_icp_budget counts degraded icp_ok pool nodes in global capacity (059 migration).
    await pg_repo.pool.execute(
        "INSERT INTO icp_egress_budgets(budget_key) VALUES('global') ON CONFLICT DO NOTHING"
    )
    claim = await pg_repo.pool.fetchrow(
        "SELECT * FROM claim_icp_budget($1, $2)", f"proxy:{cn_node['id']}", uuid4()
    )
    assert claim["granted"] is True


@pytest.mark.asyncio
async def test_scan_pool_health_counts_dead_with_disabled_at(pg_repo):
    from app.scan_telemetry import ScanTelemetryRepository

    class TelemetryRepo(ScanTelemetryRepository):
        def __init__(self, pool):
            self.pool = pool

    dead_cand = Candidate("http", "2.2.2.13", 8080)
    good = ProbeResult(dead_cand, stage1_ok=True, tls_ok=True, global_ok=True,
                       capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    node_id = (await pg_repo.save_verified_proxy_candidates([good.row()], "maximilianfeix"))[0]["id"]
    hard = ProbeResult(dead_cand, stage1_ok=False, connection_failure=True,
                       error="handshake:protocol_or_connect:ConnectionRefusedError")
    await pg_repo.save_verified_proxy_candidates([hard.row()], "maximilianfeix")
    await pg_repo.save_verified_proxy_candidates([hard.row()], "maximilianfeix")
    dead_node = await pg_repo.get_proxy_pool_node(node_id)
    assert dead_node["status"] == "dead" and dead_node["disabled_at"] is not None

    health = await TelemetryRepo(pg_repo.pool).scan_pool_health()
    assert health["pool_total"] == 1
    assert health["pool_dead"] == 1
    assert health["dead"] == 1


@pytest.mark.asyncio
async def test_save_verified_hard_failures_mark_dead_with_six_hour_tombstone(pg_repo):
    candidate = Candidate("socks5", "2.2.2.3", 1080)
    good = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True,
                       capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    node_id = (await pg_repo.save_verified_proxy_candidates([good.row()], "maximilianfeix"))[0]["id"]
    hard = ProbeResult(candidate, stage1_ok=False, connection_failure=True,
                       error="handshake:protocol_or_connect:ConnectionRefusedError")
    for attempt in (1, 2):
        await pg_repo.save_verified_proxy_candidates([hard.row()], "maximilianfeix")
        node = await pg_repo.get_proxy_pool_node(node_id)
        if attempt == 1:
            assert node["status"] == "error" and node["hard_fail_count"] == 1
            assert node["latency_ms"] is None
            assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0
        else:
            assert node["status"] == "dead" and node["disabled_at"] is not None
    tombstone = await pg_repo.pool.fetchrow(
        "SELECT *,EXTRACT(EPOCH FROM cooldown_until-now()) AS wait FROM proxy_dead_tombstones")
    assert tombstone["failures"] == 1 and 880 < tombstone["wait"] <= 900
    # A success clears the failure counters and the tombstone.
    await pg_repo.pool.execute("UPDATE proxy_dead_tombstones SET cooldown_until=now()-interval '1 second'")
    await pg_repo.save_verified_proxy_candidates([good.row()], "maximilianfeix")
    node = await pg_repo.get_proxy_pool_node(node_id)
    assert node["status"] == "active" and node["fail_count"] == node["hard_fail_count"] == 0
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_dead_tombstones") == 0


@pytest.mark.asyncio
async def test_save_verified_prefetch_survives_concurrent_first_inserts(pg_repo):
    first = Candidate("http", "2.2.2.4", 8080)
    second = Candidate("http", "2.2.2.5", 8080)
    a = ProbeResult(first, stage1_ok=True, tls_ok=True, global_ok=True,
                    capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    b = ProbeResult(second, stage1_ok=True, tls_ok=True, global_ok=True,
                    capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    results = await asyncio.gather(
        pg_repo.save_verified_proxy_candidates([a.row()], "maximilianfeix"),
        pg_repo.save_verified_proxy_candidates([b.row()], "maximilianfeix"),
        pg_repo.save_verified_proxy_candidates([a.row()], "maximilianfeix"),
    )
    assert all(len(batch) == 1 for batch in results)
    assert await pg_repo.pool.fetchval("SELECT count(*) FROM proxy_pool_nodes") == 2


@pytest.mark.asyncio
async def test_manual_deny_is_not_overwritten_by_a_successful_probe(pg_repo):
    row = (await pg_repo.insert_manual_proxy_pool_nodes(
        [{"url": "http://2.2.2.6:8080", "scheme": "http"}]))[0]
    assert not row["approved"] and row["approval"] == "auto"
    candidate = Candidate("http", "2.2.2.6", 8080)
    success = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True,
                          capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    token = uuid4()
    await pg_repo.claim_source_probe_nodes([row["id"]], token, force=True)
    await pg_repo.save_generic_probe_results([success.row()], token)
    allowed = await pg_repo.get_proxy_pool_node(row["id"])
    assert allowed["approved"] and allowed["approval"] == "auto"
    denied = await pg_repo.approve_generic_proxy(row["id"], False)
    assert denied["approval"] == "deny" and not denied["approved"]
    token = uuid4()
    await pg_repo.claim_source_probe_nodes([row["id"]], token, force=True)
    await pg_repo.save_generic_probe_results([success.row()], token)
    still_denied = await pg_repo.get_proxy_pool_node(row["id"])
    assert not still_denied["approved"] and still_denied["approval"] == "deny"


@pytest.mark.asyncio
async def test_tyc_429_state_is_visible_and_lease_renewal_extends_window(pg_repo):
    candidate = Candidate("http", "2.2.2.7", 8080)
    success = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True,
                          capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": False})
    node = (await pg_repo.save_verified_proxy_candidates([success.row()], "maximilianfeix"))[0]
    assert await pg_repo.set_proxy_pool_tyc_failure(
        node["id"], error="天眼查能力未知：上游限流（HTTP 429），retry_after=3600 秒；本次检查已停止")
    states = await pg_repo.proxy_pool_tyc_states([node["endpoint_key"]])
    assert len(states) == 1 and tianyancha_retry_after(dict(states[0])) > 3500
    # A later generic connectivity timeout must not overwrite the 429
    # diagnostic and accidentally make TYC eligible again.
    token = uuid4()
    await pg_repo.claim_source_probe_nodes([node["id"]], token, force=True)
    await pg_repo.save_generic_probe_results([{
        "endpoint_key": node["endpoint_key"], "stage1_ok": False, "tls_ok": False,
        "global_ok": False, "region": "unknown", "latency_ms": None,
        "error": "handshake:timeout:TimeoutError", "capabilities": {
            "global_ok": False, "icp_ok": False, "tyc_ok": False},
        "connection_failure": False, "icp_attempted": False, "tyc_attempted": False,
        "tyc_error": ""}], token)
    kept = await pg_repo.get_proxy_pool_node(node["id"])
    assert "429" in kept["tyc_error"] and tianyancha_retry_after(dict(kept)) > 3000
    assert kept["last_error"].startswith("handshake:timeout:TimeoutError；天眼查能力")
    assert await pg_repo.set_proxy_pool_tyc_success(node["id"])
    cleared = await pg_repo.get_proxy_pool_node(node["id"])
    assert cleared["capabilities"]["tyc_ok"] and cleared["tyc_checked_at"] is not None
    assert cleared["last_error"] == "handshake:timeout:TimeoutError" and cleared["tyc_error"] == ""

    # A node degraded only by tyc_error (global_ok=True) recovers to active once cleared;
    # a domestic-only degraded node (global_ok=False) stays degraded.
    tyc_degraded = ProbeResult(
        Candidate("http", "2.2.2.17", 8080),
        stage1_ok=True, tls_ok=True, global_ok=True,
        capabilities={"global_ok": True, "icp_ok": True, "tyc_ok": False},
        tyc_attempted=True,
        tyc_error="天眼查能力未知：上游限流（HTTP 429），retry_after=3600 秒；本次检查已停止",
    )
    domestic_degraded = ProbeResult(
        Candidate("http", "2.2.2.18", 8080),
        stage1_ok=False, cn_ok=True, global_ok=False,
        capabilities={"global_ok": False, "icp_ok": True, "tyc_ok": False},
        icp_attempted=True, tyc_attempted=True,
        tyc_error="天眼查能力未知：上游限流（HTTP 429），retry_after=3600 秒；本次检查已停止",
    )
    saved_nodes = {
        row["endpoint_key"]: row
        for row in await pg_repo.save_verified_proxy_candidates(
            [tyc_degraded.row(), domestic_degraded.row()], "maximilianfeix"
        )
    }
    tyc_node = saved_nodes[tyc_degraded.candidate.endpoint_key]
    domestic_node = saved_nodes[domestic_degraded.candidate.endpoint_key]
    assert tyc_node["status"] == "degraded" and domestic_node["status"] == "degraded"
    assert await pg_repo.set_proxy_pool_tyc_success(tyc_node["id"])
    assert await pg_repo.set_proxy_pool_tyc_success(domestic_node["id"])
    tyc_after = await pg_repo.get_proxy_pool_node(tyc_node["id"])
    domestic_after = await pg_repo.get_proxy_pool_node(domestic_node["id"])
    assert tyc_after["status"] == "active" and tyc_after["last_error"] == "" and tyc_after["tyc_error"] == ""
    assert domestic_after["status"] == "degraded" and domestic_after["last_error"] == "" and domestic_after["tyc_error"] == ""

    token = uuid4()
    claimed = await pg_repo.claim_source_probe_nodes([node["id"]], token, force=True)
    assert claimed
    await pg_repo.pool.execute(
        "UPDATE proxy_pool_nodes SET probe_lease_until=now()+interval '1 second' WHERE id=$1", node["id"])
    assert await pg_repo.renew_source_probe_leases(token) == 1
    remaining = await pg_repo.pool.fetchval(
        "SELECT EXTRACT(EPOCH FROM probe_lease_until-now()) FROM proxy_pool_nodes WHERE id=$1", node["id"])
    assert remaining > 100


@pytest.mark.asyncio
async def test_due_generic_uses_configured_interval_and_legacy_is_disjoint(pg_repo):
    candidate = Candidate("http", "2.2.2.8", 8080)
    success = ProbeResult(candidate, stage1_ok=True, tls_ok=True, global_ok=True,
                          capabilities={"global_ok": True, "icp_ok": True, "tyc_ok": False})
    node = (await pg_repo.save_verified_proxy_candidates([success.row()], "maximilianfeix"))[0]
    await pg_repo.pool.execute("""UPDATE proxy_pool_nodes SET source='hunter',
        next_probe_at=NULL, last_probe_at=now()-interval '20 minutes' WHERE id=$1""", node["id"])
    # Legacy rows without an explicit schedule fall back to the configured
    # probe interval instead of always using the old fixed 30/15 minutes.
    assert [row["id"] for row in await pg_repo.due_generic_proxy_nodes(600)] == [node["id"]]
    assert await pg_repo.due_generic_proxy_nodes(3600) == []
    await pg_repo.pool.execute(
        "UPDATE proxy_pool_nodes SET last_probe_at=now()-interval '2 hours' WHERE id=$1", node["id"])
    assert [row["id"] for row in await pg_repo.due_generic_proxy_nodes(3600)] == [node["id"]]
    # Once generic probing schedules the row, the legacy ICP loop must not
    # probe the same node in the same cycle.
    await pg_repo.pool.execute(
        "UPDATE proxy_pool_nodes SET next_probe_at=now()-interval '1 second' WHERE id=$1", node["id"])
    assert [row["id"] for row in await pg_repo.due_generic_proxy_nodes(3600)] == [node["id"]]
    assert await pg_repo.due_proxy_pool_nodes(1) == []
    await pg_repo.pool.execute(
        "UPDATE proxy_pool_nodes SET next_probe_at=NULL, last_probe_at=now()-interval '2 hours' WHERE id=$1",
        node["id"])
    assert [row["id"] for row in await pg_repo.due_proxy_pool_nodes(1)] == [node["id"]]


def _evidence_per_source(*, not_modified, http_status, p50_ms, added, rejected, cooldown):
    return {
        "raw": 416, "fetched": 416, "unique": 416, "added": added, "duplicate": 12,
        "cooldown_skipped": cooldown, "rejected": rejected, "stage1_done": 208,
        "stage1_ok": 52, "stage2_done": 52, "tls_ok": 14, "global_ok": 10, "cn_ok": 0,
        "cn_candidates": 0, "icp_attempted": 0, "icp_verified": 0, "tyc_attempted": 0,
        "tyc_verified": 0, "tyc_rejected": 0, "on_result_error": 0, "errors": 0,
        "not_modified": not_modified, "coverage_complete": True, "coverage_note": "",
        "p50_ms": p50_ms, "status": "succeeded",
        "url_attempts": {"https://cdn.jsdelivr.net/gh/maximilianfeix/free-proxy-list@main/all.txt":
                         f"HTTP {http_status}"},
        "error": "", "retry_seconds": 0, "failure_streak": 0, "blocked_streak": 0,
        "retry_reason": "",
    }


def test_top_level_stats_drop_previous_failure_and_keep_current_http_state():
    # Offline projections of the two natural 59 runs: 082bee1d (HTTP 200,
    # added=6) and a29e21bd (HTTP 304, added=1), plus the earlier failed stats
    # that leaked into the successful run.
    previous_failure = {"status": "failed", "error": "TimeoutError", "retry_seconds": 3600,
                        "failure_streak": 1, "not_modified": False, "p50_ms": 999,
                        "url_attempts": {"https://old.test/": "超时"}}
    http_200 = _evidence_per_source(not_modified=False, http_status=200, p50_ms=3199,
                                    added=6, rejected=198, cooldown=200)
    stale = service.aggregate_run_stats({"maximilianfeix": previous_failure},
                                        {"added": 0, "rejected": 0, "cooldown_skipped": 0})
    assert stale["error"] == "TimeoutError" and stale["retry_seconds"] == 3600
    current = service.aggregate_run_stats(
        {"maximilianfeix": http_200},
        {"unique": 416, "added": 6, "duplicate": 12, "cooldown_skipped": 200, "rejected": 198})
    assert current["error"] == "" and current["retry_seconds"] == 0
    assert current["failure_streak"] == 0 and current["blocked_streak"] == 0
    assert current["not_modified"] is False and current["http_status"] == 200
    assert current["p50_ms"] == 3199
    assert current["added"] == 6 and current["rejected"] == 198 and current["cooldown_skipped"] == 200

    http_304 = {**http_200, "added": 1, "rejected": 8, "cooldown_skipped": 397,
                "not_modified": True, "p50_ms": 3355,
                "url_attempts": {"https://cdn.jsdelivr.net/gh/maximilianfeix/free-proxy-list@main/all.txt":
                                 "HTTP 304"}}
    latest = service.aggregate_run_stats(
        {"maximilianfeix": http_304},
        {"unique": 416, "added": 1, "duplicate": 10, "cooldown_skipped": 397, "rejected": 8})
    assert latest["not_modified"] is True and latest["http_status"] == 304
    assert latest["p50_ms"] == 3355
    assert latest["added"] == 1 and latest["rejected"] == 8 and latest["cooldown_skipped"] == 397
    assert "HTTP 200" not in str(latest["url_attempts"])


def test_multi_source_summary_never_reuses_one_sources_http_or_latency():
    first = _evidence_per_source(not_modified=False, http_status=200, p50_ms=100,
                                 added=2, rejected=1, cooldown=0)
    second = _evidence_per_source(not_modified=True, http_status=304, p50_ms=300,
                                  added=0, rejected=0, cooldown=5)
    second["stage1_done"] = 2
    summary = service.aggregate_run_stats(
        {"maximilianfeix": first, "zloi_socks5": second},
        {"unique": 10, "added": 2, "duplicate": 3, "cooldown_skipped": 5, "rejected": 1})
    # Not every list source was unchanged, and no single HTTP status or p50
    # belongs to the whole run.
    assert summary["not_modified"] is False
    assert "http_status" not in summary
    assert summary["p50_ms"] == 100
    assert summary["url_attempts"]["https://cdn.jsdelivr.net/gh/maximilianfeix/free-proxy-list@main/all.txt"] == "HTTP 304"
    assert summary["error"] == "" and summary["retry_seconds"] == 0


@pytest.mark.asyncio
async def test_execute_one_rebuilds_top_level_stats_after_a_failed_run(pg_repo, monkeypatch):
    from app.proxy_sources.base import BaseProxySource, SourceBatch
    from app.proxy_sources.catalog import ProxySourceRegistry

    class FixtureSource(BaseProxySource):
        id = "maximilianfeix"
        kind = "public_list"
        label = "fixture"
        tier = "A"

        def __init__(self):
            self.calls = 0

        async def fetch(self, client, state):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("TimeoutError")
            batch = SourceBatch(raw=1, candidates=[], not_modified=True)
            batch.attempts = [("https://list.test/", "HTTP 304")]
            return batch

    async def runtime():
        return {"manual_proxies": [{"enabled": True, "status": "ok", "scheme": "http",
                                    "host": "bootstrap.test", "port": 8080}]}

    monkeypatch.setattr(pg_repo, "get_runtime_config", runtime)
    registry = ProxySourceRegistry()
    source = FixtureSource()
    registry.register(source)
    first = await pg_repo.enqueue_proxy_source_run(["maximilianfeix"])
    assert await service.ProxySourceService(pg_repo, registry).execute_one()
    failed = await pg_repo.get_proxy_source_run(first["id"])
    assert failed["status"] == "failed"
    assert failed["stats"]["error"] and failed["stats"]["retry_seconds"] >= 3600
    await pg_repo.pool.execute(
        """UPDATE proxy_sources SET next_due_at=now()-interval '1 second',
             last_run_at=now()-interval '2 hours', stats=stats-'retry_at'
           WHERE id='maximilianfeix'""")
    second = await pg_repo.enqueue_proxy_source_run(["maximilianfeix"])
    assert second["id"] != first["id"]
    assert await service.ProxySourceService(pg_repo, registry).execute_one()
    succeeded = await pg_repo.get_proxy_source_run(second["id"])
    assert succeeded["status"] == "succeeded"
    assert succeeded["per_source"]["maximilianfeix"]["status"] == "succeeded"
    assert succeeded["stats"]["status"] == "succeeded"
    assert succeeded["stats"]["error"] == ""
    assert succeeded["stats"]["retry_seconds"] == 0
    assert succeeded["stats"]["failure_streak"] == 0
    assert succeeded["stats"]["not_modified"] is True
    assert succeeded["stats"]["http_status"] == 304
    assert succeeded["stats"]["url_attempts"] == {"https://list.test/": "HTTP 304"}
    assert "failed" not in str(succeeded["stats"].get("status", ""))
