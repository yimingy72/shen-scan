"""Connection-check attribution on a loopback HTTP service; no upstream traffic."""
import json
import socket
import traceback
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import uuid4

from aiohttp import web
from fastapi import HTTPException
import pytest
import httpx

from app import main
from app.providers.tianyancha import AnonymousTianyancha, SEARCH_URL
from app.providers.registry import build_providers
from app.proxy_pool import ProxyPoolError, require_proxy_urls
from app.proxy_sources import prober, service
from app.proxy_sources.base import Candidate
from test_proxy_sources_postgres import pg_repo


@pytest.fixture(autouse=True)
def loopback_only(monkeypatch):
    connect = socket.socket.connect

    def guarded(sock, address):
        if sock.family in {socket.AF_INET, socket.AF_INET6}:
            assert ip_address(address[0]).is_loopback, "external connections are forbidden"
        return connect(sock, address)

    def no_dns(*args, **kwargs):
        pytest.fail("these checks must not resolve external hosts")

    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    monkeypatch.setattr(prober.settings, "tianyancha_base_url", "http://capability.invalid")


@asynccontextmanager
async def local_http(status, payload, headers=None, *, get_status=None):
    seen = []

    async def respond(request):
        seen.append((request.method, request.raw_path, dict(request.headers), await request.read()))
        code = get_status if request.method == "GET" and get_status is not None else status
        if isinstance(payload, bytes):
            return web.Response(body=payload, status=code, headers=headers, content_type="application/json")
        return web.json_response(payload, status=code, headers=headers)

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", respond)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield f"http://127.0.0.1:{runner.addresses[0][1]}", seen
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_normal_authorized_request_retains_original_v4_post_contract():
    payload = {"state": "ok", "data": {"companyList": [{"id": "1", "name": "授权业务样本"}]}}
    async with local_http(200, payload) as (route, seen):
        provider = AnonymousTianyancha("http://business.invalid", proxy=route)
        try:
            company, _ = await provider.search("授权业务样本")
            assert company.external_id == "1"
        finally:
            await provider.close()
    assert len(seen) == 1
    method, target, headers, body = seen[0]
    assert method == "POST" and urlsplit(target).path == SEARCH_URL == "/cloud-tempest/web/searchCompanyV4"
    assert headers["Version"] == "TYC-Web"
    assert json.loads(body) == {"key": "授权业务样本", "word": "授权业务样本", "pageNum": "1",
                                "pageSize": "20", "referer": "search", "sortType": "0"}
    assert headers["Origin"] == "https://www.tianyancha.com"
    assert headers["Referer"] == "https://www.tianyancha.com/"
    assert headers["Content-Type"] == "application/json" and "Chrome/124.0.6367.60" in headers["User-Agent"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status,payload,available,diagnostic", [
    (405, {"message": "reflected-secret"}, None, "请求方法或端点配置错误"),
    (419, {"message": "bannedLocation reflected-secret"}, False, "地域受限"),
    (429, {"message": "reflected-secret"}, None, "上游限流"),
    (200, {"state": "ok"}, None, "缺少成功业务证据"),
    (200, {"state": "ok", "data": {}}, None, "缺少成功业务证据"),
    (200, {"state": "ok", "data": {"companyList": ["invalid"]}}, None, "缺少成功业务证据"),
    (200, [], None, "缺少成功业务证据"),
    (200, b"invalid JSON reflected-secret", None, "JSONDecodeError"),
    (200, {"state": "error", "errorCode": 302004}, None, "具体原因未确认"),
    (200, {"state": "error", "errorCode": 302004, "data": {"token": "reflected-secret"}}, None, "具体原因未确认"),
    (200, {"state": "mustlogin", "errorCode": 302004}, False, "明确登录限制"),
    (200, {"state": "ok", "special": "mustlogin", "data": {"companyList": []}}, False, "登录限制"),
    (200, {"state": "warn", "message": "登录后，可查看更多信息"}, False, "登录限制"),
    (403, {}, False, "访问限制"),
    (302, {}, None, "HTTP 302"),
])
async def test_capability_check_stops_with_evidence_not_connection_failure(
    monkeypatch, caplog, status, payload, available, diagnostic,
):
    # This server acts as the configured HTTP proxy and never forwards requests.
    async with local_http(status, payload, {"Retry-After": "120", "Location": "http://unvisited.invalid/"}) as (route, seen):
        with pytest.raises(prober.TianyanchaCapabilityError) as caught:
            await prober.verify_tianyancha(route)
    error = caught.value
    assert error.available is available and error.http_status == status
    assert diagnostic in str(error) and "已停止" in str(error)
    assert "reflected-secret" not in str(error) + caplog.text
    assert len(seen) == 1 and seen[0][0] == "POST"
    assert urlsplit(seen[0][1]).path == SEARCH_URL  # no fallback, redirect or exit change
    assert error.retry_after == (120 if status == 429 else None)


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [[], [{"id": "1", "name": "<em>授权业务样本</em>"}]])
async def test_probe_uses_provider_post_contract_when_legacy_get_is_405(rows):
    async with local_http(200, {"state": "ok", "data": {"companyList": rows}}, get_status=405) as (route, seen):
        async with httpx.AsyncClient(proxy=route, trust_env=False) as client:
            legacy = await client.get("http://capability.invalid/cloud-tempest/web/searchCompanyV4")
            assert legacy.status_code == 405
        assert await prober.verify_tianyancha(route) is True
    assert [item[0] for item in seen] == ["GET", "POST"]
    method, target, headers, body = seen[-1]
    assert urlsplit(target).path == SEARCH_URL and not urlsplit(target).query
    assert headers["Version"] == "TYC-Web" and headers["Origin"] == "https://www.tianyancha.com"
    assert json.loads(body) == {"key": "workbench-egress-validation", "pageNum": "1", "pageSize": "1",
                                "referer": "search", "sortType": "0", "word": "workbench-egress-validation"}
    assert not {"Cookie", "X-Auth-Token", "X-Tycid"} & headers.keys()


@pytest.mark.asyncio
async def test_network_failure_is_unknown_not_a_geographic_denial(monkeypatch, caplog):
    def failing(request):
        raise httpx.ConnectError("private-proxy-password", request=request)

    monkeypatch.setattr(prober, "proxy_http_transport", lambda route: httpx.MockTransport(failing))
    with pytest.raises(prober.TianyanchaCapabilityError) as caught:
        await prober.verify_tianyancha("http://configured.invalid:8080")
    assert caught.value.available is None and caught.value.http_status is None
    assert "ConnectError" in str(caught.value)
    assert "private-proxy-password" not in "".join(traceback.format_exception(caught.value)) + caplog.text


@pytest.mark.asyncio
async def test_configuration_exception_stays_unknown_and_cannot_leak_into_traceback(monkeypatch, caplog):
    def invalid_config(route):
        raise ValueError("private-proxy-password")

    monkeypatch.setattr(prober, "proxy_http_transport", invalid_config)
    with pytest.raises(prober.TianyanchaCapabilityError) as caught:
        await prober.verify_tianyancha("http://configured.invalid:8080")
    assert caught.value.available is None and "ValueError" in str(caught.value)
    assert "private-proxy-password" not in "".join(traceback.format_exception(caught.value)) + caplog.text


class ManualRepo:
    pool = object()

    def __init__(self, route):
        parts = urlsplit(route)
        self.row = {"id": uuid4(), "scheme": "http", "host": parts.hostname, "port": parts.port,
                    "username": "", "password": "", "enabled": True, "status": "ok",
                    "failure_count": 0, "tyc_ok": True, "tyc_checked_at": datetime.now(timezone.utc),
                    "updated_at": datetime.now(timezone.utc), "last_error": ""}
        self.outcomes = []
        self.capability_results = []
        self.rows = {self.row["id"]: self.row}

    async def get_manual_proxy(self, proxy_id):
        return dict(self.row)

    async def cleanup_proxy_source_runs(self):
        pass

    async def delete_dead_proxy_pool_nodes(self, days):
        return 0

    async def set_manual_proxy_result(self, proxy_id, **values):
        self.row["status"] = values["status"]
        return dict(self.row)

    async def record_manual_proxy_probe(self, proxy_id, **values):
        self.outcomes.append(values)
        self.row["status"] = "ok"
        return dict(self.row)

    async def set_manual_proxy_tyc_result(self, proxy_id, success, revision, *, error=""):
        row = self.rows[proxy_id]
        assert revision == row["updated_at"]
        self.capability_results.append(success)
        row.update(tyc_ok=success is True, tyc_checked_at=datetime.now(timezone.utc),
                   last_error=error)

    async def get_runtime_config(self):
        return {"manual_proxies": list(self.rows.values())}

    async def get_proxy_pool_settings(self):
        return {}

    async def list_proxy_sources(self):
        return []

    async def claim_proxy_source_run(self, token):
        return None

    async def due_generic_proxy_nodes(self, interval_seconds=1800, limit=500):
        return []


@pytest.mark.asyncio
@pytest.mark.parametrize("status,expected", [(405, None), (419, False), (429, None)])
async def test_manual_validation_persists_unknown_or_denial_without_proxy_failure(monkeypatch, status, expected):

    class IcpStub:
        def __init__(self, pool):
            pass

        async def check_global(self):
            pass

        async def run(self, scope, operation):
            return 12  # Existing ICP outcome, with no ICP/network operation in this test.

    monkeypatch.setattr(main, "SharedIcpLimiter", IcpStub)
    async with local_http(status, {}, {"Retry-After": "120"}) as (route, seen):
        repo = ManualRepo(route)
        monkeypatch.setattr(main, "repo", repo)
        with pytest.raises(HTTPException) as caught:
            await main.test_manual_proxy(repo.row["id"])
    assert caught.value.status_code == (429 if status == 429 else 502)
    assert repo.capability_results == [expected]
    assert not repo.row["tyc_ok"] and repo.row["tyc_checked_at"] is not None
    assert repo.row["enabled"] and repo.row["status"] == "ok" and repo.row["failure_count"] == 0
    assert len(repo.outcomes) == 1 and repo.outcomes[0]["success"] is True
    assert len(seen) == 1
    if status == 429:
        assert float(caught.value.headers["Retry-After"]) == 120
    with pytest.raises(ProxyPoolError):
        require_proxy_urls({"manual_proxies": [repo.row]}, capability="tyc_ok")


@pytest.mark.asyncio
@pytest.mark.parametrize("status,expected", [(419, False), (429, None), (403, False)])
async def test_background_validation_stops_and_does_not_restart_or_try_other_entries(monkeypatch, status, expected):
    async with local_http(status, {}, {"Retry-After": "120"}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_checked_at=None, tyc_ok=False)
        second = {**repo.row, "id": uuid4(), "host": "unvisited.invalid", "tyc_ok": True,
                  "tyc_checked_at": datetime.now(timezone.utc)}
        repo.rows[second["id"]] = second
        # The service must stop before sourcing, probing or paid source settings.
        checker = service.ProxySourceService(repo)
        await checker.tick()
        await checker.tick()
    assert len(seen) == 1 and repo.capability_results == [expected]
    assert str(status) in repo.row["last_error"] and not repo.row["tyc_ok"]
    assert second["tyc_ok"] and second["tyc_checked_at"] is not None


@pytest.mark.asyncio
async def test_bare_302004_stops_this_attempt_without_reclassifying_as_login():
    async with local_http(200, {"state": "error", "errorCode": 302004, "data": {"token": "secret"}}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_checked_at=None, tyc_ok=False)
        other = {**repo.row, "id": uuid4(), "host": "unvisited.invalid", "tyc_ok": True,
                 "tyc_checked_at": datetime.now(timezone.utc)}
        repo.rows[other["id"]] = other
        await service.ProxySourceService(repo).tick()
        await service.ProxySourceService(repo).tick()
    assert len(seen) == 1 and repo.capability_results == [None]
    assert "具体原因未确认" in repo.row["last_error"] and "登录" not in repo.row["last_error"]
    assert other["tyc_ok"]


@pytest.mark.asyncio
async def test_retired_get_405_recovers_existing_configuration_and_scan_gate():
    async with local_http(200, {"state": "ok", "data": {"companyList": []}}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_checked_at=None, tyc_ok=False,
                        last_error="天眼查能力未知：检查请求方法或端点配置错误（HTTP 405，GET searchCompanyV4）；本次检查已停止")
        with pytest.raises(ProxyPoolError):
            build_providers(["tianyancha"], await repo.get_runtime_config())
        await service.ProxySourceService(repo).tick()
        providers = build_providers(["tianyancha"], await repo.get_runtime_config())
        try:
            assert len(providers) == 1 and providers[0].current_proxy == route
        finally:
            for provider in providers:
                await provider.close()
    assert len(seen) == 1 and seen[0][0] == "POST"
    assert repo.capability_results == [True] and repo.row["last_error"] == ""
    assert repo.row["tyc_checked_at"] is not None and repo.row["failure_count"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("error", ["天眼查能力未知：检查未完成（ConnectError）；本次检查已停止",
                                  "天眼查能力未知：HTTP 405，POST /cloud-tempest/web/searchCompanyV3；本次检查已停止",
                                  "天眼查能力未通过：登录限制（业务码 302004）；本次检查已停止"])
async def test_inconclusive_entry_does_not_freeze_other_configured_entries(error):
    async with local_http(200, {"state": "ok", "data": {"companyList": []}}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_checked_at=datetime.now(timezone.utc), tyc_ok=False,
                        last_error=error, host="unvisited.invalid")
        other = {**repo.row, "id": uuid4(), "host": urlsplit(route).hostname, "last_error": "",
                 "tyc_checked_at": None}
        repo.rows[other["id"]] = other
        await service.ProxySourceService(repo).tick()
        # A subsequent tick must not re-probe either the unknown entry or the
        # freshly verified one, including when the service object is recreated.
        await service.ProxySourceService(repo).tick()
    assert len(seen) == 1 and repo.capability_results == [True]
    assert not repo.row["tyc_ok"] and repo.row["last_error"] == error
    assert other["tyc_ok"] and other["last_error"] == ""


@pytest.mark.asyncio
@pytest.mark.parametrize("error", ["天眼查能力未知：检查未完成（ConnectError）；本次检查已停止",
                                  "天眼查能力未通过：登录限制（业务码 302004）；本次检查已停止"])
async def test_stale_capability_error_is_rechecked_on_the_same_entry(error):
    async with local_http(200, {"state": "ok", "data": {"companyList": []}}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_ok=False, last_error=error,
                        tyc_checked_at=datetime.now(timezone.utc)-timedelta(seconds=30000))
        await service.ProxySourceService(repo).tick()
        assert repo.row["tyc_ok"] and repo.row["last_error"] == ""
    assert len(seen) == 1 and urlsplit(seen[0][1]).path == "/cloud-tempest/web/searchCompanyV4"


@pytest.mark.asyncio
async def test_429_retry_after_is_persisted_and_isolated_to_this_entry(monkeypatch):
    async with local_http(200, {"state": "ok", "data": {"companyList": []}}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_ok=False, host="unvisited.invalid",
            last_error="天眼查能力未知：上游限流（HTTP 429），retry_after=7200 秒；本次检查已停止",
            tyc_checked_at=datetime.now(timezone.utc)-timedelta(seconds=1900))
        other = {**repo.row, "id": uuid4(), "host": urlsplit(route).hostname,
                 "last_error": "", "tyc_checked_at": None}
        repo.rows[other["id"]] = other
        await service.ProxySourceService(repo).tick()
        assert other["tyc_ok"] and not repo.row["tyc_ok"]
        # An explicit API recheck cannot discard an unexpired Retry-After.
        monkeypatch.setattr(main, "repo", repo)
        with pytest.raises(HTTPException) as caught:
            await main.test_manual_proxy(repo.row["id"])
        assert caught.value.status_code == 429 and int(caught.value.headers["Retry-After"]) > 5290
    assert len(seen) == 1 and repo.outcomes == []


@pytest.mark.asyncio
async def test_explicit_recheck_can_clear_prior_login_result(monkeypatch):
    class IcpStub:
        def __init__(self, pool):
            pass

        async def check_global(self):
            pass

        async def run(self, scope, operation):
            return 12

    monkeypatch.setattr(main, "SharedIcpLimiter", IcpStub)
    async with local_http(200, {"state": "ok", "data": {"companyList": []}}) as (route, seen):
        repo = ManualRepo(route)
        repo.row.update(tyc_ok=False, last_error="天眼查能力未通过：登录限制；本次检查已停止")
        monkeypatch.setattr(main, "repo", repo)
        # Models an operator recheck after the upstream restriction is resolved.
        await main.test_manual_proxy(repo.row["id"])
        assert require_proxy_urls(await repo.get_runtime_config(), "tyc_ok") == [route]
    assert len(seen) == 1 and repo.row["last_error"] == ""


@pytest.mark.asyncio
async def test_post_refresh_persists_recovery_before_opening_scan_gate(pg_repo, monkeypatch):
    async def no_sources():
        return []

    # Isolate the refresh from unrelated source collection, even with all of
    # the real repository's default schedules and configuration in place.
    monkeypatch.setattr(pg_repo, "list_proxy_sources", no_sources)
    async with local_http(200, {"state": "ok", "data": {"companyList": []}}) as (route, seen):
        parts = urlsplit(route)
        row = await pg_repo.create_manual_proxy(scheme="http", host=parts.hostname, port=parts.port,
                                               username="", password="", enabled=True)
        await pg_repo.record_manual_proxy_probe(row["id"], success=True, latency_ms=12,
                                               error="", disable_after_failures=5)
        await pg_repo.set_manual_proxy_tyc_result(row["id"], None, row["updated_at"],
                                                error="天眼查能力未知：HTTP 405，GET searchCompanyV4")
        with pytest.raises(ProxyPoolError):
            build_providers(["tianyancha"], await pg_repo.get_runtime_config())
        await service.ProxySourceService(pg_repo).tick()
        saved = await pg_repo.get_manual_proxy(row["id"])
        providers = build_providers(["tianyancha"], await pg_repo.get_runtime_config())
        for provider in providers:
            await provider.close()
    assert len(seen) == 1 and saved["tyc_ok"] and saved["tyc_checked_at"] is not None
    assert saved["last_error"] == "" and saved["status"] == "ok" and saved["failure_count"] == 0


@pytest.mark.asyncio
async def test_failed_pool_connection_recheck_revokes_old_tyc_proof_without_aborting_batch(monkeypatch):
    node_id, failures = uuid4(), []

    class Repo:
        pool = object()

        async def proxy_candidate_id(self, endpoint):
            return node_id

        async def set_proxy_pool_tyc_failure(self, proxy_id, *, error):
            failures.append((proxy_id, error))

    class IcpStub:
        def __init__(self, pool):
            pass

        async def run(self, scope, operation):
            return 12  # No ICP operation or traffic in this regression.

    monkeypatch.setattr(service, "SharedIcpLimiter", IcpStub)
    async with local_http(405, {}) as (route, seen):
        parts = urlsplit(route)
        candidate = Candidate("http", parts.hostname, parts.port, route)
        result = prober.ProbeResult(candidate, global_ok=True, region="cn",
                                    capabilities={"global_ok": True, "icp_ok": False, "tyc_ok": True})
        await service.ProxySourceService(Repo()).admit_business(result)
    assert len(seen) == 1 and len(failures) == 1 and failures[0][0] == node_id
    assert "能力未知" in failures[0][1] and "405" in failures[0][1]
    assert result.tyc_attempted and "405" in result.tyc_error
    assert result.global_ok and result.capabilities == {"global_ok": True, "icp_ok": True, "tyc_ok": False}


@pytest.mark.asyncio
async def test_unknown_persistence_and_revision_guard_on_isolated_database(pg_repo):
    row = await pg_repo.create_manual_proxy(scheme="http", host="fixture.invalid", port=8080,
                                           username="", password="", enabled=True)
    await pg_repo.set_manual_proxy_tyc_result(row["id"], True, row["updated_at"])
    await pg_repo.set_manual_proxy_tyc_result(row["id"], None, row["updated_at"], error="天眼查能力未知：HTTP 405")
    saved = await pg_repo.get_manual_proxy(row["id"])
    assert not saved["tyc_ok"] and saved["tyc_checked_at"] is not None and "405" in saved["last_error"]
    assert saved["enabled"] and saved["failure_count"] == 0 and saved["status"] == row["status"]
    updated = await pg_repo.update_manual_proxy(row["id"], scheme="http", host="changed.invalid", port=8080,
                                               username="", password="", enabled=True)
    await pg_repo.set_manual_proxy_tyc_result(row["id"], True, row["updated_at"])
    saved = await pg_repo.get_manual_proxy(row["id"])
    assert not saved["tyc_ok"] and saved["updated_at"] == updated["updated_at"]
    node_id = uuid4()
    await pg_repo.pool.execute("""INSERT INTO proxy_pool_nodes(id,url,scheme,endpoint_key,source,status,approved,capabilities)
        VALUES($1,'http://127.0.0.1:8080','http','http://127.0.0.1:8080','manual','active',true,
               '{"global_ok":true,"icp_ok":true,"tyc_ok":true}')""", node_id)
    await pg_repo.set_proxy_pool_tyc_failure(node_id, error="天眼查能力未知：HTTP 405")
    node = await pg_repo.get_proxy_pool_node(node_id)
    assert node["capabilities"] == {"global_ok": True, "icp_ok": True, "tyc_ok": False}
    assert node["status"] == "active" and node["approved"] and node["fail_count"] == 0
    assert "能力未知" in node["last_error"]
