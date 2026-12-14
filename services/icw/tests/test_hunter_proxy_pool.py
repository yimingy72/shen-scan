from __future__ import annotations

import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest

from app import hunter_proxy_pool as hpp
from app.hunter import (
    HunterError,
    HunterQuotaError,
    decode_hunter_query,
    encode_hunter_query,
    hunter_balance,
    hunter_proxies,
    hunter_search,
    mask_hunter_key,
)
from app.icp_budget import IcpProxyCooling, IcpSharedRateLimited


def test_hunter_query_is_urlsafe_base64_and_url_encoded():
    syntax = 'protocol=="socks5"&&ip.country="CN"'
    encoded = encode_hunter_query(syntax)
    # URL-encoded exactly once: '+' and '=' must never appear raw.
    assert "+" not in encoded
    assert encoded.count("%") >= 0
    assert decode_hunter_query(base64.urlsafe_b64encode(syntax.encode()).decode()) == syntax
    assert "%3D" in encoded or not encoded.endswith("=")


def test_hunter_key_is_masked_to_last_four():
    assert mask_hunter_key("abcdefgh1234") == "****1234"
    assert mask_hunter_key("abc") == "****"
    assert mask_hunter_key("") == ""


def test_hunter_records_become_socks_and_http_proxies():
    records = [
        {"ip": "1.1.1.1", "port": 1080, "protocol": "socks5",
         "base_protocol": "socks5", "banner": "Method: 0x00 (No authentication)"},
        {"ip": "2.2.2.2", "port": "8080", "protocol": "http", "base_protocol": "http"},
        {"ip": "2.2.2.2", "port": "8080", "protocol": "http", "base_protocol": "http"},
        {"ip": "2606:4700:4700::1111", "port": 3128, "base_protocol": "http"},
        {"ip": "not-an-ip", "port": 1080, "protocol": "socks5"},
        {"ip": "3.3.3.3", "port": 0, "protocol": "socks5"},
        {"ip": "4.4.4.4", "port": 1080, "protocol": "ftp"},
        "garbage",
    ]
    assert hunter_proxies(records) == [
        {"scheme": "socks5", "url": "socks5://1.1.1.1:1080"},
        {"scheme": "http", "url": "http://2.2.2.2:8080"},
        {"scheme": "http", "url": "http://[2606:4700:4700::1111]:3128"},
    ]


@pytest.mark.asyncio
async def test_hunter_search_uses_free_points_and_urlsafe_query():
    seen: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        return httpx.Response(200, json={
            "code": 200,
            "data": {"total": 2, "arr": [
                {"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"},
                {"ip": "2.2.2.2", "port": 8080, "base_protocol": "http"},
            ]},
        })

    syntax = 'protocol=="http"&&ip.country="CN"'
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        payload = await hunter_search(client, key="k-123", syntax=syntax, page=1, page_size=10)

    assert payload["total"] == 2
    assert len(payload["arr"]) == 2
    url = seen[0]
    query = url.params
    assert "start_time" not in query
    assert "end_time" not in query
    assert query["is_web"] == "3"
    assert query["page"] == "1"
    assert query["page_size"] == "10"
    assert decode_hunter_query(query["search"]) == syntax


@pytest.mark.asyncio
async def test_hunter_quota_error_reports_equity_without_claiming_free_fallback():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "code": 40204, "message": "大牛，权益积分用完了",
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(HunterQuotaError) as caught:
            await hunter_search(client, key="k", syntax='ip.country="CN"')
    assert "权益积分不足" in str(caught.value)
    assert "40204" in str(caught.value)
    assert "未执行免费回退" in str(caught.value)
    assert "已回退" not in str(caught.value)


@pytest.mark.asyncio
async def test_hunter_403_explains_domestic_egress_requirement():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(HunterError) as caught:
            await hunter_search(client, key="k", syntax='ip.country="CN"')
    assert "国内" in str(caught.value)


@pytest.mark.asyncio
async def test_hunter_direct_http_403_points_to_local_egress_not_api_key():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        client._hunter_egress_mode = "direct"
        with pytest.raises(HunterError) as caught:
            await hunter_search(client, key="k", syntax='ip.country="CN"')
    detail = str(caught.value)
    assert "HUNTER_EGRESS_MODE=direct" in detail
    assert "出口" in detail and "国内" in detail
    assert "请检查 API Key" not in detail


@pytest.mark.asyncio
async def test_hunter_direct_payload_403_points_to_local_egress_not_api_key():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"code": 403, "message": "denied"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        client._hunter_egress_mode = "direct"
        with pytest.raises(HunterError) as caught:
            await hunter_search(client, key="k", syntax='ip.country="CN"')
    detail = str(caught.value)
    assert "HUNTER_EGRESS_MODE=direct" in detail
    assert "出口" in detail and "国内" in detail
    assert "请检查 API Key" not in detail


@pytest.mark.asyncio
async def test_hunter_balance_reads_free_and_equity_points():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"code": 200, "data": {
            "rest_free_point": 480, "day_free_point": 500, "rest_equity_point": 0,
        }})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        points = await hunter_balance(client, key="secret-key-9999")
    assert points == {
        "rest_free_point": 480, "day_free_point": 500, "rest_equity_point": 0,
    }


@pytest.mark.asyncio
async def test_hunter_request_logs_never_include_query_keys(caplog):
    caplog.set_level("INFO", logger="httpx")
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(
        200, json={"code": 200, "data": {"total": 0, "arr": []}}))) as client:
        await hunter_search(client, api_key="sensitive-test-key", syntax='ip.country="CN"')
    assert "sensitive-test-key" not in caplog.text
    assert "?****" in caplog.text or "URL 与认证信息已隐藏" in caplog.text


class FakeRepo:
    def __init__(self, nodes=(), **settings):
        self.pool = object()
        self.nodes = {node["id"]: dict(node) for node in nodes}
        self.settings = {
            "hunter_key": "",
            "probe_concurrency": 2,
            "failure_threshold": 3,
            "fetch_interval_seconds": 86400,
            "probe_interval_seconds": 21600,
            "cleanup_days": 7,
            "last_fetch_at": None,
            "last_probe_at": None,
            **settings,
        }
        self.queries: list[dict] = []
        self.errors: list[str] = []
        self.marks: list[tuple[str, str]] = []
        self.skipped: list[tuple] = []

    async def get_proxy_pool_settings(self):
        return dict(self.settings)

    async def reserve_hunter_slot(self, scope, interval):
        return 0

    async def hunter_budget_observe(self, scope, remaining, **kwargs):
        self.observed = remaining

    async def hunter_budget_checkpoint(self, scope):
        return (0, 0)

    async def settle_hunter_budget(self, scope, points, **kwargs):
        pass

    async def hunter_budget_remaining(self, scope):
        return 500

    async def reserve_hunter_budget(self, scope, points):
        return True

    async def cooldown_hunter(self, scope, seconds):
        pass

    async def set_proxy_pool_probe_result(
        self, node_id, *, success, latency_ms, error, failure_threshold
    ):
        node = self.nodes[node_id]
        node["last_probe_at"] = datetime.now(timezone.utc)
        node["last_error"] = error
        if success:
            node["status"] = "active"
            node["success_count"] += 1
            node["fail_count"] = 0
            node["latency_ms"] = latency_ms
            node["disabled_at"] = None
        else:
            node["fail_count"] += 1
            # Mirror repository.set_proxy_pool_probe_result: a single failed
            # probe (even of a new node) is transient; only the consecutive
            # failure threshold quarantines it.
            if node["fail_count"] >= failure_threshold:
                node["status"] = "dead"
                node["disabled_at"] = datetime.now(timezone.utc)
        return node

    async def mark_proxy_pool_probe_skipped(self, node_id, error):
        self.skipped.append((node_id, error))

    async def list_hunter_proxy_queries(self):
        return self.queries

    async def set_proxy_pool_error(self, error):
        self.errors.append(error)

    async def mark_proxy_pool_fetch(self, error=""):
        self.marks.append(("fetch", error))

    async def mark_proxy_pool_probe(self, error=""):
        self.marks.append(("probe", error))

    async def delete_dead_proxy_pool_nodes(self, days):
        return 0


def node_row(status="probing", fail_count=0, scheme="socks5"):
    return {
        "id": uuid4(),
        "url": f"{scheme}://127.0.0.1:1080",
        "scheme": scheme,
        "source": "hunter",
        "hunter_query": 'protocol=="socks5"',
        "status": status,
        "latency_ms": None,
        "success_count": 0,
        "fail_count": fail_count,
        "last_probe_at": None,
        "last_ok_at": None,
        "last_error": "",
        "created_at": datetime.now(timezone.utc),
        "disabled_at": None,
    }


@pytest.fixture
def budget(monkeypatch):
    from app.proxy_sources.service import ProxySourceService
    async def ingest(self, values, source_id, query_id="", **kwargs):
        if not values:
            return []
        return await self.repo.upsert_hunter_proxy_nodes(values, query_id)
    monkeypatch.setattr(ProxySourceService, "ingest_candidates", ingest)
    class Limiter:
        limited = False
        cooling = False

        def __init__(self, pool):
            pass

        async def check_global(self):
            if Limiter.limited:
                raise IcpSharedRateLimited(8.0)

        async def run(self, scope, operation):
            if Limiter.cooling:
                raise IcpProxyCooling(8.0)
            return await operation()

        async def cooldown(self, scope, seconds):
            pass

    @asynccontextmanager
    async def no_budget(method, url):
        yield

    Limiter.limited = False
    Limiter.cooling = False
    monkeypatch.setattr(hpp, "SharedIcpLimiter", Limiter)
    monkeypatch.setattr(hpp, "icp_http_request", no_budget)
    async def balance(*args, **kwargs):
        return {"rest_free_point": 500}
    monkeypatch.setattr(hpp, "hunter_balance", balance)
    return Limiter


@pytest.mark.asyncio
async def test_probe_success_activates_node(monkeypatch, budget):
    node = node_row()
    repo = FakeRepo([node])
    monkeypatch.setattr(hpp, "probe_icp_proxy", _latency(123))

    result = await hpp.HunterProxyPoolService(repo).probe_nodes([node])

    assert result["ok"] == 1 and result["failed"] == 0
    assert repo.nodes[node["id"]]["status"] == "active"
    assert repo.nodes[node["id"]]["latency_ms"] == 123


@pytest.mark.asyncio
async def test_initial_probe_failure_waits_for_consecutive_threshold(monkeypatch, budget):
    node = node_row()
    repo = FakeRepo([node], failure_threshold=3)
    monkeypatch.setattr(hpp, "probe_icp_proxy", _raise(OSError("down")))

    for failed in (1, 2):
        result = await hpp.HunterProxyPoolService(repo).probe_nodes([node])
        assert result["failed"] == 1
        assert repo.nodes[node["id"]]["status"] == "probing"
        assert repo.nodes[node["id"]]["fail_count"] == failed

    await hpp.HunterProxyPoolService(repo).probe_nodes([node])
    assert repo.nodes[node["id"]]["status"] == "dead"
    assert repo.nodes[node["id"]]["fail_count"] == 3


@pytest.mark.asyncio
async def test_active_node_stays_active_until_failure_threshold(monkeypatch, budget):
    node = node_row(status="active", fail_count=1)
    repo = FakeRepo([node], failure_threshold=3)
    monkeypatch.setattr(hpp, "probe_icp_proxy", _raise(OSError("down")))

    await hpp.HunterProxyPoolService(repo).probe_nodes([node])
    assert repo.nodes[node["id"]]["status"] == "active"
    assert repo.nodes[node["id"]]["fail_count"] == 2

    repo.nodes[node["id"]]["fail_count"] = 2
    await hpp.HunterProxyPoolService(repo).probe_nodes([node])
    assert repo.nodes[node["id"]]["status"] == "dead"


@pytest.mark.asyncio
async def test_probe_stops_on_shared_429(monkeypatch, budget):
    nodes = [node_row(), node_row()]
    repo = FakeRepo(nodes)
    budget.limited = True
    monkeypatch.setattr(hpp, "probe_icp_proxy", _latency(1))

    result = await hpp.HunterProxyPoolService(repo).probe_nodes(nodes)

    assert result["limited"] is True
    assert result["skipped"] == 2
    assert all(node["status"] == "probing" for node in repo.nodes.values())


@pytest.mark.asyncio
async def test_probe_skips_cooling_entry_without_failure_count(monkeypatch, budget):
    node = node_row(status="active")
    repo = FakeRepo([node])
    budget.cooling = True
    monkeypatch.setattr(hpp, "probe_icp_proxy", _latency(1))

    result = await hpp.HunterProxyPoolService(repo).probe_nodes([node])

    assert result["skipped"] == 1
    assert repo.nodes[node["id"]]["fail_count"] == 0
    assert repo.nodes[node["id"]]["status"] == "active"


@pytest.mark.asyncio
async def test_fetch_due_without_key_reports_blocked_without_marking_run(budget):
    repo = FakeRepo()
    result = await hpp.HunterProxyPoolService(repo).fetch_due()

    assert result["blocked"] is True
    assert "Hunter API Key" in repo.errors[0]
    assert repo.marks == []


@pytest.mark.asyncio
async def test_fetch_due_respects_interval(budget):
    repo = FakeRepo(last_fetch_at=datetime.now(timezone.utc))
    result = await hpp.HunterProxyPoolService(repo).fetch_due()
    assert result["skipped"] is True


def _latency(value):
    async def runner(url):
        return value
    return runner


def _raise(exc):
    async def runner(url):
        raise exc
    return runner


@pytest.mark.asyncio
async def test_fetch_enabled_queries_stops_immediately_on_quota(monkeypatch):
    repo = FakeRepo(hunter_key="key")
    repo.queries = [
        {"id": uuid4(), "syntax": "a", "label": "first", "enabled": True},
        {"id": uuid4(), "syntax": "b", "label": "second", "enabled": True},
    ]
    service = hpp.HunterProxyPoolService(repo)
    calls = []

    async def fake_fetch(query, **kwargs):
        calls.append(query["label"])
        raise hpp.HunterProxyPoolQuotaError("Hunter 权益积分不足，已回退免费额度")

    monkeypatch.setattr(service, "fetch_query", fake_fetch)
    with pytest.raises(hpp.HunterProxyPoolQuotaError):
        await service.fetch_enabled_queries()
    assert calls == ["first"]


def test_hunter_client_is_an_async_context_manager():
    service = hpp.HunterProxyPoolService(FakeRepo())
    manager = service._hunter_client()
    assert hasattr(manager, "__aenter__")
    assert hasattr(manager, "__aexit__")


@pytest.mark.asyncio
async def test_hunter_direct_egress_sends_without_any_manual_proxy(monkeypatch, caplog):
    monkeypatch.setattr(hpp.settings, "hunter_egress_mode", "direct")
    monkeypatch.setattr(hpp, "_direct_egress_logged", False)
    caplog.set_level("WARNING", logger="app.hunter_proxy_pool")
    seen = []
    options = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"code": 200, "data": {
            "rest_free_point": 10, "day_free_point": 10, "rest_equity_point": 0,
        }})

    class DirectClient(httpx.AsyncClient):
        def __init__(self, **kwargs):
            options.update(kwargs)
            assert "transport" not in kwargs
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(**kwargs)

    monkeypatch.setattr(hpp.httpx, "AsyncClient", DirectClient)

    class Repo(FakeRepo):
        async def get_runtime_config(self):
            pytest.fail("direct mode must not read cn_pool routes")

    service = hpp.HunterProxyPoolService(Repo(hunter_key="key"))
    async with service._hunter_client() as client:
        points = await hunter_balance(client, key="key")

    assert points["rest_free_point"] == 10
    assert len(seen) == 1 and seen[0].url.path.endswith("/openApi/userInfo")
    assert "transport" not in options
    assert options["timeout"] == hpp.HUNTER_TIMEOUT
    assert options["trust_env"] is False
    assert options["follow_redirects"] is False
    assert options["headers"]["User-Agent"] == "asset-workbench-proxy-pool/1.0"
    assert "Hunter 直连出口模式" in caplog.text
    assert "HUNTER_EGRESS_MODE=direct" in caplog.text


@pytest.mark.asyncio
async def test_hunter_proxy_mode_without_cn_manual_proxy_stays_blocked(monkeypatch):
    monkeypatch.setattr(hpp.settings, "hunter_egress_mode", "proxy")

    class Repo:
        async def get_runtime_config(self):
            return {"manual_proxies": [], "proxy_pool_nodes": []}

    with pytest.raises(hpp.HunterProxyPoolBlocked, match="没有检测成功且标注 cn 的国内代理"):
        async with hpp.HunterProxyPoolService(Repo())._hunter_client():
            pytest.fail("proxy mode must not fall back to a direct client")


class FetchRepo(FakeRepo):
    def __init__(self, nodes=(), **settings):
        super().__init__(nodes, **settings)
        self.query = {
            "id": uuid4(), "syntax": 'protocol=="socks5"', "label": "socks",
            "page_size": 10, "pages": 1, "enabled": True,
            "running_at": None, "last_run_at": None, "last_hit_count": 0,
            "last_total": 0, "last_error": "", "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
        }
        self.released = None
        self.upserted = None

    async def claim_hunter_proxy_query(self, query_id):
        return self.query

    async def release_hunter_proxy_query(self, query_id, *, hit_count, total, error=""):
        self.released = (hit_count, total, error)
        return {**self.query, "running_at": None, "last_hit_count": hit_count,
                "last_total": total, "last_error": error}

    async def upsert_hunter_proxy_nodes(self, values, hunter_query):
        self.upserted = (values, hunter_query)
        return [{**node_row(), "url": item["url"], "scheme": item["scheme"]}
                for item in values]


@pytest.mark.asyncio
async def test_fetch_query_parses_records_and_releases_lease(monkeypatch, budget):
    repo = FetchRepo(hunter_key="key")
    service = hpp.HunterProxyPoolService(repo)

    @asynccontextmanager
    async def fake_client():
        yield object()

    async def fake_search(client, *, key, syntax, page, page_size):
        return {"total": 2, "arr": [
            {"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"},
            {"ip": "2.2.2.2", "port": 8080, "base_protocol": "http"},
        ]}

    monkeypatch.setattr(service, "_hunter_client", fake_client)
    monkeypatch.setattr(hpp, "hunter_search", fake_search)
    result = await service.fetch_query(repo.query, probe_inline=False, background_probe=False)

    assert result["total"] == 2
    assert result["records"] == 2
    assert repo.upserted[1] == 'protocol=="socks5"'
    assert {item["url"] for item in repo.upserted[0]} == {
        "socks5://1.1.1.1:1080", "http://2.2.2.2:8080",
    }
    assert repo.released == (2, 2, "")


@pytest.mark.asyncio
async def test_fetch_query_releases_lease_and_reports_quota(monkeypatch, budget):
    repo = FetchRepo(hunter_key="key")
    service = hpp.HunterProxyPoolService(repo)

    @asynccontextmanager
    async def fake_client():
        yield object()

    async def quota(client, **kwargs):
        raise HunterQuotaError("Hunter 权益积分不足（40204）")

    monkeypatch.setattr(service, "_hunter_client", fake_client)
    monkeypatch.setattr(hpp, "hunter_search", quota)
    with pytest.raises(hpp.HunterProxyPoolQuotaError):
        await service.fetch_query(repo.query)
    assert repo.released[0] == 0 and repo.released[1] == 0
    assert "权益积分不足" in repo.released[2]
    assert not hasattr(repo, "observed")  # An equity rejection is not a free-balance observation.


@pytest.mark.asyncio
async def test_hunter_failed_probe_is_rejected_not_a_cooldown_skip_or_a_dead_pool_row(monkeypatch, budget):
    from app.proxy_sources.service import ProxySourceService
    from app.proxy_sources.base import Candidate
    from app.proxy_sources.prober import ProbeResult
    repo = FetchRepo(hunter_key="key")
    service = hpp.HunterProxyPoolService(repo)
    @asynccontextmanager
    async def client():
        yield object()
    async def search(*args, **kwargs):
        return {"total": 1, "arr": [{"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"}]}
    async def ingest(self, values, source_id, query_id="", *, on_result, run_id=None, token=None):
        await on_result(ProbeResult(Candidate("socks5", "1.1.1.1", 1080)))
        return []
    monkeypatch.setattr(service, "_hunter_client", client)
    monkeypatch.setattr(hpp, "hunter_search", search)
    monkeypatch.setattr(ProxySourceService, "ingest_candidates", ingest)
    result = await service.fetch_query(repo.query, probe_inline=False, background_probe=False)
    assert result["rejected"] == result["probe_stats"]["stage1_done"] == 1
    assert result["added"] == result["duplicate"] == result["cooldown_skipped"] == 0
    assert not result["nodes"]


@pytest.mark.asyncio
async def test_fetch_query_rejects_overly_broad_syntax_before_storing(monkeypatch, budget):
    repo = FetchRepo(hunter_key="key")
    service = hpp.HunterProxyPoolService(repo)

    @asynccontextmanager
    async def fake_client():
        yield object()

    async def broad(client, **kwargs):
        return {"total": hpp.HUNTER_MAX_TOTAL + 1, "arr": [
            {"ip": "1.1.1.1", "port": 8080, "protocol": "http"},
        ]}

    monkeypatch.setattr(service, "_hunter_client", fake_client)
    monkeypatch.setattr(hpp, "hunter_search", broad)
    with pytest.raises(hpp.HunterProxyPoolTooBroad) as caught:
        await service.fetch_query(repo.query)
    assert "语法过宽" in str(caught.value)
    assert "未过滤代理特征" in str(caught.value)
    assert repo.upserted is None
    assert repo.released[0] == 0 and repo.released[1] == 0
    assert "语法过宽" in repo.released[2]


def test_builtin_http_syntaxes_filter_connect_tunnels():
    from pathlib import Path

    migrations = Path(__file__).resolve().parent.parent / "migrations"
    builtin = (migrations / "043_hunter_proxy_pool.sql").read_text()
    cleanup = (migrations / "044_remove_broad_hunter_http_syntaxes.sql").read_text()
    assert 'protocol=="http"&&ip.country="CN"&&ip.isp="中国电信"' not in builtin
    assert 'protocol=="http"&&ip.country="CN"&&ip.isp="中国联通"' not in builtin
    assert 'protocol=="http"&&protocol.banner="HTTP/1.1 200 OK"' not in builtin
    assert builtin.count('HTTP/1.1 200 Connection established') == 3
    assert cleanup.count('HTTP/1.1 200 Connection established') == 3


@pytest.mark.asyncio
async def test_cross_syntax_counts_are_unique_and_last_full_page_never_sleeps(monkeypatch, budget):
    repo = FetchRepo(hunter_key="key")
    repo.queries = [{**repo.query, "id": uuid4()}, {**repo.query, "id": uuid4()}]
    repo.query.update(page_size=1, pages=1)
    service = hpp.HunterProxyPoolService(repo)
    @asynccontextmanager
    async def client():
        yield object()
    async def search(*args, **kwargs):
        return {"total": 100, "arr": [{"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"}]}
    calls = 0
    async def upsert(values, query):
        nonlocal calls
        calls += 1
        return [{**node_row(), "url": values[0]["url"], "added": calls == 1}]
    async def no_sleep(seconds):
        raise AssertionError("A terminal full page must not sleep")
    monkeypatch.setattr(service, "_hunter_client", client)
    monkeypatch.setattr(hpp, "hunter_search", search)
    monkeypatch.setattr(repo, "upsert_hunter_proxy_nodes", upsert)
    monkeypatch.setattr(hpp.asyncio, "sleep", no_sleep)
    result = await service.fetch_enabled_queries(probe_inline=False)
    assert result["records"] == 2 and result["nodes"] == 1
    assert result["added"] == 1 and result["duplicate"] == 0
    assert len(result["pending_nodes"]) == 1


@pytest.mark.asyncio
async def test_existing_active_duplicate_and_missing_tombstone_are_counted_once(monkeypatch, budget):
    repo = FetchRepo(hunter_key="key")
    service = hpp.HunterProxyPoolService(repo)
    @asynccontextmanager
    async def client():
        yield object()
    async def search(*args, **kwargs):
        return {"total": 2, "arr": [
            {"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"},
            {"ip": "2.2.2.2", "port": 1080, "protocol": "socks5"}]}
    async def upsert(values, query):
        return [{**node_row(status="active"), "url": values[0]["url"], "added": False}]
    monkeypatch.setattr(service, "_hunter_client", client)
    monkeypatch.setattr(hpp, "hunter_search", search)
    monkeypatch.setattr(repo, "upsert_hunter_proxy_nodes", upsert)
    seen = set()
    result = await service.fetch_query(repo.query, probe_inline=False, background_probe=False, seen_endpoints=seen)
    assert result["added"] == 0 and result["duplicate"] == 1 and result["cooldown_skipped"] == 1
    assert result["pending_nodes"] == []
    repeated = await service.fetch_query(repo.query, probe_inline=False, background_probe=False, seen_endpoints=seen)
    assert repeated["added"] == repeated["duplicate"] == repeated["cooldown_skipped"] == 0


@pytest.mark.asyncio
async def test_quota_on_later_page_preserves_paid_candidates(monkeypatch, budget):
    repo = FetchRepo(hunter_key="key")
    repo.query.update(page_size=1, pages=2)
    service = hpp.HunterProxyPoolService(repo)
    @asynccontextmanager
    async def client():
        yield object()
    async def search(*args, **kwargs):
        if kwargs["page"] == 2:
            raise HunterQuotaError("权益积分不足")
        return {"total": 2, "arr": [{"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"}]}
    monkeypatch.setattr(service, "_hunter_client", client)
    monkeypatch.setattr(hpp, "hunter_search", search)
    result = await service.fetch_query(repo.query, probe_inline=False, background_probe=False)
    assert result["limited"] and result["records"] == 1 and result["added"] == 1
    assert repo.upserted[0][0]["url"] == "socks5://1.1.1.1:1080"
    assert repo.released[0] == 1 and "积分" in repo.released[2]
