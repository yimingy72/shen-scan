import asyncio
from decimal import Decimal
from uuid import uuid4

import httpx
import pytest

from proxy_helpers import ProxyRepo, proxy_config

from app.collector import RunSpec, _prioritize_root_name, collect_run
from app.models import CollectionRequest
from app.providers.tianyancha import AnonymousTianyancha, Company, Investment, ProviderError, Shareholder


async def _no_icp(*_args, **_kwargs):
    return []


def test_icp_prioritizes_requested_root_company():
    assert _prioritize_root_name(
        ["北京公司", "小米科技有限责任公司", "成都公司", "北京公司"],
        "小米科技有限责任公司",
    ) == ["小米科技有限责任公司", "北京公司", "成都公司"]


def test_request_validation_and_defaults():
    request = CollectionRequest(keyword="  小米   科技  ")
    assert request.keyword == "小米 科技"
    assert request.depth == 1
    assert request.holding_percent == Decimal("100")
    assert request.fields == ["invest"]
    assert request.providers == ["tianyancha"]


def test_request_rejects_unsupported_branches_and_bad_range():
    with pytest.raises(ValueError):
        CollectionRequest(keyword="公司", include_branches=True)
    with pytest.raises(ValueError):
        CollectionRequest(keyword="公司", depth=6)
    with pytest.raises(ValueError):
        CollectionRequest(keyword="公司", holding_percent=101)
    with pytest.raises(ValueError):
        CollectionRequest(keyword="公司", holding_percent=Decimal("51.999"))


def test_provider_never_sends_credentials():
    provider = AnonymousTianyancha("https://example.test")
    headers = provider.client.headers
    assert "cookie" not in headers
    assert "x-tycid" not in headers
    assert "x-auth-token" not in headers
    assert headers.get("version") == "TYC-Web"
    assert provider.client._trust_env is False
    asyncio.run(provider.close())


def test_holding_filter_and_depth_with_fake_provider(monkeypatch):
    class FakeProvider:
        def __init__(self):
            self.calls = []

        async def search(self, keyword):
            root = Company("1", keyword, {"id": "1", "name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            rows, _ = await fetch(1)
            return rows

        async def investments(self, external_id, page=1):
            self.calls.append(("invest", external_id))
            if external_id == "1":
                return [
                    Investment("kept", "2", 80, {"id": "2", "name": "kept", "percent": 80}),
                    Investment("filtered", "3", 20, {"id": "3", "name": "filtered", "percent": 20}),
                    Investment("unknown", "5", None, {"id": "5", "name": "unknown"}),
                ], 2
            return [Investment("grandchild", "4", 90, {"id": "4", "name": "grandchild", "percent": 90})], 1

        async def shareholders(self, external_id, page=1):
            self.calls.append(("partner", external_id))
            return [Shareholder("owner", 100, {"name": "owner"})], 1

        @property
        def client(self):
            return httpx.AsyncClient(base_url="https://example.test")

    class FakeRepo(ProxyRepo):
        def __init__(self):
            self.entities = {}
            self.relationships = []
            self.results = []

        async def upsert_entity(self, provider, external_id, name, payload):
            self.entities.setdefault(external_id, uuid4())
            return self.entities[external_id]

        async def add_result(self, *args):
            self.results.append(args)

        async def add_relationship(self, *args):
            self.relationships.append(args)

        async def heartbeat(self, *args, **kwargs):
            pass

        async def has_results(self, run_id):
            return bool(self.results or self.relationships)

        async def entity_names_for_run(self, run_id):
            names = set()
            for item in self.results:
                payload = item[3] if len(item) > 3 else {}
                if isinstance(payload, dict):
                    selected = payload.get("selected") if isinstance(payload.get("selected"), dict) else {}
                    names.add(selected.get("name") or payload.get("name") or "")
            for item in self.relationships:
                pass
            return [name for name in names if name]

    provider, repo = FakeProvider(), FakeRepo()
    import app.collector as collector
    monkeypatch.setattr(collector, "collect_icp", _no_icp)
    monkeypatch.setattr(collector, "collect_icp_from_queue", _no_icp)
    asyncio.run(collect_run(repo, [provider], RunSpec(uuid4(), "root", 2, 51, ["invest"])))
    assert ("partner", "1") not in provider.calls
    assert {item[5] for item in repo.relationships} == {1, 2}
    # Unknown holding_percent is retained and traversed; known-but-below-threshold is filtered.
    # Both surviving level-1 parents point at the same grandchild, so the relationship
    # count grows from 2 to 4 while the entity set stays deduplicated.
    assert len(repo.relationships) == 4
    invest_payloads = [item[3] for item in repo.results if item[2] == "invest"]
    names = {payload["name"] for payload in invest_payloads}
    assert "filtered" not in names
    assert {"kept", "unknown", "grandchild"} <= names
    unknown = next(payload for payload in invest_payloads if payload["name"] == "unknown")
    assert unknown["holding_percent"] is None and unknown["holding_unknown"] is True



@pytest.mark.asyncio
async def test_investment_traversal_visits_siblings_concurrently(monkeypatch):
    import app.collector as collector

    monkeypatch.setattr(collector, "collect_icp", _no_icp)
    monkeypatch.setattr(collector, "collect_icp_from_queue", _no_icp)
    monkeypatch.setattr(collector.settings, "provider_request_concurrency", 4)
    started = {"2": asyncio.Event(), "3": asyncio.Event()}
    overlap = False

    class FakeProvider:
        id = "tianyancha"
        label = "天眼查"
        failed_company_retries = 0

        def __init__(self):
            self.client = type("Client", (), {"base_url": "https://example.test"})()

        async def search(self, keyword):
            root = Company("1", keyword, {"id": "1", "name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            rows, _ = await fetch(1)
            return rows

        async def investments(self, external_id, page=1):
            nonlocal overlap
            if external_id == "1":
                return [
                    Investment("一级企业A", "2", 100, {"id": "2", "name": "一级企业A", "percent": 100}),
                    Investment("一级企业B", "3", 100, {"id": "3", "name": "一级企业B", "percent": 100}),
                ], 2
            started[external_id].set()
            other = "3" if external_id == "2" else "2"
            await asyncio.wait_for(started[other].wait(), timeout=1)
            overlap = True
            return [], 0

    class FakeRepo(ProxyRepo):
        def __init__(self):
            self.entities = {}
            self.relationships = []
            self.results = []

        async def upsert_entity(self, provider, external_id, name, payload):
            self.entities.setdefault(external_id, uuid4())
            return self.entities[external_id]

        async def add_result(self, *args):
            self.results.append(args)

        async def add_relationship(self, *args):
            self.relationships.append(args)

        async def heartbeat(self, *args, **kwargs):
            pass

        async def has_results(self, run_id):
            return bool(self.results or self.relationships)

        async def entity_names_for_run(self, run_id):
            return ["root", "一级企业A", "一级企业B"]

    errors = await collect_run(
        FakeRepo(), [FakeProvider()], RunSpec(uuid4(), "root", 2, 100, ["invest"])
    )
    assert errors == []
    assert overlap is True


def test_failed_child_company_is_retried_without_requerying_parent(monkeypatch):
    import app.collector as collector

    monkeypatch.setattr(collector, "collect_icp", _no_icp)
    monkeypatch.setattr(collector, "collect_icp_from_queue", _no_icp)

    class FakeProvider:
        id = "tianyancha"
        label = "天眼查"
        failed_company_retries = 1

        def __init__(self):
            self.calls = []
            self.resets = 0
            self.client = type("Client", (), {"base_url": "https://example.test"})()

        async def search(self, keyword):
            root = Company("1", keyword, {"id": "1", "name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            rows, _ = await fetch(1)
            return rows

        async def investments(self, external_id, page=1):
            self.calls.append(external_id)
            if external_id == "1":
                return [
                    Investment("一级企业A", "2", 100, {"id": "2", "name": "一级企业A", "percent": 100}),
                    Investment("一级企业B", "3", 100, {"id": "3", "name": "一级企业B", "percent": 100}),
                ], 2
            if external_id == "2" and self.calls.count("2") == 1:
                raise ProviderError("请登录以使用完整功能")
            if external_id == "2":
                return [
                    Investment("二级企业A", "4", 100, {"id": "4", "name": "二级企业A", "percent": 100}),
                ], 1
            return [], 0

        async def reset_after_failure(self):
            self.resets += 1

    class FakeRepo(ProxyRepo):
        def __init__(self):
            self.entities = {}
            self.relationships = []
            self.results = []

        async def upsert_entity(self, provider, external_id, name, payload):
            self.entities.setdefault(external_id, uuid4())
            return self.entities[external_id]

        async def add_result(self, *args):
            self.results.append(args)

        async def add_relationship(self, *args):
            self.relationships.append(args)

        async def heartbeat(self, *args, **kwargs):
            pass

        async def has_results(self, run_id):
            return bool(self.results or self.relationships)

        async def entity_names_for_run(self, run_id):
            return ["根企业", "一级企业A", "一级企业B", "二级企业A"]

    provider = FakeProvider()
    repo = FakeRepo()
    errors = asyncio.run(
        collect_run(repo, [provider], RunSpec(uuid4(), "根企业", 2, 100, ["invest"]))
    )

    assert errors == []
    assert provider.calls[0] == "1"
    assert provider.calls.count("1") == 1
    assert provider.calls.count("2") == 2
    assert provider.calls.count("3") == 1
    assert set(provider.calls) == {"1", "2", "3"}
    assert provider.resets == 1
    assert len(repo.relationships) == 3
    assert {item[2] for item in repo.relationships} == {
        repo.entities["2"], repo.entities["3"], repo.entities["4"]
    }

@pytest.mark.asyncio
async def test_icp_starts_while_investment_traversal_is_running(monkeypatch):
    import app.collector as collector

    investment_started = asyncio.Event()
    icp_started = asyncio.Event()
    observed_overlap = False
    icp_names = []

    async def fake_icp(_repo, _run_id, names):
        if hasattr(names, "get"):
            while True:
                item = await names.get()
                if item is None:
                    break
                icp_names.append(item)
                icp_started.set()
        else:
            icp_names.extend(names)
            icp_started.set()
        return []

    monkeypatch.setattr(collector, "collect_icp", fake_icp)
    monkeypatch.setattr(collector, "collect_icp_from_queue", fake_icp)
    monkeypatch.setattr(collector, "ICP_STREAM_MIN_START", 1)

    class FakeProvider:
        id = "tianyancha"
        label = "天眼查"

        async def search(self, keyword):
            root = Company("root", keyword, {"id": "root", "name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            rows, _ = await fetch(1)
            return rows

        async def investments(self, external_id, page=1):
            nonlocal observed_overlap
            investment_started.set()
            await asyncio.wait_for(icp_started.wait(), timeout=1)
            observed_overlap = True
            return [], 0

        @property
        def client(self):
            return httpx.AsyncClient(base_url="https://example.test")

    class FakeRepo(ProxyRepo):
        def __init__(self):
            self.results = []

        async def upsert_entity(self, provider, external_id, name, payload):
            return uuid4()

        async def add_result(self, *args):
            self.results.append(args)

        async def add_relationship(self, *args):
            pass

        async def heartbeat(self, *args, **kwargs):
            pass

        async def has_results(self, run_id):
            return bool(self.results)

        async def entity_names_for_run(self, run_id):
            return ["根企业"] if self.results else []

    errors = await asyncio.wait_for(
        collector.collect_run(
            FakeRepo(),
            [FakeProvider()],
            RunSpec(uuid4(), "根企业", 1, 51, ["invest"]),
        ),
        timeout=2,
    )

    assert errors == []
    assert observed_overlap is True
    assert icp_names == ["根企业"]


def test_collect_run_queries_providers_in_parallel(monkeypatch):
    import time
    import app.collector as collector

    monkeypatch.setattr(collector, "collect_icp", _no_icp)
    monkeypatch.setattr(collector, "collect_icp_from_queue", _no_icp)

    class SlowProvider:
        def __init__(self, provider_id, delay):
            self.id = provider_id
            self.label = provider_id
            self.delay = delay
            self.started = None
            self.finished = None

        async def search(self, keyword):
            self.started = time.perf_counter()
            await asyncio.sleep(self.delay)
            self.finished = time.perf_counter()
            root = Company(provider_id := self.id, keyword, {"id": provider_id, "name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            rows, _ = await fetch(1)
            return rows

        async def investments(self, external_id, page=1):
            return [], 0

        @property
        def client(self):
            return httpx.AsyncClient(base_url="https://example.test")

    class FakeRepo(ProxyRepo):
        def __init__(self):
            self.results = []
            self.relationships = []

        async def upsert_entity(self, provider, external_id, name, payload):
            return uuid4()

        async def add_result(self, *args):
            self.results.append(args)

        async def add_relationship(self, *args):
            self.relationships.append(args)

        async def heartbeat(self, *args, **kwargs):
            pass

        async def has_results(self, run_id):
            return True

        async def entity_names_for_run(self, run_id):
            return ["root"]

    first, second = SlowProvider("tianyancha", 0.25), SlowProvider("secondary", 0.25)
    asyncio.run(collect_run(FakeRepo(), [first, second], RunSpec(uuid4(), "root", 1, 100, ["invest"])))
    assert first.started is not None and second.started is not None
    assert first.finished is not None and second.finished is not None
    # Verify overlap directly; TLS/client setup and host load affect wall time.
    assert max(first.started, second.started) < min(first.finished, second.finished)


@pytest.mark.asyncio
async def test_icp_keepalive_refreshes_run_lease(monkeypatch):
    import app.collector as collector

    touches = []

    class Repo(ProxyRepo):
        async def touch_run(self, run_id, lease_id=None):
            touches.append((run_id, lease_id))

    async def slow_icp(_repo, _run_id, names):
        if hasattr(names, "get"):
            while True:
                item = await names.get()
                if item is None:
                    break
        await asyncio.sleep(0.035)
        return []

    monkeypatch.setattr(collector, "ICP_HEARTBEAT_SECONDS", 0.01)
    monkeypatch.setattr(collector, "collect_icp", slow_icp)
    monkeypatch.setattr(collector, "collect_icp_from_queue", slow_icp)
    spec = RunSpec(uuid4(), "root", 1, 100, ["invest"], lease_id=uuid4())

    assert await collector._collect_icp_with_heartbeat(Repo(), spec, ["root"]) == []
    assert touches
    assert all(item == (spec.id, spec.lease_id) for item in touches)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 429, 500, 502, 521])
async def test_icp_pool_page_status_errors(status):
    import app.miit as miit

    class Client:
        async def get(self, *_args, **_kwargs):
            return httpx.Response(status)

    with pytest.raises(miit.IcpPageError, match=f"HTTP {status}"):
        await miit._fetch_page(Client(), "测试企业", 1)


@pytest.mark.asyncio
async def test_icp_pool_page_sets_timeout_and_omits_proxy_parameter():
    import app.miit as miit

    calls = []

    class Client:
        async def get(self, *args, **kwargs):
            calls.append((args, kwargs))
            return httpx.Response(200, json={"code": 200, "params": {"list": [], "pages": 1}})

    result = await miit._fetch_page(
        Client(), "测试企业", 2, 0.5, session_key="same-company"
    )

    assert result["rows"] == [] and result["pages"] == 1 and result["total"] is None
    assert result["diagnostics"]["page_kind"] in {"cold", "warm"}
    assert calls[0][1]["params"] == {
        "search": "测试企业",
        "pageNum": 2,
        "pageSize": 26,
        "sessionKey": "same-company",
    }
    assert "proxy" not in calls[0][1]["params"]
    timeout = calls[0][1]["timeout"]
    assert timeout.connect == 0.5
    assert timeout.read == 0.5


@pytest.mark.asyncio
async def test_icp_pool_page_hard_timeout(monkeypatch):
    import app.miit as miit

    class HangingClient:
        async def get(self, *_args, **_kwargs):
            await asyncio.Event().wait()

    with pytest.raises(miit.IcpPageError, match="硬超时"):
        await miit._fetch_page(HangingClient(), "测试企业", 1, 0.01)


@pytest.mark.asyncio
async def test_icp_pool_company_total_timeout_has_details(monkeypatch):
    import app.miit as miit

    class Repo(ProxyRepo):
        pass

    async def hangs(*_args, **_kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(miit, "ICP_COMPANY_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit, "_fetch_page", hangs)

    errors = await miit.collect_icp(Repo(), uuid4(), ["测试企业"])

    assert len(errors) == 1
    assert "请求页面 1 次" in errors[0]
    assert "代理池查询总预算达到 0.01 秒" in errors[0]
    assert "实际耗时：" in errors[0]


@pytest.mark.asyncio
async def test_icp_pool_multi_page_saves_each_page_without_proxy_lookup(monkeypatch):
    import app.miit as miit

    fetch_calls = []
    saved_pages = []

    class Repo(ProxyRepo):
        async def next_query_proxy(self, *_args, **_kwargs):
            raise AssertionError("直连模式不应读取代理池")

    async def fake_fetch(
        _client, keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        fetch_calls.append((keyword, page, timeout_seconds, session_key))
        return {
            "rows": [{"domain": f"{page}.example", "serviceLicence": str(page)}],
            "pages": 2,
            "total": 2,
        }

    async def fake_save(_repo, _run_id, _name, page_rows, _seen):
        saved_pages.append(page_rows)

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "_save_icp_page", fake_save)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    page_timeout = miit.ICP_PAGE_TIMEOUT_SECONDS
    assert [(item[0], item[1]) for item in fetch_calls] == [
        ("测试企业", 1),
        ("测试企业", 2),
    ]
    assert fetch_calls[0][2] == page_timeout
    assert fetch_calls[1][2] <= page_timeout
    assert fetch_calls[0][3]
    assert fetch_calls[0][3] == fetch_calls[1][3]
    assert len(saved_pages) == 1
    assert [row["domain"] for row in saved_pages[0]] == ["1.example", "2.example"]


@pytest.mark.asyncio
async def test_icp_pool_failure_retries_company_until_exhausted(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def next_query_proxy(self, *_args, **_kwargs):
            raise AssertionError("直连模式不应读取代理池")

        async def update_query_proxy_probe(self, *_args, **_kwargs):
            raise AssertionError("直连失败不应更新代理状态")

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        calls.append((page, timeout_seconds, session_key))
        raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    errors = await miit.collect_icp(Repo(), uuid4(), ["测试企业"])
    assert len(errors) == 1
    assert "HTTP 521" in errors[0]
    assert "企业尝试 3 次" in errors[0]
    assert "请求页面 6 次" in errors[0]
    assert "企业级自动重试 2 次后仍失败" in errors[0]
    assert len(calls) == 6
    assert [call[0:2] for call in calls] == [(1, miit.ICP_PAGE_TIMEOUT_SECONDS), (1, miit.ICP_WARM_PAGE_TIMEOUT_SECONDS)] * 3
    assert len({call[2] for call in calls}) == 6


@pytest.mark.asyncio
async def test_icp_pool_failure_recovers_on_later_company_attempt(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        pass

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        calls.append((page, timeout_seconds, session_key))
        if len(calls) < 3:
            raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len(calls) == 3
    assert len({call[2] for call in calls}) == 3


@pytest.mark.asyncio
async def test_icp_company_retry_only_requeues_failed_names(monkeypatch):
    import app.miit as miit

    calls = []
    counts = {"失败企业": 0, "成功企业": 0}

    class Repo(ProxyRepo):
        pass

    async def fake_fetch(
        _client, keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        calls.append((keyword, page, session_key))
        counts[keyword] += 1
        if keyword == "失败企业" and counts[keyword] == 1:
            raise miit.IcpPageError("HTTP 521：上游 Web 服务不可用")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 2)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(
        Repo(), uuid4(), ["失败企业", "成功企业"]
    ) == []
    assert counts == {"失败企业": 2, "成功企业": 1}
    failed_sessions = {
        session for keyword, _page, session in calls if keyword == "失败企业"
    }
    assert len(failed_sessions) == 2


@pytest.mark.asyncio
async def test_icp_retries_an_incomplete_pagination_with_a_new_affinity_session(monkeypatch):
    import app.miit as miit

    calls = []
    saved = []

    class Repo(ProxyRepo):
        pass

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        calls.append((session_key, page))
        pass_index = len({key for key, _page in calls})
        if pass_index == 1:
            rows = {
                1: [("a.example", "A"), ("b.example", "B")],
                2: [("a.example", "A"), ("b.example", "B")],
            }[page]
        else:
            rows = {
                1: [("a.example", "A"), ("b.example", "B")],
                2: [("c.example", "C"), ("d.example", "D")],
            }[page]
        return {
            "rows": [
                {"domain": domain, "serviceLicence": licence}
                for domain, licence in rows
            ],
            "pages": 2,
            "total": 4,
        }

    async def fake_save(_repo, _run_id, _name, rows, seen):
        for row in rows:
            key = (row["domain"], row["serviceLicence"])
            if key not in seen:
                seen.add(key)
                saved.append(key)

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "_save_icp_page", fake_save)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len({key for key, _page in calls}) == 2
    assert calls[0][0] == calls[1][0]
    assert calls[2][0] == calls[3][0]
    assert calls[0][0] != calls[2][0]
    assert saved == [
        ("a.example", "A"),
        ("b.example", "B"),
        ("c.example", "C"),
        ("d.example", "D"),
    ]


@pytest.mark.asyncio
async def test_icp_incomplete_pagination_is_reported_and_partial_rows_are_saved(monkeypatch):
    import app.miit as miit

    calls = []
    saved = []

    class Repo(ProxyRepo):
        pass

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        calls.append((session_key, page))
        return {
            "rows": [{"domain": "same.example", "serviceLicence": "A"}],
            "pages": 2,
            "total": 4,
        }

    async def fake_save(*args, **kwargs):
        saved.append((args, kwargs))

    monkeypatch.setattr(miit, "ICP_PAGINATION_RECOVERY_PASSES", 1)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "_save_icp_page", fake_save)

    errors = await miit.collect_icp(Repo(), uuid4(), ["测试企业"])

    assert len(errors) == 1
    assert "上游报告 4 条" in errors[0]
    assert "仅获取 1 条" in errors[0]
    assert "结果不完整" in errors[0]
    assert len({key for key, _page in calls}) == 2
    assert saved[0][0][3] == [{"domain": "same.example", "serviceLicence": "A"}]


@pytest.mark.asyncio
async def test_icp_accepts_valid_record_without_domain(monkeypatch):
    import app.miit as miit

    saved = []

    class Repo(ProxyRepo):
        pass

    async def fake_fetch(
        _client, _keyword, _page, timeout_seconds=10, session_key="", **_proxy_options):
        return {
            "rows": [{
                "domain": "",
                "serviceLicence": "",
                "mainId": 250000032407,
                "mainLicence": "滇ICP备17004651号",
                "unitName": "云南省烟草公司楚雄州公司",
            }],
            "pages": 1,
            "total": 1,
        }

    async def fake_save(_repo, _run_id, _name, rows, _seen):
        saved.extend(rows)

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "_save_icp_page", fake_save)

    assert await miit.collect_icp(Repo(), uuid4(), ["云南省烟草公司楚雄州公司"]) == []
    assert len(saved) == 1
    assert saved[0]["mainLicence"] == "滇ICP备17004651号"


@pytest.mark.asyncio
async def test_icp_positive_total_empty_page_uses_fast_recovery_budget(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        pass

    async def fake_fetch(
        _client, _keyword, _page, timeout_seconds=10, session_key="", **_proxy_options):
        calls.append(session_key)
        return {"rows": [], "pages": 1, "total": 1}

    monkeypatch.setattr(miit, "ICP_PAGINATION_RECOVERY_PASSES", 2)
    monkeypatch.setattr(miit, "ICP_EMPTY_RESULT_RECOVERY_PASSES", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    errors = await miit.collect_icp(Repo(), uuid4(), ["测试企业"])

    assert len(calls) == 2
    assert len(set(calls)) == 2
    assert "上游报告 1 条" in errors[0]


@pytest.mark.asyncio
async def test_icp_manual_proxy_is_forwarded_to_local_icp_service(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((page, timeout_seconds, route_proxy, session_key))
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len(calls) == 1
    assert calls[0][0:3] == (1, miit.ICP_PAGE_TIMEOUT_SECONDS, "http://proxy0.test:8080")
    assert calls[0][3]


def test_manual_proxy_is_used_by_tianyancha_when_configured():
    import app.providers.registry as registry

    config = {
        "sessions": {},
        **proxy_config(),
    }
    providers = registry.build_providers(["tianyancha"], config)
    try:
        assert len(providers) == 1
        provider = providers[0]
        assert provider._proxy_routes == [f"http://proxy{index}.test:8080" for index in range(5)]
        assert provider.client is provider._client_for(provider.current_proxy)
        # The exit is pinned in the client, not hidden inside a shared
        # round-robin transport.
        assert not hasattr(provider.client._transport, "transports")
    finally:
        asyncio.run(providers[0].close())


@pytest.mark.asyncio
async def test_icp_single_manual_proxy_reuses_session_across_pages(monkeypatch):
    import app.miit as miit

    calls = []
    manual = "http://user:pass@manual.example:8080"

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return {
                "proxy_pool": "manual",
                "manual_proxies": [{
                    "scheme": "http",
                    "host": "manual.example",
                    "port": 8080,
                    "username": "user",
                    "password": "pass",
                    "enabled": True,
                    "status": "ok",
                }],
            }

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((page, timeout_seconds, route_proxy, session_key))
        return {"rows": [{"domain": f"{page}.example", "serviceLicence": str(page)}], "pages": 2, "total": 2}

    monkeypatch.setattr(miit, "_save_icp_page", _no_icp)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len(calls) == 2
    assert all(call[2] == manual for call in calls)
    assert calls[0][3] and calls[1][3]
    assert calls[0][3] == calls[1][3]


@pytest.mark.asyncio
async def test_icp_fixed_proxy_limits_concurrency_per_node(monkeypatch):
    import app.miit as miit

    active = 0
    maximum = 0
    routes = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return {
                "proxy_pool": "manual",
                "manual_proxies": [{
                    "scheme": "http",
                    "host": "manual.example",
                    "port": 8080,
                    "username": "user",
                    "password": "pass",
                    "enabled": True,
                    "status": "ok",
                }],
            }

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        routes.append(route_proxy)
        await asyncio.sleep(0.01)
        active -= 1
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(
        Repo(), uuid4(), [f"企业{i}" for i in range(4)]
    ) == []
    assert maximum == 1
    assert routes == ["http://user:pass@manual.example:8080"] * 4


@pytest.mark.asyncio
async def test_icp_manual_proxy_pool_parallelism_matches_ready_nodes(monkeypatch):
    import app.miit as miit

    active = 0
    maximum = 0
    routes = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return {
                "proxy_pool": "manual",
                "manual_proxies": [
                    {
                        "scheme": "http",
                        "host": f"manual{index}.example",
                        "port": 8080,
                        "username": "",
                        "password": "",
                        "enabled": True,
                        "status": "ok",
                    }
                    for index in range(2)
                ],
            }

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        routes.append(route_proxy)
        await asyncio.sleep(0.01)
        active -= 1
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(
        Repo(), uuid4(), [f"企业{i}" for i in range(4)]
    ) == []
    assert maximum == 2
    assert set(routes) == {
        "http://manual0.example:8080",
        "http://manual1.example:8080",
    }



@pytest.mark.asyncio
async def test_icp_manual_proxy_reuses_authentication_after_request_window(monkeypatch):
    import app.miit as miit

    sessions: list[str] = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return {
                "proxy_pool": "manual",
                "manual_proxies": [{
                    "scheme": "http",
                    "host": "manual.example",
                    "port": 8080,
                    "username": "user",
                    "password": "pass",
                    "enabled": True,
                    "status": "ok",
                }],
            }

    async def fake_fetch(_client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        sessions.append(session_key)
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)

    assert await miit.collect_icp(
        Repo(), uuid4(), [f"企业{i}" for i in range(6)]
    ) == []
    assert len(sessions) == 6
    assert len(set(sessions)) == 1

@pytest.mark.asyncio
async def test_icp_pool_queries_use_five_slots_per_node(monkeypatch):
    import app.miit as miit

    active = 0
    maximum = 0
    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        calls.append((keyword, page, route_proxy))
        await asyncio.sleep(0.01)
        active -= 1
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    errors = await miit.collect_icp(Repo(), uuid4(), [f"企业{i}" for i in range(12)])

    assert errors == []
    assert maximum == 5
    assert len(calls) == 12
    assert {call[2] for call in calls} == {f"http://proxy{i}.test:8080" for i in range(5)}


@pytest.mark.asyncio
async def test_icp_pool_queries_keep_five_request_burst_and_gap(monkeypatch):
    import app.miit as miit

    started = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, keyword, page, timeout_seconds=10, session_key="", **_proxy_options):
        started.append(keyword)
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    assert await miit.collect_icp(Repo(), uuid4(), [f"企业{i}" for i in range(12)]) == []
    # Lanes are activated by warmup one at a time, so the order in which ready
    # workers pass their already-dequeued company to _fetch_page is not FIFO.
    assert sorted(started) == sorted(f"企业{i}" for i in range(12))


@pytest.mark.asyncio
async def test_icp_pool_queries_pipeline_independent_companies(monkeypatch):
    import app.miit as miit

    active = 0
    maximum = 0

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, _keyword, _page, timeout_seconds=10, session_key="", **_proxy_options):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await asyncio.sleep(0.02)
        active -= 1
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(
        Repo(), uuid4(), [f"企业{i}" for i in range(5)]
    ) == []
    assert maximum == 5


@pytest.mark.asyncio
async def test_icp_pool_rotation_scheduler_pauses_without_changing_generation():
    import app.miit as miit

    scheduler = miit._IcpProxyPoolScheduler(["http://proxy.test:8080"], 5, pause_seconds=0)
    generations = []
    for _ in range(6):
        generation = await scheduler.acquire()
        generations.append(generation[2])
        await scheduler.release()

    assert generations == [0, 0, 0, 0, 0, 0]
    assert scheduler.used == [1]
    assert scheduler.active == 0
    assert scheduler.generations == [0]


@pytest.mark.asyncio
async def test_icp_pool_reuses_session_key_after_five_actual_requests(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((keyword, page, route_proxy, session_key))
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), [f"企业{i}" for i in range(6)]) == []
    assert len(calls) == 6
    assert len({item[3] for item in calls}) == 1
    await miit.collect_icp(Repo(), uuid4(), ["下一轮企业"])
    assert calls[-1][3] == calls[0][3]


@pytest.mark.asyncio
async def test_icp_pool_waf_retries_current_page_after_rotating_session(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config(1)

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((page, route_proxy, session_key))
        if len(calls) == 1:
            raise miit.IcpPageError("当前访问已被创宇盾拦截")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len(calls) == 2
    assert calls[0][0] == calls[1][0] == 1
    assert calls[0][1] == calls[1][1] == "http://proxy0.test:8080"
    assert calls[0][2] != calls[1][2]


@pytest.mark.asyncio
async def test_icp_pool_waf_exhaustion_enters_company_retry(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config(1)

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((page, route_proxy, session_key))
        if len(calls) <= 3:
            raise miit.IcpPageError("当前访问已被创宇盾拦截")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_BACKOFF_SECONDS", 0)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0.01)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len(calls) == 4
    assert all(call[0] == 1 for call in calls)
    assert all(call[1] == "http://proxy0.test:8080" for call in calls)
    assert [call[2].rsplit("_", 2)[-1] for call in calls] == ["0", "1", "2", "3"]


@pytest.mark.asyncio
async def test_icp_pool_concurrent_waf_failover_does_not_deadlock(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config(1)

    async def fake_fetch(
        _client, keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((keyword, session_key))
        if session_key.endswith("_0"):
            raise miit.IcpPageError("当前访问已被创宇盾拦截")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    errors = await asyncio.wait_for(
        miit.collect_icp(Repo(), uuid4(), [f"企业{i}" for i in range(5)]),
        timeout=2,
    )

    assert errors == []
    assert len(calls) == 6
    assert calls[0][1].endswith("_0")
    assert all(item[1].endswith("_1") for item in calls[1:])


@pytest.mark.asyncio
async def test_icp_proxy_pool_skips_pause_when_burst_already_covers_waf_window():
    import app.miit as miit

    scheduler = miit._IcpProxyPoolScheduler(["http://a"], 2, pause_seconds=0.05)
    first = await scheduler.acquire()
    await scheduler.release()
    await asyncio.sleep(0.06)
    second = await scheduler.acquire()
    await scheduler.release()
    started = asyncio.get_running_loop().time()
    third = await scheduler.acquire()
    await scheduler.release()
    elapsed = asyncio.get_running_loop().time() - started
    assert [first[1], second[1], third[1]] == [0, 0, 0]
    assert elapsed < 0.02


@pytest.mark.asyncio
async def test_icp_pool_scheduler_only_pauses_remaining_waf_window():
    import app.miit as miit

    scheduler = miit._IcpProxyPoolScheduler(["http://proxy.test:8080"], 2, pause_seconds=0.05)
    first = await scheduler.acquire()
    await scheduler.release()
    await asyncio.sleep(0.02)
    second = await scheduler.acquire()
    await scheduler.release()
    started = asyncio.get_running_loop().time()
    third = await scheduler.acquire()
    await scheduler.release()
    elapsed = asyncio.get_running_loop().time() - started
    assert [first[2], second[2], third[2]] == [0, 0, 0]
    assert 0.02 <= elapsed < 0.05


@pytest.mark.asyncio
async def test_icp_pool_timeout_rebinds_session_to_another_healthy_lane(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((page, route_proxy, session_key))
        if len(calls) == 1:
            raise miit.IcpPageError("请求硬超时（不超过 36 秒）")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_WARMUP_ENABLED", False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    # A failed page drops the company's session binding at once: the retry
    # picks a different healthy exit and a fresh YMICP session key.
    assert len(calls) == 2
    assert calls[0][1] != calls[1][1]
    assert calls[0][2] != calls[1][2]


@pytest.mark.asyncio
async def test_icp_pool_timeout_does_not_start_company_budget(monkeypatch):
    import app.miit as miit

    calls = []

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        calls.append((page, session_key, timeout_seconds))
        if len(calls) <= 2:
            raise miit.IcpPageError("请求硬超时（不超过 36 秒）")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit, "ICP_COMPANY_TIMEOUT_SECONDS", 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)

    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert len(calls) == 3 and len({item[1] for item in calls}) == 3
    assert calls[0][2] == miit.ICP_PAGE_TIMEOUT_SECONDS
    assert all(item[2] == miit.ICP_WARM_PAGE_TIMEOUT_SECONDS for item in calls[1:])


@pytest.mark.asyncio
async def test_icp_pool_timeout_reacquires_lane_with_new_session(monkeypatch):
    import app.miit as miit

    acquire_calls = []
    fetch_calls = []

    class CountingScheduler:
        def __init__(self, *args, **kwargs):
            self.used = [0]
            self.generations = [0]
            self.active = 0

        async def acquire(self, preferred_index=None):
            acquire_calls.append(preferred_index)
            self.active += 1
            self.used[0] += 1
            return "http://proxy.test:8080", 0, self.generations[0]

        async def release(self, index=None):
            self.active = max(0, self.active - 1)

        async def rotate(self, index, generation, **kwargs):
            self.generations[index] += 1

        async def mark_success(self, index):
            pass

        async def activate_lane(self, index):
            pass

        async def activate_all(self):
            pass

        lane_slots = [0]
        active_lanes = 1

    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config()

    async def fake_fetch(
        _client, _keyword, page, timeout_seconds=10, route_proxy="", session_key="", **_proxy_options):
        fetch_calls.append(session_key)
        if len(fetch_calls) == 1:
            raise miit.IcpPageError("请求硬超时（不超过 36 秒）")
        return {"rows": [], "pages": 1, "total": 0}

    monkeypatch.setattr(miit, "ICP_COMPANY_RETRY_ROUNDS", 0)
    monkeypatch.setattr(miit, "_IcpProxyPoolScheduler", CountingScheduler)
    monkeypatch.setattr(miit, "ICP_CONCURRENCY", 1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    monkeypatch.setattr(miit, "_fetch_page", fake_fetch)
    assert await miit.collect_icp(Repo(), uuid4(), ["测试企业"]) == []
    assert acquire_calls == [None, None]
    assert len(fetch_calls) == 2 and fetch_calls[0] != fetch_calls[1]


@pytest.mark.asyncio
@pytest.mark.parametrize('keyword, early', [('测试并行科技有限公司', True), ('测试并行', False)])
async def test_full_company_icp_overlaps_search_without_probing_abbreviations(monkeypatch, keyword, early):
    import app.collector as collector

    icp_started = asyncio.Event()
    seen = []
    class Repo(ProxyRepo):
        names = []
        async def upsert_entity(self, provider, external_id, name, payload):
            return uuid4()
        async def add_result(self, *args):
            self.names = [keyword]
        async def heartbeat(self, *args, **kwargs):
            pass
        async def has_results(self, *args):
            return True
        async def entity_names_for_run(self, *args):
            return self.names
    class Provider:
        id = 'tianyancha'
        async def search(self, name):
            if early:
                await asyncio.wait_for(icp_started.wait(), 1)
            else:
                assert not icp_started.is_set()
            value = Company('root', name, {'name': name})
            return value, [value]
    async def collect(_repo, _run_id, queue):
        while (name := await queue.get()) is not None:
            seen.append(name)
            icp_started.set()
        return []
    monkeypatch.setattr(collector, 'collect_icp_from_queue', collect)
    errors = await asyncio.wait_for(collector.collect_run(
        Repo(), [Provider()], RunSpec(uuid4(), keyword, 1, 100, ['partner'])
    ), 2)
    assert errors == []
    assert seen == [keyword]


@pytest.mark.asyncio
async def test_icp_scheduler_prefers_proven_working_route_and_does_not_wait_for_busy_preference():
    from app.miit import _IcpProxyPoolScheduler
    scheduler = _IcpProxyPoolScheduler(['http://slow.test:80', 'http://warm.test:80'], 5)
    await scheduler.mark_success(1)
    _, selected, _ = await scheduler.acquire()
    assert selected == 1
    _, other, _ = await asyncio.wait_for(scheduler.acquire(preferred_index=1), 0.1)
    assert other == 0
    await scheduler.release(other)
    await scheduler.release(selected)


@pytest.mark.asyncio
async def test_icp_cooling_rejection_does_not_spend_page_retry_budget(monkeypatch):
    import app.miit as miit
    class Repo(ProxyRepo):
        async def get_runtime_config(self):
            return proxy_config(2)
    calls = []
    async def fetch(client, keyword, page, **kwargs):
        calls.append(kwargs['route_proxy'])
        if len(calls) == 1:
            raise miit.IcpEntryCooling(30)
        return {'rows': [], 'pages': 1, 'total': 0}
    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit, 'ICP_CONCURRENCY', 1)
    monkeypatch.setattr(miit, 'ICP_WARMUP_ENABLED', False)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    assert await miit.collect_icp(Repo(), uuid4(), ['测试企业']) == []
    assert calls == ['http://proxy0.test:8080', 'http://proxy1.test:8080']


@pytest.mark.asyncio
async def test_icp_waiting_for_cooling_route_wakes_when_healthy_route_is_released():
    from app.miit import _IcpProxyPoolScheduler
    scheduler = _IcpProxyPoolScheduler(['http://healthy.test:80','http://cooling.test:80'],5)
    await scheduler.defer(1,60)
    _, index, _ = await scheduler.acquire(0)
    waiting = asyncio.create_task(scheduler.acquire())
    try:
        await asyncio.sleep(0.01)
        assert not waiting.done()
        await scheduler.release(index)
        _, resumed, _ = await asyncio.wait_for(waiting,0.2)
        assert resumed == 0
        await scheduler.release(resumed)
    finally:
        waiting.cancel()
        await asyncio.gather(waiting,return_exceptions=True)
