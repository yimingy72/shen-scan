import importlib.util
import asyncio
import ast
import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app import icp_budget

FIRST_SCOPE = "proxy:00000000-0000-0000-0000-000000000001"


@pytest.fixture
def adapter(monkeypatch):
    monkeypatch.setitem(sys.modules, "icp_budget", icp_budget)
    path = Path(__file__).parents[2] / "ymicp/ymicp_icp_budget.py"
    spec = importlib.util.spec_from_file_location("ymicp_budget_adapter_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def request():
    events = []
    class Pool:
        disabled = False
        global_delay = 0
        failures = {}
        dead_hosts = set()
        notes = set()
        ids = {"first.test": FIRST_SCOPE.removeprefix("proxy:"), "second.test": str(uuid4())}
        async def fetchrow(self, query, *args):
            assert "egress_ip" not in query
            return None if self.disabled or args[1] in self.dead_hosts else {"id": self.ids[args[1]]}
        async def execute(self, query, *args):
            if 'consecutive_failures=0' in query:
                self.failures[args[0]] = 0
            if 'UPDATE manual_proxy_nodes' in query:
                # A throttle may only note the cooldown: never health or intent.
                assert 'enabled' not in query and 'failure_count' not in query
                assert "status='error'" not in query and "status = 'error'" not in query
                self.notes.add(args[2])
        async def fetchval(self, query, *args):
            self.failures[args[0]] = self.failures.get(args[0], 0) + 1
            return self.failures[args[0]]
    pool = Pool()
    class Limiter:
        async def run(self, ip, operation):
            if pool.global_delay:
                raise icp_budget.IcpSharedRateLimited(pool.global_delay)
            events.append(("claim", ip))
            try:
                return await operation()
            finally:
                events.append(("release", ip))
        async def cooldown(self, ip, delay):
            events.append(("cooldown", ip, delay))
            if ip is None:
                pool.global_delay = delay
    return SimpleNamespace(app={"icp_budget_pool": pool, "icp_limiter": Limiter()}), events


@pytest.mark.asyncio
async def test_budget_timing_distinguishes_wait_and_cancelled_operation(adapter, monkeypatch, caplog):
    req, events = request()
    ticks = iter([10.0, 13.0, 18.0])
    monkeypatch.setattr(adapter, "time", SimpleNamespace(monotonic=lambda: next(ticks), time=lambda: 100.0))
    caplog.set_level(logging.INFO)
    async def operation():
        raise asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await adapter.execute_with_budget(req, "http://first.test:8080", "secret-session", operation)
    timing = json.loads(next(record.message.split("=", 1)[1] for record in caplog.records
                             if record.message.startswith("icp_budget_timing=")))
    assert timing["budget_wait_seconds"] == 3
    assert timing["operation_and_release_seconds"] == 5
    assert timing["operation_entered"] is True and timing["outcome"] == "CancelledError"
    assert events == [("claim", FIRST_SCOPE), ("release", FIRST_SCOPE)]
    assert "secret-session" not in caplog.text and "first.test" not in caplog.text


@pytest.mark.asyncio
async def test_each_entry_has_its_own_shared_budget_without_any_exit_probe(adapter):
    req, events = request()
    async def operation():
        return {"code": 200}
    for host in ["first.test", "second.test"]:
        await adapter.execute_with_budget(req, f"http://{host}:8080", "lane", operation)
    scopes = [e[1] for e in events if e[0] == "claim"]
    assert scopes == [FIRST_SCOPE, f"proxy:{req.app['icp_budget_pool'].ids['second.test']}"]
    await adapter.execute_with_budget(req, "http://first.test:8080", "another-task", operation)
    assert [e[1] for e in events if e[0] == "claim"][-1] == FIRST_SCOPE
    assert "icp_verified_sessions" not in req.app


@pytest.mark.asyncio
@pytest.mark.parametrize("result, key, seconds", [
    ({"code": 500, "message": "当前访问已被创宇盾拦截"}, FIRST_SCOPE, 8),
    ({"code": 429, "retry_after": 90}, FIRST_SCOPE, 90),
])
async def test_upstream_cooldown_is_persisted_before_releasing_lease(adapter, result, key, seconds):
    req, events = request()
    async def operation():
        return result
    await adapter.execute_with_budget(req, "http://first.test:8080", "lane", operation)
    assert events == [("claim", FIRST_SCOPE), ("cooldown", key, seconds), ("release", FIRST_SCOPE)]


@pytest.mark.asyncio
async def test_proxy_disabled_while_waiting_cannot_start_operation(adapter):
    req, _ = request()
    async def run(ip, operation):
        req.app["icp_budget_pool"].disabled = True
        return await operation()
    req.app["icp_limiter"].run = run
    async def forbidden():
        pytest.fail("disabled route must not issue an ICP request")
    with pytest.raises(icp_budget.IcpBudgetError, match="未启用"):
        await adapter.execute_with_budget(req, "http://first.test:8080", "lane", forbidden)


@pytest.mark.asyncio
async def test_missing_database_never_uses_local_limits(adapter):
    with pytest.raises(icp_budget.IcpBudgetError, match="数据库未配置"):
        await adapter.configured_proxy(SimpleNamespace(app={}), "http://first.test:8080")


@pytest.mark.asyncio
async def test_proxy_429_cools_only_that_proxy_without_blocking_other_routes(adapter):
    req, events = request()
    async def limited():
        return {"code": 429, "retry_after": 90}
    await adapter.execute_with_budget(req, "http://first.test:8080", "lane", limited)
    async def healthy():
        return {"code": 200}
    result = await adapter.execute_with_budget(req, "http://second.test:8080", "lane", healthy)
    assert result == {"code": 200}
    assert ("cooldown", None, 90) not in events
    assert ("cooldown", FIRST_SCOPE, 90) in events
    assert req.app["icp_budget_pool"].global_delay == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", [None, "", "ip:203.0.113.10"])
async def test_direct_or_non_proxy_429_still_triggers_global_cooldown(adapter, scope):
    req, events = request()
    await adapter._apply_rate_limit_cooldown(req.app["icp_limiter"], scope, 45.0)
    assert ("cooldown", None, 45.0) in events
    assert req.app["icp_budget_pool"].global_delay == 45.0


@pytest.mark.asyncio
async def test_legacy_batch_creation_cannot_bypass_shared_limiter():
    path = Path(__file__).parents[2] / "ymicp/batch_routes_patched.py"
    tree = ast.parse(path.read_text())
    handler = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef)
                   and node.name == "create_task_catch")
    handler.decorator_list = []
    scope = {"wj": lambda value: value}
    exec(compile(ast.Module(body=[handler], type_ignores=[]), str(path), "exec"), scope)
    class Request:
        async def json(self):
            pytest.fail("legacy batch input must not schedule any work")
    result = await scope["create_task_catch"](Request())
    assert result["code"] == 403 and "共享限流" in result["message"]


@pytest.mark.asyncio
async def test_consecutive_waf_increases_cooldown_and_success_resets_it(adapter):
    req, events = request()
    async def blocked():
        return {'code': 500, 'message': '当前访问已被创宇盾拦截'}
    for _ in range(6):
        await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', blocked)
    assert [e[2] for e in events if e[0] == 'cooldown'] == [8, 16, 24, 32, 40, 48]
    async def recovered():
        return {'code': 200}
    await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', recovered)
    await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', blocked)
    assert events[-2] == ('cooldown', FIRST_SCOPE, 8)


@pytest.mark.asyncio
async def test_raised_429_is_persisted_before_releasing_the_entry(adapter):
    req, events = request()
    async def limited():
        raise icp_budget.IcpSharedRateLimited(70, upstream=True)
    with pytest.raises(icp_budget.IcpSharedRateLimited):
        await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', limited)
    assert events == [('claim', FIRST_SCOPE), ('cooldown', FIRST_SCOPE, 70), ('release', FIRST_SCOPE)]


@pytest.mark.asyncio
async def test_429_without_retry_after_uses_linear_steps_and_real_success_resets(adapter):
    req, events = request()
    pool = req.app['icp_budget_pool']
    async def limited():
        return {'code': 429}
    for expected in (8, 16, 24):
        pool.global_delay = 0
        pool.dead_hosts.clear()
        result = await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', limited)
        assert result['retry_after'] == expected
        assert events[-2] == ('cooldown', FIRST_SCOPE, expected)
    pool.global_delay = 0
    pool.dead_hosts.clear()
    async def success():
        return {'code': 200}
    await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', success)
    result = await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', limited)
    assert result['retry_after'] == 8


@pytest.mark.asyncio
async def test_429_notes_cooldown_without_disabling_or_quarantining_entries(adapter):
    req, events = request()
    pool = req.app['icp_budget_pool']
    async def limited():
        return {'code': 429, 'retry_after': 60}
    await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', limited)
    # The entry that received the 429 keeps enabled/status; only a note is written,
    # and independent proxy exits stay unaffected.
    assert pool.dead_hosts == set() and pool.notes == {'first.test'}
    async def healthy():
        return {'code': 200}
    res = await adapter.execute_with_budget(req, 'http://second.test:8080', 'lane', healthy)
    assert res == {'code': 200}
    assert pool.dead_hosts == set()
    assert ('cooldown', None, 60) not in events


@pytest.mark.asyncio
async def test_routing_accepts_transient_error_but_rejects_dead(adapter):
    req, _ = request()
    pool = req.app['icp_budget_pool']
    assert await adapter.configured_proxy(req, 'http://first.test:8080') == pool.ids['first.test']
    pool.dead_hosts.add('first.test')
    with pytest.raises(icp_budget.IcpBudgetError, match='隔离阈值'):
        await adapter.configured_proxy(req, 'http://first.test:8080')


@pytest.mark.asyncio
async def test_rate_limit_diagnostics_keep_original_reason_without_proxy_credentials(adapter, caplog):
    req, _ = request()
    async def limited():
        return {'code': 429, 'msg': '请求频繁 socks5://user:secret@first.test:8080',
                '_workbench_auth': {
                    'mode': 'captcha', 'age_seconds': 7, 'uses': 5,
                    'page_kind': 'warm', 'renewed': False,
                    'timings_ms': {'auth_ms': 0, 'query_ms': 1200, 'total_ms': 1200},
                }}
    with caplog.at_level(logging.INFO):
        result = await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', limited)
    assert '_workbench_auth' not in result
    assert result['diagnostics']['page_kind'] == 'warm'
    assert result['diagnostics']['auth_uses'] == 5
    assert result['diagnostics']['auth_age_seconds'] == 7
    detail = next(json.loads(record.message.split('=', 1)[1]) for record in caplog.records
                  if record.message.startswith('icp_rate_limit_detail='))
    assert detail['origin'] == 'business' and detail['upstream_code'] == 429
    assert '请求频繁' in detail['upstream_message']
    assert 'secret' not in caplog.text and 'user:' not in caplog.text
    page = next(json.loads(record.message.split('=', 1)[1]) for record in caplog.records
                if record.message.startswith('icp_page_result='))
    assert page['auth']['uses'] == 5 and page['auth']['age_seconds'] == 7
    assert page['page_kind'] == 'warm'


@pytest.mark.asyncio
async def test_ymicp_patched_routes_and_waf_html_detection(monkeypatch):
    import sys
    import types
    import importlib.util
    from pathlib import Path

    # Verify query_routes_patched tags upstream_429 vs local_shared_cooldown in rate_limit_origin
    fake_aiohttp = types.ModuleType("aiohttp")
    fake_aiohttp.web = types.SimpleNamespace(
        RouteTableDef=lambda: types.SimpleNamespace(view=lambda *_a, **_kw: (lambda fn: fn)),
        json_response=lambda payload, status=200: {"payload": payload, "status": status},
    )
    fake_icp_api = types.ModuleType("icpApi")
    fake_icp_api.wj = lambda data: data
    fake_icp_api.jsondump = lambda fn: fn
    monkeypatch.setitem(sys.modules, "aiohttp", fake_aiohttp)
    monkeypatch.setitem(sys.modules, "icpApi", fake_icp_api)
    monkeypatch.setitem(sys.modules, "icp_budget", icp_budget)

    adapter_path = Path(__file__).parents[2] / "ymicp/ymicp_icp_budget.py"
    a_spec = importlib.util.spec_from_file_location("ymicp_budget_adapter_test2", adapter_path)
    a_mod = importlib.util.module_from_spec(a_spec)
    a_spec.loader.exec_module(a_mod)
    monkeypatch.setitem(sys.modules, "ymicp_icp_budget", a_mod)

    routes_path = Path(__file__).parents[2] / "ymicp/query_routes_patched.py"
    source = routes_path.read_text(encoding="utf-8")
    assert '"rate_limit_origin": "upstream_429" if exc.upstream else "local_shared_cooldown"' in source
    assert 'float(os.getenv("YMICP_QUERY_HARD_TIMEOUT_SECONDS", "43"))' in source
    assert 'float(os.getenv("ICP_PAGE_TIMEOUT_SECONDS", "45"))' in source

    ymicp_path = Path(__file__).parents[2] / "ymicp/ymicp_patched.py"
    ymicp_src = ymicp_path.read_text(encoding="utf-8")
    assert "当前访问疑似黑客攻击" in ymicp_src
    assert ymicp_src.count("当前访问已被创宇盾拦截") >= 2


@pytest.mark.asyncio
async def test_global_cooldown_during_authentication_does_not_quarantine_that_entry(adapter):
    req, events = request()
    async def stopped_inside_page():
        raise icp_budget.IcpSharedRateLimited(60)
    with pytest.raises(icp_budget.IcpSharedRateLimited):
        await adapter.execute_with_budget(req, 'http://first.test:8080', 'lane', stopped_inside_page)
    assert not req.app['icp_budget_pool'].dead_hosts
    assert not req.app['icp_budget_pool'].notes
    assert events == [('claim', FIRST_SCOPE), ('release', FIRST_SCOPE)]


@pytest.mark.asyncio
async def test_configured_proxy_allows_active_and_degraded_managed_nodes(adapter):
    seen_queries = []
    node_id = uuid4()
    statuses = {"http://degraded.test:8080": "degraded", "http://error.test:8080": "error"}

    class Pool:
        async def fetchrow(self, query, *args):
            seen_queries.append(query)
            st = statuses.get(args[5])
            if st in {"active", "degraded"}:
                return {"id": node_id}
            return None

    req = SimpleNamespace(app={"icp_budget_pool": Pool()})
    assert await adapter.configured_proxy(req, "http://degraded.test:8080") == node_id
    assert "status IN ('active', 'degraded')" in seen_queries[0]
    with pytest.raises(icp_budget.IcpBudgetError):
        await adapter.configured_proxy(req, "http://error.test:8080")
