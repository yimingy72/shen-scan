import asyncio
import importlib.util
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import icp_budget


@pytest.mark.asyncio
@pytest.mark.parametrize('message,expected', [
    ('连接超时', 1), ('打码失败：连接超时', 1), ('验证码不匹配', 3), ('查询失败', 1),
])
async def test_only_captcha_errors_are_retried_inside_same_proxy(monkeypatch, message, expected):
    calls = []
    async def operation(*args, **kwargs):
        calls.append(1)
        return {'code': 500, 'message': message}
    async def execute(request, proxy, session_key, fn):
        return await fn()
    async def noop(*args):
        pass
    monkeypatch.setitem(sys.modules, 'icp_budget', icp_budget)
    monkeypatch.setitem(sys.modules, 'ymicp_icp_budget', SimpleNamespace(
        execute_with_budget=execute, close_budget=noop, start_budget=noop))
    monkeypatch.setitem(sys.modules, 'load_config', SimpleNamespace(config=SimpleNamespace(
        captcha=SimpleNamespace(retry_times=3),
        risk_avoidance=SimpleNamespace(allow_type=['web'], prohibit_suffix=[]))))
    monkeypatch.setitem(sys.modules, 'middlewares', SimpleNamespace(jsondump=lambda fn: fn, wj=lambda value: value))
    monkeypatch.setitem(sys.modules, 'mlog', SimpleNamespace(logger=logging.getLogger('retry-test')))
    path = Path(__file__).parents[2] / 'ymicp/query_routes_patched.py'
    spec = importlib.util.spec_from_file_location('ymicp_retries_test', path)
    routes = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(routes)
    monkeypatch.setattr(routes.asyncio, 'sleep', noop)
    request = SimpleNamespace(
        match_info={'path': 'web'}, method='GET', query={'search': '授权测试企业'},
        headers={'X-Workbench-Proxy-Url': 'http://proxy.test:80',
                 'X-Workbench-Proxy-Token': routes.PROXY_CONTROL_TOKEN},
        app={'appth': {'web': operation}, 'bappth': {}},
    )
    result = await routes.geturl(request)
    assert result['code'] == 500
    assert len(calls) == expected


@pytest.mark.asyncio
async def test_cold_auth_starts_are_staggered_without_holding_lock_during_wait():
    import ast
    from types import SimpleNamespace
    path = Path(__file__).parents[2] / 'ymicp/ymicp_patched.py'
    tree = ast.parse(path.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'beian')
    method = next(n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == '_pace_auth_start')
    waits = []
    async def sleep(delay):
        waits.append(delay)
    scope = {'asyncio':SimpleNamespace(sleep=sleep), 'time':SimpleNamespace(monotonic=lambda:100.0)}
    exec(compile(ast.Module(body=[method],type_ignores=[]),str(path),'exec'),scope)
    obj = SimpleNamespace(_auth_start_lock=asyncio.Lock(),_next_auth_start=0.0)
    await asyncio.gather(*(scope['_pace_auth_start'](obj) for _ in range(4)))
    assert waits == [0.25,0.5,0.75]


def _load_ymicp_helpers():
    import ast
    path = Path(__file__).parents[2] / 'ymicp/ymicp_patched.py'
    tree = ast.parse(path.read_text())
    wanted = {
        '_auth_reusable', '_auth_should_renew', '_auth_diagnostics', '_auth_renew_reason',
        'AUTH_CAPTCHA_TTL_SECONDS', 'AUTH_MAX_USES', 'AUTH_SEND_RESERVE_SECONDS',
        'AUTH_RENEW_LEAD_SECONDS', 'AUTH_RENEW_USE_THRESHOLD',
    }
    body = []
    namespace = {'time': __import__('time')}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if any(name in wanted for name in names):
                body.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in wanted:
            body.append(node)
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


def test_auth_renews_before_expiry_and_use_limit():
    helpers = _load_ymicp_helpers()
    now = 100.0
    fresh = {
        'mode': 'captcha', 'expires_at': now + 20, 'uses': 0, 'created_at': now,
    }
    assert helpers['_auth_reusable'](fresh, now, mode='captcha')
    assert not helpers['_auth_should_renew'](fresh, now, mode='captcha')
    near_expiry = {**fresh, 'expires_at': now + helpers['AUTH_RENEW_LEAD_SECONDS']}
    assert helpers['_auth_reusable'](near_expiry, now, mode='captcha')
    assert helpers['_auth_should_renew'](near_expiry, now, mode='captcha')
    near_use_limit = {**fresh, 'uses': helpers['AUTH_RENEW_USE_THRESHOLD']}
    assert helpers['_auth_should_renew'](near_use_limit, now, mode='captcha')
    exhausted = {**fresh, 'uses': helpers['AUTH_MAX_USES']}
    assert not helpers['_auth_reusable'](exhausted, now, mode='captcha')
    assert helpers['_auth_should_renew'](exhausted, now, mode='captcha')


def test_auth_reasons_distinguish_initial_ttl_uses_and_route_change():
    helpers = _load_ymicp_helpers()
    reason = helpers['_auth_renew_reason']
    fresh = dict(mode='captcha', expires_at=120, uses=0)
    assert reason(None, 100, mode='captcha') == 'initial'
    assert reason(fresh, 113, mode='captcha') == 'ttl'
    assert reason({**fresh, 'uses': 4}, 100, mode='captcha') == 'uses'
    assert reason(fresh, 100, mode='token') == 'route_change'
    assert reason(fresh, 100, mode='captcha') is None


@pytest.mark.asyncio
@pytest.mark.parametrize('captcha,expiry,by_use_limit', [(True, 120.0, False), (False, 130.0, False), (True, 120.0, True)])
async def test_reused_connection_refreshes_expired_authentication(captcha, expiry, by_use_limit):
    import ast
    import json
    from contextlib import asynccontextmanager

    path = Path(__file__).parents[2] / 'ymicp/ymicp_patched.py'
    tree = ast.parse(path.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'beian')
    methods = {
        n.name: n for n in cls.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name in {
            'getbeian', '_solve_captcha_auth', '_solve_token_auth',
        }
    }
    helpers = _load_ymicp_helpers()
    now = [100.0]
    scope = {
        'asyncio': asyncio,
        'ujson': json,
        'time': SimpleNamespace(time=lambda: now[0], monotonic=lambda: now[0]),
        '_proxy_with_lane': lambda proxy, key: proxy,
        'config': SimpleNamespace(captcha=SimpleNamespace(enable=captcha)),
        **{key: helpers[key] for key in (
            '_auth_should_renew', '_auth_diagnostics', '_auth_reusable', '_auth_renew_reason',
            'AUTH_CAPTCHA_TTL_SECONDS', 'AUTH_MAX_USES', 'AUTH_SEND_RESERVE_SECONDS',
            'AUTH_RENEW_LEAD_SECONDS', 'AUTH_RENEW_USE_THRESHOLD',
        )},
    }
    exec(compile(ast.Module(body=list(methods.values()), type_ignores=[]), str(path), 'exec'), scope)
    requests, auth_calls, paced = [], [], []

    async def response_text():
        return json.dumps({'code': 200, 'success': True, 'params': {'list': [], 'total': 0}})

    class Session:
        @asynccontextmanager
        async def post(self, url, **kwargs):
            requests.append(kwargs['headers'].copy())
            yield SimpleNamespace(text=response_text)

    session = Session()
    state = {'session': session, 'lock': asyncio.Lock(), 'auth': None}
    obj = SimpleNamespace(typj={0: '{}'}, sign='static-sign', queryByCondition='https://query.test/',
                          check_img_cache={}, _token_cache={})

    async def get_state(*args):
        return state

    async def pace():
        paced.append(now[0])

    async def issue_auth(*args):
        if by_use_limit and auth_calls:
            assert 'lane' not in obj.check_img_cache
        auth_calls.append(now[0])
        token = f'token-{len(auth_calls)}'
        obj.check_img_cache['lane'] = {'time': now[0]}
        obj._token_cache['lane'] = (token, (now[0] + 30) * 1000)
        return (True, 'uuid', token, 'captcha-sign', {}) if captcha else (True, token, {})

    obj._get_page_session, obj._pace_auth_start = get_state, pace
    obj.check_img, obj.get_token = issue_auth, issue_auth
    obj._solve_captcha_auth = scope['_solve_captcha_auth'].__get__(obj)
    obj._solve_token_auth = scope['_solve_token_auth'].__get__(obj)
    query = scope['getbeian']
    # Proactive renew: lead=8s and use threshold=4 keep the next page warm.
    if by_use_limit:
        instants = [100.0] * 5
    else:
        instants = (100.0, expiry - helpers['AUTH_RENEW_LEAD_SECONDS'] - 0.01, expiry - helpers['AUTH_RENEW_LEAD_SECONDS'])
    for instant in instants:
        now[0] = instant
        success, result = await query(obj, '授权测试企业', 0, 1, 10, 'http://proxy.test:80', 'lane')
        assert success and result['code'] == 200
        assert result['_workbench_auth']['page_kind'] in {'cold', 'warm'}
    if by_use_limit:
        # Four warm uses, then renew on the query that would have been the 5th.
        assert [request['token'] for request in requests] == ['token-1'] * 4 + ['token-2']
        assert auth_calls == paced == [100.0, 100.0]
    else:
        assert [request['token'] for request in requests] == ['token-1', 'token-1', 'token-2']
        assert auth_calls == paced == [100.0, expiry - helpers['AUTH_RENEW_LEAD_SECONDS']]
    assert state['session'] is session


@pytest.mark.asyncio
async def test_warmup_reuses_warm_auth_and_solves_when_cold(monkeypatch):
    import ast
    import json
    from contextlib import asynccontextmanager

    path = Path(__file__).parents[2] / 'ymicp/ymicp_patched.py'
    tree = ast.parse(path.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'beian')
    methods = {
        n.name: n for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in {
            'warmup_session', '_solve_captcha_auth', '_peek_warm_auth',
        }
    }
    helpers = _load_ymicp_helpers()
    now = [100.0]
    scope = {
        'asyncio': asyncio,
        'ujson': json,
        'time': SimpleNamespace(time=lambda: now[0], monotonic=lambda: now[0]),
        '_proxy_with_lane': lambda proxy, key: proxy,
        'config': SimpleNamespace(captcha=SimpleNamespace(enable=True)),
        'logger': logging.getLogger('warmup-test'),
        **{key: helpers[key] for key in (
            '_auth_should_renew', '_auth_diagnostics', '_auth_reusable', '_auth_renew_reason',
            'AUTH_CAPTCHA_TTL_SECONDS', 'AUTH_MAX_USES', 'AUTH_SEND_RESERVE_SECONDS',
            'AUTH_RENEW_LEAD_SECONDS', 'AUTH_RENEW_USE_THRESHOLD',
        )},
    }
    exec(compile(ast.Module(body=list(methods.values()), type_ignores=[]), str(path), 'exec'), scope)

    class Session:
        @asynccontextmanager
        async def post(self, *args, **kwargs):
            yield SimpleNamespace(text=lambda: '{}')

    session = Session()
    state = {
        'session': session,
        'lock': asyncio.Lock(),
        'auth': None,
        'proxy': 'http://proxy.test:80',
        'last_used': now[0],
    }
    obj = SimpleNamespace(
        _page_sessions={'lane': state},
        check_img_cache={},
        _token_cache={},
        sign='static-sign',
    )
    paced = []

    async def get_state(session_key, proxy):
        return state

    async def close_session(*args, **kwargs):
        return None

    async def pace():
        paced.append(now[0])

    async def issue_auth(*args):
        obj.check_img_cache['lane'] = {'time': now[0]}
        return True, 'uuid', 'token-1', 'sign', {'User-Agent': 'test'}

    obj._get_page_session = get_state
    obj._close_page_session = close_session
    obj._pace_auth_start = pace
    obj.check_img = issue_auth
    obj._solve_captcha_auth = scope['_solve_captcha_auth'].__get__(obj)
    obj._peek_warm_auth = scope['_peek_warm_auth'].__get__(obj)
    warmup = scope['warmup_session']

    cold = await warmup(obj, 'http://proxy.test:80', 'lane')
    assert cold['code'] == 200 and cold['reused'] is False and cold['warmed'] is True
    assert cold['_workbench_auth']['page_kind'] == 'cold'
    assert state['auth']['token'] == 'token-1'
    assert paced == [100.0]

    warm = await warmup(obj, 'http://proxy.test:80', 'lane')
    assert warm['code'] == 200 and warm['reused'] is True
    assert warm['_workbench_auth']['page_kind'] == 'warm'
    assert paced == [100.0]


@pytest.mark.asyncio
async def test_warmup_route_uses_shared_budget(monkeypatch):
    calls = []

    async def warmup_session(*, proxy, session_key):
        calls.append(('warmup', proxy, session_key))
        return {
            'code': 200, 'warmed': True, 'reused': False, 'session_key': session_key,
            'expires_at': 1, 'remaining_seconds': 19, 'uses': 0, 'auth_mode': 'captcha',
            'elapsed_seconds': 0.2,
            '_workbench_auth': {'mode': 'captcha', 'page_kind': 'cold', 'uses': 0},
        }

    async def execute(request, proxy, session_key, fn):
        calls.append(('budget', proxy, session_key))
        return await fn()

    async def noop(*args):
        pass

    monkeypatch.setitem(sys.modules, 'icp_budget', icp_budget)
    monkeypatch.setitem(sys.modules, 'ymicp_icp_budget', SimpleNamespace(
        execute_with_budget=execute, close_budget=noop, start_budget=noop))
    monkeypatch.setitem(sys.modules, 'load_config', SimpleNamespace(config=SimpleNamespace(
        captcha=SimpleNamespace(retry_times=3),
        risk_avoidance=SimpleNamespace(allow_type=['web'], prohibit_suffix=[]))))
    monkeypatch.setitem(sys.modules, 'middlewares', SimpleNamespace(jsondump=lambda fn: fn, wj=lambda value: value))
    monkeypatch.setitem(sys.modules, 'mlog', SimpleNamespace(logger=logging.getLogger('warmup-route')))

    path = Path(__file__).parents[2] / 'ymicp/query_routes_patched.py'
    spec = importlib.util.spec_from_file_location('ymicp_warmup_route_test', path)
    routes = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(routes)

    async def read_json():
        return {'proxy_url': 'http://proxy.test:80', 'session_key': 'pool_abc_0'}

    fake_client = SimpleNamespace(warmup_session=warmup_session)
    request = SimpleNamespace(
        method='POST',
        headers={
            'X-Workbench-Proxy-Url': 'http://proxy.test:80',
            'X-Workbench-Proxy-Token': routes.PROXY_CONTROL_TOKEN,
        },
        json=read_json,
        app={'appth': {'web': SimpleNamespace(__self__=fake_client)}, 'bappth': {}},
    )
    result = await routes.warmup_proxy(request)
    assert result['code'] == 200 and result['warmed'] is True
    assert calls == [
        ('budget', 'http://proxy.test:80', 'pool_abc_0'),
        ('warmup', 'http://proxy.test:80', 'pool_abc_0'),
    ]


@pytest.mark.asyncio
async def test_clearance_reuses_only_same_session_route_and_respects_expiry():
    import ast
    from weakref import WeakKeyDictionary
    path = Path(__file__).parents[2] / 'ymicp/ymicp_jsl.py'
    method = next(n for n in ast.parse(path.read_text()).body
                  if isinstance(n, ast.AsyncFunctionDef) and n.name == 'solve_clearance')
    now, calls = [100.0], []
    async def solve(session, proxy):
        calls.append((session, proxy))
        return f'clearance-{len(calls)}'
    scope = {'time': SimpleNamespace(time=lambda: now[0]), 'aiohttp': SimpleNamespace(ClientSession=object),
             '_session_cache': WeakKeyDictionary(), 'CACHE_TTL_SECONDS': 600, '_solve_clearance': solve}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(path), 'exec'), scope)
    class Session:
        pass
    first, second = Session(), Session()
    query = scope['solve_clearance']
    assert await query('http://first.test', cache_key='same', session=first) == 'clearance-1'
    assert await query('http://first.test', cache_key='same', session=first) == 'clearance-1'
    assert await query('http://first.test', cache_key='same', session=second) == 'clearance-2'
    assert await query('http://second.test', cache_key='same', session=first) == 'clearance-3'
    now[0] += 600
    assert await query('http://second.test', cache_key='same', session=first) == 'clearance-4'
