import asyncio
from datetime import UTC, datetime
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app import main, miit, subdomains
from app.proxy_pool import (
    ProxyPoolError, ProxyPoolTransport, managed_proxy_urls, manual_proxy_url,
    manual_proxy_urls, parse_proxy_url, redact_proxy_error, redact_proxy_url,
    require_proxy_urls,
)
from app.providers.registry import build_providers
from proxy_helpers import proxy_config


@pytest.mark.parametrize('value,scheme', [
    ('host.test:8080', 'http'), ('https://host.test:443', 'https'),
    ('socks://user:p%40ss@host.test:1080', 'socks5'),
    ('socks5://host.test:1080', 'socks5'), ('socks5h://host.test:1080', 'socks5h'),
    ('http://[2606:4700:4700::1111]:8080', 'http'),
])
def test_proxy_protocols_and_credentials_roundtrip(value, scheme):
    row = parse_proxy_url(value)
    assert row['scheme'] == scheme
    assert parse_proxy_url(manual_proxy_url(row)) == row
    if '%40' in value:
        assert row['password'] == 'p@ss'


@pytest.mark.parametrize('value', [
    '', 'ftp://host.test:21', 'socks3://host.test:1080', 'http://host.test',
    'http://host.test:0', 'http://host.test:65536', 'http://host.test:bad',
    'http://host.test:8080/path', 'http://host.test:8080?x=1', 'http://[bad:8080',
])
def test_invalid_proxy_urls_fail_without_exposing_credentials(value):
    with pytest.raises(ValueError):
        parse_proxy_url(value)


@pytest.mark.parametrize('value', [
    'http://127.0.0.1:8080', 'http://127.10.20.30:8080', 'http://[::1]:8080',
    'socks5://localhost:1080', 'socks5://api.localhost:1080',
    'http://169.254.169.254:80', 'http://[fe80::1]:8080',
    'http://10.0.0.5:8080', 'http://192.168.1.5:8080',
    'http://metadata.google.internal:80', 'http://instance-data.ec2.internal:80',
])
def test_manual_proxy_rejects_loopback_link_local_private_and_metadata(value):
    # The API dials this stored address later; these targets are SSRF primitives.
    with pytest.raises(ValueError, match='内网|环回|元数据'):
        parse_proxy_url(value)


def test_private_endpoints_require_explicit_operator_opt_in(monkeypatch):
    from app.proxy_pool import app_settings
    monkeypatch.setattr(app_settings, 'proxy_allow_private_endpoints', True)
    assert parse_proxy_url('http://127.0.0.1:8080')['host'] == '127.0.0.1'
    assert parse_proxy_url('socks5://localhost:1080')['scheme'] == 'socks5'


def test_pool_only_drops_dead_nodes():
    config = proxy_config(1)
    assert require_proxy_urls(config) == ['http://proxy0.test:8080']
    config['manual_proxies'][0]['enabled'] = False
    assert manual_proxy_urls(config) == []
    with pytest.raises(ProxyPoolError, match='所有代理已手动停用'):
        require_proxy_urls(config)
    # A transient failure stays routable: only the user's enabled flag gates it.
    config['manual_proxies'][0].update(enabled=True, status='error')
    assert require_proxy_urls(config) == ['http://proxy0.test:8080']
    assert len(build_providers(['tianyancha'], config)) == 1
    config['manual_proxies'][0].update(status='dead', cooldown_seconds=42.4)
    assert manual_proxy_urls(config) == []
    with pytest.raises(ProxyPoolError, match='所有代理连续失败已隔离') as error:
        require_proxy_urls(config)
    assert '42 秒后可重试' in str(error.value)


def test_one_shared_429_never_empties_the_pool():
    """Regression for the P0: one throttle used to disable every entry."""
    config = proxy_config(6)
    for row in config['manual_proxies']:
        # State the buggy YMICP 429 handler produced: status=error and a
        # failure count, plus a shared cooldown.
        row.update(status='error', failure_count=1, cooldown_seconds=8)
    assert len(require_proxy_urls(config)) == 6
    # Only reaching the consecutive-failure threshold removes an entry.
    for row in config['manual_proxies']:
        row.update(status='dead', failure_count=5)
    assert manual_proxy_urls(config) == []


def test_error_entries_route_after_healthy_ones():
    config = proxy_config(3)
    config['manual_proxies'][0]['status'] = 'error'
    config['manual_proxies'][1]['status'] = 'ok'
    config['manual_proxies'][2]['status'] = 'configured'
    assert manual_proxy_urls(config) == [
        'http://proxy1.test:8080',
        'http://proxy2.test:8080',
        'http://proxy0.test:8080',
    ]


def test_pool_notice_distinguishes_disabled_dead_and_cooling():
    from app.proxy_pool import proxy_pool_notice

    assert proxy_pool_notice({'manual_proxies': []}) == ''
    disabled = proxy_config(2)
    for row in disabled['manual_proxies']:
        row['enabled'] = False
    assert '手动停用' in proxy_pool_notice(disabled)

    dead = proxy_config(2)
    for row in dead['manual_proxies']:
        row.update(status='dead', cooldown_seconds=17.2)
    assert '最近一次 17 秒后可重试' in proxy_pool_notice(dead)

    cooling = proxy_config(2)
    for row in cooling['manual_proxies']:
        row.update(status='ok', cooldown_seconds=7.4)
    assert proxy_pool_notice(cooling) == '所有代理正在冷却，7 秒后恢复'
    # Cooling is a notice, not a routing filter: queries wait instead of failing.
    assert len(require_proxy_urls(cooling)) == 2

    healthy = proxy_config(1)
    assert proxy_pool_notice(healthy) == ''


@pytest.mark.asyncio
async def test_business_provider_pins_one_client_per_exit():
    config = proxy_config(2)
    config['manual_proxies'][1]['scheme'] = 'socks5'
    providers = build_providers(['tianyancha'], config)
    try:
        assert len(providers) == 1
        provider = providers[0]
        assert provider._proxy_routes == ['http://proxy0.test:8080', 'socks5://proxy1.test:1080'
                                          .replace(':1080', ':8080')]
        clients = [provider._client_for(route) for route in provider._proxy_routes]
        # One client per exit: no shared round-robin transport can send a
        # request through an exit that was not charged for it.
        assert len({id(client) for client in clients}) == 2
        assert not any(isinstance(client._transport, ProxyPoolTransport) for client in clients)
        assert provider.client is clients[0]
    finally:
        await asyncio.gather(*(p.close() for p in providers))


def test_registry_builds_only_tianyancha():
    from app.providers.names import normalize_providers, provider_label
    from app.providers.tianyancha import AnonymousTianyancha

    assert normalize_providers(['tianyancha', 'legacy-source']) == ['tianyancha']
    assert provider_label('tianyancha') == '天眼查'
    config = {**proxy_config(1), 'sessions': {'legacy-source': {'cookie': 'x=1', 'expires_at': None}}}
    providers = build_providers(['tianyancha', 'legacy-source'], config)
    try:
        assert len(providers) == 1
        assert isinstance(providers[0], AnonymousTianyancha)
    finally:
        asyncio.run(providers[0].close())


@pytest.mark.asyncio
async def test_pool_reuses_each_transport_and_cools_only_connection_failures(monkeypatch):
    attempts = []
    closed = []

    class Transport(httpx.AsyncBaseTransport):
        def __init__(self, *, proxy, **kwargs):
            self.proxy = proxy

        async def handle_async_request(self, request):
            attempts.append(self.proxy)
            if self.proxy == 'http://broken.test:8080':
                raise httpx.ConnectError('down', request=request)
            return httpx.Response(429, headers={'retry-after': '60'})

        async def aclose(self):
            closed.append(self.proxy)

    monkeypatch.setattr(httpx, 'AsyncHTTPTransport', Transport)
    pool = ProxyPoolTransport(['http://broken.test:8080', 'socks5://good.test:1080'])
    async with httpx.AsyncClient(transport=pool) as client:
        assert (await client.get('https://source.test/')).status_code == 429
        assert attempts == ['http://broken.test:8080', 'socks5://good.test:1080']
        assert (await client.get('https://source.test/')).status_code == 429
        assert attempts[-1] == 'socks5://good.test:1080'
        assert attempts.count('http://broken.test:8080') == 1
    assert len(closed) == 2


@pytest.mark.asyncio
async def test_pool_all_down_never_uses_a_direct_transport(monkeypatch):
    attempts = []

    class Transport(httpx.AsyncBaseTransport):
        def __init__(self, *, proxy, **kwargs):
            assert proxy
        async def handle_async_request(self, request):
            attempts.append(request.url.host)
            raise httpx.ConnectTimeout('down', request=request)
        async def aclose(self):
            pass

    monkeypatch.setattr(httpx, 'AsyncHTTPTransport', Transport)
    async with httpx.AsyncClient(transport=ProxyPoolTransport(['http://proxy.test:80'])) as client:
        for _ in range(2):
            with pytest.raises(httpx.ProxyError):
                await client.get('https://source.test/')
    assert attempts == ['source.test']


@pytest.mark.asyncio
async def test_query_endpoints_block_before_creating_tasks_without_ready_proxies(monkeypatch):
    class Repo:
        async def get_runtime_config(self):
            return {'manual_proxies': []}
        async def create_run(self, *args):
            pytest.fail('must not create a task without proxies')
        async def create_subdomain_run(self, *args, **kwargs):
            pytest.fail('must not create a task without proxies')

    monkeypatch.setattr(main, 'repo', Repo())
    for call in [
        main.create_run(main.CollectionRequest(keyword='测试企业')),
        main.create_subdomain_run(main.SubdomainRunRequest(domains=['example.com'])),
    ]:
        with pytest.raises(HTTPException, match='没有可用代理') as error:
            await call
        assert error.value.status_code == 400


def test_password_is_never_returned_in_settings_or_errors():
    row = proxy_config(1)['manual_proxies'][0]
    now = datetime.now(UTC)
    row.update(id=uuid4(), password='super-secret', created_at=now, updated_at=now)
    view = main.settings_view({'manual_proxies': [row]})
    assert view.manual_proxies[0].has_password
    assert 'super-secret' not in view.model_dump_json()
    assert 'super-secret' not in redact_proxy_error(ValueError('socks5://user:super-secret@proxy.test:1080 failed'))
    assert 'super-secret' not in redact_proxy_error(ValueError('https://echo.test/ip?api_key=super-secret failed'))


@pytest.mark.asyncio
async def test_icp_credentials_travel_in_headers_without_entering_access_log_url():
    calls = []

    class Client:
        async def get(self, *args, **kwargs):
            calls.append(kwargs)
            return httpx.Response(200, json={'code': 200, 'params': {'list': [], 'total': 0}})

    await miit._fetch_page(Client(), '企业', 1, route_proxy='socks5://user:secret@proxy.test:1080')
    assert 'proxy' not in calls[0]['params']
    assert calls[0]['headers']['X-Workbench-Proxy-Url'] == 'socks5://user:secret@proxy.test:1080'
    assert calls[0]['headers']['X-Workbench-Proxy-Token']


@pytest.mark.asyncio
async def test_icp_reuses_authentication_and_limits_fixed_node_to_one_inflight_page(monkeypatch):
    active = 0
    maximum = 0
    sessions = []

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(1)

    async def fetch(client, name, page, **kwargs):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        sessions.append(kwargs['session_key'])
        assert kwargs['route_proxy'] == 'http://proxy0.test:8080'
        await asyncio.sleep(0)
        active -= 1
        return {'rows': [], 'pages': 1, 'total': 0}

    monkeypatch.setattr(miit, '_fetch_page', fetch)
    monkeypatch.setattr(miit.settings, "icp_batch_pause_seconds", 0)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    assert await miit.collect_icp(Repo(), uuid4(), ['A', 'B', 'C']) == []
    assert maximum == 1
    assert len(sessions) == 3 and len(set(sessions)) == 1


@pytest.mark.asyncio
async def test_subdomain_sources_and_http_probes_both_use_pool(monkeypatch):
    original_client = httpx.AsyncClient
    transports = []
    def client(**kwargs):
        transports.append(kwargs.get('transport'))
        return original_client(**kwargs)

    class Repo:
        async def get_runtime_config(self):
            return proxy_config(1)
        async def update_subdomain_progress(self, *args, **kwargs):
            pass

    monkeypatch.setattr(subdomains.httpx, 'AsyncClient', client)
    assert await subdomains.collect_subdomains(Repo(), uuid4(), [], {}, lease_id=uuid4()) == []
    assert len(transports) >= 1
    assert all(isinstance(transport, ProxyPoolTransport) for transport in transports)


def test_managed_pool_nodes_join_active_routes_only():
    config = {
        "manual_proxies": [],
        "proxy_pool_nodes": [
            {"id": "a", "url": "socks5://1.1.1.1:1080", "status": "active"},
            {"id": "b", "url": "http://2.2.2.2:8080", "status": "dead"},
            {"id": "c", "url": "http://3.3.3.3:8080", "status": "probing"},
            {"id": "d", "url": "socks5://1.1.1.1:1080", "status": "active"},
        ],
    }
    assert managed_proxy_urls(config) == ["socks5://1.1.1.1:1080"]
    assert require_proxy_urls(config) == ["socks5://1.1.1.1:1080"]
    config["manual_proxies"] = proxy_config(1)["manual_proxies"]
    assert require_proxy_urls(config) == [
        "http://proxy0.test:8080", "socks5://1.1.1.1:1080",
    ]


def test_proxy_url_redaction_keeps_host_but_hides_credentials():
    assert redact_proxy_url("socks5://user:p%40ss@[::1]:1080") == "socks5://****@[::1]:1080"
    assert redact_proxy_url("http://host.test:8080") == "http://host.test:8080"
    assert redact_proxy_url("") == ""


def test_all_proxy_pool_routes_are_registered():
    paths = {route.path for route in main.app.routes}
    expected = {
        "/api/v1/proxy-pool",
        "/api/v1/proxy-pool/manual",
        "/api/v1/proxy-pool/{node_id}",
        "/api/v1/proxy-pool/{node_id}/probe",
        "/api/v1/proxy-pool/probe",
        "/api/v1/proxy-pool/queries",
        "/api/v1/proxy-pool/queries/{query_id}",
        "/api/v1/proxy-pool/queries/{query_id}/run",
        "/api/v1/proxy-pool/hunter/balance",
        "/api/v1/proxy-pool/settings",
        "/api/v1/proxy-pool/batch-delete",
        "/api/v1/proxy-pool/cleanup",
    }
    assert expected <= paths


@pytest.mark.asyncio
async def test_runtime_config_exposes_only_active_managed_nodes():
    from app.repository import Repository

    class RuntimePool:
        async def fetch(self, query, *args):
            if "manual_proxy_nodes" in query:
                return [{"scheme": "http", "host": "manual.test", "port": 8080,
                         "username": "", "password": "", "enabled": True, "status": "ok"}]
            if "proxy_pool_nodes" in query:
                assert "status IN ('active', 'degraded')" in query
                return [
                    {"id": uuid4(), "url": "socks5://managed.test:1080", "status": "active",
                     "capabilities": {"global_ok": True, "icp_ok": True, "tyc_ok": False}},
                    {"id": uuid4(), "url": "socks5://degraded.test:1080", "status": "degraded",
                     "capabilities": {"global_ok": False, "icp_ok": True, "tyc_ok": False}},
                    {"id": uuid4(), "url": "socks5://error.test:1080", "status": "error",
                     "capabilities": {"global_ok": True, "icp_ok": True, "tyc_ok": False}},
                    {"id": uuid4(), "url": "socks5://nocap.test:1080", "status": "active",
                     "capabilities": {"global_ok": False, "icp_ok": False, "tyc_ok": False}},
                ]
            return []

        async def fetchrow(self, query, *args):
            return {"fofa_email": "", "fofa_key": "", "hunter_key": "abc", "updated_at": None}

    repo = Repository(RuntimePool(), None)
    config = await repo.get_runtime_config()
    assert config["proxy_pool_nodes"][0]["url"] == "socks5://managed.test:1080"
    assert require_proxy_urls(config) == [
        "http://manual.test:8080", "socks5://managed.test:1080", "socks5://degraded.test:1080",
    ]


def test_proxy_pool_views_redact_credentials_and_compute_running():
    marker = uuid4()
    view = main._proxy_pool_node_view({
        "id": marker, "url": "socks5://user:secret@host.test:1080", "scheme": "socks5",
        "source": "manual", "hunter_query": "", "status": "active", "latency_ms": 88,
        "success_count": 2, "fail_count": 0, "last_probe_at": None, "last_ok_at": None,
        "last_error": "", "created_at": datetime.now(UTC), "disabled_at": None,
    })
    assert view.url == "socks5://****@host.test:1080"
    assert view.has_credentials is True
    query = main._hunter_query_view({
        "id": marker, "syntax": 'ip.country="CN"', "label": "x", "page_size": 10,
        "pages": 1, "enabled": True, "running_at": datetime.now(UTC),
        "last_run_at": None, "last_hit_count": 0, "last_total": 0, "last_error": "",
        "created_at": datetime.now(UTC), "updated_at": datetime.now(UTC),
    })
    assert query.running is True
