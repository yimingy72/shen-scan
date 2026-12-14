"""Exercise real proxy handshakes on loopback, with no external network I/O."""
import ast
import logging
import asyncio
import base64
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
from aiohttp_socks import ProxyConnector
import httpx
import pytest

from app.proxy_pool import ProxyPoolTransport
from app.icp_budget import IcpSharedRateLimited, retry_after_seconds


@asynccontextmanager
async def proxy_server(protocol):
    seen = {'connections': 0, 'hosts': [], 'auth': [], 'requests': []}
    writers = set()

    async def serve(reader, writer):
        writers.add(writer)
        seen['connections'] += 1
        try:
            if protocol.startswith('socks5'):
                version, size = await reader.readexactly(2)
                assert version == 5
                assert 2 in await reader.readexactly(size)
                writer.write(b'\x05\x02')
                await writer.drain()
                version, size = await reader.readexactly(2)
                user = (await reader.readexactly(size)).decode()
                size = (await reader.readexactly(1))[0]
                password = (await reader.readexactly(size)).decode()
                seen['auth'].append((user, password))
                writer.write(b'\x01\x00')
                await writer.drain()
                version, command, _, kind = await reader.readexactly(4)
                assert (version, command, kind) == (5, 1, 3)
                size = (await reader.readexactly(1))[0]
                seen['hosts'].append((await reader.readexactly(size)).decode())
                await reader.readexactly(2)
                writer.write(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
                await writer.drain()
            while True:
                head = (await reader.readuntil(b'\r\n\r\n')).decode()
                seen['requests'].append(head.split('\r\n')[0])
                if protocol == 'http':
                    auth = next(line.split(': ', 1)[1] for line in head.split('\r\n') if line.lower().startswith('proxy-authorization:'))
                    seen['auth'].append(auth)
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK')
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()
            writers.discard(writer)

    server = await asyncio.start_server(serve, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield f'{protocol}://user:p%40ss@127.0.0.1:{port}', seen
    finally:
        server.close()
        await server.wait_closed()
        remaining = list(writers)
        for writer in remaining:
            writer.close()
        await asyncio.gather(*(writer.wait_closed() for writer in remaining))


@pytest.mark.asyncio
@pytest.mark.parametrize('protocol', ['http', 'socks5', 'socks5h'])
async def test_httpx_authenticates_and_reuses_proxy_connection(protocol):
    async with proxy_server(protocol) as (url, seen):
        async with httpx.AsyncClient(transport=ProxyPoolTransport([url]), timeout=2) as client:
            for _ in range(2):
                response = await client.get('http://query.test/records')
                assert response.text == 'OK'
        assert seen['connections'] == 1
        assert len(seen['requests']) == 2
        if protocol.startswith('socks5'):
            assert seen['hosts'] == ['query.test']
            assert seen['auth'] == [('user', 'p@ss')]
        else:
            expected = 'Basic ' + base64.b64encode(b'user:p@ss').decode()
            assert seen['auth'] == [expected, expected]


def patched_ymicp_session():
    # Load just the adapter method; upstream captcha/image modules are irrelevant here.
    path = Path(__file__).resolve().parents[2] / 'ymicp' / 'ymicp_patched.py'
    tree = ast.parse(path.read_text())
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'beian')
    method = next(node for node in cls.body if isinstance(node, ast.AsyncFunctionDef) and node.name == 'get_session')
    @asynccontextmanager
    async def isolated_transport_budget(*args):
        yield
    scope = {'aiohttp': aiohttp, 'ProxyConnector': ProxyConnector, 'asynccontextmanager': asynccontextmanager,
             'IcpSharedRateLimited': IcpSharedRateLimited, 'retry_after_seconds': retry_after_seconds,
             'icp_http_request': isolated_transport_budget,
             'logger': logging.getLogger('ymicp-test')}
    guard = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_guard_proxy_session')
    exec(compile(ast.Module(body=[guard, method], type_ignores=[]), str(path), 'exec'), scope)

    class Adapter:
        timeout = aiohttp.ClientTimeout(total=2)
        local_ipv6_addresses = []
        get_session = scope['get_session']

        async def _get_connector(self, local_ipv6=None):
            return aiohttp.TCPConnector()

    return Adapter()


@pytest.mark.asyncio
@pytest.mark.parametrize('protocol', ['http', 'socks5', 'socks5h'])
async def test_ymicp_adapter_uses_authenticated_proxy_and_keeps_connection(protocol):
    async with proxy_server(protocol) as (url, seen):
        adapter = patched_ymicp_session()
        async with adapter.get_session(url) as session:
            for _ in range(2):
                async with session.get('http://query.test/records', proxy=url) as response:
                    assert await response.text() == 'OK'
        assert seen['connections'] == 1
        assert len(seen['requests']) == 2
        if protocol.startswith('socks5'):
            assert seen['auth'] == [('user', 'p@ss')]
            assert seen['hosts'] == ['query.test']


@pytest.mark.asyncio
async def test_ymicp_missing_socks_connector_cannot_fall_back_to_direct(monkeypatch):
    adapter = patched_ymicp_session()
    monkeypatch.setitem(adapter.get_session.__func__.__wrapped__.__globals__, 'ProxyConnector', None)
    with pytest.raises(RuntimeError, match='aiohttp-socks'):
        async with adapter.get_session('socks5://127.0.0.1:1080'):
            pytest.fail('missing SOCKS support must not produce a direct session')


@pytest.mark.asyncio
async def test_ymicp_authentication_429_preserves_retry_after_for_global_budget():
    adapter = patched_ymicp_session()
    guard = adapter.get_session.__func__.__wrapped__.__globals__['_guard_proxy_session']
    class Response:
        status = 429
        headers = {'Retry-After': '120'}
        released = False
        def release(self):
            self.released = True
    response = Response()
    class Session:
        async def _request(self, *args, **kwargs):
            return response
    session = guard(Session())
    with pytest.raises(IcpSharedRateLimited) as error:
        await session._request('POST', 'https://auth.test/')
    assert error.value.delay == 120 and response.released
