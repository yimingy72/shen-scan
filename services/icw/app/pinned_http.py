"""IP-pinned proxy tunnels with hostname-verified TLS on every proxy protocol.

httpcore 1.0's native SOCKS5/connection paths require str SNI, but its HTTP
CONNECT path ignores sni_hostname; httpx-socks also ignores it for SOCKS4.
Open only the TCP tunnel with python-socks, then let httpcore/AnyIO do TLS.
"""
from urllib.parse import urlsplit, urlunsplit

import httpcore
import httpx
from httpcore._backends.anyio import AnyIOBackend, AnyIOStream
from python_socks import ProxyError, ProxyTimeoutError
from python_socks.async_.anyio.v2 import Proxy


def sni_extensions(hostname: str) -> dict:
    return {"sni_hostname": hostname.encode("idna").decode("ascii")}


class _TunnelBackend(AnyIOBackend):
    def __init__(self, route, ssl_context):
        parsed = urlsplit(route)
        # python-socks spells HTTPS as an HTTP proxy with proxy_ssl enabled.
        scheme = "http" if parsed.scheme == "https" else "socks5" if parsed.scheme == "socks5h" else parsed.scheme
        route = urlunsplit(parsed._replace(scheme=scheme))
        self.proxy = Proxy.from_url(route, proxy_ssl=ssl_context if parsed.scheme == "https" else None)

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            stream = await self.proxy.connect(host, port, timeout=timeout, local_host=local_address)
        except ProxyTimeoutError as exc:
            raise httpcore.ConnectTimeout("代理隧道连接超时") from exc
        except (ProxyError, OSError) as exc:
            raise httpcore.ConnectError("代理隧道连接失败") from exc
        return AnyIOStream(stream.anyio_stream)


class _ClosingStream(httpx.AsyncByteStream):
    def __init__(self, stream, transport):
        self.stream, self.transport = stream, transport

    async def __aiter__(self):
        async for chunk in self.stream:
            yield chunk

    async def aclose(self):
        try:
            await self.stream.aclose()
        finally:
            await self.transport.aclose()


class PinnedProxyTransport(httpx.AsyncBaseTransport):
    def __init__(self, route, ordinary, ssl_context):
        self.route, self.ordinary, self.ssl_context = route, ordinary, ssl_context

    async def handle_async_request(self, request):
        if "sni_hostname" not in request.extensions:
            return await self.ordinary.handle_async_request(request)
        # A pinned IP may host many TLS names. A one-request pool prevents
        # reusing a connection authenticated for a different hostname.
        transport = httpx.AsyncHTTPTransport(verify=self.ssl_context, trust_env=False)
        transport._pool = httpcore.AsyncConnectionPool(
            ssl_context=self.ssl_context, network_backend=_TunnelBackend(self.route, self.ssl_context),
            max_connections=1, max_keepalive_connections=0,
        )
        try:
            response = await transport.handle_async_request(request)
        except BaseException:
            await transport.aclose()
            raise
        response.stream = _ClosingStream(response.stream, transport)
        return response

    async def aclose(self):
        await self.ordinary.aclose()
