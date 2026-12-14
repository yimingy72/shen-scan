"""Real local HTTP/SOCKS tunnels and AnyIO TLS, without external traffic."""
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import ipaddress
import ssl
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
import pytest

from app.pinned_http import PinnedProxyTransport, sni_extensions
from app.proxy_pool import proxy_http_transport


@asynccontextmanager
async def local_tls_proxy(tmp_path, protocol):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.test")]), False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(cert_path, key_path)
    client_ssl = ssl.create_default_context(cafile=str(cert_path))
    sni, destinations, hosts, tasks = [], [], [], set()
    server_ssl.set_servername_callback(lambda sock, name, ctx: sni.append(name))

    async def target(reader, writer):
        try:
            hosts.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    tls = await asyncio.start_server(target, "127.0.0.1", 0, ssl=server_ssl)
    target_port = tls.sockets[0].getsockname()[1]

    async def tunnel(reader, writer):
        task = asyncio.current_task()
        tasks.add(task)
        remote = None
        try:
            if protocol == "http":
                header = await reader.readuntil(b"\r\n\r\n")
                destinations.append(header.split(b" ")[1].decode())
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            elif protocol == "socks5":
                version, size = await reader.readexactly(2)
                await reader.readexactly(size)
                writer.write(b"\x05\x00")
                await writer.drain()
                version, cmd, _, atyp = await reader.readexactly(4)
                assert version == 5 and cmd == 1 and atyp == 1
                host = str(ipaddress.ip_address(await reader.readexactly(4)))
                port = struct.unpack("!H", await reader.readexactly(2))[0]
                destinations.append(f"{host}:{port}")
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            else:
                version, cmd, port, host = struct.unpack("!BBH4s", await reader.readexactly(8))
                assert version == 4 and cmd == 1
                await reader.readuntil(b"\x00")
                destinations.append(f"{ipaddress.ip_address(host)}:{port}")
                writer.write(b"\x00\x5a\x00\x00\x7f\x00\x00\x01")
            await writer.drain()
            incoming, remote = await asyncio.open_connection("127.0.0.1", target_port)

            async def copy(source, dest):
                try:
                    while data := await source.read(65536):
                        dest.write(data)
                        await dest.drain()
                finally:
                    dest.close()

            await asyncio.gather(copy(reader, remote), copy(incoming, writer))
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            if remote:
                remote.close()
            tasks.discard(task)

    proxy = await asyncio.start_server(tunnel, "127.0.0.1", 0)
    route = f"{protocol}://127.0.0.1:{proxy.sockets[0].getsockname()[1]}"
    try:
        yield route, target_port, client_ssl, sni, destinations, hosts
    finally:
        proxy.close()
        tls.close()
        await proxy.wait_closed()
        await tls.wait_closed()
        for task in list(tasks):
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["http", "socks5", "socks4"])
@pytest.mark.parametrize("hostname", ["example.test", "wrong.test"])
async def test_pinned_ip_uses_real_verified_string_sni_over_all_tunnels(tmp_path, protocol, hostname):
    async with local_tls_proxy(tmp_path, protocol) as (route, port, ctx, sni, destinations, hosts):
        transport = proxy_http_transport(route)
        assert isinstance(transport, PinnedProxyTransport)
        transport.ssl_context = ctx
        async with httpx.AsyncClient(transport=transport, timeout=3) as client:
            if hostname == "wrong.test":
                with pytest.raises(httpx.ConnectError):
                    await client.get(f"https://127.0.0.1:{port}/", extensions=sni_extensions(hostname))
            else:
                response = await client.get(f"https://127.0.0.1:{port}/", headers={"Host": hostname},
                                            extensions=sni_extensions(hostname))
                assert response.text == "OK"
                assert b"Host: example.test\r\n" in hosts[0]
        assert sni == [hostname]
        assert destinations == [f"127.0.0.1:{port}"]


@pytest.mark.asyncio
async def test_native_httpcore_socks5_also_requires_string_sni(tmp_path):
    async with local_tls_proxy(tmp_path, "socks5") as (route, port, ctx, sni, _, _):
        async with httpx.AsyncClient(proxy=route, verify=ctx, timeout=3) as client:
            response = await client.get(f"https://127.0.0.1:{port}/", extensions=sni_extensions("example.test"))
        assert response.status_code == 200 and sni == ["example.test"]
