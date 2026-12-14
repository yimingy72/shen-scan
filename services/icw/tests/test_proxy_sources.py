import asyncio
import json
import ssl
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest

from app import main
from app.hunter import acquire_hunter_slot, hunter_key_scope
from app.proxy_pool import ProxyPoolError, ProxyPoolTransport, parse_proxy_url, probe_icp_proxy, require_proxy_urls, proxy_tls_context
from app.proxy_sources import prober
from app.proxy_sources.base import Candidate, ListSource, SourceFetchError, SourceHttpError, parse_candidate
from app.proxy_sources.catalog import default_registry
from app.proxy_sources.prober import ProbeResult, probe_candidates, protocol_handshake, verified_https
from app.proxy_sources.service import ProxySourceService
from app.repository import Repository


def test_catalog_is_curated_and_standbys_are_disabled():
    sources = default_registry().sources
    assert set(sources) == {"hunter", "maximilianfeix"}
    assert all(s.enabled for s in sources.values())
    assert not {"clarketm", "checkerproxy", "ErcinDedeoglu"} & sources.keys()
    assert sources["maximilianfeix"].label == "全网高产免费代理聚合"


def test_catalog_keeps_raw_githubusercontent_as_the_last_mirror():
    source = default_registry().get("maximilianfeix")
    ((urls, protocol),) = source.endpoints
    assert protocol == "mixed"
    assert urls == (
        "https://cdn.jsdelivr.net/gh/maximilianfeix/free-proxy-list@main/all.txt",
        "https://ghproxy.net/https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/all.txt",
        "https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/all.txt")
    assert source.protocols == ("http", "https", "socks4", "socks5")


@pytest.mark.parametrize("value", ["127.0.0.1:80", "10.0.0.1:80", "169.254.169.254:80",
    "192.168.1.1:8080", "0.0.0.0:80", "[::1]:80", "[fc00::1]:80", "[fe80::1%lo]:80",
    "[::ffff:127.0.0.1]:80", "224.1.1.1:80", "example.com:80", "1.1.1.1:0", "1.1.1.1:65536",
    "http://u:secret@1.1.1.1:80", "http://1.1.1.1:80/path", "socks3://1.1.1.1:80"])
def test_public_candidates_reject_ssrf_and_invalid_addresses(value):
    assert parse_candidate(value) is None


def test_socks4_and_socks5h_normalization_and_ipv6():
    assert parse_candidate("socks4://1.1.1.1:1080").scheme == "socks4"
    assert parse_candidate("socks5h://1.1.1.1:1080").endpoint_key == "socks5://1.1.1.1:1080"
    assert parse_candidate("http://[2606:4700:4700::1111]:8080").host == "2606:4700:4700::1111"


def test_reused_tls_context_still_enforces_certificate_and_hostname_validation():
    context = proxy_tls_context()
    assert context is proxy_tls_context()
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED


@pytest.mark.asyncio
async def test_list_stream_parsing_and_conditional_cache():
    requests = []
    def handler(request):
        requests.append(request)
        if len(requests) == 2:
            assert request.headers["if-none-match"] == '"v1"'
            assert request.headers["if-modified-since"] == "Mon, 07 Dec 2026 00:00:00 GMT"
            return httpx.Response(304)
        return httpx.Response(200, text="socks4://1.1.1.1:1080\nsocks4://1.1.1.1:1080\nhttp://10.0.0.1:80\n",
            headers={"ETag": '"v1"', "Last-Modified": "Mon, 07 Dec 2026 00:00:00 GMT"})
    source = ListSource("test", "test", (("https://lists.test/all", "mixed"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        batch = await source.fetch(client, {})
        assert batch.raw == 3 and len(batch.candidates) == 1
        unchanged = await source.fetch(client, {"http_cache": batch.cache})
        assert unchanged.not_modified and unchanged.candidates == batch.candidates


@pytest.mark.asyncio
async def test_unchanged_hash_reuses_candidates_even_without_etag():
    source = ListSource("test", "test", (("https://lists.test/all", "http"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="1.1.1.1:80"))) as client:
        batch = await source.fetch(client, {})
        repeated = await source.fetch(client, {"http_cache": batch.cache})
        assert repeated.not_modified
        assert repeated.candidates == batch.candidates


@pytest.mark.asyncio
@pytest.mark.parametrize("status,allowed", [(404, True), (503, True), (429, False), (403, False), (302, False)])
async def test_proxyscrape_fallback_never_bypasses_403_429_or_redirects(status, allowed):
    requests = []
    def handler(request):
        requests.append(request)
        return httpx.Response(status) if len(requests) == 1 else httpx.Response(200, text="1.1.1.1:1080")
    source = ListSource("fixture", "fixture", (("https://fixture.test/v4", "socks5"),),
                        fallback="https://fixture.test/v3/list")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        if allowed:
            batch = await source.fetch(client, {})
            assert len(batch.candidates) == 1 and "/v3/" in str(requests[1].url)
        else:
            with pytest.raises(SourceHttpError):
                await source.fetch(client, {})
            assert len(requests) == 1


MIRRORS = ("https://cdn.test/jsdelivr/list.txt",
           "https://ghproxy.test/https://raw.githubusercontent.com/list.txt",
           "https://raw.githubusercontent.com/list.txt")


@pytest.mark.asyncio
async def test_blocked_mirror_falls_back_and_still_deduplicates_candidates():
    requests = []
    def handler(request):
        requests.append(str(request.url))
        if len(requests) == 1:
            raise httpx.ConnectError("network unreachable", request=request)
        return httpx.Response(200, text="socks5://8.8.8.8:1080\nhttp://1.1.1.1:8080\nsocks5://8.8.8.8:1080\n")
    source = ListSource("fixture", "fixture", ((MIRRORS, "mixed"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        batch = await source.fetch(client, {})
    assert requests == list(MIRRORS[:2])
    assert batch.raw == 3 and len(batch.candidates) == 2
    assert {c.endpoint_key for c in batch.candidates} == {"socks5://8.8.8.8:1080", "http://1.1.1.1:8080"}
    assert batch.attempts == [(MIRRORS[0], "连接失败 ConnectError"), (MIRRORS[1], "HTTP 200")]


@pytest.mark.asyncio
async def test_later_mirror_serves_the_list_when_earlier_ones_are_transiently_down():
    def handler(request):
        return httpx.Response(503) if str(request.url) == MIRRORS[0] else httpx.Response(200, text="1.1.1.1:8080")
    source = ListSource("fixture", "fixture", ((MIRRORS[:2], "http"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        batch = await source.fetch(client, {})
    assert len(batch.candidates) == 1
    assert batch.attempts[:2] == [(MIRRORS[0], "HTTP 503"), (MIRRORS[1], "HTTP 200")]
    # Only the address that answered owns the conditional-cache row.
    assert list(batch.cache) == [MIRRORS[1]]


@pytest.mark.asyncio
async def test_every_failed_mirror_is_named_in_the_error():
    def handler(request):
        if str(request.url) == MIRRORS[0]:
            return httpx.Response(502)
        if str(request.url) == MIRRORS[1]:
            raise httpx.ConnectError("blocked", request=request)
        raise httpx.ReadTimeout("silent", request=request)
    source = ListSource("fixture", "fixture", ((MIRRORS, "http"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceFetchError) as caught:
            await source.fetch(client, {})
    message = str(caught.value)
    assert all(url in message for url in MIRRORS)
    assert "HTTP 502" in message and "ConnectError" in message and "ReadTimeout" in message
    assert [url for url, _ in caught.value.attempts] == list(MIRRORS)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 429, 302])
async def test_mirror_fallback_never_bypasses_denial_or_redirect(status):
    requests = []
    def handler(request):
        requests.append(str(request.url))
        return httpx.Response(status)
    source = ListSource("fixture", "fixture", ((MIRRORS, "http"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceHttpError):
            await source.fetch(client, {})
    assert requests == [MIRRORS[0]]


@pytest.mark.asyncio
async def test_silent_mirror_timeout_leaves_budget_for_the_next_address(monkeypatch):
    from app.proxy_sources import base
    monkeypatch.setattr(base, "SOURCE_TIMEOUT", .4)
    async def handler(request):
        if str(request.url) == MIRRORS[0]:
            await asyncio.sleep(2)
        return httpx.Response(200, text="1.1.1.1:8080")
    source = ListSource("fixture", "fixture", ((MIRRORS[:2], "http"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        batch = await asyncio.wait_for(source.fetch(client, {}), 1)
    assert len(batch.candidates) == 1
    assert batch.attempts == [(MIRRORS[0], "超时"), (MIRRORS[1], "HTTP 200")]


@pytest.mark.asyncio
async def test_list_size_and_hard_timeout_protection(monkeypatch):
    from app.proxy_sources import base
    source = ListSource("test", "test", (("https://lists.test/all", "http"),))
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 21))) as client:
        monkeypatch.setattr(base, "MAX_BODY_BYTES", 20)
        with pytest.raises(ValueError, match="4 MiB"):
            await source.fetch(client, {})
    async def stall(request):
        await asyncio.sleep(1)
    monkeypatch.setattr(base, "SOURCE_TIMEOUT", .01)
    async with httpx.AsyncClient(transport=httpx.MockTransport(stall)) as client:
        with pytest.raises(TimeoutError):
            await source.fetch(client, {})


@pytest.mark.asyncio
async def test_geonode_explicitly_reports_partial_coverage():
    source = ListSource("fixture", "fixture", (("https://fixture.test/list", "mixed"),), json_format=True)
    payload = {"total": 1000, "data": [{"ip": "1.1.1.1", "port": 8080, "protocols": ["https", "socks4"]}]}
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=payload))) as client:
        batch = await source.fetch(client, {})
    assert not batch.coverage_complete
    assert {c.scheme for c in batch.candidates} == {"http", "socks4"}


@asynccontextmanager
async def fake_proxy(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize("reply,passed", [
    (b"HTTP/1.1 200 Connection established\r\n\r\n", True),
    (b"HTTP/1.0 204 Tunnel\r\n\r\n", True),
    (b"HTTP/1.1 407 Proxy Auth Required\r\nX: 200\r\n\r\n", False),
    (b"garbage 200 yes\r\n\r\n", False),
    (b"HTTP/1.1 2000 Fake\r\n\r\n", False),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfake", False),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", False)])
async def test_stage1_http_validates_actual_connect_status(monkeypatch, reply, passed):
    async def handler(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            assert request.startswith(b"CONNECT 1.1.1.1:443 HTTP/1.1")
            writer.write(reply)
            await writer.drain()
        finally:
            writer.close()
    connect = asyncio.open_connection
    async with fake_proxy(handler) as port:
        monkeypatch.setattr(prober.asyncio, "open_connection", lambda *a, **kw: connect("127.0.0.1", port, **kw))
        candidate = Candidate("http", "1.1.1.1", 8080)
        if passed:
            await protocol_handshake(candidate)
        else:
            with pytest.raises(ValueError):
                await protocol_handshake(candidate)


@pytest.mark.asyncio
@pytest.mark.parametrize("scheme,auth", [("socks5", False), ("socks5", True), ("socks4", False)])
async def test_stage1_real_socks_handshakes_and_auth_rejection(monkeypatch, scheme, auth):
    from python_socks.async_.asyncio import Proxy
    factory = Proxy.from_url
    async def handler(reader, writer):
        try:
            if scheme == "socks5":
                assert await reader.readexactly(3) == b"\x05\x01\x00"
                writer.write(b"\x05\x02" if auth else b"\x05\x00")
                await writer.drain()
                if auth:
                    return
                request = await reader.readexactly(10)
                assert request[:4] == b"\x05\x01\x00\x01" and request[4:8] == b"\x01\x01\x01\x01"
                writer.write(b"\x05\x00\x00\x01\x01\x01\x01\x01\x01\xbb")
            else:
                request = await reader.readexactly(9)
                assert request == b"\x04\x01\x01\xbb\x01\x01\x01\x01\x00"  # numeric IPv4, not 4a
                writer.write(b"\x00\x5a\x01\xbb\x01\x01\x01\x01")
            await writer.drain()
        finally:
            writer.close()
    async with fake_proxy(handler) as port:
        monkeypatch.setattr(Proxy, "from_url", lambda url, **kw: factory(f"{scheme}://127.0.0.1:{port}", **kw))
        if auth:
            with pytest.raises(Exception):
                await protocol_handshake(Candidate(scheme, "1.1.1.1", 1080))
        else:
            await protocol_handshake(Candidate(scheme, "1.1.1.1", 1080))


@pytest.mark.asyncio
async def test_stage1_hard_timeout_and_private_candidate_guard(monkeypatch):
    async def stall(*a, **kw):
        await asyncio.sleep(10)
    monkeypatch.setattr(prober, "S1_TIMEOUT", .01)
    monkeypatch.setattr(prober.asyncio, "open_connection", stall)
    with pytest.raises(TimeoutError):
        await protocol_handshake(Candidate("http", "1.1.1.1", 80))
    with pytest.raises(ValueError):
        await protocol_handshake(Candidate("http", "127.0.0.1", 80))


@pytest.mark.asyncio
async def test_pipeline_deduplicates_and_caps_per_ip_concurrency():
    active = maximum = 0
    verified = []
    async def handshake(c):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await asyncio.sleep(.001)
        active -= 1
        if c.port % 2:
            raise OSError("dead")
    async def verify(c):
        verified.append(c.port)
        return ProbeResult(c, stage1_ok=True, tls_ok=True, global_ok=True)
    candidates = [Candidate("http", "1.1.1.1", p) for p in range(80, 100)]
    results = await probe_candidates(candidates * 2, stage1_concurrency=900,
                                      handshake=handshake, verify=verify)
    assert len(results) == 20 and maximum <= 2
    assert len(verified) == 10 and all(p % 2 == 0 for p in verified)


@pytest.mark.asyncio
@pytest.mark.parametrize("country,region", [("CN", "cn"), ("US", "overseas"), ("", "unknown")])
async def test_stage2_dual_content_and_business_capabilities(monkeypatch, country, region):
    def handler(request):
        return httpx.Response(200, text=f"ip=1.1.1.1\nloc={country}\n" if "cloudflare" in request.url.host else "Example Domain")
    monkeypatch.setattr(prober, "proxy_http_transport", lambda _: httpx.MockTransport(handler))
    result = await verified_https(Candidate("socks4", "1.1.1.1", 1080))
    assert result.global_ok and result.tls_ok and result.region == region
    assert result.capabilities == {"global_ok": True, "icp_ok": False, "tyc_ok": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("status,body", [(200, "Fake target"), (403, "Example Domain"), (429, "Example Domain")])
async def test_stage2_rejects_fake_contents_and_restricted_target(monkeypatch, status, body):
    def handler(request):
        if "cloudflare" in request.url.host:
            return httpx.Response(200, text="ip=1.1.1.1\nloc=CN\n")
        return httpx.Response(status, text=body)
    monkeypatch.setattr(prober, "proxy_http_transport", lambda _: httpx.MockTransport(handler))
    result = await verified_https(Candidate("http", "1.1.1.1", 80))
    assert result.tls_ok and not result.global_ok
    assert not any(result.capabilities.values())


@pytest.mark.asyncio
async def test_stage2_rejects_selfsigned_and_wrong_hostname_tls(monkeypatch, tmp_path):
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    async def handler(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nExample Domain")
            await writer.drain()
        finally:
            writer.close()
    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    try:
        monkeypatch.setattr(prober, "GENERIC_TARGETS", (f"https://127.0.0.1:{port}/",) * 2)
        monkeypatch.setattr(prober, "proxy_http_transport", lambda _: httpx.AsyncHTTPTransport(verify=True))
        result = await verified_https(Candidate("http", "1.1.1.1", 80))
        assert not result.tls_ok and not result.global_ok
        # The cert is now trusted, but its SAN is localhost, not 127.0.0.1.
        trusted = ssl.create_default_context(cafile=str(cert))
        monkeypatch.setattr(prober, "proxy_http_transport", lambda _: httpx.AsyncHTTPTransport(verify=trusted))
        result = await verified_https(Candidate("http", "1.1.1.1", 80))
        assert not result.tls_ok and not result.global_ok
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_socks4_transport_is_generic_only_and_public_nodes_need_approval():
    config = {"proxy_pool_nodes": [{"status": "active", "url": "socks4://1.1.1.1:1080", "scheme": "socks4",
        "source": "maximilianfeix", "approved": True, "capabilities": {"global_ok": True, "icp_ok": False}}]}
    assert require_proxy_urls(config, capability="global_ok") == ["socks4://1.1.1.1:1080"]
    with pytest.raises(ProxyPoolError):
        require_proxy_urls(config)
    with pytest.raises(ProxyPoolError, match="SOCKS4"):
        await probe_icp_proxy("socks4://1.1.1.1:1080")
    config["proxy_pool_nodes"][0]["approved"] = False
    with pytest.raises(ProxyPoolError):
        require_proxy_urls(config, capability="global_ok")
    transport = ProxyPoolTransport(["socks4://1.1.1.1:1080"])
    assert type(transport.transports[0].ordinary).__name__ == "AsyncProxyTransport"
    await transport.aclose()


@pytest.mark.asyncio
async def test_approved_hunter_global_node_still_never_enters_icp(monkeypatch):
    from app.hunter_proxy_pool import HunterProxyPoolService
    calls = []
    async def generic(self, nodes, **kwargs):
        calls.extend(nodes)
        return {"items": [], "ok": 1, "failed": 0, "skipped": 0, "limited": False}
    monkeypatch.setattr(ProxySourceService, "probe_nodes", generic)
    row = {"id": uuid4(), "scheme": "http", "source": "hunter", "approved": True,
           "capabilities": {"global_ok": True, "icp_ok": False, "tyc_ok": False}}
    result = await HunterProxyPoolService(object()).probe_nodes([row])
    assert result["ok"] == 1 and calls == [row]


@pytest.mark.asyncio
async def test_shared_hunter_slot_hashes_keys_and_enforces_eight_seconds(monkeypatch):
    calls, sleeps = [], []
    class Repo:
        async def reserve_hunter_slot(self, scope, interval):
            calls.append((scope, interval))
            return len(calls) - 1
    async def sleep(delay):
        sleeps.append(delay)
    monkeypatch.setattr(asyncio, "sleep", sleep)
    repo = Repo()
    await acquire_hunter_slot(repo, "super-secret", .1)
    await acquire_hunter_slot(repo, hunter_key_scope("super-secret"))
    assert calls[0] == calls[1] == (hunter_key_scope("super-secret"), 8)
    assert sleeps == [1] and "super-secret" not in str(calls)


class ApiRepo:
    def __init__(self):
        self.source = {**default_registry().get("maximilianfeix").spec(), "last_run_at": None,
            "next_due_at": datetime.now(timezone.utc), "last_error": "", "stats": {}, "running_run_id": None}
        self.run = {"id": uuid4(), "source_ids": ["maximilianfeix"], "status": "queued", "phase": "queued",
            "stats": {}, "per_source": {}, "started_at": datetime.now(timezone.utc), "finished_at": None,
            "worker_token": uuid4(), "lease_until": None}
    async def get_proxy_pool_settings(self):
        return {"hunter_key": "never-return-this-key"}
    async def list_proxy_sources(self):
        return [self.source]
    async def patch_proxy_source(self, source_id, enabled, refresh_seconds):
        if source_id != self.source["id"]:
            return None
        if enabled is not None:
            self.source["enabled"] = enabled
        if refresh_seconds is not None:
            self.source["refresh_seconds"] = refresh_seconds
        return self.source
    async def enqueue_proxy_source_run(self, source_ids):
        assert source_ids == [self.source["id"]]
        return self.run
    async def list_proxy_source_runs(self, limit):
        return [self.run]
    async def get_proxy_source_run(self, run_id):
        return self.run if run_id == self.run["id"] else None


@pytest.mark.asyncio
async def test_all_source_routes_and_structured_redacted_errors(monkeypatch):
    repo = ApiRepo()
    monkeypatch.setattr(main, "repo", repo)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        response = await client.get("/api/v1/proxy-sources")
        assert response.status_code == 200 and response.json()["total"] == 1
        assert "never-return-this-key" not in response.text
        response = await client.patch("/api/v1/proxy-sources/maximilianfeix", json={"enabled": False, "refresh_seconds": 3600})
        assert response.status_code == 200 and response.json()["enabled"] is False
        response = await client.patch("/api/v1/proxy-sources/unknown", json={"enabled": True})
        assert response.status_code == 404 and response.json()["error"]["code"] == "NOT_FOUND"
        for body in ({"api_key": "SECRET"}, {"refresh_seconds": "SECRET"}, {"enabled": "SECRET"}, {"refresh_seconds": 2}, []):
            response = await client.patch("/api/v1/proxy-sources/maximilianfeix", json=body)
            assert response.status_code == 422 and "SECRET" not in response.text and "error" in response.json()
        repo.source["enabled"] = True
        for path in ("/proxy-sources/maximilianfeix/refresh", "/proxy-sources/refresh-all"):
            response = await client.post("/api/v1" + path)
            assert response.status_code == 202 and response.json()["run_id"] == str(repo.run["id"])
        response = await client.post("/api/v1/proxy-sources/unknown/refresh")
        assert response.status_code == 404 and "error" in response.json()
        response = await client.get("/api/v1/proxy-source-runs?limit=20")
        assert response.status_code == 200 and len(response.json()["items"]) == 1
        response = await client.get(f'/api/v1/proxy-source-runs/{repo.run["id"]}')
        assert response.json()["stage1_done"] == 0 and "worker_token" not in response.json()
        assert (await client.get(f"/api/v1/proxy-source-runs/{uuid4()}")).status_code == 404
        assert (await client.get("/api/v1/proxy-source-runs/SECRET")).status_code == 422


@pytest.mark.asyncio
async def test_pool_filters_and_pagination_forwarded_with_matching_counts(monkeypatch):
    class Repo:
        async def list_proxy_pool_nodes(self, **kwargs):
            assert kwargs == dict(status="active", source="monosans_socks4", protocol="socks4",
                region="overseas", capability="global_ok", keyword="1.1", limit=20, offset=40)
            return [], 3000, {"active": 5000}
        async def filtered_proxy_pool_counts(self, **kwargs):
            assert "limit" not in kwargs and kwargs["protocol"] == "socks4"
            return {"active": 3000, "dead": 0, "probing": 0}
    monkeypatch.setattr(main, "repo", Repo())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        response = await client.get("/api/v1/proxy-pool?status=active&source=monosans_socks4&protocol=socks4&region=overseas&capability=global_ok&keyword=1.1&limit=20&offset=40")
        assert response.status_code == 200
        assert response.json()["total"] == 3000 and response.json()["filtered_counts"]["active"] == 3000
        assert (await client.get("/api/v1/proxy-pool?capability=secret")).json()["error"]["code"] == "INVALID_FILTER"
