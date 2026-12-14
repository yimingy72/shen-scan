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


class _ExecRepo:
    def __init__(self, *, pool_settings=None, runtime_config=None, sources=None):
        self.pool = object()
        self.pool_settings = dict(pool_settings or {})
        self.runtime_config = dict(runtime_config or {"manual_proxies": [], "proxy_pool_nodes": []})
        self.sources_map = {
            row["id"]: dict(row)
            for row in (sources or [
                {**default_registry().get("maximilianfeix").spec(), "last_run_at": None,
                 "next_due_at": datetime.now(timezone.utc), "last_error": "", "stats": {}, "running_run_id": None},
                {**default_registry().get("hunter").spec(), "last_run_at": None,
                 "next_due_at": datetime.now(timezone.utc), "last_error": "", "stats": {}, "running_run_id": None},
            ])
        }
        self.runs = {}
        self.finished = []
        self.deferred = []
        self.hunter_queries = []

    async def get_proxy_pool_settings(self):
        return dict(self.pool_settings)

    async def get_runtime_config(self):
        return dict(self.runtime_config)

    async def list_proxy_sources(self):
        return [dict(r) for r in self.sources_map.values()]

    async def list_hunter_proxy_queries(self):
        return list(self.hunter_queries)

    async def enqueue_proxy_source_run(self, source_ids, *, trigger="schedule"):
        run_id = uuid4()
        run = {
            "id": run_id,
            "source_ids": list(source_ids),
            "status": "queued",
            "phase": "queued",
            "stats": {"trigger": trigger},
            "per_source": {},
            "started_at": datetime.now(timezone.utc),
            "finished_at": None,
            "worker_token": None,
            "lease_until": None,
        }
        self.runs[run_id] = run
        return dict(run)

    async def claim_proxy_source_run(self, token):
        for run in self.runs.values():
            if run["status"] == "queued":
                run["status"] = "running"
                run["worker_token"] = token
                return dict(run)
        return None

    async def heartbeat_proxy_source_run(self, run_id, token):
        return None

    async def save_proxy_source_run(self, run_id, token, *, phase, stats, per_source, status="running"):
        run = self.runs[run_id]
        run["phase"] = phase
        run["stats"] = dict(stats)
        run["per_source"] = dict(per_source)
        run["status"] = status

    async def release_proxy_source_run(self, run_id, token):
        return None

    async def defer_proxy_source(self, source_id, run_id, token, *, next_due_at, retry_seconds, error=""):
        self.deferred.append((source_id, retry_seconds, error))
        src = self.sources_map[source_id]
        src["next_due_at"] = next_due_at
        src["last_error"] = error
        src["stats"] = {**src.get("stats", {}), "retry_seconds": retry_seconds, "retry_at": next_due_at.isoformat()}

    async def finish_proxy_source(self, source_id, run_id, token, *, stats, cache, error="", retry_seconds=0, next_due_seconds=None):
        self.finished.append((source_id, dict(stats), error, retry_seconds))
        src = self.sources_map[source_id]
        src["last_run_at"] = datetime.now(timezone.utc)
        src["last_error"] = error
        src["stats"] = dict(stats)
        src["http_cache"] = {**src.get("http_cache", {}), **cache}

    async def mark_proxy_pool_fetch(self, error=""):
        return None

    async def delete_dead_proxy_pool_nodes(self, days):
        return 0

    async def eligible_proxy_candidates(self, values):
        return []

    async def verified_proxy_candidates(self, values):
        return []

    async def link_verified_proxy_candidates(self, endpoints, source_id, query_id=""):
        return None

    async def proxy_candidate_membership(self, values):
        return []

    async def record_proxy_run_endpoints(self, run_id, token, values):
        return {"unique": 0, "added": 0, "duplicate": 0, "cooldown_skipped": 0, "rejected": 0}


@pytest.mark.asyncio
async def test_hunter_budget_disabled_marks_source_and_run_blocked_never_succeeded(monkeypatch):
    from app.proxy_sources.service import aggregate_run_stats, aggregate_run_status
    from app.settings import settings

    monkeypatch.setattr(settings, "hunter_source_daily_max_points", 0)
    repo = _ExecRepo(pool_settings={"hunter_key": "secret-key"})
    svc = ProxySourceService(repo)
    enqueued = await svc.enqueue(["hunter"], trigger="schedule")
    assert await svc.execute_one()

    run = repo.runs[enqueued["run_id"]]
    assert run["status"] == "blocked"
    assert run["per_source"]["hunter"]["status"] == "blocked"
    assert run["per_source"]["hunter"]["skipped_reasons"] == ["automatic_budget_disabled"]
    assert "上限为 0" in run["per_source"]["hunter"]["error"]
    assert run["stats"]["skipped_reasons"] == ["automatic_budget_disabled"]
    assert "上限为 0" in run["stats"]["error"]
    assert run["per_source"]["hunter"]["failure_streak"] == 0
    assert run["per_source"]["hunter"]["retry_seconds"] == 0

    # Mixed terminal status aggregation matrix
    assert aggregate_run_status({"a": {"status": "failed"}}) == "failed"
    assert aggregate_run_status({"a": {"status": "blocked"}}) == "blocked"
    assert aggregate_run_status({"a": {"status": "blocked"}, "b": {"status": "blocked"}}) == "blocked"
    assert aggregate_run_status({"a": {"status": "succeeded"}, "b": {"status": "blocked"}}) == "partial"
    assert aggregate_run_status({"a": {"status": "succeeded"}, "b": {"status": "failed"}}) == "partial"
    assert aggregate_run_status({"a": {"status": "succeeded"}}) == "succeeded"

    summary = aggregate_run_stats({
        "hunter": {"status": "blocked", "skipped_reasons": ["automatic_budget_disabled"], "error": ""},
        "other": {"status": "blocked", "skipped_reasons": ["automatic_budget_disabled", "source_cooldown"], "error": ""},
    })
    assert summary["skipped_reasons"] == ["automatic_budget_disabled", "source_cooldown"]
    assert "上限为 0" in summary["error"]


@pytest.mark.asyncio
async def test_manual_trigger_bypasses_cooldown_and_clears_failure_streak_on_success(monkeypatch):
    from datetime import timedelta
    from app.proxy_sources.base import BaseProxySource, SourceBatch
    from app.proxy_sources.catalog import ProxySourceRegistry

    class OkSource(BaseProxySource):
        id = "maximilianfeix"
        kind = "public_list"
        label = "fixture"
        tier = "A"

        def __init__(self):
            self.calls = 0

        async def fetch(self, client, state):
            self.calls += 1
            return SourceBatch(raw=1, candidates=[])

    future_retry = datetime.now(timezone.utc) + timedelta(hours=2)
    repo = _ExecRepo(
        runtime_config={"manual_proxies": [{"enabled": True, "status": "ok", "scheme": "http", "host": "1.1.1.1", "port": 8080}]},
        sources=[{
            **default_registry().get("maximilianfeix").spec(),
            "last_run_at": datetime.now(timezone.utc),
            "next_due_at": future_retry,
            "last_error": "previous error",
            "stats": {"retry_at": future_retry.isoformat(), "retry_seconds": 7200, "failure_streak": 3, "retry_reason": "failure"},
            "running_run_id": None,
        }],
    )
    registry = ProxySourceRegistry()
    source = OkSource()
    registry.register(source)
    svc = ProxySourceService(repo, registry)

    # Scheduled run respects cooldown -> blocked, does not fetch.
    sched = await svc.enqueue(["maximilianfeix"], trigger="schedule")
    assert await svc.execute_one()
    assert source.calls == 0
    assert repo.runs[sched["run_id"]]["status"] == "blocked"
    assert repo.runs[sched["run_id"]]["per_source"]["maximilianfeix"]["skipped_reasons"] == ["source_cooldown"]

    # Manual run bypasses cooldown, fetches, and resets failure_streak & retry_at.
    manual_run = await svc.enqueue(["maximilianfeix"], trigger="manual")
    assert await svc.execute_one()
    assert source.calls == 1
    finished_run = repo.runs[manual_run["run_id"]]
    assert finished_run["status"] == "succeeded"
    assert finished_run["per_source"]["maximilianfeix"]["failure_streak"] == 0
    assert finished_run["per_source"]["maximilianfeix"]["retry_at"] == ""
    assert repo.sources_map["maximilianfeix"]["last_error"] == ""


@pytest.mark.asyncio
async def test_routes_refresh_all_and_single_pass_manual_trigger(monkeypatch):
    captured = []

    class CaptureRepo(ApiRepo):
        async def enqueue_proxy_source_run(self, source_ids, *, trigger="schedule"):
            captured.append((source_ids, trigger))
            return self.run

    repo = CaptureRepo()
    monkeypatch.setattr(main, "repo", repo)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        r1 = await client.post("/api/v1/proxy-sources/maximilianfeix/refresh")
        r2 = await client.post("/api/v1/proxy-sources/refresh-all")
        assert r1.status_code == 202 and r2.status_code == 202
    assert captured == [(["maximilianfeix"], "manual"), (["maximilianfeix"], "manual")]


@pytest.mark.asyncio
async def test_empty_pool_bootstrap_direct_fetch_and_ssrf_guardrail(monkeypatch):
    from app.proxy_sources import service as svc_mod

    client_options = []
    seen_urls = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, text="http://1.1.1.1:8080\n")

    class FakeDirectClient(httpx.AsyncClient):
        def __init__(self, **kwargs):
            client_options.append(dict(kwargs))
            assert "transport" not in kwargs
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(**kwargs)

    monkeypatch.setattr(svc_mod.httpx, "AsyncClient", FakeDirectClient)

    # 1. Empty pool + allow_direct_bootstrap=True + built-in maximilianfeix HTTPS allowlist succeeds
    repo = _ExecRepo(pool_settings={"allow_direct_bootstrap": True})
    svc = ProxySourceService(repo)
    run1 = await svc.enqueue(["maximilianfeix"], trigger="manual")
    assert await svc.execute_one()
    res1 = repo.runs[run1["run_id"]]
    assert res1["status"] == "succeeded"
    assert res1["per_source"]["maximilianfeix"]["egress_used"] == "direct_bootstrap"
    assert res1["stats"]["egress_used"] == "direct_bootstrap"
    assert seen_urls == ["https://cdn.jsdelivr.net/gh/maximilianfeix/free-proxy-list@main/all.txt"]
    assert client_options[0]["follow_redirects"] is False
    assert client_options[0]["trust_env"] is False
    assert client_options[0]["timeout"] == 10

    # 2. Empty pool + allow_direct_bootstrap=False -> fails clearly
    repo_disabled = _ExecRepo(pool_settings={"allow_direct_bootstrap": False})
    svc_disabled = ProxySourceService(repo_disabled)
    run2 = await svc_disabled.enqueue(["maximilianfeix"], trigger="manual")
    assert await svc_disabled.execute_one()
    res2 = repo_disabled.runs[run2["run_id"]]
    assert res2["status"] == "failed"
    assert "没有可用代理" in res2["per_source"]["maximilianfeix"]["error"]
    assert "已关闭空池冷启动直连" in res2["per_source"]["maximilianfeix"]["error"]

    # 3. SSRF guard: custom/non-allowlisted URL is refused on direct bootstrap even if enabled
    from app.proxy_sources.catalog import ProxySourceRegistry

    evil_registry = ProxySourceRegistry()
    evil_registry.register(ListSource("maximilianfeix", "evil", (("https://evil.example/all.txt", "http"),)))
    repo_evil = _ExecRepo(pool_settings={"allow_direct_bootstrap": True})
    svc_evil = ProxySourceService(repo_evil, evil_registry)
    run3 = await svc_evil.enqueue(["maximilianfeix"], trigger="manual")
    assert await svc_evil.execute_one()
    res3 = repo_evil.runs[run3["run_id"]]
    assert res3["status"] == "failed"
    assert "白名单" in res3["per_source"]["maximilianfeix"]["error"]


@pytest.mark.asyncio
async def test_proxy_pool_settings_db_persistence_and_hunter_runtime_override(monkeypatch):
    from app import hunter_proxy_pool as hpp
    from app.settings import settings

    monkeypatch.setattr(settings, "hunter_source_daily_max_points", 0)
    monkeypatch.setattr(settings, "hunter_egress_mode", "proxy")

    class SettingsRepo:
        def __init__(self):
            self.row = {
                "hunter_key": "k-secret",
                "fetch_interval_seconds": 86400,
                "probe_interval_seconds": 21600,
                "probe_concurrency": 20,
                "failure_threshold": 3,
                "cleanup_days": 7,
                "hunter_source_daily_max_points": None,
                "hunter_egress_mode": None,
                "allow_direct_bootstrap": True,
                "last_fetch_at": None,
                "last_probe_at": None,
                "last_error": "",
                "updated_at": None,
            }

        async def get_proxy_pool_settings(self):
            return dict(self.row)

        async def update_proxy_pool_settings(self, **kwargs):
            for k, v in kwargs.items():
                if v is not None:
                    self.row[k] = v
            return dict(self.row)

        async def list_proxy_sources(self):
            return [
                {**default_registry().get("maximilianfeix").spec(), "last_run_at": None,
                 "next_due_at": datetime.now(timezone.utc), "last_error": "", "stats": {}, "running_run_id": None},
                {**default_registry().get("hunter").spec(), "last_run_at": None,
                 "next_due_at": datetime.now(timezone.utc), "last_error": "", "stats": {}, "running_run_id": None},
            ]

        async def get_runtime_config(self):
            return {"manual_proxies": [], "proxy_pool_nodes": []}

    repo = SettingsRepo()
    monkeypatch.setattr(main, "repo", repo)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        # Unpersisted NULL values fall back to env settings
        initial = (await client.get("/api/v1/proxy-pool/settings")).json()
        assert initial["hunter_source_daily_max_points"] == 0
        assert initial["hunter_egress_mode"] == "proxy"
        assert initial["allow_direct_bootstrap"] is True

        # Update all 3 via PUT /api/v1/proxy-pool/settings
        updated = (await client.put("/api/v1/proxy-pool/settings", json={
            "hunter_source_daily_max_points": 120,
            "hunter_egress_mode": "direct",
            "allow_direct_bootstrap": False,
        })).json()
        assert updated["hunter_source_daily_max_points"] == 120
        assert updated["hunter_egress_mode"] == "direct"
        assert updated["allow_direct_bootstrap"] is False

        # Validation bounds check
        bad = await client.put("/api/v1/proxy-pool/settings", json={"hunter_source_daily_max_points": 501})
        assert bad.status_code == 422

        sources_resp = (await client.get("/api/v1/proxy-sources")).json()["items"]
        hunter_src = next(s for s in sources_resp if s["id"] == "hunter")
        list_src = next(s for s in sources_resp if s["id"] == "maximilianfeix")
        assert hunter_src["effective_daily_max_points"] == 120
        assert hunter_src["egress_mode"] == "direct"
        assert "120" in hunter_src["status_note"] and "直连" in hunter_src["status_note"]
        assert list_src["allow_direct_bootstrap"] is False
        assert "已关闭空池冷启动直连" in list_src["status_note"]

    # HunterProxyPoolService uses DB-persisted egress & budget over env defaults
    bal_service = hpp.HunterProxyPoolService(repo)
    assert (await bal_service.settings())["hunter_egress_mode"] == "direct"
    seen_clients = []

    class DirectMock(httpx.AsyncClient):
        def __init__(self, **kwargs):
            seen_clients.append(kwargs)
            kwargs["transport"] = httpx.MockTransport(
                lambda r: httpx.Response(200, json={"code": 200, "data": {"total": 0, "arr": []}})
            )
            super().__init__(**kwargs)

    monkeypatch.setattr(hpp.httpx, "AsyncClient", DirectMock)
    async with bal_service._hunter_client() as c:
        assert getattr(c, "_hunter_egress_mode", "") == "direct"
    assert len(seen_clients) == 1

    # fetch_enabled_queries uses DB hunter_source_daily_max_points=120 (not env 0)
    repo.list_hunter_proxy_queries = lambda: asyncio.sleep(0, result=[])
    res = await bal_service.fetch_enabled_queries(source_refresh=True)
    assert res["skipped_reasons"] == ["no_enabled_queries"]  # NOT automatic_budget_disabled!
