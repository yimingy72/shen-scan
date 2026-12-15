from __future__ import annotations
from proxy_helpers import ProxyRepo, proxy_config

from uuid import uuid4

import ssl

import httpx
import pytest

import app.subdomains as subdomains
from app.subdomains import HttpProbe, ResolvedHost

@pytest.fixture(autouse=True)
def fresh_source_throttle(monkeypatch):
    monkeypatch.setattr(subdomains, "SOURCE_THROTTLE", subdomains._SourceThrottle())



def test_normalize_domains_accepts_urls_idn_and_deduplicates():
    assert subdomains.normalize_domains([
        "https://www.Example.com/path",
        "example.com",
        "https://www.例子.公司.cn/",
    ]) == ["example.com", "xn--fsqu00a.xn--55qx5d.cn"]


def test_normalize_domains_rejects_invalid_input():
    with pytest.raises(ValueError, match="无效域名"):
        subdomains.normalize_domains(["not a domain"])
    with pytest.raises(ValueError, match="无效域名"):
        subdomains.normalize_domains(["85.196"])


@pytest.mark.asyncio
async def test_passive_sources_parse_only_children_of_root():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "crt.sh":
            return httpx.Response(200, json=[{
                "name_value": "*.api.example.com\nwww.example.com\nother.test",
                "common_name": "mail.example.com",
            }])
        if request.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[{"dns_names": ["cdn.example.com", "*.dev.example.com"]}])
        return httpx.Response(200, text="vpn.example.com,203.0.113.4\ninvalid.test,203.0.113.5")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_crtsh(client, "example.com") == {
            "api.example.com", "www.example.com", "mail.example.com"
        }
        assert await subdomains.collect_certspotter(client, "example.com") == {
            "cdn.example.com", "dev.example.com"
        }
        assert await subdomains.collect_hackertarget(client, "example.com") == {"vpn.example.com"}


@pytest.mark.asyncio
async def test_fofa_and_hunter_parse_hosts_from_api_payloads():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "fofa.info":
            return httpx.Response(200, json={
                "error": False,
                "size": 1,
                "results": [["portal.example.com", "80", "https://portal.example.com"]],
            })
        return httpx.Response(200, json={
            "code": 200,
            "data": {
                "total": 1,
                "arr": [{"domain": "api.example.com", "url": "https://vpn.example.com"}],
            },
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_fofa(
            client, "example.com", email="user@example.com", key="fofa-key"
        ) == {"portal.example.com"}
        assert await subdomains.collect_hunter(client, "example.com", key="hunter-key") == {
            "api.example.com", "vpn.example.com"
        }


@pytest.mark.asyncio
async def test_collection_uses_configured_fofa_and_hunter(monkeypatch):
    async def empty(_client, _domain, **_kwargs):
        return set()

    captured = []

    async def fake_call(repo, name, function, client, domain, fallback_client=None):
        captured.append(name)
        if name == "FOFA":
            return name, {"portal.example.com"}, ""
        if name == "Hunter":
            return name, {"api.example.com"}, ""
        return name, set(), ""

    async def resolve(hostname):
        return subdomains.ResolvedHost(hostname, ["93.184.216.34"])

    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (("crt.sh", "collect_crtsh"),))
    monkeypatch.setattr(subdomains, "collect_crtsh", empty)
    monkeypatch.setattr(subdomains, "_call_source", fake_call)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "_wildcard_ips", lambda _root: __import__("asyncio").sleep(0, result=set()))
    monkeypatch.setattr(subdomains, "generate_altdns_candidates", lambda *_args: set())

    class Repo(FakeRepo):
        async def get_runtime_config(self):
            return {
                **proxy_config(),
                "subdomain_api": {
                    "fofa_email": "user@example.com",
                    "fofa_key": "fofa-key",
                    "hunter_key": "hunter-key",
                }
            }

    repo = Repo()
    await subdomains.collect_subdomains(
        repo,
        uuid4(),
        ["example.com"],
        {"passive": True, "brute_force": False, "http_probe": False},
        lease_id=uuid4(),
    )
    assert "FOFA" in captured and "Hunter" in captured
    assert {item[1]["hostname"] for item in repo.results} >= {"portal.example.com", "api.example.com"}


@pytest.mark.asyncio
async def test_additional_passive_sources_parse_and_filter_results(monkeypatch):
    import dns.rrset
    from app.subdomain_engine.dns import system_resolver
    async def records(host, kind):
        return dns.rrset.from_text(host, 60, "IN", "MX", "10 mail.example.com.")
    monkeypatch.setattr(system_resolver(), "records", records)
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "urlscan.io":
            return httpx.Response(200, json={"results": [
                {"page": {"domain": "portal.example.com", "url": "https://api.example.com/x"}},
                {"task": {"domain": "unrelated.test"}},
            ]})
        if request.url.host == "rapiddns.io":
            return httpx.Response(200, text="<td>vpn.example.com</td><td>other.test</td>")
        return httpx.Response(200, json={"Answer": [
            {"data": "10 mail.example.com."}, {"data": "outside.test."}
        ]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_urlscan(client, "example.com") == {
            "portal.example.com", "api.example.com"
        }
        assert await subdomains.collect_rapiddns(client, "example.com") == {"vpn.example.com"}
        assert await subdomains.collect_dns_records(client, "example.com") == {"mail.example.com"}


class FakeRepo(ProxyRepo):
    def __init__(self):
        self.progress = []
        self.results = []
        self.result_event = __import__("asyncio").Event()
        self.cache = {}

    async def update_subdomain_progress(self, *args, **kwargs):
        self.progress.append((args, kwargs))

    async def get_subdomain_source_cache(self, root, source):
        return self.cache.get((root, source))

    async def set_subdomain_source_cache(self, root, source, hosts):
        self.cache[(root, source)] = list(hosts)

    async def add_subdomain_result(self, run_id, **values):
        existing = next((item for item in self.results if item[1]["hostname"] == values["hostname"]), None)
        if existing:
            existing[1].update({key: value for key, value in values.items() if value not in ("", None, [])})
            existing[1]["sources"] = sorted(set(existing[1]["sources"]) | set(values["sources"]))
            return False
        self.results.append((run_id, values))
        self.result_event.set()
        return True

    async def add_subdomain_results(self, run_id, rows):
        inserted = 0
        for item in rows:
            if await self.add_subdomain_result(run_id, **item):
                inserted += 1
        return inserted


class FastRepo(FakeRepo):
    def __init__(self):
        super().__init__()
        self.by_host = {}

    async def add_subdomain_results(self, run_id, rows):
        before = len(self.by_host)
        for row in rows:
            prior = self.by_host.setdefault(row["hostname"], {})
            prior.update({key: value for key, value in row.items() if value not in ("", None, [])})
        return len(self.by_host) - before


@pytest.mark.asyncio
async def test_every_observed_candidate_above_ten_thousand_is_verified(monkeypatch):
    hosts = {f"p{i:05d}.example.com" for i in range(10_021)}
    seen = []

    async def source(*args, **kwargs):
        return "fixture", hosts, ""

    async def wildcard(*args):
        return set()

    async def resolve(host):
        seen.append(host)
        return ResolvedHost(host, ["93.184.216.34"])

    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (("fixture", "collect_crtsh"),))
    monkeypatch.setattr(subdomains, "_call_source", source)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    repo = FastRepo()
    warnings = await subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"], {"passive": True, "brute_force": False, "http_probe": False}, lease_id=uuid4()
    )
    assert warnings == []
    assert len(seen) == len(hosts)
    assert set(repo.by_host) == hosts


@pytest.mark.asyncio
async def test_slow_http_does_not_block_dns_after_the_old_batch_boundary(monkeypatch):
    import asyncio
    reached_tail = asyncio.Event()
    release_http = asyncio.Event()
    hosts = {f"p{i:04d}.example.com" for i in range(601)}

    async def source(*args, **kwargs):
        return "fixture", hosts, ""

    async def wildcard(*args):
        return set()

    async def resolve(host):
        if host == "p0600.example.com":
            reached_tail.set()
        return ResolvedHost(host, ["93.184.216.34"])

    async def probe(client, resolved, root):
        if resolved.hostname == "p0000.example.com":
            await release_http.wait()
        return HttpProbe(f"https://{resolved.hostname}/", 200)

    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (("fixture", "collect_crtsh"),))
    monkeypatch.setattr(subdomains, "_call_source", source)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    repo = FastRepo()
    task = asyncio.create_task(subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"], {"passive": True, "brute_force": False}, lease_id=uuid4()
    ))
    try:
        await asyncio.wait_for(reached_tail.wait(), 2)
        assert not task.done()
    finally:
        release_http.set()
        await task
    assert set(repo.by_host) == hosts
    assert all(row["http_status"] == 200 for row in repo.by_host.values())


@pytest.mark.asyncio
async def test_source_limit_preserves_hosts_without_creating_complete_cache():
    repo = FakeRepo()

    async def source(*args):
        raise subdomains.IncompleteSource({"api.example.com"}, "more pages remain")

    async with httpx.AsyncClient() as client:
        name, hosts, error = await subdomains._call_source(repo, "limited", source, client, "example.com")
    assert hosts == {"api.example.com"}
    assert "[结果不完整]" in error
    assert repo.cache == {}


@pytest.mark.asyncio
async def test_legacy_source_cache_is_not_treated_as_complete():
    repo = FakeRepo()
    repo.cache[("example.com", "legacy")] = ["old.example.com"]

    async def source(*args):
        return {"fresh.example.com"}

    async with httpx.AsyncClient() as client:
        _, hosts, _ = await subdomains._call_source(repo, "legacy", source, client, "example.com")
    assert hosts == {"fresh.example.com"}


@pytest.mark.asyncio
async def test_429_never_uses_proxy_fallback(monkeypatch):
    calls = []
    monkeypatch.setattr(subdomains, "SOURCE_THROTTLE", subdomains._SourceThrottle())

    async def source(client, domain):
        calls.append(client)
        response = httpx.Response(429, request=httpx.Request("GET", "https://example.test"))
        response.raise_for_status()

    async with httpx.AsyncClient() as direct, httpx.AsyncClient() as proxy:
        _, _, error = await subdomains._call_source(FakeRepo(), "fixture", source, direct, "example.com", fallback_client=proxy)
        assert calls == [direct]
        assert "429" in error


@pytest.mark.asyncio
async def test_srv_targets_are_filtered_against_root_domain(monkeypatch):
    import dns.rrset
    from app.subdomain_engine.dns import system_resolver
    async def records(host, kind):
        return dns.rrset.from_text(host, 60, "IN", "SRV", "0 5 5060 sip.example.com.")
    monkeypatch.setattr(system_resolver(), "records", records)
    def handler(request):
        return httpx.Response(200, json={"Answer": [{"data": "0 5 5060 sip.example.com."}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_srv_records(client, "example.com") == {"sip.example.com"}


@pytest.mark.asyncio
async def test_native_dns_temporary_failure_is_retried(monkeypatch):
    import dns.exception
    from app.subdomain_engine.dns import SystemResolver
    resolver = SystemResolver()
    calls = 0
    async def resolve(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise dns.exception.Timeout()
        return None
    monkeypatch.setattr(resolver.resolver, "resolve", resolve)
    assert await resolver.records("api.example.com", "A") is None
    assert calls == 2


@pytest.mark.asyncio
async def test_native_dns_failure_is_distinct_from_nxdomain(monkeypatch):
    import dns.resolver
    from app.subdomain_engine.dns import SystemResolver
    resolver = SystemResolver()
    async def failed(*args, **kwargs):
        raise dns.resolver.NoNameservers()
    monkeypatch.setattr(resolver.resolver, "resolve", failed)
    with pytest.raises(subdomains.DNSLookupError):
        await resolver.resolve("api.example.com")
    assert resolver.cache == {}
    async def missing(*args, **kwargs):
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(resolver.resolver, "resolve", missing)
    assert await resolver.resolve("missing.example.com") is None


@pytest.mark.asyncio
async def test_native_dns_cancellation_stops_network_work(monkeypatch):
    import asyncio
    from app.subdomain_engine.dns import SystemResolver
    resolver = SystemResolver()
    cancelled = 0
    started = asyncio.Event()
    async def slow(*args, **kwargs):
        nonlocal cancelled
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled += 1
    monkeypatch.setattr(resolver.resolver, "resolve", slow)
    task = asyncio.create_task(resolver.resolve("queued.example.com"))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not resolver.inflight
    assert cancelled == 2


@pytest.mark.asyncio
async def test_completion_waits_for_periodic_flush_already_in_flight(monkeypatch):
    import asyncio
    write_started = asyncio.Event()
    probe_finished = asyncio.Event()
    release_write = asyncio.Event()

    class SlowRepo(FastRepo):
        async def add_subdomain_results(self, run_id, rows):
            write_started.set()
            await release_write.wait()
            return await super().add_subdomain_results(run_id, rows)

    async def wildcard(root):
        return set()

    async def resolve(host):
        return ResolvedHost(host, ["93.184.216.34"])

    async def probe(*args):
        await write_started.wait()
        probe_finished.set()
        return HttpProbe()

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("api",))
    monkeypatch.setattr(subdomains, "PROGRESS_INTERVAL_SECONDS", 0.005)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    repo = SlowRepo()
    task = asyncio.create_task(subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"], {"passive": False, "brute_force": True}, lease_id=uuid4()
    ))
    try:
        await asyncio.wait_for(probe_finished.wait(), 1)
        await asyncio.sleep(0.01)
        assert not task.done()
        release_write.set()
        assert await asyncio.wait_for(task, 1) == []
        assert set(repo.by_host) == {"api.example.com"}
    finally:
        release_write.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_collection_streams_resolved_results_and_filters_dictionary_wildcard(monkeypatch):
    async def crt(_client, _domain):
        return {"api.example.com", "passive.example.com"}

    async def cert(_client, _domain):
        return set()

    async def hacker(_client, _domain):
        return set()

    async def wildcard(_domain):
        return {"192.0.2.10"}

    async def resolve(hostname):
        if hostname in {"api.example.com", "passive.example.com"}:
            return ResolvedHost(hostname, ["93.184.216.34"])
        return ResolvedHost(hostname, ["192.0.2.10"])

    async def probe(_client, resolved, _root=None):
        return HttpProbe(f"https://{resolved.hostname}/", 200, "Example")

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www", "api"))
    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (
        ("crt.sh", "collect_crtsh"),
        ("CertSpotter", "collect_certspotter"),
        ("HackerTarget", "collect_hackertarget"),
    ))
    monkeypatch.setattr(subdomains, "collect_crtsh", crt)
    monkeypatch.setattr(subdomains, "collect_certspotter", cert)
    monkeypatch.setattr(subdomains, "collect_hackertarget", hacker)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    monkeypatch.setattr(subdomains, "generate_altdns_candidates", lambda *_args: set())

    repo = FakeRepo()
    warnings = await subdomains.collect_subdomains(
        repo,
        uuid4(),
        ["example.com"],
        {"passive": True, "brute_force": True, "http_probe": True},
        lease_id=uuid4(),
    )

    assert warnings == []
    names = {item[1]["hostname"] for item in repo.results}
    assert names == {"api.example.com", "passive.example.com"}
    assert all(item[1]["http_status"] == 200 for item in repo.results)
    assert repo.results[0][1]["sources"] == ["DNS字典", "crt.sh"]
    assert repo.progress[-1][0][4] == "completed"
    assert repo.progress[-1][0][1] >= 1
    assert repo.progress[-1][0][2] == 1


@pytest.mark.asyncio
async def test_passive_source_failure_is_warning_not_fatal(monkeypatch):
    async def broken(_client, _domain):
        raise httpx.ConnectError("offline")

    async def empty(_client, _domain):
        return set()

    async def unresolved(_hostname):
        return None

    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (
        ("crt.sh", "collect_crtsh"),
        ("CertSpotter", "collect_certspotter"),
        ("HackerTarget", "collect_hackertarget"),
    ))
    monkeypatch.setattr(subdomains, "collect_crtsh", broken)
    monkeypatch.setattr(subdomains, "collect_certspotter", empty)
    monkeypatch.setattr(subdomains, "collect_hackertarget", empty)
    monkeypatch.setattr(subdomains, "resolve_hostname", unresolved)
    monkeypatch.setattr(subdomains, "PASSIVE_ATTEMPTS", 1)

    repo = FakeRepo()
    warnings = await subdomains.collect_subdomains(
        repo,
        uuid4(),
        ["example.com"],
        {"passive": True, "brute_force": False, "http_probe": False},
        lease_id=uuid4(),
    )

    assert len(warnings) == 1
    assert "crt.sh" in warnings[0]
    assert repo.results == []


@pytest.mark.asyncio
async def test_passive_source_cache_avoids_duplicate_external_request():
    repo = FakeRepo()
    repo.cache[("example.com", f"{subdomains.SOURCE_CACHE_VERSION}:cached")] = ["api.example.com"]
    called = False

    async def source(_client, _domain):
        nonlocal called
        called = True
        return set()

    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(500))) as client:
        name, hosts, error = await subdomains._call_source(
            repo, "cached", source, client, "example.com"
        )

    assert (name, hosts, error) == ("cached", {"api.example.com"}, "")
    assert called is False


@pytest.mark.asyncio
async def test_dictionary_results_arrive_before_slow_passive_source(monkeypatch):
    release = __import__("asyncio").Event()

    async def slow(_client, _domain):
        await release.wait()
        return {"api.example.com"}

    async def resolve(hostname):
        return ResolvedHost(hostname, ["93.184.216.34"])

    async def no_wildcard(_domain):
        return set()

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (("slow", "collect_crtsh"),))
    monkeypatch.setattr(subdomains, "collect_crtsh", slow)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "_wildcard_ips", no_wildcard)
    monkeypatch.setattr(subdomains, "generate_altdns_candidates", lambda *_args: set())

    repo = FakeRepo()
    task = __import__("asyncio").create_task(subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"],
        {"passive": True, "brute_force": True, "http_probe": False},
        lease_id=uuid4(),
    ))
    await __import__("asyncio").wait_for(repo.result_event.wait(), 1)
    assert task.done() is False
    assert repo.results[0][1]["hostname"] == "www.example.com"
    release.set()
    assert await task == []
    assert {item[1]["hostname"] for item in repo.results} == {
        "www.example.com", "api.example.com"
    }


@pytest.mark.asyncio
async def test_http_probe_does_not_follow_redirect_to_private_address():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})

    resolved = ResolvedHost("safe.example.com", ["93.184.216.34"])
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False
    ) as client:
        result = await subdomains.probe_http(client, resolved)

    assert result == HttpProbe()
    assert requests == ["https://93.184.216.34/", "http://93.184.216.34/"]


def test_subdomain_options_require_a_discovery_method():
    from pydantic import ValidationError
    from app.models import SubdomainOptions
    with pytest.raises(ValidationError, match="至少启用一项"):
        SubdomainOptions(passive=False, brute_force=False, http_probe=True)


@pytest.mark.asyncio
async def test_passive_source_retries_once_before_warning(monkeypatch):
    repo = FakeRepo()
    attempts = 0

    async def flaky(_client, _domain):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ReadTimeout("slow")
        return {"api.example.com"}

    monkeypatch.setattr(subdomains, "PASSIVE_ATTEMPTS", 2)
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        name, hosts, error = await subdomains._call_source(
            repo, "flaky", flaky, client, "example.com"
        )

    assert (name, hosts, error) == ("flaky", {"api.example.com"}, "")
    assert attempts == 2
    assert repo.cache[("example.com", f"{subdomains.SOURCE_CACHE_VERSION}:flaky")] == ["api.example.com"]


@pytest.mark.asyncio
async def test_passive_only_result_is_kept_and_marked_as_wildcard(monkeypatch):
    async def passive(_client, _domain):
        return {"api.example.com"}

    async def wildcard(_domain):
        return {"203.0.113.10"}

    async def resolve(hostname):
        return ResolvedHost(hostname, ["203.0.113.10"])

    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (("passive", "collect_crtsh"),))
    monkeypatch.setattr(subdomains, "collect_crtsh", passive)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)

    repo = FakeRepo()
    warnings = await subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"],
        {"passive": True, "brute_force": False, "http_probe": False},
        lease_id=uuid4(),
    )

    assert warnings == []
    assert len(repo.results) == 1
    assert repo.results[0][1]["wildcard"] is True
    assert repo.results[0][1]["sources"] == ["passive"]


@pytest.mark.asyncio
async def test_certspotter_follows_bounded_next_pages():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        page = len(calls)
        headers = {}
        if page < 3:
            headers["link"] = f'<https://api.certspotter.com/v1/issuances?after={page}>; rel="next"'
        return httpx.Response(
            200,
            headers=headers,
            json=[{"dns_names": [f"page{page}.example.com"]}],
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await subdomains.collect_certspotter(client, "example.com")

    assert result == {"page1.example.com", "page2.example.com", "page3.example.com"}
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_commoncrawl_parses_json_lines_and_filters_hosts():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "index.commoncrawl.org" and request.url.path.endswith("collinfo.json"):
            return httpx.Response(200, json=[{"cdx-api": "https://index.commoncrawl.org/CC-index"}])
        return httpx.Response(
            200,
            text='{"url":"https://api.example.com/path"}\n{"url":"https://outside.test/"}\nhttps://mail.example.com/\n',
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await subdomains.collect_commoncrawl(client, "example.com")

    assert result == {"api.example.com", "mail.example.com"}


@pytest.mark.asyncio
async def test_commoncrawl_no_captures_is_not_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("collinfo.json"):
            return httpx.Response(200, json=[{"cdx-api": "https://index.commoncrawl.org/CC-index"}])
        return httpx.Response(404, json={"message": "No Captures found"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_commoncrawl(client, "no-captures.example") == set()


def test_altdns_generates_bounded_observed_name_variants():
    old_limit = subdomains.ALTDNS_CANDIDATE_LIMIT
    subdomains.ALTDNS_CANDIDATE_LIMIT = 20
    try:
        result = subdomains.generate_altdns_candidates(
            {"api-01.example.com", "portal.example.com"}, "example.com"
        )
    finally:
        subdomains.ALTDNS_CANDIDATE_LIMIT = old_limit

    assert len(result) <= 20
    assert "api-02.example.com" in result or "api-00.example.com" in result
    assert all(host.endswith(".example.com") for host in result)


@pytest.mark.asyncio
async def test_http_probe_returns_subdomains_found_in_response_body():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text='<html><title>Home</title><script src="https://static.example.com/app.js"></script></html>',
        )

    resolved = ResolvedHost("www.example.com", ["93.184.216.34"])
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False
    ) as client:
        result = await subdomains.probe_http(client, resolved, "example.com")

    assert result.title == "Home"
    assert result.discovered == ("static.example.com",)


@pytest.mark.asyncio
async def test_http_discovered_hosts_are_enqueued_for_dns_validation(monkeypatch):
    async def resolve(hostname):
        return ResolvedHost(hostname, ["93.184.216.34"])

    async def probe(_client, resolved, _root=None):
        if resolved.hostname == "www.example.com":
            return HttpProbe(
                f"https://{resolved.hostname}/", 200, "Home",
                discovered=("api.example.com",),
            )
        return HttpProbe(f"https://{resolved.hostname}/", 200, "API")

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", ())
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    monkeypatch.setattr(subdomains, "_wildcard_ips", lambda _domain: __import__("asyncio").sleep(0, result=set()))

    repo = FakeRepo()
    await subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"],
        {"passive": False, "brute_force": True, "deep_scan": False, "http_probe": True},
        lease_id=uuid4(),
    )

    assert {item[1]["hostname"] for item in repo.results} == {
        "www.example.com", "api.example.com"
    }


@pytest.mark.asyncio
async def test_rate_limited_source_is_not_retried_immediately(monkeypatch):
    calls = 0

    async def limited(_client, _domain):
        nonlocal calls
        calls += 1
        response = httpx.Response(429, headers={"retry-after": "30"})
        request = httpx.Request("GET", "https://source.invalid")
        raise httpx.HTTPStatusError("rate limited", request=request, response=response)

    monkeypatch.setattr(subdomains, "SOURCE_COOLDOWN_SECONDS", 60.0)
    monkeypatch.setattr(subdomains, "SOURCE_COOLDOWN_WAIT_SECONDS", 8.0)
    # Use a fresh throttle so this test is independent from other tests.
    throttle = subdomains._SourceThrottle()
    monkeypatch.setattr(subdomains, "SOURCE_THROTTLE", throttle)
    async with httpx.AsyncClient() as client:
        first = await subdomains._call_source(FakeRepo(), "rate-source", limited, client, "example.com")
        second = await subdomains._call_source(FakeRepo(), "rate-source", limited, client, "other.example.com")

    assert calls == 1
    assert first[1] == set()
    assert "429" in first[2]
    assert "暂停" in second[2]


@pytest.mark.asyncio
async def test_multiple_roots_are_processed_with_a_bounded_pool(monkeypatch):
    import asyncio

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    active = 0
    peak = 0

    async def resolve(hostname):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return ResolvedHost(hostname, ["93.184.216.34"])

    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "_wildcard_ips", lambda _root: asyncio.sleep(0, result=set()))

    class Repo(ProxyRepo):
        async def subdomain_result_count(self, _run_id):
            return 0

        async def update_subdomain_progress(self, *_args, **_kwargs):
            return None

        async def add_subdomain_result(self, _run_id, **values):
            return True

    await subdomains.collect_subdomains(
        Repo(),
        uuid4(),
        ["one.example", "two.example", "three.example", "four.example"],
        {"passive": False, "brute_force": True, "deep_scan": False, "http_probe": False},
        lease_id=uuid4(),
    )

    assert 1 < peak <= subdomains.ROOT_CONCURRENCY


@pytest.mark.asyncio
async def test_wildcard_dns_failure_is_isolated_to_one_root(monkeypatch):
    import asyncio

    roots = ["broken.example", *[f"healthy{i}.example" for i in range(7)]]
    checked = set()

    async def wildcard(root):
        checked.add(root)
        if root == "broken.example":
            raise subdomains.DNSLookupError(f"of-random.{root} DNS 暂时失败")
        await asyncio.sleep(0)
        return set()

    async def resolve(host):
        return ResolvedHost(host, ["93.184.216.34"])

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    repo = FakeRepo()
    warnings = await asyncio.wait_for(subdomains.collect_subdomains(
        repo, uuid4(), roots,
        {"passive": False, "brute_force": True, "http_probe": False}, lease_id=uuid4(),
    ), 2)

    assert checked == set(roots)
    assert {row["hostname"] for _, row in repo.results} == {f"www.{root}" for root in roots[1:]}
    assert len(warnings) == 1 and "[结果不完整]" in warnings[0] and "broken.example" in warnings[0]
    assert repo.progress[-1][0][1:3] == (len(roots), len(roots))


@pytest.mark.asyncio
async def test_cancelled_roots_are_not_counted_as_processed(monkeypatch):
    import asyncio

    entered = asyncio.Event()

    async def wildcard(root):
        entered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(subdomains, "ROOT_CONCURRENCY", 1)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    repo = FakeRepo()
    task = asyncio.create_task(subdomains.collect_subdomains(
        repo, uuid4(), ["one.example", "two.example", "three.example"],
        {"passive": False, "brute_force": True, "http_probe": False}, lease_id=uuid4(),
    ))
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 1)
    assert repo.progress and all(args[1] == 0 for args, _ in repo.progress)


@pytest.mark.asyncio
async def test_storage_failure_is_not_downgraded_to_a_dns_warning(monkeypatch):
    import asyncio

    async def resolve(host):
        return ResolvedHost(host, ["93.184.216.34"])

    class BrokenRepo(FakeRepo):
        async def add_subdomain_results(self, run_id, rows):
            raise RuntimeError("database write failed")

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "_wildcard_ips", lambda root: asyncio.sleep(0, result=set()))
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    with pytest.raises(RuntimeError, match="database write failed"):
        await asyncio.wait_for(subdomains.collect_subdomains(
            BrokenRepo(), uuid4(), ["one.example"],
            {"passive": False, "brute_force": True, "http_probe": False}, lease_id=uuid4(),
        ), 2)


@pytest.mark.asyncio
async def test_certspotter_resolves_relative_next_link():
    import asyncio

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        page = len(calls)
        headers = {}
        if page == 1:
            headers["link"] = '</v1/issuances?after=1&domain=example.com&expand=dns_names&include_subdomains=true>; rel="next"'
        return httpx.Response(
            200,
            headers=headers,
            json=[{"dns_names": [f"page{page}.example.com"]}],
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await subdomains.collect_certspotter(client, "example.com")

    assert result == {"page1.example.com", "page2.example.com"}
    assert calls[1].startswith("https://api.certspotter.com/v1/issuances?")


@pytest.mark.asyncio
async def test_passive_source_uses_proxy_fallback_after_direct_connect_failure():
    direct_calls = 0
    proxy_calls = 0

    def direct_handler(request: httpx.Request) -> httpx.Response:
        nonlocal direct_calls
        direct_calls += 1
        raise httpx.ConnectError("TLS path unavailable", request=request)

    def proxy_handler(request: httpx.Request) -> httpx.Response:
        nonlocal proxy_calls
        proxy_calls += 1
        return httpx.Response(200, json=[{"dns_names": ["api.example.com"]}])

    class Repo(ProxyRepo):
        async def get_subdomain_source_cache(self, _domain, _source):
            return None

        async def set_subdomain_source_cache(self, *_args):
            return None

    async def collect(client, domain):
        return await subdomains.collect_certspotter(client, domain)

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(direct_handler)) as direct,
        httpx.AsyncClient(transport=httpx.MockTransport(proxy_handler)) as proxy,
    ):
        name, hosts, error = await subdomains._call_source(
            Repo(), "CertSpotter", collect, direct, "example.com", fallback_client=proxy
        )

    assert name == "CertSpotter"
    assert hosts == {"api.example.com"}
    assert error == ""
    assert direct_calls == 1
    assert proxy_calls == 1


@pytest.mark.asyncio
async def test_new_passive_sources_parse_and_filter_results():
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host in {"jonlu.ca", "jldc.me"}:
            return httpx.Response(200, json=["api.example.com", "outside.test"])
        if host == "otx.alienvault.com":
            return httpx.Response(200, json={"passive_dns": [
                {"hostname": "cdn.example.com"},
                {"hostname": "unrelated.test"},
            ]})
        if host == "web.archive.org":
            return httpx.Response(200, json=[
                ["original"],
                ["https://mail.example.com/path"],
                ["https://outside.test/"],
            ])
        if host == "api.threatminer.org":
            return httpx.Response(200, json={"status": "ok", "data": ["vpn.example.com", "other.test"]})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_anubis(client, "example.com") == {"api.example.com"}
        assert await subdomains.collect_alienvault(client, "example.com") == {"cdn.example.com"}
        assert await subdomains.collect_wayback(client, "example.com") == {"mail.example.com"}
        assert await subdomains.collect_threatminer(client, "example.com") == {"vpn.example.com"}


@pytest.mark.asyncio
async def test_short_rate_limit_is_waited_instead_of_skipped(monkeypatch):
    calls = 0

    async def limited(_client, _domain):
        nonlocal calls
        calls += 1
        if calls == 1:
            response = httpx.Response(429, headers={"retry-after": "1"})
            request = httpx.Request("GET", "https://source.invalid")
            raise httpx.HTTPStatusError("rate limited", request=request, response=response)
        return {"api.example.com"}

    monkeypatch.setattr(subdomains, "SOURCE_COOLDOWN_SECONDS", 1.0)
    monkeypatch.setattr(subdomains, "SOURCE_COOLDOWN_WAIT_SECONDS", 2.0)
    monkeypatch.setattr(subdomains, "PASSIVE_ATTEMPTS", 2)
    throttle = subdomains._SourceThrottle()
    monkeypatch.setattr(subdomains, "SOURCE_THROTTLE", throttle)
    async def no_sleep(_seconds):
        return None
    monkeypatch.setattr(subdomains.asyncio, "sleep", no_sleep)
    async with httpx.AsyncClient() as client:
        first = await subdomains._call_source(FakeRepo(), "rate-source", limited, client, "example.com")
        second = await subdomains._call_source(FakeRepo(), "rate-source", limited, client, "other.example.com")

    assert first[1] == set()
    assert "429" in first[2]
    assert second[1] == {"api.example.com"}
    assert calls == 2


@pytest.mark.asyncio
async def test_dictionary_wildcard_skips_http_probe(monkeypatch):
    probes = []

    async def resolve(hostname):
        return ResolvedHost(hostname, ["203.0.113.10"])

    async def probe(_client, resolved, _root=None):
        probes.append(resolved.hostname)
        return HttpProbe(f"https://{resolved.hostname}/", 200, "Wildcard")

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", ())
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    monkeypatch.setattr(subdomains, "_wildcard_ips", lambda _domain: __import__("asyncio").sleep(0, result={"203.0.113.10"}))

    repo = FakeRepo()
    await subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"],
        {"passive": False, "brute_force": True, "deep_scan": False, "http_probe": True},
        lease_id=uuid4(),
    )

    assert probes == []
    assert repo.results == []



@pytest.mark.asyncio
async def test_optional_source_failure_keeps_discovered_hosts(monkeypatch):
    async def broken(_client, _domain):
        raise httpx.ConnectError("offline")

    async def empty(_client, _domain):
        return set()

    async def resolve(hostname):
        if hostname == "www.example.com":
            return ResolvedHost(hostname, ["93.184.216.34"])
        return None

    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "PASSIVE_SOURCES", (("CertSpotter", "collect_certspotter"),))
    monkeypatch.setattr(subdomains, "collect_certspotter", broken)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "PASSIVE_ATTEMPTS", 1)
    monkeypatch.setattr(subdomains, "_wildcard_ips", lambda _domain: __import__("asyncio").sleep(0, result=set()))
    monkeypatch.setattr(subdomains, "generate_altdns_candidates", lambda *_args: set())

    repo = FakeRepo()
    warnings = await subdomains.collect_subdomains(
        repo, uuid4(), ["example.com"],
        {"passive": True, "brute_force": True, "deep_scan": False, "http_probe": False},
        lease_id=uuid4(),
    )

    assert warnings and "CertSpotter" in warnings[0]
    assert {item[1]["hostname"] for item in repo.results} == {"www.example.com"}



def test_optional_source_notes_do_not_mark_successful_runs_partial():
    def finish_status(discovered: int, warnings: list[str]) -> str:
        return "succeeded" if discovered or not warnings else "partial"

    assert finish_status(1, ["example.com · CertSpotter：网络连接失败"]) == "succeeded"
    assert finish_status(0, ["example.com · CertSpotter：网络连接失败"]) == "partial"
    assert finish_status(0, []) == "succeeded"



@pytest.mark.asyncio
async def test_web_metadata_ssl_error_is_not_fatal(monkeypatch):
    async def resolve(_hostname):
        return ResolvedHost("example.com", ["93.184.216.34"])

    def handler(_request: httpx.Request) -> httpx.Response:
        raise ssl.SSLError("tlsv13 alert certificate required")

    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await subdomains.collect_web_metadata(client, "example.com") == set()


@pytest.mark.asyncio
async def test_same_source_is_serialized_across_roots(monkeypatch):
    active = 0
    maximum = 0
    throttle = subdomains._SourceThrottle()
    monkeypatch.setattr(subdomains, "SOURCE_THROTTLE", throttle)
    monkeypatch.setattr(subdomains, "SOURCE_MIN_INTERVALS", {"CertSpotter": 0.0})

    async def collect(_client, _domain):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await __import__("asyncio").sleep(0.05)
        active -= 1
        return {"api.example.com"}

    async with httpx.AsyncClient() as client:
        first, second = await __import__("asyncio").gather(
            subdomains._call_source(FakeRepo(), "CertSpotter", collect, client, "a.example"),
            subdomains._call_source(FakeRepo(), "CertSpotter", collect, client, "b.example"),
        )

    assert maximum == 1
    assert first[1] == {"api.example.com"}
    assert second[1] == {"api.example.com"}


@pytest.mark.asyncio
async def test_collect_subdomains_uses_bounded_worker_pool_on_large_domain_batch(monkeypatch):
    import asyncio
    from app.subdomain_engine import pipeline as engine

    active = 0
    peak = 0
    created_pipelines = 0
    roots = [f"root{i}.example" for i in range(40)]

    class CountingPipeline(engine.StreamingPipeline):
        def __init__(self, *args, **kwargs):
            nonlocal created_pipelines
            created_pipelines += 1
            super().__init__(*args, **kwargs)

    async def resolve(hostname):
        return ResolvedHost(hostname, ["93.184.216.34"])

    async def wildcard(root):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        return set()

    monkeypatch.setattr(subdomains, "ROOT_CONCURRENCY", 3)
    monkeypatch.setattr(subdomains, "COMMON_PREFIXES", ("www",))
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "_wildcard_ips", wildcard)
    monkeypatch.setattr(engine, "StreamingPipeline", CountingPipeline)

    repo = FakeRepo()
    warnings = await subdomains.collect_subdomains(
        repo,
        uuid4(),
        roots,
        {"passive": False, "brute_force": True, "deep_scan": False, "http_probe": False},
        lease_id=uuid4(),
    )
    assert warnings == []
    assert 1 < peak <= 3
    assert created_pipelines == len(roots)
    assert len(repo.results) == len(roots)
    assert repo.progress[-1][0][1:3] == (len(roots), len(roots))
