"""Offline API parser matrix, native DNS and continuous pipeline regression."""
import asyncio
from dataclasses import replace
import io
import json
import time
from types import SimpleNamespace
from uuid import uuid4
import zipfile

import dns.message
import dns.name
import dns.resolver
import dns.rrset
import httpx
import pytest

from app import subdomains
from app.subdomain_engine.base import CandidateBatch, SourceFailure
from app.subdomain_engine.catalog import CATALOG, get_spec
from app.subdomain_engine.collectors import names_from
from app.subdomain_engine.dictionaries import dictionary_words
from app.subdomain_engine.dns import SystemResolver, ResolvedHost, identify_cdn
from app.subdomain_engine.pipeline import StreamingPipeline
from app.subdomain_engine.registry import get_collector
from app.subdomain_engine.transport import CollectorContext, auth_scope


HOST = "api.example.com"
FIXTURES = {
    "crtsh": [{"name_value": HOST + "\noutside.test", "common_name": HOST}],
    "certspotter": [{"dns_names": [HOST, "outside.test"]}],
    "hackertarget": HOST + ",93.184.216.34\noutside.test,1.1.1.1",
    "rapiddns": "<table><td>api.example.com</td></table>",
    "ip138": '<p><a href="/">api.example.com</a></p>',
    "chaziyu": "<table><td>api.example.com</td></table>",
    "urlscan": {"results": [{"page": {"domain": HOST}}], "has_more": False},
    "wayback": [["original"], ["https://api.example.com/a"]],
    "robtex": '{"rrname":"api.example.com","rrtype":"A"}\n',
    "myssl": {"code": 0, "data": [{"domain": HOST}]},
    "racent": {"code": 0, "data": {"total_pages": 1, "list": [{"dnsnames": [HOST]}]}},
    "fofa": {"error": False, "size": 1, "results": [[HOST]]},
    "hunter": {"code": 200, "data": {"total": 1, "arr": [{"domain": HOST}]}},
    "quake": {"code": 0, "data": [{"domain": HOST}], "meta": {"pagination": {"total": 1}}},
    "zoomeye": {"code": 60000, "data": [{"domain": HOST}], "total": 1},
    "shodan": {"subdomains": ["api"], "more": False},
    "censys": {"result": {"hits": [{"host": {"dns": {"names": [HOST]}}}]}},
    "securitytrails": {"subdomains": ["api"]},
    "virustotal": {"data": [{"id": HOST}], "links": {}},
    "chaos": {"subdomains": ["api"]},
    "fullhunt": {"hosts": [HOST]},
    "github": {"items": [{"text_matches": [{"fragment": "https://api.example.com/"}]}], "total_count": 1},
    "cloudflare": {"success": True, "result": [{"name": HOST}], "result_info": {"total_count": 1, "total_pages": 1}},
    "netlas": {"items": [{"data": {"domain": HOST}}], "count": 1},
    "leakix": [{"subdomain": HOST}],
    "bevigil": {"subdomains": [HOST]},
    "otx": {"passive_dns": [{"hostname": HOST}], "has_next": False},
    "dnsdumpster": {"a": [{"host": HOST}], "total": 1},
    "threatbook": {"response_code": 0, "data": {"sub_domains": [HOST], "total": 1}},
    "chinaz": {"Result": [HOST], "Total": 1},
    "dnsdb": '{"cond":"begin"}\n{"obj":{"rrname":"api.example.com.","rdata":["1.1.1.1"]}}\n{"cond":"succeeded"}\n',
    "circl": '{"rrname":"api.example.com","rdata":"1.1.1.1"}\n',
    "binaryedge": {"events": [HOST], "total": 1},
}


def credential_values(sid):
    return {f["name"]: "a" * 32 if f["name"] == "zone_id" else "user@example.com" if f["name"] in {"email", "username"}
            else "standard" if f["name"] == "base_url" else "synthetic-key"
            for f in get_spec(sid).credential_fields}


def response_for(request, data):
    return httpx.Response(200, text=data, request=request) if isinstance(data, str) else httpx.Response(200, json=data, request=request)


@pytest.mark.asyncio
@pytest.mark.parametrize("sid", FIXTURES)
async def test_every_active_http_adapter_parses_fixture(sid):
    calls = []
    def handler(request):
        calls.append(request)
        if sid == "cloudflare" and not request.url.path.endswith("dns_records"):
            return httpx.Response(200, json={"success": True, "result": {"name": "example.com"}})
        return response_for(request, FIXTURES[sid])
    spec = replace(get_spec(sid), min_interval_seconds=0)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = CollectorContext(spec, client, credential_values(sid))
        batches = [b async for b in get_collector(sid).collect(ctx, "example.com")]
    assert set().union(*(set(b.names) for b in batches)) == {HOST}
    assert all(b.complete for b in batches)
    assert len(calls) >= 1
    if sid == "hunter":
        assert "start_time" not in calls[0].url.params and "end_time" not in calls[0].url.params
        assert calls[0].url.params["is_web"] == "3"


@pytest.mark.asyncio
@pytest.mark.parametrize("sid", [s for s, spec in CATALOG.items() if spec.auth_mode == "required"])
async def test_every_required_key_adapter_missing_key_never_requests(sid):
    def forbidden(request):
        pytest.fail("missing key must not leave the process")
    async with httpx.AsyncClient(transport=httpx.MockTransport(forbidden)) as client:
        ctx = CollectorContext(get_spec(sid), client, {})
        assert [b async for b in get_collector(sid).collect(ctx, "example.com")] == []
        assert (await get_collector(sid).test(ctx, "credentials")).status == "skipped"
        assert (await get_collector(sid).test(ctx, "connectivity")).status == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("sid", FIXTURES)
@pytest.mark.parametrize("status", [401, 403, 429])
async def test_all_http_adapters_classify_http_failures_safely(sid, status):
    spec = replace(get_spec(sid), min_interval_seconds=0)
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(status, text="do-not-echo-key", headers={"x-limited-for": "123"}))) as client:
        ctx = CollectorContext(spec, client, credential_values(sid))
        with pytest.raises(SourceFailure) as exc:
            _ = [b async for b in get_collector(sid).collect(ctx, "example.com")]
    assert exc.value.code == ("RATE_LIMITED" if status == 429 else "AUTH_FAILED")
    assert "do-not-echo-key" not in str(exc.value)
    if status == 429:
        assert exc.value.retry_after >= 123


@pytest.mark.asyncio
@pytest.mark.parametrize("sid", ["fofa", "hunter", "quake", "zoomeye", "threatbook", "myssl", "racent"])
async def test_http_200_business_error_is_not_empty_success(sid):
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"error": True, "code": 999, "errmsg": "secret-never-echo"}))) as client:
        ctx = CollectorContext(get_spec(sid), client, credential_values(sid))
        with pytest.raises(SourceFailure):
            _ = [b async for b in get_collector(sid).collect(ctx, "example.com")]


@pytest.mark.asyncio
@pytest.mark.parametrize("sid", ["rapiddns", "ip138", "chaziyu", "crtsh", "certspotter", "netlas"])
async def test_captcha_200_is_failure(sid):
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, text="<html>captcha 人机验证</html>"))) as client:
        ctx = CollectorContext(get_spec(sid), client, credential_values(sid))
        with pytest.raises(SourceFailure):
            _ = [b async for b in get_collector(sid).collect(ctx, "example.com")]


@pytest.mark.asyncio
async def test_certspotter_pages_are_yielded_before_requesting_next_and_cross_origin_blocked():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=[{"dns_names": [f"p{len(calls)}.example.com"]}],
                              headers={"link": '<https://evil.invalid/page?key=synthetic-key>; rel="next"'})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = CollectorContext(replace(get_spec("certspotter"), min_interval_seconds=0), client, {"api_key": "synthetic-key"})
        iterator = get_collector("certspotter").collect(ctx, "example.com")
        assert (await anext(iterator)).names == ("p1.example.com",) and len(calls) == 1
        with pytest.raises(SourceFailure) as exc:
            await anext(iterator)
        assert exc.value.code == "UNSAFE_URL" and len(calls) == 1


@pytest.mark.asyncio
async def test_fofa_does_not_stop_at_legacy_three_page_limit():
    def handler(req):
        page = int(req.url.params["page"])
        return httpx.Response(200, json={"size": 5, "results": [[f"p{page}.example.com"]]})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = CollectorContext(replace(get_spec("fofa"), min_interval_seconds=0), client, {"api_key": "fixture"})
        batches = [b async for b in get_collector("fofa").collect(ctx, "example.com")]
    assert len(batches) == 5 and batches[-1].complete and not batches[-1].cursor


@pytest.mark.asyncio
async def test_chaos_dataset_only_matching_project_and_web_metadata_pins_ip(monkeypatch):
    compressed = io.BytesIO()
    with zipfile.ZipFile(compressed, "w") as archive:
        archive.writestr("../../unsafe-path.txt", "api.example.com\noutside.test\n")
    def handler(request):
        if request.url.path.endswith("index.json"):
            return httpx.Response(200, json=[{"domains": ["example.com"], "URL": "https://chaos-data.projectdiscovery.io/example.zip"},
                {"domains": ["outside.test"], "URL": "https://chaos-data.projectdiscovery.io/outside.zip"}])
        assert request.url.path.endswith("example.zip")
        return httpx.Response(200, content=compressed.getvalue())
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = CollectorContext(replace(get_spec("chaos_dataset"), min_interval_seconds=0), client)
        batches = [b async for b in get_collector("chaos_dataset").collect(ctx, "example.com")]
    assert [b.names for b in batches] == [(HOST,)]
    class Resolver:
        async def resolve(self, host):
            return ResolvedHost(host, ["93.184.216.34"])
    def web_handler(request):
        assert request.url.host == "93.184.216.34"
        assert request.headers["Host"] == "example.com"
        assert request.extensions["sni_hostname"] == "example.com"
        return httpx.Response(200, text="api.example.com", headers={"content-security-policy": "img-src cdn.example.com"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(web_handler)) as client:
        ctx = CollectorContext(replace(get_spec("web_metadata"), min_interval_seconds=0), client, resolver=Resolver())
        batches = [b async for b in get_collector("web_metadata").collect(ctx, "example.com")]
    assert len(batches) == 4 and set(batches[0].names) == {HOST, "cdn.example.com"}


def answer(host, kind, value, ttl=2, cname=None):
    host = host.rstrip(".") + "."
    query = dns.message.make_query(host, kind)
    response = dns.message.make_response(query)
    if cname:
        response.answer.append(dns.rrset.from_text(host, ttl, "IN", "CNAME", cname))
    response.answer.append(dns.rrset.from_text(cname or host, ttl, "IN", kind, value))
    response = dns.message.from_wire(response.to_wire())
    return dns.resolver.Answer(dns.name.from_text(host), dns.rdatatype.from_text(kind), dns.rdataclass.IN, response)


@pytest.mark.asyncio
async def test_system_dns_parallel_singleflight_ttl_cname_and_negative_cache(monkeypatch):
    resolver = SystemResolver()
    calls = []
    active, peak = 0, 0
    async def resolve(host, kind, **kwargs):
        nonlocal active, peak
        calls.append((host, kind))
        assert kwargs["search"] is False
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        if host.startswith("missing"):
            raise dns.resolver.NXDOMAIN()
        return answer(host, kind, "93.184.216.34" if kind == "A" else "2606:2800:220:1:248:1893:25c8:1946", cname="cdn.cloudfront.net.")
    monkeypatch.setattr(resolver.resolver, "resolve", resolve)
    values = await asyncio.gather(*(resolver.resolve(HOST) for _ in range(20)))
    assert len(calls) == 2 and peak == 2 and len(values[0].ips) == 2
    assert values[0].cname_chain == ("cdn.cloudfront.net",) and values[0].ttl == 2
    assert identify_cdn(values[0]) == {"is_cdn": True, "provider": "Amazon CloudFront", "confidence": "high"}
    assert not identify_cdn(ResolvedHost(HOST, ["1.1.1.1"], "evilcloudfront.net"))["is_cdn"]
    await resolver.resolve(HOST)
    assert len(calls) == 2
    resolver.cache[HOST] = (time.monotonic() - 1, values[0])
    await resolver.resolve(HOST)
    assert len(calls) == 4
    assert await resolver.resolve("missing.example.com") is None
    assert await resolver.resolve("missing.example.com") is None
    assert len(calls) == 6


@pytest.mark.asyncio
async def test_root_and_nested_wildcard_detection_is_conservative(monkeypatch):
    resolver = SystemResolver()
    probes = []
    async def resolve(host):
        probes.append(host)
        if host.endswith(".nested.example.com"):
            return ResolvedHost(host, ["1.1.1.1"], "wild.cdn.invalid")
        return None
    monkeypatch.setattr(resolver, "resolve", resolve)
    reason = await resolver.wildcard_reason(ResolvedHost("api.nested.example.com", ["1.1.1.1"]), "example.com")
    assert reason == "system_dns:3-probe:nested.example.com" and len(probes) == 6
    assert await resolver.wildcard_reason(ResolvedHost("real.nested.example.com", ["1.1.1.1", "8.8.8.8"]), "example.com") is None
    assert len(probes) == 6


@pytest.mark.asyncio
async def test_dns_records_and_srv_use_system_resolver_and_zero_http():
    queries = []
    class Resolver:
        async def records(self, name, kind):
            queries.append((name, kind))
            return dns.rrset.from_text(name, 60, "IN", "SRV", "0 0 443 api.example.com.")
    for sid in ("dns_records", "srv_records"):
        ctx = CollectorContext(get_spec(sid), None, resolver=Resolver())
        batches = [b async for b in get_collector(sid).collect(ctx, "example.com")]
        assert all(b.requests == 0 and b.names == (HOST,) for b in batches)
        assert ctx.requests == 0
    assert len(queries) == 26


class PipelineRepo:
    def __init__(self):
        self.rows, self.first = {}, asyncio.Event()
    async def add_subdomain_results(self, run, rows):
        inserted = 0
        for row in rows:
            key = row["hostname"]
            inserted += key not in self.rows
            self.rows[key] = {"id": self.rows.get(key, {}).get("id", len(self.rows)+1), **row}
        self.first.set()
        return inserted
    async def subdomain_http_page(self, run, root, cursor, limit):
        return [r for r in self.rows.values() if r["id"] > cursor][:limit]


@pytest.mark.asyncio
async def test_continuous_pipeline_no_source_or_http_queue_barrier_and_no_loss(monkeypatch):
    repo, release, tail = PipelineRepo(), asyncio.Event(), asyncio.Event()
    dns_seen = set()
    async def resolve(host):
        dns_seen.add(host)
        if host == "late.example.com":
            tail.set()
        return ResolvedHost(host, ["93.184.216.34"])
    async def wildcard(*args):
        return None
    async def probe(client, resolved, root):
        await release.wait()
        return subdomains.HttpProbe(f"https://{resolved.hostname}/", 200, "OK")
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    pipeline = StreamingPipeline(repo, uuid4(), "example.com", {"brute_force": False}, uuid4(),
                                  resolver=SimpleNamespace(wildcard_reason=wildcard))
    async def first():
        await pipeline.emit((f"p{i}.example.com" for i in range(6000)), "first")
    async def later():
        await repo.first.wait()
        await pipeline.emit(["late.example.com", "p0.example.com", "evil-example.com", "example.com", "1.1.1.1"], "second")
    task = asyncio.create_task(pipeline.run([first, later]))
    try:
        await asyncio.wait_for(tail.wait(), 2)
        assert not task.done() and len(dns_seen) == 6001
        await asyncio.sleep(0.02)
        assert len(repo.rows) >= 5800 and pipeline.http_queue.qsize() == 128
    finally:
        release.set()
        await asyncio.wait_for(task, 5)
    assert len(repo.rows) == 6001 and len(dns_seen) == 6001
    assert repo.rows["p0.example.com"]["sources"] == ["first", "second"]
    assert all(r["http_status"] == 200 for r in repo.rows.values())


def test_catalog_retired_never_dispatches_and_dictionary_tiers():
    for sid, spec in CATALOG.items():
        if spec.availability == "retired":
            with pytest.raises(SourceFailure):
                get_collector(sid)
    small, medium, large = (set(dictionary_words(t)) for t in ("small", "medium", "large"))
    assert set(subdomains.COMMON_PREFIXES) <= small < medium < large
    assert 150 <= len(small) <= 300 and 1500 <= len(medium) <= 2500 and len(large) >= 5000
    assert auth_scope({}) == "anonymous" and auth_scope({"api_key": "fixture"}) != auth_scope({})


@pytest.mark.asyncio
async def test_reclaimed_run_does_not_skip_existing_id_with_pending_dns(monkeypatch):
    from app.subdomain_engine.pipeline import HostState
    repo = PipelineRepo()
    await repo.add_subdomain_results(uuid4(), [{"hostname": HOST, "root_domain": "example.com", "sources": ["old"],
        "ips": ["93.184.216.34"], "canonical_name": "", "http_status": None}])
    async def resolve(host):
        await asyncio.sleep(0.04)
        return ResolvedHost(host, ["93.184.216.34"])
    async def wildcard(*args):
        return None
    probes = []
    async def probe(client, resolved, root):
        probes.append(resolved.hostname)
        return subdomains.HttpProbe(f"https://{resolved.hostname}", 200)
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    monkeypatch.setattr(subdomains, "probe_http", probe)
    pipeline = StreamingPipeline(repo, uuid4(), "example.com", {"brute_force": False}, uuid4(),
                                 resolver=SimpleNamespace(wildcard_reason=wildcard))
    # Reproduce the ordering of a producer queuing a known persisted name
    # before the HTTP feeder's first SELECT on a reclaimed lease.
    await pipeline.emit([HOST], "old")
    await asyncio.wait_for(pipeline.run([]), 2)
    assert probes == [HOST] and repo.rows[HOST]["http_status"] == 200
