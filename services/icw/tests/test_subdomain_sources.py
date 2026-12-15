"""Credential trust boundary and the frozen source REST contract, all offline."""
import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timezone
import json
from dataclasses import replace
from uuid import uuid4

from cryptography.fernet import Fernet
import httpx
import pytest

from app import main
from app.repository import Repository
from app.subdomain_sources import (SubdomainSourceService, credentials_fernet, decrypt_credentials,
                                   encrypt_credentials, default_settings)
from app.subdomain_engine.base import SourceFailure, SourceTestResult
from app.subdomain_engine.catalog import CATALOG, get_spec
from app.subdomain_engine.transport import CollectorContext, proxy_routes
from app.subdomain_engine.registry import get_collector


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_KEY", Fernet.generate_key().decode())


class SourceRepo:
    def __init__(self):
        self.rows, self.legacy, self.telemetry, self.saved = {}, {}, [], []
        self.run_id = uuid4()

    async def get_subdomain_source_settings(self, sid):
        return deepcopy(self.rows.get(sid))

    async def migrate_legacy_subdomain_credentials(self, sid):
        row = default_settings(get_spec(sid))
        old = self.legacy.pop(sid, {})
        row.update(public_values={k: v for k, v in old.items() if k != "api_key"},
                   credentials_ciphertext=encrypt_credentials(sid, {"api_key": old["api_key"]}) if old.get("api_key") else None,
                   revision=1)
        self.rows[sid] = row
        return deepcopy(row)

    async def save_subdomain_source_settings(self, row, revision):
        if self.rows.get(row["source_id"], {}).get("revision", 0) != revision:
            return None
        row = {**deepcopy(row), "revision": revision + 1, "updated_at": datetime.now(timezone.utc)}
        self.rows[row["source_id"]] = row
        self.saved.append(row)
        return deepcopy(row)

    async def save_subdomain_source_test(self, sid, revision, result):
        row = self.rows.get(sid, default_settings(get_spec(sid)))
        if row["revision"] != revision:
            return False
        row["last_test"] = {**result, "persisted": True}
        self.rows[sid] = row
        return True

    async def get_runtime_config(self):
        return {"manual_proxies": [dict(id=uuid4(), host="proxy.invalid", port=8080, scheme="http",
             enabled=True, status="ok", region="cn", username="", password="")], "proxy_pool_nodes": []}

    async def get_subdomain_run(self, run_id):
        return {"id": run_id} if run_id == self.run_id else None

    async def subdomain_run_sources(self, run_id):
        return self.telemetry

    get_hunter_api_key = Repository.get_hunter_api_key


@pytest.fixture
def repo(monkeypatch):
    instance = SourceRepo()
    monkeypatch.setattr(main, "repo", instance)
    return instance


def test_fernet_authenticated_source_binding_and_corruption():
    ciphertext = encrypt_credentials("hunter", {"api_key": "synthetic-hunter-key"})
    assert b"synthetic-hunter-key" not in ciphertext
    assert decrypt_credentials("hunter", ciphertext) == {"api_key": "synthetic-hunter-key"}
    for sid, token in (("fofa", ciphertext), ("hunter", b"broken"), ("hunter", ciphertext[:-4])):
        with pytest.raises(SourceFailure) as error:
            decrypt_credentials(sid, token)
        assert error.value.code == "CREDENTIALS_CORRUPTED"
        assert "synthetic-hunter-key" not in str(error.value)


def test_production_key_required_and_explicit_stable_dev_file(monkeypatch, tmp_path):
    monkeypatch.delenv("SUBDOMAIN_CREDENTIALS_KEY")
    monkeypatch.delenv("SUBDOMAIN_CREDENTIALS_KEY_FILE", raising=False)
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_ENV", "production")
    with pytest.raises(SourceFailure, match="SUBDOMAIN_CREDENTIALS_KEY"):
        credentials_fernet()
    path = tmp_path / "private.key"
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_ENV", "test")
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_DEV_KEY_FILE", str(path))
    token = credentials_fernet().encrypt(b"stable")
    assert credentials_fernet().decrypt(token) == b"stable"
    assert path.stat().st_mode & 0o777 == 0o600
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_KEY_FILE", str(path))
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_ENV", "production")
    assert credentials_fernet().decrypt(token) == b"stable"


@pytest.mark.asyncio
async def test_patch_preserves_key_rejects_clear_and_has_no_readback(repo, caplog):
    service = SubdomainSourceService(repo)
    source = await service.patch("fofa", {"enabled": True, "credentials": {"api_key": "sensitive-fixture", "email": "user@example.com"}})
    revision = source["revision"]
    source = await service.patch("fofa", {"proxy_mode": "cn_pool"}, f'"{revision}"')
    assert source["configured"] and source["public_values"] == {"email": "user@example.com"}
    assert decrypt_credentials("fofa", repo.rows["fofa"]["credentials_ciphertext"])["api_key"] == "sensitive-fixture"
    assert "sensitive-fixture" not in json.dumps(source, default=str)
    assert "credentials_ciphertext" not in source
    for invalid in ("", " ", None, "****", "****last", "••••", "abc\nsensitive-fixture", 123, {"token": "sensitive-fixture"}):
        with pytest.raises(SourceFailure) as exc:
            await service.patch("fofa", {"credentials": {"api_key": invalid}})
        assert exc.value.code == "VALIDATION_ERROR"
        assert "sensitive-fixture" not in str(exc.value)
    assert "sensitive-fixture" not in caplog.text
    with pytest.raises(SourceFailure) as exc:
        await service.patch("fofa", {"enabled": False}, str(revision))
    assert exc.value.code == "REVISION_CONFLICT"
    cleared = await service.clear("fofa", str(source["revision"]))
    assert cleared["cleared_fields"] == ["api_key"]
    assert cleared["source"]["enabled"] and not cleared["source"]["configured"]
    assert cleared["source"]["public_values"] == {"email": "user@example.com"}
    revision = cleared["source"]["revision"]
    assert (await service.clear("fofa"))["source"]["revision"] == revision
    assert (await service.clear("fofa", include_public=True))["source"]["public_values"] == {}


@pytest.mark.asyncio
async def test_hunter_single_truth_legacy_and_explicit_clear_never_resurrect(repo):
    repo.legacy["hunter"] = {"api_key": "legacy-fixture"}
    assert await repo.get_hunter_api_key() == "legacy-fixture"
    assert "hunter" not in repo.legacy
    service = SubdomainSourceService(repo)
    await service.patch("hunter", {"credentials": {"api_key": "new-fixture"}})
    assert await repo.get_hunter_api_key() == "new-fixture"
    await service.legacy_update(fofa_email="", hunter_key="")
    assert await repo.get_hunter_api_key() == ""
    await service.legacy_update(fofa_email="", hunter_key="legacy-write-fixture")
    assert await repo.get_hunter_api_key() == "legacy-write-fixture"
    assert (await service.load("hunter"))[1]["enabled"]
    with pytest.raises(SourceFailure):
        await service.patch("hunter", {"proxy_mode": "pool"})


@pytest.mark.asyncio
async def test_new_routes_validation_revision_catalog_and_telemetry(repo):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        catalog = await client.get("/api/v1/settings/subdomain-sources")
        assert catalog.status_code == 200
        data = catalog.json()
        assert data["catalog_version"] == "2026.12.7"
        assert data["policy"]["secret_readback"] == "configured_only"
        assert set(CATALOG) == {s["id"] for s in data["items"]}
        base = "/api/v1/settings/subdomain-sources/hunter"
        response = await client.patch(base, json={"enabled": True, "credentials": {"api_key": "route-secret-fixture"}})
        assert response.status_code == 200
        revision = response.json()["revision"]
        assert "route-secret-fixture" not in response.text
        response = await client.patch(base, headers={"If-Match": '"0"'}, json={"enabled": False})
        assert response.status_code == 412 and response.json()["error"]["code"] == "REVISION_CONFLICT"
        for body in ({"credentials": {"api_key": None}}, {"credentials": "route-secret-fixture"},
                     {"bad-secret-field": "route-secret-fixture"}, {"enabled": "route-secret-fixture"}):
            response = await client.patch(base, json=body)
            assert response.status_code == 422 and "route-secret-fixture" not in response.text
            assert "input" not in response.text
        response = await client.post(base + "/test", json={"mode": "route-secret-fixture"})
        assert response.status_code == 422 and "route-secret-fixture" not in response.text
        response = await client.delete(base + "/credentials", headers={"If-Match": f'"{revision}"'})
        assert response.status_code == 200 and response.json()["cleared_fields"] == ["api_key"]
        response = await client.post(base + "/test", json={"mode": "credentials"})
        assert response.status_code == 200 and response.json()["status"] == "skipped"
        response = await client.post("/api/v1/settings/subdomain-sources/test-batch", json={"source_ids": ["hunter", "fofa"], "mode": "credentials"})
        assert response.status_code == 200 and response.json()["skipped"] == 2
        assert (await client.get(f"/api/v1/subdomain-runs/{repo.run_id}/sources")).json()["items"] == []
        assert (await client.get(f"/api/v1/subdomain-runs/{uuid4()}/sources")).status_code == 404
        response = await client.patch("/api/v1/settings/subdomain-sources/anubis", json={"enabled": True})
        assert response.status_code == 404
        assert (await client.patch("/api/v1/settings/subdomain-sources/no-such-source", json={})).status_code == 404
        repo.rows["hunter"]["credentials_ciphertext"] = b"damaged"
        response = await client.get("/api/v1/settings/subdomain-sources")
        assert response.status_code == 200
        items = {item["id"]: item for item in response.json()["items"]}
        assert not items["hunter"]["configured"]
        assert items["hunter"]["credential_error"]["code"] == "CREDENTIALS_CORRUPTED"
        assert items["hunter"]["blocked_reason"] == "credentials_corrupted"
        # The damage is scoped to hunter; a free source is still listed normally.
        assert items["crtsh"]["credential_error"] is None
        response = await client.delete("/api/v1/settings/subdomain-sources/hunter/credentials")
        assert response.status_code == 200 and response.json()["cleared_fields"] == ["api_key"]
        assert repo.rows["hunter"]["credentials_ciphertext"] is None


@pytest.mark.asyncio
async def test_temporary_tests_no_write_stale_tests_no_overwrite_and_batch_limit(repo, monkeypatch):
    import app.subdomain_sources as module
    service = SubdomainSourceService(repo)
    await service.patch("hunter", {"credentials": {"api_key": "saved-fixture"}})
    seen, active, maximum = [], 0, 0
    @asynccontextmanager
    async def context(spec, config, values, *args, **kwargs):
        seen.append(dict(values))
        yield object()
    class Collector:
        async def test(self, ctx, mode, allow):
            nonlocal active, maximum
            active += 1
            maximum = max(maximum, active)
            await asyncio.sleep(0.01)
            active -= 1
            return SourceTestResult(ok=True, status="ok")
    monkeypatch.setattr(module, "source_context", context)
    monkeypatch.setattr(module, "get_collector", lambda _: Collector())
    result = await service.test("hunter", {"mode": "credentials", "credentials": {"api_key": "temporary-fixture"}})
    assert result["ok"] and not result["persisted"]
    assert seen[-1]["api_key"] == "temporary-fixture"
    assert await repo.get_hunter_api_key() == "saved-fixture"
    assert repo.rows["hunter"]["last_test"] is None
    result = await service.test("hunter", {"mode": "credentials"})
    assert result["persisted"] and repo.rows["hunter"]["last_test"]["ok"]
    result = await service.test_batch({"source_ids": [s for s, spec in CATALOG.items() if spec.auth_mode == "none" and spec.availability != "retired"][:10]})
    assert maximum <= 5 and result["ok"] == len(result["items"])
    class RacingCollector:
        async def test(self, *args):
            await service.patch("hunter", {"credentials": {"api_key": "raced-fixture"}})
            return SourceTestResult(ok=True, status="ok")
    monkeypatch.setattr(module, "get_collector", lambda _: RacingCollector())
    result = await service.test("hunter", {"mode": "credentials"})
    assert not result["persisted"] and repo.rows["hunter"]["last_test"] is None


@pytest.mark.asyncio
async def test_quota_guard_and_transport_error_logs_are_secret_safe(caplog):
    caplog.set_level("DEBUG")
    spec = get_spec("censys")
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(401, text="synthetic-secret"))) as client:
        ctx = CollectorContext(spec, client, {"token": "synthetic-secret"})
        result = await get_collector("censys").test(ctx, "credentials", False)
        assert result.status == "skipped" and ctx.requests == 0
        with pytest.raises(SourceFailure) as exc:
            await ctx.get("https://api.platform.censys.io/v3/global/search?key=synthetic-secret")
        assert exc.value.code == "AUTH_FAILED" and "synthetic-secret" not in str(exc.value)
        assert "synthetic-secret" not in caplog.text


def test_region_transport_never_treats_unknown_as_china():
    config = {"manual_proxies": [dict(host="a.invalid", port=80, enabled=True, status="ok")]}
    assert proxy_routes(config, "pool")
    assert not proxy_routes(config, "cn_pool")
    config["manual_proxies"][0]["region_hint"] = "cn"
    assert proxy_routes(config, "cn_pool")


@pytest.mark.asyncio
async def test_free_only_selection_anonymous_and_custom_scope(repo):
    service = SubdomainSourceService(repo)
    await service.patch("netlas", {"enabled": True, "credentials": {"api_key": "netlas-fixture"}})
    await service.patch("hunter", {"enabled": True, "credentials": {"api_key": "hunter-fixture"}})
    selected, _ = await service.select({"source_selection": {"mode": "free_only"}})
    assert "netlas" in selected and "hunter" not in selected
    assert "web_metadata" not in selected
    selected, _ = await service.select({"source_selection": {"mode": "custom", "source_ids": ["ip138"]}})
    assert selected == ["ip138"]
    selected, _ = await service.select({"checks": "web_metadata"})
    assert "web_metadata" in selected


def test_source_selection_options_backward_compatible_and_reject_retired():
    from app.models import SubdomainRunRequest
    old = SubdomainRunRequest(domains=["example.com"], options={"passive": True, "http_probe": False})
    assert old.options.dictionary == "small"
    assert old.options.brute_force and old.options.deep_scan
    request = SubdomainRunRequest(domains=["child.example.com"], source_selection={"mode": "custom", "source_ids": ["crtsh"]}, dictionary="medium", checks="web_metadata")
    assert request.options.dictionary == "medium" and request.options.source_selection.source_ids == ["crtsh"]
    assert not request.options.brute_force and not request.options.http_probe and not request.options.deep_scan
    with pytest.raises(ValueError):
        SubdomainRunRequest(domains=["example.com"], options={"source_selection": {"mode": "custom", "source_ids": ["anubis"]}})


@pytest.mark.asyncio
async def test_legacy_put_empty_string_clears_but_omission_preserves(monkeypatch):
    class LegacyRepo(SourceRepo):
        update_subdomain_api_settings = Repository.update_subdomain_api_settings
        async def get_runtime_config(self):
            return {"manual_proxies": [], "proxy_pool_nodes": [],
                    "subdomain_api": await SubdomainSourceService(self).legacy_settings()}
    repo = LegacyRepo()
    monkeypatch.setattr(main, "repo", repo)
    service = SubdomainSourceService(repo)
    await service.patch("hunter", {"enabled": True, "credentials": {"api_key": "legacy-route-fixture"}})
    await service.patch("fofa", {"enabled": True, "credentials": {"api_key": "fofa-route-fixture", "email": "user@example.com"}})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.put("/api/v1/settings/subdomain-api", json={"fofa_email": "user@example.com"})
        assert response.status_code == 200 and await repo.get_hunter_api_key() == "legacy-route-fixture"
        assert response.json()["subdomain_api"]["has_hunter_key"]
        response = await client.put("/api/v1/settings/subdomain-api", json={"fofa_email": "user@example.com", "hunter_key": "", "fofa_key": ""})
        assert response.status_code == 200
        assert not response.json()["subdomain_api"]["has_hunter_key"]
        assert not response.json()["subdomain_api"]["has_fofa_key"]
        assert await repo.get_hunter_api_key() == ""
        assert "route-fixture" not in response.text


@pytest.mark.asyncio
async def test_new_result_filters_forwarded_even_with_cursor(monkeypatch):
    class Pool:
        def __init__(self):
            self.queries = []
        async def fetch(self, sql, *args):
            self.queries.append((sql, args))
            return []
        async def fetchrow(self, sql, *args):
            self.queries.append((sql, args))
            return dict(all_count=0, web_count=0, wildcard_count=0, filtered_count=0)
    pool = Pool()
    await Repository(pool, None).subdomain_results(uuid4(), 20, after_id=10, source="crtsh", http_alive="alive")
    assert pool.queries[0][1][-2:] == ("crtsh", "alive")
    assert "sources ? $6" in pool.queries[0][0]
    assert pool.queries[1][1][-2:] == ("crtsh", "alive")


def test_manual_proxy_region_is_explicit_optional_and_unknown_by_default():
    from app.models import ManualProxyRequest
    assert ManualProxyRequest(proxy_url="http://proxy.invalid:8080").region_hint is None
    assert ManualProxyRequest(proxy_url="http://proxy.invalid:8080", region_hint="cn").region_hint == "cn"
    with pytest.raises(ValueError):
        ManualProxyRequest(proxy_url="http://proxy.invalid:8080", region_hint="inferred-cn")


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_second_page", [False, True])
async def test_production_registry_pipeline_streams_cache_and_structured_partial(monkeypatch, fail_second_page):
    import app.subdomain_engine.pipeline as engine
    from app import subdomains
    from app.subdomain_engine.dns import ResolvedHost
    class EngineRepo(SourceRepo):
        def __init__(self):
            super().__init__()
            self.cache, self.results, self.stats, self.progress = {}, {}, {}, []
        async def get_subdomain_source_cache(self, root, scope):
            return self.cache.get((root, scope))
        async def set_subdomain_source_cache(self, root, scope, names, **kwargs):
            self.cache[root, scope] = names
        async def record_subdomain_source(self, run, root, sid, stats, *, lease_id):
            self.stats[root, sid] = deepcopy(stats)
        async def set_subdomain_source_selection(self, *args, **kwargs):
            pass
        async def add_subdomain_results(self, run, rows):
            count = 0
            for row in rows:
                count += row["hostname"] not in self.results
                self.results[row["hostname"]] = deepcopy(row)
            return count
        async def update_subdomain_progress(self, *args, **kwargs):
            self.progress.append(args)
    class Resolver:
        async def wildcard_reason(self, *args):
            return None
    seen = []
    def handler(request):
        seen.append(request)
        if request.url.host == "api.certspotter.com":
            page = "after" in request.url.params
            if page and fail_second_page:
                return httpx.Response(503)
            return httpx.Response(200, json=[{"dns_names": ["second.example.com" if page else "first.example.com"]}],
                headers={} if page else {"link": '</v1/issuances?after=1>; rel="next"'})
        assert request.headers["Authorization"] == "Bearer production-key-fixture"
        return httpx.Response(200, json={"items": [{"data": {"domain": "first.example.com"}}], "count": 1})
    @asynccontextmanager
    async def context(spec, config, creds, repo, resolver, proxy_mode):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            yield CollectorContext(replace(spec, min_interval_seconds=0), client, creds, resolver=resolver)
    async def resolve(host):
        return ResolvedHost(host, ["93.184.216.34"])
    monkeypatch.setattr(engine, "source_context", context)
    monkeypatch.setattr(engine, "system_resolver", lambda: Resolver())
    monkeypatch.setattr(subdomains, "resolve_hostname", resolve)
    repo = EngineRepo()
    await SubdomainSourceService(repo).patch("netlas", {"credentials": {"api_key": "production-key-fixture"}})
    options = {"passive": True, "brute_force": False, "http_probe": False,
               "source_selection": {"mode": "custom", "source_ids": ["certspotter", "netlas"]}}
    notes = await engine.collect_subdomains(repo, repo.run_id, ["example.com"], options, lease_id=uuid4())
    assert notes.incomplete is fail_second_page
    assert repo.results["first.example.com"]["sources"] == ["certspotter", "netlas"]
    assert repo.stats["example.com", "certspotter"]["requests"] == 2
    if fail_second_page:
        assert repo.stats["example.com", "certspotter"]["status"] == "partial"
        assert not any(":certspotter:" in key[1] for key in repo.cache)
    else:
        assert set(repo.results) == {"first.example.com", "second.example.com"}
        assert repo.stats["example.com", "certspotter"]["status"] == "complete"
        seen.clear()
        await engine.collect_subdomains(repo, repo.run_id, ["example.com"], options, lease_id=uuid4())
        assert seen == [] and repo.stats["example.com", "certspotter"]["cache_hit"]


@pytest.mark.asyncio
async def test_repository_migration_encrypted_atomic_and_hunter_pool_bridge():
    class Transaction:
        def __init__(self, pool):
            self.pool = pool
        async def __aenter__(self):
            await self.pool.lock.acquire()
            self.before = deepcopy((self.pool.legacy, self.pool.rows))
        async def __aexit__(self, kind, exc, tb):
            if kind:
                self.pool.legacy, self.pool.rows = self.before
            self.pool.lock.release()
    class Pool:
        def __init__(self):
            self.lock, self.rows = asyncio.Lock(), {}
            self.legacy = {"hunter_key": "original-hunter-fixture", "fofa_key": "original-fofa-fixture", "fofa_email": "user@example.com"}
        def acquire(self):
            return self
        def transaction(self):
            return Transaction(self)
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
        async def fetchrow(self, query, *args):
            if "FROM proxy_pool_settings" in query:
                return {"fetch_interval_seconds": 10}
            if "FROM subdomain_api_settings" in query:
                return deepcopy(self.legacy)
            if "SELECT * FROM subdomain_source_settings" in query:
                return deepcopy(self.rows.get(args[0]))
            if "INSERT INTO subdomain_source_settings" in query:
                sid, enabled, proxy_mode, public, token, revision = args
                assert b"original-hunter-fixture" not in (token or b"")
                assert b"original-fofa-fixture" not in (token or b"")
                self.rows[sid] = {**default_settings(get_spec(sid)), "enabled": enabled, "proxy_mode": proxy_mode,
                    "public_values": json.loads(public), "credentials_ciphertext": token,
                    "revision": 1, "credential_revision": revision}
                return deepcopy(self.rows[sid])
            raise AssertionError(query)
        async def execute(self, query, *args):
            if "SET hunter_key=''" in query:
                self.legacy["hunter_key"] = ""
            elif "SET fofa_key=''" in query:
                self.legacy.update(fofa_key="", fofa_email="")
            else:
                raise AssertionError(query)
    pool = Pool()
    repo = Repository(pool, None)
    assert await asyncio.gather(repo.get_hunter_api_key(), repo.get_hunter_api_key()) == ["original-hunter-fixture"] * 2
    assert pool.legacy["hunter_key"] == ""
    assert (await repo.get_proxy_pool_settings())["hunter_key"] == "original-hunter-fixture"
    _, _, values = await SubdomainSourceService(repo).load("fofa")
    assert values == {"email": "user@example.com", "api_key": "original-fofa-fixture"}
    assert pool.legacy["fofa_key"] == "" and pool.legacy["fofa_email"] == ""


@pytest.mark.asyncio
async def test_test_deadline_is_strict_and_result_error_is_safe(repo, monkeypatch):
    import app.subdomain_sources as module
    real_timeout = asyncio.timeout
    durations = []
    def short_timeout(seconds):
        durations.append(seconds)
        return real_timeout(0.01)
    @asynccontextmanager
    async def context(*args, **kwargs):
        yield object()
    class Slow:
        async def test(self, *args):
            await asyncio.Event().wait()
    monkeypatch.setattr(module, "source_context", context)
    monkeypatch.setattr(module, "get_collector", lambda _: Slow())
    monkeypatch.setattr(module.asyncio, "timeout", short_timeout)
    result = await SubdomainSourceService(repo).test("crtsh", {"mode": "connectivity"})
    assert durations == [10] and not result["ok"] and result["error"]["code"] == "TIMEOUT"


@pytest.mark.asyncio
async def test_missing_master_key_never_breaks_catalog_legacy_or_selection(monkeypatch, repo):
    service = SubdomainSourceService(repo)
    await service.patch("hunter", {"enabled": True, "credentials": {"api_key": "unreadable-fixture"}})
    monkeypatch.delenv("SUBDOMAIN_CREDENTIALS_KEY", raising=False)
    monkeypatch.delenv("SUBDOMAIN_CREDENTIALS_KEY_FILE", raising=False)
    monkeypatch.setenv("SUBDOMAIN_CREDENTIALS_ENV", "production")

    catalog = await service.list()
    assert catalog["items"] and len(catalog["items"]) == len(CATALOG)
    hunter = next(item for item in catalog["items"] if item["id"] == "hunter")
    assert not hunter["configured"]
    assert hunter["credential_error"]["code"] == "CREDENTIALS_KEY_UNAVAILABLE"
    assert hunter["blocked_reason"] == "credentials_key_unavailable"
    assert next(item for item in catalog["items"] if item["id"] == "crtsh")["credential_error"] is None

    legacy = await service.legacy_settings()
    assert legacy["hunter_key"] == "" and legacy["fofa_key"] == ""
    assert legacy["credential_error"]["code"] == "CREDENTIALS_KEY_UNAVAILABLE"

    config = await repo.get_runtime_config()
    selected, skipped = await service.select(
        {"source_selection": {"mode": "custom", "source_ids": ["hunter", "crtsh"]}}, config
    )
    assert "hunter" not in selected and "crtsh" in selected
    assert {"source_id": "hunter", "reason": "credentials_key_unavailable"} in skipped


@pytest.mark.asyncio
async def test_select_reuses_loaded_config_and_single_source_failure_is_isolated(monkeypatch, repo):
    service = SubdomainSourceService(repo)
    await service.patch("netlas", {"enabled": True, "credentials": {"api_key": "select-fixture"}})
    config = await repo.get_runtime_config()
    calls = 0

    async def unexpected():
        nonlocal calls
        calls += 1
        raise AssertionError("select must reuse the caller's runtime config")

    monkeypatch.setattr(repo, "get_runtime_config", unexpected)
    selected, skipped = await service.select(
        {"source_selection": {"mode": "custom", "source_ids": ["netlas"]}}, config
    )
    assert selected == ["netlas"] and skipped == [] and calls == 0

    original = SubdomainSourceService.load_safe
    seen = 0

    async def flaky(instance, source_id):
        nonlocal seen
        if source_id == "netlas":
            seen += 1
            if seen == 2:
                spec = get_spec(source_id)
                return spec, default_settings(spec), {}, SourceFailure(
                    "CREDENTIALS_CORRUPTED", "凭证密文损坏、主密钥不匹配或来源绑定无效，请恢复密钥或重新配置")
        return await original(instance, source_id)

    monkeypatch.setattr(SubdomainSourceService, "load_safe", flaky)

    class PipelineRepo(SourceRepo):
        def __init__(self):
            super().__init__()
            self.stats, self.progress = [], []

        async def set_subdomain_source_selection(self, *args, **kwargs):
            pass

        async def record_subdomain_source(self, run_id, root, source_id, stats, *, lease_id):
            self.stats.append((root, source_id, dict(stats)))

        async def update_subdomain_progress(self, *args, **kwargs):
            self.progress.append(args)

    runtime = PipelineRepo()
    options = {"passive": True, "brute_force": False, "http_probe": False,
               "source_selection": {"mode": "custom", "source_ids": ["netlas"]}}
    from app.subdomain_engine import pipeline as engine
    notes = await engine.collect_subdomains(
        runtime, runtime.run_id, ["example.com"], options, lease_id=uuid4())
    assert notes.incomplete
    assert any("netlas" in note for note in notes)
    failed = next(stats for root, sid, stats in runtime.stats if sid == "netlas" and stats["status"] == "failed")
    assert failed["error"]["code"] == "CREDENTIALS_CORRUPTED"
    assert runtime.progress and runtime.progress[-1][-1] == "completed"


def test_catalog_descriptions_are_product_copy_not_development_notes():
    markers = ("本轮", "直连", "国内代理 A", "需页面结构断言", "验证分页后再默认启用", "待核验")
    for spec in CATALOG.values():
        description = spec.description
        assert not any(marker in description for marker in markers), (spec.id, description)
        assert description.strip() and description == description.strip()


def test_http_log_filter_never_labels_proxy_or_hunter_requests_as_subdomain(caplog):
    import logging
    from app.subdomain_engine import transport
    caplog.set_level(logging.INFO)
    logging.getLogger("httpx").info('HTTP Request: GET https://proxy.test/list?token=synthetic-secret')
    assert "HTTP 请求" in caplog.text
    assert "子域名" not in caplog.text
    assert "synthetic-secret" not in caplog.text
    caplog.clear()
    token = transport._http_log_scope.set("子域名来源")
    try:
        logging.getLogger("httpx").info('HTTP Request: GET https://api.example.test/?key=synthetic-secret')
    finally:
        transport._http_log_scope.reset(token)
    assert "子域名来源 HTTP 请求" in caplog.text
    assert "synthetic-secret" not in caplog.text


@pytest.mark.asyncio
async def test_subdomain_run_accepts_unbounded_domains_and_source_run_ids(repo, monkeypatch):
    class RunRepo(SourceRepo):
        def __init__(self):
            super().__init__()
            self.runs = {}
            self.icp_domains = []

        async def get_run(self, run_id):
            return {"id": run_id, "keyword": "测试企业"}

        async def icp_domains_for_runs(self, run_ids):
            return list(self.icp_domains)

        async def create_subdomain_run(self, domains, source_run_ids, options, title=""):
            rid = uuid4()
            row = {
                "id": rid,
                "title": title,
                "domains": list(domains),
                "source_run_ids": list(source_run_ids),
                "options": dict(options),
                "status": "queued",
                "phase": "queued",
                "attempts": 0,
                "progress": 0,
                "total": len(domains),
                "discovered": 0,
                "warnings": [],
                "error": None,
                "created_at": datetime.now(timezone.utc),
                "started_at": None,
                "finished_at": None,
                "selected_sources": [],
                "skipped_sources": [],
            }
            self.runs[rid] = row
            return row

        async def get_subdomain_run(self, run_id):
            return self.runs.get(run_id)

        async def list_subdomain_runs(self, limit, offset):
            all_rows = list(self.runs.values())
            return all_rows[offset:offset + limit], len(all_rows)

        async def set_subdomain_source_selection(self, run_id, selected, skipped, *, lease_id=None):
            if run_id in self.runs:
                self.runs[run_id]["selected_sources"] = selected
                self.runs[run_id]["skipped_sources"] = skipped

    run_repo = RunRepo()
    monkeypatch.setattr(main, "repo", run_repo)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        for count in (301, 1500):
            domains = [f"root-{i}.example.com" for i in range(count)]
            resp = await client.post("/api/v1/subdomain-runs", json={"domains": domains})
            assert resp.status_code == 201, resp.text
            payload = resp.json()
            assert payload["domain_count"] == count
            assert len(payload["domains"]) == count

        run_repo.icp_domains = [f"icp-{i}.com" for i in range(1500)]
        icp_ids = [str(uuid4()) for _ in range(60)]
        resp_icp = await client.post("/api/v1/subdomain-runs", json={"source_run_ids": icp_ids})
        assert resp_icp.status_code == 201, resp_icp.text
        assert resp_icp.json()["domain_count"] == 1500

        listed = await client.get("/api/v1/subdomain-runs")
        assert listed.status_code == 200
        first_item = next(item for item in listed.json()["items"] if item["domain_count"] == 1500)
        assert len(first_item["domains"]) == 20

        detail = await client.get(f"/api/v1/subdomain-runs/{first_item['id']}")
        assert detail.status_code == 200
        assert detail.json()["domain_count"] == 1500
        assert len(detail.json()["domains"]) == 1500


@pytest.mark.asyncio
async def test_run_sources_pagination_filtering_and_summary(repo):
    repo.telemetry = [
        {"root_domain": "alpha.example.com", "source_id": "crtsh", "status": "complete",
         "candidate_count": 12, "pages": 1, "requests": 1, "cache_hit": False, "elapsed_ms": 120},
        {"root_domain": "beta_100%.example.com", "source_id": "anubis", "status": "complete",
         "candidate_count": 5, "pages": 1, "requests": 1, "cache_hit": False, "elapsed_ms": 80},
        {"root_domain": "gamma.example.com", "source_id": "crtsh", "status": "failed",
         "candidate_count": 0, "pages": 0, "requests": 1, "cache_hit": False, "elapsed_ms": 50},
        {"root_domain": "delta.example.com", "source_id": "hunter", "status": "skipped",
         "candidate_count": 0, "pages": 0, "requests": 0, "cache_hit": False, "elapsed_ms": 0},
        {"root_domain": "epsilon.example.com", "source_id": "crtsh", "status": "running",
         "candidate_count": 2, "pages": 1, "requests": 1, "cache_hit": False, "elapsed_ms": 30},
        {"root_domain": "zeta.example.com", "source_id": "fofa", "status": "pending",
         "candidate_count": 0, "pages": 0, "requests": 0, "cache_hit": False, "elapsed_ms": 0},
    ]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        page1 = await client.get(f"/api/v1/subdomain-runs/{repo.run_id}/sources?limit=2&offset=0")
        assert page1.status_code == 200
        body = page1.json()
        assert body["total"] == 6
        assert body["limit"] == 2 and body["offset"] == 0
        assert [row["root_domain"] for row in body["items"]] == ["alpha.example.com", "beta_100%.example.com"]
        assert body["summary"] == {
            "total_rows": 6, "succeeded": 2, "partial": 0, "failed": 1,
            "running": 1, "skipped": 1, "queued": 1, "cancelled": 0,
        }

        filtered = await client.get(
            f"/api/v1/subdomain-runs/{repo.run_id}/sources",
            params={"status": "succeeded", "source_id": "crtsh"},
        )
        assert filtered.status_code == 200
        assert filtered.json()["total"] == 1
        assert filtered.json()["items"][0]["root_domain"] == "alpha.example.com"
        assert filtered.json()["summary"]["total_rows"] == 6

        search_q = await client.get(
            f"/api/v1/subdomain-runs/{repo.run_id}/sources",
            params={"q": "BETA_100%"},
        )
        assert search_q.status_code == 200
        assert search_q.json()["total"] == 1
        assert search_q.json()["items"][0]["root_domain"] == "beta_100%.example.com"

        bad_status = await client.get(
            f"/api/v1/subdomain-runs/{repo.run_id}/sources",
            params={"status": "bogus"},
        )
        assert bad_status.status_code == 422


@pytest.mark.asyncio
async def test_subdomain_sse_progress_payload_slimmed_for_large_domain_lists(monkeypatch):
    from contextlib import asynccontextmanager

    run_id = uuid4()
    large_domains = [f"d{i}.example.com" for i in range(1500)]
    run_row = {
        "id": run_id,
        "title": "大批量测试 1500 个主域名",
        "domains": large_domains,
        "source_run_ids": [],
        "options": {"passive": True, "brute_force": False, "deep_scan": False, "http_probe": False},
        "status": "succeeded",
        "phase": "completed",
        "attempts": 1,
        "progress": 1500,
        "total": 1500,
        "discovered": 42,
        "warnings": [],
        "error": None,
        "created_at": datetime.now(timezone.utc),
        "started_at": datetime.now(timezone.utc),
        "finished_at": datetime.now(timezone.utc),
        "selected_sources": ["crtsh"],
        "skipped_sources": [],
    }

    class SseRepo(SourceRepo):
        async def get_subdomain_run(self, rid):
            return run_row if rid == run_id else None

        async def subdomain_events_after(self, rid, cursor, limit):
            return []

    @asynccontextmanager
    async def noop_sub(_channel, _rid):
        yield None

    monkeypatch.setattr(main, "repo", SseRepo())
    monkeypatch.setattr(main, "_subscribe_run_events", noop_sub)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        resp = await client.get(f"/api/v1/subdomain-runs/{run_id}/events")
    assert resp.status_code == 200
    events = {}
    current_event = None
    for line in resp.text.splitlines():
        if line.startswith("event: "):
            current_event = line.split(": ", 1)[1]
        elif line.startswith("data: ") and current_event:
            events[current_event] = json.loads(line.split(": ", 1)[1])
    assert "progress" in events and "done" in events
    for event_name in ("progress", "done"):
        payload = events[event_name]
        assert payload["domain_count"] == 1500
        assert len(payload["domains"]) == 20
        assert payload["discovered"] == 42
        assert payload["status"] == "succeeded"
