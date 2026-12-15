"""Continuous source -> bounded DNS -> durable results -> bounded HTTP flow."""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import httpx

from app.concurrency import gather_cancel_on_error, shared_semaphore, supervise
from app.repository import LeaseLost
from .base import SourceFailure
from .catalog import get_spec
from .collectors import candidate
from .dictionaries import dictionary_words
from .dns import DNSLookupError, ResolvedHost, identify_cdn, system_resolver
from .registry import get_collector
from .transport import auth_scope, proxy_routes, source_context


class CollectionWarnings(list):
    def __init__(self):
        super().__init__()
        self.incomplete = False


def dynamic_http_concurrency(active_routes) -> int:
    """Four workers per healthy tunnel, bounded by the process safety cap."""
    return min(160, max(1, len(set(active_routes)) * 4))


@dataclass
class HostState:
    sources: set
    resolved: object = None
    probe: object = None
    wildcard_reason: str | None = None
    dns_done: bool = False
    http_scheduled: bool = False


class StreamingPipeline:
    def __init__(self, repo, run_id, root, options, lease_id, *, api=None, resolver=None, probe_client=None, active_routes=()):
        from app import subdomains
        self.api = api or subdomains
        self.repo, self.run_id, self.root, self.options, self.lease_id = repo, run_id, root, options, lease_id
        self.resolver = resolver or system_resolver()
        self.probe_client = probe_client
        self.http_concurrency = dynamic_http_concurrency(active_routes)
        self.dns_queue = asyncio.Queue(maxsize=4096)
        self.http_queue = asyncio.Queue(maxsize=128)
        self.hosts = {}
        self.pending = {}
        self.write_lock = asyncio.Lock()
        self.dns_done, self.feeder_done = asyncio.Event(), asyncio.Event()
        self.http_caught_up = asyncio.Event()
        self.http_enabled = options.get("http_probe", True)
        self.warnings = CollectionWarnings()
        self.inserted = 0
        self.stats = {"candidates": 0, "resolved": 0, "dns_errors": 0, "http_done": 0, "filtered_wildcard": 0}

    async def emit(self, names, source):
        for raw in names:
            host = candidate(raw, self.root)
            if not host:
                continue
            state = self.hosts.get(host)
            if state:
                if source not in state.sources:
                    state.sources.add(source)
                    if state.resolved:
                        self.persist(host, state)
                continue
            self.hosts[host] = HostState({source})
            self.stats["candidates"] += 1
            await self.dns_queue.put(host)

    def persist(self, host, state):
        if not state.resolved:
            return
        if state.wildcard_reason and not state.sources - {"DNS字典", "AltDNS", "dictionary", "altdns"}:
            return
        resolved, probe = state.resolved, state.probe
        self.pending[host] = {
            "root_domain": self.root, "hostname": host, "ips": resolved.ips,
            "canonical_name": resolved.canonical_name, "wildcard": bool(state.wildcard_reason),
            "wildcard_reason": state.wildcard_reason, "cdn": identify_cdn(resolved),
            "http_url": probe.url if probe else "", "http_status": probe.status if probe else None,
            "title": probe.title if probe else "", "sources": sorted(state.sources),
        }

    async def flush(self):
        async with self.write_lock:
            if not self.pending:
                return
            rows = list(self.pending.values())
            self.pending.clear()
            for offset in range(0, len(rows), 200):
                batch = rows[offset:offset+200]
                if hasattr(self.repo, "add_subdomain_results"):
                    self.inserted += await self.repo.add_subdomain_results(self.run_id, batch)
                else:
                    for row in batch:
                        self.inserted += bool(await self.repo.add_subdomain_result(self.run_id, **row))

    async def dns_worker(self):
        semaphore = shared_semaphore("subdomain:system_dns", 128)
        while True:
            host = await self.dns_queue.get()
            try:
                state = self.hosts[host]
                async with semaphore:
                    try:
                        # The facade remains injectable for existing callers;
                        # its default resolver is the native async resolver.
                        state.resolved = await self.api.resolve_hostname(host)
                        if state.resolved:
                            if self.options.get("_legacy_collectors"):
                                ips = self.options.get("_legacy_wildcard_ips", set())
                                state.wildcard_reason = f"system_dns:3-probe:{self.root}" if ips and set(state.resolved.ips).issubset(ips) else None
                            else:
                                state.wildcard_reason = await self.resolver.wildcard_reason(state.resolved, self.root)
                    except DNSLookupError as exc:
                        self.stats["dns_errors"] += 1
                        self.warnings.incomplete = True
                        state.resolved = None
                        if self.stats["dns_errors"] == 1:
                            self.warnings.append(f"{self.root}：系统 DNS {exc.code}，存在待验证候选")
                state.dns_done = True
                if state.resolved:
                    self.stats["resolved"] += 1
                    self.persist(host, state)
                if len(self.pending) >= 200:
                    await self.flush()
            finally:
                self.dns_queue.task_done()

    async def http_feeder(self):
        cursor = 0
        durable = hasattr(self.repo, "subdomain_http_page")
        while True:
            if durable:
                rows = await self.repo.subdomain_http_page(self.run_id, self.root, cursor, 128)
                for row in rows:
                    state = self.hosts.get(row["hostname"])
                    if state is None:
                        state = self.hosts[row["hostname"]] = HostState(set(row["sources"] or []),
                            ResolvedHost(row["hostname"], list(row["ips"]), row["canonical_name"]), dns_done=True)
                    if not state.dns_done:
                        # On a reclaimed run this persisted ID can precede a
                        # fresh in-flight DNS check. Do not move the durable
                        # cursor past it and lose its eventual enrichment.
                        await asyncio.sleep(0.01)
                        break
                    cursor = max(cursor, row["id"])
                    if state.resolved and not state.http_scheduled:
                        state.http_scheduled = True
                        await self.http_queue.put(row["hostname"])
            else:
                # Compatibility repositories use existing HostState storage,
                # without allocating a second unbounded HTTP backlog queue.
                rows = [host for host, state in self.hosts.items() if state.dns_done and state.resolved and not state.http_scheduled
                        and (not state.wildcard_reason or state.sources - {"DNS字典", "AltDNS"})][:128]
                for host in rows:
                    self.hosts[host].http_scheduled = True
                    await self.http_queue.put(host)
            if not rows and self.dns_done.is_set():
                self.feeder_done.set()
                return
            if not rows:
                self.http_caught_up.set()
                await asyncio.sleep(0.02)

    async def http_worker(self):
        # The shared cap covers all roots/runs; each run sizes workers from
        # its healthy tunnels and each transport also limits entry connections.
        semaphore = shared_semaphore("subdomain:http", self.api.HTTP_CONCURRENCY)
        while True:
            host = await self.http_queue.get()
            try:
                state = self.hosts[host]
                try:
                    async with semaphore:
                        state.probe = await self.api.probe_http(self.probe_client, state.resolved, self.root)
                except LeaseLost:
                    raise
                except Exception as exc:
                    # HTTP enrichment must not cancel independent passive
                    # sources or discard DNS-verified rows. Storage/lease
                    # failures outside this boundary still fail the run.
                    self.warnings.incomplete = True
                    self.stats.setdefault("http_errors", 0)
                    self.stats["http_errors"] += 1
                    if self.stats["http_errors"] == 1:
                        self.warnings.append(f"{self.root}：HTTP 探测失败（{type(exc).__name__}），DNS 结果已保留")
                    continue
                self.persist(host, state)
                self.stats["http_done"] += 1
                # Web extraction is explicitly opt-in; otherwise HTTP is only
                # liveness/title enrichment. Feeder must not produce new DNS
                # work after DNS has sealed.
                if self.options.get("checks") == "web_metadata" or self.options.get("_legacy_collectors"):
                    await self.emit(state.probe.discovered, "页面内容" if self.options.get("_legacy_collectors") else "web_metadata")
            finally:
                self.http_queue.task_done()

    async def run(self, producers):
        async def produce_and_drain():
            await gather_cancel_on_error(*(producer() for producer in producers))
            if self.options.get("brute_force", True) and self.options.get("deep_scan", True) and self.options.get("passive", True):
                await self.emit(self.api.generate_altdns_candidates(set(self.hosts), self.root), "AltDNS")
            # A source never waits for its candidates' HTTP. Only the final
            # completion barrier drains DNS, persisted rows and HTTP enrichment.
            while True:
                before = self.stats["candidates"]
                await self.dns_queue.join()
                if self.http_enabled:
                    await self.flush()
                    self.http_caught_up.clear()
                    await self.http_caught_up.wait()
                    await self.http_queue.join()
                if before == self.stats["candidates"] and self.dns_queue.empty():
                    break
            await self.flush()
            self.dns_done.set()
            if self.http_enabled:
                await self.feeder_done.wait()
                await self.http_queue.join()
            await self.flush()

        async def periodic_flush():
            while True:
                await asyncio.sleep(min(0.25, self.api.PROGRESS_INTERVAL_SECONDS))
                await self.flush()

        workers = [self.dns_worker() for _ in range(128)] + [periodic_flush()]
        if self.http_enabled:
            workers += [self.http_feeder()] + [self.http_worker() for _ in range(self.http_concurrency)]
        try:
            await supervise(produce_and_drain(), workers)
        except asyncio.CancelledError:
            # Preserve DNS-verified rows on user cancellation/shutdown; a lost
            # lease or storage error still propagates without a second write.
            await self.flush()
            raise
        return self.warnings


async def collect_subdomains(repo, run_id, domains, options, *, lease_id):
    from app import subdomains as api
    from app.proxy_pool import ProxyPoolTransport
    from app.subdomain_sources import SubdomainSourceService, credential_failure_reason
    warnings = CollectionWarnings()
    config = await repo.get_runtime_config()
    # All HTTP uses the same healthy general pool, including the legacy facade.
    urls = proxy_routes(config, "pool")
    legacy = not hasattr(repo, "get_subdomain_source_settings")
    if not urls:
        raise SourceFailure("PROXY_UNAVAILABLE", "没有检测成功的通用代理，已阻止新查询")
    selected, skipped = ([], []) if legacy else await SubdomainSourceService(repo).select(options, config)
    if hasattr(repo, "set_subdomain_source_selection"):
        await repo.set_subdomain_source_selection(run_id, selected, skipped, lease_id=lease_id)
    root_sem = shared_semaphore("subdomain:root", api.ROOT_CONCURRENCY)
    processed, discovered = 0, 0
    async with httpx.AsyncClient(transport=ProxyPoolTransport(urls), timeout=api.HTTP_PROBE_TIMEOUT,
                                 trust_env=False, follow_redirects=False) as probe_client:
        async def root_run(root):
            nonlocal processed, discovered
            async with root_sem:
                opts = dict(options)
                if legacy:
                    opts["_legacy_collectors"] = True
                    try:
                        opts["_legacy_wildcard_ips"] = await api._wildcard_ips(root)
                    except DNSLookupError:
                        warnings.incomplete = True
                        warnings.append(f"[结果不完整] {root}：系统 DNS 泛解析检测失败")
                        processed += 1
                        await repo.update_subdomain_progress(run_id, processed, len(domains), discovered, "collecting", lease_id=lease_id)
                        return
                pipeline = StreamingPipeline(repo, run_id, root, opts, lease_id, api=api, probe_client=probe_client, active_routes=urls)
                producers = []
                if options.get("brute_force", True):
                    words = api.COMMON_PREFIXES if legacy else dictionary_words(options.get("dictionary", "small"))
                    async def dictionary():
                        await pipeline.emit((f"{w}.{root}" for w in words), "DNS字典")
                    producers.append(dictionary)
                if legacy and options.get("passive", True):
                    source_defs = [(name, getattr(api, fn)) for name, fn in api.PASSIVE_SOURCES]
                    from functools import partial
                    saved = config.get("subdomain_api", {})
                    if saved.get("fofa_email") and saved.get("fofa_key"):
                        source_defs.append(("FOFA", partial(api.collect_fofa, email=saved["fofa_email"], key=saved["fofa_key"])))
                    if saved.get("hunter_key"):
                        source_defs.append(("Hunter", partial(api.collect_hunter, key=saved["hunter_key"])))
                    for name, fn in source_defs:
                        async def legacy_source(name=name, fn=fn):
                            source, hosts, error = await api._call_source(repo, name, fn, probe_client, root)
                            if error:
                                pipeline.warnings.append(f"{root} · {source}：{error}")
                                pipeline.warnings.incomplete = True
                            await pipeline.emit(hosts, source)
                        producers.append(legacy_source)
                elif not legacy:
                    for sid in selected:
                        async def source(sid=sid):
                            spec, row, creds, credential_error = await SubdomainSourceService(repo).load_safe(sid)
                            if credential_error is not None:
                                # One unreadable credential envelope must not
                                # fail the whole root/run: record this source
                                # and keep every other source streaming.
                                failure = credential_error
                                await repo.record_subdomain_source(run_id, root, sid, {
                                    "status": "failed", "error": failure.as_dict(),
                                    "coverage_note": credential_failure_reason(failure),
                                }, lease_id=lease_id)
                                pipeline.warnings.incomplete = True
                                pipeline.warnings.append(f"{root} · {sid}：{failure.message}")
                                return
                            if (options.get("source_selection") or {}).get("mode") == "free_only":
                                creds = {}
                            stats = dict(status="running", candidate_count=0, pages=0, requests=0,
                                         cache_hit=False, coverage_note=spec.quota_note,
                                         revision=row["revision"], credential_revision=row["credential_revision"])
                            started, observed, complete, context = time.monotonic(), set(), True, None
                            await repo.record_subdomain_source(run_id, root, sid, stats, lease_id=lease_id)
                            scope = f"engine:{get_spec(sid).id}:2026.12.1:{auth_scope(creds)}"
                            try:
                                cache = await repo.get_subdomain_source_cache(root, scope)
                                if cache is not None:
                                    stats.update(cache_hit=True, candidate_count=len(cache))
                                    await pipeline.emit(cache, sid)
                                else:
                                    async with source_context(spec, config, creds, repo, pipeline.resolver, row["proxy_mode"]) as ctx:
                                        context = ctx
                                        async for batch in get_collector(sid).collect(ctx, root):
                                            stats["pages"] += 1
                                            stats["requests"] = ctx.requests
                                            stats["reported_total"] = batch.reported_total
                                            stats["cursor_remaining"] = bool(batch.cursor)
                                            if batch.coverage_note:
                                                stats["coverage_note"] = batch.coverage_note
                                            if not batch.complete and not batch.cursor:
                                                complete = False
                                            observed.update(h for n in batch.names if (h := candidate(n, root)))
                                            stats["candidate_count"] = len(observed)
                                            await pipeline.emit(batch.names, sid)
                                            await repo.record_subdomain_source(run_id, root, sid, stats, lease_id=lease_id)
                                    if stats.get("cursor_remaining"):
                                        complete = False
                                    if complete:
                                        await repo.set_subdomain_source_cache(root, scope, sorted(observed), ttl_hours=24 if sid == "crtsh" else 6)
                                stats["status"] = "complete" if complete else "partial"
                                if not complete:
                                    pipeline.warnings.incomplete = True
                            except asyncio.CancelledError:
                                stats["status"] = "cancelled"
                                raise
                            except Exception as exc:
                                from app.repository import LeaseLost
                                if isinstance(exc, LeaseLost):
                                    raise
                                failure = exc if isinstance(exc, SourceFailure) else SourceFailure("SOURCE_ERROR", "来源解析或系统 DNS 查询失败")
                                stats.update(status="partial" if observed else "failed", error=failure.as_dict())
                                pipeline.warnings.incomplete = True
                                pipeline.warnings.append(f"{root} · {sid}：{failure.message}")
                            finally:
                                if context is not None:
                                    stats["requests"] = context.requests
                                stats["elapsed_ms"] = int((time.monotonic() - started) * 1000)
                                await repo.record_subdomain_source(run_id, root, sid, stats, lease_id=lease_id)
                        producers.append(source)
                    for skip in skipped:
                        await repo.record_subdomain_source(run_id, root, skip["source_id"], {
                            "status": "skipped", "coverage_note": skip["reason"]}, lease_id=lease_id)
                notes = await pipeline.run(producers)
                warnings.extend(notes)
                warnings.incomplete |= notes.incomplete
                processed += 1
                discovered += pipeline.inserted
                await repo.update_subdomain_progress(run_id, processed, len(domains), discovered, "collecting", lease_id=lease_id)

        async def keepalive():
            while True:
                await repo.update_subdomain_progress(run_id, processed, len(domains), discovered, "collecting", lease_id=lease_id)
                await asyncio.sleep(5)

        domain_iter = iter(domains)
        worker_count = min(max(1, api.ROOT_CONCURRENCY), len(domains))

        async def root_worker():
            while True:
                root = next(domain_iter, None)
                if root is None:
                    return
                await root_run(root)

        await supervise(
            gather_cancel_on_error(*(root_worker() for _ in range(worker_count))),
            [keepalive()],
        )
    await repo.update_subdomain_progress(run_id, processed, len(domains), discovered, "completed", lease_id=lease_id)
    return warnings
