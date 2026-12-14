"""Cancelable DNS through /etc/resolv.conf, never DNS-over-HTTP."""
from __future__ import annotations

import asyncio
import ipaddress
import secrets
import time
from dataclasses import dataclass
from weakref import WeakKeyDictionary

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver
from app.concurrency import gather_cancel_on_error, shared_semaphore
from .base import SubdomainError

CDN_RULE_VERSION = "2026.12.1"
CDN_SUFFIXES = {
    "cloudflare.net": "Cloudflare", "cdn.cloudflare.net": "Cloudflare",
    "cloudfront.net": "Amazon CloudFront", "akamaiedge.net": "Akamai",
    "akamai.net": "Akamai", "akamaized.net": "Akamai", "edgekey.net": "Akamai",
    "fastly.net": "Fastly", "fastlylb.net": "Fastly", "cdn77.org": "CDN77",
    "alicdn.com": "Alibaba Cloud", "kunlunaq.com": "Alibaba Cloud",
    "kunlungr.com": "Alibaba Cloud", "kunlunsl.com": "Alibaba Cloud",
    "cdn.dnsv1.com": "Tencent Cloud", "cdn.dnsv1.com.cn": "Tencent Cloud",
    "qcloudcdn.com": "Tencent Cloud", "cdntip.com": "Tencent Cloud",
    "wscdns.com": "Wangsu", "wsdvs.com": "Wangsu", "ccgslb.com": "ChinaCache",
    "azureedge.net": "Microsoft Azure", "trafficmanager.net": "Microsoft Azure",
}


class DNSLookupError(SubdomainError):
    def __init__(self, message: str = "系统 DNS 暂时失败", code: str = "SERVFAIL"):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ResolvedHost:
    hostname: str
    ips: list[str]
    canonical_name: str = ""
    cname_chain: tuple[str, ...] = ()
    ttl: int = 60


def identify_cdn(resolved: ResolvedHost) -> dict:
    for name in (*resolved.cname_chain, resolved.canonical_name):
        for suffix, provider in CDN_SUFFIXES.items():
            if name == suffix or name.endswith("." + suffix):
                return {"is_cdn": True, "provider": provider, "confidence": "high"}
    return {"is_cdn": False, "provider": None, "confidence": None}


class SystemResolver:
    def __init__(self, resolver=None, timeout: float = 2.5):
        self.resolver = resolver or dns.asyncresolver.Resolver(configure=True)
        self.resolver.cache = dns.resolver.LRUCache(max_size=8192)
        self.timeout = timeout
        self.cache: dict[str, tuple[float, ResolvedHost | None]] = {}
        self.inflight: dict[str, asyncio.Task] = {}
        self.waiters: dict[str, int] = {}
        self.wildcards: dict[str, asyncio.Task] = {}
        self.wildcard_waiters: dict[str, int] = {}
        self.wildcard_cache: dict[str, tuple[float, set[str], set[str]]] = {}

    async def records(self, hostname: str, record_type: str):
        for attempt in range(2):
            try:
                async with shared_semaphore("subdomain:dns-wire", 128):
                    return await self.resolver.resolve(hostname, record_type, lifetime=self.timeout,
                                                       search=False, raise_on_no_answer=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return None
            except (dns.exception.Timeout, dns.resolver.NoNameservers, OSError) as exc:
                if attempt:
                    code = "TIMEOUT" if isinstance(exc, dns.exception.Timeout) else "SERVFAIL"
                    raise DNSLookupError("系统 DNS 查询超时或暂时失败", code) from None

    async def _lookup(self, hostname: str) -> ResolvedHost | None:
        answers = await asyncio.gather(self.records(hostname, "A"), self.records(hostname, "AAAA"),
                                       return_exceptions=True)
        ips, chain, ttls = set(), [], []
        for answer in answers:
            if answer is None or isinstance(answer, BaseException):
                continue
            if answer.rrset:
                ttls.append(answer.rrset.ttl)
                ips.update(str(record.address) for record in answer if hasattr(record, "address"))
            for rrset in answer.response.answer:
                ttls.append(rrset.ttl)
                if rrset.rdtype == dns.rdatatype.CNAME:
                    chain.extend(str(record.target).rstrip(".").lower() for record in rrset)
        if not ips:
            failure = next((a for a in answers if isinstance(a, BaseException)), None)
            if failure:
                raise failure
            result = None
            ttl = 15  # short NXDOMAIN / NODATA cache; never cache TIMEOUT/SERVFAIL
        else:
            ttl = max(0, min(ttls or [60]))
            chain = list(dict.fromkeys(chain))
            result = ResolvedHost(hostname, sorted(ips, key=lambda ip: (ipaddress.ip_address(ip).version, ip)),
                                  chain[-1] if chain else hostname, tuple(chain), ttl)
        if len(self.cache) >= 8192:
            self.cache = {k: v for k, v in self.cache.items() if v[0] > time.monotonic()}
            if len(self.cache) >= 8192:
                self.cache.pop(next(iter(self.cache)))
        self.cache[hostname] = (time.monotonic() + ttl, result)
        return result

    async def resolve(self, hostname: str) -> ResolvedHost | None:
        hostname = hostname.lower().rstrip(".")
        cached = self.cache.get(hostname)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        task = self.inflight.get(hostname)
        if task is None:
            task = self.inflight[hostname] = asyncio.create_task(self._lookup(hostname))
        self.waiters[hostname] = self.waiters.get(hostname, 0) + 1
        try:
            return await asyncio.shield(task)
        finally:
            self.waiters[hostname] -= 1
            if not self.waiters[hostname]:
                self.waiters.pop(hostname, None)
                self.inflight.pop(hostname, None)
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def _fingerprint(self, parent: str) -> tuple[set[str], set[str]]:
        values = await gather_cancel_on_error(*(self.resolve(f"ofa-{secrets.token_hex(9)}.{parent}") for _ in range(3)))
        if any(value is None for value in values):
            return set(), set()
        return (set().union(*(set(v.ips) for v in values)),
                {v.canonical_name for v in values if v.canonical_name != v.hostname})

    async def wildcard_reason(self, resolved: ResolvedHost, root: str) -> str | None:
        parent = resolved.hostname.split(".", 1)[1]
        parents = [root] if parent == root else [root, parent]
        for scope in parents:
            cached = self.wildcard_cache.get(scope)
            if cached and cached[0] > time.monotonic():
                ips, names = cached[1:]
            else:
                task = self.wildcards.get(scope)
                if task is None:
                    task = self.wildcards[scope] = asyncio.create_task(self._fingerprint(scope))
                self.wildcard_waiters[scope] = self.wildcard_waiters.get(scope, 0) + 1
                try:
                    ips, names = await asyncio.shield(task)
                    if len(self.wildcard_cache) >= 8192:
                        self.wildcard_cache = {k: v for k, v in self.wildcard_cache.items() if v[0] > time.monotonic()}
                        if len(self.wildcard_cache) >= 8192:
                            self.wildcard_cache.pop(next(iter(self.wildcard_cache)))
                    self.wildcard_cache[scope] = (time.monotonic() + 60, ips, names)
                finally:
                    self.wildcard_waiters[scope] -= 1
                    if not self.wildcard_waiters[scope]:
                        self.wildcard_waiters.pop(scope, None)
                        self.wildcards.pop(scope, None)
                        if not task.done():
                            task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
            if ips and (set(resolved.ips).issubset(ips) or resolved.canonical_name in names):
                return f"system_dns:3-probe:{scope}"
        return None


_resolvers: WeakKeyDictionary = WeakKeyDictionary()


def system_resolver() -> SystemResolver:
    loop = asyncio.get_running_loop()
    if loop not in _resolvers:
        _resolvers[loop] = SystemResolver()
    return _resolvers[loop]


async def resolve_hostname(hostname: str) -> ResolvedHost | None:
    return await system_resolver().resolve(hostname)
