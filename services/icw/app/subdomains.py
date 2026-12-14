from __future__ import annotations

import asyncio
import base64
import html
import json
import ipaddress
import random
import re
import socket
import ssl
import string
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from html.parser import HTMLParser
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlsplit
from uuid import UUID

import httpx
import tldextract

from app.concurrency import gather_cancel_on_error, shared_semaphore, supervise
from app.pinned_http import sni_extensions
from app.repository import LeaseLost, Repository
from app.subdomain_engine.transport import cool_http_host, http_host_slot, retry_seconds

PASSIVE_TIMEOUT = 20.0
PASSIVE_ATTEMPTS = 3
SOURCE_COOLDOWN_SECONDS = 60.0
SOURCE_COOLDOWN_WAIT_SECONDS = 8.0
PROGRESS_INTERVAL_SECONDS = 0.4
PROGRESS_BATCH_SIZE = 25
PERSIST_BATCH_SIZE = 80
DNS_CONCURRENCY = 64
HTTP_CONCURRENCY = 160  # process cap; actual workers scale at four per healthy tunnel
# Run a few root domains concurrently. DNS/HTTP semaphores below still cap
# total outbound work, while preventing one large root from blocking all other
# ICP-derived domains for the full duration of its scan.
ROOT_CONCURRENCY = 5
HTTP_PROBE_TIMEOUT = 5.0
DNS_TIMEOUT = 2.5
DNS_ATTEMPTS = 2
_DNS_EXECUTOR = None  # compatibility name; native async DNS uses no threads
ALTDNS_CANDIDATE_LIMIT = 400
COMMON_CRAWL_RESULT_LIMIT = 1_000
WAYBACK_RESULT_LIMIT = 2_000
FOFA_MAX_PAGES = 3
FOFA_PAGE_SIZE = 1000
HUNTER_MAX_PAGES = 5
HUNTER_PAGE_SIZE = 100
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
HOST_REFERENCE_RE = re.compile(
    r"(?<![a-z0-9-])(?:https?://|//)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?![a-z0-9-])",
    re.I,
)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$",
    re.I,
)

# A compact, auditable default dictionary. The implementation borrows the
# OneForAll workflow (parallel passive discovery, DNS validation, wildcard
# filtering and HTTP enrichment) without copying its GPL-licensed source.
COMMON_PREFIXES = tuple(dict.fromkeys("""
www api m mail smtp pop imap webmail mx ns ns1 ns2 dns dns1 dns2 ftp sftp ssh
admin portal console dashboard manage manager account auth login oauth sso id
app apps mobile wap h5 static assets asset img images image cdn media file files
download downloads upload uploads video live stream status health monitor metrics
dev test testing qa uat stage staging pre prod production beta alpha demo sandbox
open docs doc help support service services gateway proxy vpn git gitlab github
jenkins ci cd build registry repo package packages npm pypi maven wiki blog news
shop store pay payment billing order orders user users member members customer
crm erp oa office work wechat wx mp mini data db database mysql redis elastic search
cloud intranet extranet internal external public private secure origin edge cache
www1 www2 api1 api2 v1 v2 old new backup bak temp tmp
""".split()))

# Use tldextract's bundled public-suffix snapshot without creating a cache file.
# The workbench does not need runtime PSL downloads, and avoiding a home-directory
# cache keeps tests and read-only container deployments deterministic.
_TLD_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())


from app.subdomain_engine.base import SubdomainError


class IncompleteSource(SubdomainError):
    def __init__(self, hosts: set[str], reason: str) -> None:
        super().__init__(f"[结果不完整] {reason}")
        self.hosts = hosts


class DNSLookupError(SubdomainError):
    pass


SOURCE_CACHE_VERSION = "v2"


@dataclass(frozen=True)
class ResolvedHost:
    hostname: str
    ips: list[str]
    canonical_name: str = ""


@dataclass(frozen=True)
class HttpProbe:
    url: str = ""
    status: int | None = None
    title: str = ""
    discovered: tuple[str, ...] = ()


def normalize_domain(value: str) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        raise ValueError("域名不能为空")
    if "://" not in raw:
        raw = f"//{raw}"
    parsed = urlsplit(raw)
    host = (parsed.hostname or "").strip(".*.")
    if not host:
        raise ValueError(f"无效域名：{value}")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"无效域名：{value}") from exc
    if not DOMAIN_RE.fullmatch(ascii_host) or ascii_host.rsplit(".", 1)[-1].isdigit():
        raise ValueError(f"无效域名：{value}")
    try:
        ipaddress.ip_address(ascii_host)
    except ValueError:
        pass
    else:
        raise ValueError(f"无效域名：{value}")
    return ascii_host


def registrable_domain(value: str) -> str:
    host = normalize_domain(value)
    extracted = _TLD_EXTRACT(host)
    root = extracted.top_domain_under_public_suffix
    if not root:
        raise ValueError(f"无效域名：{value}")
    return root


def normalize_domains(values: list[str]) -> list[str]:
    domains: list[str] = []
    errors: list[str] = []
    for raw in values:
        try:
            domain = registrable_domain(raw)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if domain not in domains:
            domains.append(domain)
    if errors:
        raise ValueError("；".join(errors[:5]))
    if not domains:
        raise ValueError("请至少输入一个有效域名")
    return domains


def _candidate(value: str, root: str) -> str | None:
    raw = str(value or "").strip().lower().replace("\x00", "")
    if not raw:
        return None
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return None
    elif raw.count(":") == 1:
        host, port = raw.rsplit(":", 1)
        if port.isdigit():
            raw = host
    raw = raw.strip(".*.")
    try:
        host = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if host == root or not host.endswith(f".{root}") or not DOMAIN_RE.fullmatch(host):
        return None
    return host


async def collect_crtsh(client: httpx.AsyncClient, domain: str) -> set[str]:
    response = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
    response.raise_for_status()
    data = response.json()
    found: set[str] = set()
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        for field in (item.get("name_value"), item.get("common_name")):
            for value in str(field or "").splitlines():
                host = _candidate(value, domain)
                if host:
                    found.add(host)
    return found


def _next_link(response: httpx.Response) -> str | None:
    for value in response.headers.get_list("link"):
        for part in value.split(","):
            match = re.search(r"<([^>]+)>\s*;\s*rel=\"?next\"?", part, re.I)
            if match:
                return match.group(1)
    return None


async def collect_certspotter(client: httpx.AsyncClient, domain: str) -> set[str]:
    next_url = "https://api.certspotter.com/v1/issuances"
    params: dict[str, str] | None = {
        "domain": domain,
        "include_subdomains": "true",
        "expand": "dns_names",
    }
    found: set[str] = set()
    # CertSpotter paginates larger certificate sets through Link headers. Keep
    # the page bound finite so completeness improvements cannot turn into an
    # unbounded external request loop.
    for page in range(3):
        response = await client.get(next_url, params=params)
        response.raise_for_status()
        data = response.json()
        for item in data if isinstance(data, list) else []:
            if not isinstance(item, dict):
                continue
            for value in item.get("dns_names") or []:
                host = _candidate(str(value), domain)
                if host:
                    found.add(host)
        next_link = _next_link(response)
        # CertSpotter currently returns a relative Link header (for example
        # ``</v1/issuances?...>; rel=next``). httpx cannot request that path
        # without a base URL, so resolve it against the response URL before the
        # next page. This also supports absolute links from older responses.
        next_url = urljoin(str(response.url), next_link) if next_link else None
        params = None
        if not next_url:
            break
        delay = SOURCE_MIN_INTERVALS.get("CertSpotter", 0.35)
        if page < 2 and delay:
            await asyncio.sleep(delay)
    if next_url:
        raise IncompleteSource(found, "CertSpotter 仍有下一页，已达到本轮来源请求额度")
    return found


async def collect_hackertarget(client: httpx.AsyncClient, domain: str) -> set[str]:
    response = await client.get("https://api.hackertarget.com/hostsearch/", params={"q": domain})
    response.raise_for_status()
    text = response.text.strip()
    if text.lower().startswith("error"):
        raise SubdomainError(text[:300])
    found: set[str] = set()
    for line in text.splitlines():
        host = _candidate(line.split(",", 1)[0], domain)
        if host:
            found.add(host)
    return found


async def collect_urlscan(client: httpx.AsyncClient, domain: str) -> set[str]:
    response = await client.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": f"domain:{domain}", "size": "100"},
    )
    response.raise_for_status()
    data = response.json()
    found: set[str] = set()
    for item in data.get("results", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        for section_name in ("page", "task"):
            section = item.get(section_name)
            if not isinstance(section, dict):
                continue
            for key in ("domain", "url"):
                host = _candidate(str(section.get(key) or ""), domain)
                if host:
                    found.add(host)
    if isinstance(data, dict) and (data.get("has_more") or int(data.get("total") or 0) > len(data.get("results") or [])):
        raise IncompleteSource(found, "urlscan.io 仍有未读取结果")
    return found


class _RapidDNSParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_cell = False
        self.values: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.casefold() == "td":
            self.in_cell = True

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() == "td":
            self.in_cell = False

    def handle_data(self, data: str) -> None:
        if self.in_cell and data.strip():
            self.values.append(data.strip())


async def collect_rapiddns(client: httpx.AsyncClient, domain: str) -> set[str]:
    response = await client.get(
        f"https://rapiddns.io/subdomain/{domain}", params={"full": "1"}
    )
    response.raise_for_status()
    parser = _RapidDNSParser()
    parser.feed(response.text)
    found: set[str] = set()
    for value in parser.values:
        host = _candidate(value, domain)
        if host:
            found.add(host)
    return found


async def _collect_dns_record_type(
    client: httpx.AsyncClient, domain: str, record_type: str, root_domain: str | None = None,
) -> set[str]:
    from app.subdomain_engine.dns import system_resolver
    answer = await system_resolver().records(domain, record_type)
    return set().union(*(
        _hosts_from_text(record.to_text(), root_domain or domain) for record in (answer or [])
    )) if answer else set()


async def _best_effort_union(
    awaitables: list[Awaitable[set[str]]],
) -> set[str]:
    results = await asyncio.gather(*awaitables, return_exceptions=True)
    successful = [result for result in results if isinstance(result, set)]
    if successful:
        return set().union(*successful)
    errors = [result for result in results if isinstance(result, Exception)]
    if errors:
        raise errors[0]
    return set()


async def collect_dns_records(client: httpx.AsyncClient, domain: str) -> set[str]:
    return await _best_effort_union([
        _collect_dns_record_type(client, domain, record_type)
        for record_type in ("MX", "NS", "SOA", "TXT", "SRV")
    ])


SRV_PREFIXES = tuple("""
_sip._tcp _sip._udp _sips._tcp _xmpp-client._tcp _xmpp-server._tcp
_ldap._tcp _kerberos._tcp _kerberos._udp _kpasswd._tcp _kpasswd._udp
_gc._tcp _caldav._tcp _carddav._tcp _autodiscover._tcp _submission._tcp
_imap._tcp _imaps._tcp _pop3._tcp _pop3s._tcp _http._tcp _https._tcp
""".split())


async def collect_srv_records(client: httpx.AsyncClient, domain: str) -> set[str]:
    return await _best_effort_union([
        _collect_dns_record_type(client, f"{prefix}.{domain}", "SRV", domain)
        for prefix in SRV_PREFIXES
    ])


def _hosts_from_text(text: str, domain: str) -> set[str]:
    found: set[str] = set()
    for match in HOST_REFERENCE_RE.finditer(text):
        host = _candidate(match.group(1), domain)
        if host:
            found.add(host)
    return found


async def collect_web_metadata(client: httpx.AsyncClient, domain: str) -> set[str]:
    resolved = await resolve_hostname(domain)
    if not resolved or not _public_ips(resolved.ips):
        return set()

    async def fetch_path(path: str) -> set[str]:
        for scheme in ("https", "http"):
            try:
                response = await client.get(f"{scheme}://{domain}/{path}")
                if response.status_code < 500:
                    return _hosts_from_text(response.text, domain) | _hosts_from_text(
                        response.headers.get("location", ""), domain
                    )
            except (httpx.HTTPError, ssl.SSLError, OSError):
                continue
        return set()

    results = await asyncio.gather(*(fetch_path(path) for path in (
        "robots.txt", "sitemap.xml", "crossdomain.xml"
    )))
    return set().union(*results)


async def collect_commoncrawl(client: httpx.AsyncClient, domain: str) -> set[str]:
    indexes = await client.get("https://index.commoncrawl.org/collinfo.json")
    indexes.raise_for_status()
    data = indexes.json()
    latest = data[0].get("cdx-api") if isinstance(data, list) and data else None
    if not latest:
        return set()
    response = await client.get(
        latest,
        params={
            "url": f"{domain}/*",
            "matchType": "domain",
            "output": "json",
            "fl": "url",
            "filter": "status:200",
            "collapse": "urlkey",
            "limit": str(COMMON_CRAWL_RESULT_LIMIT),
        },
    )
    # A 404 from the index means that this domain has no captures in the
    # selected crawl, not that the whole subdomain run failed.
    if response.status_code == 404:
        return set()
    response.raise_for_status()
    found: set[str] = set()
    for line in response.text.splitlines():
        try:
            item = json.loads(line)
            value = item.get("url", "") if isinstance(item, dict) else line
        except json.JSONDecodeError:
            value = line
        found.update(_hosts_from_text(str(value), domain))
    if len(response.text.splitlines()) >= COMMON_CRAWL_RESULT_LIMIT:
        raise IncompleteSource(found, "Common Crawl 返回达到本轮来源请求额度")
    return found



def _json_items(data: object) -> list[object]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "passive_dns", "results", "subdomains", "records"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def _hosts_from_payload(data: object, domain: str) -> set[str]:
    found: set[str] = set()
    if isinstance(data, str):
        found.update(_hosts_from_text(data, domain))
        return found
    if isinstance(data, list):
        for item in data:
            found.update(_hosts_from_payload(item, domain))
        return found
    if isinstance(data, dict):
        for key in ("hostname", "host", "domain", "rrname", "name", "value", "url"):
            found.update(_hosts_from_payload(data.get(key), domain))
        for value in data.values():
            if isinstance(value, (list, dict, str)):
                found.update(_hosts_from_payload(value, domain))
        return found
    return found


async def collect_anubis(client: httpx.AsyncClient, domain: str) -> set[str]:
    found: set[str] = set()
    errors: list[Exception] = []
    for url in (
        f"https://jonlu.ca/anubis/subdomains/{domain}",
        f"https://jldc.me/anubis/subdomains/{domain}",
    ):
        try:
            async with asyncio.timeout(8.0):
                response = await client.get(url)
            response.raise_for_status()
            data = response.json()
            if isinstance(data, list):
                for value in data:
                    host = _candidate(str(value), domain)
                    if host:
                        found.add(host)
            else:
                found.update(_hosts_from_payload(data, domain))
            if found:
                return found
        except Exception as exc:  # noqa: BLE001 - try the next public endpoint
            errors.append(exc)
            continue
    if errors:
        raise errors[-1]
    return found


async def collect_alienvault(client: httpx.AsyncClient, domain: str) -> set[str]:
    found: set[str] = set()
    for page in range(1, 4):
        response = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            params={"limit": "100", "page": str(page)},
        )
        response.raise_for_status()
        data = response.json()
        records = data.get("passive_dns") if isinstance(data, dict) else None
        if not isinstance(records, list) or not records:
            break
        page_found = 0
        for item in records:
            if not isinstance(item, dict):
                continue
            host = _candidate(str(item.get("hostname") or item.get("domain") or ""), domain)
            if host:
                found.add(host)
                page_found += 1
        if len(records) < 100:
            break
        if page < 3:
            await asyncio.sleep(0.2)
    else:
        raise IncompleteSource(found, "AlienVault 返回达到本轮来源请求额度")
    return found


async def collect_wayback(client: httpx.AsyncClient, domain: str) -> set[str]:
    response = await client.get(
        "https://web.archive.org/cdx/search/cdx",
        params={
            "url": f"*.{domain}/*",
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": str(WAYBACK_RESULT_LIMIT),
        },
    )
    response.raise_for_status()
    data = response.json()
    found: set[str] = set()
    for item in data if isinstance(data, list) else []:
        value = item[0] if isinstance(item, list) and item else item
        found.update(_hosts_from_text(str(value), domain))
    if isinstance(data, list) and len(data) >= WAYBACK_RESULT_LIMIT:
        raise IncompleteSource(found, "Wayback 返回达到本轮来源请求额度")
    return found


async def collect_threatminer(client: httpx.AsyncClient, domain: str) -> set[str]:
    response = await client.get(
        "https://api.threatminer.org/v2/domain.php",
        params={"q": domain, "rt": "5"},
    )
    response.raise_for_status()
    data = response.json()
    found: set[str] = set()
    for value in _json_items(data):
        host = _candidate(str(value), domain)
        if host:
            found.add(host)
    return found


async def collect_fofa(
    client: httpx.AsyncClient,
    domain: str,
    *,
    email: str,
    key: str,
) -> set[str]:
    email = email.strip()
    key = key.strip()
    if not email or not key:
        raise SubdomainError("未配置 FOFA API")
    query = base64.b64encode(f'domain="{domain}"'.encode("utf-8")).decode("ascii")
    found: set[str] = set()
    fetched = 0
    for page in range(1, FOFA_MAX_PAGES + 1):
        response = await client.get(
            "https://fofa.info/api/v1/search/all",
            params={
                "email": email,
                "key": key,
                "qbase64": query,
                "page": str(page),
                "full": "true",
                "size": str(FOFA_PAGE_SIZE),
            },
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise SubdomainError("FOFA 返回格式异常")
        if data.get("error"):
            raise SubdomainError(str(data.get("errmsg") or "FOFA 查询失败")[:300])
        results = data.get("results")
        page_hosts: set[str] = set()
        for item in results if isinstance(results, list) else []:
            page_hosts.update(_hosts_from_payload(item, domain))
        found.update(page_hosts)
        fetched += len(results) if isinstance(results, list) else 0
        size = int(data.get("size") or 0)
        if size and fetched >= size:
            break
        if not results or len(results) < FOFA_PAGE_SIZE:
            if size > fetched:
                raise IncompleteSource(found, f"FOFA 上游报告 {size} 条，仅返回 {fetched} 条")
            break
        if page < FOFA_MAX_PAGES:
            await asyncio.sleep(1.0)
    else:
        raise IncompleteSource(found, "FOFA 仍有未读取结果，已达到本轮来源请求额度")
    return found


async def collect_hunter(
    client: httpx.AsyncClient,
    domain: str,
    *,
    key: str,
) -> set[str]:
    key = key.strip()
    if not key:
        raise SubdomainError("未配置 Hunter API")
    query = base64.b64encode(f'domain_suffix="{domain}"'.encode("utf-8")).decode("ascii")
    found: set[str] = set()
    fetched = 0
    for page in range(1, HUNTER_MAX_PAGES + 1):
        response = await client.get(
            "https://hunter.qianxin.com/openApi/search",
            params={
                "api-key": key,
                "search": query,
                "page": str(page),
                "page_size": str(HUNTER_PAGE_SIZE),
                "is_web": "1",
            },
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise SubdomainError("Hunter 返回格式异常")
        code = int(data.get("code") or 0)
        if code != 200:
            raise SubdomainError(str(data.get("message") or f"Hunter 查询失败（{code}）")[:300])
        payload = data.get("data") if isinstance(data.get("data"), dict) else {}
        records = payload.get("arr") if isinstance(payload, dict) else None
        page_hosts: set[str] = set()
        for item in records if isinstance(records, list) else []:
            page_hosts.update(_hosts_from_payload(item, domain))
        found.update(page_hosts)
        fetched += len(records) if isinstance(records, list) else 0
        total = int((payload or {}).get("total") or 0)
        if total and fetched >= total:
            break
        if not records or len(records) < HUNTER_PAGE_SIZE:
            if total > fetched:
                raise IncompleteSource(found, f"Hunter 上游报告 {total} 条，仅返回 {fetched} 条")
            break
        if page < HUNTER_MAX_PAGES:
            await asyncio.sleep(1.0)
    else:
        raise IncompleteSource(found, "Hunter 仍有未读取结果，已达到本轮来源请求额度")
    return found


PASSIVE_SOURCES = (
    ("crt.sh", "collect_crtsh"),
    ("CertSpotter", "collect_certspotter"),
    ("HackerTarget", "collect_hackertarget"),
    ("urlscan.io", "collect_urlscan"),
    ("RapidDNS", "collect_rapiddns"),
    ("Wayback", "collect_wayback"),
    ("DNS记录", "collect_dns_records"),
    ("SRV记录", "collect_srv_records"),
)

SOURCE_MIN_INTERVALS = {
    "crt.sh": 0.8,
    "CertSpotter": 3.0,
    "HackerTarget": 1.5,
    "urlscan.io": 1.2,
    "RapidDNS": 0.8,
    "Anubis": 1.0,
    "AlienVault": 1.2,
    "Wayback": 1.2,
    "ThreatMiner": 1.2,
    "DNS记录": 0.15,
    "SRV记录": 0.15,
    "站点元数据": 0.5,
    "Common Crawl": 1.2,
    "FOFA": 1.0,
    "Hunter": 1.0,
}


class _SourceThrottle:
    """Serialize one public source across every root domain in the process.

    Five ICP-derived roots used to fire CertSpotter at the same instant and
    immediately 429. A per-source lock plus a shared cooldown keeps the
    public APIs paced without blocking unrelated sources.
    """

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._next_at: dict[str, float] = {}
        self._cooldown_until: dict[str, float] = {}
        self._inflight: dict[str, asyncio.Lock] = {}

    def _source_lock(self, name: str) -> asyncio.Lock:
        lock = self._inflight.get(name)
        if lock is None:
            lock = asyncio.Lock()
            self._inflight[name] = lock
        return lock

    async def acquire(self, name: str) -> str | None:
        source_lock = self._source_lock(name)
        await source_lock.acquire()
        wait = 0.0
        try:
            async with self._lock:
                now = time.monotonic()
                cooldown_until = self._cooldown_until.get(name, 0.0)
                if cooldown_until > now:
                    remaining = cooldown_until - now
                    if remaining > SOURCE_COOLDOWN_WAIT_SECONDS:
                        return f"请求频率受限，已暂停约 {max(1, int(remaining))} 秒"
                    wait = remaining
                else:
                    wait = max(0.0, self._next_at.get(name, 0.0) - now)
                self._next_at[name] = (
                    max(now, self._next_at.get(name, 0.0), cooldown_until)
                    + SOURCE_MIN_INTERVALS.get(name, 0.25)
                )
        except BaseException:
            source_lock.release()
            raise
        if wait:
            try:
                await asyncio.sleep(wait)
            except BaseException:
                source_lock.release()
                raise
        return None

    async def release(self, name: str) -> None:
        lock = self._inflight.get(name)
        if lock is not None and lock.locked():
            try:
                lock.release()
            except RuntimeError:
                return

    async def reserve(self, name: str) -> str | None:
        skipped = await self.acquire(name)
        await self.release(name)
        return skipped

    async def cool_down(self, name: str, seconds: float) -> None:
        async with self._lock:
            self._cooldown_until[name] = max(
                self._cooldown_until.get(name, 0.0), time.monotonic() + seconds
            )


SOURCE_THROTTLE = _SourceThrottle()


# Native async system DNS retains these original public exports.
from app.subdomain_engine.dns import DNSLookupError, ResolvedHost, resolve_hostname


def _public_ips(ips: list[str]) -> bool:
    if not ips:
        return False
    try:
        return all(ipaddress.ip_address(value).is_global for value in ips)
    except ValueError:
        return False


async def probe_http(
    client: httpx.AsyncClient,
    resolved: ResolvedHost,
    root_domain: str | None = None,
) -> HttpProbe:
    # Do not turn the workbench into an SSRF path to local/link-local services.
    if not _public_ips(resolved.ips):
        return HttpProbe()
    for scheme in ("https", "http"):
        current_url = f"{scheme}://{resolved.hostname}/"
        try:
            for redirect_count in range(4):
                parsed = urlsplit(current_url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                    break
                if parsed.port not in {None, 80 if parsed.scheme == "http" else 443}:
                    break
                scope = root_domain or resolved.hostname
                if parsed.hostname != scope and not parsed.hostname.endswith("." + scope):
                    break
                checked = (
                    resolved
                    if parsed.hostname.casefold() == resolved.hostname.casefold()
                    else await resolve_hostname(parsed.hostname)
                )
                if not checked or not _public_ips(checked.ips):
                    break
                # Pin the validated address through the HTTP/SOCKS proxy;
                # preserve the original Host and TLS SNI without re-resolving
                # an attacker-controlled name at the proxy.
                address = checked.ips[0]
                authority = f"[{address}]" if ":" in address else address
                pinned_url = str(httpx.URL(current_url).copy_with(host=address))
                async with http_host_slot(parsed.hostname), client.stream("GET", pinned_url, headers={"Host": parsed.hostname},
                                         extensions=sni_extensions(parsed.hostname)) as response:
                    if response.status_code == 429:
                        cool_http_host(parsed.hostname, retry_seconds(response))
                        return HttpProbe(url=current_url, status=429)
                    if response.is_redirect and redirect_count < 3:
                        location = response.headers.get("location", "")
                        if not location:
                            break
                        current_url = urljoin(current_url, location)
                        continue
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)
                        if len(body) >= 131_072:
                            break
                    text = bytes(body).decode(response.encoding or "utf-8", errors="replace")
                    title = ""
                    content_type = response.headers.get("content-type", "").lower()
                    if "html" in content_type or not content_type:
                        match = TITLE_RE.search(text)
                        if match:
                            title = " ".join(html.unescape(match.group(1)).split())[:300]
                    discovered = tuple(sorted(
                        host for host in _hosts_from_text(text, root_domain or resolved.hostname)
                        if host != root_domain
                    )) if root_domain else ()
                    return HttpProbe(
                        url=current_url,
                        status=response.status_code,
                        title=title,
                        discovered=discovered,
                    )
        except (httpx.HTTPError, asyncio.TimeoutError, DNSLookupError):
            continue
    return HttpProbe()


async def _wildcard_ips(domain: str) -> set[str]:
    hostnames = [
        "of-" + "".join(random.choice(string.ascii_lowercase) for _ in range(18)) + f".{domain}"
        for _ in range(3)
    ]
    resolved_hosts = await gather_cancel_on_error(*(resolve_hostname(host) for host in hostnames))
    if any(resolved is None for resolved in resolved_hosts):
        return set()
    # Round-robin wildcard DNS may return a different subset for each random
    # name. If every impossible name resolves, treat the union as its fingerprint.
    return set().union(*(set(resolved.ips) for resolved in resolved_hosts if resolved))


def _source_error(exc: Exception) -> tuple[str, bool, float]:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code == 429:
            retry_after = exc.response.headers.get("retry-after", "").strip()
            delay = float(retry_after) if retry_after.isdigit() else SOURCE_COOLDOWN_SECONDS
            return "请求频率受限（HTTP 429），本轮暂停该来源", False, min(900.0, max(SOURCE_COOLDOWN_SECONDS, delay))
        if code in {401, 403}:
            return f"访问被拒绝（HTTP {code}）", False, 0.0
        if 500 <= code <= 599:
            return f"上游服务暂时不可用（HTTP {code}）", True, 0.0
        return f"上游返回 HTTP {code}", False, 0.0
    if isinstance(exc, (asyncio.TimeoutError, httpx.TimeoutException)):
        return "请求超时", True, 0.0
    if isinstance(exc, (httpx.RequestError, ssl.SSLError)):
        return "网络连接失败", True, 0.0
    if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
        return "返回格式异常", False, 0.0
    detail = " ".join(str(exc).split())[:120] or type(exc).__name__
    if "SSL" in type(exc).__name__ or "ssl" in detail.lower():
        return "TLS 连接失败", True, 0.0
    return detail, True, 0.0


async def _call_source(
    repo: Repository,
    name: str,
    function: Callable[[httpx.AsyncClient, str], Awaitable[set[str]]],
    client: httpx.AsyncClient,
    domain: str,
    *,
    fallback_client: httpx.AsyncClient | None = None,
) -> tuple[str, set[str], str]:
    cache_key = f"{SOURCE_CACHE_VERSION}:{name}"
    cached = await repo.get_subdomain_source_cache(domain, cache_key)
    if cached is not None:
        return name, set(cached), ""
    errors: list[str] = []
    for attempt in range(1, PASSIVE_ATTEMPTS + 1):
        throttled = await SOURCE_THROTTLE.acquire(name)
        if throttled:
            await SOURCE_THROTTLE.release(name)
            return name, set(), throttled
        try:
            async with asyncio.timeout(PASSIVE_TIMEOUT):
                hosts = await function(client, domain)
            await repo.set_subdomain_source_cache(domain, cache_key, sorted(hosts))
            return name, hosts, ""
        except IncompleteSource as exc:
            return name, exc.hosts, str(exc)
        except Exception as exc:  # noqa: BLE001 - a passive source must not stop the run
            detail, retryable, cooldown = _source_error(exc)
            errors.append(f"直连：{detail}")

            # The worker container may not have a usable direct IPv6/TLS path
            # to public passive APIs even while the host can reach them. If a
            # tested manual route exists, try it immediately instead
            # of waiting for another direct retry. This is fallback-only: it
            # does not proxy DNS resolution or HTTP probing of discovered hosts.
            fallback_allowed = fallback_client is not None and (
                isinstance(exc, (httpx.RequestError, httpx.TimeoutException, asyncio.TimeoutError))
                or (
                    isinstance(exc, httpx.HTTPStatusError)
                    and exc.response.status_code in {403, *range(500, 600)}
                )
            )
            if fallback_allowed:
                try:
                    async with asyncio.timeout(PASSIVE_TIMEOUT):
                        hosts = await function(fallback_client, domain)
                    await repo.set_subdomain_source_cache(domain, cache_key, sorted(hosts))
                    return name, hosts, ""
                except IncompleteSource as exc:
                    return name, exc.hosts, str(exc)
                except Exception as fallback_exc:  # noqa: BLE001 - keep source isolated
                    fallback_detail, fallback_retryable, fallback_cooldown = _source_error(fallback_exc)
                    errors.append(f"代理兜底：{fallback_detail}")
                    retryable = retryable or fallback_retryable
                    cooldown = max(cooldown, fallback_cooldown)

            if cooldown:
                await SOURCE_THROTTLE.cool_down(name, cooldown)
            if not retryable or attempt >= PASSIVE_ATTEMPTS:
                break
            # Retry immediately on a fresh connection / proxy. Source-level
            # spacing is already enforced by acquire(); a second sleep here
            # stacked 1s+2s onto every timeout and made large batches crawl.
        finally:
            await SOURCE_THROTTLE.release(name)
    return name, set(), f"{errors[-1]}（已重试 {len(errors)} 次）"


def generate_altdns_candidates(source_hosts: set[str], root: str) -> set[str]:
    """Generate bounded word/number variants from observed names.

    This follows the useful, non-invasive part of OneForAll's Altdns stage:
    learn words from already discovered labels, then try adjacent numeric
    versions and a small set of word combinations. Combinatorial inserts from
    the entire dictionary are intentionally avoided so a 70-domain ICP batch
    cannot expand into hundreds of thousands of HTTP probes.
    """
    observed = sorted(host for host in source_hosts if host != root)
    seed_words = [word for word in COMMON_PREFIXES if 2 <= len(word) <= 12][:24]
    learned: set[str] = set()
    candidates: set[str] = set()
    for host in observed:
        labels = host[: -(len(root) + 1)].split(".")
        for label in labels:
            parts = [part for part in re.split(r"[-_]", label) if part]
            learned.update(part for part in parts if 2 <= len(part) <= 24)
            for match in re.finditer(r"\d+", label):
                value = match.group(0)
                number = int(value)
                for delta in (-2, -1, 1, 2):
                    if number + delta >= 0:
                        replacement = str(number + delta).zfill(len(value))
                        variant = label[:match.start()] + replacement + label[match.end():]
                        candidates.add(f"{'.'.join([variant if item == label else item for item in labels])}.{root}" if len(labels) > 1 else f"{variant}.{root}")
        if len(labels) == 1:
            label = labels[0]
            for word in seed_words:
                candidates.add(f"{word}-{label}.{root}")
                candidates.add(f"{label}-{word}.{root}")
                if len(candidates) >= ALTDNS_CANDIDATE_LIMIT:
                    break
        if len(candidates) >= ALTDNS_CANDIDATE_LIMIT:
            break
    for word in sorted(learned)[:80]:
        candidates.add(f"{word}.{root}")
        if len(candidates) >= ALTDNS_CANDIDATE_LIMIT:
            break
    return {
        candidate for candidate in sorted(candidates)[:ALTDNS_CANDIDATE_LIMIT]
        if _candidate(candidate, root)
    }


async def collect_subdomains(
    repo: Repository, run_id: UUID, domains: list[str], options: dict[str, Any], *, lease_id: UUID,
) -> list[str]:
    """Compatibility entry point for the modular continuous engine."""
    from app.subdomain_engine.pipeline import collect_subdomains as collect
    return await collect(repo, run_id, domains, options, lease_id=lease_id)
