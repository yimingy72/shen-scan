from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.proxy_pool import manual_proxy_url, parse_proxy_url

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_CANDIDATES = 30000
SOURCE_TIMEOUT = 10.0


@dataclass(frozen=True)
class Candidate:
    scheme: str
    host: str
    port: int
    proxy_url: str = ""  # Explicit operator configuration only; never set by a public-list parser.

    @property
    def url(self) -> str:
        return self.proxy_url or manual_proxy_url({"scheme": self.scheme, "host": self.host, "port": self.port})

    @property
    def endpoint_key(self) -> str:
        return self.url

    def row(self) -> dict[str, str]:
        return {"url": self.url, "scheme": self.scheme, "endpoint_key": self.endpoint_key}


def parse_candidate(value: str, protocol: str = "http") -> Candidate | None:
    try:
        parsed = parse_proxy_url(value if "://" in value else f"{protocol}://{value}")
        address = ipaddress.ip_address(parsed["host"])
        # Numeric addresses only: no DNS rebinding, scoped IPv6 or credentials
        # from untrusted lists; explicitly reject multicast/reserved ranges.
        if not address.is_global or address.is_multicast or "%" in parsed["host"]:
            return None
        if parsed["username"] or parsed["password"]:
            return None
        scheme = "socks5" if parsed["scheme"] == "socks5h" else parsed["scheme"]
        return Candidate(scheme, str(address), parsed["port"])
    except (ValueError, TypeError):
        return None


@dataclass
class SourceBatch:
    candidates: list[Candidate] = field(default_factory=list)
    raw: int = 0
    not_modified: bool = False
    cache: dict[str, dict[str, str]] = field(default_factory=dict)
    coverage_complete: bool = True
    coverage_note: str = ""
    attempts: list[tuple[str, str]] = field(default_factory=list)


# Transient upstream answers that may be retried on the next mirror. 403 / 429
# and redirects stay terminal so a rate limit is never bypassed by changing host.
RETRYABLE_SOURCE_STATUS = frozenset({404, 410, 500, 502, 503, 504})


class SourceHttpError(RuntimeError):
    def __init__(self, status: int, retry_after: str = "") -> None:
        super().__init__(f"来源返回 HTTP {status}")
        self.status = status
        self.retry_after = retry_after


class SourceFetchError(RuntimeError):
    """No address of a source produced a body; keep every attempt for the run row."""

    def __init__(self, source_id: str, attempts: list[tuple[str, str]]) -> None:
        detail = "；".join(f"{url} -> {status}" for url, status in attempts) or "无可用地址"
        super().__init__(f"来源 {source_id} 全部地址不可用：{detail}")
        self.attempts = attempts


class BaseProxySource(ABC):
    id: str
    kind = "public_list"
    enabled = True
    tier = "B"
    refresh_seconds = 1800
    protocols: tuple[str, ...] = ("http",)
    label: str

    def spec(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in
                ("id", "kind", "enabled", "tier", "refresh_seconds", "protocols", "label")}

    @abstractmethod
    async def fetch(self, client: httpx.AsyncClient, state: dict[str, Any]) -> SourceBatch: ...


class ListSource(BaseProxySource):
    """One list body, fetched from an ordered tuple of mirror addresses.

    An ``endpoints`` item is ``(url, protocol)`` or ``(urls, protocol)`` where
    ``urls`` are mirrors of the same file. Mirrors exist because
    raw.githubusercontent.com is unreachable from some mainland networks; the
    original address stays last so overseas deployments keep their direct
    path. A transport error or a transient status moves to the next address,
    while 403 / 429 and redirects end the fetch immediately.
    """

    def __init__(self, source_id: str, label: str,
                 endpoints: tuple[tuple[str | tuple[str, ...], str], ...],
                 *, tier: str = "B", enabled: bool = True, fallback: str = "",
                 json_format: bool = False) -> None:
        self.id, self.label = source_id, label
        self.endpoints = tuple(((urls,) if isinstance(urls, str) else tuple(urls), protocol)
                               for urls, protocol in endpoints)
        self.protocols = tuple(dict.fromkeys(p for _, p in self.endpoints))
        if "mixed" in self.protocols:
            self.protocols = ("http", "https", "socks4", "socks5")
        self.tier, self.enabled, self.fallback = tier, enabled, fallback
        self.json_format = json_format
        self.refresh_seconds = 1800 if enabled else 21600

    async def _read(self, client: httpx.AsyncClient, url: str,
                    cached: dict[str, str]) -> tuple[str | None, dict[str, str]]:
        headers = {}
        # Old cache rows contain only validators. Fetch their body once before
        # sending conditionals; a 304 alone cannot revive expired tombstones.
        if "body" in cached and cached.get("etag"):
            headers["If-None-Match"] = cached["etag"]
        if "body" in cached and cached.get("last_modified"):
            headers["If-Modified-Since"] = cached["last_modified"]
        # URLs come exclusively from the server catalog. Never follow redirects
        # to a new (possibly internal) host and never expose a custom URL API.
        async with client.stream("GET", url, headers=headers, follow_redirects=False) as response:
            if response.status_code == 304:
                return None, cached
            if response.status_code != 200:
                raise SourceHttpError(response.status_code, response.headers.get("Retry-After", ""))
            if int(response.headers.get("Content-Length") or 0) > MAX_BODY_BYTES:
                raise ValueError("来源响应超过 4 MiB 限制")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > MAX_BODY_BYTES:
                    raise ValueError("来源响应超过 4 MiB 限制")
            digest = hashlib.sha256(body).hexdigest()
            cache = {"etag": response.headers.get("etag", ""),
                     "last_modified": response.headers.get("last-modified", ""), "sha256": digest,
                     "body": body.decode("utf-8-sig")}
            return (None if digest == cached.get("sha256") else body.decode("utf-8-sig")), cache

    async def _read_with_mirrors(
        self, client: httpx.AsyncClient, source_id: str, urls: tuple[str, ...],
        previous: dict[str, Any], share: float | None,
    ) -> tuple[str, str | None, dict[str, str], list[tuple[str, str]]]:
        """Read the first working address and report every attempt.

        ``share`` bounds a single address so one blocked or silent host cannot
        consume the whole fetch budget; the single-address case keeps the
        historical un-split timeout.
        """
        attempts: list[tuple[str, str]] = []
        for url in urls:
            # A single-address source keeps the historical whole-budget
            # timeout, so its original transport / timeout error still reaches
            # the run row unchanged instead of becoming an attempt summary.
            if share is None:
                content, cache = await self._read(client, url, previous.get(url, {}))
                attempts.append((url, "HTTP 304" if content is None else "HTTP 200"))
                return url, content, cache, attempts
            try:
                async with asyncio.timeout(share):
                    content, cache = await self._read(client, url, previous.get(url, {}))
            except SourceHttpError as exc:
                attempts.append((url, f"HTTP {exc.status}"))
                if exc.status not in RETRYABLE_SOURCE_STATUS:
                    raise
                continue
            except TimeoutError:
                attempts.append((url, "超时"))
                continue
            except (httpx.HTTPError, OSError) as exc:
                attempts.append((url, f"连接失败 {type(exc).__name__}"))
                continue
            attempts.append((url, "HTTP 304" if content is None else "HTTP 200"))
            return url, content, cache, attempts
        raise SourceFetchError(source_id, attempts)

    async def fetch(self, client: httpx.AsyncClient, state: dict[str, Any]) -> SourceBatch:
        batch = SourceBatch()
        previous = state.get("http_cache") or {}
        unchanged = True
        # Every configured address gets an equal share of the shared budget so
        # an unreachable mirror cannot starve the fallback that still works.
        addresses = [tuple(urls) + ((self.fallback,) if self.fallback and self.fallback not in urls else ())
                     for urls, _ in self.endpoints]
        total = sum(len(urls) for urls in addresses)
        share = SOURCE_TIMEOUT / total if total > 1 else None
        # The hard timeout covers the entire fetch, including streaming and a
        # v3 fallback; 403/429 never fall back or rotate an exit.
        async with asyncio.timeout(SOURCE_TIMEOUT):
            for urls, (_, protocol) in zip(addresses, self.endpoints):
                url, content, cache, attempts = await self._read_with_mirrors(
                    client, self.id, urls, previous, share)
                batch.attempts.extend(attempts)
                batch.cache[url] = cache
                if content is None:
                    content = cache.get("body")
                    if content is None:
                        raise ValueError("来源返回 304 但没有可复用候选缓存")
                else:
                    unchanged = False
                values: list[tuple[str, str]] = []
                if self.json_format:
                    data = json.loads(content)
                    for row in data.get("data", []):
                        for scheme in row.get("protocols", []):
                            # GeoNode's 'https' means HTTP CONNECT support.
                            scheme = "http" if scheme == "https" else scheme
                            values.append((f"{row.get('ip')}:{row.get('port')}", scheme))
                    batch.coverage_complete = len(data.get("data", [])) >= int(data.get("total") or 0)
                    batch.coverage_note = "GeoNode 最新 500 条，非全库" if not batch.coverage_complete else ""
                else:
                    values = [(line.strip(), protocol) for line in content.splitlines()
                              if line.strip() and not line.lstrip().startswith("#")]
                batch.raw += len(values)
                for value, scheme in values:
                    if scheme == "mixed" and "://" not in value:
                        continue  # mixed lists must identify the actual protocol
                    candidate = parse_candidate(value, scheme)
                    if candidate:
                        batch.candidates.append(candidate)
                if "api.proxyscrape.com/v4/" in url and len(values) >= 2000:
                    batch.coverage_complete = False
                    batch.coverage_note = "ProxyScrape 单次 2000 条上限，未声明全库覆盖"
                if batch.raw > MAX_CANDIDATES:
                    raise ValueError("来源候选数超过 30000 限制")
        batch.not_modified = unchanged
        batch.candidates = list({c.endpoint_key: c for c in batch.candidates}.values())
        return batch
