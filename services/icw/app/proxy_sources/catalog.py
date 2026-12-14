from __future__ import annotations

from app.proxy_sources.base import BaseProxySource, ListSource, SourceBatch


class HunterSource(BaseProxySource):
    id, kind, label = "hunter", "hunter", "Hunter 精准代理"
    protocols, tier, refresh_seconds = ("http", "socks5"), "A", 86400

    async def fetch(self, client, state) -> SourceBatch:
        # Its authenticated, budgeted adapter is executed by SourceService;
        # never accept keys or upstream request options from source settings.
        raise RuntimeError("Hunter 必须通过共享限流与预算适配器采集")


class ProxySourceRegistry:
    def __init__(self) -> None:
        self.sources: dict[str, BaseProxySource] = {}

    def register(self, source: BaseProxySource) -> None:
        if source.id in self.sources:
            raise ValueError("重复的代理来源 ID")
        self.sources[source.id] = source

    def get(self, source_id: str) -> BaseProxySource:
        return self.sources[source_id]


def default_registry() -> ProxySourceRegistry:
    registry = ProxySourceRegistry()

    def add(source_id, owner, repo, branch, path, protocol="mixed", tier="B", enabled=True):
        # Mirrors are tried in order and the original raw address stays last:
        # it is unreachable from some mainland networks but fastest abroad.
        # Each mirror serves byte-identical content for the same commit.
        relative = f"{owner}/{repo}@{branch}/{path}"
        upstream = f"{owner}/{repo}/{branch}/{path}"
        urls = (f"https://cdn.jsdelivr.net/gh/{relative}",
                f"https://ghproxy.net/https://raw.githubusercontent.com/{upstream}",
                f"https://raw.githubusercontent.com/{upstream}")
        registry.register(ListSource(source_id, source_id, ((urls, protocol),),
                                     tier=tier, enabled=enabled))

    add("maximilianfeix", "maximilianfeix", "free-proxy-list", "main", "all.txt", tier="A")
    registry.get("maximilianfeix").label = "全网高产免费代理聚合"
    registry.register(HunterSource())
    return registry


def bootstrap_allowed_urls() -> frozenset[str]:
    """Fixed built-in HTTPS mirror allowlist for empty-pool bootstrap fetches."""
    urls: list[str] = []
    for source in default_registry().sources.values():
        if source.kind != "public_list":
            continue
        for endpoint_urls, _ in getattr(source, "endpoints", ()):
            items = (endpoint_urls,) if isinstance(endpoint_urls, str) else tuple(endpoint_urls)
            urls.extend(url for url in items if url.startswith("https://"))
        fallback = getattr(source, "fallback", "")
        if fallback and fallback.startswith("https://"):
            urls.append(fallback)
    return frozenset(urls)
