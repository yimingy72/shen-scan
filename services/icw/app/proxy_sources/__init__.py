"""Curated proxy discovery. Observations never grant ICP/enterprise access."""
from app.proxy_sources.catalog import ProxySourceRegistry, default_registry

__all__ = ["ProxySourceRegistry", "default_registry"]
