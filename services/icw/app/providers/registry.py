from __future__ import annotations

from typing import Any
from collections.abc import Awaitable, Callable

from app.providers.names import normalize_providers
from app.providers.tianyancha import AnonymousTianyancha, verified_tyc_routes
from app.settings import settings


def build_providers(
    provider_ids: list[str] | None,
    config: dict[str, Any] | None = None,
    config_loader: Callable[[], Awaitable[dict[str, Any]]] | None = None,
) -> list:
    runtime = config or {}
    routes = verified_tyc_routes(runtime)
    providers = []
    for provider_id in normalize_providers(provider_ids):
        if provider_id == "tianyancha":
            providers.append(AnonymousTianyancha(
                settings.tianyancha_base_url,
                proxy=routes,
                config_loader=config_loader,
            ))
    return providers
