from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, AsyncIterator


class SubdomainError(RuntimeError):
    pass


@dataclass(frozen=True)
class CollectorSpec:
    id: str
    name: str
    category: str
    homepage: str
    description: str = ""
    key_url: str | None = None
    availability: str = "supported"
    auth_mode: str = "none"
    credential_fields: tuple[dict[str, Any], ...] = ()
    quota_note: str = "覆盖与额度以服务及账户权限为准"
    network_transport: str = "http"
    proxy_mode: str = "pool"
    allowed_proxy_modes: tuple[str, ...] = ("pool", "cn_pool", "overseas_pool")
    timeout_seconds: int = 10
    max_concurrency: int = 1
    default_enabled: bool = False
    min_interval_seconds: float = 1.0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CandidateBatch:
    names: tuple[str, ...] = ()
    cursor: str | None = None
    complete: bool = True
    reported_total: int | None = None
    coverage_note: str | None = None
    requests: int = 1
    cache_hit: bool = False


@dataclass
class SourceTestResult:
    ok: bool = False
    status: str = "failed"
    http_status: int | None = None
    checks: dict[str, str] = field(default_factory=lambda: {
        "connectivity": "unverified", "credentials": "unverified", "capability": "unverified",
    })
    quota: dict[str, Any] = field(default_factory=lambda: dict.fromkeys(
        ("remaining", "limit", "unit", "plan", "note")))
    error: dict[str, Any] | None = None
    hint: str | None = None
    quota_consumed: bool = False


class SourceFailure(RuntimeError):
    """Only fixed safe messages cross the HTTP/collector trust boundary."""

    def __init__(self, code: str, message: str, *, retry_after: float = 0,
                 http_status: int | None = None):
        super().__init__(message)
        self.code, self.message = code, message
        self.retry_after, self.http_status = retry_after, http_status

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "field": None,
                "retryable": self.code in {"TIMEOUT", "NETWORK_ERROR", "RATE_LIMITED"},
                "retry_after_ms": int(self.retry_after * 1000) or None}


class BaseSubdomainCollector(ABC):
    spec: CollectorSpec

    @abstractmethod
    def collect(self, ctx: Any, root: str) -> AsyncIterator[CandidateBatch]: ...

    @abstractmethod
    async def test(self, ctx: Any, mode: str, allow_quota_consumption: bool = False) -> SourceTestResult: ...
