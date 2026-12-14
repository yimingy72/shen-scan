"""Tests for PostgreSQL schema isolation and internal proxy shared-secret auth."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app import icp_budget
from app import main as icw_main
from app import repository
from app.proxy_inventory_access import UnixAdminApp


@pytest.mark.parametrize("bad_schema", ["icw;DROP TABLE x", "1bad", "UpperCase", "has-dash", "a" * 64])
def test_resolve_db_schema_rejects_invalid_names(monkeypatch, bad_schema):
    monkeypatch.setenv("ICW_DB_SCHEMA", bad_schema)
    with pytest.raises(ValueError, match="invalid PostgreSQL schema name"):
        repository.resolve_db_schema()


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("icw", "icw"),
        (" custom_schema_1 ", "custom_schema_1"),
        ("public", "public"),
        ("", ""),
    ],
)
def test_resolve_db_schema_accepts_valid_or_empty(monkeypatch, raw, expected):
    monkeypatch.setenv("ICW_DB_SCHEMA", raw)
    assert repository.resolve_db_schema() == expected


@pytest.mark.asyncio
async def test_create_pool_creates_schema_and_sets_search_path(monkeypatch):
    executed: list[str] = []
    pool_calls: list[dict] = []

    class _FakeConn:
        async def execute(self, sql: str):
            executed.append(sql)

        async def close(self):
            return None

    async def fake_connect(url: str):
        return _FakeConn()

    async def fake_create_pool(url: str, **kwargs):
        pool_calls.append(kwargs)
        return "fake-pool"

    monkeypatch.setenv("ICW_DB_SCHEMA", "icw")
    monkeypatch.setattr(repository.asyncpg, "connect", fake_connect)
    monkeypatch.setattr(repository.asyncpg, "create_pool", fake_create_pool)

    pool = await repository.create_pool("postgresql://user:pass@127.0.0.1:5432/db", min_size=1, max_size=4)
    assert pool == "fake-pool"
    assert executed == ["CREATE SCHEMA IF NOT EXISTS icw"]
    assert pool_calls[0]["server_settings"] == {"search_path": "icw,public"}

    executed.clear()
    pool_calls.clear()
    monkeypatch.setenv("ICW_DB_SCHEMA", "")
    await repository.create_pool("postgresql://user:pass@127.0.0.1:5432/db")
    assert executed == []
    assert "server_settings" not in pool_calls[0]


@pytest.mark.asyncio
async def test_ymicp_budget_honors_icw_db_schema(monkeypatch):
    monkeypatch.setitem(sys.modules, "icp_budget", icp_budget)
    path = Path(__file__).parents[2] / "ymicp/ymicp_icp_budget.py"
    spec = importlib.util.spec_from_file_location("ymicp_budget_schema_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    pool_calls: list[dict] = []

    async def fake_create_pool(url: str, **kwargs):
        pool_calls.append({"url": url, **kwargs})
        return SimpleNamespace(close=lambda: None)

    monkeypatch.setattr(module.asyncpg, "create_pool", fake_create_pool)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@127.0.0.1:5432/db")
    monkeypatch.setenv("ICW_DB_SCHEMA", "icw")

    app: dict = {}
    await module.start_budget(app)
    assert pool_calls[0]["server_settings"] == {"search_path": "icw,public"}

    monkeypatch.setenv("ICW_DB_SCHEMA", "bad;schema")
    with pytest.raises(ValueError, match="invalid ICW_DB_SCHEMA"):
        await module.start_budget({})


@pytest.mark.asyncio
async def test_internal_proxy_secret_middleware(monkeypatch):
    monkeypatch.setattr(icw_main, "pool", None)
    monkeypatch.setattr(icw_main, "repo", None)

    transport = httpx.ASGITransport(app=icw_main.app, client=("10.0.0.5", 12345))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        # Empty secret preserves test compatibility: reaches route handler (503 since repo=None).
        monkeypatch.setenv("ICW_INTERNAL_PROXY_SECRET", "")
        resp = await client.get("/api/v1/overview")
        assert resp.status_code == 503

        # Configured secret blocks missing or mismatched header on /api/v1/* and non-loopback /api/health.
        monkeypatch.setenv("ICW_INTERNAL_PROXY_SECRET", "s3cr3t-proxy-token")
        assert (await client.get("/api/v1/overview")).status_code == 401
        assert (
            await client.get("/api/v1/overview", headers={"X-Shen-Internal-Auth": "wrong-token"})
        ).status_code == 401
        assert (await client.get("/api/health")).status_code == 401

        # Matching secret reaches handler.
        ok_v1 = await client.get(
            "/api/v1/overview",
            headers={"X-Shen-Internal-Auth": "s3cr3t-proxy-token"},
        )
        assert ok_v1.status_code == 503
        ok_health = await client.get(
            "/api/health",
            headers={"X-Shen-Internal-Auth": "s3cr3t-proxy-token"},
        )
        assert ok_health.status_code == 503

    # Loopback /api/health does not require the internal secret.
    loopback_transport = httpx.ASGITransport(app=icw_main.app, client=("127.0.0.1", 12345))
    async with httpx.AsyncClient(transport=loopback_transport, base_url="http://127.0.0.1:8000") as client:
        monkeypatch.setenv("ICW_INTERNAL_PROXY_SECRET", "s3cr3t-proxy-token")
        assert (await client.get("/api/health")).status_code == 503

    # UDS inventory admin channel continues working without HTTP secret.
    uds_transport = httpx.ASGITransport(app=UnixAdminApp(icw_main.app))
    # Force server/client=None in scope by testing ASGITransport defaults vs explicit scope check:
    received_statuses: list[int] = []

    async def send(message):
        if message["type"] == "http.response.start":
            received_statuses.append(message["status"])

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    monkeypatch.setenv("ICW_INTERNAL_PROXY_SECRET", "s3cr3t-proxy-token")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/api/v1/proxy-pool/inventory",
        "raw_path": b"/api/v1/proxy-pool/inventory",
        "query_string": b"",
        "headers": [(b"host", b"127.0.0.1")],
        "server": None,
        "client": None,
    }
    await UnixAdminApp(icw_main.app)(scope, receive, send)
    assert received_statuses and received_statuses[0] != 401
