import asyncio
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app import hunter_proxy_pool as hpp
from app import main
from app.hunter_proxy_pool import probe_job_manager


def _pool_row(
    idx: int,
    *,
    status: str = "probing",
    source: str = "maximilianfeix",
    scheme: str = "http",
    region: str = "unknown",
    icp_ok: bool = False,
    tyc_ok: bool = False,
    global_ok: bool = False,
):
    return {
        "id": uuid4(),
        "url": f"{scheme}://198.51.100.{(idx % 250) + 1}:{8000 + idx}",
        "scheme": scheme,
        "endpoint_key": f"{scheme}://198.51.100.{(idx % 250) + 1}:{8000 + idx}",
        "source": source,
        "hunter_query": "",
        "status": status,
        "latency_ms": None,
        "success_count": 0,
        "fail_count": 0,
        "last_probe_at": None,
        "last_ok_at": None,
        "last_error": "",
        "created_at": datetime.now(timezone.utc),
        "disabled_at": None,
        "approved": status == "active",
        "region": region,
        "capabilities": {
            "global_ok": global_ok,
            "icp_ok": icp_ok,
            "tyc_ok": tyc_ok,
        },
    }


def _manual_row(
    idx: int,
    *,
    status: str = "configured",
    scheme: str = "http",
    region_hint: str = "unknown",
    enabled: bool = True,
    tyc_ok: bool = False,
):
    now = datetime.now(timezone.utc)
    return {
        "id": uuid4(),
        "scheme": scheme,
        "host": f"198.51.100.{(idx % 250) + 1}",
        "port": 9000 + idx,
        "username": "",
        "password": "",
        "region_hint": region_hint,
        "enabled": enabled,
        "status": status,
        "tyc_ok": tyc_ok,
        "latency_ms": None,
        "failure_count": 0,
        "cooldown_seconds": 0.0,
        "last_error": "",
        "last_tested_at": None,
        "created_at": now,
        "updated_at": now,
    }


@pytest.fixture(autouse=True)
def _reset_probe_jobs():
    probe_job_manager.reset()
    yield
    probe_job_manager.reset()


def test_probe_all_and_summary_routes_are_registered():
    paths = {route.path for route in main.app.routes}
    assert {
        "/api/v1/proxy-pool/summary",
        "/api/v1/proxy-pool/probe-all",
        "/api/v1/proxy-pool/probe-status",
        "/api/v1/settings/manual-proxies/probe-all",
        "/api/v1/settings/manual-proxies/probe-status",
    } <= paths


@pytest.mark.asyncio
async def test_proxy_pool_probe_all_async_progress_filters_and_singleton_mutex(monkeypatch):
    rows = [
        _pool_row(1, status="probing", source="maximilianfeix", scheme="http", region="unknown"),
        _pool_row(2, status="active", source="hunter", scheme="socks5", region="cn", icp_ok=True),
        _pool_row(3, status="probing", source="maximilianfeix", scheme="http", region="overseas"),
        _pool_row(4, status="dead", source="maximilianfeix", scheme="http", region="unknown"),
    ]
    recorded_filter_calls = []

    class Repo:
        pool = object()

        async def get_proxy_pool_settings(self):
            return {"probe_concurrency": 4, "failure_threshold": 3}

        async def list_proxy_pool_nodes(self, **kwargs):
            recorded_filter_calls.append(kwargs)
            matched = []
            for row in rows:
                if kwargs.get("status") and row["status"] != kwargs["status"]:
                    continue
                if kwargs.get("source") and row["source"] != kwargs["source"]:
                    continue
                if kwargs.get("protocol") and row["scheme"] != kwargs["protocol"]:
                    continue
                if kwargs.get("region") and row["region"] != kwargs["region"]:
                    continue
                if kwargs.get("capability") and not row["capabilities"].get(kwargs["capability"]):
                    continue
                if kwargs.get("keyword") and kwargs["keyword"].lower() not in row["url"].lower():
                    continue
                matched.append(row)
            offset = kwargs.get("offset", 0)
            limit = kwargs.get("limit", 1000)
            return matched[offset : offset + limit], len(matched), {"active": 1, "probing": 2, "dead": 1}

        async def proxy_pool_nodes_by_ids(self, ids):
            wanted = set(ids)
            return [r for r in rows if r["id"] in wanted]

    gate = asyncio.Event()
    probed_batches = []

    async def fake_probe_nodes(self, nodes, *, concurrency=None, failure_threshold=None, on_item=None):
        batch = list(nodes)
        probed_batches.append([n["id"] for n in batch])
        for idx, _node in enumerate(batch):
            if idx == 0:
                await gate.wait()
            ok = idx % 2 == 0
            if on_item is not None:
                on_item(ok, False)
            await asyncio.sleep(0)
        ok_count = sum(1 for i in range(len(batch)) if i % 2 == 0)
        return {
            "items": [],
            "ok": ok_count,
            "failed": len(batch) - ok_count,
            "skipped": 0,
            "limited": False,
            "message": "ok",
        }

    monkeypatch.setattr(main, "repo", Repo())
    monkeypatch.setattr(hpp.HunterProxyPoolService, "probe_nodes", fake_probe_nodes)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        idle = await client.get("/api/v1/proxy-pool/probe-status")
        assert idle.status_code == 200
        assert idle.json()["status"] == "idle"
        assert idle.json()["running"] is False

        # Trigger with filter source=maximilianfeix&protocol=http (matches row 1, 3, and dead row 4 excluded by default)
        started = await client.post(
            "/api/v1/proxy-pool/probe-all",
            json={"source": "maximilianfeix", "protocol": "http", "keyword": "198.51.100"},
        )
        assert started.status_code == 202
        body = started.json()
        assert body["status"] == "running"
        assert body["running"] is True
        assert body["total"] == 2
        assert body["done"] == 0
        assert body["started_at"] is not None
        assert body["finished_at"] is None
        assert body["filters"]["source"] == "maximilianfeix"

        # Anti-reentrancy mutex: concurrent trigger returns same running job without spawning a second run
        duplicate = await client.post("/api/v1/proxy-pool/probe-all", json={})
        assert duplicate.status_code == 202
        dup_body = duplicate.json()
        assert dup_body["job_id"] == body["job_id"]
        assert dup_body["already_running"] is True
        assert dup_body["running"] is True

        # Unblock background task and wait for completion
        gate.set()
        final = await probe_job_manager.wait("pool")
        assert final["status"] == "succeeded"
        assert final["running"] is False
        assert final["total"] == 2
        assert final["done"] == 2
        assert final["healthy"] == 1
        assert final["failed"] == 1
        assert final["finished_at"] is not None

        status_resp = await client.get("/api/v1/proxy-pool/probe-status")
        assert status_resp.status_code == 200
        assert status_resp.json()["done"] == 2
        assert status_resp.json()["healthy"] == 1

    assert len(probed_batches) == 1
    assert set(probed_batches[0]) == {rows[0]["id"], rows[2]["id"]}
    assert recorded_filter_calls[0]["source"] == "maximilianfeix"
    assert recorded_filter_calls[0]["protocol"] == "http"
    assert recorded_filter_calls[0]["keyword"] == "198.51.100"


@pytest.mark.asyncio
async def test_proxy_pool_probe_preserves_sync_ids_and_supports_async_mode(monkeypatch):
    rows = [_pool_row(1, status="active"), _pool_row(2, status="probing")]

    class Repo:
        pool = object()

        async def proxy_pool_nodes_by_ids(self, ids):
            wanted = set(ids)
            return [r for r in rows if r["id"] in wanted]

        async def list_proxy_pool_nodes(self, **kwargs):
            return rows, len(rows), {"active": 1, "probing": 1, "dead": 0}

    async def fake_probe_nodes(self, nodes, *, concurrency=None, failure_threshold=None, on_item=None):
        batch = list(nodes)
        items = [
            {
                "id": n["id"],
                "status": "active",
                "latency_ms": 42,
                "error": "",
                "skipped": False,
                "success": True,
            }
            for n in batch
        ]
        if on_item is not None:
            for _ in batch:
                on_item(True, False)
        return {"items": items, "ok": len(batch), "failed": 0, "skipped": 0, "limited": False, "message": "ok"}

    monkeypatch.setattr(main, "repo", Repo())
    monkeypatch.setattr(hpp.HunterProxyPoolService, "probe_nodes", fake_probe_nodes)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        # Backward-compatible sync probe for explicit node IDs
        sync_resp = await client.post("/api/v1/proxy-pool/probe", json={"ids": [str(rows[0]["id"])]})
        assert sync_resp.status_code == 200
        assert sync_resp.json()["ok"] == 1
        assert len(sync_resp.json()["items"]) == 1

        # Async mode via /proxy-pool/probe
        async_resp = await client.post("/api/v1/proxy-pool/probe", json={"probe_all": True, "async_mode": True})
        assert async_resp.status_code == 202
        assert async_resp.json()["total"] == 2
        done = await probe_job_manager.wait("pool")
        assert done["healthy"] == 2 and done["done"] == 2


@pytest.mark.asyncio
async def test_manual_proxy_probe_all_respects_concurrency_and_cooling(monkeypatch):
    manual_rows = [_manual_row(1), _manual_row(2), _manual_row(3)]
    max_inflight = 0
    inflight = 0

    class Repo:
        async def list_manual_proxies(self):
            return manual_rows

        async def get_proxy_pool_settings(self):
            return {"probe_concurrency": 2}

    async def fake_test_manual_proxy(proxy_id):
        nonlocal inflight, max_inflight
        inflight += 1
        max_inflight = max(max_inflight, inflight)
        await asyncio.sleep(0.01)
        inflight -= 1
        if proxy_id == manual_rows[0]["id"]:
            return main.ManualProxyTestResponse(proxy_id=proxy_id, latency_ms=25, target="https://beian.miit.gov.cn/")
        if proxy_id == manual_rows[1]["id"]:
            raise HTTPException(429, "工信部接口限流，请等待冷却")
        raise HTTPException(502, "代理连接失败")

    monkeypatch.setattr(main, "repo", Repo())
    monkeypatch.setattr(main, "test_manual_proxy", fake_test_manual_proxy)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        resp = await client.post("/api/v1/settings/manual-proxies/probe-all", json={})
        assert resp.status_code == 202
        assert resp.json()["running"] is True
        assert resp.json()["total"] == 3

        dup = await client.post("/api/v1/settings/manual-proxies/probe-all", json={})
        assert dup.status_code == 202
        assert dup.json()["already_running"] is True

        final = await probe_job_manager.wait("manual")
        assert final["status"] == "succeeded"
        assert final["done"] == 3
        assert final["healthy"] == 1
        assert final["skipped"] == 1
        assert final["failed"] == 1
        assert final["limited"] is True

        polled = await client.get("/api/v1/settings/manual-proxies/probe-status")
        assert polled.status_code == 200
        assert polled.json()["done"] == 3

    assert max_inflight <= 2


@pytest.mark.asyncio
async def test_proxy_pool_summary_counts_unknown_region_icp_ok_and_separates_cn(monkeypatch):
    class Repo:
        async def get_runtime_config(self):
            return {
                "manual_proxies": [
                    _manual_row(1, status="ok", region_hint="unknown", tyc_ok=True),
                    _manual_row(2, status="ok", region_hint="cn", tyc_ok=False),
                    _manual_row(3, status="configured", region_hint="cn", tyc_ok=False),
                ],
                "proxy_pool_nodes": [
                    _pool_row(1, status="active", region="unknown", icp_ok=True, tyc_ok=True, global_ok=False),
                    _pool_row(2, status="active", region="unknown", icp_ok=True, tyc_ok=False, global_ok=True),
                    _pool_row(3, status="active", region="cn", icp_ok=True, tyc_ok=False, global_ok=False),
                    _pool_row(4, status="active", region="overseas", icp_ok=False, tyc_ok=False, global_ok=True),
                    _pool_row(5, status="dead", region="unknown", icp_ok=True, tyc_ok=True, global_ok=True),
                ],
            }

    monkeypatch.setattr(main, "repo", Repo())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as client:
        resp = await client.get("/api/v1/proxy-pool/summary")
        assert resp.status_code == 200
        data = resp.json()
        # 2 ok manual + 3 active pool icp_ok (2 with unknown region + 1 with cn) = 5 icp_ok total!
        assert data["icp_ok"] == 5
        # Only 1 manual (cn) + 1 pool (cn) = 2 cn_ok!
        assert data["cn_ok"] == 2
        assert data["manual_icp_ok"] == 2
        assert data["pool_icp_ok"] == 3
        assert data["tyc_ok"] == 2
        assert data["manual_tyc_ok"] == 1
        assert data["pool_tyc_ok"] == 1
        assert data["global_ok"] == 4  # 2 manual + 2 pool global_ok
