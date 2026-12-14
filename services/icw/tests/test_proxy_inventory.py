"""Only local files, kernel Unix sockets and fake probes; no upstream I/O."""
import asyncio
import json
import os
import stat
import sys
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from app import main, proxy_inventory, routes_proxy_sources
from app.proxy_inventory import InvalidInventory, load_inventory, parse_inventory, sync_inventory
from app.proxy_inventory_access import UnixAdminApp
from app.proxy_inventory_admin import management_socket
from app.proxy_sources import service
from app.settings import settings
from proxy_inventory_fixture import InventoryRepo, inventory_node


@pytest.fixture(autouse=True)
def _allow_trusted_private_inventory_targets(monkeypatch):
    # The read-only ops inventory may intentionally point at private/internal
    # proxies; the public manual-proxy endpoint has its own default-denied rule.
    monkeypatch.setattr(settings, "proxy_allow_private_endpoints", True)


@pytest.fixture
def fixture(monkeypatch, tmp_path):
    repo = InventoryRepo()
    monkeypatch.setattr(main, "repo", repo)
    monkeypatch.setattr(service, "probe_candidates", repo.probe_candidates)
    path = tmp_path / "authorized.json"
    monkeypatch.setattr(settings, "proxy_inventory_file", str(path))
    # Test-only simulation of a read-only bind mount. The production loader
    # has no environment flag or API field that bypasses this OS check.
    monkeypatch.setattr(proxy_inventory, "readonly_mount", lambda fd: True)
    def install(nodes):
        path.chmod(0o600) if path.exists() else None
        path.write_text(json.dumps({"nodes": nodes}))
        path.chmod(0o400)
    install([inventory_node()])
    return repo, path, install


def inventory(nodes):
    return parse_inventory({"nodes": nodes})


@asynccontextmanager
async def admin_client(tmp_path):
    app = FastAPI()
    app.include_router(routes_proxy_sources.router)
    directory = tmp_path / "private"
    sock_path = directory / "admin.sock"
    sock = management_socket(sock_path)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600
    server = uvicorn.Server(uvicorn.Config(UnixAdminApp(app), log_level="error", lifespan="off", proxy_headers=False))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        while not server.started:
            if task.done():
                await task
            await asyncio.sleep(.01)
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(sock_path)),
                                     base_url="http://127.0.0.1", trust_env=False) as client:
            yield client, sock_path
    finally:
        server.should_exit = True
        await task
        sock.close()
        sock_path.unlink(missing_ok=True)


@pytest.mark.asyncio
async def test_public_tcp_and_forged_identity_are_rejected_before_file_or_repo(fixture, monkeypatch):
    repo, _, _ = fixture
    def forbidden():
        pytest.fail("unauthenticated request reached configuration or repository")
    monkeypatch.setattr(routes_proxy_sources, "load_inventory", forbidden)
    monkeypatch.setattr(routes_proxy_sources, "current_repo", forbidden)
    # Even wrapping the app does not authenticate a TCP scope, including a
    # loopback peer and forged forwarded headers, cookies and authorization.
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=UnixAdminApp(main.app)),
                                base_url="http://127.0.0.1", trust_env=False) as client:
        for headers in ({}, {"Authorization": "Bearer administrator", "X-Forwarded-For": "127.0.0.1",
                             "X-Inventory-Admin": "true", "Cookie": "admin=true"}):
            response = await client.post("/api/v1/proxy-pool/sync", json={"mode": "add"}, headers=headers)
            assert response.status_code == 403
        status = (await client.get("/api/v1/proxy-pool/inventory")).json()
        assert status["enabled"] is False and status["count"] is None
    assert repo.probed == [] and repo.nodes == {} and repo.runs == []


@pytest.mark.asyncio
async def test_out_of_inventory_targets_and_csrf_never_reach_repo(fixture, monkeypatch, tmp_path):
    repo, _, _ = fixture
    monkeypatch.setattr(routes_proxy_sources, "current_repo", lambda: pytest.fail("rejected request reached DB"))
    async with admin_client(tmp_path) as (client, _):
        for extra in ({"nodes": [inventory_node("http://192.0.2.99:8080")]},
                      {"reference": "I own everything"}, {"target": "http://192.0.2.99/"},
                      {"probe_url": "https://example.invalid"}):
            response = await client.post("/api/v1/proxy-pool/sync", json={"mode": "add", **extra})
            assert response.status_code in (413, 422)
        for headers in ({"Origin": "https://attacker.invalid"}, {"Origin": "null"},
                        {"Host": "attacker.invalid"}, {"Sec-Fetch-Site": "cross-site"},
                        {"Origin": "http://127.0.0.1:9999"}):
            assert (await client.post("/api/v1/proxy-pool/sync", json={"mode": "add"}, headers=headers)).status_code == 403
    assert not repo.probed and not repo.nodes and not repo.runs


@pytest.mark.asyncio
async def test_disabled_mutable_and_empty_config_make_no_db_calls(fixture, monkeypatch, tmp_path):
    repo, path, install = fixture
    monkeypatch.setattr(routes_proxy_sources, "current_repo", lambda: pytest.fail("disabled/empty inventory reached DB"))
    async with admin_client(tmp_path) as (client, _):
        monkeypatch.setattr(settings, "proxy_inventory_file", "")
        assert (await client.post("/api/v1/proxy-pool/sync", json={"mode": "add"})).status_code == 503
        monkeypatch.setattr(settings, "proxy_inventory_file", str(path))
        monkeypatch.setattr(proxy_inventory, "readonly_mount", lambda fd: False)
        assert (await client.post("/api/v1/proxy-pool/sync", json={"mode": "add"})).status_code == 503
        monkeypatch.setattr(proxy_inventory, "readonly_mount", lambda fd: True)
        install([])
        for mode in ("add", "recheck"):
            result = (await client.post("/api/v1/proxy-pool/sync", json={"mode": mode})).json()
            assert result["run_id"] is None and result["checked"] == result["added"] == 0
            assert "未读库、写库" in result["message"]
    assert not repo.probed and not repo.nodes and not repo.runs


def test_loader_rejects_symlink_bad_file_and_invalid_authorization(fixture, monkeypatch, tmp_path):
    _, path, install = fixture
    link = tmp_path / "link.json"
    link.symlink_to(path)
    monkeypatch.setattr(settings, "proxy_inventory_file", str(link))
    with pytest.raises(InvalidInventory):
        load_inventory()
    monkeypatch.setattr(settings, "proxy_inventory_file", str(path))
    path.chmod(0o666)
    with pytest.raises(InvalidInventory, match="其他账号不可写"):
        load_inventory()
    path.chmod(0o400)
    node = inventory_node()
    del node["authorization"]
    install([node])
    with pytest.raises(InvalidInventory, match="authorization"):
        load_inventory()


@pytest.mark.asyncio
async def test_exact_inventory_repetition_labels_and_recheck(fixture):
    repo, _, install = fixture
    first = inventory_node("socks5h://192.0.2.11:1080", ["one"])
    alias = inventory_node("socks5://192.0.2.11:1080", ["two"])
    install([first, alias])
    result = await sync_inventory(repo, "add", load_inventory())
    assert (result["added"], result["duplicate"], result["checked"]) == (1, 1, 1)
    key = "socks5://192.0.2.11:1080"
    assert repo.nodes[key]["sources"] == ["manual", "one", "two"]
    await sync_inventory(repo, "add", inventory([inventory_node("http://192.0.2.99:8080")]))
    outside = deepcopy(repo.nodes["http://192.0.2.99:8080"])
    repeat = await sync_inventory(repo, "add", load_inventory())
    assert repeat["checked"] == repeat["added"] == 0 and repeat["existing"] == 1
    repo.nodes[key]["next_probe_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    checked = await sync_inventory(repo, "recheck", load_inventory())
    assert checked["checked"] == checked["ok"] == 1
    assert repo.nodes["http://192.0.2.99:8080"] == outside


@pytest.mark.asyncio
async def test_legal_button_and_cli_match_over_real_unix_socket(fixture, tmp_path):
    repo, _, install = fixture
    script = Path(__file__).resolve().parents[1] / "scripts/sync_proxy_inventory.py"
    async with admin_client(tmp_path) as (client, sock_path):
        status = (await client.get("/api/v1/proxy-pool/inventory")).json()
        assert status["enabled"] is True and status["count"] == 1
        for mode, nodes, broken in [("add", [inventory_node(), inventory_node()], False),
                                    ("recheck", [inventory_node()], False), ("add", [], False),
                                    ("add", [inventory_node("http://192.0.2.11:9999")], False),
                                    ("add", [inventory_node()], True)]:
            install(nodes)
            repo.nodes.clear(); repo.cooling.clear(); repo.broken = broken
            button = (await client.post("/api/v1/proxy-pool/sync", json={"mode": mode})).json()
            repo.nodes.clear(); repo.cooling.clear()
            proc = await asyncio.create_subprocess_exec(sys.executable, str(script), "--mode", mode,
                "--socket", str(sock_path), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await proc.communicate()
            command = json.loads(stdout or stderr)
            assert {k: v for k, v in command.items() if k != "run_id"} == {k: v for k, v in button.items() if k != "run_id"}
            assert proc.returncode == (0 if button["status"] == "succeeded" else 1)


def test_socket_launcher_rejects_unprotected_directories(tmp_path):
    directory = tmp_path / "exposed"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    with pytest.raises(ValueError, match="0700"):
        management_socket(directory / "admin.sock")
    assert not (directory / "admin.sock").exists()
