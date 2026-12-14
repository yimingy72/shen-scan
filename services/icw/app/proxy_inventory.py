"""Synchronize only endpoints named in an operator's explicit authorization inventory.

Source labels are provenance, never permission. No source fetch or Hunter call
belongs in this service; an empty inventory never means the entire pool.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from app.proxy_pool import manual_proxy_url, parse_proxy_url
from app.proxy_sources.service import ProxySourceService
from app.settings import settings

MAX_INVENTORY_BYTES = 1_000_000


class InvalidInventory(ValueError):
    """Only locally generated validation messages may reach an API response."""


@dataclass(frozen=True)
class AuthorizedInventory:
    nodes: tuple[dict, ...]
    duplicates: int


def parse_inventory(data: object) -> AuthorizedInventory:
    """Parse the operator-installed file, never an HTTP request body."""
    if not isinstance(data, dict) or set(data) != {"nodes"}:
        raise InvalidInventory("服务端授权清单顶层仅允许 nodes 字段")
    nodes = data["nodes"]
    if not isinstance(nodes, list) or len(nodes) > 1000:
        raise InvalidInventory("nodes 须为最多 1000 条的数组")
    unique: dict[str, dict] = {}
    for index, node in enumerate(nodes, 1):
        prefix = f"第 {index} 项："
        if not isinstance(node, dict) or set(node) != {"proxy_url", "authorization", "sources"}:
            raise InvalidInventory(prefix + "须提供 proxy_url、authorization 与 sources")
        authorization = node["authorization"]
        if (not isinstance(authorization, dict) or set(authorization) != {"basis", "reference"}
                or authorization["basis"] not in ("owned", "permission")
                or not isinstance(authorization["reference"], str)
                or not 1 <= len(authorization["reference"].strip()) <= 240):
            raise InvalidInventory(prefix + "须逐节点声明 owned / permission 及有效权属或授权记录 reference")
        sources = node["sources"]
        if (not isinstance(sources, list) or not 1 <= len(sources) <= 10
                or any(not isinstance(s, str) or not re.fullmatch(r"[\w.:/-]{1,80}", s) for s in sources)):
            raise InvalidInventory(prefix + "sources 须含 1–10 个来源标签（字母、数字、下划线、点、冒号、斜线或短横线）")
        try:
            if not isinstance(node["proxy_url"], str) or len(node["proxy_url"]) > 2048:
                raise ValueError()
            parsed = parse_proxy_url(node["proxy_url"])
            try:
                parsed["host"] = str(ipaddress.ip_address(parsed["host"]))
            except ValueError:
                pass  # Explicit operator hostnames remain valid.
            # Match the pool's existing SOCKS5 alias deduplication contract.
            if parsed["scheme"] == "socks5h":
                parsed["scheme"] = "socks5"
            url = manual_proxy_url(parsed)
        except (ValueError, UnicodeError):
            raise InvalidInventory(prefix + "代理地址或端口无效") from None
        if url not in unique:
            unique[url] = {"url": url, "scheme": parsed["scheme"], "endpoint_key": url, "sources": []}
        unique[url]["sources"] = sorted(set(unique[url]["sources"]) | set(sources))
    return AuthorizedInventory(tuple(unique.values()), len(nodes) - len(unique))


def readonly_mount(fd: int) -> bool:
    return bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)


def load_inventory() -> AuthorizedInventory:
    """Fail closed unless ops supplied a trusted, read-only mounted file."""
    path = Path(settings.proxy_inventory_file)
    if not settings.proxy_inventory_file or not path.is_absolute():
        raise InvalidInventory("未配置服务端只读授权清单，同步默认关闭")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                    or info.st_size > MAX_INVENTORY_BYTES or not readonly_mount(stream.fileno())):
                raise InvalidInventory("授权清单须为运维所有、其他账号不可写、只读挂载的普通文件，且不超过 1 MB")
            raw = stream.read(MAX_INVENTORY_BYTES + 1)
        if len(raw) > MAX_INVENTORY_BYTES:
            raise InvalidInventory("服务端授权清单超过 1 MB")
        return parse_inventory(json.loads(raw))
    except InvalidInventory:
        raise
    except (OSError, ValueError, UnicodeError):
        raise InvalidInventory("服务端只读授权清单不可用或 JSON 无效，同步已关闭") from None


async def sync_inventory(repo, mode: str, inventory: AuthorizedInventory) -> dict:
    if mode not in ("add", "recheck"):
        raise InvalidInventory("mode 须为 add 或 recheck")
    nodes, duplicates = inventory.nodes, inventory.duplicates
    summary = {"mode": mode, "requested": len(nodes) + duplicates, "unique": len(nodes),
               "duplicate": duplicates, "added": 0, "existing": 0, "checked": 0,
               "ok": 0, "failed": 0, "skipped": 0, "missing": 0, "errors": []}
    if not nodes:
        # An empty configured inventory must not even read the pool or write
        # a history row, let alone expand into a full-pool probe.
        return {**summary, "status": "succeeded", "run_id": None,
                "message": "服务端授权清单为空：未读库、写库或发出探测"}
    service = ProxySourceService(repo)
    try:
        # The lookup is by exact canonical endpoints, never by source label,
        # current page, all imported nodes, or an omitted/empty ids argument.
        rows = [dict(row) for row in await repo.proxy_inventory_nodes([n["url"] for n in nodes])]
        existing = {row["endpoint_key"] for row in rows}
        summary["existing"] = len(existing)
        if mode == "add":
            new = [node for node in nodes if node["url"] not in existing]

            async def observed(result):
                summary["checked"] += 1
                summary["ok"] += int(result.global_ok)
                summary["failed"] += int(not result.global_ok)

            if new:
                saved = await service.ingest_candidates(new, "manual", on_result=observed)
                summary["added"] = sum(bool(row["added"]) for row in saved)
                summary["skipped"] = len(new) - summary["checked"]
        else:
            summary["missing"] = len(nodes) - len(existing)
            if rows:
                result = await service.probe_nodes(rows)
                summary.update(ok=result["ok"], failed=result["failed"], skipped=result["skipped"],
                               checked=result["ok"] + result["failed"])
        # Provenance is additive; keep existing health, credentials and tags.
        await repo.link_proxy_inventory_sources(list(nodes))
        summary["status"] = "partial" if summary["failed"] or summary["missing"] else "succeeded"
    except asyncio.CancelledError:
        raise
    except Exception:
        # Upstream/DB exceptions can reflect credential-bearing URLs. Persist
        # only safe feedback; a partial write is safe to submit again.
        summary["status"] = "failed"
        summary["errors"] = ["授权清单更新未完成；已保存结果保留，可重试同一清单"]
    if summary["failed"]:
        summary["errors"].append("部分清单节点未通过既有检测，未作为新增可用节点入池")
    summary["message"] = ("空清单：未新增、复查或删除任何节点" if not nodes else
                          "仅处理本次授权清单中的持久池节点；未采集免费渠道或 Hunter，未删除清单外节点")
    run = await repo.record_proxy_inventory_run(summary)
    return {**summary, "run_id": str(run["id"])}
