"""Local inventory fixture: no database, source discovery or external sockets."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_URL, uuid4, uuid5

from app.proxy_sources.prober import ProbeResult


class InventoryRepo:
    def __init__(self):
        self.nodes = {}
        self.runs = []
        self.probed = []
        self.cooling = set()
        self.broken = False
        self.reads = 0
        self.writes = 0
        self.enabled = {"maximilianfeix": False, "hunter": False}

    async def proxy_inventory_nodes(self, endpoints):
        self.reads += 1
        if self.broken:
            raise RuntimeError("do not expose http://secret:password@fixture.test:80")
        return [deepcopy(row) for key, row in self.nodes.items() if key in endpoints]

    async def eligible_proxy_candidates(self, values):
        return [v for v in values if v["url"] not in self.cooling]

    async def verified_proxy_candidates(self, values):
        return []

    async def link_verified_proxy_candidates(self, endpoints, source_id, query_id=""):
        for key in endpoints:
            if key in self.nodes:
                self.nodes[key]["sources"] = sorted(set(self.nodes[key]["sources"]) | {source_id})

    async def save_verified_proxy_candidates(self, values, source_id, query_id="", **kwargs):
        self.writes += 1
        saved = []
        for value in values:
            if not value["global_ok"]:
                self.cooling.add(value["endpoint_key"])
                continue
            added = value["endpoint_key"] not in self.nodes
            now = datetime.now(timezone.utc)
            self.nodes[value["endpoint_key"]] = row = {
                **value, "id": uuid5(NAMESPACE_URL, value["endpoint_key"]), "source": source_id,
                "sources": [source_id], "status": "active", "approved": True, "fail_count": 0,
                "success_count": 1, "created_at": now, "last_probe_at": now,
                "next_probe_at": now + timedelta(minutes=30), "last_error": "", "has_credentials": False,
            }
            saved.append({**row, "added": added})
        return saved

    async def claim_source_probe_nodes(self, ids, token, force=False):
        self.writes += 1
        return [row for key, row in self.nodes.items() if row["id"] in ids and key not in self.cooling
                and row["next_probe_at"] <= datetime.now(timezone.utc)]

    async def save_generic_probe_results(self, values, token, probe_interval_seconds=1800):
        self.writes += bool(values)
        for value in values:
            row = self.nodes[value["endpoint_key"]]
            row.update(value, last_probe_at=datetime.now(timezone.utc),
                       next_probe_at=datetime.now(timezone.utc) + timedelta(minutes=30))

    async def proxy_pool_nodes_by_ids(self, ids):
        return [row for row in self.nodes.values() if row["id"] in ids]

    async def link_proxy_inventory_sources(self, nodes):
        self.writes += 1
        for node in nodes:
            if node["url"] in self.nodes:
                row = self.nodes[node["url"]]
                row["sources"] = sorted(set(row["sources"]) | set(node["sources"]))

    async def record_proxy_inventory_run(self, summary):
        self.writes += 1
        row = {"id": uuid4(), "source_ids": ["authorized_inventory"], "status": summary["status"],
               "phase": "inventory_" + summary["mode"], "stats": deepcopy(summary),
               "started_at": datetime.now(timezone.utc), "finished_at": datetime.now(timezone.utc)}
        self.runs.insert(0, row)
        return row

    async def list_proxy_source_runs(self, limit):
        return self.runs[:limit]

    async def get_proxy_pool_settings(self):
        return {"hunter_key": "", "fetch_interval_seconds": 86400, "probe_interval_seconds": 21600,
                "probe_concurrency": 20, "failure_threshold": 3, "cleanup_days": 7}

    async def list_proxy_sources(self):
        return [{"id": key, "kind": "hunter" if key == "hunter" else "public_list",
                 "label": "Hunter 精准代理" if key == "hunter" else "免费渠道（本地 fixture）",
                 "protocols": ["http", "socks5"], "enabled": enabled, "tier": "A", "refresh_seconds": 1800,
                 "last_run_at": None, "next_due_at": datetime.now(timezone.utc), "last_error": "",
                 "stats": {"status": "failed", "added": 0, "global_ok": 0}, "running_run_id": None}
                for key, enabled in self.enabled.items()]

    async def patch_proxy_source(self, source_id, enabled, refresh_seconds):
        if source_id not in self.enabled:
            return None
        self.enabled[source_id] = enabled
        return next(r for r in await self.list_proxy_sources() if r["id"] == source_id)

    async def probe_candidates(self, candidates, *, on_result=None, **kwargs):
        results = []
        for candidate in candidates:
            self.probed.append(candidate.url)
            ok = candidate.port != 9999
            result = ProbeResult(candidate, stage1_ok=ok, tls_ok=ok, global_ok=ok,
                                 region="overseas", latency_ms=42 if ok else None,
                                 error="" if ok else "fixture 握手失败")
            result.capabilities["global_ok"] = ok
            if on_result:
                await on_result(result)
            results.append(result)
        return results


def inventory_node(url="http://192.0.2.11:8080", sources=None):
    return {"proxy_url": url, "sources": sources or ["fixture-owned"],
            "authorization": {"basis": "owned", "reference": "local fixture inventory record"}}
