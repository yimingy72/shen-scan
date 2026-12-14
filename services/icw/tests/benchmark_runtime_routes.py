"""Local scheduler only: saved Item72 graph, MockTransport, 100x scaled clock.

PYTHONPATH=backend:backend/tests python backend/tests/benchmark_runtime_routes.py
No third-party requests, no result cache, no claim about production speed.
"""
import asyncio
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import statistics
import time
from types import SimpleNamespace
from uuid import uuid4

import httpx

from app import collector
from app.providers import tianyancha as tyc
from app.providers.registry import build_providers
from proxy_helpers import proxy_config
from test_collector import TraversalRepo

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "docs/benchmarks/runtime_routes_graph.json"
SCALE = 100


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


async def replay(dynamic):
    data = json.loads(FIXTURE.read_text())
    graph = defaultdict(list)
    for parent, child, percent in data["edges"]:
        graph[parent].append({"id": child, "name": child, "percent": percent})
    config = proxy_config(27)
    for row in config["manual_proxies"][1:]:
        row["tyc_ok"] = False
    original_time, original_clock, original_sleep = tyc.time, tyc._invest_clock, tyc._invest_sleep
    start = time.monotonic()
    clock = lambda: 1000 + (time.monotonic() - start) * SCALE
    tyc.time = SimpleNamespace(monotonic=clock, time=time.time)
    tyc._invest_clock = clock
    tyc._invest_sleep = lambda delay: asyncio.sleep(delay / SCALE)
    tyc.reset_investment_budget()
    tyc.reset_egress_cooldowns()
    calls, routes, reads = [], Counter(), 0

    async def load():
        nonlocal reads
        reads += 1
        for i, row in enumerate(config["manual_proxies"][1:], 1):
            row["tyc_ok"] = clock() - 1000 >= 2 + i * .3
        return config

    source = build_providers(["tianyancha"], config, load if dynamic else None)[0]
    def transport(route):
        async def response(request):
            await asyncio.sleep(.002)
            payload = json.loads(request.content)
            if request.url.path == tyc.SEARCH_URL:
                return httpx.Response(200, json={"state": "ok", "data": {"companyList": [
                    {"id": data["root"], "name": data["root"]}]}})
            parent, page = payload["gid"], int(payload["pageNum"])
            calls.append((parent, page))
            routes[route] += 1
            children = graph[parent]
            return httpx.Response(200, json={"state": "ok", "data": {
                "result": children[(page-1)*100:page*100], "total": len(children)}})
        return httpx.MockTransport(response)
    source._transport_factory = transport
    repo = TraversalRepo()
    try:
        errors = await collector._collect_one(repo, source, collector.RunSpec(
            uuid4(), data["root"], 3, 51, ["invest"]))
        assert not errors, errors
        reverse = {value: key for key, value in repo.entities.items()}
        edges = sorted((reverse[row[1]], reverse[row[2]], float(row[4])) for row in repo.relationships)
        assert edges == sorted(tuple(edge) for edge in data["edges"])
        return {"scaled_seconds": round((time.monotonic()-start)*SCALE, 4),
                "entities": len(repo.entities), "relationships": len(edges), "pages": len(calls),
                "entity_hash": digest(sorted(repo.entities)), "relationship_hash": digest(edges),
                "page_hash": digest(sorted(calls)), "routes_used": len(routes),
                "route_page_counts": sorted(routes.values()), "snapshot_reads": reads,
                "remaining_local_window_tickets": sum(map(len, tyc._invest_sent.values()))}
    finally:
        await source.close()
        tyc.time, tyc._invest_clock, tyc._invest_sleep = original_time, original_clock, original_sleep
        tyc.reset_investment_budget()


async def main():
    runs = []
    for _ in range(3):
        baseline, dynamic = await replay(False), await replay(True)
        for key in ("entities", "relationships", "pages", "entity_hash", "relationship_hash", "page_hash"):
            assert baseline[key] == dynamic[key], key
        runs.append({"startup_snapshot": baseline, "runtime_refresh": dynamic})
    medians = {key: statistics.median(r[key]["scaled_seconds"] for r in runs)
               for key in ("startup_snapshot", "runtime_refresh")}
    print(json.dumps({"scope": "local scheduler benchmark, not production or full-stack PG",
                      "clock_scale": SCALE, "investment_budget": "50 per route per 60 scaled seconds",
                      "fixture_sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                      "medians": medians, "runs": runs}, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
