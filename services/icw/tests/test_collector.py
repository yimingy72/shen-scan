from uuid import uuid4
import asyncio
from collections import Counter

import pytest

from app import collector
from app.providers.tianyancha import Company, Investment
from app.providers.pagination import IncompletePagination


class TraversalRepo:
    def __init__(self):
        self.entities = {}
        self.relationships = []
        self.results = []

    async def upsert_entity(self, provider, external_id, *args):
        return self.entities.setdefault(external_id, uuid4())

    async def add_result(self, *args):
        self.results.append(args)

    async def add_relationship(self, *args):
        self.relationships.append(args)

    async def heartbeat(self, *args, **kwargs):
        pass


@pytest.mark.asyncio
async def test_shared_company_uses_shortest_path_and_is_fetched_once():
    calls = Counter()

    class Provider:
        id = "test"
        label = "test"

        async def search(self, keyword):
            root = Company("root", "root", {})
            return root, [root]

        async def all_pages(self, fetch):
            return (await fetch(1))[0]

        async def investments(self, company, page):
            calls[company] += 1
            if company == "slow":
                await asyncio.sleep(0.02)
            graph = {"root": ["fast", "slow"], "fast": ["middle"],
                     "middle": ["shared"], "slow": ["shared"], "shared": ["leaf"]}
            children = graph.get(company, [])
            return [Investment(child, child, 100, {}) for child in children], len(children)

    repo = TraversalRepo()
    errors = await collector._collect_one(repo, Provider(), collector.RunSpec(uuid4(), "root", 3, 100, ["invest"]))
    assert errors == []
    assert "leaf" in repo.entities
    assert calls["shared"] == 1
    assert max(calls.values()) == 1
    leaf_rows = [row for row in repo.relationships if row[2] == repo.entities["leaf"]]
    assert leaf_rows[0][5] == 3


@pytest.mark.asyncio
async def test_partial_provider_pages_are_kept_and_their_children_are_traversed():
    class Provider:
        id = "test"
        label = "test"

        async def search(self, keyword):
            root = Company("root", "root", {})
            return root, [root]

        async def all_pages(self, fetch):
            rows, _ = await fetch(1)
            return rows

        async def investments(self, company, page):
            if company == "root":
                raise IncompletePagination("missing page", [Investment("child", "child", 100, {})])
            return [Investment("leaf", "leaf", 100, {})], 1

    repo = TraversalRepo()
    errors = await collector._collect_one(repo, Provider(), collector.RunSpec(uuid4(), "root", 2, 100, ["invest"]))
    assert "missing page" in errors[0]
    assert "leaf" in repo.entities


@pytest.mark.asyncio
async def test_icp_final_drain_rechecks_snapshot_after_last_producer_commit(monkeypatch):
    done = asyncio.Event()
    fed = []

    class Repo:
        calls = 0

        async def entity_names_since(self, *args):
            self.calls += 1
            if self.calls == 1:
                done.set()
                return ["root"], 1, 1
            return ["last-child"], 2, 2

        async def touch_run(self, *args, **kwargs):
            pass

    async def collect(repo, run_id, queue):
        while (name := await queue.get()) is not None:
            fed.append(name)
        return []

    monkeypatch.setattr(collector, "collect_icp_from_queue", collect)
    await collector._collect_icp_as_entities_are_discovered(
        Repo(), collector.RunSpec(uuid4(), "root", 2, 100, ["invest"]), done, asyncio.Event()
    )
    assert fed == ["root", "last-child"]


@pytest.mark.asyncio
async def test_icp_consumer_drains_names_after_producers_finish(monkeypatch):
    run_id = uuid4()
    root = "中国烟草总公司湖北省公司"
    child = "湖北省烟草公司天门市公司"
    batches = []

    class Repo:
        calls = 0

        async def entity_names_for_run(self, _run_id):
            self.calls += 1
            await __import__("asyncio").sleep(0)
            return [root] if self.calls == 1 else [root, child]

        async def touch_run(self, *_args, **_kwargs):
            return None

    repo = Repo()
    producers_done = __import__("asyncio").Event()
    entity_changed = __import__("asyncio").Event()

    async def fake_collect(_repo, _run_id, names):
        collected = []
        while True:
            item = await names.get()
            if item is None:
                break
            collected.append(item)
            if len(batches) == 0 and len(collected) == 1:
                __import__("asyncio").get_running_loop().call_soon(producers_done.set)
        batches.append(collected)
        return []

    monkeypatch.setattr(collector, "collect_icp_from_queue", fake_collect)
    monkeypatch.setattr(collector, "ICP_STREAM_MIN_START", 1)
    spec = collector.RunSpec(
        id=run_id,
        keyword=root,
        depth=3,
        holding_percent=51,
        fields=["invest"],
    )

    errors = await collector._collect_icp_as_entities_are_discovered(
        repo, spec, producers_done, entity_changed
    )

    assert errors == []
    assert batches == [[root, child]]


@pytest.mark.asyncio
async def test_icp_consumer_feeds_later_names_into_one_collector(monkeypatch):
    run_id = uuid4()
    names = ["根企业"] + [f"子企业{i}" for i in range(8)]
    seen_queues = []
    fed = []

    class Repo:
        calls = 0

        async def entity_names_for_run(self, _run_id):
            self.calls += 1
            await __import__("asyncio").sleep(0)
            if self.calls == 1:
                return names[:8]
            return names

        async def touch_run(self, *_args, **_kwargs):
            return None

    producers_done = __import__("asyncio").Event()
    entity_changed = __import__("asyncio").Event()

    async def fake_collect(_repo, _run_id, queue):
        seen_queues.append(queue)
        while True:
            item = await queue.get()
            if item is None:
                break
            fed.append(item)
            if item == names[7]:
                producers_done.set()
        return []

    monkeypatch.setattr(collector, "collect_icp_from_queue", fake_collect)
    monkeypatch.setattr(collector, "ICP_STREAM_MIN_START", 8)
    spec = collector.RunSpec(
        id=run_id,
        keyword=names[0],
        depth=3,
        holding_percent=51,
        fields=["invest"],
    )
    errors = await collector._collect_icp_as_entities_are_discovered(
        Repo(), spec, producers_done, entity_changed
    )
    assert errors == []
    assert len(seen_queues) == 1
    assert fed == names


@pytest.mark.asyncio
async def test_icp_consumer_uses_incremental_name_cursor(monkeypatch):
    run_id = uuid4()
    calls = []
    fed = []

    class Repo:
        async def entity_names_since(self, _run_id, rel_cursor, res_cursor):
            calls.append((rel_cursor, res_cursor))
            await __import__("asyncio").sleep(0)
            if rel_cursor == 0 and res_cursor == 0:
                return ["根企业", "子企业1"], 3, 1
            return ["子企业2"], 5, 2

        async def entity_names_for_run(self, _run_id):
            assert producers_done.is_set(), "running discovery must use incremental cursors"
            return ["根企业", "子企业1", "子企业2"]

        async def touch_run(self, *_args, **_kwargs):
            return None

    producers_done = __import__("asyncio").Event()
    entity_changed = __import__("asyncio").Event()

    async def fake_collect(_repo, _run_id, queue):
        while True:
            item = await queue.get()
            if item is None:
                break
            fed.append(item)
            if item == "子企业1":
                producers_done.set()
        return []

    monkeypatch.setattr(collector, "collect_icp_from_queue", fake_collect)
    monkeypatch.setattr(collector, "ICP_STREAM_MIN_START", 1)
    errors = await collector._collect_icp_as_entities_are_discovered(
        Repo(),
        collector.RunSpec(id=run_id, keyword="根企业", depth=3, holding_percent=51, fields=["invest"]),
        producers_done,
        entity_changed,
    )
    assert errors == []
    assert "根企业" in fed
    assert "子企业1" in fed
    assert "子企业2" in fed
    assert calls[0] == (0, 0)


@pytest.mark.asyncio
async def test_unknown_holding_percent_is_kept_and_traversed_when_threshold_is_zero():
    class Provider:
        id = "test"
        label = "test"

        async def search(self, keyword):
            root = Company("root", "root", {})
            return root, [root]

        async def all_pages(self, fetch):
            return (await fetch(1))[0]

        async def investments(self, company, page):
            if company == "root":
                return [Investment("known", "known", 100, {}),
                        Investment("unknown", "unknown", None, {})], 2
            return [], 0

    repo = TraversalRepo()
    errors = await collector._collect_one(
        repo, Provider(), collector.RunSpec(uuid4(), "root", 2, 0, ["invest"]))
    assert errors == []
    assert {"known", "unknown"} <= set(repo.entities)
    unknown = next(row for row in repo.relationships if row[2] == repo.entities["unknown"])
    assert unknown[4] is None
    assert unknown[8]["holding_unknown"] is True
    assert "比例未知" in unknown[6]
    payload = next(row[3] for row in repo.results if row[1] == repo.entities["unknown"])
    assert payload["holding_percent"] is None and payload["holding_unknown"] is True


@pytest.mark.asyncio
async def test_unknown_holding_percent_above_zero_penetrates_without_false_errors_or_gaps():
    class Provider:
        id = "test"
        label = "test"

        async def search(self, keyword):
            root = Company("root", "root", {})
            return root, [root]

        async def all_pages(self, fetch):
            return (await fetch(1))[0]

        async def investments(self, company, page):
            if company == "root":
                return [
                    Investment("peered", "peered", 80, {}),
                    Investment("filtered", "filtered", 20, {}),
                    Investment("unknown", "unknown", None, {}),
                ], 3
            return ([Investment("grandchild", "grandchild", 100, {})], 1) if company == "unknown" else ([], 0)

    class CoverageRepo(TraversalRepo):
        def __init__(self):
            super().__init__()
            self.work = []

        async def record_scan_work(self, run_id, kind, stage, key, state):
            self.work.append((stage, key, state))

    repo = CoverageRepo()
    errors = await collector._collect_one(
        repo, Provider(), collector.RunSpec(uuid4(), "root", 3, 51, ["invest"]))
    assert errors == []
    assert {"peered", "unknown", "grandchild"} <= set(repo.entities)
    assert "filtered" not in repo.entities
    unknown = next(row for row in repo.relationships if row[2] == repo.entities["unknown"])
    assert unknown[4] is None
    assert unknown[8]["holding_unknown"] is True
    assert "比例未知" in unknown[6]
    assert not any(stage == "_coverage" and state == "failed" for stage, _, state in repo.work)
    assert not any("holding_percent_unknown" in key for _, key, _ in repo.work)


class _FullRunRepo:
    def __init__(self, keyword: str = "中国烟草总公司"):
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        self.run_id = uuid4()
        self.lease_id = uuid4()
        self.run = {
            "id": self.run_id,
            "keyword": keyword,
            "provider": "tianyancha",
            "providers": ["tianyancha"],
            "depth": 3,
            "holding_percent": 51,
            "include_branches": False,
            "fields": ["invest"],
            "status": "running",
            "attempts": 1,
            "progress": 0,
            "total": None,
            "icp_cache_hits": 0,
            "icp_live_queries": 0,
            "icp_retry_of": None,
            "error": None,
            "created_at": now,
            "started_at": now,
            "finished_at": None,
            "lease_id": self.lease_id,
        }
        self.entities_by_ext = {}
        self.entities_by_id = {}
        self.relationship_rows = []
        self.result_rows = []
        self.stage_items = {}
        self.icp_counts = {"total": 0, "complete": 0, "zero": 0, "failed": 0, "pending": 0}

    async def get_runtime_config(self):
        return {"manual_proxies": [{"scheme": "http", "host": "proxy.test", "port": 8080, "enabled": True, "status": "ok"}]}

    async def get_run(self, run_id):
        return dict(self.run) if run_id == self.run_id else None

    async def touch_run(self, *args, **kwargs):
        pass

    async def heartbeat(self, run_id, progress, total=None, lease_id=None):
        self.run["progress"] = progress
        if total is not None:
            self.run["total"] = total

    async def upsert_entity(self, provider, external_id, name, payload):
        key = (provider, external_id)
        if key not in self.entities_by_ext:
            entity_id = uuid4()
            self.entities_by_ext[key] = entity_id
            self.entities_by_id[entity_id] = name
        return self.entities_by_ext[key]

    async def upsert_entities(self, rows):
        return [await self.upsert_entity(*row) for row in rows]

    async def add_result(self, run_id, entity_id, category, payload, source_url, raw_payload=None):
        self.result_rows.append({
            "id": uuid4(),
            "run_id": run_id,
            "entity_id": entity_id,
            "entity_name": self.entities_by_id[entity_id],
            "category": category,
            "payload": payload,
            "source_url": source_url,
            "raw_payload": raw_payload if raw_payload is not None else payload,
            "captured_at": self.run["created_at"],
        })

    async def add_results(self, rows):
        for row in rows:
            await self.add_result(*row)

    async def add_relationship(
        self, run_id, parent_id, child_id, relation_type,
        holding_percent, depth, reference, source_url, raw_payload,
    ):
        self.relationship_rows.append({
            "id": uuid4(),
            "run_id": run_id,
            "parent_entity_id": parent_id,
            "parent_name": self.entities_by_id[parent_id],
            "child_entity_id": child_id,
            "child_name": self.entities_by_id[child_id],
            "relation_type": relation_type,
            "holding_percent": holding_percent,
            "depth": depth,
            "reference": reference,
            "source_url": source_url,
            "raw_payload": raw_payload,
            "captured_at": self.run["created_at"],
        })

    async def add_relationships(self, rows):
        for row in rows:
            await self.add_relationship(*row)

    async def has_results(self, run_id):
        return bool(self.result_rows or self.relationship_rows)

    async def entity_names_for_run(self, run_id):
        names = [self.entities_by_id[row["entity_id"]] for row in self.result_rows if row["category"] != "icp"]
        for rel in self.relationship_rows:
            names.extend([rel["parent_name"], rel["child_name"]])
        return list(dict.fromkeys(names))

    async def record_scan_work(self, run_id, kind, stage, key, state):
        self.stage_items[(stage, key)] = state

    async def scan_incomplete_count(self, run_id):
        return sum(1 for state in self.stage_items.values() if state in {"queued", "running", "failed"})

    async def finish(self, run_id, status, error=None, lease_id=None):
        from datetime import datetime, timezone
        self.run["status"] = status
        self.run["error"] = error
        self.run["finished_at"] = datetime.now(timezone.utc)

    async def collection_event_cursors(self, run_id):
        return len(self.relationship_rows), len(self.result_rows)

    async def all_collection_rows(self, run_id):
        return list(self.relationship_rows), [row for row in self.result_rows if row["category"] == "icp"]

    async def results(self, run_id, category, limit, offset, relationship_limit=200, relationship_offset=0):
        rows = [row for row in self.result_rows if not category or row["category"] == category]
        return rows[:limit or None], list(self.relationship_rows[:relationship_limit or None]), len(rows), len(self.relationship_rows)

    def work_counts(self):
        by_stage = {}
        failed_pages = {
            key.rsplit(":", 1)[0]
            for (stage, key), state in self.stage_items.items()
            if stage == "investment" and state == "failed"
        }
        for (stage, key), state in self.stage_items.items():
            if stage == "_coverage" and state == "failed" and key in failed_pages:
                continue
            bucket = by_stage.setdefault(stage, {
                "stage": stage, "discovered": 0, "completed": 0,
                "succeeded": 0, "zero": 0, "failed": 0, "queued": 0, "inflight": 0,
            })
            bucket["discovered"] += 1
            if state in {"succeeded", "zero", "failed"}:
                bucket["completed"] += 1
                bucket[state] += 1
            elif state == "queued":
                bucket["queued"] += 1
            elif state == "running":
                bucket["inflight"] += 1
        return list(by_stage.values())

    def progress_payload(self):
        from app.routes_overview import build_progress
        unknown_count = sum(1 for rel in self.relationship_rows if rel["holding_percent"] is None)
        counts = {
            **self.icp_counts,
            "persisted": len(self.result_rows),
            "unknown_holding_percent_count": unknown_count,
        }
        pool = {"routable": 1, "ready": 1, "cooling": 0, "dead": 0, "active_lanes": 0}
        return build_progress(self.run, "collection", self.work_counts(), counts, pool)


@pytest.mark.asyncio
async def test_many_unknown_holding_percents_still_complete_and_succeed(monkeypatch):
    import httpx
    from app import main, worker
    from app.providers.pagination import all_pages

    repo = _FullRunRepo()
    unknown_companies = [f"未披露持股子公司{i}" for i in range(37)]

    class Provider:
        id = "tianyancha"
        label = "天眼查"

        async def search(self, keyword):
            root = Company("root", keyword, {"name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            return await all_pages(fetch, label=self.label, page_size=100)

        async def investments(self, external_id, page=1):
            if external_id == "root":
                rows = [Investment(name, f"u{i}", None, {"id": f"u{i}"}) for i, name in enumerate(unknown_companies)]
                rows.append(Investment("已知持股子公司", "known1", 60.0, {"id": "known1"}))
                return rows, len(rows)
            if external_id == "u0":
                return [Investment("三级穿透未知子公司", "u0_child", None, {"id": "u0_child"})], 1
            return [], 0

        async def close(self):
            pass

    async def fake_icp(_repo, _run_id, queue):
        names = []
        while (name := await queue.get()) is not None:
            names.append(name)
        repo.icp_counts = {"total": len(names), "complete": 0, "zero": len(names), "failed": 0, "pending": 0}
        return []

    monkeypatch.setattr(collector, "collect_icp_from_queue", fake_icp)
    monkeypatch.setattr(worker, "build_providers", lambda *args: [Provider()])
    monkeypatch.setattr(worker, "require_proxy_urls", lambda *args: None)
    monkeypatch.setattr(main, "repo", repo)

    await worker._handle_run(repo, dict(repo.run), worker.LeaseRegistry())

    assert repo.run["status"] == "succeeded"
    assert repo.run["error"] is None
    assert len(repo.relationship_rows) == 39  # 37 unknown + 1 known + 1 penetrated grandchild
    assert any(rel["child_name"] == "三级穿透未知子公司" for rel in repo.relationship_rows)

    progress = repo.progress_payload()
    invest_stage = next(stage for stage in progress.stages if stage.id == "investment")
    assert invest_stage.status == "complete"
    assert invest_stage.failed == 0 and invest_stage.total_known is True
    assert progress.completeness.complete is True
    assert progress.completeness.incomplete_items == 0
    assert progress.completeness.details == []
    assert progress.unknown_holding_percent_count == 38

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        query_resp = await client.get(f"/api/v1/queries/{repo.run_id}")
        assert query_resp.status_code == 200
        view = query_resp.json()
        assert view["source_errors"] == []
        assert view["unknown_holding_percent_count"] == 38
        unknown_rows = [item for item in view["investments"] if item["holding_percent"] is None]
        assert len(unknown_rows) == 38
        assert all(item["holding_unknown"] is True for item in unknown_rows)

        results_resp = await client.get(f"/api/v1/collection-runs/{repo.run_id}/results?relationship_limit=100")
        assert results_resp.status_code == 200
        paged = results_resp.json()
        assert any(
            item["holding_percent"] is None and item["holding_unknown"] is True and "比例未知" in item["reference"]
            for item in paged["relationships"]
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["page_denied", "total_mismatch"])
async def test_real_investment_failures_still_mark_incomplete_and_partial(monkeypatch, failure_mode):
    from app import worker
    from app.providers.pagination import all_pages

    repo = _FullRunRepo()

    class Provider:
        id = "tianyancha"
        label = "天眼查"

        async def search(self, keyword):
            root = Company("root", keyword, {"name": keyword})
            return root, [root]

        async def all_pages(self, fetch):
            return await all_pages(fetch, label=self.label, page_size=100)

        async def investments(self, external_id, page=1):
            if external_id == "root":
                return [Investment("子企业A", "c1", 100.0, {"id": "c1"})], 1
            if external_id == "c1":
                if failure_mode == "page_denied":
                    err = collector.ProviderError("HTTP 403 访问被拒绝")
                    err.retryable = False
                    raise err
                return [Investment("仅返回部分", "c2", 100.0, {"id": "c2"})], 5
            return [], 0

        async def close(self):
            pass

    async def fake_icp(_repo, _run_id, queue):
        names = []
        while (name := await queue.get()) is not None:
            names.append(name)
        repo.icp_counts = {"total": len(names), "complete": 0, "zero": len(names), "failed": 0, "pending": 0}
        return []

    monkeypatch.setattr(collector, "collect_icp_from_queue", fake_icp)
    monkeypatch.setattr(worker, "build_providers", lambda *args: [Provider()])
    monkeypatch.setattr(worker, "require_proxy_urls", lambda *args: None)

    await worker._handle_run(repo, dict(repo.run), worker.LeaseRegistry())

    assert repo.run["status"] == "partial"
    assert repo.run["error"]
    progress = repo.progress_payload()
    invest_stage = next(stage for stage in progress.stages if stage.id == "investment")
    assert invest_stage.status == "incomplete"
    assert progress.completeness.complete is False
    assert progress.completeness.incomplete_items >= 1
    if failure_mode == "page_denied":
        assert "403" in repo.run["error"]
        assert any(d.id == "investment" and d.incomplete_items >= 1 for d in progress.completeness.details)
    else:
        assert "分页结果不完整" in repo.run["error"]
        assert any(d.id == "investment_coverage" and d.incomplete_items == 1 for d in progress.completeness.details)


@pytest.mark.asyncio
async def test_many_real_investment_errors_are_concisely_aggregated():
    class Provider:
        id = "tianyancha"
        label = "天眼查"

        async def search(self, keyword):
            root = Company("root", keyword, {})
            return root, [root]

        async def all_pages(self, fetch):
            return (await fetch(1))[0]

        async def investments(self, company, page):
            if company == "root":
                return [Investment(f"失败子公司{i}", f"c{i}", 100, {}) for i in range(37)], 37
            raise IncompletePagination("天眼查分页结果不完整（已获取 0/3 条）：HTTP 403 拒绝读取", [])

    repo = TraversalRepo()
    errors = await collector._collect_one(
        repo, Provider(), collector.RunSpec(uuid4(), "root", 2, 51, ["invest"])
    )
    assert len(errors) == 4  # 1 summary + 3 representative samples
    assert "共 37 家企业投资查询异常" in errors[0]
    assert "其余 34 项已折叠" in errors[0]

    joined = collector.format_run_error(errors)
    assert joined is not None
    assert len(joined) <= collector.MAX_RUN_ERROR_CHARS
    assert "共 37 家企业投资查询异常" in joined


def test_format_run_error_deduplicates_and_caps_total_length():
    assert collector.format_run_error([]) is None
    assert collector.format_run_error(["", "  "]) is None
    assert collector.format_run_error(["错误A", "错误A", "错误B"]) == "错误A；错误B"

    long_items = [f"天眼查：公司{i} " + ("x" * 200) for i in range(20)]
    capped = collector.format_run_error(long_items, max_chars=500)
    assert capped is not None
    assert len(capped) <= 500
    assert "已省略" in capped

    single_huge = ["天眼查：" + ("y" * 2000)]
    clipped = collector.format_run_error(single_huge, max_chars=300)
    assert clipped is not None and len(clipped) <= 300 and clipped.endswith("…")
