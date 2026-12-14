from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import Decimal
from uuid import uuid4

import pytest

from app import main


def run_row(run_id, status="cancelled"):
    now = datetime.now(UTC)
    return {
        "id": run_id,
        "keyword": "实时测试企业",
        "provider": "tianyancha",
        "providers": ["tianyancha"],
        "depth": 1,
        "holding_percent": Decimal("51"),
        "include_branches": False,
        "fields": ["invest"],
        "status": status,
        "attempts": 1,
        "progress": 1,
        "total": 1,
        "icp_cache_hits": 0,
        "icp_live_queries": 1,
        "error": None,
        "created_at": now,
        "started_at": now,
        "finished_at": now if status == "cancelled" else None,
    }


@pytest.mark.asyncio
async def test_subdomain_results_route_forwards_server_filters(monkeypatch):
    run_id = uuid4()

    class Repo:
        async def get_subdomain_run(self, _run_id):
            return {"id": run_id}

        async def subdomain_results(
            self, _run_id, limit, offset, after_id, keyword, view
        ):
            assert (_run_id, limit, offset, after_id, keyword, view) == (
                run_id,
                20,
                40,
                None,
                "api",
                "web",
            )
            return [], 2, {"all": 7, "web": 3, "wildcard": 1}

    monkeypatch.setattr(main, "repo", Repo())
    response = await main.get_subdomain_results(
        run_id, 20, 40, None, "api", "web"
    )

    assert response.total == 2
    assert response.counts == {"all": 7, "web": 3, "wildcard": 1}


@pytest.mark.asyncio
async def test_collection_stream_emits_incremental_rows_and_done(monkeypatch):
    run_id = uuid4()

    class Repo:
        async def get_run(self, _run_id):
            return run_row(run_id)

        async def collection_events_after(self, _run_id, rel_cursor, result_cursor, limit):
            if (rel_cursor, result_cursor) == (12, 34):
                return [], []
            assert (rel_cursor, result_cursor, limit) == (9, 11, 1000)
            return (
                [
                    {
                        "stream_seq": 12,
                        "parent_name": "母公司",
                        "child_name": "子公司",
                        "holding_percent": Decimal("51"),
                        "depth": 1,
                        "raw_payload": {"source": "天眼查"},
                    }
                ],
                [
                    {
                        "stream_seq": 34,
                        "entity_name": "子公司",
                        "payload": {
                            "unit_name": "子公司",
                            "main_licence": "京ICP备1号",
                            "service_licence": "京ICP备1号-1",
                            "domain": "example.com",
                            "nature_name": "企业",
                            "update_time": "2026-09-03",
                            "source": "ICP备案",
                        },
                    }
                ],
            )

    monkeypatch.setattr(main, "repo", Repo())
    response = await main.stream_collection_results(run_id, 0, 0, "9:11")
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
    body = "".join(chunks)

    assert "event: delta" in body
    assert "event: progress" in body
    assert "event: done" in body
    assert "id: 12:34" in body
    delta_json = body.split("event: delta\ndata: ", 1)[1].split("\n\n", 1)[0]
    delta = json.loads(delta_json)
    assert delta["relationship_cursor"] == 12
    assert delta["result_cursor"] == 34
    assert delta["investments"][0]["child_name"] == "子公司"
    assert delta["icp_records"][0]["domain"] == "example.com"


@pytest.mark.asyncio
async def test_subdomain_stream_uses_update_cursor_and_emits_done(monkeypatch):
    run_id = uuid4()
    now = datetime.now(UTC)

    class Repo:
        async def get_subdomain_run(self, _run_id):
            return {
                "id": run_id,
                "domains": ["example.com"],
                "source_run_ids": [],
                "options": {},
                "status": "succeeded",
                "phase": "completed",
                "attempts": 1,
                "progress": 1,
                "total": 1,
                "discovered": 1,
                "warnings": [],
                "error": None,
                "created_at": now,
                "started_at": now,
                "finished_at": now,
            }

        async def subdomain_events_after(self, _run_id, after_seq, limit):
            if after_seq == 22:
                return []
            assert (after_seq, limit) == (17, 500)
            return [{
                "id": 7,
                "run_id": run_id,
                "stream_seq": 22,
                "root_domain": "example.com",
                "hostname": "www.example.com",
                "ips": ["93.184.216.34"],
                "canonical_name": "",
                "dns_status": "resolved",
                "wildcard": False,
                "http_url": "https://www.example.com/",
                "http_status": 200,
                "title": "Example",
                "sources": ["DNS字典"],
                "discovered_at": now,
            }]

    monkeypatch.setattr(main, "repo", Repo())
    response = await main.stream_subdomain_results(run_id, 0, "17")
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
    body = "".join(chunks)

    assert '"stream_seq":22' in body
    assert "id: 22" in body
    assert "event: progress" in body
    assert "event: done" in body


@pytest.mark.asyncio
async def test_sse_wait_prefers_postgres_notification(monkeypatch):
    waits = []

    class Subscription:
        async def wait(self, timeout):
            waits.append(timeout)
            return True

    async def unexpected_sleep(_seconds):
        raise AssertionError("notification-backed SSE should not poll")

    monkeypatch.setattr(main.asyncio, "sleep", unexpected_sleep)
    await main._wait_for_run_event(Subscription())

    assert waits == [main.SSE_NOTIFICATION_TIMEOUT_SECONDS]


@pytest.mark.asyncio
async def test_sse_wait_keeps_polling_fallback_when_listener_is_unavailable(monkeypatch):
    sleeps = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(main.asyncio, "sleep", fake_sleep)
    await main._wait_for_run_event(None)

    assert sleeps == [main.SSE_POLL_FALLBACK_SECONDS]


@pytest.mark.asyncio
async def test_terminal_collection_drains_multiple_relationship_and_result_batches(monkeypatch):
    run_id = uuid4()
    relationships = [dict(stream_seq=i, parent_name="root", child_name=str(i), holding_percent=51,
                          depth=1, raw_payload={}) for i in range(1, 2202)]
    results = [dict(stream_seq=i, entity_name=str(i), payload={"domain": f"{i}.example.test"})
               for i in range(1, 1202)]

    class Repo:
        async def get_run(self, _):
            return run_row(run_id, "succeeded")

        async def collection_events_after(self, _, rel, result, limit):
            return ([row for row in relationships if row["stream_seq"] > rel][:limit],
                    [row for row in results if row["stream_seq"] > result][:limit])

    monkeypatch.setattr(main, "repo", Repo())
    response = await main.stream_collection_results(run_id, 0, 0, None)
    chunks = [chunk async for chunk in response.body_iterator]
    deltas = [json.loads(chunk.split("data: ", 1)[1]) for chunk in chunks if "event: delta" in chunk]
    assert sum(len(item["investments"]) for item in deltas) == 2201
    assert sum(len(item["icp_records"]) for item in deltas) == 1201
    assert json.loads(chunks[-1].split("data: ", 1)[1])["final_watermark"] == {
        "relationship_cursor": 2201, "result_cursor": 1201,
    }


@pytest.mark.asyncio
async def test_terminal_subdomain_drains_three_batches_before_done(monkeypatch):
    run_id = uuid4()
    now = datetime.now(UTC)
    rows = [dict(id=i, run_id=run_id, stream_seq=i, root_domain="example.test", hostname=f"h{i}.example.test",
                 ips=["192.0.2.1"], canonical_name="", dns_status="resolved", wildcard=False, http_url="",
                 http_status=None, title="", sources=["fixture"], discovered_at=now) for i in range(1, 1002)]

    class Repo:
        async def get_subdomain_run(self, _):
            return dict(id=run_id, domains=["example.test"], source_run_ids=[], options={},
                        status="succeeded", phase="completed", attempts=1, progress=1, total=1,
                        discovered=1001, warnings=[], error=None, created_at=now, started_at=now, finished_at=now)

        async def subdomain_events_after(self, _, cursor, limit):
            return [row for row in rows if row["stream_seq"] > cursor][:limit]

    monkeypatch.setattr(main, "repo", Repo())
    response = await main.stream_subdomain_results(run_id, 0, None)
    chunks = [chunk async for chunk in response.body_iterator]
    assert sum("event: result" in chunk for chunk in chunks) == 1001
    assert json.loads(chunks[-1].split("data: ", 1)[1])["final_watermark"] == 1001


@pytest.mark.asyncio
async def test_terminal_reconciliation_includes_late_low_sequence_commit(monkeypatch):
    run_id = uuid4()
    terminal = False
    reads = []

    class Repo:
        async def get_run(self, _):
            return run_row(run_id, "succeeded" if terminal else "running")

        async def collection_events_after(self, _, rel, result, limit):
            nonlocal terminal
            reads.append(rel)
            if not terminal:
                terminal = True
                numbers = [2]
            else:
                numbers = [i for i in [1, 2] if i > rel]
            return ([dict(stream_seq=i, parent_name="root", child_name=str(i), holding_percent=51,
                          depth=1, raw_payload={}) for i in numbers], [])

    monkeypatch.setattr(main, "repo", Repo())
    response = await main.stream_collection_results(run_id, 0, 0, None)
    chunks = [chunk async for chunk in response.body_iterator]
    deltas = [json.loads(chunk.split("data: ", 1)[1]) for chunk in chunks if "event: delta" in chunk]
    assert {row["child_name"] for item in deltas for row in item["investments"]} == {"1", "2"}
    assert reads == [0, 0, 2]
