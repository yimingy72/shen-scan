"""Local replay of saved API evidence; no providers or production database."""
import asyncio
import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from app import main
from app.models import RunDetail
from app.routes_overview import build_progress
from test_scan_telemetry import NOW, POOL, run

FIXTURES = Path(__file__).parent / "fixtures" / "pipeline"


def replay(name):
    row = RunDetail.model_validate_json((FIXTURES / f"{name}-detail.json").read_text()).model_dump()
    before = json.loads((FIXTURES / f"{name}-progress-before.json").read_text())
    work = [{key: value for key, value in stage.items()
             if key in {"discovered", "completed", "succeeded", "zero", "failed", "queued", "inflight"}}
            | {"stage": stage["id"]} for stage in before["stages"]
            if stage["id"] in {"discovery", "investment"} and stage["discovered"]]
    if work and before["producer_sealed"]:
        work.append(dict(stage="_producer", succeeded=1))
    icp = next(stage for stage in before["stages"] if stage["id"] == "icp")
    counts = dict(total=icp["discovered"], complete=icp["succeeded"], zero=icp["zero"], failed=icp["failed"],
                  queued=icp["queued"], inflight=icp["inflight"], persisted=before["stages"][-1]["completed"])
    return row, before, work, counts


def stages(row, work=(), counts=None, pool=None, kind="collection"):
    return {stage.id: stage for stage in build_progress(row, kind, work, counts or {}, pool or POOL).stages}


@pytest.mark.asyncio
async def test_saved_zero_work_startup_failure_is_not_four_successes(monkeypatch):
    row, before, work, counts = replay("startup")
    assert before["elapsed_ms"] == 32 and row["attempts"] == 1
    assert [stage["status"] for stage in before["stages"]] == ["complete"] * 4
    assert not work and not any(counts.values())

    class Repo:
        async def scan_progress_data(self, identifier, kind):
            assert identifier == row["id"] and kind == "collection"
            return row, work, counts, POOL

    monkeypatch.setattr(main, "repo", Repo())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://fixture") as client:
        response = await client.get(f"/api/v1/collection-runs/{row['id']}/progress")
    assert response.status_code == 200
    after = response.json()
    assert [stage["status"] for stage in after["stages"]] == ["not_started"] * 4
    assert after["elapsed_ms"] == 32 and not after["producer_sealed"]
    assert after["stages"][0]["total"] == 1
    assert all(stage["total"] is None for stage in after["stages"][1:])
    assert not after["completeness"]["complete"]
    assert row["status"] == "failed" and "天眼查大陆地域验证" in row["error"]


def test_saved_partial_task_preserves_successes_and_failure_units():
    row, before, work, counts = replay("partial")
    after = build_progress(row, "collection", work, counts, POOL,
                           datetime.fromisoformat(before["observed_at"].replace("Z", "+00:00")))
    for old, stage in zip(before["stages"], after.stages, strict=True):
        for key in ("id", "status", "unit", "discovered", "completed", "succeeded", "zero", "failed", "total", "total_known"):
            assert getattr(stage, key) == old[key], (stage.id, key)
    assert after.completeness.model_dump() == before["completeness"]
    assert after.elapsed_ms == before["elapsed_ms"]


def test_uninstrumented_history_with_results_is_unknown_instead_of_not_started():
    row = run(status="partial")
    result = stages(row, counts=dict(total=1, zero=1, persisted=1))
    assert result["discovery"].status == result["investment"].status == "unknown"
    assert result["persist"].status == "complete"


@pytest.mark.parametrize("status, expected", [("queued", "pending"), ("running", "pending"),
                                              ("failed", "not_started"), ("cancelled", "not_started")])
def test_no_stage_work_is_never_a_completed_stage(status, expected):
    row = run(status=status)
    result = stages(row)
    assert {stage.status for stage in result.values()} == {expected}
    assert not build_progress(row, "collection", [], {}, POOL).producer_sealed
    # A global ICP cooldown does not turn an idle stage into a running wait.
    assert stages(row, pool={**POOL, "global_cooldown_until": NOW})["icp"].status == expected


def test_successful_zero_results_have_positive_completion_evidence():
    row = {**run(status="succeeded"), "fields": ["invest"]}
    work = [dict(stage="discovery", discovered=1, completed=1, succeeded=1),
            dict(stage="investment", discovered=1, completed=1, zero=1),
            dict(stage="_producer", succeeded=1)]
    progress = build_progress(row, "collection", work, dict(total=1, zero=1, persisted=1), POOL)
    assert {stage.status for stage in progress.stages} == {"complete"}
    assert progress.stages[1].zero == progress.stages[2].zero == 1
    assert progress.completeness.complete
    # A succeeded label alone cannot manufacture discovery/page evidence.
    empty = stages(row)
    assert empty["discovery"].status == empty["investment"].status == "unknown"


def test_explicit_aborted_producer_evidence_wins_over_a_stale_success_label():
    row = run(status="succeeded")
    work = [dict(stage="discovery", discovered=1, completed=1, succeeded=1),
            dict(stage="investment", discovered=1, completed=1, zero=1),
            dict(stage="_producer", failed=1)]
    progress = build_progress(row, "collection", work, dict(total=1, zero=1), POOL)
    result = {stage.id: stage.status for stage in progress.stages}
    assert result == dict(discovery="complete", investment="incomplete", icp="incomplete", persist="unknown")
    assert not progress.producer_sealed and not progress.completeness.complete


@pytest.mark.parametrize("fields, investment_status", [(["invest"], "pending"), (["partner"], "skipped")])
def test_collection_fields_do_not_disable_icp(fields, investment_status):
    row = {**run(), "fields": fields}
    result = stages(row)
    assert result["investment"].status == investment_status
    assert result["icp"].status == "pending"  # ICP is unconditional in collect_run.
    row.update(status="succeeded")
    work = [dict(stage="discovery", discovered=1, completed=1, succeeded=1)]
    if "invest" in fields:
        work.append(dict(stage="investment", discovered=1, completed=1, zero=1))
    progress = build_progress(row, "collection", work, dict(total=1, zero=1, persisted=1), POOL)
    assert progress.completeness.complete


def test_icp_retry_skips_discovery_and_investment_despite_inherited_fields():
    row = {**run(), "fields": ["invest"], "icp_retry_of": uuid4()}
    result = stages(row, counts=dict(total=2, queued=2, persisted=7))
    assert result["discovery"].status == result["investment"].status == "skipped"
    assert result["icp"].status == "pending"
    assert result["icp"].total == 2


@pytest.mark.parametrize("status", ["failed", "partial", "cancelled"])
def test_later_error_or_cancel_does_not_erase_completed_stages(status):
    row = run(status=status)
    work = [dict(stage="discovery", discovered=1, completed=1, succeeded=1),
            dict(stage="investment", discovered=2, completed=2, succeeded=1, zero=1),
            dict(stage="_producer", succeeded=1)]
    result = stages(row, work, dict(total=2, complete=1, queued=1, persisted=3))
    assert result["discovery"].status == result["investment"].status == result["persist"].status == "complete"
    assert result["icp"].status == ("cancelled" if status == "cancelled" else "incomplete")
    assert result["icp"].completed == 1 and result["icp"].queued == 1


def test_discovery_failure_and_unsealed_investment_are_not_successes():
    row = run(status="partial")
    work = [dict(stage="discovery", discovered=1, completed=1, failed=1)]
    result = stages(row, work)
    assert result["discovery"].status == "failed"
    assert result["investment"].status == "not_started"
    work = [dict(stage="discovery", discovered=1, completed=1, succeeded=1),
            dict(stage="investment", discovered=2, completed=1, succeeded=1, inflight=1)]
    result = stages(row, work)
    assert result["discovery"].status == "complete"
    assert result["investment"].status == "incomplete" and not result["investment"].total_known
    work[1].update(completed=2, succeeded=2, inflight=0)
    assert stages(row, work)["investment"].status == "incomplete"  # Traversal never sealed.
    work.append(dict(stage="_producer", failed=1))
    row["status"] = "cancelled"
    assert stages(row, work)["investment"].status == "cancelled"


def test_span_and_queue_evidence_distinguish_started_from_scheduled_work():
    row = run(status="cancelled")
    assert stages(row, [dict(stage="_icp_span", inflight=1, started_at=NOW)])["icp"].status == "cancelled"
    assert stages(row, counts=dict(total=1, queued=1))["icp"].status == "not_started"
    row["status"] = "running"
    assert stages(row, counts=dict(total=1, queued=1), pool={**POOL, "global_cooldown_until": NOW})["icp"].status == "cooling"
    row["status"] = "queued"
    assert stages(row, counts=dict(total=1, queued=1), pool={**POOL, "global_cooldown_until": NOW})["icp"].status == "pending"
    # The span's finally block is a timing marker, not proof of a successful
    # empty query when the collector failed before registering a company.
    row["status"] = "failed"
    work = [dict(stage="_producer", succeeded=1), dict(stage="_icp_span", succeeded=1, started_at=NOW)]
    assert stages(row, work)["icp"].status == "incomplete"


@pytest.mark.asyncio
async def test_aborted_producer_does_not_record_a_successful_seal(monkeypatch):
    from app import collector

    recorded = []

    class Repo:
        async def record_scan_work(self, *args):
            recorded.append(args)

    async def aborted(*tasks):
        # Do not leave the fixture's provider coroutine unawaited.
        for task in tasks:
            task.close()
        raise asyncio.CancelledError

    async def idle(*args):
        await asyncio.Event().wait()

    monkeypatch.setattr(collector, "gather_cancel_on_error", aborted)
    monkeypatch.setattr(collector, "_collect_icp_as_entities_are_discovered", idle)
    spec = collector.RunSpec(uuid4(), "fixture", 3, 51, ["invest"])
    with pytest.raises(asyncio.CancelledError):
        await collector.collect_run(Repo(), [object()], spec)
    assert recorded == [(spec.id, "collection", "_producer", "investment", "failed")]


@pytest.mark.parametrize("status", ["failed", "cancelled", "queued"])
def test_subdomain_zero_work_has_no_dns_http_or_persist_success(status):
    result = stages(run("subdomain", status), kind="subdomain")
    assert {stage.status for stage in result.values()} == {"pending" if status == "queued" else "not_started"}


def test_successful_empty_subdomain_results_remain_complete():
    row = {**run("subdomain", "succeeded"), "progress": 1}
    result = build_progress(row, "subdomain", [], dict(source_counts={"complete": 1}), POOL)
    assert all(stage.status == "complete" for stage in result.stages)
    assert all(stage.total == 0 for stage in result.stages[1:])
    assert result.completeness.complete
