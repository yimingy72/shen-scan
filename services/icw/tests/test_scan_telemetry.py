import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from test_ymicp_budget_adapter import adapter

from app import main, worker
from app.models import PipelineProgress
from app.routes_overview import build_progress
from app.scan_telemetry import incomplete_warnings

NOW = datetime.now(timezone.utc)
POOL = dict(total=40, routable=38, ready=30, cooling=3, probing=5, dead=2, disabled=0,
            cn_ready=0, global_ready=0, active_lanes=7, global_cooldown_until=None, last_probe_at=None)
COUNTS = dict(running=1, queued=0, succeeded_today=2, partial_today=1, failed_today=0,
              total_companies_verified=1280, total_subdomains_discovered=10000)


def run(kind="collection", status="running"):
    return dict(id=uuid4(), status=status, keyword="fixture", domains=["example.test"], providers=["tianyancha"],
                created_at=NOW, started_at=NOW, finished_at=NOW if status != "running" else None,
                options={}, progress=0, warnings=[])


@pytest.mark.parametrize("kind", ["collection", "subdomain"])
@pytest.mark.asyncio
async def test_progress_contract_unknown_totals_and_safe_errors(kind, monkeypatch):
    row = run(kind)

    class Repo:
        async def scan_progress_data(self, identifier, requested_kind):
            assert requested_kind == kind
            if identifier != row["id"]:
                return None
            return row, [], {}, POOL

    monkeypatch.setattr(main, "repo", Repo())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        result = await client.get(f"/api/v1/{'collection' if kind == 'collection' else 'subdomain'}-runs/{row['id']}/progress")
        assert result.status_code == 200
        progress = PipelineProgress.model_validate(result.json())
        assert not progress.completeness.complete
        assert not progress.producer_sealed
        assert progress.pool.active_lanes == 7
        unknown = next(item for item in progress.stages if item.id == ("investment" if kind == "collection" else "dns"))
        assert unknown.total is None and not unknown.total_known
        missing = await client.get(f"/api/v1/{kind}-runs/{uuid4()}/progress")
        assert missing.status_code == 404 and missing.json()["error"]["code"] == "RUN_NOT_FOUND"
        malformed = await client.get(f"/api/v1/{kind}-runs/secret-value/progress")
        assert malformed.status_code == 422
        assert "secret-value" not in malformed.text


@pytest.mark.asyncio
async def test_overview_and_proxy_settings_get_are_read_only_and_secret_free(monkeypatch):
    row = run()

    class Repo:
        async def scan_overview_data(self):
            return COUNTS, [{**row, "kind": "collection", "title": "fixture", "total": None, "phase": "icp"}], POOL

        async def get_proxy_pool_settings(self):
            return {"hunter_key": "private-key-fixture", "fetch_interval_seconds": 86400}

    monkeypatch.setattr(main, "repo", Repo())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        overview = await client.get("/api/v1/overview")
        assert overview.status_code == 200
        assert overview.json()["runs"] == COUNTS
        assert overview.json()["schema_version"] == 1
        assert overview.json()["active_runs"][0]["total"] is None
        settings = await client.get("/api/v1/proxy-pool/settings")
        assert settings.status_code == 200 and settings.json()["has_hunter_key"]
        assert "private-key-fixture" not in settings.text + overview.text


def test_settings_proxy_summary_merges_manual_and_active_persisted_pool():
    from proxy_helpers import proxy_config
    config = proxy_config(2)
    for row in config["manual_proxies"]:
        row.update(id=uuid4(), created_at=NOW, updated_at=NOW)
    config["proxy_pool_nodes"] = [
        {"url": "http://proxy0.test:8080", "status": "active"},
        {"url": "http://managed.test:8080", "status": "active"},
        {"url": "http://dead.test:8080", "status": "dead"},
    ]
    result = main.settings_view(config)
    assert result.proxy_summary == dict(manual_enabled=2, manual_routable=2, pool_active=2,
                                        total_routable=3, cn_routable=0, global_routable=0)


def test_structured_completeness_never_depends_on_chinese_warning_text():
    assert incomplete_warnings([{"complete": False, "reason": "quota_remaining_pages"}]) == 1
    assert incomplete_warnings([{"complete": True, "reason": "skipped_not_configured"}]) == 0
    assert incomplete_warnings(["source quota exhausted", "[结果不完整] missing DNS"]) == 2
    row = run(status="succeeded")
    row['started_at'] = NOW - timedelta(seconds=60)
    progress = build_progress(row, "collection", [], dict(total=2, pending=1, failed=1), POOL)
    assert not progress.completeness.complete
    assert progress.completeness.pending_items == 1 and progress.completeness.incomplete_items == 1
    assert all(stage.elapsed_ms == 0 for stage in progress.stages)
    assert next(stage for stage in progress.stages if stage.id == 'investment').total is None
    assert next(stage for stage in progress.stages if stage.id == 'icp').status == 'incomplete'


def test_independent_investment_coverage_and_legacy_icp_states_remain_visible():
    progress = build_progress(run(status="partial"), "collection",
                              [dict(stage="investment", discovered=3, completed=3, succeeded=3),
                               dict(stage="_coverage", failed=1)], dict(total=2, unknown=2), POOL)
    investment = next(stage for stage in progress.stages if stage.id == "investment")
    assert investment.status == "incomplete" and investment.total is None
    assert next(stage for stage in progress.stages if stage.id == "icp").status == "incomplete"
    assert {item.id: (item.unit, item.incomplete_items) for item in progress.completeness.details} == {
        "investment_coverage": ("company", 1), "icp_unknown": ("company", 2),
    }
    # Additive response fields do not make saved v1 snapshots unreadable.
    legacy = progress.model_dump()
    legacy["completeness"].pop("details")
    for stage in legacy["stages"]:
        stage.pop("source_counts")
    assert PipelineProgress.model_validate(legacy).completeness.details == []


def test_unknown_holding_percent_count_stays_nonblocking_in_progress():
    progress = build_progress(
        run(status="succeeded"),
        "collection",
        [
            dict(stage="discovery", discovered=1, completed=1, succeeded=1),
            dict(stage="investment", discovered=618, completed=618, succeeded=500, zero=118),
            dict(stage="_producer", succeeded=1),
        ],
        dict(total=1352, complete=140, zero=1212, persisted=1500, unknown_holding_percent_count=55),
        POOL,
    )
    assert progress.unknown_holding_percent_count == 55
    assert progress.completeness.complete is True
    assert progress.completeness.incomplete_items == 0
    assert progress.completeness.details == []
    assert next(stage for stage in progress.stages if stage.id == "investment").status == "complete"


@pytest.mark.asyncio
async def test_scan_telemetry_sql_excludes_legacy_holding_percent_unknown():
    from app.scan_telemetry import ScanTelemetryRepository

    queries = []

    class FakePool:
        async def fetchval(self, sql, *args):
            queries.append(sql)
            return 0

        async def fetch(self, sql, *args):
            queries.append(sql)
            return []

    class FakeRepo(ScanTelemetryRepository):
        def __init__(self):
            self.pool = FakePool()

    repo = FakeRepo()
    run_id = uuid4()
    await repo.scan_incomplete_count(run_id)
    await repo.scan_work_counts(run_id, "collection")
    assert all("holding_percent_unknown" in sql for sql in queries)


@pytest.mark.parametrize("state", ["partial", "failed", "cancelled", "pending", "running", "missing"])
def test_processed_roots_do_not_prove_source_coverage(state):
    row = {**run("subdomain", "succeeded"), "progress": 1}
    progress = build_progress(row, "subdomain", [], dict(source_counts={state: 1}), POOL)
    source = progress.stages[0]
    assert (source.completed, source.total, source.unit) == (1, 1, "root")
    assert source.status == "incomplete" and not progress.completeness.complete
    assert source.succeeded == 0
    assert progress.completeness.details[0].unit == "source_execution"


def test_legacy_source_evidence_and_unprocessed_roots_are_not_fabricated_successes():
    row = {**run("subdomain", "succeeded"), "progress": 1}
    progress = build_progress(row, "subdomain", [], {}, POOL)
    assert progress.stages[0].status == "unknown"
    assert progress.stages[0].succeeded == 0 and not progress.completeness.complete
    assert progress.completeness.details[0].id == "source_unknown"
    row["options"] = {"passive": False}
    assert build_progress(row, "subdomain", [], {}, POOL).completeness.complete
    row["progress"] = 0
    progress = build_progress(row, "subdomain", [], {}, POOL)
    assert progress.stages[0].status == "incomplete"
    assert progress.completeness.pending_items == 1 and not progress.completeness.complete
    row.update(status="cancelled", options={"passive": True})
    progress = build_progress(row, "subdomain", [], {}, POOL)
    assert [item.id for item in progress.completeness.details] == ["subdomain_roots"]


def test_complete_and_skipped_sources_do_not_hide_a_separate_dns_warning():
    row = {**run("subdomain", "succeeded"), "progress": 1}
    counts = dict(source_counts={"complete": 7, "skipped": 2})
    assert build_progress(row, "subdomain", [], counts, POOL).completeness.complete
    row["warnings"] = ["legacy DNS coverage warning"]
    progress = build_progress(row, "subdomain", [], counts, POOL)
    assert progress.stages[0].status == "complete"
    assert not progress.completeness.complete
    assert progress.completeness.details[0].id == "warnings"


@pytest.mark.asyncio
async def test_collection_failure_units_and_coverage_deduplication_in_postgres():
    from test_infinite_timestamps import schema, MIGRATIONS
    from app.repository import Repository
    from app.models import CollectionRequest
    async with schema(migrated=True) as pool:
        repo = Repository(pool, MIGRATIONS)
        run_id = await repo.create_run(CollectionRequest(keyword="fixture company").model_dump(mode="json"))
        for company in range(1, 6):
            for state in ("running", "failed", "running", "failed"):
                await repo.record_scan_work(run_id, "collection", "investment", f"tianyancha:{company}:1", state)
            await repo.record_scan_work(run_id, "collection", "_coverage", f"tianyancha:{company}", "failed")
        await pool.execute("""INSERT INTO icp_company_queries(run_id,company_name,status)
                              SELECT $1,'fixture '||n,'incomplete' FROM generate_series(1,239) n""", run_id)
        await pool.execute("UPDATE collection_runs SET status='partial',finished_at=now() WHERE id=$1", run_id)
        data = await repo.scan_progress_data(run_id, "collection")
        progress = build_progress(data[0], "collection", *data[1:])
        assert progress.completeness.incomplete_items == 244  # Was 5 pages + 5 coverage rows + 239 companies = 249.
        assert {item.id: (item.unit, item.incomplete_items) for item in progress.completeness.details} == {
            "investment": ("page", 5), "icp": ("company", 239),
        }
        # Prefix-similar company IDs and another provider must not deduplicate.
        for key in ("tianyancha:11", "other:1"):
            await repo.record_scan_work(run_id, "collection", "investment", f"{key}:1", "succeeded")
            await repo.record_scan_work(run_id, "collection", "_coverage", key, "failed")
        work = await repo.scan_work_counts(run_id, "collection")
        assert next(item for item in work if item["stage"] == "_coverage")["failed"] == 2
        progress = build_progress(data[0], "collection", work, data[2], data[3])
        assert progress.completeness.incomplete_items == 246
        assert next(item for item in progress.completeness.details if item.id == "investment_coverage").incomplete_items == 2


@pytest.mark.asyncio
async def test_subdomain_source_summary_uses_unique_persisted_executions_in_postgres():
    from test_infinite_timestamps import schema, MIGRATIONS
    from app.repository import Repository
    async with schema(migrated=True) as pool:
        repo = Repository(pool, MIGRATIONS)
        roots = ["one.example.test", "two.example.test", "three.example.test"]
        run_id = (await repo.create_subdomain_run(roots, [], {}))["id"]
        await pool.execute("""UPDATE subdomain_runs SET status='partial',progress=3,total=3,
                              warnings=$2::jsonb,finished_at=now() WHERE id=$1""", run_id,
                           json.dumps(["source warning"] * 19))
        states = ["complete"] * 7 + ["partial"] + ["failed"] * 19
        executions = [(run_id, root, f"source{sid}", states[index * 9 + sid])
                      for index, root in enumerate(roots) for sid in range(9)]
        await pool.executemany("""INSERT INTO subdomain_run_sources(run_id,root_domain,source_id,status)
                                  VALUES($1,$2,$3,$4) ON CONFLICT(run_id,root_domain,source_id)
                                  DO UPDATE SET status=EXCLUDED.status""", executions * 2)
        data = await repo.scan_progress_data(run_id, "subdomain")
        progress = build_progress(data[0], "subdomain", *data[1:])
        source = progress.stages[0]
        assert (source.completed, source.total, source.unit, source.status) == (3, 3, "root", "incomplete")
        assert source.source_counts == {"complete": 7, "partial": 1, "failed": 19}
        assert source.failed == 3 and source.succeeded == 0
        assert not progress.completeness.complete
        assert progress.completeness.incomplete_items == 20  # Never 3 roots + 20 executions + 19 warnings.
        assert {item.id: item.incomplete_items for item in progress.completeness.details} == {
            "subdomain_sources": 20, "warnings": 19,
        }
        # An explicitly selected root/source pair without a saved row cannot
        # disappear behind the completed root counter, even in old succeeded runs.
        await pool.execute("""UPDATE subdomain_runs SET status='succeeded',selected_sources='["source0"]',warnings='[]'
                              WHERE id=$1""", run_id)
        await pool.execute("UPDATE subdomain_run_sources SET status='complete' WHERE run_id=$1", run_id)
        await pool.execute("DELETE FROM subdomain_run_sources WHERE run_id=$1 AND root_domain=$2 AND source_id='source0'",
                           run_id, roots[0])
        data = await repo.scan_progress_data(run_id, "subdomain")
        progress = build_progress(data[0], "subdomain", *data[1:])
        assert progress.stages[0].source_counts == {"complete": 26, "missing": 1}
        assert progress.stages[0].status == "incomplete"
        assert progress.completeness.pending_items == 1 and not progress.completeness.complete


@pytest.mark.asyncio
async def test_worker_checks_persistent_incompleteness_even_without_error_text():
    class Repo:
        async def scan_incomplete_count(self, _):
            return 2
    errors = []
    await worker._check_collection_complete(Repo(), uuid4(), errors)
    assert errors and "2" in errors[0]


def test_048_migration_is_additive_and_parses():
    parse_sql = pytest.importorskip('pglast').parse_sql
    source = (Path(__file__).parents[1] / "migrations/048_scan_telemetry.sql").read_text()
    assert len(parse_sql(source)) == 7
    assert "DROP TABLE" not in source


@pytest.mark.asyncio
async def test_telemetry_queries_against_fully_migrated_postgres(adapter):
    from test_infinite_timestamps import schema, MIGRATIONS
    from app.repository import Repository
    from app.models import CollectionRequest
    async with schema(migrated=True) as pool:
        # Query SQL directly; this fixture intentionally uses raw JSON codecs.
        repo = Repository(pool, MIGRATIONS)
        run_id = await repo.create_run(CollectionRequest(keyword="fixture company").model_dump(mode="json"))
        await repo.record_scan_work(run_id, "collection", "investment", "page1", "running")
        await repo.record_scan_work(run_id, "collection", "investment", "page1", "succeeded")
        await repo.record_scan_work(run_id, "collection", "investment", "page1", "running")
        await repo.record_scan_work(run_id, "collection", "investment", "page1", "succeeded")
        work = await repo.scan_work_counts(run_id, "collection")
        assert work[0]["completed"] == work[0]["discovered"] == 1
        assert await repo.scan_incomplete_count(run_id) == 0
        _, _, counts, pool_health = await repo.scan_progress_data(run_id, "collection")
        assert counts["persisted"] == 0 and pool_health["active_lanes"] == 0
        totals, rows, health = await repo.scan_overview_data()
        assert totals["queued"] == 1 and rows[0]["id"] == run_id
        assert health["routable"] == 0
        # YMICP must recognize active persisted entrances, but not a pending
        # pool row or an untested manual entrance. No upstream calls occur.
        from types import SimpleNamespace
        from app.icp_budget import IcpBudgetError
        request = SimpleNamespace(app={"icp_budget_pool": pool})
        proxy = 'http://managed.fixture.test:8080'
        managed = await pool.fetchval("INSERT INTO proxy_pool_nodes(url,scheme,source,status) VALUES($1,'http','manual','active') RETURNING id", proxy)
        assert await adapter.configured_proxy(request, proxy) == managed
        await pool.execute("UPDATE proxy_pool_nodes SET status='probing' WHERE id=$1", managed)
        with pytest.raises(IcpBudgetError):
            await adapter.configured_proxy(request, proxy)
        manual = await repo.create_manual_proxy(scheme='http', host='manual.fixture.test', port=8080, username='', password='', enabled=True)
        with pytest.raises(IcpBudgetError):
            await adapter.configured_proxy(request, 'http://manual.fixture.test:8080')
        await repo.record_manual_proxy_probe(manual['id'], success=True)
        await repo.record_manual_proxy_probe(manual['id'], success=False)
        assert await adapter.configured_proxy(request, 'http://manual.fixture.test:8080') == manual['id']
        await repo.delete_runs([run_id])
        assert await repo.scan_work_counts(run_id, "collection") == []
