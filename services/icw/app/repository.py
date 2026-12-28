from __future__ import annotations

import json
import os
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any, NamedTuple
from uuid import UUID, uuid5, NAMESPACE_URL

import asyncpg
from app.scan_telemetry import ScanTelemetryRepository
from app.settings import settings

SCHEMA_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


# Serialize schema migrations across the API and worker processes. Both start
# from the same image and may reach Repository.migrate() at the same time.
# This stable, application-specific bigint stays held for the transaction.
MIGRATION_LOCK_ID = 0x4153574F524B424E

PROXY_POOL_FILTER_SQL = """WHERE ($1::text IS NULL OR n.status=$1)
    AND ($2::text IS NULL OR n.source=$2 OR EXISTS
         (SELECT 1 FROM proxy_node_sources s WHERE s.node_id=n.id AND s.source_id=$2))
    AND ($3::text IS NULL OR n.scheme=$3)
    AND ($4::text IS NULL OR COALESCE(NULLIF(to_jsonb(n)->>'region','unknown'),
         to_jsonb(n)->>'region_hint','unknown')=$4)
    AND ($5::text IS NULL OR (
         CASE WHEN $5='none' THEN
           NOT COALESCE((n.capabilities->>'global_ok')::boolean, false)
           AND NOT COALESCE((n.capabilities->>'icp_ok')::boolean, false)
           AND NOT COALESCE((n.capabilities->>'tyc_ok')::boolean, false)
         ELSE n.capabilities->>$5='true'
         END))
    AND ($6::text IS NULL OR strpos(lower(n.url),lower($6))>0
         OR strpos(lower(n.source),lower($6))>0 OR EXISTS
         (SELECT 1 FROM proxy_node_sources s WHERE s.node_id=n.id
          AND strpos(lower(s.source_id),lower($6))>0))"""


class LeaseLost(RuntimeError):
    pass


class ProxySourceBusy(RuntimeError):
    def __init__(self, run_id: UUID) -> None:
        super().__init__("部分来源已有采集任务，请等待后重试")
        self.run_id = run_id


class HunterBudgetCheckpoint(NamedTuple):
    budget_day: date
    reserved: int
    in_flight: int
    settlement_adjustment: int


def _json_encode(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value)


async def _init_connection(connection: asyncpg.Connection) -> None:
    await connection.set_type_codec("jsonb", encoder=_json_encode, decoder=json.loads, schema="pg_catalog")
    await connection.set_type_codec("json", encoder=_json_encode, decoder=json.loads, schema="pg_catalog")


def resolve_db_schema(schema: str | None = None) -> str:
    """Resolve and strictly validate the target PostgreSQL schema name."""
    if schema is None:
        raw = os.environ["ICW_DB_SCHEMA"] if "ICW_DB_SCHEMA" in os.environ else settings.icw_db_schema
    else:
        raw = schema
    cleaned = raw.strip()
    if cleaned in ("", "public"):
        return cleaned
    if not SCHEMA_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"invalid PostgreSQL schema name: {cleaned!r}")
    return cleaned


async def create_pool(
    url: str,
    min_size: int = 1,
    max_size: int = 10,
    schema: str | None = None,
) -> asyncpg.Pool:
    target_schema = resolve_db_schema(schema)
    server_settings: dict[str, str] | None = None
    if target_schema == "public":
        server_settings = {"search_path": "public"}
    elif target_schema:
        bootstrap = await asyncpg.connect(url)
        try:
            await bootstrap.execute(f"CREATE SCHEMA IF NOT EXISTS {target_schema}")
        finally:
            await bootstrap.close()
        server_settings = {"search_path": f"{target_schema},public"}
    kwargs: dict[str, Any] = {
        "min_size": min_size,
        "max_size": max_size,
        "init": _init_connection,
    }
    if server_settings is not None:
        kwargs["server_settings"] = server_settings
    return await asyncpg.create_pool(url, **kwargs)


class Repository(ScanTelemetryRepository):
    def __init__(self, pool: asyncpg.Pool, migration_dir: Path, schema: str | None = None) -> None:
        self.pool = pool
        self.migration_dir = migration_dir
        self.schema = resolve_db_schema(schema) if schema is not None else None

    async def migrate(self) -> None:
        async with self.pool.acquire() as connection:
            async with connection.transaction():
                if self.schema == "public":
                    await connection.execute("SELECT set_config('search_path', 'public', true)")
                elif self.schema:
                    await connection.execute(f"CREATE SCHEMA IF NOT EXISTS {self.schema}")
                    await connection.execute(
                        "SELECT set_config('search_path', $1, true)",
                        f"{self.schema},public",
                    )
                await connection.execute(
                    "SELECT pg_advisory_xact_lock($1)", MIGRATION_LOCK_ID
                )
                await connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                      filename TEXT PRIMARY KEY,
                      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
                    )
                    """
                )
                applied = {
                    row["filename"]
                    for row in await connection.fetch("SELECT filename FROM schema_migrations")
                }
                for path in sorted(self.migration_dir.glob("*.sql")):
                    if path.name in applied:
                        continue
                    await connection.execute(path.read_text())
                    await connection.execute(
                        "INSERT INTO schema_migrations(filename) VALUES($1)", path.name
                    )

    async def recover_stale(self, lease_seconds: int) -> None:
        await self.pool.execute(
            """
            UPDATE collection_runs
               SET status='queued', error='worker lease expired; requeued',
                   heartbeat_at=NULL, lease_id=NULL
             WHERE status='running'
               AND (heartbeat_at IS NULL OR heartbeat_at < now() - ($1 * interval '1 second'))
            """,
            lease_seconds,
        )
        await self.pool.execute(
            """
            UPDATE subdomain_runs
               SET status='queued', phase='queued', error='worker lease expired; requeued',
                   heartbeat_at=NULL, lease_id=NULL
             WHERE status='running'
               AND (heartbeat_at IS NULL OR heartbeat_at < now() - ($1 * interval '1 second'))
            """,
            lease_seconds,
        )

    async def create_run(self, request: dict[str, Any]) -> UUID:
        from app.providers.names import normalize_providers

        providers = normalize_providers(request.get("providers") or [request.get("provider") or "tianyancha"])
        row = await self.pool.fetchrow(
            """
            INSERT INTO collection_runs
              (kind, keyword, provider, providers, depth, holding_percent, include_branches, fields, request)
            VALUES ('enterprise', $1, $2, $3::jsonb, $4, $5, $6, $7::jsonb, $8::jsonb)
            RETURNING id
            """,
            request["keyword"], providers[0], json.dumps(providers), request["depth"], request["holding_percent"],
            request["include_branches"], json.dumps(request.get("fields") or ["invest"]), json.dumps(request),
        )
        return row["id"]

    async def start_sync(self, run_id: UUID) -> None:
        await self.pool.execute(
            """
            UPDATE collection_runs
               SET status='running', attempts=attempts+1, started_at=COALESCE(started_at, now()),
                   heartbeat_at=now(), error=NULL
             WHERE id=$1 AND status='queued'
            """,
            run_id,
        )

    async def register_icp_companies(self, run_id: UUID, names: list[str]) -> None:
        await self.pool.execute(
            """INSERT INTO icp_company_queries(run_id,company_name)
               SELECT $1,unnest($2::text[]) ON CONFLICT DO NOTHING""", run_id, names,
        )

    async def update_icp_company(
        self, run_id: UUID, name: str, status: str, *, record_count: int | None = None,
        reported_total: int | None = None, attempts: int = 0, page_requests: int = 0,
        reason: str = '', from_cache: bool = False,
    ) -> None:
        await self.pool.execute(
            """INSERT INTO icp_company_queries
                   (run_id,company_name,status,record_count,reported_total,attempts,page_requests,reason,from_cache)
               VALUES($1,$2,$3,COALESCE($4,0),$5,$6,$7,$8,$9)
               ON CONFLICT(run_id,company_name) DO UPDATE SET
                   status=EXCLUDED.status,record_count=COALESCE($4,icp_company_queries.record_count),
                   reported_total=COALESCE($5,icp_company_queries.reported_total),
                   attempts=icp_company_queries.attempts+$6,
                   page_requests=icp_company_queries.page_requests+$7,
                   reason=$8,from_cache=$9,updated_at=clock_timestamp()""",
            run_id,name,status,record_count,reported_total,attempts,page_requests,reason,from_cache,
        )

    async def complete_cached_icp_companies(
        self, run_id: UUID, companies: list[tuple[str, int]],
    ) -> None:
        if not companies:
            return
        counts = dict(companies)
        await self.pool.execute(
            """INSERT INTO icp_company_queries
                   (run_id,company_name,status,record_count,reported_total,from_cache)
               SELECT $1,company_name,'complete',record_count,record_count,TRUE
                 FROM unnest($2::text[],$3::int[]) AS t(company_name,record_count)
               ON CONFLICT(run_id,company_name) DO UPDATE SET
                   status='complete',record_count=EXCLUDED.record_count,
                   reported_total=EXCLUDED.reported_total,reason='',from_cache=TRUE,
                   updated_at=clock_timestamp()""",
            run_id, list(counts), list(counts.values()),
        )

    async def icp_companies(self, run_id: UUID, view: str, limit: int, offset: int) -> dict:
        names = await self.entity_names_for_run(run_id)
        await self.pool.execute(
            """INSERT INTO icp_company_queries(run_id,company_name,status)
               SELECT $1,unnest($2::text[]),'unknown' ON CONFLICT DO NOTHING""",run_id,names,
        )
        async with self.pool.acquire() as connection:
            async with connection.transaction(isolation='repeatable_read', readonly=True):
                counts = await connection.fetchrow(
                    """SELECT count(*) all_count,
                              count(*) FILTER(WHERE status<>'complete') pending_count,
                              count(*) FILTER(WHERE status='complete' AND record_count=0) empty_count,
                              count(*) FILTER(WHERE status='complete' AND record_count>0) found_count,
                              count(*) FILTER(WHERE status='incomplete') failed_state_count,
                              count(*) FILTER(WHERE status='complete' AND record_count>0) complete_state_count,
                              count(*) FILTER(WHERE status='complete' AND record_count=0) zero_state_count,
                              count(*) FILTER(WHERE status IN ('pending','running')) pending_state_count,
                              count(*) FILTER(WHERE status='unknown') unknown_state_count
                         FROM icp_company_queries WHERE run_id=$1""", run_id,
                )
                rows = await connection.fetch(
                    """SELECT * FROM icp_company_queries WHERE run_id=$1 AND
                         ($2='all' OR ($2='pending' AND status<>'complete')
                           OR ($2='empty' AND status='complete' AND record_count=0)
                           OR ($2='missing' AND (status<>'complete' OR record_count=0)))
                         ORDER BY company_name LIMIT $3 OFFSET $4""", run_id,view,limit,offset,
                )
        values = dict(counts)
        total = (values['all_count'] if view=='all' else values['pending_count'] if view=='pending'
                 else values['empty_count'] if view=='empty' else values['pending_count']+values['empty_count'])
        return {'items':[dict(row) for row in rows], 'total':total, 'counts':values}

    async def icp_company_states(self, run_id: UUID) -> dict[str, int]:
        """Final-state summary for one run: total = sum of the four outcomes.

        ``complete`` means records were found, ``zero`` means the query proved
        there are none, ``failed`` means the last retry round still failed, and
        ``pending`` covers queued/running subjects. ``unknown`` only exists for
        legacy runs whose earlier verification was not recorded.
        """
        row = await self.pool.fetchrow(
            """SELECT count(*) AS total,
                      count(*) FILTER(WHERE status IN ('pending','running')) AS pending,
                      count(*) FILTER(WHERE status='complete' AND record_count>0) AS complete,
                      count(*) FILTER(WHERE status='complete' AND record_count=0) AS zero,
                      count(*) FILTER(WHERE status='incomplete') AS failed,
                      count(*) FILTER(WHERE status='unknown') AS unknown
                 FROM icp_company_queries WHERE run_id=$1""", run_id,
        )
        return {key: int(value or 0) for key, value in dict(row).items()}

    async def create_icp_retry(self, run_id: UUID, names: list[str] | None = None) -> UUID:
        async with self.pool.acquire() as connection:
            async with connection.transaction():
                original = await connection.fetchrow('SELECT * FROM collection_runs WHERE id=$1 FOR UPDATE',run_id)
                if original is None:
                    raise ValueError('任务不存在')
                if original['status'] in ('queued','running'):
                    raise ValueError('请等待本轮查询结束后再补查')
                available = await connection.fetch(
                    "SELECT company_name,status,record_count FROM icp_company_queries WHERE run_id=$1",run_id,
                )
                allowed = {row['company_name'] for row in available}
                selected = list(dict.fromkeys(names)) if names is not None else [
                    row['company_name'] for row in available if row['status']!='complete' or row['record_count']==0
                ]
                if not selected or not set(selected).issubset(allowed):
                    raise ValueError('请选择本任务中需要重新查询的主体')
                active = await connection.fetchrow(
                    "SELECT id,icp_retry_names FROM collection_runs WHERE icp_retry_of=$1 AND status IN ('queued','running') ORDER BY created_at DESC LIMIT 1",run_id,
                )
                if active:
                    if set(active['icp_retry_names']) == set(selected):
                        return active['id']
                    raise ValueError('已有备案补查任务进行中，请等待完成后再选择其它主体')
                child = await connection.fetchval(
                    """INSERT INTO collection_runs
                        (kind,keyword,provider,providers,depth,holding_percent,include_branches,fields,request,icp_retry_of,icp_retry_names)
                       SELECT kind,keyword,provider,providers,depth,holding_percent,include_branches,fields,request,id,$2
                         FROM collection_runs WHERE id=$1 RETURNING id""",run_id,selected,
                )
                await connection.execute(
                    """INSERT INTO relationships
                         (run_id,parent_entity_id,child_entity_id,relation_type,holding_percent,depth,reference,source_url,captured_at,raw_payload)
                       SELECT $2,parent_entity_id,child_entity_id,relation_type,holding_percent,depth,reference,source_url,captured_at,raw_payload
                         FROM relationships WHERE run_id=$1""",run_id,child,
                )
                await connection.execute(
                    """INSERT INTO icp_company_queries
                        (run_id,company_name,status,record_count,reported_total,attempts,page_requests,from_cache,reason)
                       SELECT $2,company_name,CASE WHEN company_name=ANY($3) THEN 'pending' ELSE status END,
                              CASE WHEN company_name=ANY($3) THEN 0 ELSE record_count END,
                              CASE WHEN company_name=ANY($3) THEN NULL ELSE reported_total END,
                              0,0,from_cache,CASE WHEN company_name=ANY($3) THEN '' ELSE reason END
                         FROM icp_company_queries WHERE run_id=$1""",run_id,child,selected,
                )
                await connection.execute(
                    """INSERT INTO results(run_id,entity_id,category,payload,source_url,captured_at,raw_payload)
                       SELECT $2,r.entity_id,r.category,r.payload,r.source_url,r.captured_at,r.raw_payload
                         FROM results r JOIN entities e ON e.id=r.entity_id
                        WHERE r.run_id=$1 AND (r.category<>'icp' OR NOT
                          COALESCE(r.payload->>'requested_company_name',r.payload->>'unit_name',e.name)=ANY($3))
                       ON CONFLICT DO NOTHING""",run_id,child,selected,
                )
                return child

    async def list_runs(
        self, limit: int, offset: int, keyword: str = "", status: str = ""
    ) -> tuple[list[asyncpg.Record], int]:
        keyword = " ".join(str(keyword or "").split())
        status = str(status or "").strip()
        rows = await self.pool.fetch(
            """
            SELECT * FROM collection_runs
             WHERE ($3 = '' OR keyword ILIKE '%' || $3 || '%')
               AND ($4 = '' OR status = $4)
             ORDER BY created_at DESC
             LIMIT $1 OFFSET $2
            """,
            limit, offset, keyword, status,
        )
        total = await self.pool.fetchval(
            """
            SELECT count(*) FROM collection_runs
             WHERE ($1 = '' OR keyword ILIKE '%' || $1 || '%')
               AND ($2 = '' OR status = $2)
            """,
            keyword, status,
        )
        return rows, int(total or 0)

    async def get_run(self, run_id: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow("SELECT * FROM collection_runs WHERE id=$1", run_id)

    async def list_history(
        self,
        limit: int,
        offset: int,
        keyword: str = "",
        status: str = "",
        kind: str = "",
    ) -> tuple[list[asyncpg.Record], int]:
        keyword = " ".join(str(keyword or "").split())
        status = str(status or "").strip()
        kind = str(kind or "").strip()
        rows = await self.pool.fetch(
            """
            WITH combined AS (
              SELECT
                id,
                'collection'::text AS kind,
                keyword AS title,
                status,
                created_at,
                started_at,
                finished_at,
                COALESCE(providers, '[]'::jsonb)::text AS haystack,
                jsonb_build_object(
                  'providers', COALESCE(providers, '[]'::jsonb),
                  'depth', depth,
                  'holding_percent', holding_percent,
                  'progress', progress,
                  'total', total
                ) AS summary
              FROM collection_runs
              UNION ALL
              SELECT
                id,
                'subdomain'::text AS kind,
                COALESCE(NULLIF(title, ''), domains->>0, '子域名查询') AS title,
                status,
                created_at,
                started_at,
                finished_at,
                (COALESCE(title,'') || ' ' || COALESCE(domains, '[]'::jsonb)::text) AS haystack,
                jsonb_build_object(
                  'domains', COALESCE(
                    (SELECT jsonb_agg(elem ORDER BY ord)
                       FROM jsonb_array_elements_text(COALESCE(domains, '[]'::jsonb)) WITH ORDINALITY AS t(elem, ord)
                      WHERE ord <= 20),
                    '[]'::jsonb
                  ),
                  'domain_count', jsonb_array_length(COALESCE(domains, '[]'::jsonb)),
                  'discovered', discovered,
                  'progress', progress,
                  'total', total,
                  'phase', phase
                ) AS summary
              FROM subdomain_runs
            )
            SELECT id, kind, title, status, created_at, started_at, finished_at, summary
              FROM combined
             WHERE ($3 = '' OR title ILIKE '%' || $3 || '%'
                    OR haystack ILIKE '%' || $3 || '%')
               AND ($4 = '' OR status = $4)
               AND ($5 = '' OR kind = $5)
             ORDER BY created_at DESC
             LIMIT $1 OFFSET $2
            """,
            limit, offset, keyword, status, kind,
        )
        total = await self.pool.fetchval(
            """
            WITH combined AS (
              SELECT id, 'collection'::text AS kind, keyword AS title, status,
                     COALESCE(providers, '[]'::jsonb)::text AS haystack
                FROM collection_runs
              UNION ALL
              SELECT id, 'subdomain'::text AS kind,
                     COALESCE(NULLIF(title, ''), domains->>0, '子域名查询') AS title, status,
                     (COALESCE(title,'') || ' ' || COALESCE(domains, '[]'::jsonb)::text) AS haystack
                FROM subdomain_runs
            )
            SELECT count(*)
              FROM combined
             WHERE ($1 = '' OR title ILIKE '%' || $1 || '%' OR haystack ILIKE '%' || $1 || '%')
               AND ($2 = '' OR status = $2)
               AND ($3 = '' OR kind = $3)
            """,
            keyword, status, kind,
        )
        return rows, int(total or 0)

    async def delete_history(self, items: list[tuple[str, UUID]]) -> int:
        collection_ids = [item_id for kind, item_id in items if kind == "collection"]
        subdomain_ids = [item_id for kind, item_id in items if kind == "subdomain"]
        deleted = 0
        if collection_ids:
            deleted += await self.delete_runs(collection_ids)
        if subdomain_ids:
            result = await self.pool.execute(
                "DELETE FROM subdomain_runs WHERE id = ANY($1::uuid[])",
                subdomain_ids,
            )
            deleted += int(str(result).split()[-1])
        return deleted

    async def claim_run(self, lease_seconds: int) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """
            WITH candidate AS (
              SELECT id FROM collection_runs
               WHERE status='queued'
               ORDER BY created_at
               FOR UPDATE SKIP LOCKED LIMIT 1
            )
            UPDATE collection_runs AS r
               SET status='running', attempts=r.attempts+1, started_at=COALESCE(r.started_at, now()),
                   heartbeat_at=now(), error=NULL, lease_id=gen_random_uuid()
             FROM candidate WHERE r.id=candidate.id
             RETURNING r.*
            """
        )

    async def heartbeat(
        self, run_id: UUID, progress: int, total: int | None = None, lease_id: UUID | None = None
    ) -> None:
        result = await self.pool.execute(
            """
            UPDATE collection_runs
               SET progress=$2, total=COALESCE($3,total), heartbeat_at=now()
             WHERE id=$1 AND status='running' AND ($4::uuid IS NULL OR lease_id=$4)
            """,
            run_id, progress, total, lease_id,
        )
        if lease_id is not None and result == "UPDATE 0":
            raise LeaseLost(str(run_id))

    async def touch_run(self, run_id: UUID, lease_id: UUID | None = None) -> None:
        result = await self.pool.execute(
            """
            UPDATE collection_runs
               SET heartbeat_at=now()
             WHERE id=$1
               AND status='running'
               AND (($2::uuid IS NULL AND lease_id IS NULL) OR lease_id=$2)
            """,
            run_id, lease_id,
        )
        if result == "UPDATE 0":
            raise LeaseLost(str(run_id))

    async def finish(
        self, run_id: UUID, status: str, error: str | None = None, lease_id: UUID | None = None
    ) -> None:
        result = await self.pool.execute(
            """
            UPDATE collection_runs
               SET status=$2, error=$3, finished_at=now(), heartbeat_at=NULL
             WHERE id=$1 AND status='running' AND ($4::uuid IS NULL OR lease_id=$4)
            """,
            run_id, status, error, lease_id,
        )
        if lease_id is not None and result == "UPDATE 0":
            raise LeaseLost(str(run_id))

        await self.close_icp_companies(run_id)

    async def release_run(self, run_id: UUID, lease_id: UUID) -> bool:
        """Hand a still-running collection lease back to the queue.

        Used on graceful shutdown: without it the run stays ``running`` until
        ``recover_stale`` notices the expired lease (120 s by default) and the
        UI shows a frozen progress bar for that whole time.
        """
        result = await self.pool.execute(
            """
            UPDATE collection_runs
               SET status='queued', lease_id=NULL, heartbeat_at=NULL,
                   error='worker 正在重启，任务已重新排队'
             WHERE id=$1 AND status='running' AND lease_id=$2
            """,
            run_id, lease_id,
        )
        return result == "UPDATE 1"

    async def close_icp_companies(self, run_id: UUID) -> None:
        await self.pool.execute(
            """UPDATE icp_company_queries SET status=CASE WHEN page_requests>0 THEN 'incomplete' ELSE 'pending' END,
                       reason=COALESCE(NULLIF(reason,''),'本轮未完成，可重新查询'),updated_at=clock_timestamp()
                 WHERE run_id=$1 AND status IN ('pending','running')""",run_id,
        )

    async def cancel_run(self, run_id: UUID) -> asyncpg.Record | None:
        row = await self.pool.fetchrow(
            """
            UPDATE collection_runs
               SET status='cancelled', error='用户主动停止查询', finished_at=now(),
                   heartbeat_at=NULL, lease_id=NULL
             WHERE id=$1 AND status IN ('queued','running')
            RETURNING *
            """,
            run_id,
        )
        if row is not None:
            await self.close_icp_companies(run_id)
        return row

    async def has_results(self, run_id: UUID) -> bool:
        return bool(
            await self.pool.fetchval(
                """
                SELECT EXISTS(SELECT 1 FROM results WHERE run_id=$1)
                    OR EXISTS(SELECT 1 FROM relationships WHERE run_id=$1)
                """,
                run_id,
            )
        )

    async def upsert_entity(self, provider: str, external_id: str, name: str, payload: dict) -> UUID:
        ids = await self.upsert_entities([(provider, external_id, name, payload)])
        return ids[0]

    async def upsert_entities(
        self, rows: list[tuple[str, str, str, dict[str, Any]]],
    ) -> list[UUID]:
        if not rows:
            return []
        unique: list[tuple[str, str, str, dict[str, Any]]] = []
        seen: set[tuple[str, str]] = set()
        for provider, external_id, name, payload in rows:
            key = (provider, external_id)
            if key in seen:
                continue
            seen.add(key)
            unique.append((provider, external_id, name, payload))
        if len(unique) == 1:
            provider, external_id, name, payload = unique[0]
            row = await self.pool.fetchrow(
                """
                INSERT INTO entities(provider, external_id, name, payload)
                VALUES($1,$2,$3,$4::jsonb)
                ON CONFLICT(provider, external_id) DO UPDATE SET name = entities.name
                RETURNING id
                """,
                provider, external_id, name, json.dumps(payload),
            )
            mapping = {(provider, external_id): row["id"]}
            return [mapping[(item[0], item[1])] for item in rows]
        records = await self.pool.fetch(
            """
            INSERT INTO entities(provider, external_id, name, payload)
            SELECT provider, external_id, name, payload::jsonb
              FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[])
                AS t(provider, external_id, name, payload)
            ON CONFLICT(provider, external_id) DO UPDATE SET name = entities.name
            RETURNING provider, external_id, id
            """,
            [item[0] for item in unique],
            [item[1] for item in unique],
            [item[2] for item in unique],
            [json.dumps(item[3]) for item in unique],
        )
        mapping = {(row["provider"], row["external_id"]): row["id"] for row in records}
        return [mapping[(provider, external_id)] for provider, external_id, _, _ in rows]

    async def add_relationship(
        self, run_id: UUID, parent_id: UUID, child_id: UUID, relation_type: str,
        holding_percent: float | None, depth: int, reference: str,
        source_url: str, raw_payload: dict,
    ) -> None:
        await self.add_relationships([(
            run_id, parent_id, child_id, relation_type, holding_percent, depth,
            reference, source_url, raw_payload,
        )])

    async def add_relationships(
        self,
        rows: list[tuple[UUID, UUID, UUID, str, float | None, int, str, str, dict[str, Any]]],
    ) -> None:
        if not rows:
            return
        if len(rows) == 1:
            run_id, parent_id, child_id, relation_type, holding_percent, depth, reference, source_url, raw_payload = rows[0]
            await self.pool.execute(
                """
                INSERT INTO relationships(run_id,parent_entity_id,child_entity_id,relation_type,holding_percent,
                                          depth,reference,source_url,raw_payload)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
                ON CONFLICT DO NOTHING
                """,
                run_id, parent_id, child_id, relation_type, holding_percent, depth, reference,
                source_url, json.dumps(raw_payload),
            )
            return
        await self.pool.execute(
            """
            INSERT INTO relationships(run_id,parent_entity_id,child_entity_id,relation_type,holding_percent,
                                      depth,reference,source_url,raw_payload)
            SELECT run_id, parent_id, child_id, relation_type, holding_percent, depth,
                   reference, source_url, raw_payload::jsonb
              FROM UNNEST(
                    $1::uuid[], $2::uuid[], $3::uuid[], $4::text[], $5::numeric[],
                    $6::int[], $7::text[], $8::text[], $9::text[]
              ) AS t(run_id, parent_id, child_id, relation_type, holding_percent, depth,
                     reference, source_url, raw_payload)
            ON CONFLICT DO NOTHING
            """,
            [item[0] for item in rows],
            [item[1] for item in rows],
            [item[2] for item in rows],
            [item[3] for item in rows],
            [item[4] for item in rows],
            [item[5] for item in rows],
            [item[6] for item in rows],
            [item[7] for item in rows],
            [json.dumps(item[8]) for item in rows],
        )

    async def add_result(
        self, run_id: UUID, entity_id: UUID, category: str, payload: dict,
        source_url: str, raw_payload: dict | None = None,
    ) -> None:
        await self.add_results([(
            run_id, entity_id, category, payload, source_url,
            raw_payload if raw_payload is not None else payload,
        )])

    async def add_results(
        self,
        rows: list[tuple[UUID, UUID, str, dict[str, Any], str, dict[str, Any]]],
    ) -> None:
        if not rows:
            return
        if len(rows) == 1:
            run_id, entity_id, category, payload, source_url, raw_payload = rows[0]
            await self.pool.execute(
                """
                INSERT INTO results(run_id,entity_id,category,payload,source_url,raw_payload)
                VALUES($1,$2,$3,$4::jsonb,$5,$6::jsonb) ON CONFLICT DO NOTHING
                """,
                run_id, entity_id, category, json.dumps(payload), source_url, json.dumps(raw_payload),
            )
            return
        await self.pool.execute(
            """
            INSERT INTO results(run_id,entity_id,category,payload,source_url,raw_payload)
            SELECT run_id, entity_id, category, payload::jsonb, source_url, raw_payload::jsonb
              FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[])
                AS t(run_id, entity_id, category, payload, source_url, raw_payload)
            ON CONFLICT DO NOTHING
            """,
            [item[0] for item in rows],
            [item[1] for item in rows],
            [item[2] for item in rows],
            [json.dumps(item[3]) for item in rows],
            [item[4] for item in rows],
            [json.dumps(item[5]) for item in rows],
        )

    async def get_icp_company_caches(
        self, company_names: list[str], query_version: str
    ) -> dict[str, asyncpg.Record]:
        if not company_names:
            return {}
        rows = await self.pool.fetch(
            """
            SELECT company_name,rows,reported_total,saved_total,complete,
                   source,query_version,checked_at,expires_at,last_error
              FROM icp_company_cache
             WHERE company_name = ANY($1::text[])
               AND query_version=$2
               AND complete=TRUE
               AND saved_total >= reported_total
               AND expires_at > now()
            """,
            company_names,
            query_version,
        )
        return {str(row["company_name"]): row for row in rows}

    async def upsert_icp_company_cache(
        self,
        company_name: str,
        rows: list[dict[str, Any]],
        reported_total: int,
        query_version: str,
        ttl_seconds: int,
    ) -> None:
        await self.pool.execute(
            """
            INSERT INTO icp_company_cache
              (company_name,rows,reported_total,saved_total,complete,source,
               query_version,checked_at,expires_at,last_error)
            VALUES($1,$2::jsonb,$3,$4,TRUE,'miit',$5,now(),
                   now() + ($6 * interval '1 second'),'')
            ON CONFLICT(company_name) DO UPDATE SET
              rows=EXCLUDED.rows,
              reported_total=EXCLUDED.reported_total,
              saved_total=EXCLUDED.saved_total,
              complete=TRUE,
              source='miit',
              query_version=EXCLUDED.query_version,
              checked_at=now(),
              expires_at=EXCLUDED.expires_at,
              last_error=''
            """,
            company_name,
            json.dumps(rows),
            reported_total,
            len(rows),
            query_version,
            max(1, int(ttl_seconds)),
        )

    async def add_icp_cache_stats(
        self, run_id: UUID, cache_hits: int, live_queries: int
    ) -> None:
        await self.pool.execute(
            """
            UPDATE collection_runs
               SET icp_cache_hits=icp_cache_hits+$2,
                   icp_live_queries=icp_live_queries+$3
             WHERE id=$1
            """,
            run_id,
            max(0, int(cache_hits)),
            max(0, int(live_queries)),
        )

    async def all_collection_rows(
        self, run_id: UUID,
    ) -> tuple[list[asyncpg.Record], list[asyncpg.Record]]:
        """Return the complete investment + ICP snapshot for a run.

        Query detail and export used to load relationships unbounded and ICP
        with a hard 10,000-row LIMIT. Tobacco-scale tasks then either truncated
        ICP or issued two overlapping scans. One pair of full-table reads keeps
        completeness without the artificial cap.
        """
        rels = await self.pool.fetch(
            """
            SELECT rel.id,rel.parent_entity_id,p.name parent_name,rel.child_entity_id,c.name child_name,
                   rel.relation_type,rel.holding_percent,rel.depth,rel.reference,rel.source_url,rel.captured_at,
                   rel.raw_payload
              FROM relationships rel
              JOIN entities p ON p.id=rel.parent_entity_id
              JOIN entities c ON c.id=rel.child_entity_id
             WHERE rel.run_id=$1
             ORDER BY rel.depth,rel.id
            """,
            run_id,
        )
        icp_rows = await self.pool.fetch(
            """
            SELECT r.id,r.category,r.entity_id,e.name entity_name,r.payload,r.source_url,r.captured_at
              FROM results r JOIN entities e ON e.id=r.entity_id
             WHERE r.run_id=$1 AND r.category='icp'
             ORDER BY r.captured_at,r.id
            """,
            run_id,
        )
        return rels, icp_rows

    async def results(
        self, run_id: UUID, category: str | None, limit: int, offset: int,
        relationship_limit: int | None = 200, relationship_offset: int = 0,
    ) -> tuple[list, list, int, int]:
        if category:
            if limit and limit > 0:
                rows = await self.pool.fetch(
                    """
                    SELECT r.id,r.category,r.entity_id,e.name entity_name,r.payload,r.source_url,r.captured_at
                      FROM results r JOIN entities e ON e.id=r.entity_id
                     WHERE r.run_id=$1 AND r.category=$2
                     ORDER BY r.captured_at,r.id LIMIT $3 OFFSET $4
                    """,
                    run_id, category, limit, offset,
                )
            else:
                rows = await self.pool.fetch(
                    """
                    SELECT r.id,r.category,r.entity_id,e.name entity_name,r.payload,r.source_url,r.captured_at
                      FROM results r JOIN entities e ON e.id=r.entity_id
                     WHERE r.run_id=$1 AND r.category=$2
                     ORDER BY r.captured_at,r.id
                    """,
                    run_id, category,
                )
            count_result = await self.pool.fetchval(
                "SELECT count(*) FROM results WHERE run_id=$1 AND category=$2", run_id, category
            )
        else:
            rows = await self.pool.fetch(
                """
                SELECT r.id,r.category,r.entity_id,e.name entity_name,r.payload,r.source_url,r.captured_at
                  FROM results r JOIN entities e ON e.id=r.entity_id
                 WHERE r.run_id=$1
                 ORDER BY r.captured_at,r.id LIMIT $2 OFFSET $3
                """,
                run_id, limit, offset,
            )
            count_result = await self.pool.fetchval("SELECT count(*) FROM results WHERE run_id=$1", run_id)
        relationship_query = """
            SELECT rel.id,rel.parent_entity_id,p.name parent_name,rel.child_entity_id,c.name child_name,
                   rel.relation_type,rel.holding_percent,rel.depth,rel.reference,rel.source_url,rel.captured_at,
                   rel.raw_payload
              FROM relationships rel
              JOIN entities p ON p.id=rel.parent_entity_id
              JOIN entities c ON c.id=rel.child_entity_id
             WHERE rel.run_id=$1
             ORDER BY rel.depth,rel.id
        """
        if relationship_limit is None:
            # The query view needs the complete relationship set. A fixed 1000-row
            # limit here made historical records appear truncated even though the
            # remaining relationships were already persisted in PostgreSQL.
            rels = await self.pool.fetch(relationship_query, run_id)
        else:
            rels = await self.pool.fetch(
                relationship_query + " LIMIT $2 OFFSET $3",
                run_id, relationship_limit, relationship_offset,
            )
        count_rel = await self.pool.fetchval("SELECT count(*) FROM relationships WHERE run_id=$1", run_id)
        return rows, rels, int(count_result or 0), int(count_rel or 0)

    async def collection_event_cursors(self, run_id: UUID) -> tuple[int, int]:
        row = await self.pool.fetchrow(
            """
            SELECT COALESCE((SELECT max(stream_seq) FROM relationships WHERE run_id=$1), 0) relationship_cursor,
                   COALESCE((SELECT max(stream_seq) FROM results WHERE run_id=$1 AND category='icp'), 0) result_cursor
            """,
            run_id,
        )
        return int(row["relationship_cursor"] or 0), int(row["result_cursor"] or 0)

    async def collection_events_after(
        self,
        run_id: UUID,
        relationship_cursor: int,
        result_cursor: int,
        limit: int = 1000,
    ) -> tuple[list[asyncpg.Record], list[asyncpg.Record]]:
        limit = max(1, min(int(limit), 2000))
        relationships = await self.pool.fetch(
            """
            SELECT rel.stream_seq,rel.parent_entity_id,p.name parent_name,
                   rel.child_entity_id,c.name child_name,rel.relation_type,
                   rel.holding_percent,rel.depth,rel.raw_payload
              FROM relationships rel
              JOIN entities p ON p.id=rel.parent_entity_id
              JOIN entities c ON c.id=rel.child_entity_id
             WHERE rel.run_id=$1 AND rel.stream_seq>$2
             ORDER BY rel.stream_seq
             LIMIT $3
            """,
            run_id,
            max(0, int(relationship_cursor)),
            limit,
        )
        icp_results = await self.pool.fetch(
            """
            SELECT r.stream_seq,e.name entity_name,r.payload
              FROM results r
              JOIN entities e ON e.id=r.entity_id
             WHERE r.run_id=$1 AND r.category='icp' AND r.stream_seq>$2
             ORDER BY r.stream_seq
             LIMIT $3
            """,
            run_id,
            max(0, int(result_cursor)),
            limit,
        )
        return relationships, icp_results

    async def entity_names_for_run(self, run_id: UUID) -> list[str]:
        names, _, _ = await self.entity_names_since(run_id, 0, 0)
        return names

    async def entity_names_since(
        self, run_id: UUID, relationship_cursor: int = 0, result_cursor: int = 0
    ) -> tuple[list[str], int, int]:
        """Return newly persisted company names after the given stream cursors.

        ICP discovery used to rescan every relationship/result on a 250ms poll.
        Deep trees then paid a growing DISTINCT UNION on every tick. Incremental
        stream_seq reads keep the same completeness while only touching new rows.
        """
        rel_cursor = max(0, int(relationship_cursor))
        res_cursor = max(0, int(result_cursor))
        row = await self.pool.fetchrow(
            """
            WITH rels AS (
                SELECT stream_seq, parent_entity_id, child_entity_id
                  FROM relationships
                 WHERE run_id=$1 AND stream_seq > $2
            ),
            res AS (
                SELECT stream_seq, entity_id
                  FROM results
                 WHERE run_id=$1
                   AND category IN ('company_selection', 'invest', 'partner')
                   AND stream_seq > $3
            )
            SELECT
              COALESCE((SELECT max(stream_seq) FROM rels), $2) AS rel_cursor,
              COALESCE((SELECT max(stream_seq) FROM res), $3) AS res_cursor,
              COALESCE((
                SELECT array_agg(DISTINCT name)
                  FROM (
                    SELECT p.name FROM rels JOIN entities p ON p.id = rels.parent_entity_id
                    UNION
                    SELECT c.name FROM rels JOIN entities c ON c.id = rels.child_entity_id
                    UNION
                    SELECT e.name FROM res JOIN entities e ON e.id = res.entity_id
                  ) names
              ), '{}'::text[]) AS names
            """,
            run_id,
            rel_cursor,
            res_cursor,
        )
        names = [str(name) for name in (row["names"] or []) if str(name).strip()]
        return names, int(row["rel_cursor"] or rel_cursor), int(row["res_cursor"] or res_cursor)

    async def delete_runs(self, run_ids: list[UUID]) -> int:
        if not run_ids:
            return 0
        result = await self.pool.execute(
            "DELETE FROM collection_runs WHERE id = ANY($1::uuid[])",
            run_ids,
        )
        return int(str(result).split()[-1])

    async def create_subdomain_run(
        self,
        domains: list[str],
        source_run_ids: list[UUID],
        options: dict[str, Any],
        title: str = "",
    ) -> asyncpg.Record:
        return await self.pool.fetchrow(
            """
            INSERT INTO subdomain_runs(domains, source_run_ids, options, title)
            VALUES($1::jsonb, $2::jsonb, $3::jsonb, $4)
            RETURNING *
            """,
            json.dumps(domains),
            json.dumps([str(value) for value in source_run_ids]),
            json.dumps(options),
            title,
        )

    async def get_subdomain_run(self, run_id: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow("SELECT * FROM subdomain_runs WHERE id=$1", run_id)

    async def cancel_subdomain_run(self, run_id: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """
            UPDATE subdomain_runs
               SET status='cancelled', phase='completed', error=NULL,
                   discovered=(SELECT count(*) FROM subdomain_results WHERE run_id=$1),
                   finished_at=now(), heartbeat_at=NULL, lease_id=NULL
             WHERE id=$1 AND status IN ('queued','running')
            RETURNING *
            """,
            run_id,
        )

    async def list_subdomain_runs(
        self, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        rows = await self.pool.fetch(
            "SELECT * FROM subdomain_runs ORDER BY created_at DESC LIMIT $1 OFFSET $2",
            limit, offset,
        )
        total = await self.pool.fetchval("SELECT count(*) FROM subdomain_runs")
        return rows, int(total or 0)

    async def claim_subdomain_run(self) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """
            WITH candidate AS (
              SELECT id FROM subdomain_runs
               WHERE status='queued'
               ORDER BY created_at
               FOR UPDATE SKIP LOCKED LIMIT 1
            )
            UPDATE subdomain_runs AS r
               SET status='running', phase='collecting', attempts=r.attempts+1,
                   started_at=COALESCE(r.started_at, now()), heartbeat_at=now(),
                   error=NULL, lease_id=gen_random_uuid()
              FROM candidate WHERE r.id=candidate.id
            RETURNING r.*
            """
        )

    async def update_subdomain_progress(
        self, run_id: UUID, progress: int, total: int, discovered: int, phase: str,
        *, lease_id: UUID,
    ) -> None:
        result = await self.pool.execute(
            """
            UPDATE subdomain_runs
               SET progress=$2, total=$3, discovered=$4, phase=$5, heartbeat_at=now()
             WHERE id=$1 AND status='running' AND lease_id=$6
            """,
            run_id, progress, total, discovered, phase, lease_id,
        )
        if result == "UPDATE 0":
            raise LeaseLost(str(run_id))

    async def finish_subdomain_run(
        self, run_id: UUID, status: str, warnings: list[str], error: str | None,
        *, lease_id: UUID,
    ) -> None:
        discovered = await self.subdomain_result_count(run_id)
        result = await self.pool.execute(
            """
            UPDATE subdomain_runs
               SET status=$2, phase=CASE WHEN $2='failed' THEN 'failed' ELSE 'completed' END,
                   warnings=$3::jsonb, error=$4, finished_at=now(), heartbeat_at=NULL,
                   discovered=$6
             WHERE id=$1 AND status='running' AND lease_id=$5
            """,
            run_id, status, json.dumps(warnings), error, lease_id, discovered,
        )
        if result == "UPDATE 0":
            raise LeaseLost(str(run_id))

    async def release_subdomain_run(self, run_id: UUID, lease_id: UUID) -> bool:
        """Hand a still-running subdomain lease back to the queue."""
        result = await self.pool.execute(
            """
            UPDATE subdomain_runs
               SET status='queued', phase='queued', lease_id=NULL, heartbeat_at=NULL,
                   error='worker 正在重启，任务已重新排队'
             WHERE id=$1 AND status='running' AND lease_id=$2
            """,
            run_id, lease_id,
        )
        return result == "UPDATE 1"

    async def get_subdomain_source_cache(
        self, root_domain: str, source: str
    ) -> list[str] | None:
        value = await self.pool.fetchval(
            """
            SELECT hosts FROM subdomain_source_cache
             WHERE root_domain=$1 AND source=$2 AND expires_at > now()
            """,
            root_domain, source,
        )
        return list(value) if value is not None else None

    async def set_subdomain_source_cache(
        self, root_domain: str, source: str, hosts: list[str], ttl_hours: int = 6
    ) -> None:
        await self.pool.execute(
            """
            INSERT INTO subdomain_source_cache(root_domain, source, hosts, expires_at)
            VALUES($1,$2,$3::jsonb,now() + ($4 * interval '1 hour'))
            ON CONFLICT(root_domain, source) DO UPDATE
               SET hosts=EXCLUDED.hosts, refreshed_at=now(), expires_at=EXCLUDED.expires_at
            """,
            root_domain, source, json.dumps(hosts), ttl_hours,
        )

    async def add_subdomain_results(
        self,
        run_id: UUID,
        rows: list[dict[str, Any]],
    ) -> int:
        """Upsert many subdomain rows and return how many were newly inserted."""
        if not rows:
            return 0
        if len(rows) == 1:
            item = rows[0]
            inserted = await self.add_subdomain_result(run_id, **item)
            return 1 if inserted else 0
        records = await self.pool.fetch(
            """
            INSERT INTO subdomain_results
              (run_id, root_domain, hostname, ips, canonical_name, wildcard,
               http_url, http_status, title, sources, cdn, wildcard_reason)
            SELECT run_id, root_domain, hostname, ips::jsonb, canonical_name, wildcard,
                   http_url, http_status, title, sources::jsonb, cdn::jsonb, wildcard_reason
              FROM UNNEST(
                    $1::uuid[], $2::text[], $3::text[], $4::text[], $5::text[],
                    $6::bool[], $7::text[], $8::int[], $9::text[], $10::text[], $11::text[], $12::text[]
              ) AS t(run_id, root_domain, hostname, ips, canonical_name, wildcard,
                     http_url, http_status, title, sources, cdn, wildcard_reason)
            ON CONFLICT(run_id, root_domain, hostname) DO UPDATE
               SET stream_seq=nextval('subdomain_results_stream_seq_seq'),
                   ips=EXCLUDED.ips,
                   canonical_name=CASE WHEN EXCLUDED.canonical_name <> ''
                                       THEN EXCLUDED.canonical_name ELSE subdomain_results.canonical_name END,
                   wildcard=EXCLUDED.wildcard,
                   cdn=COALESCE(EXCLUDED.cdn, subdomain_results.cdn),
                   wildcard_reason=EXCLUDED.wildcard_reason,
                   http_url=CASE WHEN EXCLUDED.http_url <> ''
                                 THEN EXCLUDED.http_url ELSE subdomain_results.http_url END,
                   http_status=COALESCE(EXCLUDED.http_status, subdomain_results.http_status),
                   title=CASE WHEN EXCLUDED.title <> ''
                              THEN EXCLUDED.title ELSE subdomain_results.title END,
                   sources=(SELECT jsonb_agg(DISTINCT source ORDER BY source)
                              FROM jsonb_array_elements_text(
                                subdomain_results.sources || EXCLUDED.sources
                              ) AS source)
            RETURNING (xmax = 0) AS inserted
            """,
            [run_id for _ in rows],
            [item["root_domain"] for item in rows],
            [item["hostname"] for item in rows],
            [json.dumps(item["ips"]) for item in rows],
            [item["canonical_name"] for item in rows],
            [bool(item["wildcard"]) for item in rows],
            [item["http_url"] for item in rows],
            [item["http_status"] for item in rows],
            [item["title"] for item in rows],
            [json.dumps(item["sources"]) for item in rows],
            [json.dumps(item.get("cdn")) for item in rows],
            [item.get("wildcard_reason") for item in rows],
        )
        return sum(1 for row in records if row.get("inserted"))

    async def add_subdomain_result(
        self, run_id: UUID, *, root_domain: str, hostname: str, ips: list[str],
        canonical_name: str, wildcard: bool, http_url: str, http_status: int | None,
        title: str, sources: list[str], cdn: dict | None = None, wildcard_reason: str | None = None,
    ) -> bool:
        row = await self.pool.fetchrow(
            """
            INSERT INTO subdomain_results
              (run_id, root_domain, hostname, ips, canonical_name, wildcard,
               http_url, http_status, title, sources, cdn, wildcard_reason)
            VALUES($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12)
            ON CONFLICT(run_id, root_domain, hostname) DO UPDATE
               SET stream_seq=nextval('subdomain_results_stream_seq_seq'),
                   ips=EXCLUDED.ips,
                   canonical_name=CASE WHEN EXCLUDED.canonical_name <> ''
                                       THEN EXCLUDED.canonical_name ELSE subdomain_results.canonical_name END,
                   wildcard=EXCLUDED.wildcard,
                   cdn=COALESCE(EXCLUDED.cdn, subdomain_results.cdn),
                   wildcard_reason=EXCLUDED.wildcard_reason,
                   http_url=CASE WHEN EXCLUDED.http_url <> ''
                                 THEN EXCLUDED.http_url ELSE subdomain_results.http_url END,
                   http_status=COALESCE(EXCLUDED.http_status, subdomain_results.http_status),
                   title=CASE WHEN EXCLUDED.title <> ''
                              THEN EXCLUDED.title ELSE subdomain_results.title END,
                   sources=(SELECT jsonb_agg(DISTINCT source ORDER BY source)
                              FROM jsonb_array_elements_text(
                                subdomain_results.sources || EXCLUDED.sources
                              ) AS source)
            RETURNING (xmax = 0) AS inserted
            """,
            run_id, root_domain, hostname, json.dumps(ips), canonical_name, wildcard,
            http_url, http_status, title, json.dumps(sources), json.dumps(cdn), wildcard_reason,
        )
        return bool(row and row.get("inserted"))

    async def subdomain_result_count(self, run_id: UUID) -> int:
        return int(
            await self.pool.fetchval(
                "SELECT count(*) FROM subdomain_results WHERE run_id=$1", run_id
            )
            or 0
        )

    async def subdomain_results_after(
        self,
        run_id: UUID,
        after_id: int,
        limit: int,
        keyword: str = "",
        view: str = "all",
        source: str = "",
        http_alive: str = "all",
    ) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """
            SELECT * FROM subdomain_results
             WHERE run_id=$1 AND id>$2
               AND ($4 = '' OR root_domain ILIKE '%' || $4 || '%'
                    OR hostname ILIKE '%' || $4 || '%'
                    OR canonical_name ILIKE '%' || $4 || '%'
                    OR title ILIKE '%' || $4 || '%'
                    OR ips::text ILIKE '%' || $4 || '%')
               AND ($5 = 'all'
                    OR ($5 = 'web' AND http_status IS NOT NULL)
                    OR ($5 = 'wildcard' AND wildcard))
             AND ($6 = '' OR sources ? $6)
               AND ($7 = 'all' OR ($7 = 'alive' AND http_status IS NOT NULL) OR ($7 = 'dead' AND http_status IS NULL))
             ORDER BY id LIMIT $3
            """,
            run_id, after_id, limit, keyword, view, source, http_alive,
        )

    async def subdomain_events_after(
        self, run_id: UUID, after_seq: int, limit: int
    ) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """
            SELECT * FROM subdomain_results
             WHERE run_id=$1 AND stream_seq>$2
             ORDER BY stream_seq LIMIT $3
            """,
            run_id, after_seq, limit,
        )

    async def subdomain_results(
        self,
        run_id: UUID,
        limit: int,
        offset: int = 0,
        after_id: int | None = None,
        keyword: str = "",
        view: str = "all",
        source: str = "",
        http_alive: str = "all",
    ) -> tuple[list[asyncpg.Record], int, dict[str, int]]:
        keyword = " ".join(str(keyword or "").split())
        view = str(view or "all").strip().lower()
        if view not in {"all", "web", "wildcard"}:
            view = "all"
        if after_id is not None:
            rows = await self.subdomain_results_after(
                run_id, after_id, limit, keyword, view, source, http_alive
            )
        else:
            rows = await self.pool.fetch(
                """
                SELECT * FROM subdomain_results
                 WHERE run_id=$1
                   AND ($4 = '' OR root_domain ILIKE '%' || $4 || '%'
                        OR hostname ILIKE '%' || $4 || '%'
                        OR canonical_name ILIKE '%' || $4 || '%'
                        OR title ILIKE '%' || $4 || '%'
                        OR ips::text ILIKE '%' || $4 || '%')
                   AND ($5 = 'all'
                        OR ($5 = 'web' AND http_status IS NOT NULL)
                        OR ($5 = 'wildcard' AND wildcard))
                 AND ($6 = '' OR sources ? $6)
                   AND ($7 = 'all' OR ($7 = 'alive' AND http_status IS NOT NULL) OR ($7 = 'dead' AND http_status IS NULL))
                 ORDER BY id DESC LIMIT $2 OFFSET $3
                """,
                run_id, limit, offset, keyword, view, source, http_alive,
            )
        count_row = await self.pool.fetchrow(
            """
            SELECT count(*) AS all_count,
                   count(*) FILTER (WHERE http_status IS NOT NULL) AS web_count,
                   count(*) FILTER (WHERE wildcard) AS wildcard_count,
                   count(*) FILTER (
                     WHERE ($2 = '' OR root_domain ILIKE '%' || $2 || '%'
                            OR hostname ILIKE '%' || $2 || '%'
                            OR canonical_name ILIKE '%' || $2 || '%'
                            OR title ILIKE '%' || $2 || '%'
                            OR ips::text ILIKE '%' || $2 || '%')
                       AND ($3 = 'all'
                            OR ($3 = 'web' AND http_status IS NOT NULL)
                            OR ($3 = 'wildcard' AND wildcard))
                   AND ($4 = '' OR sources ? $4)
                       AND ($5 = 'all' OR ($5 = 'alive' AND http_status IS NOT NULL) OR ($5 = 'dead' AND http_status IS NULL))
                   ) AS filtered_count
              FROM subdomain_results
             WHERE run_id=$1
            """,
            run_id, keyword, view, source, http_alive,
        )
        counts = {
            "all": int(count_row["all_count"] or 0) if count_row else 0,
            "web": int(count_row["web_count"] or 0) if count_row else 0,
            "wildcard": int(count_row["wildcard_count"] or 0) if count_row else 0,
        }
        total = int(count_row["filtered_count"] or 0) if count_row else 0
        return rows, total, counts

    async def delete_subdomain_run(self, run_id: UUID) -> int:
        result = await self.pool.execute("DELETE FROM subdomain_runs WHERE id=$1", run_id)
        return int(str(result).split()[-1])

    async def icp_domain_runs(self, limit: int = 100) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """
            SELECT cr.id, cr.keyword, cr.created_at,
                   array_agg(DISTINCT lower(trim(r.payload->>'domain')))
                     FILTER (WHERE trim(COALESCE(r.payload->>'domain','')) <> '') AS domains
              FROM collection_runs cr
              JOIN results r ON r.run_id=cr.id AND r.category='icp'
             GROUP BY cr.id, cr.keyword, cr.created_at
             ORDER BY cr.created_at DESC
             LIMIT $1
            """,
            limit,
        )

    async def icp_domains_for_runs(self, run_ids: list[UUID]) -> list[str]:
        if not run_ids:
            return []
        rows = await self.pool.fetch(
            """
            SELECT DISTINCT lower(trim(payload->>'domain')) AS domain
              FROM results
             WHERE run_id = ANY($1::uuid[]) AND category='icp'
               AND trim(COALESCE(payload->>'domain','')) <> ''
             ORDER BY domain
            """,
            run_ids,
        )
        return [str(row["domain"]) for row in rows]

    async def get_runtime_config(self) -> dict[str, Any]:
        sessions = await self.pool.fetch("SELECT provider, cookie, expires_at, updated_at FROM provider_sessions")
        proxies = await self.get_proxy_runtime_config()
        from app.subdomain_sources import SubdomainSourceService
        subdomain_api = await SubdomainSourceService(self).legacy_settings()
        return {
            "sessions": {row["provider"]: dict(row) for row in sessions},
            **proxies,
            "subdomain_api": dict(subdomain_api) if subdomain_api else {},
        }

    async def get_proxy_runtime_config(self) -> dict[str, Any]:
        # Subtracting an infinite timestamp raises DatetimeFieldOverflowError and
        # used to take this whole endpoint down with a 500. Only a finite future
        # cooldown has a remaining time: a missing budget row and the "never
        # cooled down" sentinel are 0, an infinite cooldown is capped at an hour.
        manual_proxies = await self.pool.fetch(
            """SELECT n.*,
                      CASE
                        WHEN b.cooldown_until IS NULL THEN 0
                        WHEN b.cooldown_until >= 'infinity'::timestamptz THEN 3600
                        WHEN b.cooldown_until <= clock_timestamp() THEN 0
                        ELSE EXTRACT(EPOCH FROM b.cooldown_until - clock_timestamp())
                      END AS cooldown_seconds
                 FROM manual_proxy_nodes n
                 LEFT JOIN icp_egress_budgets b ON b.budget_key = 'proxy:' || n.id::text
                ORDER BY n.latency_ms NULLS LAST, n.created_at, n.id"""
        )
        managed_proxies = await self.pool.fetch(
            """SELECT n.*, CASE
                      WHEN b.cooldown_until IS NULL OR b.cooldown_until<=clock_timestamp() THEN 0
                      WHEN NOT isfinite(b.cooldown_until) THEN 3600
                      ELSE EXTRACT(EPOCH FROM b.cooldown_until-clock_timestamp()) END AS cooldown_seconds
                 FROM proxy_pool_nodes n LEFT JOIN icp_egress_budgets b ON b.budget_key='proxy:'||n.id::text
                WHERE n.status IN ('active', 'degraded')
                ORDER BY (n.status='active') DESC, n.latency_ms NULLS LAST, n.last_ok_at DESC NULLS LAST, n.created_at, n.id"""
        )
        return {
            "manual_proxies": [dict(row) for row in manual_proxies],
            "proxy_pool_nodes": [dict(row) for row in managed_proxies],
            "proxy_pool": "manual",
        }

    async def list_manual_proxies(self) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            "SELECT * FROM manual_proxy_nodes ORDER BY created_at, id"
        )

    async def get_manual_proxy(self, proxy_id: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            "SELECT * FROM manual_proxy_nodes WHERE id=$1",
            proxy_id,
        )

    async def import_manual_proxies(self, values: list[dict[str, Any]], enabled: bool) -> int:
        if not values:
            return 0
        inserted = await self.pool.fetch(
            """INSERT INTO manual_proxy_nodes
                 (scheme,host,port,username,password,enabled,status,updated_at)
               SELECT scheme,host,port,username,password,$2,'configured',clock_timestamp()
                 FROM jsonb_to_recordset($1::jsonb) AS p(
                   scheme TEXT,host TEXT,port INTEGER,username TEXT,password TEXT)
               ON CONFLICT (scheme,host,port,username) DO NOTHING RETURNING id""",
            json.dumps(values), enabled,
        )
        return len(inserted)

    async def delete_manual_proxies(self, proxy_ids: list[UUID]) -> int:
        result = await self.pool.execute(
            "DELETE FROM manual_proxy_nodes WHERE id=ANY($1::uuid[])", proxy_ids,
        )
        return int(result.split()[-1])

    async def cleanup_manual_proxies(self, *, scope: str = "dead") -> int:
        statuses = ["dead", "error"] if scope == "unhealthy" else ["dead"]
        result = await self.pool.execute(
            "DELETE FROM manual_proxy_nodes WHERE status=ANY($1::text[])",
            statuses,
        )
        return int(str(result).split()[-1])

    async def create_manual_proxy(
        self,
        *,
        scheme: str,
        host: str,
        port: int,
        username: str,
        password: str,
        enabled: bool,
    ) -> asyncpg.Record:
        return await self.pool.fetchrow(
            """
            INSERT INTO manual_proxy_nodes
              (scheme, host, port, username, password, enabled, status, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, 'configured', now())
            RETURNING *
            """,
            scheme, host, port, username, password, enabled,
        )

    async def update_manual_proxy(
        self,
        proxy_id: UUID,
        *,
        scheme: str,
        host: str,
        port: int,
        username: str,
        password: str | None,
        enabled: bool,
    ) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """
            UPDATE manual_proxy_nodes
               SET scheme=$2,
                   host=$3,
                   port=$4,
                   username=$5,
                   password=COALESCE($6, password),
                   egress_ip=CASE WHEN scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                      AND ($6 IS NULL OR password=$6) THEN egress_ip ELSE NULL END,
                   egress_checked_at=CASE WHEN scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                      AND ($6 IS NULL OR password=$6) THEN egress_checked_at ELSE NULL END,
                   enabled=$7,
                   tyc_ok=CASE WHEN scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                      AND ($6 IS NULL OR password=$6) THEN tyc_ok ELSE FALSE END,
                   status=CASE WHEN NOT $7 THEN status
                               WHEN NOT (scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                         AND ($6 IS NULL OR password=$6)) THEN 'configured'
                               WHEN status='dead' THEN 'configured'
                               ELSE status END,
                   failure_count=CASE WHEN $7 AND (status='dead'
                                       OR NOT (scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                               AND ($6 IS NULL OR password=$6)))
                                      THEN 0 ELSE failure_count END,
                   latency_ms=CASE WHEN NOT (scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                             AND ($6 IS NULL OR password=$6))
                                   THEN NULL ELSE latency_ms END,
                   last_error=CASE WHEN NOT (scheme=$2 AND host=$3 AND port=$4 AND username=$5
                                             AND ($6 IS NULL OR password=$6))
                                   THEN '' ELSE last_error END,
                   updated_at=now()
             WHERE id=$1
            RETURNING *
            """,
            proxy_id, scheme, host, port, username, password, enabled,
        )

    async def delete_manual_proxy(self, proxy_id: UUID) -> int:
        result = await self.pool.execute("DELETE FROM manual_proxy_nodes WHERE id=$1", proxy_id)
        return int(str(result).split()[-1])

    async def set_manual_proxy_result(
        self,
        proxy_id: UUID,
        *,
        status: str,
        latency_ms: int | None = None,
        error: str = "",
        expected_updated_at: Any = None,
    ) -> asyncpg.Record | None:
        """Set an informational status (``testing``) only.

        Deliberately cannot touch ``enabled`` or ``failure_count``: those are
        the user's intent and the health counter, and this method is called
        before a probe whose outcome is not known yet.
        """
        return await self.pool.fetchrow(
            """
            UPDATE manual_proxy_nodes
               SET status=$2,
                   latency_ms=$3,
                   last_error=$4,
                   updated_at=now()
             WHERE id=$1 AND ($5::timestamptz IS NULL OR updated_at=$5)
            RETURNING *
            """,
            proxy_id, status, latency_ms, error, expected_updated_at,
        )

    async def record_manual_proxy_probe(
        self,
        proxy_id: UUID,
        *,
        success: bool,
        latency_ms: int | None = None,
        error: str = "",
        disable_after_failures: int = 5,
        expected_updated_at: Any = None,
    ) -> asyncpg.Record | None:
        """Apply one probe outcome to health; ``enabled`` is never modified.

        Success resets the counter to ``ok``. A failure increments it and
        keeps the entry routable (``error``) until ``disable_after_failures``
        consecutive failures quarantine it as ``dead``.
        """
        return await self.pool.fetchrow(
            """
            UPDATE manual_proxy_nodes
               SET failure_count=CASE WHEN $2::boolean THEN 0 ELSE failure_count + 1 END,
                   status=CASE WHEN $2::boolean THEN 'ok'
                               WHEN failure_count + 1 >= $5::integer THEN 'dead'
                               ELSE 'error' END,
                   latency_ms=CASE WHEN $2::boolean THEN $3::integer ELSE NULL END,
                   last_error=$4,
                   last_tested_at=now(),
                   last_ok_at=CASE WHEN $2::boolean THEN now() ELSE last_ok_at END,
                   updated_at=now()
             WHERE id=$1 AND ($6::timestamptz IS NULL OR updated_at=$6)
            RETURNING *
            """,
            proxy_id, success, latency_ms, error, max(1, int(disable_after_failures)),
            expected_updated_at,
        )

    async def update_subdomain_api_settings(
        self,
        *,
        fofa_email: str,
        fofa_key: str | None,
        hunter_key: str | None,
    ) -> asyncpg.Record:
        from app.subdomain_sources import SubdomainSourceService
        return await SubdomainSourceService(self).legacy_update(
            fofa_email=fofa_email, fofa_key=fofa_key, hunter_key=hunter_key)

    async def get_hunter_api_key(self) -> str:
        from app.subdomain_sources import SubdomainSourceService
        _, _, values = await SubdomainSourceService(self).load("hunter")
        return values.get("api_key", "")

    async def get_subdomain_source_settings(self, source_id: str):
        return await self.pool.fetchrow(
            "SELECT * FROM subdomain_source_settings WHERE source_id=$1", source_id)

    async def set_manual_proxy_region(self, proxy_id, region_hint):
        if region_hint not in {"cn", "overseas", "unknown"}:
            raise ValueError("代理区域标记无效")
        await self.pool.execute(
            "UPDATE manual_proxy_nodes SET region_hint=$2,updated_at=now() WHERE id=$1", proxy_id, region_hint)

    async def set_manual_proxy_tyc_result(self, proxy_id, success: bool | None, revision, *, error: str = "") -> None:
        # NULL is inconclusive and never grants access. Record every attempt so
        # an unknown result has a bounded per-entry recheck interval, too.
        await self.pool.execute(
            """UPDATE manual_proxy_nodes
               SET tyc_ok=COALESCE($2::boolean,false),
                   tyc_checked_at=clock_timestamp(),
                   last_error=CASE WHEN $4<>'' OR last_error LIKE '天眼查能力%' THEN $4 ELSE last_error END
               WHERE id=$1 AND updated_at=$3""", proxy_id, success, revision, error)

    async def set_proxy_pool_tyc_failure(self, proxy_id, *, error: str) -> bool:
        # An aborted recheck must not leave an old TYC success routable.
        # RETURNING makes an unpersisted node an explicit miss; the same
        # failure is then persisted with the candidate row by
        # save_verified_proxy_candidates instead of being silently dropped.
        return bool(await self.pool.fetchval(
            """UPDATE proxy_pool_nodes
               SET capabilities=capabilities || '{"tyc_ok":false}'::jsonb,
                   last_error=$2, tyc_error=$2, tyc_checked_at=clock_timestamp()
               WHERE id=$1 RETURNING TRUE""", proxy_id, error))

    async def set_proxy_pool_tyc_success(self, proxy_id) -> bool:
        # Keep unrelated probe errors; only a prior TYC diagnostic is cleared.
        # Restore degraded->active only when global_ok=true and no error remains.
        return bool(await self.pool.fetchval(
            """UPDATE proxy_pool_nodes
               SET capabilities=capabilities || '{"tyc_ok":true}'::jsonb,
                   tyc_checked_at=clock_timestamp(), tyc_error='',
                   status=CASE
                     WHEN status='degraded'
                      AND COALESCE((capabilities->>'global_ok')::boolean,false)
                      AND (
                        CASE
                          WHEN last_error LIKE '天眼查能力%' THEN ''
                          WHEN position('；天眼查能力' in last_error) > 0 THEN split_part(last_error, '；天眼查能力', 1)
                          ELSE last_error
                        END
                      )='' THEN 'active'
                     ELSE status END,
                   last_error=CASE
                     WHEN last_error LIKE '天眼查能力%' THEN ''
                     WHEN position('；天眼查能力' in last_error) > 0 THEN split_part(last_error, '；天眼查能力', 1)
                     ELSE last_error END
               WHERE id=$1 RETURNING TRUE""", proxy_id))

    async def migrate_legacy_subdomain_credentials(self, source_id: str):
        from app.subdomain_engine.catalog import get_spec
        from app.subdomain_sources import default_settings, encrypt_credentials
        if source_id not in {"hunter", "fofa"}:
            return None
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Lock the legacy singleton before checking the destination,
                # so API and worker cannot migrate/write competing truths.
                legacy = await conn.fetchrow("SELECT * FROM subdomain_api_settings WHERE id=1 FOR UPDATE")
                saved = await conn.fetchrow("SELECT * FROM subdomain_source_settings WHERE source_id=$1", source_id)
                if saved:
                    return saved
                legacy = dict(legacy or {})
                field = "hunter_key" if source_id == "hunter" else "fofa_key"
                key = str(legacy.get(field) or "").strip()
                public = {"email": legacy["fofa_email"]} if source_id == "fofa" and legacy.get("fofa_email") else {}
                # Empty destinations are recorded too. Explicit DELETE must
                # never resurrect a legacy credential on a later read.
                defaults = default_settings(get_spec(source_id))
                row = await conn.fetchrow(
                    """INSERT INTO subdomain_source_settings
                       (source_id, enabled, proxy_mode, public_values, credentials_ciphertext, credential_revision)
                       VALUES($1,$2,$3,$4::jsonb,$5,$6) RETURNING *""",
                    source_id, bool(key) or defaults["enabled"], defaults["proxy_mode"],
                    json.dumps(public), encrypt_credentials(source_id, {"api_key": key}) if key else None,
                    1 if key or public else 0,
                )
                if source_id == "hunter":
                    await conn.execute("UPDATE subdomain_api_settings SET hunter_key='', updated_at=now() WHERE id=1")
                else:
                    await conn.execute("UPDATE subdomain_api_settings SET fofa_key='', fofa_email='', updated_at=now() WHERE id=1")
                return row

    async def save_subdomain_source_settings(self, row: dict, expected_revision: int):
        if expected_revision == 0:
            return await self.pool.fetchrow(
                """INSERT INTO subdomain_source_settings
                   (source_id,enabled,proxy_mode,public_values,credentials_ciphertext,credential_revision,last_test)
                   VALUES($1,$2,$3,$4::jsonb,$5,$6,$7::jsonb)
                   ON CONFLICT(source_id) DO NOTHING RETURNING *""",
                row["source_id"], row["enabled"], row["proxy_mode"], json.dumps(row["public_values"]),
                row["credentials_ciphertext"], row["credential_revision"], json.dumps(row.get("last_test")))
        return await self.pool.fetchrow(
            """UPDATE subdomain_source_settings SET enabled=$2,proxy_mode=$3,public_values=$4::jsonb,
               credentials_ciphertext=$5,credential_revision=$6,last_test=$7::jsonb,
               revision=revision+1,updated_at=now() WHERE source_id=$1 AND revision=$8 RETURNING *""",
            row["source_id"], row["enabled"], row["proxy_mode"], json.dumps(row["public_values"]),
            row["credentials_ciphertext"], row["credential_revision"], json.dumps(row.get("last_test")), expected_revision)

    async def save_subdomain_source_test(self, source_id, revision, result) -> bool:
        if revision == 0:
            from app.subdomain_engine.catalog import get_spec
            from app.subdomain_sources import default_settings
            row = default_settings(get_spec(source_id))
            row["last_test"] = {**result, "persisted": True}
            return bool(await self.save_subdomain_source_settings(row, 0))
        return bool(await self.pool.fetchval(
            """UPDATE subdomain_source_settings SET last_test=$3::jsonb
               WHERE source_id=$1 AND revision=$2 RETURNING true""",
            source_id, revision, json.dumps({**result, "persisted": True})))

    async def acquire_subdomain_source_slot(self, source_id: str, interval: float):
        import asyncio
        # Lock only the short reservation transaction, never sleep/network I/O.
        # Tests and all pages share this source-wide state across processes.
        while True:
            async with self.pool.acquire() as conn:
                async with conn.transaction():
                    await conn.execute(
                        "INSERT INTO subdomain_source_state(source_id) VALUES($1) ON CONFLICT DO NOTHING", source_id)
                    delay = await conn.fetchval(
                        """SELECT EXTRACT(EPOCH FROM GREATEST(next_allowed_at,cooldown_until)-clock_timestamp())
                           FROM subdomain_source_state WHERE source_id=$1 FOR UPDATE""", source_id)
                    if float(delay or 0) <= 0:
                        await conn.execute(
                            """UPDATE subdomain_source_state SET next_allowed_at=clock_timestamp()+$2*interval '1 second',
                               updated_at=now() WHERE source_id=$1""", source_id, interval)
                        return
            await asyncio.sleep(float(delay))

    async def cool_subdomain_source(self, source_id, seconds):
        await self.pool.execute(
            """INSERT INTO subdomain_source_state(source_id,cooldown_until)
               VALUES($1,clock_timestamp()+$2*interval '1 second') ON CONFLICT(source_id) DO UPDATE
               SET cooldown_until=GREATEST(subdomain_source_state.cooldown_until,EXCLUDED.cooldown_until),updated_at=now()""",
            source_id, seconds)

    async def record_subdomain_source(self, run_id, root, source_id, stats, *, lease_id):
        row = await self.pool.fetchval(
            """WITH owner AS (SELECT id FROM subdomain_runs WHERE id=$1 AND lease_id=$2 AND status='running' FOR SHARE)
               INSERT INTO subdomain_run_sources(run_id,root_domain,source_id,status,candidate_count,pages,
                   requests,cache_hit,elapsed_ms,coverage_note,error,reported_total,cursor_remaining,revision,credential_revision)
               SELECT id,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15,$16 FROM owner
               ON CONFLICT(run_id,root_domain,source_id) DO UPDATE SET status=EXCLUDED.status,
                   candidate_count=EXCLUDED.candidate_count,pages=EXCLUDED.pages,requests=EXCLUDED.requests,
                   cache_hit=EXCLUDED.cache_hit,elapsed_ms=EXCLUDED.elapsed_ms,coverage_note=EXCLUDED.coverage_note,
                   error=EXCLUDED.error,reported_total=EXCLUDED.reported_total,cursor_remaining=EXCLUDED.cursor_remaining,
                   updated_at=now() RETURNING true""",
            run_id, lease_id, root, source_id, stats["status"], stats.get("candidate_count", 0),
            stats.get("pages", 0), stats.get("requests", 0), stats.get("cache_hit", False),
            stats.get("elapsed_ms", 0), stats.get("coverage_note"), json.dumps(stats.get("error")),
            stats.get("reported_total"), stats.get("cursor_remaining", False),
            stats.get("revision", 0), stats.get("credential_revision", 0))
        if not row:
            raise LeaseLost("subdomain source write lost lease")

    async def subdomain_run_sources(self, run_id):
        return await self.pool.fetch(
            "SELECT * FROM subdomain_run_sources WHERE run_id=$1 ORDER BY root_domain,source_id", run_id)

    async def subdomain_run_sources_page(
        self,
        run_id: UUID,
        *,
        limit: int = 200,
        offset: int = 0,
        status: str | None = None,
        source_id: str | None = None,
        q: str | None = None,
    ) -> tuple[list[asyncpg.Record], int, dict[str, int]]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        statuses: list[str] | None = None
        if status:
            normalized_status = status.strip().lower()
            if normalized_status in {"complete", "succeeded"}:
                statuses = ["complete", "succeeded"]
            elif normalized_status in {"pending", "queued"}:
                statuses = ["pending", "queued"]
            else:
                statuses = [normalized_status]
        source_filter = source_id.strip() if source_id and source_id.strip() else None
        q_clean = q.strip() if q and q.strip() else None
        if q_clean:
            escaped = q_clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like_pattern: str | None = f"%{escaped}%"
        else:
            like_pattern = None

        rows = await self.pool.fetch(
            r"""
            SELECT *
              FROM subdomain_run_sources
             WHERE run_id=$1
               AND ($2::text[] IS NULL OR status = ANY($2::text[]))
               AND ($3::text IS NULL OR source_id=$3)
               AND ($4::text IS NULL OR root_domain ILIKE $4 ESCAPE '\' OR source_id ILIKE $4 ESCAPE '\')
             ORDER BY root_domain, source_id
             LIMIT $5 OFFSET $6
            """,
            run_id, statuses, source_filter, like_pattern, limit, offset,
        )
        agg = await self.pool.fetchrow(
            r"""
            SELECT count(*) AS total_rows,
                   count(*) FILTER (WHERE status IN ('complete', 'succeeded')) AS succeeded,
                   count(*) FILTER (WHERE status = 'partial') AS partial,
                   count(*) FILTER (WHERE status = 'failed') AS failed,
                   count(*) FILTER (WHERE status = 'running') AS running,
                   count(*) FILTER (WHERE status = 'skipped') AS skipped,
                   count(*) FILTER (WHERE status IN ('pending', 'queued')) AS queued,
                   count(*) FILTER (WHERE status = 'cancelled') AS cancelled,
                   count(*) FILTER (
                     WHERE ($2::text[] IS NULL OR status = ANY($2::text[]))
                       AND ($3::text IS NULL OR source_id=$3)
                       AND ($4::text IS NULL OR root_domain ILIKE $4 ESCAPE '\' OR source_id ILIKE $4 ESCAPE '\')
                   ) AS filtered_total
              FROM subdomain_run_sources
             WHERE run_id=$1
            """,
            run_id, statuses, source_filter, like_pattern,
        )
        summary = {
            "total_rows": int(agg["total_rows"] or 0) if agg else 0,
            "succeeded": int(agg["succeeded"] or 0) if agg else 0,
            "partial": int(agg["partial"] or 0) if agg else 0,
            "failed": int(agg["failed"] or 0) if agg else 0,
            "running": int(agg["running"] or 0) if agg else 0,
            "skipped": int(agg["skipped"] or 0) if agg else 0,
            "queued": int(agg["queued"] or 0) if agg else 0,
            "cancelled": int(agg["cancelled"] or 0) if agg else 0,
        }
        filtered_total = int(agg["filtered_total"] or 0) if agg else 0
        return rows, filtered_total, summary

    async def set_subdomain_source_selection(self, run_id, selected, skipped, *, lease_id=None):
        return await self.pool.fetchval(
            """UPDATE subdomain_runs SET selected_sources=$2::jsonb,skipped_sources=$3::jsonb
               WHERE id=$1 AND ($4::uuid IS NULL OR lease_id=$4) RETURNING true""",
            run_id, json.dumps(selected), json.dumps(skipped), lease_id)

    async def subdomain_run_incomplete(self, run_id) -> bool:
        return bool(await self.pool.fetchval(
            "SELECT EXISTS(SELECT 1 FROM subdomain_run_sources WHERE run_id=$1 AND status IN ('partial','failed','cancelled'))", run_id))

    async def subdomain_http_page(self, run_id, root, after_id, limit=128):
        # Results double as a durable HTTP backlog. A full HTTP queue never
        # blocks a DNS worker or needs an unbounded in-memory pending list.
        return await self.pool.fetch(
            """SELECT * FROM subdomain_results WHERE run_id=$1 AND root_domain=$2 AND id>$3
               ORDER BY id LIMIT $4""", run_id, root, after_id, limit)

    # --- Hunter-managed proxy pool -------------------------------------

    async def get_proxy_pool_settings(self) -> dict[str, Any]:
        row = await self.pool.fetchrow("SELECT * FROM proxy_pool_settings WHERE id=1")
        data = dict(row) if row is not None else {}
        data["hunter_key"] = await self.get_hunter_api_key()
        return data

    async def update_proxy_pool_settings(
        self,
        *,
        hunter_key: str | None = None,
        fetch_interval_seconds: int | None = None,
        probe_interval_seconds: int | None = None,
        probe_concurrency: int | None = None,
        failure_threshold: int | None = None,
        cleanup_days: int | None = None,
        hunter_source_daily_max_points: int | None = None,
        hunter_egress_mode: str | None = None,
        allow_direct_bootstrap: bool | None = None,
    ) -> dict[str, Any]:
        await self.pool.execute(
            """
            UPDATE proxy_pool_settings
               SET fetch_interval_seconds=COALESCE($1, fetch_interval_seconds),
                   probe_interval_seconds=COALESCE($2, probe_interval_seconds),
                   probe_concurrency=COALESCE($3, probe_concurrency),
                   failure_threshold=COALESCE($4, failure_threshold),
                   cleanup_days=COALESCE($5, cleanup_days),
                   hunter_source_daily_max_points=COALESCE($6, hunter_source_daily_max_points),
                   hunter_egress_mode=COALESCE($7, hunter_egress_mode),
                   allow_direct_bootstrap=COALESCE($8, allow_direct_bootstrap),
                   updated_at=now()
             WHERE id=1
            """,
            fetch_interval_seconds, probe_interval_seconds, probe_concurrency,
            failure_threshold, cleanup_days, hunter_source_daily_max_points,
            hunter_egress_mode, allow_direct_bootstrap,
        )
        if hunter_key is not None:
            from app.subdomain_sources import SubdomainSourceService
            service = SubdomainSourceService(self)
            if hunter_key == "":
                await service.clear("hunter")
            else:
                await service.patch("hunter", {"enabled": True, "credentials": {"api_key": hunter_key}})
        if fetch_interval_seconds is not None:
            await self.pool.execute("UPDATE proxy_sources SET refresh_seconds=$1 WHERE id='hunter'", fetch_interval_seconds)
        return await self.get_proxy_pool_settings()

    async def mark_proxy_pool_fetch(self, error: str = "") -> None:
        await self.pool.execute(
            """UPDATE proxy_pool_settings
                  SET last_fetch_at=now(), last_error=$1, updated_at=now()
                WHERE id=1""",
            error,
        )

    async def mark_proxy_pool_probe(self, error: str = "") -> None:
        await self.pool.execute(
            """UPDATE proxy_pool_settings
                  SET last_probe_at=now(), last_error=$1, updated_at=now()
                WHERE id=1""",
            error,
        )

    async def set_proxy_pool_error(self, error: str) -> None:
        await self.pool.execute(
            "UPDATE proxy_pool_settings SET last_error=$1, updated_at=now() WHERE id=1",
            error,
        )

    async def list_proxy_pool_nodes(
        self,
        *,
        status: str | None = None,
        source: str | None = None,
        limit: int = 500,
        offset: int = 0,
        protocol: str | None = None,
        region: str | None = None,
        capability: str | None = None,
        keyword: str | None = None,
    ) -> tuple[list[asyncpg.Record], int, dict[str, int]]:
        where = PROXY_POOL_FILTER_SQL
        args = (status, source, protocol, region, capability, keyword)
        rows = await self.pool.fetch(
            """SELECT n.*, ARRAY(SELECT DISTINCT s.source_id FROM proxy_node_sources s
                      WHERE s.node_id=n.id ORDER BY s.source_id) AS sources
                 FROM proxy_pool_nodes n """
            + where
            + """ ORDER BY CASE n.status
                             WHEN 'active' THEN 0
                             WHEN 'degraded' THEN 1
                             WHEN 'probing' THEN 2
                             WHEN 'error' THEN 3
                             ELSE 4
                           END,
                           (COALESCE((n.capabilities->>'global_ok')::boolean, false)
                            OR COALESCE((n.capabilities->>'icp_ok')::boolean, false)
                            OR COALESCE((n.capabilities->>'tyc_ok')::boolean, false)) DESC,
                           n.fail_count ASC,
                           n.latency_ms NULLS LAST,
                           n.created_at DESC,
                           n.id
                 LIMIT $7 OFFSET $8""",
            *args, limit, offset,
        )
        total = await self.pool.fetchval(
            "SELECT count(*) FROM proxy_pool_nodes n " + where, *args,
        )
        summary_row = await self.pool.fetchrow(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE status='active') AS active,
                      count(*) FILTER (WHERE status='degraded') AS degraded,
                      count(*) FILTER (WHERE status='probing') AS probing,
                      count(*) FILTER (WHERE status='error') AS error,
                      count(*) FILTER (WHERE status='dead') AS dead,
                      count(*) FILTER (
                        WHERE status IN ('dead', 'error')
                           OR (last_probe_at IS NOT NULL
                               AND NOT COALESCE((capabilities->>'global_ok')::boolean, false)
                               AND NOT COALESCE((capabilities->>'icp_ok')::boolean, false)
                               AND NOT COALESCE((capabilities->>'tyc_ok')::boolean, false))
                      ) AS cleanable
                 FROM proxy_pool_nodes"""
        )
        counts = {
            name: int(summary_row[name] or 0) if summary_row is not None else 0
            for name in ("active", "degraded", "probing", "error", "dead", "total", "cleanable")
        }
        return rows, int(total or 0), counts

    async def filtered_proxy_pool_counts(self, **filters: Any) -> dict[str, int]:
        args = tuple(filters.get(key) for key in ("status", "source", "protocol", "region", "capability", "keyword"))
        grouped = await self.pool.fetch("SELECT n.status,count(*) AS count FROM proxy_pool_nodes n "
                                        + PROXY_POOL_FILTER_SQL + " GROUP BY n.status", *args)
        counts = {name: 0 for name in ("active", "degraded", "probing", "error", "dead")}
        counts.update({row["status"]: int(row["count"]) for row in grouped})
        return counts

    async def get_proxy_pool_node(self, node_id: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            "SELECT * FROM proxy_pool_nodes WHERE id=$1", node_id
        )

    async def proxy_pool_nodes_by_ids(self, node_ids: list[UUID]) -> list[asyncpg.Record]:
        if not node_ids:
            return []
        return await self.pool.fetch(
            "SELECT * FROM proxy_pool_nodes WHERE id=ANY($1::uuid[]) ORDER BY created_at, id",
            node_ids,
        )

    async def proxy_inventory_nodes(self, endpoints: list[str]) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            "SELECT * FROM proxy_pool_nodes WHERE endpoint_key=ANY($1::text[]) ORDER BY created_at,id", endpoints)

    async def link_proxy_inventory_sources(self, nodes: list[dict]) -> None:
        await self.pool.execute(
            """INSERT INTO proxy_node_sources(node_id,source_id)
               SELECT DISTINCT n.id,tag FROM jsonb_to_recordset($1::jsonb) p(endpoint_key text,sources jsonb)
               JOIN proxy_pool_nodes n USING(endpoint_key)
               CROSS JOIN LATERAL jsonb_array_elements_text(p.sources) tag
               ON CONFLICT(node_id,source_id,query_id) DO UPDATE SET last_seen=now()""", json.dumps(nodes))

    async def record_proxy_inventory_run(self, summary: dict) -> asyncpg.Record:
        # Reuse terminal source-run history. Never enqueue a source-discovery
        # run or store credential-bearing inventory / authorization references.
        return await self.pool.fetchrow(
            """INSERT INTO proxy_source_runs(source_ids,status,phase,stats,finished_at)
               VALUES(ARRAY['authorized_inventory'],$1,$2,$3::jsonb,now()) RETURNING id""",
            summary["status"], "inventory_" + summary["mode"], json.dumps(summary))

    async def due_proxy_pool_nodes(self, interval_seconds: int, limit: int = 500) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """SELECT * FROM proxy_pool_nodes
                WHERE source IN ('hunter','manual') AND scheme<>'socks4'
                  AND (capabilities->>'icp_ok')='true' AND approved
                  -- Generic two-stage probing owns rows it already scheduled;
                  -- legacy ICP probing remains only for rows it never touched.
                  AND next_probe_at IS NULL
                  AND ((status='probing' AND (last_probe_at IS NULL
                       OR last_probe_at < now() - $1 * interval '1 second'))
                   OR (status IN ('active', 'degraded') AND (last_probe_at IS NULL
                       OR last_probe_at < now() - $1 * interval '1 second')))
                ORDER BY last_probe_at NULLS FIRST, created_at
                LIMIT $2""",
            interval_seconds, limit,
        )

    async def upsert_hunter_proxy_nodes(
        self, values: list[dict[str, str]], hunter_query: str
    ) -> list[asyncpg.Record]:
        return await self.upsert_source_proxy_nodes(values, "hunter", hunter_query)

    async def insert_manual_proxy_pool_nodes(
        self, values: list[dict[str, str]]
    ) -> list[asyncpg.Record]:
        if not values:
            return []
        return await self.pool.fetch(
            """INSERT INTO proxy_pool_nodes
                 (url, scheme, endpoint_key, source, hunter_query, status, last_error, approved, capabilities)
               SELECT p.url, p.scheme, regexp_replace(p.url,'^socks5h:','socks5:'),
                      'manual', '', 'probing', '', FALSE,
                      jsonb_build_object('global_ok',false,'icp_ok',false,'tyc_ok',false)
                 FROM jsonb_to_recordset($1::jsonb) AS p(url TEXT, scheme TEXT)
               ON CONFLICT (url) DO NOTHING
               RETURNING *""",
            json.dumps(values),
        )

    async def set_proxy_pool_probe_result(
        self,
        node_id: UUID,
        *,
        success: bool,
        latency_ms: int | None,
        error: str,
        failure_threshold: int,
    ) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """WITH updated AS (UPDATE proxy_pool_nodes
                  SET status=CASE
                        WHEN $2 THEN 'active'
                        WHEN fail_count + 1 >= $5 THEN 'dead'
                        ELSE status END,
                      latency_ms=CASE WHEN $2 THEN $3 ELSE latency_ms END,
                      success_count=success_count + CASE WHEN $2 THEN 1 ELSE 0 END,
                      fail_count=CASE WHEN $2 THEN 0 ELSE fail_count + 1 END,
                      hard_fail_count=CASE WHEN $2 THEN 0 ELSE hard_fail_count + 1 END,
                      last_probe_at=now(),
                      last_ok_at=CASE WHEN $2 THEN now() ELSE last_ok_at END,
                      last_error=$4,
                      disabled_at=CASE
                        WHEN $2 THEN NULL
                        WHEN fail_count + 1 >= $5 THEN COALESCE(disabled_at, now())
                        ELSE disabled_at END
                WHERE id=$1
               RETURNING *), tombstone AS (
                 INSERT INTO proxy_dead_tombstones(endpoint_key,cooldown_until)
                 SELECT endpoint_key,now()+interval '15 minutes' FROM updated WHERE status='dead' AND NOT $2
                 ON CONFLICT(endpoint_key) DO UPDATE SET failures=proxy_dead_tombstones.failures+1,
                   last_failed_at=now(),cooldown_until=now()+CASE proxy_dead_tombstones.failures
                     WHEN 1 THEN interval '1 hour' WHEN 2 THEN interval '6 hours' ELSE interval '6 hours' END
               ), cleared AS (
                 DELETE FROM proxy_dead_tombstones t USING updated u
                  WHERE $2 AND t.endpoint_key=u.endpoint_key
               ) SELECT * FROM updated""",
            node_id, success, latency_ms, error, failure_threshold,
        )

    async def mark_proxy_pool_probe_skipped(self, node_id: UUID, error: str) -> None:
        await self.pool.execute(
            "UPDATE proxy_pool_nodes SET last_error=$2 WHERE id=$1",
            node_id, error,
        )

    async def record_proxy_pool_icp_failure(
        self,
        node_id: UUID,
        *,
        error: str,
        hard_disconnect: bool = True,
        failure_threshold: int | None = None,
    ) -> asyncpg.Record | None:
        """Persist a live ICP proxy hard-failure under the 5-state health machine.

        Increments ``fail_count`` (and ``hard_fail_count`` when
        ``hard_disconnect`` is true), clears stale ``latency_ms``, updates
        ``last_error``, and transitions to ``dead`` (with ``disabled_at`` and
        a ``proxy_dead_tombstones`` record) when ``hard_disconnect`` holds or
        ``fail_count + 1 >= failure_threshold``; otherwise transitions to
        ``error`` so the node detaches from ``active``/``degraded``.
        """
        threshold_arg = (
            max(1, int(failure_threshold))
            if failure_threshold is not None
            else None
        )
        return await self.pool.fetchrow(
            """WITH cfg AS (
                 SELECT GREATEST(
                          1,
                          COALESCE(
                            $4::int,
                            (SELECT failure_threshold FROM proxy_pool_settings WHERE id=1),
                            3
                          )
                        ) AS threshold
               ), updated AS (
                 UPDATE proxy_pool_nodes n
                    SET fail_count = n.fail_count + 1,
                        hard_fail_count = CASE
                          WHEN $3 THEN n.hard_fail_count + 1
                          ELSE n.hard_fail_count
                        END,
                        latency_ms = NULL,
                        last_error = $2,
                        status = CASE
                          WHEN $3 OR (n.fail_count + 1 >= (SELECT threshold FROM cfg)) THEN 'dead'
                          ELSE 'error'
                        END,
                        disabled_at = CASE
                          WHEN $3 OR (n.fail_count + 1 >= (SELECT threshold FROM cfg))
                            THEN COALESCE(n.disabled_at, now())
                          ELSE NULL
                        END
                  WHERE n.id = $1
                 RETURNING n.*
               ), tombstone AS (
                 INSERT INTO proxy_dead_tombstones(endpoint_key, cooldown_until)
                 SELECT endpoint_key, now() + interval '15 minutes'
                   FROM updated
                  WHERE status = 'dead'
                 ON CONFLICT(endpoint_key) DO UPDATE
                    SET failures = proxy_dead_tombstones.failures + 1,
                        last_failed_at = now(),
                        cooldown_until = now() + CASE proxy_dead_tombstones.failures
                          WHEN 1 THEN interval '1 hour'
                          WHEN 2 THEN interval '6 hours'
                          ELSE interval '6 hours'
                        END
               )
               SELECT * FROM updated""",
            node_id,
            str(error or "")[:500],
            bool(hard_disconnect),
            threshold_arg,
        )

    async def delete_proxy_pool_nodes(self, node_ids: list[UUID]) -> int:
        if not node_ids:
            return 0
        result = await self.pool.execute(
            "DELETE FROM proxy_pool_nodes WHERE id=ANY($1::uuid[])", node_ids
        )
        return int(str(result).split()[-1])

    async def delete_dead_proxy_pool_nodes(self, days: int) -> int:
        result = await self.pool.execute(
            """DELETE FROM proxy_pool_nodes
                WHERE status='dead'
                  AND COALESCE(disabled_at, last_probe_at, created_at)
                      < now() - $1 * interval '1 day'""",
            max(0, int(days)),
        )
        return int(str(result).split()[-1])

    async def delete_unhealthy_proxy_pool_nodes(self, days: int = 0) -> int:
        result = await self.pool.execute(
            """DELETE FROM proxy_pool_nodes
                WHERE (
                  status IN ('dead', 'error')
                  OR (
                    last_probe_at IS NOT NULL
                    AND NOT COALESCE((capabilities->>'global_ok')::boolean, false)
                    AND NOT COALESCE((capabilities->>'icp_ok')::boolean, false)
                    AND NOT COALESCE((capabilities->>'tyc_ok')::boolean, false)
                  )
                )
                  AND COALESCE(disabled_at, last_probe_at, created_at)
                      <= now() - $1 * interval '1 day'""",
            max(0, int(days)),
        )
        return int(str(result).split()[-1])

    async def list_hunter_proxy_queries(self) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            "SELECT * FROM hunter_proxy_queries ORDER BY created_at, id"
        )

    async def create_hunter_proxy_query(
        self, *, syntax: str, label: str, page_size: int, pages: int, enabled: bool
    ) -> asyncpg.Record:
        return await self.pool.fetchrow(
            """INSERT INTO hunter_proxy_queries (syntax, label, page_size, pages, enabled)
               VALUES ($1, $2, $3, $4, $5)
               RETURNING *""",
            syntax, label, page_size, pages, enabled,
        )

    async def update_hunter_proxy_query(
        self,
        query_id: UUID,
        *,
        syntax: str,
        label: str,
        page_size: int,
        pages: int,
        enabled: bool,
    ) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """UPDATE hunter_proxy_queries
                  SET syntax=$2, label=$3, page_size=$4, pages=$5, enabled=$6,
                      updated_at=now()
                WHERE id=$1
                RETURNING *""",
            query_id, syntax, label, page_size, pages, enabled,
        )

    async def delete_hunter_proxy_query(self, query_id: UUID) -> int:
        result = await self.pool.execute(
            "DELETE FROM hunter_proxy_queries WHERE id=$1", query_id
        )
        return int(str(result).split()[-1])

    async def claim_hunter_proxy_query(self, query_id: UUID, *, refresh_seconds: int | None = None) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """UPDATE hunter_proxy_queries
                  SET running_at=now(), updated_at=now()
                WHERE id=$1
                  AND (running_at IS NULL OR running_at < now() - interval '15 minutes')
                  AND ($2::int IS NULL OR (enabled AND (last_run_at IS NULL OR
                    last_run_at<=now()-$2*interval '1 second') AND EXISTS
                    (SELECT 1 FROM proxy_sources WHERE id='hunter' AND enabled)))
                RETURNING *""",
            query_id, refresh_seconds,
        )

    async def release_hunter_proxy_query(
        self,
        query_id: UUID,
        *,
        hit_count: int,
        total: int,
        error: str = "",
    ) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """UPDATE hunter_proxy_queries
                  SET running_at=NULL, last_run_at=now(), last_hit_count=$2,
                      last_total=$3, last_error=$4, updated_at=now()
                WHERE id=$1
                RETURNING *""",
            query_id, hit_count, total, error,
        )

    async def list_provider_sessions(self) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            "SELECT provider, cookie, expires_at, updated_at FROM provider_sessions ORDER BY provider"
        )

    async def upsert_provider_session(self, provider: str, cookie: str, expires_at: Any) -> asyncpg.Record:
        return await self.pool.fetchrow(
            """
            INSERT INTO provider_sessions(provider, cookie, expires_at, updated_at)
            VALUES($1,$2,$3,now())
            ON CONFLICT (provider) DO UPDATE
               SET cookie=EXCLUDED.cookie, expires_at=EXCLUDED.expires_at, updated_at=now()
            RETURNING provider, cookie, expires_at, updated_at
            """,
            provider, cookie, expires_at,
        )

    async def clear_provider_session(self, provider: str) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """
            UPDATE provider_sessions
               SET cookie='', expires_at=NULL, updated_at=now()
             WHERE provider=$1
            RETURNING provider, cookie, expires_at, updated_at
            """,
            provider,
        )

    async def upsert_source_proxy_nodes(
        self, values: list[dict[str, str]], source_id: str, query_id: str = "",
    ) -> list[asyncpg.Record]:
        if not values:
            return []
        return await self.pool.fetch(
            """WITH input AS (
                 SELECT DISTINCT ON (p.url) p.url,p.scheme,
                        COALESCE(NULLIF(p.endpoint_key,''),regexp_replace(p.url,'^socks5h:','socks5:')) AS endpoint_key
                   FROM jsonb_to_recordset($1::jsonb) p(url text,scheme text,endpoint_key text)
               ), observed AS (
                 SELECT COALESCE(n.url,p.url) AS url,p.scheme,p.endpoint_key,
                        t.cooldown_until>now() AS cooling
                   FROM input p
                   LEFT JOIN LATERAL (SELECT url FROM proxy_pool_nodes
                      WHERE endpoint_key=p.endpoint_key ORDER BY created_at,id LIMIT 1) n ON TRUE
                   LEFT JOIN proxy_dead_tombstones t USING(endpoint_key)
                  WHERE n.url IS NOT NULL OR t.cooldown_until IS NULL OR t.cooldown_until<=now()
               ), saved AS (
                 INSERT INTO proxy_pool_nodes (url,scheme,endpoint_key,source,hunter_query)
                 SELECT url,scheme,endpoint_key,$2,$3 FROM observed
                 ON CONFLICT (url) DO UPDATE SET last_seen=now()
                 RETURNING *, (xmax=0) AS added
               ), linked AS (
                 INSERT INTO proxy_node_sources(node_id,source_id,query_id)
                 SELECT id,$2,$3 FROM saved
                 ON CONFLICT(node_id,source_id,query_id) DO UPDATE SET last_seen=now()
               ) SELECT s.*,COALESCE(o.cooling,FALSE) AS cooldown_skipped FROM saved s
                 JOIN observed o USING(url)""",
            json.dumps(values), source_id, query_id,
        )

    async def proxy_candidate_id(self, endpoint: str) -> UUID:
        existing = await self.pool.fetchval("SELECT id FROM proxy_pool_nodes WHERE endpoint_key=$1 LIMIT 1", endpoint)
        return existing or uuid5(NAMESPACE_URL, "icw-proxy:" + endpoint)

    async def link_verified_proxy_candidates(self, endpoints: list[str], source_id: str, query_id: str = "") -> None:
        await self.pool.execute(
            """INSERT INTO proxy_node_sources(node_id,source_id,query_id)
               SELECT id,$2,$3 FROM proxy_pool_nodes WHERE endpoint_key=ANY($1::text[]) AND status IN ('active', 'degraded')
               ON CONFLICT(node_id,source_id,query_id) DO UPDATE SET last_seen=now()""", endpoints, source_id, query_id)

    async def proxy_pool_tyc_states(self, endpoints: list[str]) -> list[asyncpg.Record]:
        if not endpoints:
            return []
        return await self.pool.fetch(
            """SELECT endpoint_key,last_error,tyc_error,tyc_checked_at,last_probe_at FROM proxy_pool_nodes
               WHERE endpoint_key=ANY($1::text[])
                 AND (tyc_error LIKE '天眼查能力%' OR last_error LIKE '天眼查能力%')""", endpoints)

    async def eligible_proxy_candidates(self, values: list[dict]) -> list[dict]:
        return await self.pool.fetch(
            """SELECT DISTINCT regexp_replace(p.url,'^socks5h:','socks5:') AS url,p.scheme
               FROM jsonb_to_recordset($1::jsonb) p(url text,scheme text)
               WHERE NOT EXISTS (SELECT 1 FROM proxy_dead_tombstones t
                 WHERE t.endpoint_key=regexp_replace(p.url,'^socks5h:','socks5:') AND t.cooldown_until>now())
               AND NOT EXISTS (SELECT 1 FROM proxy_pool_nodes n
                 WHERE n.endpoint_key=regexp_replace(p.url,'^socks5h:','socks5:')
                   AND n.status IN ('active', 'degraded') AND n.next_probe_at>now())""",
            json.dumps(values))

    async def verified_proxy_candidates(self, values: list[dict]) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """SELECT *,false AS added,false AS cooldown_skipped FROM proxy_pool_nodes n
               WHERE endpoint_key=ANY($1::text[]) AND status IN ('active', 'degraded')
                 AND next_probe_at>now() AND NOT EXISTS(SELECT 1 FROM proxy_dead_tombstones t
                   WHERE t.endpoint_key=n.endpoint_key AND t.cooldown_until>now())""",
            [row["url"].replace("socks5h:", "socks5:", 1) for row in values])

    async def proxy_candidate_membership(self, values: list[dict]) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """SELECT p.url AS endpoint_key,false AS added,COALESCE(t.cooldown_until>now(),false) AS cooldown_skipped,
                      false AS rejected FROM jsonb_to_recordset($1::jsonb) p(url text)
                LEFT JOIN proxy_dead_tombstones t ON t.endpoint_key=p.url""", json.dumps(values))

    async def save_verified_proxy_candidates(self, values: list[dict], source_id: str, query_id: str = "",
                                              *, run_id: UUID | None = None, token: UUID | None = None,
                                              probe_interval_seconds: int = 1800,
                                              failure_threshold: int | None = None) -> list[asyncpg.Record]:
        if not values:
            return []
        # One prefetch by endpoint instead of a SELECT per candidate. Besides
        # removing the N+1 (416 rows used to mean 416 round trips), it lets
        # concurrent callers reuse the same deterministic id and settle a race
        # through ON CONFLICT instead of proxy_pool_nodes_pkey.
        endpoints = list({row["endpoint_key"] for row in values})
        existing = await self.pool.fetch(
            """SELECT DISTINCT ON (endpoint_key) endpoint_key,id,url,scheme
                 FROM proxy_pool_nodes WHERE endpoint_key=ANY($1::text[])
                ORDER BY endpoint_key,created_at,id""", endpoints)
        by_endpoint = {row["endpoint_key"]: row for row in existing}
        for row in values:
            current = by_endpoint.get(row["endpoint_key"])
            if current is not None:
                row.update(id=str(current["id"]), url=current["url"], scheme=current["scheme"])
            else:
                row["id"] = str(uuid5(NAMESPACE_URL, "icw-proxy:" + row["endpoint_key"]))
        interval = max(60, int(probe_interval_seconds))
        threshold_arg = max(1, int(failure_threshold)) if failure_threshold is not None else None
        return await self.pool.fetch(
            """WITH input AS (
                 SELECT * FROM jsonb_to_recordset($1::jsonb) p(id uuid,url text,scheme text,endpoint_key text,
                   global_ok bool,cn_ok bool,stage1_ok bool,tls_ok bool,capabilities jsonb,region text,latency_ms int,error text,
                   connection_failure bool,icp_attempted bool,tyc_attempted bool,tyc_error text)
                  WHERE $4::uuid IS NULL OR EXISTS(SELECT 1 FROM proxy_source_runs
                    WHERE id=$4 AND worker_token=$5 AND lease_until>now())
               ), cfg AS (
                 SELECT GREATEST(1, COALESCE($7::int, (SELECT failure_threshold FROM proxy_pool_settings WHERE id=1), 3)) AS threshold
               ), prior AS (
                 SELECT n.endpoint_key,n.id AS existing_id,n.url AS existing_url,n.scheme AS existing_scheme,
                        n.approval,n.capabilities AS prior_capabilities,n.tyc_error AS prior_tyc_error,
                        n.fail_count AS prior_fail_count,
                        n.hard_fail_count AS prior_hard_fail_count
                   FROM proxy_pool_nodes n JOIN input p USING(endpoint_key)
                  ORDER BY n.endpoint_key
                  FOR UPDATE OF n
               ), normalized AS (
                 SELECT p.*,pr.existing_id,pr.existing_url,pr.existing_scheme,
                        COALESCE(pr.prior_fail_count,0) AS prior_fail_count,
                        COALESCE(pr.prior_hard_fail_count,0) AS prior_hard_fail_count,
                        COALESCE(pr.approval,'auto') AS prior_approval,
                        COALESCE(pr.prior_capabilities,'{}'::jsonb) AS prior_capabilities,
                        COALESCE(pr.prior_tyc_error,'') AS prior_tyc_error,
                        (COALESCE((pr.prior_capabilities->>'global_ok')::boolean,false)
                         OR COALESCE((pr.prior_capabilities->>'icp_ok')::boolean,false)
                         OR COALESCE((pr.prior_capabilities->>'tyc_ok')::boolean,false)) AS prior_had_any_cap,
                        (pr.existing_id IS NOT NULL
                         AND NOT COALESCE(p.global_ok,false)
                         AND NOT COALESCE(p.cn_ok,false)
                         AND (COALESCE(p.connection_failure,false) OR COALESCE(pr.prior_fail_count,0)+1>=2)) AS wipe_stale_caps,
                        COALESCE(p.global_ok,false) AS eff_global_ok,
                        CASE
                          WHEN pr.existing_id IS NOT NULL
                           AND NOT COALESCE(p.global_ok,false)
                           AND NOT COALESCE(p.cn_ok,false)
                           AND (COALESCE(p.connection_failure,false) OR COALESCE(pr.prior_fail_count,0)+1>=2)
                          THEN false
                          WHEN p.icp_attempted OR COALESCE((p.capabilities->>'icp_ok')::boolean,false)
                          THEN COALESCE((p.capabilities->>'icp_ok')::boolean,false)
                          ELSE COALESCE((pr.prior_capabilities->>'icp_ok')::boolean,false)
                        END AS eff_icp_ok,
                        CASE
                          WHEN pr.existing_id IS NOT NULL
                           AND NOT COALESCE(p.global_ok,false)
                           AND NOT COALESCE(p.cn_ok,false)
                           AND (COALESCE(p.connection_failure,false) OR COALESCE(pr.prior_fail_count,0)+1>=2)
                          THEN false
                          WHEN p.tyc_attempted OR COALESCE((p.capabilities->>'tyc_ok')::boolean,false)
                          THEN COALESCE((p.capabilities->>'tyc_ok')::boolean,false)
                          ELSE COALESCE((pr.prior_capabilities->>'tyc_ok')::boolean,false)
                        END AS eff_tyc_ok
                   FROM input p LEFT JOIN prior pr USING(endpoint_key)
               ), evaluated AS (
                 SELECT n.*,
                        (n.eff_global_ok OR n.eff_icp_ok OR n.eff_tyc_ok) AS fresh_ok,
                        (n.eff_global_ok
                         OR (COALESCE(n.icp_attempted,false) AND n.eff_icp_ok)
                         OR (COALESCE(n.tyc_attempted,false) AND n.eff_tyc_ok)) AS live_ok,
                        CASE
                          WHEN n.wipe_stale_caps THEN ''
                          WHEN COALESCE(n.tyc_attempted,false) THEN COALESCE(n.tyc_error,'')
                          WHEN COALESCE(n.tyc_error,'')<>'' THEN n.tyc_error
                          ELSE n.prior_tyc_error
                        END AS eff_tyc_error,
                        cfg.threshold
                   FROM normalized n CROSS JOIN cfg
               ), resolved AS (
                 SELECT e.*,
                        CASE
                          WHEN e.fresh_ok AND e.live_ok AND e.eff_global_ok
                           AND e.eff_tyc_error='' AND NULLIF(COALESCE(e.error,''),'') IS NULL THEN 'active'
                          WHEN e.fresh_ok THEN 'degraded'
                          WHEN (COALESCE(e.connection_failure,false) AND e.prior_hard_fail_count+1>=2)
                            OR (e.prior_fail_count+1>=e.threshold)
                            OR (NOT e.prior_had_any_cap AND NOT e.fresh_ok) THEN 'dead'
                          ELSE 'error'
                        END AS next_status
                   FROM evaluated e
               ), updated AS (
                 UPDATE proxy_pool_nodes n SET
                   capabilities=jsonb_build_object('global_ok',e.eff_global_ok,'icp_ok',e.eff_icp_ok,'tyc_ok',e.eff_tyc_ok),
                   status=e.next_status,
                   approved=CASE WHEN e.fresh_ok AND n.approval<>'deny' THEN TRUE ELSE n.approved END,
                   fail_count=CASE WHEN e.live_ok THEN 0 ELSE n.fail_count+1 END,
                   hard_fail_count=CASE WHEN e.live_ok THEN 0
                     WHEN e.connection_failure THEN n.hard_fail_count+1 ELSE n.hard_fail_count END,
                   success_count=n.success_count+CASE WHEN e.live_ok THEN 1 ELSE 0 END,
                   stage1_ok=e.stage1_ok,tls_ok=e.tls_ok,
                   region=CASE
                     WHEN e.global_ok THEN COALESCE(NULLIF(e.region,''),n.region)
                     WHEN COALESCE(e.cn_ok,false) AND (n.region='unknown' OR NOT e.global_ok) THEN 'cn'
                     ELSE n.region END,
                   latency_ms=CASE
                     WHEN e.live_ok AND e.latency_ms IS NOT NULL THEN e.latency_ms
                     WHEN e.fresh_ok THEN n.latency_ms
                     ELSE NULL END,
                   last_probe_at=now(),
                   last_ok_at=CASE WHEN e.live_ok THEN now() ELSE n.last_ok_at END,
                   last_error=CASE
                     WHEN e.next_status='active' THEN ''
                     ELSE COALESCE(NULLIF(concat_ws('；',NULLIF(e.error,''),NULLIF(e.eff_tyc_error,'')),''),'') END,
                   tyc_checked_at=CASE WHEN e.tyc_attempted THEN now() ELSE n.tyc_checked_at END,
                   tyc_error=e.eff_tyc_error,
                   disabled_at=CASE WHEN e.fresh_ok THEN NULL
                     WHEN e.next_status='dead' THEN COALESCE(n.disabled_at,now())
                     ELSE NULL END,
                   next_probe_at=now()+CASE WHEN e.live_ok THEN $6 * interval '1 second'
                     ELSE LEAST($6,900) * interval '1 second' END,
                   probe_token=NULL,probe_lease_until=NULL,last_seen=now()
                  FROM resolved e
                 WHERE n.endpoint_key=e.endpoint_key AND e.existing_id IS NOT NULL
                 RETURNING n.*,false AS added,e.live_ok
               ), inserted AS (
                 INSERT INTO proxy_pool_nodes(id,url,scheme,endpoint_key,source,hunter_query,status,approved,approval,
                   capabilities,region,latency_ms,stage1_ok,tls_ok,last_probe_at,last_ok_at,next_probe_at,
                   success_count,fail_count,hard_fail_count,last_error,tyc_checked_at,tyc_error)
                 SELECT e.id,e.url,e.scheme,e.endpoint_key,$2,$3,e.next_status,TRUE,'auto',
                   jsonb_build_object('global_ok',e.eff_global_ok,'icp_ok',e.eff_icp_ok,'tyc_ok',e.eff_tyc_ok),
                   CASE
                     WHEN e.global_ok THEN COALESCE(NULLIF(e.region,''),'unknown')
                     WHEN COALESCE(e.cn_ok,false) THEN 'cn'
                     ELSE COALESCE(NULLIF(e.region,''),'unknown') END,
                   e.latency_ms,e.stage1_ok,e.tls_ok,
                   now(),now(),now()+$6*interval '1 second',1,0,0,
                   CASE
                     WHEN e.next_status='active' THEN ''
                     ELSE COALESCE(NULLIF(concat_ws('；',NULLIF(e.error,''),NULLIF(e.eff_tyc_error,'')),''),'') END,
                   CASE WHEN e.tyc_attempted THEN now() END,
                   CASE WHEN e.tyc_attempted THEN COALESCE(e.tyc_error,'') ELSE '' END
                   FROM resolved e WHERE e.existing_id IS NULL AND e.fresh_ok
                 ON CONFLICT (id) DO UPDATE SET
                   status=EXCLUDED.status,
                   approved=CASE WHEN proxy_pool_nodes.approval='deny' THEN FALSE ELSE TRUE END,
                   capabilities=proxy_pool_nodes.capabilities || EXCLUDED.capabilities,
                   region=EXCLUDED.region,latency_ms=EXCLUDED.latency_ms,
                   stage1_ok=EXCLUDED.stage1_ok,tls_ok=EXCLUDED.tls_ok,
                   last_seen=now(),last_probe_at=now(),last_ok_at=now(),
                   next_probe_at=EXCLUDED.next_probe_at,
                   success_count=proxy_pool_nodes.success_count+1,
                   fail_count=0,hard_fail_count=0,disabled_at=NULL,
                   tyc_checked_at=COALESCE(EXCLUDED.tyc_checked_at,proxy_pool_nodes.tyc_checked_at),
                   tyc_error=CASE WHEN EXCLUDED.tyc_checked_at IS NOT NULL THEN EXCLUDED.tyc_error
                     ELSE proxy_pool_nodes.tyc_error END,
                   last_error=EXCLUDED.last_error
                 RETURNING *, (xmax=0) AS added,TRUE AS live_ok
               ), saved AS (
                 SELECT * FROM updated WHERE live_ok
                 UNION ALL SELECT * FROM inserted
               ), failed AS (
                 INSERT INTO proxy_dead_tombstones(endpoint_key,cooldown_until)
                 SELECT e.endpoint_key,now()+interval '15 minutes' FROM resolved e
                  WHERE NOT e.fresh_ok
                    AND (e.existing_id IS NULL OR e.next_status='dead')
                 ON CONFLICT(endpoint_key) DO UPDATE SET failures=proxy_dead_tombstones.failures+1,
                   last_failed_at=now(),cooldown_until=now()+CASE proxy_dead_tombstones.failures
                     WHEN 1 THEN interval '1 hour' WHEN 2 THEN interval '6 hours' ELSE interval '6 hours' END
               ), cleared AS (
                 DELETE FROM proxy_dead_tombstones t USING resolved e
                  WHERE e.live_ok AND t.endpoint_key=e.endpoint_key
               ), linked AS (
                 INSERT INTO proxy_node_sources(node_id,source_id,query_id)
                 SELECT id,$2,$3 FROM saved
                 ON CONFLICT(node_id,source_id,query_id) DO UPDATE SET last_seen=now()
               ) SELECT saved.*,false AS cooldown_skipped FROM saved""",
            json.dumps(values), source_id, query_id, run_id, token, interval, threshold_arg)

    async def list_proxy_sources(self) -> list[asyncpg.Record]:
        return await self.pool.fetch("SELECT * FROM proxy_sources ORDER BY id")

    async def patch_proxy_source(self, source_id: str, enabled: bool | None,
                                 refresh_seconds: int | None) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """UPDATE proxy_sources SET enabled=COALESCE($2,enabled),
                   next_due_at=CASE WHEN $3::int IS NOT NULL THEN
                     GREATEST(now(),COALESCE(last_run_at,now()) +
                       GREATEST($3,COALESCE((stats->>'retry_seconds')::int,0))*interval '1 second')
                     ELSE next_due_at END,
                   refresh_seconds=COALESCE($3,refresh_seconds)
                 WHERE id=$1 RETURNING *""", source_id, enabled, refresh_seconds)

    async def enqueue_proxy_source_run(self, source_ids: list[str], *, trigger: str = "schedule") -> dict[str, Any]:
        normalized_trigger = "manual" if trigger == "manual" else "schedule"
        async with self.pool.acquire() as connection:
            async with connection.transaction():
                # Sorted row locks serialize overlapping refresh-all/single
                # requests without serializing independent sources.
                rows = await connection.fetch(
                    "SELECT * FROM proxy_sources WHERE id=ANY($1::text[]) ORDER BY id FOR UPDATE", source_ids)
                if len(rows) != len(source_ids) or not rows:
                    raise ValueError("代理来源不存在或没有已启用来源")
                existing = [r["running_run_id"] for r in rows if r["running_run_id"]]
                if existing:
                    run = await connection.fetchrow(
                        "SELECT * FROM proxy_source_runs WHERE id=$1 AND status IN ('queued','running')", existing[0])
                    if run:
                        if set(run["source_ids"]) != set(source_ids):
                            raise ProxySourceBusy(run["id"])
                        return dict(run)
                run = await connection.fetchrow(
                    "INSERT INTO proxy_source_runs(source_ids, stats) VALUES($1, $2::jsonb) RETURNING *",
                    source_ids,
                    json.dumps({"trigger": normalized_trigger}),
                )
                await connection.execute(
                    "UPDATE proxy_sources SET running_run_id=$2 WHERE id=ANY($1::text[])", source_ids, run["id"])
                return dict(run)

    async def claim_proxy_source_run(self, token: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow(
            """WITH due AS (SELECT id FROM proxy_source_runs
                 WHERE status='queued' OR (status='running' AND lease_until<now())
                 ORDER BY started_at FOR UPDATE SKIP LOCKED LIMIT 1)
               UPDATE proxy_source_runs r SET status='running',worker_token=$1,
                      lease_until=now()+interval '120 seconds'
                FROM due WHERE r.id=due.id RETURNING r.*""", token)

    async def save_proxy_source_run(self, run_id: UUID, token: UUID, *, phase: str,
                                    stats: dict, per_source: dict, status: str = "running") -> None:
        result = await self.pool.execute(
            """UPDATE proxy_source_runs SET phase=$3,stats=$4::jsonb,per_source=$5::jsonb,status=$6,
                    lease_until=CASE WHEN $6='running' THEN now()+interval '120 seconds' ELSE NULL END,
                    finished_at=CASE WHEN $6='running' THEN NULL ELSE now() END
                 WHERE id=$1 AND worker_token=$2 AND lease_until>now()""",
            run_id, token, phase, json.dumps(stats), json.dumps(per_source), status)
        if result == "UPDATE 0":
            raise LeaseLost("代理来源任务租约已失效")

    async def heartbeat_proxy_source_run(self, run_id: UUID, token: UUID) -> None:
        result = await self.pool.execute(
            """UPDATE proxy_source_runs SET lease_until=now()+interval '120 seconds'
               WHERE id=$1 AND worker_token=$2 AND status='running' AND lease_until>now()""", run_id, token)
        if result == "UPDATE 0":
            raise LeaseLost("代理来源任务租约已失效")
        await self.pool.execute(
            "UPDATE proxy_pool_nodes SET probe_lease_until=now()+interval '120 seconds' WHERE probe_token=$1", token)

    async def finish_proxy_source(self, source_id: str, run_id: UUID, token: UUID, *,
                                  stats: dict, cache: dict, error: str = "", retry_seconds: int = 0,
                                  next_due_seconds: int | None = None) -> None:
        await self.pool.execute(
            """UPDATE proxy_sources SET last_run_at=now(),last_run_id=$2,
                     next_due_at=now()+COALESCE($8::int,GREATEST(refresh_seconds,$7))*interval '1 second',
                     last_error=$4,stats=$5::jsonb,http_cache=http_cache || $6::jsonb
               WHERE id=$1 AND running_run_id=$2 AND EXISTS
                 (SELECT 1 FROM proxy_source_runs WHERE id=$2 AND worker_token=$3 AND lease_until>now())""",
            source_id, run_id, token, error, json.dumps(stats), json.dumps(cache), retry_seconds,
            next_due_seconds)

    async def defer_proxy_source(self, source_id: str, run_id: UUID, token: UUID, *,
                                 next_due_at: datetime, retry_seconds: int,
                                 error: str = "") -> None:
        """Advance a cooling source without pretending it produced a new run.

        The original ``last_run_at`` is deliberately preserved: the minimum
        gap is measured from the last real attempt. Only the statically stored
        retry countdown and the next allowed time are advanced, so a stale
        ``retry_seconds`` cannot pin the source forever.
        """
        await self.pool.execute(
            """UPDATE proxy_sources
                  SET next_due_at=$4,
                      last_error=$5,
                      stats=jsonb_set(jsonb_set(COALESCE(stats,'{}'::jsonb),
                                                '{retry_seconds}', to_jsonb($6::int), true),
                                      '{retry_at}', to_jsonb($7::text), true)
                WHERE id=$1 AND running_run_id=$2 AND EXISTS
                  (SELECT 1 FROM proxy_source_runs WHERE id=$2 AND worker_token=$3 AND lease_until>now())""",
            source_id, run_id, token, next_due_at, error[:1000],
            max(0, int(retry_seconds)), next_due_at.isoformat())

    async def release_proxy_source_run(self, run_id: UUID, token: UUID) -> None:
        await self.pool.execute(
            """UPDATE proxy_sources SET running_run_id=NULL,lease_until=NULL
               WHERE running_run_id=$1 AND EXISTS
                 (SELECT 1 FROM proxy_source_runs WHERE id=$1 AND worker_token=$2 AND status<>'running')""", run_id, token)

    async def get_proxy_source_run(self, run_id: UUID) -> asyncpg.Record | None:
        return await self.pool.fetchrow("SELECT * FROM proxy_source_runs WHERE id=$1", run_id)

    async def record_proxy_run_endpoints(self, run_id: UUID, token: UUID, values: list[dict]) -> dict:
        if values:
            await self.pool.execute(
                """INSERT INTO proxy_source_run_endpoints(run_id,endpoint_key,added,cooldown_skipped,rejected)
                   SELECT $1,p.endpoint_key,p.added,p.cooldown_skipped,COALESCE(p.rejected,false)
                    FROM jsonb_to_recordset($3::jsonb) p(endpoint_key text,added bool,cooldown_skipped bool,rejected bool)
                   WHERE EXISTS(SELECT 1 FROM proxy_source_runs WHERE id=$1 AND worker_token=$2 AND lease_until>now())
                   ON CONFLICT(run_id,endpoint_key) DO UPDATE SET
                     added=proxy_source_run_endpoints.added OR EXCLUDED.added,
                     cooldown_skipped=proxy_source_run_endpoints.cooldown_skipped OR EXCLUDED.cooldown_skipped,
                     rejected=proxy_source_run_endpoints.rejected OR EXCLUDED.rejected""",
                run_id, token, json.dumps(values))
        row = await self.pool.fetchrow(
            """SELECT count(*) AS unique, count(*) FILTER(WHERE added) AS added,
               count(*) FILTER(WHERE NOT added AND NOT cooldown_skipped AND NOT rejected) AS duplicate,
               count(*) FILTER(WHERE cooldown_skipped AND NOT added AND NOT rejected) AS cooldown_skipped,
               count(*) FILTER(WHERE rejected AND NOT added) AS rejected
               FROM proxy_source_run_endpoints WHERE run_id=$1""", run_id)
        return dict(row)

    async def approve_generic_proxy(self, node_id: UUID, approved: bool) -> asyncpg.Record | None:
        # approval records operator intent separately from probe health. A
        # later successful probe never flips an explicit deny back to allowed.
        return await self.pool.fetchrow(
            """UPDATE proxy_pool_nodes SET approved=$2,
                   approval=CASE WHEN $2 THEN 'allow' ELSE 'deny' END
               WHERE id=$1 AND (NOT $2 OR (status IN ('active', 'degraded') AND (
                     capabilities->>'global_ok'='true' OR capabilities->>'icp_ok'='true'
                     OR capabilities->>'tyc_ok'='true'))) RETURNING *""", node_id, approved)

    async def cleanup_proxy_source_runs(self) -> None:
        await self.pool.execute("DELETE FROM proxy_source_runs WHERE finished_at<now()-interval '30 days'")
        await self.pool.execute("""DELETE FROM proxy_dead_tombstones
                WHERE last_failed_at<now()-interval '30 days' AND cooldown_until<now()""")

    async def list_proxy_source_runs(self, limit: int = 20) -> list[asyncpg.Record]:
        return await self.pool.fetch("SELECT * FROM proxy_source_runs ORDER BY started_at DESC,id LIMIT $1", limit)

    async def claim_source_probe_nodes(self, node_ids: list[UUID], token: UUID,
                                       *, force: bool = False) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """UPDATE proxy_pool_nodes n SET probe_token=$2,probe_lease_until=now()+interval '120 seconds'
               WHERE id=ANY($1::uuid[]) AND (probe_lease_until IS NULL OR probe_lease_until<now())
                 AND ($3 OR next_probe_at IS NULL OR next_probe_at<=now())
                 AND NOT EXISTS (SELECT 1 FROM proxy_dead_tombstones t
                                  WHERE t.endpoint_key=n.endpoint_key AND t.cooldown_until>now())
               RETURNING n.*""", node_ids, token, force)

    async def renew_source_probe_leases(self, token: UUID, seconds: int = 120) -> int:
        # Probing a large batch can exceed the 120 s claim lease; a heartbeat
        # keeps every still-running worker's results writable instead of
        # silently discarding them when probe_lease_until passes.
        return int(await self.pool.fetchval(
            """WITH renewed AS (
                 UPDATE proxy_pool_nodes SET probe_lease_until=now()+$2*interval '1 second'
                  WHERE probe_token=$1
                 RETURNING 1)
               SELECT count(*) FROM renewed""", token, max(30, int(seconds))) or 0)

    async def due_generic_proxy_nodes(self, interval_seconds: int = 1800,
                                      limit: int = 500) -> list[asyncpg.Record]:
        return await self.pool.fetch(
            """SELECT * FROM proxy_pool_nodes n
                WHERE CASE WHEN next_probe_at IS NOT NULL THEN next_probe_at<=now()
                           ELSE (last_probe_at IS NULL
                                 OR last_probe_at<=now()-$1*interval '1 second') END
                  AND (probe_lease_until IS NULL OR probe_lease_until<now())
                  AND NOT EXISTS (SELECT 1 FROM proxy_dead_tombstones t
                    WHERE t.endpoint_key=n.endpoint_key AND t.cooldown_until>now())
                ORDER BY next_probe_at NULLS FIRST,created_at,id LIMIT $2""",
            max(0, int(interval_seconds)), limit)

    async def save_generic_probe_results(self, values: list[dict], token: UUID,
                                         probe_interval_seconds: int = 1800,
                                         failure_threshold: int | None = None) -> None:
        if not values:
            return
        interval = max(60, int(probe_interval_seconds))
        threshold_arg = max(1, int(failure_threshold)) if failure_threshold is not None else None
        await self.pool.execute(
            """WITH input AS (
                 SELECT * FROM jsonb_to_recordset($1::jsonb) p(endpoint_key text,stage1_ok bool,tls_ok bool,
                   global_ok bool,cn_ok bool,region text,latency_ms int,error text,capabilities jsonb,
                   connection_failure bool,icp_attempted bool,tyc_attempted bool,tyc_error text)
               ), cfg AS (
                 SELECT GREATEST(1, COALESCE($4::int, (SELECT failure_threshold FROM proxy_pool_settings WHERE id=1), 3)) AS threshold
               ), normalized AS (
                 SELECT p.*,n.status AS prior_status,n.approval,
                        n.fail_count AS prior_fail_count,n.hard_fail_count AS prior_hard_fail_count,
                        n.capabilities AS prior_capabilities,n.tyc_error AS prior_tyc_error,
                        (COALESCE((n.capabilities->>'global_ok')::boolean,false)
                         OR COALESCE((n.capabilities->>'icp_ok')::boolean,false)
                         OR COALESCE((n.capabilities->>'tyc_ok')::boolean,false)) AS prior_had_any_cap,
                        (NOT COALESCE(p.global_ok,false)
                         AND NOT COALESCE(p.cn_ok,false)
                         AND (COALESCE(p.connection_failure,false) OR n.fail_count+1>=2)) AS wipe_stale_caps,
                        COALESCE(p.global_ok,false) AS eff_global_ok,
                        CASE
                          WHEN NOT COALESCE(p.global_ok,false)
                           AND NOT COALESCE(p.cn_ok,false)
                           AND (COALESCE(p.connection_failure,false) OR n.fail_count+1>=2)
                          THEN false
                          WHEN p.icp_attempted OR COALESCE((p.capabilities->>'icp_ok')::boolean,false)
                          THEN COALESCE((p.capabilities->>'icp_ok')::boolean,false)
                          ELSE COALESCE((n.capabilities->>'icp_ok')::boolean,false)
                        END AS eff_icp_ok,
                        CASE
                          WHEN NOT COALESCE(p.global_ok,false)
                           AND NOT COALESCE(p.cn_ok,false)
                           AND (COALESCE(p.connection_failure,false) OR n.fail_count+1>=2)
                          THEN false
                          WHEN p.tyc_attempted OR COALESCE((p.capabilities->>'tyc_ok')::boolean,false)
                          THEN COALESCE((p.capabilities->>'tyc_ok')::boolean,false)
                          ELSE COALESCE((n.capabilities->>'tyc_ok')::boolean,false)
                        END AS eff_tyc_ok
                   FROM input p JOIN proxy_pool_nodes n USING(endpoint_key)
                  WHERE n.probe_token=$2 AND n.probe_lease_until>now()
               ), evaluated AS (
                 SELECT n.*,
                        (n.eff_global_ok OR n.eff_icp_ok OR n.eff_tyc_ok) AS fresh_ok,
                        (n.eff_global_ok
                         OR (COALESCE(n.icp_attempted,false) AND n.eff_icp_ok)
                         OR (COALESCE(n.tyc_attempted,false) AND n.eff_tyc_ok)) AS live_ok,
                        CASE
                          WHEN n.wipe_stale_caps THEN ''
                          WHEN COALESCE(n.tyc_attempted,false) THEN COALESCE(n.tyc_error,'')
                          WHEN COALESCE(n.tyc_error,'')<>'' THEN n.tyc_error
                          ELSE COALESCE(n.prior_tyc_error,'')
                        END AS eff_tyc_error,
                        cfg.threshold
                   FROM normalized n CROSS JOIN cfg
               ), resolved AS (
                 SELECT e.*,
                        CASE
                          WHEN e.fresh_ok AND e.live_ok AND e.eff_global_ok
                           AND e.eff_tyc_error='' AND NULLIF(COALESCE(e.error,''),'') IS NULL THEN 'active'
                          WHEN e.fresh_ok THEN 'degraded'
                          WHEN (COALESCE(e.connection_failure,false) AND e.prior_hard_fail_count+1>=2)
                            OR (e.prior_fail_count+1>=e.threshold)
                            OR (NOT e.prior_had_any_cap AND NOT e.fresh_ok) THEN 'dead'
                          ELSE 'error'
                        END AS next_status
                   FROM evaluated e
               ), updated AS (
                 UPDATE proxy_pool_nodes n SET
                   stage1_ok=e.stage1_ok,tls_ok=e.tls_ok,
                   capabilities=jsonb_build_object('global_ok',e.eff_global_ok,'icp_ok',e.eff_icp_ok,'tyc_ok',e.eff_tyc_ok),
                   region=CASE
                     WHEN e.global_ok THEN COALESCE(NULLIF(e.region,''),n.region)
                     WHEN COALESCE(e.cn_ok,false) AND (n.region='unknown' OR NOT e.global_ok) THEN 'cn'
                     ELSE n.region END,
                   latency_ms=CASE
                     WHEN e.live_ok AND e.latency_ms IS NOT NULL THEN e.latency_ms
                     WHEN e.fresh_ok THEN n.latency_ms
                     ELSE NULL END,
                   status=e.next_status,
                   approved=CASE WHEN e.fresh_ok AND e.approval<>'deny' THEN TRUE ELSE n.approved END,
                   success_count=n.success_count+CASE WHEN e.live_ok THEN 1 ELSE 0 END,
                   fail_count=CASE WHEN e.live_ok THEN 0 ELSE n.fail_count+1 END,
                   hard_fail_count=CASE WHEN e.live_ok THEN 0
                     WHEN e.connection_failure THEN n.hard_fail_count+1 ELSE n.hard_fail_count END,
                   last_probe_at=now(),
                   last_ok_at=CASE WHEN e.live_ok THEN now() ELSE n.last_ok_at END,
                   last_error=CASE
                     WHEN e.next_status='active' THEN ''
                     ELSE COALESCE(NULLIF(concat_ws('；',NULLIF(e.error,''),NULLIF(e.eff_tyc_error,'')),''),'') END,
                   tyc_checked_at=CASE WHEN e.tyc_attempted THEN now() ELSE n.tyc_checked_at END,
                   tyc_error=e.eff_tyc_error,
                   probe_token=NULL,probe_lease_until=NULL,
                   next_probe_at=now()+CASE WHEN e.live_ok THEN $3*interval '1 second'
                     ELSE LEAST($3,900)*interval '1 second' END,
                   disabled_at=CASE WHEN e.fresh_ok THEN NULL
                     WHEN e.next_status='dead' THEN COALESCE(n.disabled_at,now())
                     ELSE NULL END
                  FROM resolved e WHERE n.endpoint_key=e.endpoint_key
                 RETURNING n.endpoint_key,n.status,e.live_ok
               ), tombstone AS (
                 INSERT INTO proxy_dead_tombstones(endpoint_key,cooldown_until)
                 SELECT DISTINCT endpoint_key,now()+interval '15 minutes' FROM updated WHERE status='dead'
                 ON CONFLICT(endpoint_key) DO UPDATE SET failures=proxy_dead_tombstones.failures+1,
                   last_failed_at=now(),cooldown_until=now()+CASE proxy_dead_tombstones.failures
                     WHEN 1 THEN interval '1 hour' WHEN 2 THEN interval '6 hours' ELSE interval '6 hours' END
               ), cleared AS (
                 DELETE FROM proxy_dead_tombstones t USING updated u
                  WHERE u.live_ok AND t.endpoint_key=u.endpoint_key
               ) SELECT count(*) FROM updated""",
            json.dumps(values), token, interval, threshold_arg)

    async def reserve_hunter_slot(self, scope: str, interval: float) -> float:
        delay = await self.pool.fetchval(
            """INSERT INTO hunter_request_slots(scope,next_at) VALUES($1,clock_timestamp()+$2*interval '1 second')
               ON CONFLICT(scope) DO UPDATE SET next_at=
                 GREATEST(hunter_request_slots.next_at,hunter_request_slots.cooldown_until,clock_timestamp())+$2*interval '1 second'
               RETURNING GREATEST(0,EXTRACT(EPOCH FROM next_at-clock_timestamp())-$2)""", scope, interval)
        return float(delay or 0)

    async def _hunter_budget_day(self) -> date:
        return await self.pool.fetchval("SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date")

    async def hunter_budget_checkpoint(self, scope: str) -> HunterBudgetCheckpoint:
        day = await self._hunter_budget_day()
        row = await self.pool.fetchrow(
            """SELECT reserved,in_flight,settlement_adjustment FROM hunter_daily_budgets
               WHERE scope=$1 AND budget_day=$2""", scope, day)
        if row is None:
            return HunterBudgetCheckpoint(day, 0, 0, 0)
        return HunterBudgetCheckpoint(day, row["reserved"], row["in_flight"], row["settlement_adjustment"])

    async def hunter_budget_observe(self, scope: str, remaining: int,
                                    *, checkpoint: HunterBudgetCheckpoint | None = None) -> bool:
        from app.settings import settings
        day = await self._hunter_budget_day()
        if checkpoint is not None and checkpoint.budget_day != day:
            return False  # A response spanning UTC midnight cannot calibrate the new day.
        # The remote snapshot is authoritative, including recovery from an
        # old false zero. Deduct requests that were outstanding when it began
        # and all reservations made since; balance refresh cannot double spend.
        return bool(await self.pool.fetchval(
            """INSERT INTO hunter_daily_budgets(scope,budget_day,remaining) VALUES($1,$7,LEAST($2::int,$5::int))
               ON CONFLICT(scope,budget_day) DO UPDATE SET
                 remaining=LEAST(GREATEST(0,$5-hunter_daily_budgets.spent), GREATEST(0,$2 - CASE WHEN $3::int IS NULL
                   THEN hunter_daily_budgets.in_flight
                   ELSE $4 + GREATEST(0,hunter_daily_budgets.reserved-$3)
                     + hunter_daily_budgets.settlement_adjustment-$6 END)),
                 balance_debt=GREATEST(0,CASE WHEN $3::int IS NULL THEN hunter_daily_budgets.in_flight
                   ELSE $4 + GREATEST(0,hunter_daily_budgets.reserved-$3)
                     + hunter_daily_budgets.settlement_adjustment-$6 END-$2) RETURNING TRUE""",
            scope, max(0, remaining), checkpoint.reserved if checkpoint else None, checkpoint.in_flight if checkpoint else 0,
            settings.hunter_daily_max_points, checkpoint.settlement_adjustment if checkpoint else 0, day))

    async def hunter_budget_remaining(self, scope: str) -> int | None:
        day = await self._hunter_budget_day()
        return await self.pool.fetchval(
            """SELECT remaining FROM hunter_daily_budgets
               WHERE scope=$1 AND budget_day=$2""", scope, day)

    async def reserve_hunter_budget(self, scope: str, points: int, *, daily_limit: int | None = None) -> date | None:
        from app.settings import settings
        day = await self._hunter_budget_day()
        return await self.pool.fetchval(
            """UPDATE hunter_daily_budgets SET remaining=remaining-$2,reserved=reserved+$2,spent=spent+$2,in_flight=in_flight+$2
               WHERE scope=$1 AND budget_day=$3 AND remaining>=$2 AND spent+$2<=$4
               RETURNING budget_day""", scope, points, day,
            min(settings.hunter_daily_max_points, daily_limit) if daily_limit is not None else settings.hunter_daily_max_points)

    async def settle_hunter_budget(self, scope: str, points: int,
                                  *, budget_day: date, consumed_points: int | None = None) -> None:
        from app.settings import settings
        if consumed_points is not None and (type(consumed_points) is not int or consumed_points < 0):
            raise ValueError("Hunter 实际消耗必须是非负整数或未知")
        # Preserve the deficit hidden by remaining>=0. Refunds first cover
        # unfunded reservations, rather than recreating credits a snapshot denied.
        settled = await self.pool.fetchval(
            """UPDATE hunter_daily_budgets SET in_flight=GREATEST(0,in_flight-$2),
                 confirmed_spent=confirmed_spent+COALESCE($3::int,0),
                 settlement_adjustment=settlement_adjustment+COALESCE($3::int-$2,0),
                 spent=GREATEST(0,spent+COALESCE($3::int-$2,0)),
                 remaining=LEAST(GREATEST(0,$5-GREATEST(0,spent+COALESCE($3::int-$2,0))),
                                 GREATEST(0,remaining-balance_debt-COALESCE($3::int-$2,0))),
                 balance_debt=GREATEST(0,balance_debt+COALESCE($3::int-$2,0)-remaining)
               WHERE scope=$1 AND budget_day=$4 AND in_flight>=$2 RETURNING TRUE""",
            scope, points, consumed_points, budget_day, settings.hunter_daily_max_points)
        if not settled:
            raise RuntimeError("Hunter 原日预留账本不存在或在途不足，结算未完成")

    async def cooldown_hunter(self, scope: str, seconds: float) -> None:
        await self.pool.execute(
            """INSERT INTO hunter_request_slots(scope,cooldown_until) VALUES($1,now()+$2*interval '1 second')
               ON CONFLICT(scope) DO UPDATE SET cooldown_until=
                 GREATEST(hunter_request_slots.cooldown_until,EXCLUDED.cooldown_until)""", scope, seconds)
