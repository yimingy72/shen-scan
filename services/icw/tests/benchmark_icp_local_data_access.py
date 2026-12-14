"""ICP data-access replay: real local PostgreSQL + MockTransport, no upstream I/O.

From the repository root, set WORKBENCH_TEST_DATABASE_URL to an independent
loopback *_test database and run this file with --output /tmp/icp-local.json.
--scenarios restore gives a quick cache-path check; the default includes cold,
mixed-cache and repeated-input collections. Scheduling waits are excluded on
both sides, so these measurements are not production throughput claims.
"""
import argparse
import asyncio
from collections import Counter, defaultdict
import hashlib
import json
import logging
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time
import types
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'backend'), str(ROOT / 'backend/tests')]
import asyncpg
import httpx
from app import miit
from app.repository import Repository, _init_connection
from proxy_helpers import proxy_config

URL = os.getenv('WORKBENCH_TEST_DATABASE_URL', '')
NAMES = [f'夹具主体{i:04}' for i in range(1281)]
FOUND = NAMES[:142]
ZERO = NAMES[142:1042]
FAILED = NAMES[1042:]


def rows_for(name):
    if name not in FOUND:
        return []
    i = NAMES.index(name)
    count = 29 if i < 4 else 2
    return [dict(unitName=name, mainId=f'main-{i}', mainLicence=f'主体备{i}',
                 domain=f's{j}.fixture-{i}.test', serviceLicence=f'服务备{i}-{j}',
                 natureName='企业', updateRecordTime='2026-12-01') for j in range(count)]


def load_baseline(rev, path, name):
    source = subprocess.check_output(['git', 'show', f'{rev}:{path}'], cwd=ROOT, text=True)
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source, path, 'exec'), module.__dict__)
    return module


class ProfilePool:
    def __init__(self, pool):
        self.raw = pool
        self.counts = Counter()
        self.seconds = defaultdict(float)

    def __getattr__(self, key):
        operation = getattr(self.raw, key)
        if key not in {'execute', 'fetch', 'fetchrow', 'fetchval', 'executemany'}:
            return operation
        async def query(sql, *args, **kwargs):
            label = next((label for fragment, label in [
                ('FROM icp_company_cache', 'cache_read'),
                ('INSERT INTO icp_company_cache', 'cache_write'),
                ('INSERT INTO icp_company_queries', 'subject_write'),
                ('INSERT INTO entities', 'entity_write'),
                ('INSERT INTO results', 'result_write'),
                ('UPDATE collection_runs', 'cache_stats'),
                ('INSERT INTO scan_stage_items', 'telemetry'),
            ] if fragment in sql), 'other')
            start = time.perf_counter()
            try:
                return await operation(sql, *args, **kwargs)
            finally:
                self.counts[label] += 1
                self.seconds[label] += time.perf_counter() - start
        return query


async def one(module, repository_type, scenario, delay):
    schema = 'profile_' + uuid4().hex
    admin = await asyncpg.connect(URL)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(URL, min_size=4, max_size=10, init=_init_connection,
                                    server_settings={'search_path': schema})
    store = repository_type(pool, ROOT / 'backend/migrations')
    try:
        await store.migrate()
        run_id = await store.create_run(dict(keyword=NAMES[0], depth=3, holding_percent=0,
                                             include_branches=False, fields=['invest'], providers=['tianyancha']))
        await store.start_sync(run_id)
        # Persist a synthetic three-level tree; no investment/network adapter runs.
        ids = await store.upsert_entities([('fixture', name, name, {}) for name in NAMES])
        await store.add_relationships([(run_id, ids[0 if i < 41 else 1 + (i - 41) % 40 if i < 441 else 41 + (i - 441) % 400], ids[i],
            'invest', 100, 1 if i < 41 else 2 if i < 441 else 3, '', 'fixture://tree', {})
            for i in range(1, len(NAMES))])
        if scenario != 'cold':
            for name in NAMES[:1042]:
                rows = rows_for(name)
                await store.upsert_icp_company_cache(name, rows, len(rows), module.ICP_CACHE_VERSION,
                                                     86400 if rows else 21600)
        profile = ProfilePool(pool)
        store.pool = profile
        config = proxy_config(40)
        async def runtime_config():
            return config
        store.get_runtime_config = runtime_config
        requests = Counter()
        wait_seconds = 0.0
        async def respond(request):
            nonlocal wait_seconds
            assert request.url.host == 'fixture.test'
            if delay:
                before = time.perf_counter()
                await asyncio.sleep(delay)
                wait_seconds += time.perf_counter() - before
            name = request.url.params['search']
            page = int(request.url.params['pageNum'])
            requests[name] += 1
            rows = rows_for(name)
            # Failed empty replies deliberately lack an authoritative total.
            data = {'list': rows[(page - 1) * 26:page * 26], 'pages': max(1, (len(rows) + 25)//26)}
            if name not in FAILED:
                data['total'] = len(rows)
            return httpx.Response(200, json={'code': 200, 'params': data})
        client_type = httpx.AsyncClient
        def fixture_client(*args, **kwargs):
            kwargs['transport'] = httpx.MockTransport(respond)
            return client_type(*args, **kwargs)
        scheduler_type = module._IcpProxyPoolScheduler
        class Scheduler(scheduler_type):
            def __init__(self, routes, limit, *args, **kwargs):
                # Exclude network pace/waits on both sides: local-data-access measurement only.
                kwargs.update(pause_seconds=0, min_interval_seconds=0)
                super().__init__(routes, 1000000, **kwargs)
        restore_seconds = 0.0
        restore_type = module._restore_icp_cache
        async def restore(*args):
            nonlocal restore_seconds
            start = time.perf_counter()
            result = await restore_type(*args)
            restore_seconds += time.perf_counter() - start
            return result
        with (patch.object(module.settings, 'miit_api_url', 'http://fixture.test'),
              patch.object(module.settings, 'icp_probe_enabled', False),
              patch.object(module.settings, 'icp_lane_adaptive', False),
              patch.object(module, 'ICP_WARMUP_ENABLED', False),
              patch.object(module, 'ICP_COMPANY_RETRY_BACKOFF_SECONDS', 0),
              patch.object(module, '_IcpProxyPoolScheduler', Scheduler),
              patch.object(module.httpx, 'AsyncClient', fixture_client),
              patch.object(module, '_restore_icp_cache', restore)):
            start = time.perf_counter()
            if scenario == 'restore':
                await store.register_icp_companies(run_id, NAMES)
                hits, misses = await module._restore_icp_cache(store, run_id, NAMES)
                assert hits == NAMES[:1042] and misses == FAILED
            else:
                # 4x repeated occurrences model shared subjects in investment paths.
                names = NAMES * 4 if scenario == 'duplicates' else NAMES
                errors = await module.collect_icp(store, run_id, names)
                assert errors and '239' in errors[0], errors
            elapsed = time.perf_counter() - start
        counts = dict(profile.counts)
        seconds = dict(profile.seconds)
        store.pool = pool
        subjects = [dict(row) for row in await pool.fetch('''SELECT company_name,status,record_count,
             reported_total,attempts,page_requests,reason,from_cache FROM icp_company_queries
             WHERE run_id=$1 ORDER BY company_name''', run_id)]
        results = [dict(row) for row in await pool.fetch('''SELECT payload,raw_payload FROM results
             WHERE run_id=$1 AND category='icp' ORDER BY payload::text''', run_id)]
        cache = [dict(row) for row in await pool.fetch('''SELECT company_name,rows,reported_total,saved_total,
             complete,query_version,extract(epoch FROM expires_at-checked_at)::int ttl
             FROM icp_company_cache ORDER BY company_name''')]
        states = await store.icp_company_states(run_id)
        assert states == dict(total=1281, pending=239 if scenario == 'restore' else 0,
                             complete=142, zero=900, failed=0 if scenario == 'restore' else 239, unknown=0), states
        assert len(cache) == 1042
        assert not set(FAILED) & {item['company_name'] for item in cache}
        assert all(item['ttl'] == (86400 if item['reported_total'] else 21600) for item in cache)
        assert len(results) == sum(len(rows_for(name)) for name in FOUND)
        digest = lambda value: hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        return dict(seconds=elapsed, restore_seconds=restore_seconds, sql_count=sum(counts.values()),
                    sql=counts, sql_client_seconds=seconds, requests=sum(requests.values()),
                    unique_requested_subjects=len(requests), fixture_wait_sum_seconds=wait_seconds,
                    states=states, subjects_hash=digest(subjects), results_hash=digest(results), cache_hash=digest(cache))
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{schema}" CASCADE')
        await admin.close()


async def main(args):
    target = urlsplit(URL)
    if (target.scheme not in {'postgres', 'postgresql'}
            or target.hostname not in {'127.0.0.1', '::1', 'localhost'}
            or not target.path.endswith('_test') or target.query):
        raise SystemExit('WORKBENCH_TEST_DATABASE_URL must be a loopback *_test URL without query parameters')
    baseline = load_baseline(args.baseline, 'backend/app/miit.py', 'icp_profile_old_miit')
    repository = load_baseline(args.baseline, 'backend/app/repository.py', 'icp_profile_old_repository')
    modules = [('before', baseline, repository.Repository)]
    if not args.baseline_only:
        modules.append(('after', miit, Repository))
    output = dict(baseline=args.baseline, candidate=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
                  candidate_dirty=bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)),
                  candidate_source_sha256={path: hashlib.sha256((ROOT/path).read_bytes()).hexdigest()
                      for path in ('backend/app/miit.py', 'backend/app/repository.py')},
                  fixture=dict(subjects=1281, depth=3, found=142, zero=900, failed=239,
                               found_records=392, routes=40, pool_min=4, pool_max=10,
                               application_sql_only=True, fsync=True, fixture_delay_seconds=args.delay,
                               network='MockTransport, local scheduling waits excluded equally'), samples={})
    for scenario in args.scenarios:
        output['samples'][scenario] = {}
        runs = {label: [] for label, *_ in modules}
        for repeat in range(args.repeats):
            # Alternate paired order to avoid consistently favoring a warmed host.
            for label, module, repository_type in (modules if repeat % 2 == 0 else list(reversed(modules))):
                sample = await one(module, repository_type, scenario, args.delay)
                runs[label].append(sample)
                print(scenario, label, repeat + 1, sample['seconds'], flush=True)
        for label, module, repository_type in modules:
            samples = runs[label]
            output['samples'][scenario][label] = dict(
                median_seconds=statistics.median(x['seconds'] for x in samples),
                median_restore_seconds=statistics.median(x['restore_seconds'] for x in samples),
                median_sql_client_seconds={key: statistics.median(x['sql_client_seconds'].get(key,0) for x in samples)
                                           for key in samples[0]['sql']},
                samples=samples)
            print(scenario, label, output['samples'][scenario][label]['median_seconds'], samples[0]['sql'], flush=True)
        if not args.baseline_only:
            reference = runs['before'][0]
            for samples in runs.values():
                for sample in samples:
                    for key in ('states','subjects_hash','results_hash','cache_hash','requests','unique_requested_subjects'):
                        assert reference[key] == sample[key], (scenario, key)
    Path(args.output).write_text(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--baseline', default='9ace148')
    parser.add_argument('--baseline-only', action='store_true')
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--delay', type=float, default=0)
    parser.add_argument('--scenarios', nargs='+', choices=('restore', 'cold', 'mixed', 'duplicates'),
                        default=['restore', 'cold', 'mixed', 'duplicates'])
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    if args.repeats < 1 or args.delay < 0:
        parser.error('--repeats must be positive and --delay must be nonnegative')
    logging.disable(logging.CRITICAL)
    asyncio.run(main(args))
