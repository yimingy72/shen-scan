"""Subject outcomes and retry snapshots; real isolated PostgreSQL, no upstream requests."""
import asyncio
import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import httpx
import pytest
import pytest_asyncio

from app import miit, worker
from app.collector import RunSpec
from app.repository import Repository, _init_connection


@pytest_asyncio.fixture
async def repo():
    url = os.getenv('WORKBENCH_TEST_DATABASE_URL','')
    if not url:
        pytest.skip('set WORKBENCH_TEST_DATABASE_URL to an isolated *_test database')
    assert urlsplit(url).path.endswith('_test')
    schema = 'subjects_test_'+uuid4().hex
    admin = await asyncpg.connect(url)
    await admin.execute(f'CREATE SCHEMA "{schema}"')
    pool = await asyncpg.create_pool(url,min_size=1,max_size=4,init=_init_connection,
                                   server_settings={'search_path':schema})
    store = Repository(pool,Path(__file__).parents[1]/'migrations')
    await store.migrate()
    try:
        yield store
    finally:
        await pool.close()
        await admin.execute(f'DROP SCHEMA "{schema}" CASCADE')
        await admin.close()


async def run(store):
    run_id = await store.create_run({'keyword':'授权企业','depth':3,'holding_percent':100,
                                    'include_branches':False,'providers':['tianyancha'],'fields':['invest']})
    await store.start_sync(run_id)
    return run_id


@pytest.mark.asyncio
async def test_all_subjects_are_paginated_without_losing_zero_results(repo):
    run_id = await run(repo)
    names = [f'公司{i:03}' for i in range(271)]
    await repo.register_icp_companies(run_id,names)
    await repo.update_icp_company(run_id,names[0],'complete',record_count=0,reported_total=0)
    await repo.update_icp_company(run_id,names[1],'complete',record_count=2,reported_total=2)
    await repo.update_icp_company(run_id,names[2],'incomplete',reason='等待恢复',page_requests=1)
    pages = [await repo.icp_companies(run_id,'missing',80,offset) for offset in range(0,271,80)]
    assert pages[0]['total']==270
    all_names = [row['company_name'] for page in pages for row in page['items']]
    assert len(all_names)==len(set(all_names))==270
    assert names[1] not in all_names
    assert (await repo.icp_companies(run_id,'empty',20,0))['items'][0]['company_name']==names[0]
    counts = pages[0]['counts']
    assert {key: counts[key] for key in ('all_count','pending_count','empty_count','found_count')} == {
        'all_count':271,'pending_count':269,'empty_count':1,'found_count':1}
    # The four final states are exclusive and add up to the same total.
    assert (counts['pending_state_count']+counts['complete_state_count']
            +counts['zero_state_count']+counts['failed_state_count']
            +counts['unknown_state_count']) == counts['all_count'] == 271
    assert counts['failed_state_count']==1 and counts['zero_state_count']==1


@pytest.mark.asyncio
async def test_subject_states_are_exclusive_and_follow_the_last_attempt(repo):
    run_id = await run(repo)
    await repo.register_icp_companies(run_id,['有备案','无备案','失败','待查'])
    await repo.update_icp_company(run_id,'有备案','complete',record_count=2,reported_total=2)
    await repo.update_icp_company(run_id,'无备案','complete',record_count=0,reported_total=0)
    await repo.update_icp_company(run_id,'失败','incomplete',reason='二轮重试仍失败',page_requests=1)
    assert await repo.icp_company_states(run_id) == {
        'total':4,'pending':1,'complete':1,'zero':1,'failed':1,'unknown':0,
    }
    # A successful retry must move the subject out of the failed bucket.
    await repo.update_icp_company(run_id,'失败','complete',record_count=1,reported_total=1)
    states = await repo.icp_company_states(run_id)
    assert states['failed']==0 and states['complete']==2
    assert sum(states[key] for key in ('pending','complete','zero','failed','unknown'))==states['total']


@pytest.mark.asyncio
async def test_retry_preserves_original_and_replaces_only_selected_subject_results(repo,monkeypatch):
    run_id = await run(repo)
    await repo.register_icp_companies(run_id,['已完成','待补查','无备案'])
    await repo.update_icp_company(run_id,'已完成','complete',record_count=1,reported_total=1)
    await repo.update_icp_company(run_id,'待补查','incomplete',record_count=1,reported_total=2)
    await repo.update_icp_company(run_id,'无备案','complete',record_count=0,reported_total=0)
    parent,child = await repo.upsert_entities([('test','1','已完成',{}),('test','2','待补查',{})])
    await repo.pool.execute("""INSERT INTO relationships(run_id,parent_entity_id,child_entity_id,relation_type,depth,source_url)
        VALUES($1,$2,$3,'invest',1,'https://source.test')""",run_id,parent,child)
    for name in ('已完成','待补查'):
        await miit._save_icp_page(repo,run_id,name,[{'unitName':name,'mainLicence':name,'domain':name+'.test'}],set())
    await repo.finish(run_id,'partial','ICP备案未完成')
    original = dict(await repo.get_run(run_id))
    first,second = await asyncio.gather(repo.create_icp_retry(run_id,['待补查']),repo.create_icp_retry(run_id,['待补查']))
    assert first==second
    snapshot = await repo.get_run(first)
    assert snapshot['icp_retry_names']==['待补查'] and snapshot['icp_retry_of']==run_id
    rels,rows = await repo.all_collection_rows(first)
    assert len(rels)==1 and [row['payload']['requested_company_name'] for row in rows]==['已完成']
    assert dict(await repo.get_run(run_id))==original
    claimed = await repo.claim_run(120)
    assert claimed['id']==first
    calls=[]
    async def collect(store,job_id,names,*,force_live):
        calls.append((names,force_live))
        await store.update_icp_company(job_id,'待补查','complete',record_count=0,reported_total=0)
        return []
    async def forbidden(*args,**kwargs):
        pytest.fail('ICP retry must not rediscover investments')
    monkeypatch.setattr(worker,'collect_icp',collect)
    monkeypatch.setattr(worker,'collect_run',forbidden)
    spec = RunSpec(id=first,keyword='授权企业',depth=3,holding_percent=100,fields=['invest'],
                   providers=['tianyancha'],lease_id=claimed['lease_id'])
    assert await worker._collect_run_with_heartbeat(repo,spec,[],icp_names=['待补查'])==[]
    assert calls==[(['待补查'],True)]


@pytest.mark.asyncio
async def test_retry_validates_scope_and_includes_successful_zero_in_default(repo):
    run_id = await run(repo)
    await repo.register_icp_companies(run_id,['有备案','无备案','未查询'])
    await repo.update_icp_company(run_id,'有备案','complete',record_count=1,reported_total=1)
    await repo.update_icp_company(run_id,'无备案','complete',record_count=0,reported_total=0)
    await repo.finish(run_id,'partial')
    with pytest.raises(ValueError,match='本任务'):
        await repo.create_icp_retry(run_id,['其它公司'])
    child = await repo.create_icp_retry(run_id)
    assert set((await repo.get_run(child))['icp_retry_names'])=={'无备案','未查询'}


@pytest.mark.asyncio
async def test_live_collection_persists_zero_and_incomplete_without_using_cache_on_retry(repo,monkeypatch):
    run_id = await run(repo)
    proxy = await repo.create_manual_proxy(scheme='http',host='proxy.test',port=8080,username='',password='',enabled=True)
    await repo.record_manual_proxy_probe(proxy['id'],success=True,latency_ms=1,error='')
    await repo.upsert_icp_company_cache('无备案',[{'domain':'stale.test'}],1,miit.ICP_CACHE_VERSION,3600)
    async def page(client,name,page,**kwargs):
        return {'rows':[],'pages':1,'total':0} if name=='无备案' else {
            'rows':[{'domain':'partial.test','unitName':name}],'pages':1,'total':None}
    monkeypatch.setattr(miit,'_fetch_page',page)
    monkeypatch.setattr(miit,'ICP_COMPANY_MAX_ATTEMPTS',1)
    monkeypatch.setattr(miit.settings, "icp_proxy_request_gap_seconds", 0)
    result = await miit.collect_icp(repo,run_id,['无备案','缺页'],force_live=True)
    assert result
    states = {row['company_name']:row for row in (await repo.icp_companies(run_id,'all',20,0))['items']}
    assert states['无备案']['status']=='complete' and states['无备案']['record_count']==0
    assert states['无备案']['reported_total']==0 and not states['无备案']['from_cache']
    assert states['缺页']['status']=='incomplete' and 'total' in states['缺页']['reason']
    assert states['缺页']['record_count']==1


@pytest.mark.asyncio
async def test_subject_api_filters_and_retry_validation_without_live_worker(repo,monkeypatch):
    from app import main
    monkeypatch.setattr(main,'current_repo',lambda:repo)
    run_id=await run(repo)
    proxy=await repo.create_manual_proxy(scheme='socks5',host='proxy.test',port=1080,username='',password='',enabled=True)
    await repo.record_manual_proxy_probe(proxy['id'],success=True,latency_ms=1,error='')
    await repo.register_icp_companies(run_id,['未完成','已完成'])
    await repo.update_icp_company(run_id,'已完成','complete',record_count=0,reported_total=0)
    await repo.finish(run_id,'partial','天眼查：来源提示；ICP备案：未完成；公司具体错误')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),base_url='http://test') as client:
        detail=await client.get(f'/api/v1/queries/{run_id}')
        assert detail.json()['source_errors']==['天眼查：来源提示']
        page=await client.get(f'/api/v1/collection-runs/{run_id}/icp-companies?view=pending&limit=1')
        assert page.status_code==200 and page.json()['total']==1
        assert page.json()['items'][0]['company_name']=='未完成'
        invalid=await client.post(f'/api/v1/collection-runs/{run_id}/retry-icp',json={'company_names':['未授权的新公司']})
        assert invalid.status_code==409
        child=await client.post(f'/api/v1/collection-runs/{run_id}/retry-icp',json={'company_names':['未完成']})
        assert child.status_code==201 and child.json()['icp_retry_of']==str(run_id)
        assert child.json()['status']=='queued'


@pytest.mark.asyncio
async def test_cached_subject_batch_matches_individual_writes_and_preserves_attempts(repo):
    before, after = await run(repo), await run(repo)
    for run_id in (before, after):
        await repo.register_icp_companies(run_id, ['有备案', '无备案', '未命中'])
        await repo.update_icp_company(run_id, '有备案', 'incomplete', record_count=1,
                                      reported_total=3, attempts=2, page_requests=5, reason='缺页')
        await repo.update_icp_company(run_id, '无备案', 'running', attempts=1)
    counts = [('有备案', 2), ('无备案', 0), ('未注册', 1)]
    for name, count in counts:
        await repo.update_icp_company(before, name, 'complete', record_count=count,
                                      reported_total=count, from_cache=True)
    await repo.complete_cached_icp_companies(after, [*counts, counts[0]])
    async def snapshot(run_id):
        return [dict(row) for row in await repo.pool.fetch(
            '''SELECT company_name,status,record_count,reported_total,attempts,page_requests,reason,from_cache
                 FROM icp_company_queries WHERE run_id=$1 ORDER BY company_name''', run_id)]
    assert await snapshot(before) == await snapshot(after)
    states = {row['company_name']: row for row in await snapshot(after)}
    assert states['有备案']['attempts'] == 2 and states['有备案']['page_requests'] == 5
    assert states['有备案']['reason'] == '' and states['无备案']['reported_total'] == 0
    assert states['未命中']['status'] == 'pending'


@pytest.mark.asyncio
async def test_cache_restore_1281_subjects_batches_only_verified_hits(repo, monkeypatch):
    import json
    names = [f'夹具主体{i:04}' for i in range(1281)]
    found, zero, failed = names[:142], names[142:1042], names[1042:]
    run_id = await run(repo)
    await repo.register_icp_companies(run_id, names)
    snapshots = [[{'domain': f'{i}.fixture.test', 'unitName': name, 'mainId': f'main-{i}'}]
                 if i < 142 else [] for i, name in enumerate(names[:1042])]
    await repo.pool.execute('''INSERT INTO icp_company_cache
        (company_name,rows,reported_total,saved_total,complete,query_version,expires_at)
        SELECT name,rows::jsonb,n,n,TRUE,$4,now()+interval '1 hour'
          FROM unnest($1::text[],$2::text[],$3::int[]) AS t(name,rows,n)''',
        names[:1042], [json.dumps(rows) for rows in snapshots],
        [len(rows) for rows in snapshots], miit.ICP_CACHE_VERSION)
    queries = []
    pool = repo.pool
    class CountingPool:
        def __getattr__(self, key):
            return getattr(pool, key)
        async def execute(self, sql, *args):
            queries.append(sql)
            return await pool.execute(sql, *args)
    monkeypatch.setattr(repo, 'pool', CountingPool())
    hits, misses = await miit._restore_icp_cache(repo, run_id, names)
    assert hits == [*found, *zero] and misses == failed
    assert sum('INSERT INTO icp_company_queries' in query for query in queries) == 1
    assert await repo.icp_company_states(run_id) == {
        'total': 1281, 'pending': 239, 'complete': 142, 'zero': 900, 'failed': 0, 'unknown': 0,
    }
    assert await pool.fetchval("SELECT count(*) FROM results WHERE run_id=$1 AND category='icp'", run_id) == 142
    assert await pool.fetchval('SELECT count(*) FROM icp_company_cache') == 1042


@pytest.mark.asyncio
async def test_cache_restore_preserves_expiry_and_rejects_incomplete_proofs(repo):
    run_id = await run(repo)
    names = ['有效', '零结果', '已过期', '到期边界', '旧版本', '超额', '重复记录', '不完整', '非记录']
    row = {'domain': 'fixture.test', 'mainId': 'fixture-main'}
    for name in names:
        rows = [] if name == '零结果' else [row]
        await repo.upsert_icp_company_cache(name, rows, len(rows), miit.ICP_CACHE_VERSION, 3600)
    await repo.pool.execute("UPDATE icp_company_cache SET expires_at=now()-interval '1 second' WHERE company_name='已过期'")
    # now() is fixed inside a transaction, so expires_at == now() is an exact boundary.
    async with repo.pool.acquire() as connection:
        async with connection.transaction():
            await connection.execute("UPDATE icp_company_cache SET expires_at=now() WHERE company_name='到期边界'")
            assert not await Repository(connection, None).get_icp_company_caches(['到期边界'], miit.ICP_CACHE_VERSION)
    await repo.pool.execute("UPDATE icp_company_cache SET query_version='old' WHERE company_name='旧版本'")
    await repo.pool.execute("UPDATE icp_company_cache SET saved_total=2 WHERE company_name='超额'")
    await repo.pool.execute("UPDATE icp_company_cache SET rows=rows||rows,reported_total=2,saved_total=2 WHERE company_name='重复记录'")
    await repo.pool.execute("UPDATE icp_company_cache SET complete=FALSE WHERE company_name='不完整'")
    await repo.pool.execute("UPDATE icp_company_cache SET rows='[null]'::jsonb WHERE company_name='非记录'")
    caches_before = await repo.pool.fetch('SELECT * FROM icp_company_cache ORDER BY company_name')
    hits, misses = await miit._restore_icp_cache(repo, run_id, names)
    assert hits == names[:2] and misses == names[2:]
    assert await repo.pool.fetch('SELECT * FROM icp_company_cache ORDER BY company_name') == caches_before
    assert await repo.pool.fetchval('SELECT count(*) FROM icp_company_queries WHERE run_id=$1', run_id) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('state_batch_failure', [False, True])
async def test_cache_restore_fallback_never_completes_a_failed_result_write(repo, monkeypatch, state_batch_failure):
    run_id = await run(repo)
    names = ['成功', '零结果', '落库失败']
    await repo.register_icp_companies(run_id, names)
    for name in names:
        rows = [] if name == '零结果' else [{'domain': name+'.fixture.test'}]
        await repo.upsert_icp_company_cache(name, rows, len(rows), miit.ICP_CACHE_VERSION, 3600)
    save_page = miit._save_icp_page
    async def fail_batch(*args):
        raise RuntimeError('injected batch failure')
    async def save_one(store, job, name, *args):
        if name == '落库失败':
            raise RuntimeError('injected subject failure')
        await save_page(store, job, name, *args)
    batches = []
    record_cached = repo.complete_cached_icp_companies
    async def record_batch(job, companies):
        batches.append(companies)
        if state_batch_failure:
            raise RuntimeError('injected state batch failure')
        await record_cached(job, companies)
    monkeypatch.setattr(miit, '_save_icp_pages', fail_batch)
    monkeypatch.setattr(miit, '_save_icp_page', save_one)
    # An unavailable batch state write must retain the previous individual path.
    monkeypatch.setattr(repo, 'complete_cached_icp_companies', record_batch)
    hits, misses = await miit._restore_icp_cache(repo, run_id, names)
    assert batches == [[('成功', 1), ('零结果', 0)]]
    assert hits == ['成功', '零结果'] and misses == ['落库失败']
    states = {row['company_name']: row for row in await repo.pool.fetch(
        'SELECT * FROM icp_company_queries WHERE run_id=$1', run_id)}
    assert states['成功']['status'] == states['零结果']['status'] == 'complete'
    assert states['成功']['from_cache'] and states['零结果']['reported_total'] == 0
    assert states['落库失败']['status'] == 'pending' and not states['落库失败']['from_cache']


@pytest.mark.asyncio
async def test_cache_replay_and_forced_retry_keep_failure_ttl_and_duplicate_semantics(repo, monkeypatch):
    from collections import Counter
    from proxy_helpers import proxy_config
    calls = Counter()
    async def config():
        return proxy_config()
    async def page(_client, name, _page, **kwargs):
        calls[name] += 1
        if name == '失败':
            return {'rows': [], 'pages': 1, 'total': None}
        rows = [{'domain': 'fixture.test', 'mainId': 'fixture-main'}] if name == '有备案' else []
        return {'rows': rows, 'pages': 1, 'total': len(rows)}
    monkeypatch.setattr(repo, 'get_runtime_config', config)
    monkeypatch.setattr(miit, '_fetch_page', page)
    monkeypatch.setattr(miit, 'ICP_WARMUP_ENABLED', False)
    monkeypatch.setattr(miit, 'ICP_COMPANY_MAX_ATTEMPTS', 2)
    monkeypatch.setattr(miit, 'ICP_COMPANY_RETRY_ROUNDS', 1)
    monkeypatch.setattr(miit, 'ICP_COMPANY_RETRY_BACKOFF_SECONDS', 0)
    monkeypatch.setattr(miit.settings, 'icp_proxy_request_gap_seconds', 0)
    monkeypatch.setattr(miit.settings, 'icp_cache_ttl_hours', 24)
    monkeypatch.setattr(miit.settings, 'icp_zero_cache_ttl_hours', 6)
    names = ['有备案', '无备案', '失败'] * 4
    first = await run(repo)
    assert await miit.collect_icp(repo, first, names)
    assert calls == {'有备案': 1, '无备案': 1, '失败': 5}
    cache_before = await repo.pool.fetch('SELECT * FROM icp_company_cache ORDER BY company_name')
    assert {row['company_name'] for row in cache_before} == {'有备案', '无备案'}
    assert {row['company_name']: (row['expires_at']-row['checked_at']).total_seconds()
            for row in cache_before} == {'有备案': 86400, '无备案': 21600}
    second = await run(repo)
    assert await miit.collect_icp(repo, second, names)
    assert calls == {'有备案': 1, '无备案': 1, '失败': 10}
    assert await repo.pool.fetch('SELECT * FROM icp_company_cache ORDER BY company_name') == cache_before
    await repo.finish(second, 'partial')
    # Default retry selects zero + failed, keeps found results, and must ignore fresh caches.
    child = await repo.create_icp_retry(second)
    selected = (await repo.get_run(child))['icp_retry_names']
    assert set(selected) == {'无备案', '失败'}
    assert await miit.collect_icp(repo, child, selected, force_live=True)
    assert calls == {'有备案': 1, '无备案': 2, '失败': 15}
    for run_id in (first, second, child):
        states = {row['company_name']: row for row in await repo.pool.fetch(
            'SELECT * FROM icp_company_queries WHERE run_id=$1', run_id)}
        assert states['失败']['status'] == 'incomplete' and states['失败']['reported_total'] is None
        assert states['失败']['attempts'] == states['失败']['page_requests'] == 5
        assert states['无备案']['status'] == 'complete' and states['无备案']['reported_total'] == 0
        assert states['无备案']['from_cache'] == (run_id == second)
    assert not await repo.pool.fetchval("SELECT count(*) FROM icp_company_cache WHERE company_name='失败'")
