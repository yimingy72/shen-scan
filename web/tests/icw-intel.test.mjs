import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import { createSseParser, IcwApiClient, IcwApiError } from '../../.cache/platform-auth-api/intel/icwApi.js'
import {
  buildQuerySheets,
  buildSubdomainSheets,
  buildWorkbookXml,
  exportPlan,
  safeExportFilename,
} from '../../.cache/platform-auth-api/intel/icwExport.js'
import {
  filterAndSortInvestments,
  formatHoldingPercent,
  investmentTree,
  isHoldingUnknown,
  parseDomains,
} from '../../.cache/platform-auth-api/intel/icwFormatters.js'
import { buildAppHash, isIntelPage, parseAppHash } from '../../.cache/platform-auth-api/intel/route.js'

const originalFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = originalFetch
})

test('createSseParser handles split chunks, comments, CRLF, multi-line data, and event IDs', () => {
  const parser = createSseParser()
  const frames = [
    ...parser.feed(': keepalive\r\nid: 10:20\r\nevent: del'),
    ...parser.feed('ta\r\ndata: {"part":1,\r\ndata: "ok":true}\r\n\r\n'),
    ...parser.feed('id: 11:21\nevent: progress\ndata: {"status":"running"}\n\n'),
    ...parser.feed('event: done\ndata: {"status":"succeeded"}'),
    ...parser.flush(),
  ]

  assert.equal(frames.length, 3)
  assert.deepEqual(frames[0], {
    id: '10:20',
    event: 'delta',
    data: '{"part":1,\n"ok":true}',
  })
  assert.deepEqual(frames[1], {
    id: '11:21',
    event: 'progress',
    data: '{"status":"running"}',
  })
  assert.deepEqual(frames[2], {
    id: '11:21',
    event: 'done',
    data: '{"status":"succeeded"}',
  })
})

test('IcwApiClient.streamSse sends cookie credentials, X-Requested-With, Last-Event-ID, and supports abort cleanup', async () => {
  const received = []
  let capturedInit

  globalThis.fetch = async (url, init) => {
    assert.equal(url, '/api/icw/collection-runs/run-1/events?relationship_cursor=1&result_cursor=2')
    capturedInit = init
    const encoder = new TextEncoder()
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode('id: 3:4\nevent: delta\ndata: {"relationship_cursor":3,"result_cursor":4,"investments":[],"icp_records":[]}\n\n'))
        controller.enqueue(encoder.encode('id: 3:4\nevent: done\ndata: {"status":"succeeded"}\n\n'))
        controller.close()
      },
    })
    return new Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'text/event-stream' },
    })
  }

  const client = new IcwApiClient('/api/icw')
  const controller = new AbortController()
  let opened = false
  const result = await client.streamSse(client.collectionEventPath('run-1', 1, 2), {
    lastEventId: '1:2',
    signal: controller.signal,
    onOpen: () => {
      opened = true
    },
    onEvent: (frame) => received.push(frame),
  })

  assert.equal(opened, true)
  assert.equal(capturedInit.credentials, 'same-origin')
  assert.equal(capturedInit.headers['X-Requested-With'], 'XMLHttpRequest')
  assert.equal(capturedInit.headers['Last-Event-ID'], '1:2')
  assert.equal(result.lastEventId, '3:4')
  assert.equal(received.length, 2)
  assert.equal(received[0].event, 'delta')
  assert.equal(received[1].event, 'done')

  // Verify AbortController cleanup aborts an open stream and cancels the underlying reader
  const abortController = new AbortController()
  let cancelledOpenStream = false
  globalThis.fetch = async () => {
    const encoder = new TextEncoder()
    const stream = new ReadableStream({
      start(streamController) {
        streamController.enqueue(encoder.encode('id: 1\nevent: progress\ndata: {"status":"running"}\n\n'))
      },
      cancel() {
        cancelledOpenStream = true
      },
    })
    return new Response(stream, {
      status: 200,
      headers: { 'Content-Type': 'text/event-stream' },
    })
  }
  await assert.rejects(
    client.streamSse('/subdomain-runs/run-2/events?after_seq=0', {
      signal: abortController.signal,
      onEvent: () => {
        abortController.abort()
      },
    }),
    { name: 'AbortError' },
  )
  assert.equal(cancelledOpenStream, true)
})

test('IcwApiClient triggers session invalidation once on 401 and disposes client', async () => {
  let expired = 0
  const client = new IcwApiClient('/api/icw', () => {
    expired += 1
  })
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 })

  await assert.rejects(
    client.getOverview(),
    (err) => err instanceof IcwApiError && err.status === 401,
  )
  assert.equal(expired, 1)
  assert.equal(client.signal.aborted, true)
})

test('icwExport generates complete and partial/snapshot Excel XML workbooks cleanly', () => {
  assert.equal(exportPlan('succeeded').mode, 'complete')
  assert.equal(exportPlan('succeeded').partial, false)
  assert.equal(exportPlan('running').mode, 'snapshot')
  assert.equal(exportPlan('running').partial, true)
  assert.equal(exportPlan('partial').mode, 'partial')
  assert.equal(exportPlan('failed').partial, true)
  assert.equal(safeExportFilename('a/b:c*?"<>|'), 'a_b_c______')

  const querySheets = buildQuerySheets({
    run: {
      id: 'run-1',
      keyword: '示例<科技>',
      provider: 'tianyancha',
      providers: ['tianyancha'],
      depth: 2,
      holding_percent: 0,
      include_branches: false,
      fields: ['invest'],
      status: 'succeeded',
      attempts: 1,
      progress: 2,
      icp_cache_hits: 0,
      icp_live_queries: 1,
      created_at: '2026-12-14T00:00:00Z',
    },
    investments: [
      {
        parent_name: '示例母公司',
        child_name: '未知持股子公司',
        holding_percent: null,
        holding_unknown: true,
        depth: 1,
        source: 'tianyancha',
      },
      {
        parent_name: '示例母公司',
        child_name: '全资子公司',
        holding_percent: 100,
        holding_unknown: false,
        depth: 1,
        source: 'tianyancha',
      },
    ],
    shareholders: [],
    icp_records: [
      {
        unit_name: '示例母公司',
        main_licence: '京ICP备20260001号',
        service_licence: '京ICP备20260001号-1',
        domain: 'example.com',
        nature_name: '企业',
        update_time: '2026-12-10',
        source: 'ICP备案',
      },
    ],
    source_errors: [],
    unknown_holding_percent_count: 1,
    relationship_cursor: 2,
    result_cursor: 1,
  })

  const completeXml = buildWorkbookXml(querySheets, { partial: false, mode: 'complete' })
  assert.match(completeXml, /<Worksheet ss:Name="对外投资">/)
  assert.match(completeXml, /<Worksheet ss:Name="ICP备案">/)
  assert.doesNotMatch(completeXml, /<Worksheet ss:Name="导出说明">/)
  assert.match(completeXml, /比例未知/)
  assert.match(completeXml, /100%/)
  assert.match(completeXml, /#EEF2FF/)

  const subdomainSheets = buildSubdomainSheets([
    {
      id: 1,
      run_id: 'sub-1',
      stream_seq: 1,
      root_domain: 'example.com',
      hostname: 'api.example.com',
      ips: ['203.0.113.10'],
      canonical_name: 'cdn.example.net',
      dns_status: 'resolved',
      wildcard: true,
      http_url: 'https://api.example.com',
      http_status: 200,
      title: 'API & Docs',
      sources: ['crtsh', 'fofa'],
      discovered_at: '2026-12-14T00:00:00Z',
    },
  ])
  const snapshotXml = buildWorkbookXml(subdomainSheets, {
    partial: true,
    status: 'running',
    mode: 'snapshot',
  })
  assert.match(snapshotXml, /<Worksheet ss:Name="导出说明">/)
  assert.match(snapshotXml, /运行中快照/)
  assert.match(snapshotXml, /API &amp; Docs/)
  assert.match(snapshotXml, /<ss:Data ss:Type="Number">200<\/ss:Data>/)
})

test('unknown holding-percent rendering, filtering, tree construction, and domain parsing behave deterministically', () => {
  assert.equal(formatHoldingPercent(null), '比例未知')
  assert.equal(formatHoldingPercent(undefined), '比例未知')
  assert.equal(formatHoldingPercent(''), '比例未知')
  assert.equal(formatHoldingPercent(0, 2, true), '比例未知')
  assert.equal(formatHoldingPercent(0, 2, false), '0%')
  assert.equal(formatHoldingPercent(51.5), '51.5%')
  assert.equal(isHoldingUnknown({ holding_percent: null, holding_unknown: false }), true)
  assert.equal(isHoldingUnknown({ holding_percent: 25, holding_unknown: true }), true)
  assert.equal(isHoldingUnknown({ holding_percent: 0, holding_unknown: false }), false)

  const investments = [
    { parent_name: 'A集团', child_name: 'B公司', holding_percent: null, holding_unknown: true, depth: 1, source: 'tianyancha' },
    { parent_name: 'B公司', child_name: 'C科技', holding_percent: 60, holding_unknown: false, depth: 2, source: 'tianyancha' },
    { parent_name: 'A集团', child_name: 'D公司', holding_percent: 15, holding_unknown: false, depth: 1, source: 'tianyancha' },
  ]
  assert.equal(filterAndSortInvestments(investments, { holdingFilter: 'unknown' }).length, 1)
  assert.equal(filterAndSortInvestments(investments, { holdingFilter: '51' }).length, 1)
  assert.equal(filterAndSortInvestments(investments, { depthFilter: '2' })[0].child_name, 'C科技')

  const tree = investmentTree(investments)
  assert.equal(tree.length, 2)
  assert.equal(tree[0].children?.length, 1)
  assert.equal(tree[0].children?.[0].child_name, 'C科技')

  const parsed = parseDomains('*.Example.COM, https://sub.example.org/\n127.0.0.1\nexample.com')
  assert.deepEqual(parsed.domains, ['example.com', 'sub.example.org'])
  assert.equal(parsed.duplicates, 1)
  assert.equal(parsed.invalid.length, 1)
})

test('route parsing and building covers all 8 Intel and Asset Discovery routes cleanly', () => {
  assert.deepEqual(parseAppHash(''), {
    page: 'runs',
    runId: '',
    intelKind: 'collection',
    intelId: '',
    infraTab: 'proxies',
    query: '',
  })
  assert.equal(parseAppHash('#results?run=run-42').runId, 'run-42')
  assert.equal(parseAppHash('#intel-overview').page, 'intel-overview')
  assert.equal(parseAppHash('#intel-tasks?status=running&kind=subdomain').page, 'intel-tasks')
  assert.deepEqual(parseAppHash('#intel-detail?kind=subdomain&id=abc-123'), {
    page: 'intel-detail',
    runId: '',
    intelKind: 'subdomain',
    intelId: 'abc-123',
    infraTab: 'proxies',
    query: 'kind=subdomain&id=abc-123',
  })
  assert.equal(parseAppHash('#intel-infra?tab=sources').infraTab, 'sources')
  assert.equal(isIntelPage('intel-overview'), true)
  assert.equal(isIntelPage('runs'), false)
  assert.equal(
    buildAppHash('intel-detail', { intelKind: 'collection', intelId: 'run-9' }),
    '#intel-detail?kind=collection&id=run-9',
  )
  assert.equal(buildAppHash('results', { runId: 'r1' }), '#results?run=r1')
  assert.equal(buildAppHash('intel-infra', { infraTab: 'sources' }), '#intel-infra?tab=sources')
})
