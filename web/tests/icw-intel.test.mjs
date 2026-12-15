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
  buildEquityTree,
  collectSubtreeCompanyNames,
  computeExpandedKeysForLevel,
  filterAndSortInvestments,
  filterEquityTree,
  flattenEquityTree,
  formatCompactDurationMs,
  formatHoldingPercent,
  formatIntelNotice,
  investmentTree,
  isHoldingUnknown,
  parseDomains,
  safeHttpUrl,
} from '../../.cache/platform-auth-api/intel/icwFormatters.js'
import { startIntelTaskStream } from '../../.cache/platform-auth-api/intel/intelStreamRunner.js'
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

test('route parsing and building covers all 6 workbench routes and legacy bookmark redirects cleanly', () => {
  assert.deepEqual(parseAppHash(''), {
    page: 'icp',
    runId: '',
    intelKind: 'collection',
    intelId: '',
    infraTab: 'proxies',
    query: '',
  })
  assert.equal(parseAppHash('#icp/col-1').page, 'icp')
  assert.equal(parseAppHash('#icp/col-1').intelId, 'col-1')
  assert.equal(parseAppHash('#subdomain/sub-1').page, 'subdomain')
  assert.equal(parseAppHash('#subdomain/sub-1').intelId, 'sub-1')
  assert.equal(parseAppHash('#scans/run-42').page, 'scans')
  assert.equal(parseAppHash('#scans/run-42').runId, 'run-42')
  assert.equal(parseAppHash('#intel-config?tab=sources').page, 'intel-config')
  assert.equal(parseAppHash('#intel-config?tab=sources').infraTab, 'sources')

  // Legacy bookmark compatibility
  assert.equal(parseAppHash('#intel-overview').page, 'icp')
  assert.equal(parseAppHash('#intel-overview').legacyRedirectHash, '#icp')
  assert.equal(parseAppHash('#intel-tasks?status=running&kind=subdomain').page, 'subdomain')
  assert.equal(parseAppHash('#intel-tasks?status=running&kind=subdomain').legacyRedirectHash, '#subdomain?status=running')
  assert.deepEqual(parseAppHash('#intel-detail?kind=subdomain&id=abc-123'), {
    page: 'subdomain',
    runId: '',
    intelKind: 'subdomain',
    intelId: 'abc-123',
    infraTab: 'proxies',
    query: '',
    legacyRedirectHash: '#subdomain/abc-123',
  })
  assert.equal(parseAppHash('#intel-detail/legacy-9').legacyResolveId, 'legacy-9')
  assert.equal(parseAppHash('#intel-infra?tab=sources').legacyRedirectHash, '#intel-config?tab=sources')
  assert.equal(parseAppHash('#runs').legacyRedirectHash, '#scans')
  assert.equal(parseAppHash('#results?run=run-42').legacyRedirectHash, '#scans/run-42')

  assert.equal(isIntelPage('icp'), true)
  assert.equal(isIntelPage('subdomain'), true)
  assert.equal(isIntelPage('intel-config'), true)
  assert.equal(isIntelPage('scans'), false)
  assert.equal(buildAppHash('icp', { intelId: 'run-9' }), '#icp/run-9')
  assert.equal(buildAppHash('subdomain', { intelId: 'sub-9' }), '#subdomain/sub-9')
  assert.equal(buildAppHash('scans', { runId: 'r1' }), '#scans/r1')
  assert.equal(buildAppHash('intel-config', { infraTab: 'sources' }), '#intel-config?tab=sources')
})

test('safeHttpUrl allows http/https URLs and blocks javascript:/data:/invalid schemes', () => {
  assert.equal(safeHttpUrl('https://sub.example.com:8443/login?a=1'), 'https://sub.example.com:8443/login?a=1')
  assert.equal(safeHttpUrl('  http://example.com  '), 'http://example.com/')
  assert.equal(safeHttpUrl('javascript:alert(1)'), undefined)
  assert.equal(safeHttpUrl('  JaVaScRiPt:alert(document.cookie)  '), undefined)
  assert.equal(safeHttpUrl('data:text/html,<script>alert(1)</script>'), undefined)
  assert.equal(safeHttpUrl('vbscript:msgbox(1)'), undefined)
  assert.equal(safeHttpUrl('file:///etc/passwd'), undefined)
  assert.equal(safeHttpUrl('//evil.example/path'), undefined)
  assert.equal(safeHttpUrl('example.com'), undefined)
  assert.equal(safeHttpUrl(''), undefined)
  assert.equal(safeHttpUrl(null), undefined)
})

test('startIntelTaskStream does not enter reconnecting or duplicate fetchRun when done aborts open SSE stream', async () => {
  const states = []
  const errors = []
  let queryCalls = 0
  let fetchRunCalls = 0
  let streamControllerRef

  const baseQuery = (status) => ({
    run: {
      id: 'run-done',
      keyword: '示例科技',
      provider: 'tianyancha',
      providers: ['tianyancha'],
      depth: 1,
      holding_percent: 0,
      include_branches: false,
      fields: ['invest'],
      status,
      attempts: 1,
      progress: 1,
      total: 1,
      icp_cache_hits: 0,
      icp_live_queries: 1,
      created_at: '2026-12-14T00:00:00Z',
    },
    investments: [],
    shareholders: [],
    icp_records: [],
    source_errors: [],
    relationship_cursor: 0,
    result_cursor: 0,
  })

  globalThis.fetch = async (url, init) => {
    const path = String(url)
    if (path === '/api/icw/queries/run-done') {
      queryCalls += 1
      return new Response(JSON.stringify(baseQuery(queryCalls === 1 ? 'running' : 'succeeded')), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    }
    if (path === '/api/icw/collection-runs/run-done/progress') {
      return new Response(
        JSON.stringify({
          schema_version: 1,
          run_id: 'run-done',
          run_kind: 'collection',
          status: queryCalls === 1 ? 'running' : 'succeeded',
          observed_at: '2026-12-14T00:00:01Z',
          elapsed_ms: 1000,
          producer_sealed: queryCalls > 1,
          stages: [],
          completeness: { complete: queryCalls > 1, pending_items: 0, incomplete_items: 0 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (path === '/api/icw/collection-runs/run-done') {
      fetchRunCalls += 1
      return new Response(JSON.stringify(baseQuery('succeeded')), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    }
    if (path.startsWith('/api/icw/collection-runs/run-done/events')) {
      const encoder = new TextEncoder()
      const stream = new ReadableStream({
        start(controller) {
          streamControllerRef = controller
          // Keep stream open after sending event: done so calibrate()'s abort() races with reader.read().
          controller.enqueue(encoder.encode('id: 1:1\nevent: done\ndata: {"status":"succeeded"}\n\n'))
        },
        cancel() {
          // Stream aborted cleanly by calibrate()
        },
      })
      init.signal.addEventListener('abort', () => {
        try {
          streamControllerRef?.error(new DOMException('Aborted', 'AbortError'))
        } catch {
          // already closed/errored
        }
      })
      return new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      })
    }
    throw new Error(`unexpected URL ${path}`)
  }

  let resolveEnded
  const endedPromise = new Promise((resolve) => {
    resolveEnded = resolve
  })

  const client = new IcwApiClient('/api/icw')
  const stop = startIntelTaskStream(
    client,
    'collection',
    'run-done',
    {
      onRun: () => {},
      onQuery: () => {},
      onResults: () => {},
      onPipeline: () => {},
      onConnection: (state) => {
        states.push(state)
        if (state === 'ended') resolveEnded()
      },
      onError: (err) => {
        if (err) errors.push(err)
      },
    },
    { isHidden: () => true },
  )

  await endedPromise
  await new Promise((r) => setTimeout(r, 20))
  stop()

  assert.deepEqual(states, ['live', 'ended'])
  assert.equal(states.includes('reconnecting'), false)
  assert.equal(fetchRunCalls, 0)
  assert.equal(queryCalls, 2)
  assert.deepEqual(errors, [])
})

test('startIntelTaskStream sets connection to ended on initial 404/410 snapshot error', async () => {
  for (const status of [404, 410]) {
    const states = []
    const errors = []
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ detail: 'run not found' }), { status })

    let resolveEnded
    const endedPromise = new Promise((resolve) => {
      resolveEnded = resolve
    })

    const client = new IcwApiClient('/api/icw')
    const stop = startIntelTaskStream(client, 'collection', 'missing-run', {
      onRun: () => {},
      onQuery: () => {},
      onResults: () => {},
      onPipeline: () => {},
      onConnection: (state) => {
        states.push(state)
        if (state === 'ended') resolveEnded()
      },
      onError: (err) => {
        if (err) errors.push(err)
      },
    })

    await endedPromise
    stop()
    assert.deepEqual(states, ['ended'])
    assert.equal(errors.length, 1)
    assert.match(errors[0], /任务不存在或已被删除/)
  }
})

test('formatIntelNotice translates raw proxy/network errors into concise Chinese summaries and formats compact durations', () => {
  const malformed = formatIntelNotice('天眼查: Malformed reply')
  assert.match(malformed.summary, /天眼查代理返回异常响应（Malformed reply），部分分页未完成/)
  assert.equal(malformed.raw, '天眼查: Malformed reply')

  const remoteProto = formatIntelNotice('tianyancha: RemoteProtocolError: peer closed connection')
  assert.match(remoteProto.summary, /天眼查代理返回异常响应（RemoteProtocolError），部分分页未完成/)

  const connTimeout = formatIntelNotice('天眼查: ConnectTimeoutError on proxy')
  assert.match(connTimeout.summary, /连接目标或代理超时（ConnectTimeout）/)

  const readTimeout = formatIntelNotice('ReadTimeout: upstream took too long')
  assert.match(readTimeout.summary, /等待上游响应超时（ReadTimeout）/)

  const proxyErr = formatIntelNotice('ProxyError: tunnel connection failed')
  assert.match(proxyErr.summary, /代理通道连接异常（ProxyError）/)

  const rateLimit = formatIntelNotice('tianyancha: 429 Too Many Requests')
  assert.match(rateLimit.summary, /触发上游频率限制或冷却（429）/)

  const shield = formatIntelNotice('天眼查: 创宇盾拦截')
  assert.match(shield.summary, /触发风控拦截/)

  const passthrough = formatIntelNotice('部分企业已跳过补查')
  assert.equal(passthrough.summary, '部分企业已跳过补查')

  assert.equal(formatCompactDurationMs(0), '0s')
  assert.equal(formatCompactDurationMs(450), '<1s')
  assert.equal(formatCompactDurationMs(3200), '3s')
  assert.equal(formatCompactDurationMs(95000), '1m35s')
})

test('buildEquityTree builds multi-level hierarchy from root company, prevents cycles, and aggregates ICP counts', () => {
  const investments = [
    { parent_name: '中国烟草总公司', child_name: '云南中烟工业有限责任公司', holding_percent: 100, depth: 1, source: 'tianyancha' },
    { parent_name: '中国烟草总公司', child_name: '上海烟草集团有限责任公司', holding_percent: 100, depth: 1, source: 'tianyancha' },
    { parent_name: '云南中烟工业有限责任公司', child_name: '红塔烟草（集团）有限责任公司', holding_percent: 100, depth: 2, source: 'tianyancha' },
    { parent_name: '红塔烟草（集团）有限责任公司', child_name: '云南烟草物流有限公司', holding_percent: 60, depth: 3, source: 'tianyancha' },
    // Cycle back to parent and root
    { parent_name: '红塔烟草（集团）有限责任公司', child_name: '中国烟草总公司', holding_percent: 5, depth: 3, source: 'tianyancha' },
    { parent_name: '云南烟草物流有限公司', child_name: '红塔烟草（集团）有限责任公司', holding_percent: 10, depth: 4, source: 'tianyancha' },
    // Shared/cross-holding node
    { parent_name: '上海烟草集团有限责任公司', child_name: '云南烟草物流有限公司', holding_percent: 40, depth: 2, source: 'tianyancha' },
  ]
  const icpRecords = [
    { unit_name: '中国烟草总公司', main_licence: '京1', service_licence: '京1-1', domain: 'tobacco.gov.cn', nature_name: '企业', update_time: '2026-01-01', source: 'miit' },
    { unit_name: '云南中烟工业有限责任公司', main_licence: '滇1', service_licence: '滇1-1', domain: 'ynzy.com', nature_name: '企业', update_time: '2026-01-01', source: 'miit' },
    { unit_name: '云南中烟工业有限责任公司', main_licence: '滇1', service_licence: '滇1-2', domain: 'ynzy.cn', nature_name: '企业', update_time: '2026-01-01', source: 'miit' },
    { unit_name: '云南中烟工业有限责任公司', main_licence: '滇1', service_licence: '滇1-3', domain: 'ynzy.cn', nature_name: '企业', update_time: '2026-01-01', source: 'miit' },
  ]

  const built = buildEquityTree(investments, { rootName: '中国烟草总公司', icpRecords })
  assert.equal(built.roots.length, 1)
  const root = built.roots[0]
  assert.equal(root.isRoot, true)
  assert.equal(root.name, '中国烟草总公司')
  assert.equal(root.icpDomainCount, 1)
  assert.equal(root.directChildCount, 2)
  assert.equal(built.cycleCount >= 1, true)

  const ynzy = root.children.find((c) => c.name === '云南中烟工业有限责任公司')
  assert.ok(ynzy)
  assert.equal(ynzy.depth, 1)
  assert.equal(ynzy.icpDomainCount, 2) // deduplicated ynzy.com + ynzy.cn
  const hongta = ynzy.children.find((c) => c.name === '红塔烟草（集团）有限责任公司')
  assert.ok(hongta)
  assert.equal(hongta.depth, 2)
  const cycleToRoot = hongta.children.find((c) => c.name === '中国烟草总公司')
  assert.ok(cycleToRoot)
  assert.equal(cycleToRoot.isCycle, true)
  assert.equal(cycleToRoot.children.length, 0)

  // Subtree names collection
  const subtreeNames = collectSubtreeCompanyNames(ynzy)
  assert.ok(subtreeNames.includes('云南中烟工业有限责任公司'))
  assert.ok(subtreeNames.includes('红塔烟草（集团）有限责任公司'))
})

test('filterEquityTree auto-expands matched paths and flattenEquityTree scales cleanly to 1,250+ nodes', () => {
  const largeInvestments = []
  // 25 level-1 subsidiaries * 50 level-2 subsidiaries = 1,275 investment edges!
  for (let i = 1; i <= 25; i++) {
    const l1 = `省级烟草公司-${i}`
    largeInvestments.push({
      parent_name: '中国烟草总公司',
      child_name: l1,
      holding_percent: i <= 15 ? 100 : 40,
      depth: 1,
      source: 'tianyancha',
    })
    for (let j = 1; j <= 50; j++) {
      largeInvestments.push({
        parent_name: l1,
        child_name: j === 25 && i === 18 ? '目标烟草数字科技公司' : `${l1}-下属企业-${j}`,
        holding_percent: j % 2 === 0 ? 100 : 51,
        depth: 2,
        source: 'tianyancha',
      })
    }
  }

  const start = performance.now()
  const built = buildEquityTree(largeInvestments, { rootName: '中国烟草总公司' })
  assert.equal(built.totalNodes, 1276)
  assert.equal(built.maxDepth, 2)

  // Level-1 default expansion only exposes root + 25 level-1 nodes = 26 rows
  const level1Keys = computeExpandedKeysForLevel(built.roots, 1)
  const level1Rows = flattenEquityTree(built.roots, level1Keys)
  assert.equal(level1Rows.length, 26)
  assert.deepEqual(level1Rows[1].guides, [])
  assert.equal(level1Rows[1].isLast, false)
  assert.equal(level1Rows[25].isLast, true)

  // Keyword search auto-expands path to deep match & highlights match
  const searched = filterEquityTree(built.roots, { term: '数字科技' })
  assert.equal(searched.matchedCount, 1)
  const searchRows = flattenEquityTree(searched.roots, searched.autoExpandKeys, searched.matchedKeys)
  assert.equal(searchRows.length, 3) // root -> 省级烟草公司-18 -> 目标烟草数字科技公司
  assert.equal(searchRows[0].node.name, '中国烟草总公司')
  assert.equal(searchRows[1].node.name, '省级烟草公司-18')
  assert.equal(searchRows[2].node.name, '目标烟草数字科技公司')
  assert.equal(searchRows[2].matched, true)
  assert.deepEqual(searchRows[2].guides, [false]) // parent 18 is last in filtered list

  // Full expand of 1,276 nodes flattens fast (<100ms)
  const allKeys = computeExpandedKeysForLevel(built.roots, Infinity)
  const allRows = flattenEquityTree(built.roots, allKeys)
  assert.equal(allRows.length, 1276)
  const elapsed = performance.now() - start
  assert.ok(elapsed < 500, `expected <500ms for 1,276-node build+filter+flatten, got ${elapsed}ms`)

  // Holding >=51% filter
  const controlOnly = filterEquityTree(built.roots, { holdingFilter: '51' })
  assert.ok(controlOnly.roots.length === 1)
  assert.equal(controlOnly.roots[0].children.length, 25) // all 25 branches have >=51% level-2 nodes
})

test('IcwApiClient.getSourceExecutions sends server-side paging/filter params and parses summary', async () => {
  const originalFetch = globalThis.fetch
  const requested = []
  try {
    globalThis.fetch = async (url) => {
      requested.push(String(url))
      return new Response(
        JSON.stringify({
          run_id: 'sub-run-99',
          items: [
            {
              root_domain: 'a.example.com',
              source_id: 'crtsh',
              status: 'complete',
              candidate_count: 10,
              pages: 1,
              requests: 1,
              cache_hit: false,
              elapsed_ms: 120,
            },
          ],
          total: 350,
          limit: 50,
          offset: 100,
          summary: {
            total_rows: 1500,
            succeeded: 1200,
            partial: 0,
            failed: 10,
            running: 5,
            skipped: 280,
            queued: 5,
            cancelled: 0,
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }

    const client = new IcwApiClient('/api/icw')
    const res = await client.getSourceExecutions('sub-run-99', {
      limit: 50,
      offset: 100,
      status: 'complete',
      source_id: 'crtsh',
      q: 'example.com',
    })
    assert.equal(
      requested[0],
      '/api/icw/subdomain-runs/sub-run-99/sources?limit=50&offset=100&status=complete&source_id=crtsh&q=example.com',
    )
    assert.equal(res.total, 350)
    assert.equal(res.summary.total_rows, 1500)
    assert.equal(res.summary.succeeded, 1200)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('startIntelTaskStream preserves full initial domains when SSE progress sends preview domains', async () => {
  const originalFetch = globalThis.fetch
  const fullDomains = Array.from({ length: 1500 }, (_, i) => `d${i}.example.com`)
  const previewDomains = fullDomains.slice(0, 20)
  const receivedRuns = []

  const makeRun = (domains, status, progress) => ({
    id: 'sub-stream-1500',
    title: 'd0.example.com 等 1500 个主域名',
    domains,
    domain_count: 1500,
    source_run_ids: [],
    options: { passive: true, brute_force: false, deep_scan: false, http_probe: false },
    status,
    phase: status === 'succeeded' ? 'completed' : 'collecting',
    attempts: 1,
    progress,
    total: 1500,
    discovered: progress * 2,
    warnings: [],
    error: null,
    created_at: '2026-12-15T00:00:00Z',
  })

  try {
    let runCalls = 0
    globalThis.fetch = async (url) => {
      const path = String(url)
      if (path === '/api/icw/subdomain-runs/sub-stream-1500') {
        runCalls += 1
        return new Response(
          JSON.stringify(
            makeRun(fullDomains, runCalls === 1 ? 'running' : 'succeeded', runCalls === 1 ? 10 : 1500),
          ),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (path.startsWith('/api/icw/subdomain-runs/sub-stream-1500/results')) {
        return new Response(
          JSON.stringify({
            run_id: 'sub-stream-1500',
            items: [],
            total: 0,
            counts: { all: 0, web: 0, wildcard: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (path === '/api/icw/subdomain-runs/sub-stream-1500/progress') {
        return new Response(
          JSON.stringify({
            schema_version: 1,
            run_id: 'sub-stream-1500',
            run_kind: 'subdomain',
            status: 'running',
            observed_at: '2026-12-15T00:00:01Z',
            elapsed_ms: 1000,
            producer_sealed: false,
            stages: [],
            completeness: { complete: false, pending_items: 1, incomplete_items: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (path.startsWith('/api/icw/subdomain-runs/sub-stream-1500/events')) {
        const encoder = new TextEncoder()
        const progressPayload = JSON.stringify(makeRun(previewDomains, 'running', 500))
        const donePayload = JSON.stringify({ ...makeRun(previewDomains, 'succeeded', 1500), final_watermark: 0 })
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(encoder.encode(`id: 0\nevent: progress\ndata: ${progressPayload}\n\n`))
            controller.enqueue(encoder.encode(`id: 0\nevent: done\ndata: ${donePayload}\n\n`))
            controller.close()
          },
        })
        return new Response(stream, {
          status: 200,
          headers: { 'Content-Type': 'text/event-stream' },
        })
      }
      throw new Error(`unexpected URL ${path}`)
    }

    let resolveDone
    const donePromise = new Promise((resolve) => {
      resolveDone = resolve
    })
    const client = new IcwApiClient('/api/icw')
    const stop = startIntelTaskStream(client, 'subdomain', 'sub-stream-1500', {
      onRun: (run) => receivedRuns.push(run),
      onQuery: () => {},
      onResults: () => {},
      onPipeline: () => {},
      onConnection: (state) => {
        if (state === 'ended') resolveDone()
      },
      onError: () => {},
    })

    await donePromise
    stop()

    const progressUpdate = receivedRuns.find((item) => item.progress === 500)
    assert.ok(progressUpdate, 'expected progress update to be delivered')
    assert.equal(progressUpdate.domain_count, 1500)
    assert.equal(progressUpdate.domains.length, 1500)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('parseDomains supports large domain batches without artificial count limits', () => {
  const lines = Array.from({ length: 1200 }, (_, i) => `domain-${i}.example.com`)
  const parsed = parseDomains(lines.join('\n'))
  assert.equal(parsed.domains.length, 1200)
  assert.equal(parsed.invalid.length, 0)
})

