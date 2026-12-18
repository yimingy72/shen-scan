import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync } from 'node:fs'
import { afterEach, test } from 'node:test'
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const webDir = resolve(__dirname, '..')
const repoDir = resolve(webDir, '..')
const compiledDir = resolve(repoDir, '.cache', 'icw-infra-test')
const tscBin = resolve(webDir, 'node_modules', 'typescript', 'bin', 'tsc')

mkdirSync(compiledDir, { recursive: true })
execFileSync(
  process.execPath,
  [
    tscBin,
    resolve(webDir, 'src', 'intel', 'infra', 'infraTypes.ts'),
    resolve(webDir, 'src', 'intel', 'infra', 'infraApi.ts'),
    '--target',
    'ES2022',
    '--module',
    'ESNext',
    '--moduleResolution',
    'Bundler',
    '--rootDir',
    resolve(webDir, 'src'),
    '--skipLibCheck',
    '--outDir',
    compiledDir,
  ],
  { cwd: webDir },
)

const infraMod = await import(
  pathToFileURL(resolve(compiledDir, 'intel', 'infra', 'infraApi.js')).href
)

const {
  IcwInfraClient,
  InfraApiError,
  REVISION_CONFLICT_MESSAGE,
  allowedProxyModeOptions,
  canClearSourceCredentials,
  classifyProbeOutcome,
  computeProxyPoolKpis,
  credentialStatusBadge,
  filterSubdomainSources,
  formatManualProxyDisplayUrl,
  formatProxySkippedReasons,
  getSourceTestBlocker,
  isRevisionConflictError,
  manualStatusInfo,
  maskProxyUrlCredentials,
  normalizeProxyMode,
  parseInfraError,
  parseProxyBatchInput,
  planManualProxyEdit,
  poolAvailabilityForSource,
  poolCapabilitiesState,
  poolStatusInfo,
  proxyRunReasonSummary,
  proxySourceReasonSummary,
  proxySourceStatusMeta,
  resolveAutoPoolCleanableStats,
  resolveAutoPoolTabCount,
  resolveImportOnlyHealthy,
  sanitizeProxyError,
  startProxyProbePolling,
  summarizeProxyError,
} = infraMod

const originalFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = originalFetch
})

test('proxy URL credential masking redacts passwords while preserving scheme, user, host, and port', () => {
  assert.equal(
    maskProxyUrlCredentials('http://alice:super-secret@198.51.100.10:8080'),
    'http://alice:***@198.51.100.10:8080',
  )
  assert.equal(
    maskProxyUrlCredentials('socks5://bob:p%40ss@[2001:db8::1]:1080'),
    'socks5://bob:***@[2001:db8::1]:1080',
  )
  assert.equal(
    maskProxyUrlCredentials('http://useronly@198.51.100.11:3128'),
    'http://useronly@198.51.100.11:3128',
  )
  assert.equal(
    maskProxyUrlCredentials('http://198.51.100.12:8888'),
    'http://198.51.100.12:8888',
  )
  assert.equal(
    maskProxyUrlCredentials('198.51.100.13:9090'),
    '198.51.100.13:9090',
  )
  assert.equal(
    formatManualProxyDisplayUrl({
      scheme: 'https',
      host: '2001:db8::2',
      port: 8443,
      username: 'ops',
      has_password: true,
    }),
    'https://ops:***@[2001:db8::2]:8443',
  )
  assert.equal(
    sanitizeProxyError('connect via http://alice:secret123@198.51.100.10:8080 failed'),
    'connect via http://alice:***@198.51.100.10:8080 failed',
  )
})

test('If-Match CAS conflict handling supports 409 and 412 and uses cookie auth headers', async () => {
  const captured = []
  globalThis.fetch = async (url, init) => {
    captured.push({ url, init })
    if (url.endsWith('/settings/subdomain-sources/fofa')) {
      return new Response(
        JSON.stringify({
          detail: '配置已更新，请刷新后重试',
          error: { code: 'REVISION_CONFLICT', message: '配置已更新，请刷新后重试', retryable: true },
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } },
      )
    }
    return new Response(
      JSON.stringify({
        detail: '配置已更新，请刷新后重试',
        error: { code: 'REVISION_CONFLICT', message: '配置已更新，请刷新后重试', retryable: true },
      }),
      { status: 412, headers: { 'Content-Type': 'application/json' } },
    )
  }

  const client = new IcwInfraClient('/api/icw')

  await assert.rejects(
    client.patchSubdomainSource('fofa', 7, { enabled: true }),
    (err) => {
      assert.ok(err instanceof InfraApiError)
      assert.equal(err.status, 409)
      assert.equal(err.code, 'REVISION_CONFLICT')
      assert.equal(isRevisionConflictError(err), true)
      return true
    },
  )

  assert.equal(captured[0].url, '/api/icw/settings/subdomain-sources/fofa')
  assert.equal(captured[0].init.method, 'PATCH')
  assert.equal(captured[0].init.credentials, 'same-origin')
  assert.equal(captured[0].init.headers['X-Requested-With'], 'XMLHttpRequest')
  assert.equal(captured[0].init.headers['If-Match'], '"7"')
  assert.equal(captured[0].init.headers.Authorization, undefined)

  await assert.rejects(
    client.clearSubdomainSourceCredentials('censys', 12),
    (err) => {
      assert.ok(err instanceof InfraApiError)
      assert.equal(err.status, 412)
      assert.equal(isRevisionConflictError(err), true)
      return true
    },
  )
  assert.equal(captured[1].init.method, 'DELETE')
  assert.equal(captured[1].init.headers['If-Match'], '"12"')
  assert.match(REVISION_CONFLICT_MESSAGE, /已刷新最新版本/)
})

test('safe error parsing extracts structured codes, Pydantic validation lists, Retry-After, and avoids raw HTML reflection', async () => {
  const err422 = await parseInfraError(
    new Response(
      JSON.stringify({
        detail: [{ msg: 'Field required' }, { msg: 'Invalid port' }],
      }),
      { status: 422 },
    ),
  )
  assert.equal(err422.code, 'VALIDATION_ERROR')
  assert.equal(err422.message, 'Field required；Invalid port')

  const err429 = await parseInfraError(
    new Response(
      JSON.stringify({
        detail: 'http://u:my-pass@198.51.100.1:8080 rate limited',
        error: {
          code: 'RATE_LIMITED',
          message: 'http://u:my-pass@198.51.100.1:8080 rate limited',
          retryable: true,
        },
      }),
      { status: 429, headers: { 'Retry-After': '12' } },
    ),
  )
  assert.equal(err429.code, 'RATE_LIMITED')
  assert.equal(err429.retryable, true)
  assert.equal(err429.retryAfterMs, 12000)
  assert.equal(err429.message, 'http://u:***@198.51.100.1:8080 rate limited')

  const err503 = await parseInfraError(
    new Response('<html><body>Bad Gateway secret-leak</body></html>', { status: 503 }),
  )
  assert.equal(err503.code, 'SERVICE_UNAVAILABLE')
  assert.doesNotMatch(err503.message, /secret-leak/)
})

test('subdomain source category filtering, proxy-policy helpers, and credential badges', () => {
  const sources = [
    {
      id: 'crtsh',
      name: 'crt.sh',
      category: 'certificates',
      description: 'CT log',
      homepage: 'https://crt.sh/',
      availability: 'supported',
      auth_mode: 'none',
      credential_fields: [],
      credential_status: {},
      public_values: {},
      configured: false,
      missing_fields: [],
      enabled: true,
      eligible: true,
      blocked_reason: null,
      network_transport: 'http',
      proxy_mode: 'pool',
      allowed_proxy_modes: ['pool', 'cn_pool', 'overseas_pool'],
      timeout_seconds: 10,
      max_concurrency: 1,
      revision: 1,
      credential_revision: 0,
    },
    {
      id: 'hunter',
      name: 'Hunter',
      category: 'search',
      description: '国内测绘搜索',
      homepage: 'https://hunter.qianxin.com/',
      availability: 'supported',
      auth_mode: 'required',
      credential_fields: [],
      credential_status: {},
      public_values: {},
      configured: false,
      missing_fields: ['api_key'],
      enabled: true,
      eligible: false,
      blocked_reason: 'not_configured',
      network_transport: 'http',
      proxy_mode: 'direct',
      allowed_proxy_modes: ['cn_pool'],
      timeout_seconds: 10,
      max_concurrency: 1,
      revision: 2,
      credential_revision: 0,
    },
    {
      id: 'dns_records',
      name: 'DNS Records',
      category: 'check',
      description: '系统 DNS 解析',
      homepage: 'https://example.com/',
      availability: 'experimental',
      auth_mode: 'none',
      credential_fields: [],
      credential_status: {},
      public_values: {},
      configured: false,
      missing_fields: [],
      enabled: false,
      eligible: false,
      blocked_reason: 'disabled',
      network_transport: 'system_dns',
      proxy_mode: 'pool',
      allowed_proxy_modes: [],
      timeout_seconds: 5,
      max_concurrency: 4,
      revision: 1,
      credential_revision: 0,
    },
  ]

  assert.equal(filterSubdomainSources(sources, { category: 'certificates' }).length, 1)
  assert.equal(filterSubdomainSources(sources, { category: 'search' })[0].id, 'hunter')
  assert.equal(filterSubdomainSources(sources, { status: 'unconfigured' })[0].id, 'hunter')
  assert.equal(filterSubdomainSources(sources, { status: 'experimental' })[0].id, 'dns_records')
  assert.equal(filterSubdomainSources(sources, { keyword: '测绘' })[0].id, 'hunter')

  // Hunter only allows cn_pool; legacy "direct" falls back to allowed mode cn_pool
  assert.equal(normalizeProxyMode(sources[1]), 'cn_pool')
  const opts = allowedProxyModeOptions(sources[1], { cn_pool: { available_count: 3 } })
  assert.deepEqual(opts, [
    { value: 'cn_pool', label: '国内池 (cn_pool) · 可用 3', disabled: false },
    { value: 'direct', label: '直连（禁止）', disabled: true },
  ])

  assert.equal(
    poolAvailabilityForSource(sources[0], { pool: { available_count: 5 } }),
    5,
  )
  assert.equal(
    poolAvailabilityForSource(sources[2], { pool: { available_count: 5 } }),
    0,
  )
  assert.equal(credentialStatusBadge(sources[0]).label, '免密开箱')
  assert.equal(credentialStatusBadge(sources[1]).label, '待配置密钥')
  assert.match(getSourceTestBlocker(sources[1], 3) || '', /缺少必填密钥/)
  assert.match(getSourceTestBlocker(sources[0], 0) || '', /暂无可用出口/)
  assert.equal(getSourceTestBlocker(sources[0], 2), undefined)
})

test('proxy batch import parser and manual proxy edit plan preserve password semantics', () => {
  const txtPreview = parseProxyBatchInput(
    '# comment\nhttp://198.51.100.1:8080\nsocks4://198.51.100.2:1080\nhttp://198.51.100.1:8080\ninvalid-line\n',
  )
  assert.equal(txtPreview.valid, 2)
  assert.equal(txtPreview.duplicates, 1)
  assert.equal(txtPreview.invalid, 1)
  assert.equal(txtPreview.hasSocks4, true)

  const jsonPreview = parseProxyBatchInput('{"proxies":["https://198.51.100.5:8443"]}')
  assert.equal(jsonPreview.valid, 1)
  assert.equal(jsonPreview.invalid, 0)

  const node = {
    scheme: 'http',
    host: '198.51.100.1',
    port: 8080,
    region_hint: 'cn',
    username: 'ops',
    has_password: true,
    enabled: true,
  }
  assert.equal(
    planManualProxyEdit(node, {
      ...node,
      password: '',
      enabled: false,
      mode: 'keep',
    }).action,
    'toggle',
  )
  const portChanged = planManualProxyEdit(node, {
    ...node,
    port: 8081,
    password: '',
    mode: 'keep',
  })
  assert.equal(portChanged.action, 'update')
  assert.equal(portChanged.body.keep_password, true)
  assert.equal(portChanged.body.proxy_url, 'http://ops@198.51.100.1:8081')

  assert.equal(classifyProbeOutcome(429), 'cooling')
  assert.equal(classifyProbeOutcome(409), 'cooling')
  assert.equal(classifyProbeOutcome(502), 'failed')
})

test('IcwInfraClient covers manual proxy, proxy pool, hunter queries, proxy sources, and 401/503 handling', async () => {
  const requests = []
  globalThis.fetch = async (url, init) => {
    requests.push({ url, method: init.method || 'GET', body: init.body })
    if (url.includes('/proxy-pool/hunter/balance')) {
      return new Response(
        JSON.stringify({
          configured: true,
          rest_free_point: 500,
          day_free_point: 500,
          rest_equity_point: 1200,
          masked_key: '',
          egress: 'proxy',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.includes('/proxy-sources/refresh-all')) {
      return new Response(
        JSON.stringify({
          run_id: 'run-ps-1',
          status: 'queued',
          source_ids: ['hunter', 'maximilianfeix'],
          message: '已启动后台采集与两级测活',
        }),
        { status: 202, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.includes('/settings/subdomain-sources/test-batch')) {
      return new Response(
        JSON.stringify({ items: [], ok: 3, skipped: 1, failed: 0 }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.includes('/proxy-pool/settings')) {
      return new Response(
        JSON.stringify({ detail: '数据库尚未就绪' }),
        { status: 503, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.includes('/settings/manual-proxies')) {
      return new Response(JSON.stringify({ detail: 'unauthorized' }), { status: 401 })
    }
    return new Response(JSON.stringify({ items: [], total: 0, counts: {} }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }

  let unauthorizedCalls = 0
  const client = new IcwInfraClient('/api/icw', () => {
    unauthorizedCalls += 1
  })

  await client.listProxyPool({ status: 'active', capability: 'icp_ok', region: 'cn', limit: 20, offset: 0 })
  assert.match(requests[0].url, /\/api\/icw\/proxy-pool\?/)
  assert.match(requests[0].url, /status=active/)
  assert.match(requests[0].url, /capability=icp_ok/)
  assert.match(requests[0].url, /region=cn/)

  const balance = await client.getHunterBalance()
  assert.equal(balance.rest_free_point, 500)

  const refreshRes = await client.refreshProxySources()
  assert.equal(refreshRes.run_id, 'run-ps-1')

  const batchRes = await client.testSubdomainSourceBatch(['crtsh', 'rapiddns'])
  assert.equal(batchRes.ok, 3)
  assert.deepEqual(JSON.parse(requests[3].body), {
    source_ids: ['crtsh', 'rapiddns'],
    mode: 'connectivity',
  })

  await assert.rejects(client.getProxyPoolSettings(), (err) => {
    assert.ok(err instanceof InfraApiError)
    assert.equal(err.status, 503)
    return true
  })

  await assert.rejects(client.importManualProxies('http://198.51.100.1:8080'), (err) => {
    assert.ok(err instanceof InfraApiError)
    assert.equal(err.status, 401)
    return true
  })
  assert.equal(unauthorizedCalls, 1)
})

test('corrupted credentials (configured=false with credential_error) allow clearing credentials to recover', async () => {
  const secretFields = [{ name: 'api_key', label: 'API Key', secret: true, required: true, input_type: 'password' }]
  const corruptedSource = {
    id: 'virustotal',
    availability: 'supported',
    blocked_reason: 'credentials_corrupted',
    configured: false,
    credential_error: {
      code: 'CREDENTIALS_CORRUPTED',
      message: '凭证密文损坏、主密钥不匹配或来源绑定无效，请恢复密钥或重新配置',
    },
    credential_fields: secretFields,
  }

  assert.equal(canClearSourceCredentials(corruptedSource), true)
  assert.equal(
    canClearSourceCredentials({ ...corruptedSource, credential_error: null, blocked_reason: 'not_configured' }),
    false,
  )
  assert.equal(
    canClearSourceCredentials({ ...corruptedSource, configured: true, credential_error: null }),
    true,
  )
  assert.equal(
    canClearSourceCredentials({ ...corruptedSource, availability: 'retired' }),
    false,
  )

  let clearCalledWithIfMatch = ''
  globalThis.fetch = async (url, init) => {
    clearCalledWithIfMatch = init.headers['If-Match']
    assert.equal(url, '/api/icw/settings/subdomain-sources/virustotal/credentials')
    assert.equal(init.method, 'DELETE')
    return new Response(
      JSON.stringify({
        source: {
          ...corruptedSource,
          blocked_reason: 'not_configured',
          credential_error: null,
          revision: 4,
          credential_revision: 2,
        },
        cleared_fields: ['api_key'],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )
  }

  const client = new IcwInfraClient('/api/icw')
  const cleared = await client.clearSubdomainSourceCredentials('virustotal', 3)
  assert.equal(clearCalledWithIfMatch, '"3"')
  assert.equal(cleared.source.credential_error, null)
  assert.equal(cleared.source.revision, 4)
  assert.deepEqual(cleared.cleared_fields, ['api_key'])
})

test('proxy source blocked status, skipped reasons rendering, and 3 runtime settings roundtrip', async () => {
  const blockedMeta = proxySourceStatusMeta('blocked')
  assert.equal(blockedMeta.color, 'warning')
  assert.equal(blockedMeta.label, '已拦截 / 已跳过')
  assert.notEqual(blockedMeta.color, 'success')

  assert.equal(
    formatProxySkippedReasons(['automatic_budget_disabled', 'source_cooldown']),
    '每日积分上限为 0；冷却中',
  )
  assert.equal(
    proxySourceReasonSummary({
      last_error: '',
      stats: { skipped_reasons: ['automatic_budget_disabled'] },
    }),
    '每日积分上限为 0',
  )
  assert.equal(
    proxyRunReasonSummary({
      error: '',
      summary: { skipped_reasons: ['source_cooldown'] },
    }),
    '冷却中',
  )

  const sent = []
  globalThis.fetch = async (url, init) => {
    sent.push({ url, method: init.method || 'GET', body: init.body })
    return new Response(
      JSON.stringify({
        hunter_key_masked: '',
        has_hunter_key: true,
        fetch_interval_seconds: 86400,
        probe_interval_seconds: 21600,
        probe_concurrency: 20,
        failure_threshold: 3,
        cleanup_days: 7,
        hunter_source_daily_max_points: 100,
        hunter_egress_mode: 'direct',
        allow_direct_bootstrap: true,
        last_error: '',
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )
  }

  const client = new IcwInfraClient('/api/icw')
  const saved = await client.saveProxyPoolSettings({
    hunter_source_daily_max_points: 100,
    hunter_egress_mode: 'direct',
    allow_direct_bootstrap: true,
  })
  assert.equal(sent[0].method, 'PUT')
  assert.deepEqual(JSON.parse(sent[0].body), {
    hunter_source_daily_max_points: 100,
    hunter_egress_mode: 'direct',
    allow_direct_bootstrap: true,
  })
  assert.equal(saved.hunter_source_daily_max_points, 100)
  assert.equal(saved.hunter_egress_mode, 'direct')
  assert.equal(saved.allow_direct_bootstrap, true)
})

test('probe-all client methods, polling completion refresh, 404 stop, unmount cleanup, and bounded backoff', async () => {
  const requests = []
  let statusCalls = 0
  globalThis.fetch = async (url, init) => {
    requests.push({ url, method: init?.method || 'GET', body: init?.body })
    if (url.endsWith('/proxy-pool/summary')) {
      return new Response(
        JSON.stringify({
          total: 250,
          routable: 80,
          ready: 80,
          cooling: 2,
          probing: 120,
          dead: 48,
          disabled: 0,
          icp_ok: 42,
          cn_ok: 0,
          tyc_ok: 15,
          global_ok: 18,
          manual_total: 2,
          manual_ready: 2,
          manual_icp_ok: 2,
          manual_tyc_ok: 1,
          pool_total: 248,
          pool_active: 78,
          pool_icp_ok: 40,
          pool_tyc_ok: 14,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.endsWith('/proxy-pool/probe-all')) {
      return new Response(
        JSON.stringify({
          job_id: 'job-1',
          scope: 'pool',
          status: 'running',
          running: true,
          total: 245,
          done: 0,
          healthy: 0,
          ok: 0,
          failed: 0,
          skipped: 0,
          limited: false,
          message: '正在后台测活 245 个代理节点...',
        }),
        { status: 202, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.endsWith('/proxy-pool/probe-status')) {
      statusCalls += 1
      const finished = statusCalls >= 2
      return new Response(
        JSON.stringify({
          job_id: 'job-1',
          scope: 'pool',
          status: finished ? 'succeeded' : 'running',
          running: !finished,
          total: 245,
          done: finished ? 245 : 86,
          healthy: finished ? 110 : 42,
          ok: finished ? 110 : 42,
          failed: finished ? 135 : 44,
          skipped: 0,
          limited: false,
          message: finished ? '全量测活完成' : '测活中 86 / 245 · 健康 42',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (url.endsWith('/settings/manual-proxies/probe-all')) {
      return new Response(
        JSON.stringify({
          job_id: 'job-m1',
          scope: 'manual',
          status: 'running',
          running: true,
          total: 12,
          done: 0,
          healthy: 0,
          ok: 0,
          failed: 0,
          skipped: 0,
          limited: false,
          message: '正在后台测活 12 个手动代理...',
        }),
        { status: 202, headers: { 'Content-Type': 'application/json' } },
      )
    }
    throw new Error(`unexpected URL ${url}`)
  }

  const client = new IcwInfraClient('/api/icw')
  const summary = await client.getProxyPoolSummary()
  assert.equal(summary.icp_ok, 42)
  assert.equal(summary.cn_ok, 0)

  const started = await client.probeAllProxyPool({ source: 'maximilianfeix', include_dead: false })
  assert.equal(started.job_id, 'job-1')
  assert.deepEqual(JSON.parse(requests.find((r) => r.url.endsWith('/proxy-pool/probe-all')).body), {
    source: 'maximilianfeix',
    include_dead: false,
  })

  const manualStart = await client.probeAllManualProxies({})
  assert.equal(manualStart.scope, 'manual')

  // Polling runs until running=false, reports progress, and triggers completion refresh
  const progressEvents = []
  let completedStatus
  await new Promise((resolve) => {
    startProxyProbePolling({
      intervalMs: 10,
      poll: (signal) => client.getProxyPoolProbeStatus(signal),
      onProgress: (st) => progressEvents.push(st.done),
      onComplete: (st) => {
        completedStatus = st
        resolve()
      },
    })
  })
  assert.deepEqual(progressEvents, [86])
  assert.equal(completedStatus.done, 245)
  assert.equal(completedStatus.healthy, 110)

  // 404 stops polling immediately without retries
  let calls404 = 0
  let err404
  globalThis.fetch = async () => {
    calls404 += 1
    return new Response(JSON.stringify({ detail: 'not found' }), { status: 404 })
  }
  await new Promise((resolve) => {
    startProxyProbePolling({
      intervalMs: 10,
      poll: (signal) => client.getProxyPoolProbeStatus(signal),
      onProgress: () => {},
      onComplete: () => {},
      onError: (err) => {
        err404 = err
        resolve()
      },
    })
  })
  assert.equal(calls404, 1)
  assert.equal(err404.status, 404)

  // Unmount / AbortSignal cleanup cancels polling cleanly
  let abortCalls = 0
  globalThis.fetch = async (_url, init) => {
    abortCalls += 1
    assert.equal(init.signal.aborted, false)
    return new Response(
      JSON.stringify({
        scope: 'pool',
        status: 'running',
        running: true,
        total: 10,
        done: 1,
        healthy: 1,
        ok: 1,
        failed: 0,
        skipped: 0,
        limited: false,
        message: 'running',
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )
  }
  const unmountController = new AbortController()
  const stop = startProxyProbePolling({
    intervalMs: 10,
    signal: unmountController.signal,
    poll: (signal) => client.getProxyPoolProbeStatus(signal),
    onProgress: () => {
      unmountController.abort()
    },
    onComplete: () => {
      throw new Error('must not complete after unmount abort')
    },
  })
  await new Promise((r) => setTimeout(r, 50))
  stop()
  assert.equal(abortCalls, 1)

  // Transient 503 uses bounded retries and stops at maxConsecutiveErrors
  let err503Count = 0
  let final503Err
  globalThis.fetch = async () => {
    err503Count += 1
    return new Response(JSON.stringify({ detail: 'busy' }), { status: 503 })
  }
  await new Promise((resolve) => {
    startProxyProbePolling({
      intervalMs: 10,
      maxBackoffMs: 15,
      maxConsecutiveErrors: 3,
      poll: (signal) => client.getProxyPoolProbeStatus(signal),
      onProgress: () => {},
      onComplete: () => {},
      onError: (err) => {
        final503Err = err
        resolve()
      },
    })
  })
  assert.equal(err503Count, 3)
  assert.equal(final503Err.status, 503)
})

test('computeProxyPoolKpis uses whole-pool icp_ok total even when cn_ok is 0 due to unknown region', () => {
  const kpis = computeProxyPoolKpis({
    summary: {
      total: 250,
      routable: 80,
      ready: 80,
      cooling: 0,
      probing: 120,
      dead: 50,
      disabled: 0,
      icp_ok: 42,
      cn_ok: 0,
      tyc_ok: 15,
      global_ok: 18,
      manual_total: 2,
      manual_ready: 2,
      manual_icp_ok: 2,
      manual_tyc_ok: 1,
      pool_total: 248,
      pool_active: 78,
      pool_icp_ok: 40,
      pool_tyc_ok: 14,
    },
    overview: {
      schema_version: 1,
      server_time: '2026-12-15T00:00:00Z',
      runs: {
        running: 0,
        queued: 0,
        succeeded_today: 0,
        partial_today: 0,
        failed_today: 0,
        total_companies_verified: 0,
        total_subdomains_discovered: 0,
      },
      proxies: {
        total: 250,
        routable: 80,
        ready: 80,
        cooling: 0,
        probing: 120,
        dead: 50,
        disabled: 0,
        cn_ready: 0,
        global_ready: 18,
        icp_ready: 42,
        tyc_ready: 15,
      },
      active_runs: [],
      recent_runs: [],
    },
    settings: null,
    poolData: { items: [], total: 248, counts: { active: 78, probing: 120, dead: 50 } },
    manualProxies: [],
    poolNodes: [],
  })

  // Main KPI shows all 42 icp_ok proxies (not 0 from cn_ready!), subtext shows cn=0 and global=18
  assert.equal(kpis.icpOkTotal, 42)
  assert.equal(kpis.cnReady, 0)
  assert.equal(kpis.globalReady, 18)
  // Whole-pool tyc_ok counts (not truncated to empty current page)
  assert.equal(kpis.totalTycCount, 15)
  assert.equal(kpis.manualTycCount, 1)
  assert.equal(kpis.poolTycOkCount, 14)
  assert.equal(kpis.poolTotalCount, 248)
})

test('status/capability labels, error summary, tab totals, cleanable stats, and import switch coupling', () => {
  assert.deepEqual(poolStatusInfo('active'), { value: 'ready', label: '健康' })
  assert.deepEqual(poolStatusInfo('degraded'), { value: 'partial', label: '降级' })
  assert.deepEqual(poolStatusInfo('probing'), { value: 'running', label: '探测中' })
  assert.deepEqual(poolStatusInfo('error'), { value: 'paused', label: '异常' })
  assert.deepEqual(poolStatusInfo('dead'), { value: 'offline', label: '失效' })

  assert.deepEqual(manualStatusInfo('ok', 12), { value: 'paused', label: '冷却中' })
  assert.deepEqual(manualStatusInfo('cooling', 0), { value: 'paused', label: '冷却中' })
  assert.deepEqual(manualStatusInfo('dead', 12), { value: 'offline', label: '失效' })
  assert.deepEqual(manualStatusInfo('ok', 0), { value: 'ready', label: '健康' })

  // Never probed -> 待探测; probed with all capabilities false -> 无可用能力
  const neverProbed = poolCapabilitiesState({
    last_probe_at: null,
    capabilities: { global_ok: false, icp_ok: false, tyc_ok: false },
  })
  assert.equal(neverProbed.emptyLabel, '待探测')
  assert.equal(neverProbed.isUnusable, false)

  const probedEmpty = poolCapabilitiesState({
    last_probe_at: '2026-12-18T03:00:00Z',
    capabilities: { global_ok: false, icp_ok: false, tyc_ok: false },
  })
  assert.equal(probedEmpty.emptyLabel, '无可用能力')
  assert.equal(probedEmpty.isUnusable, true)

  const partial = poolCapabilitiesState({
    last_probe_at: '2026-12-18T03:00:00Z',
    capabilities: { global_ok: false, icp_ok: true, tyc_ok: false },
  })
  assert.equal(partial.tags.length, 1)
  assert.equal(partial.tags[0].label, 'icp_ok')

  const errInfo = summarizeProxyError(
    'http://ops:secret@198.51.100.2:8080 handshake:timeout:TimeoutError on long upstream path',
    30,
  )
  assert.doesNotMatch(errInfo.full, /secret/)
  assert.match(errInfo.summary, /…$/)

  // Segmented Tab total stays pinned to whole-pool counts.total even when filtered total is 0
  assert.equal(
    resolveAutoPoolTabCount(
      { total: 0, counts: { active: 20, degraded: 15, probing: 0, error: 25, dead: 8, total: 68, cleanable: 33 } },
      { pool_total: 68 },
    ),
    68,
  )
  assert.deepEqual(
    resolveAutoPoolCleanableStats(
      { counts: { dead: 5, error: 10, cleanable: 33 } },
      { pool_dead: 5, pool_error: 10 },
    ),
    { cleanable: 33, dead: 5, error: 10, unusable: 28 },
  )

  // Disabling probeOnAdd forces onlyHealthy to false
  assert.equal(resolveImportOnlyHealthy(false, true), false)
  assert.equal(resolveImportOnlyHealthy(true, true), true)
})

test('cleanup client calls pass explicit scope and ProxyPoolTab preserves global toolbar + bulk bar separation', async () => {
  const requests = []
  globalThis.fetch = async (url, init) => {
    requests.push({ url, method: init?.method || 'GET', body: init?.body })
    return new Response(JSON.stringify({ deleted: 7 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }
  const client = new IcwInfraClient('/api/icw')
  const poolCleanup = await client.cleanupProxyPool({ days: 0, scope: 'unhealthy' })
  assert.equal(poolCleanup.deleted, 7)
  assert.deepEqual(JSON.parse(requests[0].body), { days: 0, scope: 'unhealthy' })

  const manualCleanup = await client.cleanupManualProxies('dead')
  assert.equal(manualCleanup.deleted, 7)
  assert.equal(requests[1].url, '/api/icw/settings/manual-proxies/cleanup')
  assert.deepEqual(JSON.parse(requests[1].body), { scope: 'dead' })

  const tabSrc = readFileSync(resolve(webDir, 'src', 'intel', 'infra', 'ProxyPoolTab.tsx'), 'utf8')
  const modalSrc = readFileSync(resolve(webDir, 'src', 'intel', 'infra', 'ProxySettingsModal.tsx'), 'utf8')
  assert.doesNotMatch(tabSrc + modalSrc, /\bDrawer\b/)
  assert.match(tabSrc, /className="infra-bulk-bar"/)
  assert.match(tabSrc, /一键清理失效/)
  assert.doesNotMatch(modalSrc, /infra-runtime-bar/)
  assert.match(modalSrc, /调整冷启动与 Hunter 策略/)

  // Detail 2: operate returns Promise<boolean> and CleanupModal / batch-delete only close/clear on true
  const operateStart = tabSrc.indexOf('const operate = async')
  const operateEnd = tabSrc.indexOf('const probeSingleManual', operateStart)
  assert.ok(operateStart !== -1 && operateEnd > operateStart)
  const operateText = tabSrc.slice(operateStart, operateEnd)
  assert.match(operateText, /Promise<boolean>/)
  assert.match(operateText, /return true/)
  assert.match(operateText, /return false/)

  const cleanupStart = tabSrc.indexOf('<CleanupModal')
  const cleanupEnd = tabSrc.indexOf('/>', cleanupStart)
  assert.ok(cleanupStart !== -1 && cleanupEnd > cleanupStart)
  const cleanupText = tabSrc.slice(cleanupStart, cleanupEnd)
  assert.match(
    cleanupText,
    /onConfirm=\{\(scope\) => \{[\s\S]*void operate\([\s\S]*\)\.then\(\(ok\) => \{[\s\S]*if \(!ok\) return[\s\S]*setSelectedKeys\(\[\]\)[\s\S]*setCleanupOpen\(false\)/,
  )
  assert.match(
    tabSrc,
    /'选中节点已删除'[\s\S]{0,120}\.then\(\(ok\) => \{[\s\S]{0,60}if \(ok\) setSelectedKeys\(\[\]\)/,
  )
})
