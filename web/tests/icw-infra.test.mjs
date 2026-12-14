import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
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
  credentialStatusBadge,
  filterSubdomainSources,
  formatManualProxyDisplayUrl,
  formatProxySkippedReasons,
  getSourceTestBlocker,
  isRevisionConflictError,
  maskProxyUrlCredentials,
  normalizeProxyMode,
  parseInfraError,
  parseProxyBatchInput,
  planManualProxyEdit,
  poolAvailabilityForSource,
  proxyRunReasonSummary,
  proxySourceReasonSummary,
  proxySourceStatusMeta,
  sanitizeProxyError,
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
