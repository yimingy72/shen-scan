import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { delimiter, dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createServer } from 'vite'
import { chromium } from 'playwright-core'

const __dirname = dirname(fileURLToPath(import.meta.url))
const webRoot = join(__dirname, '..')
const cacheDir = join(webRoot, '..', '.cache', 'send-to-scan-test')
mkdirSync(cacheDir, { recursive: true })

const tscEntry = join(webRoot, 'node_modules', 'typescript', 'bin', 'tsc')
execFileSync(
  process.execPath,
  [
    tscEntry,
    join(webRoot, 'src', 'intel', 'sendToScanHelpers.ts'),
    '--target',
    'ES2022',
    '--module',
    'ESNext',
    '--moduleResolution',
    'Bundler',
    '--skipLibCheck',
    '--outDir',
    cacheDir,
  ],
  { cwd: webRoot, stdio: 'pipe' },
)
const helperOutPath = join(cacheDir, 'sendToScanHelpers.js')
const helpers = await import(`${pathToFileURL(helperOutPath).href}?t=${Date.now()}`)

const {
  buildDefaultScanTaskName,
  buildSelectedTargets,
  classifyAddress,
  classifyCidr,
  defaultBucketSelection,
  extractFromIcpRecords,
  extractFromSubdomainResults,
  isPublicIp,
  isValidScanHostname,
  parseTargetLines,
  recommendedModesForTargets,
  sanitizeScanHttpUrl,
  validateSendToScanTargets,
} = helpers

function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    '/opt/google/chrome/google-chrome',
    ...(process.env.PATH || '').split(delimiter).map((dir) => join(dir, 'google-chrome')),
  ].filter(Boolean)
  return candidates.find((p) => existsSync(p))
}

async function maybeShot(page, name) {
  const dir = process.env.PREVIEW_DIR
  if (!dir) return
  mkdirSync(dir, { recursive: true })
  await page.screenshot({ path: join(dir, name), fullPage: false })
}

test('classifyAddress and classifyCidr enforce shen-scan protected IP and documentation guard rules', () => {
  const protectedCases = [
    ['127.0.0.1', 'loopback'],
    ['127.255.255.254', 'loopback'],
    ['10.0.0.1', 'private'],
    ['10.255.255.254', 'private'],
    ['172.16.0.1', 'private'],
    ['172.31.255.254', 'private'],
    ['192.168.0.1', 'private'],
    ['192.168.255.254', 'private'],
    ['169.254.0.1', 'link_local'],
    ['169.254.169.254', 'metadata'],
    ['100.100.100.200', 'metadata'],
    ['192.0.2.10', 'documentation'],
    ['198.51.100.5', 'documentation'],
    ['203.0.113.10', 'documentation'],
    ['0.0.0.0', 'unspecified'],
    ['224.0.0.1', 'multicast'],
    ['::1', 'loopback'],
    ['::', 'unspecified'],
    ['fe80::1', 'link_local'],
    ['fe80::1%eth0', 'link_local'],
    ['fc00::1', 'private'],
    ['fd12:3456::1', 'private'],
    ['2001:db8::1', 'documentation'],
    ['3fff::1', 'documentation'],
    ['ff02::1', 'multicast'],
    ['::ffff:127.0.0.1', 'loopback'],
    ['::ffff:10.0.0.1', 'private'],
    ['::ffff:192.0.2.1', 'documentation'],
    ['::ffff:169.254.169.254', 'metadata'],
  ]

  for (const [ip, expectedReason] of protectedCases) {
    const res = classifyAddress(ip)
    assert.equal(res.valid, true, `${ip} should parse as valid IP`)
    assert.equal(res.allowed, false, `${ip} must be blocked`)
    assert.equal(res.reason, expectedReason, `${ip} reason mismatch`)
    assert.equal(isPublicIp(ip), false, `${ip} must not be public`)
  }

  const publicCases = [
    '1.1.1.1',
    '8.8.8.8',
    '93.184.216.34',
    '172.15.255.254',
    '172.32.0.1',
    '192.0.3.1',
    '203.0.114.1',
    '2606:4700:4700::1111',
  ]

  for (const ip of publicCases) {
    const res = classifyAddress(ip)
    assert.equal(res.valid, true, `${ip} should be valid`)
    assert.equal(res.allowed, true, `${ip} should be allowed public IP`)
    assert.equal(isPublicIp(ip), true)
  }

  // CIDR overlap guard (including supernets and IPv4-mapped IPv6 CIDRs)
  assert.equal(classifyCidr('203.0.112.0/23').allowed, false)
  assert.equal(classifyCidr('192.168.0.0/16').allowed, false)
  assert.equal(classifyCidr('::ffff:192.0.2.0/126').allowed, false)
  assert.equal(classifyCidr('93.184.216.0/30').allowed, true)
})

test('sanitizeScanHttpUrl blocks javascript:/non-HTTP schemes and protected-IP URLs', () => {
  assert.equal(sanitizeScanHttpUrl('https://app.example.com:8443/login').ok, true)
  assert.equal(sanitizeScanHttpUrl('http://93.184.216.34:8080').ok, true)

  for (const bad of [
    'javascript:alert(1)',
    'JAVASCRIPT:alert(document.cookie)',
    'data:text/html,<script>alert(1)</script>',
    'ftp://files.example.com/pub',
    'file:///etc/passwd',
    'not-a-url',
  ]) {
    const res = sanitizeScanHttpUrl(bad)
    assert.equal(res.ok, false, `${bad} must be rejected`)
    assert.equal(res.reason, 'invalid')
  }

  for (const guardedUrl of [
    'http://127.0.0.1:8080/admin',
    'http://169.254.169.254/latest/meta-data/',
    'http://100.100.100.200/latest/meta-data/',
    'https://10.0.0.5/',
    'https://[fe80::1]/',
    'http://[::ffff:192.0.2.1]/',
  ]) {
    const res = sanitizeScanHttpUrl(guardedUrl)
    assert.equal(res.ok, false, `${guardedUrl} must be blocked`)
    assert.equal(res.reason, 'protected')
  }

  assert.equal(isValidScanHostname('sub.example.com'), true)
  assert.equal(isValidScanHostname('localhost'), false)
  assert.equal(isValidScanHostname('*.example.com'), false)
  assert.equal(isValidScanHostname('1.1.1.1'), false)
})

test('extractFromIcpRecords deduplicates domains and recommends http mode', () => {
  const extraction = extractFromIcpRecords([
    {
      unit_name: '示例科技',
      main_licence: '京ICP备20240001号',
      service_licence: '京ICP备20240001号-1',
      domain: 'Example.COM.',
      nature_name: '企业',
      update_time: '2026-01-01',
      source: 'miit',
    },
    {
      unit_name: '示例科技',
      main_licence: '京ICP备20240001号',
      service_licence: '京ICP备20240001号-2',
      domain: 'example.com',
      nature_name: '企业',
      update_time: '2026-01-02',
      source: 'miit',
    },
    {
      unit_name: '示例科技',
      main_licence: '京ICP备20240001号',
      service_licence: '京ICP备20240001号-3',
      domain: 'portal.example.com',
      nature_name: '企业',
      update_time: '2026-01-03',
      source: 'miit',
    },
    {
      unit_name: '异常',
      main_licence: '',
      service_licence: '',
      domain: '127.0.0.1',
      nature_name: '企业',
      update_time: '',
      source: 'miit',
    },
  ])

  assert.deepEqual(extraction.domains, ['example.com', 'portal.example.com'])
  assert.equal(extraction.protectedIps.length, 1)
  assert.equal(extraction.protectedIps[0].target, '127.0.0.1')

  const sel = defaultBucketSelection(extraction)
  assert.deepEqual(sel, { urls: false, domains: true, publicIps: false })
  const targets = buildSelectedTargets(extraction, sel)
  assert.deepEqual(targets, ['example.com', 'portal.example.com'])
  assert.deepEqual(recommendedModesForTargets(targets), ['http'])
  assert.equal(buildDefaultScanTaskName('示例科技有限公司'), '[情报] 示例科技有限公司')
})

test('extractFromSubdomainResults buckets URL/domain/public IP, excludes wildcards & protected IPs by default', () => {
  const items = [
    {
      id: 1,
      run_id: 'sub-1',
      stream_seq: 1,
      root_domain: 'example.com',
      hostname: 'api.example.com',
      ips: ['93.184.216.34', '10.0.0.1', '127.0.0.1'],
      canonical_name: '',
      dns_status: 'resolved',
      wildcard: false,
      http_url: 'https://api.example.com:8443',
      http_status: 200,
      title: 'API',
      sources: ['crtsh'],
      discovered_at: '2026-12-14T00:00:00Z',
    },
    {
      id: 2,
      run_id: 'sub-1',
      stream_seq: 2,
      root_domain: 'example.com',
      hostname: 'portal.example.com',
      ips: ['1.1.1.1', '93.184.216.34', '172.16.0.5', '192.168.1.2'],
      canonical_name: '',
      dns_status: 'resolved',
      wildcard: false,
      http_url: 'http://portal.example.com',
      http_status: null,
      title: '',
      sources: ['subfinder'],
      discovered_at: '2026-12-14T00:00:01Z',
    },
    {
      id: 3,
      run_id: 'sub-1',
      stream_seq: 3,
      root_domain: 'example.com',
      hostname: 'xss.example.com',
      ips: ['169.254.169.254', '100.100.100.200', '203.0.113.10', '::1', 'fe80::1', 'fc00::1'],
      canonical_name: '',
      dns_status: 'resolved',
      wildcard: false,
      http_url: 'javascript:alert(1)',
      http_status: 200,
      title: '',
      sources: ['alienvault'],
      discovered_at: '2026-12-14T00:00:02Z',
    },
    {
      id: 4,
      run_id: 'sub-1',
      stream_seq: 4,
      root_domain: 'example.com',
      hostname: 'random-wild.example.com',
      ips: ['8.8.8.8'],
      canonical_name: '',
      dns_status: 'resolved',
      wildcard: true,
      http_url: 'https://random-wild.example.com',
      http_status: 200,
      title: 'Wildcard',
      sources: ['brute'],
      discovered_at: '2026-12-14T00:00:03Z',
    },
  ]

  const defaultExt = extractFromSubdomainResults(items)
  assert.deepEqual(defaultExt.urls, [
    'https://api.example.com:8443/',
    'http://portal.example.com/',
  ])
  assert.deepEqual(defaultExt.domains, ['api.example.com', 'portal.example.com', 'xss.example.com'])
  assert.deepEqual(defaultExt.publicIps, ['93.184.216.34', '1.1.1.1'])
  assert.deepEqual(defaultExt.wildcardHosts, ['random-wild.example.com'])
  assert.equal(defaultExt.wildcardCount, 1)
  assert.deepEqual(
    defaultExt.protectedIps.map((entry) => entry.target),
    ['10.0.0.1', '127.0.0.1', '172.16.0.5', '192.168.1.2', '169.254.169.254', '100.100.100.200', '203.0.113.10', '::1', 'fe80::1', 'fc00::1'],
  )
  assert.deepEqual(defaultExt.invalidEntries, ['javascript:alert(1)'])

  const withWildcard = extractFromSubdomainResults(items, { includeWildcard: true })
  assert.ok(withWildcard.domains.includes('random-wild.example.com'))
  assert.ok(withWildcard.publicIps.includes('8.8.8.8'))
})

test('validateSendToScanTargets enforces http mode for domains/URLs and IPv4-only port mode', () => {
  // IP-only defaults to ['port', 'http']
  assert.deepEqual(recommendedModesForTargets(['1.1.1.1', '8.8.8.8']), ['port', 'http'])

  // Domain present with port-only mode must fail validation
  const missingHttp = validateSendToScanTargets(['example.com'], ['port'])
  assert.equal(missingHttp.canSubmit, false)
  assert.equal(missingHttp.requiresHttp, true)

  const withHttp = validateSendToScanTargets(['example.com'], ['http'])
  assert.equal(withHttp.canSubmit, true)

  // Protected IP or javascript: URL manually typed into textarea must fail validation
  const withPrivate = validateSendToScanTargets(parseTargetLines('1.1.1.1\n192.168.1.10\njavascript:alert(1)'), ['port', 'http'])
  assert.equal(withPrivate.canSubmit, false)
  assert.equal(withPrivate.blockedTargets.length, 1)
  assert.equal(withPrivate.invalidTargets.length, 1)

  // Public IPv6 with port mode must warn
  const ipv6WithPort = validateSendToScanTargets(['2606:4700:4700::1111'], ['port', 'http'])
  assert.equal(ipv6WithPort.canSubmit, false)
  assert.equal(ipv6WithPort.forbidsPort, true)
  assert.deepEqual(recommendedModesForTargets(['2606:4700:4700::1111']), ['http'])
})

test('SendToScanDrawer end-to-end Playwright verification across subdomain, collection, and tasks list', { timeout: 90000 }, async (t) => {
  const executablePath = findChrome()
  if (!executablePath) {
    t.skip('requires google-chrome on PATH or CHROME_BIN')
    return
  }

  let server
  let browser
  try {
    server = await createServer({
      root: webRoot,
      logLevel: 'error',
      server: { host: '127.0.0.1', port: 0 },
    })
    await server.listen()
    const { port } = server.httpServer.address()

    browser = await chromium.launch({
      executablePath,
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    })
    const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
    const page = await context.newPage()

    const consoleErrors = []
    const pageErrors = []
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text())
    })
    page.on('pageerror', (err) => {
      pageErrors.push(String(err))
    })

    const createdRunPayloads = []
    const createdRunsById = new Map()
    const sourcesRequests = []

    const subdomainRun = {
      id: 'sub-run-1',
      title: '示例资产域子域名探测',
      domains: ['example.com'],
      source_run_ids: [],
      options: {
        passive: true,
        brute_force: true,
        deep_scan: false,
        http_probe: true,
        checks: 'web_metadata',
      },
      status: 'succeeded',
      phase: 'completed',
      attempts: 1,
      progress: 4,
      total: 4,
      discovered: 4,
      warnings: [],
      created_at: '2026-12-14T06:00:00Z',
      started_at: '2026-12-14T06:00:01Z',
      finished_at: '2026-12-14T06:01:00Z',
      selected_sources: ['crtsh', 'subfinder'],
      skipped_sources: [],
    }

    const subdomainItems = [
      {
        id: 101,
        run_id: 'sub-run-1',
        stream_seq: 1,
        root_domain: 'example.com',
        hostname: 'app.example.com',
        ips: ['93.184.216.34', '127.0.0.1', '10.0.0.5'],
        canonical_name: '',
        dns_status: 'resolved',
        wildcard: false,
        http_url: 'https://app.example.com:8443',
        http_status: 200,
        title: 'App Console',
        sources: ['crtsh'],
        discovered_at: '2026-12-14T06:00:10Z',
      },
      {
        id: 102,
        run_id: 'sub-run-1',
        stream_seq: 2,
        root_domain: 'example.com',
        hostname: 'portal.example.com',
        ips: ['1.1.1.1', '172.16.0.8', '192.168.1.9', '169.254.169.254', '100.100.100.200'],
        canonical_name: '',
        dns_status: 'resolved',
        wildcard: false,
        http_url: 'https://portal.example.com',
        http_status: 302,
        title: 'Portal',
        sources: ['subfinder'],
        discovered_at: '2026-12-14T06:00:12Z',
      },
      {
        id: 103,
        run_id: 'sub-run-1',
        stream_seq: 3,
        root_domain: 'example.com',
        hostname: 'edge.example.com',
        ips: ['203.0.113.10', '::1', 'fe80::1'],
        canonical_name: '',
        dns_status: 'resolved',
        wildcard: false,
        http_url: 'javascript:alert(1)',
        http_status: 200,
        title: 'Invalid URL scheme',
        sources: ['crtsh'],
        discovered_at: '2026-12-14T06:00:14Z',
      },
      {
        id: 104,
        run_id: 'sub-run-1',
        stream_seq: 4,
        root_domain: 'example.com',
        hostname: 'wild-noise.example.com',
        ips: ['8.8.8.8'],
        canonical_name: '',
        dns_status: 'resolved',
        wildcard: true,
        wildcard_reason: 'random probe matched',
        http_url: 'https://wild-noise.example.com',
        http_status: 200,
        title: 'Wildcard',
        sources: ['brute'],
        discovered_at: '2026-12-14T06:00:16Z',
      },
    ]

    const collectionRun = {
      id: 'col-run-1',
      keyword: '示例科技有限公司',
      provider: 'tianyancha',
      providers: ['tianyancha'],
      depth: 1,
      holding_percent: 51,
      include_branches: false,
      fields: ['invest'],
      status: 'succeeded',
      attempts: 1,
      progress: 2,
      total: 2,
      icp_cache_hits: 1,
      icp_live_queries: 1,
      created_at: '2026-12-14T05:00:00Z',
      started_at: '2026-12-14T05:00:02Z',
      finished_at: '2026-12-14T05:00:40Z',
    }

    const collectionQuery = {
      run: collectionRun,
      investments: [
        {
          parent_name: '示例科技有限公司',
          child_name: '示例云计算有限公司',
          holding_percent: 100,
          depth: 1,
          source: 'tianyancha',
        },
      ],
      shareholders: [],
      icp_records: [
        {
          unit_name: '示例科技有限公司',
          main_licence: '京ICP备20260001号',
          service_licence: '京ICP备20260001号-1',
          domain: 'example.com',
          nature_name: '企业',
          update_time: '2026-08-01',
          source: 'miit',
        },
        {
          unit_name: '示例云计算有限公司',
          main_licence: '京ICP备20260002号',
          service_licence: '京ICP备20260002号-1',
          domain: 'cloud.example.com',
          nature_name: '企业',
          update_time: '2026-08-02',
          source: 'miit',
        },
        {
          unit_name: '示例云计算有限公司',
          main_licence: '京ICP备20260002号',
          service_licence: '京ICP备20260002号-2',
          domain: 'example.com',
          nature_name: '企业',
          update_time: '2026-08-03',
          source: 'miit',
        },
      ],
      source_errors: [],
      unknown_holding_percent_count: 0,
      relationship_cursor: 1,
      result_cursor: 3,
    }

    await page.route('**/api/**', async (route) => {
      const req = route.request()
      const url = new URL(req.url())
      const path = url.pathname

      if (path === '/api/auth/me') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ authenticated: true, username: 'admin', auth_mode: 'session' }),
        })
      }

      if (path === '/api/worker-pool') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ enabled: true, desired_workers: 1, healthy_workers: 1 }),
        })
      }

      if (path === '/api/library/overview') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            poc_templates: {
              library_total: 40,
              library_enabled: 18,
              library_disabled: 22,
              http_basic_total: 30,
              http_basic_enabled: 12,
              verification_count: 15,
              upstream_catalog_total: 100,
              upstream_vulnerability_count: 80,
            },
            sources: [],
          }),
        })
      }

      if (path === '/api/runs' && req.method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ items: [...createdRunsById.values()] }),
        })
      }

      if (path === '/api/runs' && req.method() === 'POST') {
        const body = JSON.parse(req.postData() || '{}')
        createdRunPayloads.push(body)
        const id = `run-created-${createdRunPayloads.length}`
        const createdRun = {
          id,
          name: body.name,
          targets: body.targets,
          modes: body.modes,
          poc_enabled: !!body.poc_enabled,
          status: 'running',
          created_at: '2026-12-14T07:00:00Z',
          updated_at: '2026-12-14T07:00:00Z',
          task_total: body.targets.length,
          task_done: 0,
          task_failed: 0,
          asset_count: 0,
          target_count: body.targets.length,
          target_done: 0,
          open_port_count: 0,
          http_count: 0,
        }
        createdRunsById.set(id, createdRun)
        return route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify(createdRun),
        })
      }

      const runMatch = path.match(/^\/api\/runs\/([^/]+)$/)
      if (runMatch) {
        const run = createdRunsById.get(decodeURIComponent(runMatch[1]))
        if (run) {
          return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(run) })
        }
      }

      const runResultsMatch = path.match(/^\/api\/runs\/([^/]+)\/results$/)
      if (runResultsMatch) {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            items: [],
            total: 0,
            summary: { targets: 0, open_ports: 0, http_endpoints: 0, targets_with_errors: 0 },
          }),
        })
      }

      if (path === '/api/icw/health') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ enabled: true, status: 'ok', credentials_key_ok: true }),
        })
      }

      if (path === '/api/icw/overview') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            proxies: { ready: 4, total: 5, routable: 4, cn_ready: 2, global_ready: 4 },
            counts: { collection_total: 1, subdomain_total: 1, running_total: 0 },
          }),
        })
      }

      if (path === '/api/icw/settings') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ proxy_pool_notice: '' }),
        })
      }

      if (path === '/api/icw/history') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            total: 2,
            items: [
              {
                id: 'sub-run-1',
                kind: 'subdomain',
                title: subdomainRun.title,
                status: 'succeeded',
                created_at: subdomainRun.created_at,
                started_at: subdomainRun.started_at,
                finished_at: subdomainRun.finished_at,
                summary: { domains: ['example.com'], discovered: 4, phase: 'completed' },
              },
              {
                id: 'col-run-1',
                kind: 'collection',
                title: collectionRun.keyword,
                status: 'succeeded',
                created_at: collectionRun.created_at,
                started_at: collectionRun.started_at,
                finished_at: collectionRun.finished_at,
                summary: { progress: 2, total: 2, phase: 'completed' },
              },
            ],
          }),
        })
      }

      if (path === '/api/icw/subdomain-runs/sub-run-1') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(subdomainRun) })
      }

      if (path === '/api/icw/subdomain-runs/sub-run-1/progress') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            schema_version: 1,
            run_id: 'sub-run-1',
            run_kind: 'subdomain',
            status: 'succeeded',
            observed_at: '2026-12-14T06:01:00Z',
            elapsed_ms: 59000,
            producer_sealed: true,
            stages: [],
            completeness: { complete: true, pending_items: 0, incomplete_items: 0 },
          }),
        })
      }

      if (path === '/api/icw/subdomain-runs/sub-run-1/results') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            run_id: 'sub-run-1',
            items: subdomainItems,
            total: subdomainItems.length,
            counts: { all: 4, web: 3, wildcard: 1 },
          }),
        })
      }

      if (path === '/api/icw/settings/subdomain-sources') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            catalog_version: '2026.12.7',
            policy: { dns_mode: 'system', secret_readback: 'configured_only' },
            groups: [],
            proxy_pools: {},
            items: [
              {
                id: 'crtsh',
                name: 'crt.sh',
                category: 'cert',
                description: 'Certificate Transparency',
                homepage: 'https://crt.sh',
                availability: 'ready',
                auth_mode: 'none',
                configured: true,
                missing_fields: [],
                enabled: true,
                eligible: true,
                network_transport: 'http',
                proxy_mode: 'pool',
                allowed_proxy_modes: ['pool'],
                timeout_seconds: 20,
                max_concurrency: 2,
                revision: 1,
                credential_revision: 0,
              },
            ],
          }),
        })
      }

      if (path === '/api/icw/subdomain-runs/sub-run-1/sources') {
        sourcesRequests.push(`${url.pathname}${url.search}`)
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            run_id: 'sub-run-1',
            items: [
              {
                root_domain: 'example.com',
                source_id: 'crtsh',
                status: 'complete',
                candidate_count: 4,
                pages: 1,
                requests: 1,
                cache_hit: false,
                elapsed_ms: 120,
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
            summary: {
              total_rows: 1,
              succeeded: 1,
              partial: 0,
              failed: 0,
              running: 0,
              skipped: 0,
              queued: 0,
              cancelled: 0,
            },
          }),
        })
      }

      if (path === '/api/icw/queries/col-run-1') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(collectionQuery) })
      }

      if (path === '/api/icw/collection-runs/col-run-1/progress') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            schema_version: 1,
            run_id: 'col-run-1',
            run_kind: 'collection',
            status: 'succeeded',
            observed_at: '2026-12-14T05:00:40Z',
            elapsed_ms: 38000,
            producer_sealed: true,
            stages: [],
            completeness: { complete: true, pending_items: 0, incomplete_items: 0 },
          }),
        })
      }

      if (path === '/api/icw/collection-runs/col-run-1/icp-companies') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ items: [], total: 0, counts: { all_count: 0, pending_count: 0, empty_count: 0 } }),
        })
      }

      return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: `unmocked: ${path}` }) })
    })

    // 1. Subdomain detail -> 一键送扫 -> verify buckets, protected-IP skip indicator, PoC count, submit -> #scans/<runId>
    await page.goto(`http://127.0.0.1:${port}/#subdomain/sub-run-1`, { waitUntil: 'networkidle' })
    await page.getByRole('button', { name: /一键送扫/ }).first().click()

    const modal = page.locator('.ant-modal')
    await modal.getByText('已自动跳过 9 个受目标守卫保护的内网/保留 IP，避免整批创建被拦截').waitFor()
    await modal.getByRole('button', { name: '查看跳过详情' }).click()
    await modal.getByText(/169\.254\.169\.254/).waitFor()
    await modal.getByText('已探测 URL（2）').waitFor()
    await modal.getByText('有效域名（3）').waitFor()
    await modal.getByText('解析公网 IP（2）').waitFor()
    await modal.getByText('包含泛解析子域名（默认排除 1 个）').waitFor()
    await modal.getByText(/当前已启用 12 条兼容 PoC/).waitFor()
    await maybeShot(page, 'subdomain-send-to-scan-modal.png')

    await modal.getByRole('button', { name: /提交扫描任务/ }).click()
    await page.waitForFunction(() => location.hash === '#scans/run-created-1')
    await page.getByRole('button', { name: /返回扫描任务/ }).waitFor()

    assert.equal(createdRunPayloads.length, 1)
    const subPayload = createdRunPayloads[0]
    assert.equal(subPayload.name, '[情报] 示例资产域子域名探测')
    assert.equal(subPayload.poc_enabled, false)
    assert.deepEqual(subPayload.modes, ['port', 'http'])
    for (const forbidden of [
      '127.0.0.1',
      '10.0.0.5',
      '172.16.0.8',
      '192.168.1.9',
      '169.254.169.254',
      '100.100.100.200',
      '203.0.113.10',
      '::1',
      'fe80::1',
      'wild-noise.example.com',
      'javascript:alert(1)',
    ]) {
      assert.equal(subPayload.targets.includes(forbidden), false, `payload must exclude ${forbidden}`)
    }
    assert.ok(subPayload.targets.includes('https://app.example.com:8443/'))
    assert.ok(subPayload.targets.includes('https://portal.example.com/'))
    assert.ok(subPayload.targets.includes('93.184.216.34'))
    assert.ok(subPayload.targets.includes('1.1.1.1'))

    // 1b. SubdomainResultsPanel row selection -> 一键送扫（已选 1）and lazy /sources tab paging
    await page.goto(`http://127.0.0.1:${port}/#subdomain/sub-run-1`, { waitUntil: 'networkidle' })
    assert.equal(sourcesRequests.length, 0, 'default results tab must not poll /sources')
    const activeSlot = page.locator('.page-slot:not([hidden])')
    await activeSlot.getByRole('button', { name: '来源执行明细' }).click()
    await activeSlot.getByText('1 条来源记录').waitFor()
    assert.ok(sourcesRequests.length >= 1)
    assert.ok(sourcesRequests.every((entry) => entry.includes('limit=50&offset=0')))
    const countAfterTab = sourcesRequests.length
    await activeSlot.getByRole('button', { name: /子域名结果/ }).click()
    await activeSlot.locator('tr[data-row-key="101"] .ant-checkbox-wrapper').click()
    assert.equal(sourcesRequests.length, countAfterTab)
    await activeSlot.getByRole('button', { name: /一键送扫（已选 1）/ }).first().click()
    await modal.getByText('已选 1 条子域名').waitFor()
    await modal.getByRole('button', { name: /取\s*消/ }).click()
    await modal.waitFor({ state: 'hidden' })

    // 2. Collection detail -> 一键送扫 -> deduplicated ICP domains & http mode -> submit
    await page.goto(`http://127.0.0.1:${port}/#icp/col-run-1`, { waitUntil: 'networkidle' })
    await activeSlot.getByRole('button', { name: '一键送扫' }).first().click()
    await modal.getByText('已去重 ICP 备案域名（2）').waitFor()
    await maybeShot(page, 'collection-send-to-scan-modal.png')

    await modal.getByRole('button', { name: /提交扫描任务/ }).click()
    await page.waitForFunction(() => location.hash === '#scans/run-created-2')

    assert.equal(createdRunPayloads.length, 2)
    const colPayload = createdRunPayloads[1]
    assert.equal(colPayload.name, '[情报] 示例科技有限公司')
    assert.deepEqual(colPayload.targets, ['example.com', 'cloud.example.com'])
    assert.deepEqual(colPayload.modes, ['http'])
    assert.equal(colPayload.poc_enabled, false)

    // 2b. CollectionResultsPanel ICP tab row selection -> 送扫所选域名
    await page.goto(`http://127.0.0.1:${port}/#icp/col-run-1`, { waitUntil: 'networkidle' })
    await activeSlot.locator('.ant-table-tbody tr.ant-table-row .ant-checkbox-wrapper').nth(1).click()
    await activeSlot.getByRole('button', { name: /送扫所选域名/ }).click()
    await modal.getByText('已选 1 个 ICP 域名').waitFor()
    await modal.getByRole('button', { name: /取\s*消/ }).click()
    await modal.waitFor({ state: 'hidden' })

    // 3. SubdomainWorkbenchPage inline「送扫」button
    await page.goto(`http://127.0.0.1:${port}/#subdomain`, { waitUntil: 'networkidle' })
    await activeSlot.getByRole('button', { name: /送扫/ }).first().click()
    await modal.getByText('已探测 URL（2）').waitFor()
    await maybeShot(page, 'tasks-inline-send-to-scan.png')

    assert.deepEqual(consoleErrors, [], `unexpected console errors: ${consoleErrors.join('; ')}`)
    assert.deepEqual(pageErrors, [], `unexpected page errors: ${pageErrors.join('; ')}`)
  } finally {
    await browser?.close()
    await server?.close()
  }
})
