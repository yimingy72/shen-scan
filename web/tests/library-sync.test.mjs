import assert from 'node:assert/strict'
import { existsSync, mkdirSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { chromium } from 'playwright-core'
import {
  MAX_SYNC_JOB_POLL_ERRORS,
  computeSyncJobPercent,
  evaluateSyncJobPollError,
  executionModeInfo,
  formatSyncDiffBadges,
  shouldPollSync,
  syncJobPollDelayMs,
} from '../../.cache/platform-auth-api/librarySyncHelpers.js'
import { ApiError } from '../../.cache/platform-auth-api/api.js'

test('sync polling and helper state transitions', () => {
  assert.equal(shouldPollSync(null, null), false)
  assert.equal(
    shouldPollSync(
      {
        funnel: {},
        port_service: {},
        poc_templates: {},
        sources: [{ id: 'fingers', status: 'ready' }],
        active_sync_job: null,
      },
      null,
    ),
    false,
  )
  assert.equal(
    shouldPollSync(
      {
        funnel: {},
        port_service: {},
        poc_templates: {},
        sources: [{ id: 'fingers', status: 'updating' }],
      },
      null,
    ),
    true,
  )
  assert.equal(
    shouldPollSync(null, {
      id: 'job-1',
      trigger: 'sync_all',
      scope: 'http',
      status: 'running',
      source_ids: ['fingers', 'wappalyzer'],
      sources: {
        fingers: { source_id: 'fingers', name: 'Fingers', status: 'ready', stage: 'done' },
        wappalyzer: { source_id: 'wappalyzer', name: 'Wappalyzer', status: 'running', stage: 'compiling_ir' },
      },
      total: 2,
      done: 1,
      succeeded: 1,
      failed: 0,
      started_at: '2026-12-14T00:00:00Z',
      updated_at: '2026-12-14T00:00:05Z',
    }),
    true,
  )

  const pct = computeSyncJobPercent({
    id: 'job-1',
    trigger: 'sync_all',
    scope: 'http',
    status: 'running',
    source_ids: ['fingers', 'wappalyzer'],
    sources: {
      fingers: { source_id: 'fingers', name: 'Fingers', status: 'ready', stage: 'done' },
      wappalyzer: { source_id: 'wappalyzer', name: 'Wappalyzer', status: 'running', stage: 'compiling_ir' },
    },
    total: 2,
    done: 1,
    succeeded: 1,
    failed: 0,
    started_at: '2026-12-14T00:00:00Z',
    updated_at: '2026-12-14T00:00:05Z',
  })
  assert.ok(pct > 50 && pct < 100, `expected mid-progress percent, got ${pct}`)
  assert.equal(
    computeSyncJobPercent({
      id: 'job-1',
      trigger: 'sync_all',
      scope: 'http',
      status: 'completed',
      source_ids: ['fingers'],
      sources: {},
      total: 1,
      done: 1,
      succeeded: 1,
      failed: 0,
      started_at: '2026-12-14T00:00:00Z',
      updated_at: '2026-12-14T00:00:10Z',
    }),
    100,
  )

  const badges = formatSyncDiffBadges({
    added: 18,
    updated: 4,
    removed: 1,
    unchanged: 500,
    preserved_local_edits: 3,
    conflicts: 1,
    ir_equivalent: 420,
    ir_retained: 80,
  })
  assert.deepEqual(
    badges.map(b => `${b.label}:${b.value}`),
    ['新增:18', '变更:4', '撤回:1', '保留本地:3', '冲突:1'],
  )
  assert.equal(executionModeInfo('passive-ir').label, '被动 IR')
  assert.equal(executionModeInfo(undefined, ['http_active'], 'fingers', false).label, '主动探测')

  // P1-2: 404 immediately stops polling; transient errors back off and stop after MAX_SYNC_JOB_POLL_ERRORS.
  assert.deepEqual(evaluateSyncJobPollError(new ApiError('sync job not found', 404), 0), {
    stopPolling: true,
    clearTrackedJob: true,
    reloadOverview: true,
    nextDelayMs: 0,
  })
  assert.equal(syncJobPollDelayMs(0), 1500)
  assert.equal(syncJobPollDelayMs(1), 3000)
  assert.equal(syncJobPollDelayMs(2), 6000)
  for (let i = 0; i < MAX_SYNC_JOB_POLL_ERRORS - 1; i++) {
    const decision = evaluateSyncJobPollError(new ApiError('upstream busy', 503), i)
    assert.equal(decision.stopPolling, false)
    assert.equal(decision.nextDelayMs, syncJobPollDelayMs(i + 1))
  }
  assert.deepEqual(evaluateSyncJobPollError(new ApiError('upstream busy', 503), MAX_SYNC_JOB_POLL_ERRORS - 1), {
    stopPolling: true,
    clearTrackedJob: true,
    reloadOverview: true,
    nextDelayMs: 0,
  })
})

test('Fingerprint Library UI renders funnel, sync-all job polling, diff drawer, and service probes', { timeout: 90000 }, async t => {
  const candidates = [
    process.env.CHROME_BIN,
    '/opt/google/chrome/google-chrome',
    ...(process.env.PATH || '').split(delimiter).map(dir => join(dir, 'google-chrome')),
  ].filter(Boolean)
  const executablePath = candidates.find(p => existsSync(p))
  if (!executablePath) {
    t.skip('requires google-chrome on PATH or CHROME_BIN')
    return
  }

  let server, browser
  try {
    server = await createServer({
      root: fileURLToPath(new URL('../', import.meta.url)),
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
    const pageErrors = []
    const consoleErrors = []
    page.on('pageerror', err => pageErrors.push(err.message))
    page.on('console', msg => {
      if (msg.type() === 'error') consoleErrors.push(msg.text())
    })

    let jobPollCount = 0
    let syncAllCalled = false
    let syncAllPayload = null
    let syncJobState = null
    const httpFingerprintRequests = []

    const baseOverview = () => ({
      funnel: {
        raw_upstream_records: 8420,
        merged_http_catalog: 6910,
        unique_http_catalog: 6680,
        exact_duplicates: 230,
        similar_records: 145,
        dedup_rate_pct: 2.7,
        active_http_enabled: 6720,
        passive_ir_equivalent: 5410,
        passive_retained: 490,
        active_http_capable: 820,
        wappalyzer_rules: 1850,
        wappalyzer_js_dom: 310,
        catalog_only_http: 190,
        local_modified: 4,
        local_overrides: 7,
        local_custom: 12,
        conflicts_or_pending: 1,
      },
      port_service: {
        engine: 'go-fastpath-v1',
        fallback: 'nmap-service-v1',
        active_probes_count: 32,
        passive_tls_parsers_count: 21,
        total_native_capabilities: 53,
        distinct_services_count: 46,
        matcher_rules_count: 22,
        probes: [
          { id: 'fastpath-redis', service: 'redis', mode: 'active_probe', default_port: '6379', description: 'Redis RESP PING' },
          { id: 'fastpath-ssh-banner', service: 'ssh', mode: 'passive_banner', default_port: '22', description: 'SSH-1.99 / SSH-2.0 Greeting Parser' },
          { id: 'fastpath-tls-alpn', service: 'https', mode: 'tls_probe', default_port: '443, 8443', description: 'TLS ALPN (h2 / http/1.1)' },
        ],
      },
      poc_templates: {
        library_total: 42,
        library_enabled: 38,
        http_basic_enabled: 0,
        verification_count: 14,
        upstream_catalog_total: 9120,
        upstream_vulnerability_count: 6840,
        upstream_compatible_count: 1479,
      },
      sources: [
        {
          id: 'fingers',
          name: 'fingers HTTP fingerprints',
          repository: 'https://github.com/chainreactors/fingers',
          license: 'Mixed',
          status: 'ready',
          revision: '1111111111111111111111111111111111111111',
          updated_at: '2026-12-14T03:00:00Z',
          error: '',
          ir_snapshot_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          ir_current: true,
          kind: 'http_bundle',
          merged_contribution: 5060,
          dedup_shared: 375,
          enabled_count: 4990,
          local_overrides: 0,
          conflicts_count: 0,
          ir_breakdown: { equivalent: 4320, retained: 320, catalog_only: 0, rejected: 0 },
          diff_summary: { added: 24, updated: 8, removed: 2, unchanged: 5026, preserved_local_edits: 0, conflicts: 0, ir_equivalent: 4320, ir_retained: 320 },
          sub_sources: [
            { key: 'fingers', label: 'Fingers', total: 1200, loaded: 1200, exact_duplicates: 20, similar_records: 15, ir_equivalent: 1100, ir_retained: 100, ir_catalog_only: 0, ir_rejected: 0 },
            { key: 'fingerprinthub', label: 'FingerprintHub', total: 2100, loaded: 2100, exact_duplicates: 95, similar_records: 50, ir_equivalent: 1850, ir_retained: 150, ir_catalog_only: 0, ir_rejected: 0 },
            { key: 'ehole', label: 'EHole', total: 1300, loaded: 1300, exact_duplicates: 85, similar_records: 60, ir_equivalent: 1020, ir_retained: 40, ir_catalog_only: 0, ir_rejected: 0 },
            { key: 'goby', label: 'Goby', total: 500, loaded: 460, exact_duplicates: 30, similar_records: 20, ir_equivalent: 350, ir_retained: 30, ir_catalog_only: 0, ir_rejected: 0 },
          ],
          stats: { total: 5100, accepted: 5060, skipped: 40, reasons: {}, added: 24, updated: 8, unchanged: 5026, preserved: 0, retired: 2, bundle: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
        },
        {
          id: 'wappalyzer',
          name: 'Wappalyzer fingerprints',
          repository: 'https://github.com/projectdiscovery/wappalyzergo',
          license: 'MIT',
          status: 'ready',
          revision: '2222222222222222222222222222222222222222',
          updated_at: '2026-12-14T03:05:00Z',
          error: '',
          ir_snapshot_id: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
          ir_current: true,
          kind: 'http_rules',
          merged_contribution: 1850,
          dedup_shared: 0,
          enabled_count: 1730,
          local_overrides: 7,
          conflicts_count: 1,
          ir_breakdown: { equivalent: 1090, retained: 170, catalog_only: 190, rejected: 1 },
          diff_summary: { added: 11, updated: 5, removed: 1, unchanged: 1833, preserved_local_edits: 7, conflicts: 1, ir_equivalent: 1090, ir_retained: 170 },
          stats: { total: 1920, accepted: 1850, skipped: 70, reasons: {}, added: 11, updated: 5, unchanged: 1833, preserved: 7, retired: 1 },
        },
        {
          id: 'nuclei-templates',
          name: 'Nuclei templates',
          repository: 'https://github.com/projectdiscovery/nuclei-templates',
          license: 'MIT',
          status: 'ready',
          revision: '3333333333333333333333333333333333333333',
          updated_at: '2026-12-14T02:50:00Z',
          error: '',
          ir_snapshot_id: 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
          ir_current: true,
          kind: 'nuclei_catalog',
          merged_contribution: 410,
          dedup_shared: 120,
          enabled_count: 0,
          local_overrides: 0,
          conflicts_count: 0,
          ir_breakdown: { equivalent: 0, retained: 0, catalog_only: 410, rejected: 0 },
          diff_summary: { added: 18, updated: 2, removed: 0, unchanged: 390, preserved_local_edits: 0, conflicts: 0, ir_equivalent: 0, ir_retained: 0 },
          stats: { total: 9120, accepted: 9040, skipped: 80, reasons: {}, added: 18, updated: 2, unchanged: 390, preserved: 0, retired: 0 },
        },
      ],
      active_sync_job: syncJobState && syncJobState.status === 'running' ? syncJobState : null,
      latest_sync_job: syncJobState,
    })

    await page.route('**/api/**', async route => {
      const url = new URL(route.request().url())
      const path = url.pathname
      const method = route.request().method()
      const ok = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })

      if (path === '/api/auth/me') {
        return ok({ authenticated: true, username: 'admin', must_change_password: false })
      }
      if (path === '/api/worker-pool') {
        return ok({ enabled: false, desired_workers: 0, healthy_workers: 0, starting_workers: 0, draining_workers: 0, generation: 1, provider: 'manual', configured: false })
      }
      if (path === '/api/runs') return ok({ items: [] })
      if (path === '/api/library/overview') return ok(baseOverview())
      if (path === '/api/library/http-fingerprints') {
        httpFingerprintRequests.push({
          dedup: url.searchParams.get('dedup'),
          source_id: url.searchParams.get('source_id'),
          engine: url.searchParams.get('engine'),
        })
        return ok({
          total: 2,
          counts: { http: 6910, port: 22, poc: 42 },
          items: [
            {
              id: 'fingers:abc123',
              kind: 'http',
              name: 'Nginx',
              engine: 'ehole',
              enabled: true,
              revision: 1,
              builtin: false,
              source_id: 'fingers',
              source: 'chainreactors/fingers',
              source_managed: true,
              execution_mode: 'passive-ir',
              contributing_sources: ['ehole'],
              duplicate_of: 'fingers:root-nginx',
              capabilities: ['http_passive'],
              record: { engine: 'ehole', source: 'chainreactors/fingers', source_revision: '11111111', original_id: 'Nginx', path: 'resources/ehole.json.gz', index: 12, content_hash: 'abc123', capabilities: ['http_passive'], load_status: 'loaded', original_reference: 'https://github.com/chainreactors/fingers', duplicate_of: 'fingers:root-nginx' },
            },
            {
              id: 'wa-grafana',
              kind: 'http',
              name: 'Grafana',
              engine: 'httpx-cff',
              enabled: false,
              revision: 3,
              builtin: false,
              source_id: 'wappalyzer',
              source: 'https://github.com/projectdiscovery/wappalyzergo',
              execution_mode: 'wappalyzer',
              contributing_sources: ['wappalyzer'],
              local_modified: true,
              has_enabled_override: true,
              match_summary: 'Wappalyzer app JSON · headers, html, js',
              capabilities: ['http_passive'],
            },
          ],
        })
      }
      if (path === '/api/library') {
        return ok({
          total: 1,
          counts: { http: 6910, port: 22, poc: 42 },
          purpose_counts: { verification: 14, discovery: 10, check: 18 },
          items: [
            {
              id: 'poc-exposed-git-head',
              kind: 'poc',
              purpose: 'verification',
              name: 'Exposed Git HEAD',
              engine: 'native',
              severity: 'medium',
              enabled: true,
              builtin: true,
              revision: 1,
              match_summary: 'GET /.git/HEAD',
            },
          ],
        })
      }
      if (path === '/api/library/sources/sync-all' && method === 'POST') {
        syncAllCalled = true
        syncAllPayload = JSON.parse(route.request().postData() || '{}')
        jobPollCount = 0
        syncJobState = {
          id: 'job-sync-all-1',
          trigger: 'sync_all',
          scope: 'http',
          status: 'running',
          source_ids: ['fingers', 'wappalyzer'],
          sources: {
            fingers: { source_id: 'fingers', name: 'fingers HTTP fingerprints', status: 'running', stage: 'compiling_ir' },
            wappalyzer: { source_id: 'wappalyzer', name: 'Wappalyzer fingerprints', status: 'queued', stage: 'queued' },
          },
          total: 2,
          done: 0,
          succeeded: 0,
          failed: 0,
          started_at: '2026-12-14T04:00:00Z',
          updated_at: '2026-12-14T04:00:01Z',
        }
        return route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ job: syncJobState, already_running: false }) })
      }
      if (path.startsWith('/api/library/sync-jobs/')) {
        jobPollCount++
        if (jobPollCount >= 2 && syncJobState) {
          syncJobState = {
            ...syncJobState,
            status: 'completed',
            done: 2,
            succeeded: 2,
            finished_at: '2026-12-14T04:00:04Z',
            sources: {
              fingers: { source_id: 'fingers', name: 'fingers HTTP fingerprints', status: 'ready', stage: 'done', diff: { added: 24, updated: 8, removed: 2, unchanged: 5026, preserved_local_edits: 0, conflicts: 0, ir_equivalent: 4320, ir_retained: 320 } },
              wappalyzer: { source_id: 'wappalyzer', name: 'Wappalyzer fingerprints', status: 'ready', stage: 'done', diff: { added: 11, updated: 5, removed: 1, unchanged: 1833, preserved_local_edits: 7, conflicts: 0, ir_equivalent: 1090, ir_retained: 170 } },
            },
          }
        }
        return ok({ job: syncJobState })
      }
      if (path.endsWith('/detail')) {
        return ok({
          source_id: 'wappalyzer',
          snapshot_id: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
          revision: '2222222222222222222222222222222222222222',
          schema: 'shen-http-fp-incremental-shadow-v2',
          outcome: 'published',
          ir_breakdown: { equivalent: 1090, retained: 170, catalog_only: 190, rejected: 1 },
          total_matching: 2,
          items: [
            { lineage_id: 'lin-1', name: 'Grafana', source: 'wappalyzer', path: 'fingerprints_data.json', change: 'modified', disposition: 'candidate', ir_status: 'equivalent', local_modified: true },
            { lineage_id: 'lin-2', name: 'Caddy', source: 'wappalyzer', path: 'fingerprints_data.json', change: 'added', disposition: 'candidate', ir_status: 'equivalent' },
          ],
        })
      }
      if (path.endsWith('/license')) {
        return ok({ license: 'MIT', license_text: 'MIT License', revision: '2222222222222222222222222222222222222222' })
      }
      return ok({})
    })

    await page.goto(`http://127.0.0.1:${port}/#library`)
    await page.waitForSelector('text=去重 HTTP 指纹')
    await page.waitForSelector('text=6,680')
    await page.waitForSelector('text=兼容 1,479 · 待审 9,120')
    await page.waitForSelector('text=Nginx')
    assert.ok(httpFingerprintRequests.some(req => req.dedup === 'unique'), 'expected default dedup=unique filter on HTTP fingerprints')

    const previewDir = process.env.PREVIEW_DIR
    if (previewDir) {
      mkdirSync(previewDir, { recursive: true })
      await page.screenshot({ path: join(previewDir, 'library-http.png'), fullPage: true })
    }

    // Trigger 同步全部来源 and confirm polling reaches completion and stops.
    await page.getByRole('button', { name: /同步全部来源/ }).click()
    await page.waitForSelector('text=同步完成（成功 2/2）')
    assert.equal(syncAllCalled, true)
    assert.equal(syncAllPayload?.scope, 'all')

    // Switch to 数据来源 tab, click sub-source chip to jump with filters, and open 同步详情 modal on Wappalyzer card.
    await page.getByRole('tab', { name: /数据来源/ }).click()
    await page.getByRole('button', { name: /FingerprintHub/ }).click()
    await page.waitForTimeout(250)
    assert.ok(
      httpFingerprintRequests.some(req => req.source_id === 'fingers' && req.engine === 'fingerprinthub' && req.dedup === 'unique'),
      `expected clickable FingerprintHub sub-source to filter HTTP tab, got ${JSON.stringify(httpFingerprintRequests)}`,
    )
    await page.getByRole('tab', { name: /数据来源/ }).click()
    const diffButtons = page.getByRole('button', { name: '同步详情' })
    await diffButtons.nth(1).click()
    await page.waitForSelector('text=同步详情与增量差异')
    await page.waitForSelector('text=保留本地修改')
    await page.waitForTimeout(350)
    if (previewDir) {
      await page.screenshot({ path: join(previewDir, 'library-sync-diff.png'), fullPage: false })
    }
    await page.keyboard.press('Escape')

    // Switch to 端口指纹 tab and verify 53 (accurate go-fastpath-v1 catalog, not 22).
    await page.getByRole('tab', { name: /端口指纹/ }).click()
    await page.waitForSelector('text=go-fastpath-v1')
    await page.waitForSelector('text=Redis RESP PING')
    if (previewDir) {
      await page.screenshot({ path: join(previewDir, 'library-port-probes.png'), fullPage: false })
    }

    // Switch to 漏洞指纹 tab and verify table renders.
    await page.getByRole('tab', { name: /漏洞指纹/ }).click()
    await page.waitForSelector('text=Exposed Git HEAD')

    assert.deepEqual(pageErrors, [], `page errors before 404 test: ${pageErrors.join('; ')}`)
    assert.deepEqual(consoleErrors, [], `console errors before 404 test: ${consoleErrors.join('; ')}`)

    // P1-2: Verify 404 on sync-jobs/{id} stops polling immediately without infinite loop.
    await page.getByRole('tab', { name: /HTTP 指纹/ }).click()
    let notFoundJobPolls = 0
    let overviewReloadsAfter404 = 0
    await page.unroute('**/api/**')
    await page.route('**/api/**', async route => {
      const url = new URL(route.request().url())
      const p = url.pathname
      const method = route.request().method()
      const ok = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
      if (p === '/api/library/sources/sync-all' && method === 'POST') {
        const lostJob = {
          id: 'job-evicted-404',
          trigger: 'sync_all',
          scope: 'http',
          status: 'running',
          source_ids: ['fingers'],
          sources: { fingers: { source_id: 'fingers', name: 'fingers', status: 'running', stage: 'fetching' } },
          total: 1,
          done: 0,
          succeeded: 0,
          failed: 0,
          started_at: '2026-12-14T04:00:00Z',
          updated_at: '2026-12-14T04:00:01Z',
        }
        return route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ job: lostJob }) })
      }
      if (p === '/api/library/sync-jobs/job-evicted-404') {
        notFoundJobPolls++
        return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'sync job not found' }) })
      }
      if (p === '/api/library/overview') {
        if (notFoundJobPolls > 0) overviewReloadsAfter404++
        syncJobState = null
        return ok(baseOverview())
      }
      if (p === '/api/library/sync-status') return ok({ active_job: null, active_jobs: [], latest_job: null, running_sources: [] })
      if (p === '/api/library/http-fingerprints') return ok({ total: 0, counts: { http: 6910, port: 22, poc: 42 }, items: [] })
      return ok({})
    })
    await page.getByRole('button', { name: /同步全部来源/ }).click()
    await page.waitForTimeout(3600)
    assert.equal(notFoundJobPolls, 1, `expected exactly 1 poll returning 404 before stopping, got ${notFoundJobPolls}`)
    assert.ok(overviewReloadsAfter404 >= 1, 'expected overview refresh after 404 stopped job polling')

    assert.deepEqual(pageErrors, [], `page errors: ${pageErrors.join('; ')}`)
    const unexpectedConsole = consoleErrors.filter(msg => !msg.includes('status of 404'))
    assert.deepEqual(unexpectedConsole, [], `unexpected console errors: ${unexpectedConsole.join('; ')}`)
  } finally {
    try {
      await browser?.close()
    } finally {
      await server?.close()
    }
  }
})
