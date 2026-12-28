import assert from 'node:assert/strict'
import { existsSync, mkdirSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { chromium } from 'playwright-core'

function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    '/opt/google/chrome/google-chrome',
    ...(process.env.PATH || '').split(delimiter).map(dir => join(dir, 'google-chrome')),
  ].filter(Boolean)
  return candidates.find(p => existsSync(p))
}

async function maybeShot(page, name) {
  const dir = process.env.PREVIEW_DIR
  if (!dir) return
  mkdirSync(dir, { recursive: true })
  await page.screenshot({ path: join(dir, name), fullPage: false })
}

test('Nuclei PoC Closed Loop UI: curation promote, batch enable, create run default OFF, and findings evidence drawer', { timeout: 90000 }, async t => {
  const executablePath = findChrome()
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

    // Stateful mock backend covering PoC curation -> run creation -> findings -> evidence drawer
    const promoteRequests = []
    const batchEnableRequests = []
    const createRunRequests = []

    const libraryRules = [
      {
        id: 'poc-existing-disabled',
        kind: 'poc',
        purpose: 'verification',
        name: 'Benign Nacos Config Check',
        description: 'Fixture Nacos check in local library',
        engine: 'nuclei',
        severity: 'high',
        tags: ['nacos'],
        applies_to: ['Nacos'],
        enabled: false,
        builtin: false,
        revision: 2,
        updated_at: '2026-12-14T04:00:00Z',
        source: 'custom',
        http_basic_compatible: true,
        compatibility_reason: 'compatible',
        nuclei: {
          template_id: 'benign-nacos-fixture',
          execution_profile: 'http-basic-v1',
          catalog_only: false,
          compatible_profile: 'http-basic-v1',
          compatibility_reason: 'compatible',
        },
        template: 'id: benign-nacos-fixture\ninfo:\n  name: Benign Nacos Config Check\n  severity: high\n',
      },
    ]

    const upstreamCatalog = [
      {
        id: 'src-nuclei-benign-minio',
        kind: 'poc',
        purpose: 'check',
        name: 'Benign MinIO Fixture Check',
        description: 'Detects benign X-Shen-Test-Fixture header on mock MinIO endpoint',
        engine: 'nuclei',
        severity: 'high',
        tags: ['cve', 'minio'],
        applies_to: ['MinIO'],
        cves: ['CVE-2026-0001'],
        enabled: false,
        promoted: false,
        http_basic_compatible: true,
        compatibility_reason: 'compatible',
        nuclei: {
          template_id: 'benign-minio-fixture',
          catalog_only: true,
          compatible_profile: 'http-basic-v1',
          compatibility_reason: 'compatible',
          purpose_class: 'vulnerability',
        },
        template: `id: benign-minio-fixture\ninfo:\n  name: Benign MinIO Fixture Check\n  author: shen-test\n  severity: high\n  metadata:\n    product: minio\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/health"\n    matchers:\n      - type: word\n        part: header\n        words:\n          - "X-Shen-Test-Fixture: benign-ok"\n`,
      },
      {
        id: 'src-nuclei-benign-redis-tcp',
        kind: 'poc',
        purpose: 'check',
        name: 'Benign Redis TCP Probe',
        description: 'Static read-only TCP PING check compatible with tcp-basic-v1',
        engine: 'nuclei',
        severity: 'high',
        tags: ['redis', 'network'],
        applies_to: ['Redis'],
        enabled: false,
        promoted: false,
        compatible: true,
        http_basic_compatible: false,
        tcp_basic_compatible: true,
        compatible_profile: 'tcp-basic-v1',
        compatibility_reason: 'compatible',
        nuclei: {
          template_id: 'benign-redis-tcp-fixture',
          catalog_only: true,
          compatible_profile: 'tcp-basic-v1',
          compatibility_reason: 'compatible',
          purpose_class: 'vulnerability',
          protocols: ['tcp'],
        },
        template: `id: benign-redis-tcp-fixture\ninfo:\n  name: Benign Redis TCP Probe\n  author: shen-test\n  severity: high\n  metadata:\n    product: Redis\ntcp:\n  - host:\n      - "{{Hostname}}"\n    inputs:\n      - data: "PING\\r\\n"\n    read-size: 512\n    matchers:\n      - type: word\n        words:\n          - "+PONG"\n`,
      },
      {
        id: 'src-nuclei-dns-unsupported',
        kind: 'poc',
        purpose: 'check',
        name: 'Benign DNS Unsupported Entry',
        description: 'Unsupported DNS protocol template stays catalog_only',
        engine: 'nuclei',
        severity: 'medium',
        tags: ['dns'],
        applies_to: [],
        enabled: false,
        promoted: false,
        http_basic_compatible: false,
        compatibility_reason: 'dns protocol not supported in http-basic-v1',
        nuclei: {
          template_id: 'benign-dns-entry',
          catalog_only: true,
          compatibility_reason: 'dns protocol not supported in http-basic-v1',
          purpose_class: 'unknown',
        },
      },
    ]

    const runs = [
      {
        id: 'run-1',
        name: 'benign-poc-verification',
        status: 'completed',
        targets: ['127.0.0.1'],
        target_count: 1,
        input_count: 1,
        open_port_count: 1,
        http_count: 1,
        asset_count: 1,
        task_failed: 0,
        finding_count: 1,
        poc_checked_count: 1,
        poc_enabled: true,
        poc_rules_count: 1,
        modes: ['port', 'http'],
        created_at: '2026-12-14T04:10:00Z',
        web_scan_options: { passive: true, active: true, js_dom: true, screenshot: false, fingerprint_mode: 'fast-v1' },
      },
    ]

    const findings = [
      {
        id: 'obs-poc-1',
        run_id: 'run-1',
        kind: 'poc',
        target: '127.0.0.1',
        ip: '127.0.0.1',
        port: 9000,
        scheme: 'http',
        url: 'http://127.0.0.1:9000/health',
        matched_at: 'http://127.0.0.1:9000/health',
        host: 'http://127.0.0.1:9000',
        title: 'Benign MinIO Fixture Check',
        template_id: 'benign-minio-fixture',
        rule_id: 'poc-benign-minio-fixture',
        rule_name: 'Benign MinIO Fixture Check',
        rule_revision: 1,
        trigger_reason: 'product_match',
        matcher_name: 'fixture-header',
        matched_product: 'MinIO',
        matched_products: ['MinIO'],
        extracted_results: ['benign-extracted-token'],
        curl_command: "curl -X 'GET' 'http://127.0.0.1:9000/health'",
        severity: 'high',
        purpose: 'verification',
        finding_status: 'matched',
        evidence: 'Header X-Shen-Test-Fixture: benign-ok matched',
        request_raw: 'GET /health HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n',
        response_raw: 'HTTP/1.1 200 OK\r\nX-Shen-Test-Fixture: benign-ok\r\n\r\ntoken=benign-extracted-token',
        observed_at: '2026-12-14T04:12:00Z',
        technologies: [{ name: 'MinIO', source: 'nuclei-poc' }],
      },
      {
        id: 'obs-poc-2',
        run_id: 'run-1',
        kind: 'poc',
        target: 'redis.example.test',
        ip: '127.0.0.1',
        port: 6379,
        protocol: 'tcp',
        execution_profile: 'tcp-basic-v1',
        url: 'tcp://redis.example.test:6379',
        matched_at: 'redis.example.test:6379',
        host: 'redis.example.test',
        title: 'Benign Redis TCP Probe',
        template_id: 'benign-redis-tcp-fixture',
        rule_id: 'poc-benign-redis-tcp-fixture',
        rule_name: 'Benign Redis TCP Probe',
        rule_revision: 1,
        trigger_reason: 'service_fingerprint_match',
        matcher_name: 'pong',
        matched_product: 'Redis',
        matched_products: ['Redis'],
        severity: 'high',
        purpose: 'check',
        finding_status: 'matched',
        evidence: 'nuclei tcp matcher status matched',
        request_raw: 'PING\r\n',
        response_raw: '+PONG\r\n',
        observed_at: '2026-12-14T04:13:00Z',
      },
    ]

    await page.addInitScript(() => {
      sessionStorage.setItem('scan-platform-last-run', 'run-1')
    })

    await page.route('**/api/**', async route => {
      const url = new URL(route.request().url())
      const path = url.pathname.replace(/^\/api/, '')
      const method = route.request().method()
      const json = (status, data) =>
        route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) })

      if (path === '/auth/me') {
        return json(200, { authenticated: true, username: 'admin', must_change_password: false })
      }
      if (path === '/worker-pool') {
        return json(200, { enabled: true, desired_workers: 1, pool_workers: 0, online_workers: 1, busy_workers: 0 })
      }
      if (path === '/health' || path === '/system/status') {
        return json(200, { status: 'ok', version: 'test' })
      }
      if (path === '/workers') {
        return json(200, { items: [], total: 0 })
      }
      if (path === '/runs' && method === 'GET') {
        return json(200, { items: runs, total: runs.length })
      }
      if (path === '/runs' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        createRunRequests.push(body)
        const created = {
          id: `run-${runs.length + 1}`,
          name: body.name || 'new-run',
          status: 'queued',
          targets: ['127.0.0.1'],
          target_count: 1,
          input_count: 1,
          open_port_count: 0,
          http_count: 0,
          asset_count: 0,
          task_failed: 0,
          finding_count: 0,
          poc_checked_count: 0,
          poc_enabled: !!body.poc_enabled,
          poc_rules_count: body.poc_enabled ? libraryRules.filter(r => r.enabled).length : 0,
          modes: body.modes || ['port', 'http'],
          created_at: new Date().toISOString(),
          web_scan_options: body.web_scan_options,
        }
        runs.unshift(created)
        return json(201, created)
      }
      if (path === '/runs/run-1') {
        return json(200, runs[0])
      }
      if (path === '/runs/run-1/overview') {
        return json(200, {
          run: runs[0],
          workers_online: 1,
          active_tasks: 0,
          stages: [
            { stage: 'port', total: 1, queued: 0, running: 0, completed: 1, failed: 0, cancelled: 0 },
            { stage: 'service', total: 1, queued: 0, running: 0, completed: 1, failed: 0, cancelled: 0 },
            { stage: 'http', total: 1, queued: 0, running: 0, completed: 1, failed: 0, cancelled: 0 },
            { stage: 'browser', total: 1, queued: 0, running: 0, completed: 1, failed: 0, cancelled: 0 },
            { stage: 'poc', total: 1, queued: 0, running: 0, completed: 1, failed: 0, cancelled: 0 },
          ],
          poc_summary: {
            poc_enabled: true,
            poc_rules_count: runs[0].poc_rules_count,
            findings_total: 1,
            findings_matched: 1,
            findings_not_matched: 0,
            findings_error: 0,
            findings_incomplete: 0,
          },
          findings: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        })
      }
      if (path === '/runs/run-1/assets') {
        return json(200, { items: [], total: 0 })
      }
      if (path === '/runs/run-1/findings') {
        const q = (url.searchParams.get('q') || '').toLowerCase()
        const product = (url.searchParams.get('product') || '').toLowerCase()
        const sev = (url.searchParams.get('severity') || '').toLowerCase()
        const filtered = findings.filter(f => {
          if (sev && f.severity !== sev) return false
          if (product && !(f.matched_products || []).some(p => p.toLowerCase().includes(product))) return false
          if (q && !`${f.title} ${f.template_id} ${f.matched_at}`.toLowerCase().includes(q)) return false
          return true
        })
        return json(200, {
          items: filtered,
          total: filtered.length,
          summary: { matched: filtered.length, error: 0, not_matched: 0, incomplete: 0 },
          severity_counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        })
      }
      if (path === '/observations/obs-poc-1' || path === '/runs/run-1/observations/obs-poc-1') {
        return json(200, findings[0])
      }
      if (path === '/observations/obs-poc-2' || path === '/runs/run-1/observations/obs-poc-2') {
        return json(200, findings[1])
      }
      if (path === '/runs/run-1/poc-policy') {
        return json(200, { enabled: true, mode: 'product_match', rule_ids: [], poc_rules_count: 1 })
      }
      if (path === '/library/overview') {
        const libEnabled = libraryRules.filter(r => r.enabled).length
        const libDisabled = libraryRules.length - libEnabled
        return json(200, {
          http_total: 10,
          http_enabled: 10,
          port_total: 5,
          port_enabled: 5,
          poc_total: libraryRules.length,
          poc_enabled: libEnabled,
          poc_templates: {
            library_total: libraryRules.length,
            library_enabled: libEnabled,
            library_disabled: libDisabled,
            http_basic_total: libraryRules.filter(r => r.execution_profile !== 'tcp-basic-v1').length,
            http_basic_enabled: libraryRules.filter(r => r.enabled && r.execution_profile !== 'tcp-basic-v1').length,
            tcp_basic_total: libraryRules.filter(r => r.execution_profile === 'tcp-basic-v1').length,
            tcp_basic_enabled: libraryRules.filter(r => r.enabled && r.execution_profile === 'tcp-basic-v1').length,
            verification_count: libraryRules.length,
            upstream_catalog_total: upstreamCatalog.length,
            upstream_vulnerability_count: upstreamCatalog.length,
            upstream_compatible_count: upstreamCatalog.filter(r => r.http_basic_compatible || r.tcp_basic_compatible).length,
          },
          sources: [
            {
              id: 'nuclei-templates',
              name: 'Nuclei Templates',
              kind: 'nuclei_catalog',
              repository: 'https://github.com/projectdiscovery/nuclei-templates',
              status: 'ready',
              revision: 'rev-test-0001',
              updated_at: '2026-12-14T04:00:00Z',
              local_overrides: 0,
              merged_contribution: 0,
              dedup_shared: 0,
              enabled_count: 0,
              stats: { total: upstreamCatalog.length, accepted: upstreamCatalog.length },
              ir_breakdown: { catalog_only: upstreamCatalog.length },
              catalog_count: upstreamCatalog.length,
              catalog_total: upstreamCatalog.length,
            },
          ],
          merge_funnel: {
            raw_source_total: 100,
            merged_http_catalog: 100,
            unique_http_catalog: 80,
            exact_duplicate_groups: 10,
            exact_duplicates_merged: 20,
            similar_groups: 2,
            executable_http_ir_count: 75,
            catalog_only_count: upstreamCatalog.length,
          },
          port_service: {
            engine: 'go-fastpath-v1',
            active_probes_count: 32,
            passive_tls_parsers_count: 21,
            total_native_capabilities: 53,
            distinct_services_count: 46,
            matcher_rules_count: 5,
            probes: [],
          },
        })
      }
      if (path === '/library/products') {
        return json(200, { items: ['MinIO', 'Nacos', 'Nginx'] })
      }
      if (path.startsWith('/library/') && method === 'GET' && !path.includes('/sources/') && !['overview', 'products', 'sync-status'].some(s => path.endsWith('/' + s))) {
        const ruleId = decodeURIComponent(path.slice('/library/'.length))
        const found = libraryRules.find(r => r.id === ruleId)
        return json(found ? 200 : 404, found || { error: 'not found' })
      }
      if (path === '/library/poc-ssl-existing' && method === 'PUT') {
        const body = JSON.parse(route.request().postData() || '{}')
        const forbiddenKeys = [
          'source_id',
          'execution_mode',
          'local_modified',
          'upstream_retired',
          'contributing_sources',
          'has_enabled_override',
          'http_basic_compatible',
          'tcp_basic_compatible',
          'ssl_basic_compatible',
          'dns_basic_compatible',
          'compatible',
          'compatible_profile',
          'compatibility_reason',
          'promoted',
        ]
        for (const key of forbiddenKeys) {
          if (key in body) {
            return json(400, { error: `unknown field "${key}"` })
          }
        }
        updateRuleRequests.push(body)
        const target = libraryRules.find(r => r.id === 'poc-ssl-existing')
        if (target) {
          target.name = body.name
          target.template = body.template
          target.revision += 1
        }
        return json(200, target || body)
      }
      if (path === '/library' && method === 'GET') {
        const kind = url.searchParams.get('kind') || 'http'
        if (kind !== 'poc') return json(200, { items: [], total: 0 })
        const en = url.searchParams.get('enabled') || ''
        const prof = url.searchParams.get('execution_profile') || ''
        const items = libraryRules.filter(r => {
          if (en !== '' && String(r.enabled) !== en) return false
          if (prof !== '' && (r.execution_profile || r.nuclei?.execution_profile) !== prof) return false
          return true
        })
        return json(200, {
          items,
          total: items.length,
          purpose_counts: { verification: items.length, discovery: 0, check: 0 },
          poc_counts: {
            total: libraryRules.length,
            enabled: libraryRules.filter(r => r.enabled).length,
            disabled: libraryRules.filter(r => !r.enabled).length,
            http_basic_v1: libraryRules.filter(r => r.execution_profile !== 'tcp-basic-v1').length,
            http_basic_enabled: libraryRules.filter(r => r.enabled && r.execution_profile !== 'tcp-basic-v1').length,
            tcp_basic_v1: libraryRules.filter(r => r.execution_profile === 'tcp-basic-v1').length,
            tcp_basic_enabled: libraryRules.filter(r => r.enabled && r.execution_profile === 'tcp-basic-v1').length,
            native: 0,
            verification: libraryRules.length,
            discovery: 0,
            check: 0,
          },
        })
      }
      if (path === '/library/batch-enable' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        batchEnableRequests.push(body)
        let updated = 0
        for (const item of body.items || []) {
          const rule = libraryRules.find(r => r.id === item.id)
          if (rule) {
            rule.enabled = !!body.enabled
            rule.revision += 1
            updated += 1
          }
        }
        return json(200, { updated_count: updated, items: libraryRules })
      }
      if (path === '/library/sources/nuclei-templates/catalog' && method === 'GET') {
        const compat = url.searchParams.get('compatible')
        const prof = url.searchParams.get('execution_profile') || ''
        const excludeKind = url.searchParams.get('exclude_kind') || ''
        const q = (url.searchParams.get('q') || '').toLowerCase()
        const items = upstreamCatalog.filter(r => {
          const isComp = !!(r.http_basic_compatible || r.tcp_basic_compatible || r.compatible)
          if (compat === 'true' && !isComp) return false
          if (compat === 'false' && isComp) return false
          if (prof && (r.compatible_profile || r.nuclei?.compatible_profile) !== prof) return false
          if (q && !`${r.name} ${r.id} ${r.nuclei?.template_id || ''}`.toLowerCase().includes(q)) return false
          // Simulate a TCP template positioned beyond CreateRun's unfiltered top-100 fetch (limit=100).
          if (!prof && !q && excludeKind === 'http' && url.searchParams.get('limit') === '100' && r.id === 'src-nuclei-benign-redis-tcp') return false
          return true
        })
        return json(200, { items, total: items.length, revision: 'rev-test', converter_version: '8' })
      }
      if (path.startsWith('/library/sources/nuclei-templates/catalog/src-') && method === 'GET') {
        const id = path.split('/').pop()
        const found = upstreamCatalog.find(r => r.id === id)
        return json(found ? 200 : 404, found || { error: 'not found' })
      }
      if (path === '/library/sources/nuclei-templates/catalog/promote' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        promoteRequests.push(body)
        const promoted = []
        for (const item of body.items || []) {
          const src = upstreamCatalog.find(r => r.id === item.rule_id)
          if (!src) continue
          src.promoted = true
          const prof = src.compatible_profile || 'http-basic-v1'
          const created = {
            ...src,
            id: `poc-promoted-${src.nuclei.template_id}`,
            kind: 'poc',
            purpose: 'check',
            enabled: !!item.enabled,
            applies_to: item.applies_to || src.applies_to,
            revision: 1,
            source: 'nuclei-templates',
            execution_profile: prof,
            nuclei: { ...src.nuclei, catalog_only: false, execution_profile: prof },
          }
          if (!libraryRules.some(r => r.id === created.id)) {
            libraryRules.unshift(created)
          }
          promoted.push(created)
        }
        return json(201, { items: promoted, count: promoted.length, skipped_count: 0 })
      }
      if (path === '/library/sync-status') {
        return json(200, { sources: [] })
      }
      return json(200, { items: [], total: 0 })
    })

    await page.goto(`http://127.0.0.1:${port}/#library`, { waitUntil: 'networkidle' })

    // 1. Go to 漏洞指纹 tab
    await page.getByRole('tab', { name: /漏洞指纹/ }).click()
    await page.getByText('已启用 / 兼容').waitFor()
    await maybeShot(page, '01-library-poc-tab.png')

    // 2. Switch to 上游待审核, verify both HTTP and TCP compatible entries, promote & enable MinIO HTTP
    await page.getByText(/上游待审核 \(3\)/).click()
    await page.getByText('Benign MinIO Fixture Check').waitFor()
    await page.getByText('Benign Redis TCP Probe').waitFor()
    await page.getByRole('button', { name: '预览与审核' }).first().click()
    await page.getByText('关联产品绑定（applies_to，必填）').waitFor()
    await page.waitForTimeout(350)
    await maybeShot(page, '02-upstream-promote-modal.png')

    await page.getByRole('button', { name: '加入并启用 PoC' }).click()
    await page.waitForTimeout(300)
    assert.equal(promoteRequests.length, 1)
    assert.equal(promoteRequests[0].items[0].rule_id, 'src-nuclei-benign-minio')
    assert.equal(promoteRequests[0].items[0].enabled, true)

    // 3. Switch to 未启用, select existing rule, batch enable
    await page.getByText(/未启用 \(1\)/).click()
    await page.getByText('Benign Nacos Config Check').waitFor()
    await page.getByRole('checkbox', { name: '选择 Benign Nacos Config Check' }).check()
    await page.getByRole('button', { name: '批量启用' }).click()
    await page.waitForTimeout(300)
    assert.equal(batchEnableRequests.length, 1)
    assert.equal(batchEnableRequests[0].enabled, true)
    assert.equal(batchEnableRequests[0].items[0].id, 'poc-existing-disabled')

    // 4. Open 新建扫描 modal: verify PoC switch default OFF + live count, then toggle ON
    await page.getByRole('button', { name: '扫描任务' }).click()
    await page.getByRole('button', { name: /新建扫描/ }).click()
    await page.getByText(/当前已启用 2 条兼容 PoC/).waitFor()
    const pocSwitch = page.getByRole('switch', { name: '漏洞验证 (PoC)' })
    assert.equal(await pocSwitch.getAttribute('aria-checked'), 'false')
    await maybeShot(page, '03-create-run-poc.png')

    await pocSwitch.click()
    assert.equal(await pocSwitch.getAttribute('aria-checked'), 'true')
    await page.getByPlaceholder('例如：生产环境巡检').fill('verify-closed-loop')
    await page.getByPlaceholder(/192\.0\.2\.10/).fill('127.0.0.1')
    await page.getByRole('button', { name: '创建任务' }).click()
    await page.waitForTimeout(300)
    assert.equal(createRunRequests.length, 1)
    assert.equal(createRunRequests[0].poc_enabled, true)

    // 5. Inspect run-1 Overview + Findings (HTTP + TCP) + EvidenceModal
    await page.getByRole('button', { name: '扫描任务', exact: true }).click()
    await page.getByRole('button', { name: 'benign-poc-verification', exact: true }).click()
    await page.getByText('漏洞发现 (PoC)').waitFor()
    await page.getByText(/冻结 1 条/).waitFor()
    await page.getByRole('button', { name: /漏洞发现 · 1/ }).click()
    await page.getByText('benign-minio-fixture').waitFor()
    await page.getByText('benign-redis-tcp-fixture').waitFor()
    await page.getByText('redis.example.test:6379').waitFor()
    await page.getByText('fixture-header').waitFor()
    await page.getByRole('button', { name: '详情' }).first().click()
    await page.getByText('benign-extracted-token', { exact: true }).waitFor()
    await page.getByText("curl -X 'GET' 'http://127.0.0.1:9000/health'").waitFor()
    await page.waitForTimeout(350)
    await maybeShot(page, '04-run-findings-modal.png')

    // 6. Quick single-vuln scan from 漏洞指纹 jumps to #scans and submits HTTP direct mode
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: '指纹库', exact: true }).click()
    await page.getByRole('tab', { name: /漏洞指纹/ }).click()
    await page.getByRole('button', { name: '单漏洞检测' }).first().click()
    await page.getByText('指定漏洞模板（1–20 条）').waitFor()
    await page.getByPlaceholder('例如：CVE 定向漏洞验证').fill('direct-quick-vuln')
    await page.getByPlaceholder(/192\.0\.2\.10/).fill('https://direct.example.test')
    await page.getByRole('button', { name: '创建任务' }).click()
    await page.waitForTimeout(300)
    assert.equal(createRunRequests.length, 2)
    assert.equal(createRunRequests[1].poc_enabled, true)
    assert.equal(createRunRequests[1].poc_dispatch_mode, 'direct')
    assert.deepEqual(createRunRequests[1].modes, ['http'])
    assert.ok(createRunRequests[1].poc_rule_ids.length === 1)

    // 7. Quick TCP single-vuln scan from 上游待审核 (tcp-basic-v1, simulated outside initial top 100)
    // retains [TCP] metadata + submits service mode for host:port without falling back to ['http']
    await page.getByRole('button', { name: '指纹库', exact: true }).click()
    await page.getByRole('tab', { name: /漏洞指纹/ }).click()
    await page.getByText(/上游待审核 \(3\)/).click()
    await page.getByLabel('协议通道').click()
    await page.getByText('TCP (tcp-basic-v1)', { exact: true }).click()
    await page.getByText('Benign Redis TCP Probe').waitFor()
    await page.getByRole('button', { name: '单漏洞检测' }).first().click()
    await page.getByText('指定漏洞模板（1–20 条）').waitFor()
    await page.getByText(/\[TCP\].*Benign Redis TCP Probe/).waitFor()
    await page.getByPlaceholder('例如：CVE 定向漏洞验证').fill('direct-quick-tcp-vuln')
    await page.getByPlaceholder(/192\.0\.2\.10/).fill('redis.example.test:6379')
    await page.getByRole('button', { name: '创建任务' }).click()
    await page.waitForTimeout(300)
    assert.equal(createRunRequests.length, 3)
    assert.equal(createRunRequests[2].poc_enabled, true)
    assert.equal(createRunRequests[2].poc_dispatch_mode, 'direct')
    assert.deepEqual(createRunRequests[2].modes, ['service'])
    assert.deepEqual(createRunRequests[2].poc_rule_ids, ['src-nuclei-benign-redis-tcp'])
  } finally {
    await browser?.close()
    await server?.close()
  }
})

test('Nuclei PoC Deepening: batch promote, custom YAML validate/save, SSL/DNS filters, Markdown export, and one-click retest', { timeout: 90000 }, async t => {
  const executablePath = findChrome()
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

    const promoteRequests = []
    const validateRequests = []
    const createCustomRequests = []
    const updateRuleRequests = []
    const exportRequests = []
    const createRunRequests = []

    const libraryRules = [
      {
        id: 'poc-ssl-existing',
        kind: 'poc',
        purpose: 'verification',
        name: 'SSL Weak TLS Version',
        engine: 'nuclei',
        severity: 'medium',
        tags: ['ssl', 'tls'],
        applies_to: ['ssl/tls'],
        enabled: true,
        builtin: false,
        revision: 1,
        source: 'nuclei-templates',
        source_id: 'nuclei-templates',
        execution_mode: 'active',
        local_modified: false,
        upstream_retired: false,
        execution_profile: 'ssl-basic-v1',
        ssl_basic_compatible: true,
        compatible: true,
        nuclei: {
          template_id: 'ssl-weak-tls',
          execution_profile: 'ssl-basic-v1',
          compatible_profile: 'ssl-basic-v1',
        },
        template: 'id: ssl-weak-tls\ninfo:\n  name: SSL Weak TLS Version\n  severity: medium\nssl:\n  - address: "{{Hostname}}"\n    min_version: tls10\n    tls_version_enum: true\n    matchers:\n      - type: word\n        part: tls_version\n        words:\n          - "tls10"\n',
      },
    ]

    const upstreamCatalog = [
      {
        id: 'src-nuclei-ssl-expired',
        kind: 'poc',
        purpose: 'check',
        name: 'Upstream SSL Expired Cert',
        engine: 'nuclei',
        severity: 'medium',
        tags: ['ssl', 'cert'],
        applies_to: ['ssl/tls'],
        enabled: false,
        promoted: false,
        compatible: true,
        ssl_basic_compatible: true,
        compatible_profile: 'ssl-basic-v1',
        nuclei: { template_id: 'ssl-expired-cert', catalog_only: true, compatible_profile: 'ssl-basic-v1', purpose_class: 'vulnerability', protocols: ['ssl'] },
      },
      {
        id: 'src-nuclei-dns-dmarc',
        kind: 'poc',
        purpose: 'check',
        name: 'Upstream DNS Missing DMARC',
        engine: 'nuclei',
        severity: 'info',
        tags: ['dns', 'dmarc'],
        applies_to: [],
        enabled: false,
        promoted: false,
        compatible: true,
        dns_basic_compatible: true,
        compatible_profile: 'dns-basic-v1',
        nuclei: { template_id: 'dns-dmarc-check', catalog_only: true, compatible_profile: 'dns-basic-v1', purpose_class: 'vulnerability', protocols: ['dns'] },
      },
    ]

    const runs = [
      {
        id: 'run-deep-1',
        name: 'ssl-dns-verification-run',
        status: 'completed',
        targets: ['portal.example.com'],
        target_count: 1,
        input_count: 1,
        open_port_count: 1,
        http_count: 1,
        asset_count: 1,
        task_failed: 0,
        finding_count: 2,
        poc_checked_count: 2,
        poc_enabled: true,
        poc_rules_count: 2,
        modes: ['port', 'http'],
        created_at: '2026-12-28T06:00:00Z',
      },
    ]

    const findings = [
      {
        id: 'obs-ssl-1',
        run_id: 'run-deep-1',
        kind: 'poc',
        target: 'portal.example.com',
        host: 'portal.example.com',
        ip: '198.51.100.20',
        port: 443,
        protocol: 'ssl',
        execution_profile: 'ssl-basic-v1',
        url: 'ssl://portal.example.com:443',
        matched_at: 'portal.example.com:443',
        template_id: 'ssl-weak-tls',
        rule_id: 'poc-ssl-existing',
        rule_name: 'SSL Weak TLS Version',
        rule_revision: 1,
        matcher_name: 'tls10',
        severity: 'medium',
        purpose: 'verification',
        finding_status: 'matched',
        evidence: 'nuclei ssl matcher status matched',
        observed_at: '2026-12-28T06:02:00Z',
      },
      {
        id: 'obs-dns-1',
        run_id: 'run-deep-1',
        kind: 'poc',
        target: 'portal.example.com',
        host: 'portal.example.com',
        ip: '',
        port: 0,
        protocol: 'dns',
        execution_profile: 'dns-basic-v1',
        url: 'dns://portal.example.com',
        matched_at: '_dmarc.portal.example.com',
        template_id: 'dns-dmarc-check',
        rule_id: 'poc-promoted-dns-dmarc-check',
        rule_name: 'Upstream DNS Missing DMARC',
        rule_revision: 1,
        matcher_name: 'dmarc-missing',
        severity: 'info',
        purpose: 'check',
        finding_status: 'matched',
        evidence: 'nuclei dns matcher status matched',
        observed_at: '2026-12-28T06:01:00Z',
      },
    ]

    await page.addInitScript(() => {
      sessionStorage.setItem('scan-platform-last-run', 'run-deep-1')
    })

    await page.route('**/api/**', async route => {
      const url = new URL(route.request().url())
      const path = url.pathname.replace(/^\/api/, '')
      const method = route.request().method()
      const json = (status, data) =>
        route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) })

      if (path === '/auth/me') return json(200, { authenticated: true, username: 'admin', must_change_password: false })
      if (path === '/worker-pool') return json(200, { enabled: true, desired_workers: 1, online_workers: 1 })
      if (path === '/health' || path === '/system/status') return json(200, { status: 'ok' })
      if (path === '/workers') return json(200, { items: [], total: 0 })
      if (path === '/runs' && method === 'GET') return json(200, { items: runs, total: runs.length })
      if (path === '/runs' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        createRunRequests.push(body)
        const created = { id: `run-deep-${runs.length + 1}`, name: body.name, status: 'queued', targets: body.targets, modes: body.modes, poc_enabled: !!body.poc_enabled, poc_dispatch_mode: body.poc_dispatch_mode, poc_rules_count: (body.poc_rule_ids || []).length, target_count: 1, input_count: 1, open_port_count: 0, http_count: 0, asset_count: 0, task_failed: 0, finding_count: 0, poc_checked_count: 0, created_at: new Date().toISOString() }
        runs.unshift(created)
        return json(201, created)
      }
      if (path === '/runs/run-deep-1') return json(200, runs[0])
      if (path === '/runs/run-deep-1/overview') {
        return json(200, {
          run: runs[0],
          stages: [{ stage: 'poc', total: 2, queued: 0, running: 0, completed: 2, failed: 0, cancelled: 0 }],
          poc_summary: { poc_enabled: true, poc_rules_count: 2, findings_total: 2, findings_matched: 2, findings_not_matched: 0, findings_error: 0, findings_incomplete: 0 },
        })
      }
      if (path === '/runs/run-deep-1/assets') return json(200, { items: [], total: 0 })
      if (path === '/runs/run-deep-1/findings') {
        return json(200, { items: findings, total: findings.length, summary: { matched: 2, error: 0, not_matched: 0, incomplete: 0 }, severity_counts: { medium: 1, info: 1 } })
      }
      if (path === '/runs/run-deep-1/findings/export') {
        const fmt = url.searchParams.get('format') || 'json'
        exportRequests.push(fmt)
        if (fmt === 'markdown') {
          return route.fulfill({ status: 200, contentType: 'text/markdown; charset=utf-8', body: '# 漏洞扫描防守评估报告\n' })
        }
        return json(200, { items: findings })
      }
      if (path === '/observations/obs-ssl-1' || path === '/runs/run-deep-1/observations/obs-ssl-1') return json(200, findings[0])
      if (path === '/library/overview') {
        return json(200, {
          poc_templates: {
            library_total: libraryRules.length,
            library_enabled: libraryRules.filter(r => r.enabled).length,
            library_disabled: libraryRules.filter(r => !r.enabled).length,
            ssl_basic_total: libraryRules.filter(r => r.execution_profile === 'ssl-basic-v1').length,
            ssl_basic_enabled: libraryRules.filter(r => r.enabled && r.execution_profile === 'ssl-basic-v1').length,
            dns_basic_total: libraryRules.filter(r => r.execution_profile === 'dns-basic-v1').length,
            dns_basic_enabled: libraryRules.filter(r => r.enabled && r.execution_profile === 'dns-basic-v1').length,
            upstream_catalog_total: upstreamCatalog.length,
            upstream_compatible_count: upstreamCatalog.length,
          },
          sources: [{ id: 'nuclei-templates', name: 'Nuclei Templates', kind: 'nuclei_catalog', status: 'ready', revision: 'rev-test', stats: { total: upstreamCatalog.length, accepted: upstreamCatalog.length }, ir_breakdown: { catalog_only: upstreamCatalog.length } }],
        })
      }
      if (path === '/library/nuclei/validate' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        validateRequests.push(body)
        if ((body.template || '').includes('AXFR')) {
          return json(200, { valid: false, compatibility_reason: 'dns record type "AXFR" is prohibited', errors: ['dns record type "AXFR" is prohibited'] })
        }
        return json(200, {
          valid: true,
          kind: 'poc',
          execution_profile: 'dns-basic-v1',
          compatible_profile: 'dns-basic-v1',
          compatibility_reason: 'compatible',
          template_id: 'custom-dns-dmarc-check',
          name: 'Custom DNS DMARC Check',
          severity: 'info',
          tags: ['custom', 'dns', 'dmarc'],
          suggested_applies_to: ['dns'],
        })
      }
      if (path === '/library' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        createCustomRequests.push(body)
        const created = {
          ...body,
          revision: 1,
          execution_profile: 'dns-basic-v1',
          compatible_profile: 'dns-basic-v1',
          dns_basic_compatible: true,
          compatible: true,
          nuclei: { template_id: 'custom-dns-dmarc-check', execution_profile: 'dns-basic-v1', compatible_profile: 'dns-basic-v1' },
        }
        libraryRules.unshift(created)
        return json(201, created)
      }
      if (path.startsWith('/library/') && method === 'GET' && !path.includes('/sources/') && !['overview', 'products', 'sync-status'].some(s => path.endsWith('/' + s))) {
        const ruleId = decodeURIComponent(path.slice('/library/'.length))
        const found = libraryRules.find(r => r.id === ruleId)
        return json(found ? 200 : 404, found || { error: 'not found' })
      }
      if (path === '/library/poc-ssl-existing' && method === 'PUT') {
        const body = JSON.parse(route.request().postData() || '{}')
        const forbiddenKeys = [
          'source_id',
          'execution_mode',
          'local_modified',
          'upstream_retired',
          'contributing_sources',
          'has_enabled_override',
          'http_basic_compatible',
          'tcp_basic_compatible',
          'ssl_basic_compatible',
          'dns_basic_compatible',
          'compatible',
          'compatible_profile',
          'compatibility_reason',
          'promoted',
        ]
        for (const key of forbiddenKeys) {
          if (key in body) {
            return json(400, { error: `unknown field "${key}"` })
          }
        }
        updateRuleRequests.push(body)
        const target = libraryRules.find(r => r.id === 'poc-ssl-existing')
        if (target) {
          target.name = body.name
          target.template = body.template
          target.revision += 1
        }
        return json(200, target || body)
      }
      if (path === '/library' && method === 'GET') {
        const prof = url.searchParams.get('execution_profile') || ''
        const items = libraryRules.filter(r => !prof || (r.execution_profile || r.nuclei?.execution_profile) === prof)
        return json(200, { items, total: items.length, poc_counts: { total: libraryRules.length, enabled: libraryRules.filter(r => r.enabled).length, http_basic_v1: 0, ssl_basic_v1: 1, ssl_basic_enabled: 1, dns_basic_v1: 0, dns_basic_enabled: 0, native: 0 } })
      }
      if (path === '/library/sources/nuclei-templates/catalog' && method === 'GET') {
        const prof = url.searchParams.get('execution_profile') || ''
        const items = upstreamCatalog.filter(r => !prof || (r.compatible_profile || r.nuclei?.compatible_profile) === prof)
        return json(200, { items, total: items.length, revision: 'rev-test', converter_version: '9' })
      }
      if (path === '/library/sources/nuclei-templates/catalog/promote' && method === 'POST') {
        const body = JSON.parse(route.request().postData() || '{}')
        promoteRequests.push(body)
        const promoted = []
        for (const item of body.items || []) {
          const src = upstreamCatalog.find(r => r.id === item.rule_id)
          if (!src) continue
          src.promoted = true
          const created = {
            ...src,
            id: `poc-promoted-${src.nuclei.template_id}`,
            enabled: !!(body.enable ?? item.enabled),
            applies_to: item.applies_to?.length ? item.applies_to : ['dns'],
            revision: 1,
            execution_profile: src.compatible_profile,
            nuclei: { ...src.nuclei, catalog_only: false, execution_profile: src.compatible_profile },
          }
          libraryRules.unshift(created)
          promoted.push(created)
        }
        return json(201, { items: promoted, promoted: promoted.length, updated: 0, skipped: 0, skipped_count: 0, count: promoted.length, errors: [] })
      }
      return json(200, { items: [], total: 0 })
    })

    // 1. Batch promote SSL + DNS upstream templates via multi-select + preview modal
    await page.goto(`http://127.0.0.1:${port}/#library`, { waitUntil: 'networkidle' })
    await page.getByRole('tab', { name: /漏洞指纹/ }).click()
    await page.getByText(/上游待审核 \(2\)/).click()
    await page.getByText('Upstream SSL Expired Cert').waitFor()
    await page.getByRole('checkbox', { name: '选择上游模板 Upstream SSL Expired Cert' }).check()
    await page.getByRole('checkbox', { name: '选择上游模板 Upstream DNS Missing DMARC' }).check()
    await page.getByRole('button', { name: '批量入库并启用' }).click()
    await page.getByText('确认批量入库并启用 PoC 模板').waitFor()
    await page.getByText('SSL 1 条').waitFor()
    await page.getByText('DNS 1 条').waitFor()
    await page.getByRole('button', { name: '确认入库并启用' }).click()
    await page.getByText('已入库 2 条并启用').waitFor()
    assert.equal(promoteRequests.length, 1)
    assert.equal(promoteRequests[0].enable, true)
    assert.equal(promoteRequests[0].items.length, 2)

    // 2. Test DNS protocol filter, create custom YAML template, and edit upstream-managed PoC rule cleanly without unknown fields
    await page.getByText(/已入库全部/).click()
    await page.getByLabel('PoC 协议').click()
    await page.getByText('SSL (ssl-basic-v1)', { exact: true }).click()
    await page.getByText('SSL Weak TLS Version').waitFor()
    await page.locator('tr', { hasText: 'SSL Weak TLS Version' }).getByRole('button', { name: '编辑' }).click()
    await page.getByText(/编辑漏洞模板/).waitFor()
    await page.getByRole('button', { name: '校验并保存修改' }).click()
    await page.waitForTimeout(300)
    assert.equal(updateRuleRequests.length, 1)
    for (const forbidden of ['source_id', 'execution_mode', 'local_modified', 'upstream_retired', 'ssl_basic_compatible', 'compatible']) {
      assert.equal(forbidden in updateRuleRequests[0], false, `PUT /api/library/{id} must not send ${forbidden}`)
    }

    await page.getByLabel('PoC 协议').click()
    await page.getByText('DNS (dns-basic-v1)', { exact: true }).click()
    await page.getByText('Upstream DNS Missing DMARC').waitFor()
    await page.getByRole('button', { name: /新建漏洞模板/ }).click()
    await page.getByLabel('自定义 Nuclei YAML 模板').fill('id: bad-dns\ninfo:\n  name: Bad\n  severity: high\ndns:\n  - name: "{{FQDN}}"\n    type: AXFR\n    matchers:\n      - type: word\n        words: ["SOA"]\n')
    await page.getByRole('button', { name: /安全校验/ }).click()
    await page.getByText(/prohibited/).first().waitFor()
    await page.getByRole('button', { name: 'DNS 模板' }).click()
    await page.getByRole('button', { name: /安全校验/ }).click()
    await page.getByText('DNS 安全通道 (dns-basic-v1)').waitFor()
    await page.getByRole('button', { name: /校验并创建模板/ }).click()
    await page.waitForTimeout(300)
    assert.equal(validateRequests.length, 3)
    assert.equal(createCustomRequests.length, 1)

    // 3. Findings Markdown export & one-click retest prefill on SSL finding
    await page.getByRole('button', { name: '扫描任务', exact: true }).click()
    await page.getByRole('button', { name: 'ssl-dns-verification-run', exact: true }).click()
    await page.getByRole('button', { name: /漏洞发现/ }).click()
    await page.getByText('SSL Weak TLS Version').first().waitFor()
    await page.getByText('Upstream DNS Missing DMARC').first().waitFor()
    await page.locator('.ant-dropdown-trigger').filter({ hasText: /导\s*出|导出/ }).click()
    await page.getByText('导出 Markdown 报告').click()
    await page.waitForTimeout(250)
    assert.deepEqual(exportRequests, ['markdown'])

    await page.getByRole('button', { name: '一键复测' }).first().click()
    await page.getByText('指定漏洞模板（1–20 条）').waitFor()
    await page.getByText(/\[SSL\].*SSL Weak TLS Version/).waitFor()
    const targetText = await page.getByPlaceholder(/192\.0\.2/).inputValue()
    assert.equal(targetText, 'portal.example.com:443')
    await page.getByRole('button', { name: '创建任务' }).click()
    await page.waitForTimeout(300)
    assert.equal(createRunRequests.length, 1)
    assert.equal(createRunRequests[0].poc_dispatch_mode, 'direct')
    assert.deepEqual(createRunRequests[0].targets, ['portal.example.com:443'])
    assert.deepEqual(createRunRequests[0].poc_rule_ids, ['poc-ssl-existing'])
    assert.deepEqual(createRunRequests[0].modes, ['service'])
  } finally {
    await browser?.close()
    await server?.close()
  }
})
