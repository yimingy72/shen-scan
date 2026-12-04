// Real production frontend, loopback API fixture, existing Playwright/Chrome.
// No database, Agent, cloud API, scan target, or production connection.
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { resolve, extname, sep, join } from 'node:path'

const arg = name => process.argv[process.argv.indexOf(name) + 1]
assert.ok(process.argv.includes('--dist') && process.argv.includes('--out'))
assert.ok(process.env.WORKERS_TEST_PLAYWRIGHT, 'Set WORKERS_TEST_PLAYWRIGHT to an existing Playwright package.json')
const require = createRequire(resolve(process.env.WORKERS_TEST_PLAYWRIGHT))
const { chromium } = require('playwright-core')
const dist = resolve(arg('--dist')), out = resolve(arg('--out'))
await mkdir(out, { recursive: false })

const token = 'manual-participation-local-fixture'
const task = { id: 'task-existing', run_id: 'run-existing', run_name: '在途扫描', type: 'http', target: 'fixture.invalid' }
const worker = (id, instance_id, status, extra = {}) => ({ id, instance_id, hostname: instance_id, status,
  session_id: `${id}-session`, maintenance: false, agent_version: 'fixture', last_heartbeat: new Date().toISOString(), spec: {}, active_tasks: [], ...extra })
const local = worker('local/worker', 'manual-60-205-145-78', 'draining', { hostname: '主控本机', active_tasks: [task] })
const workers = [local,
  worker('office-worker', 'custom-stable-instance', 'draining', { hostname: 'i-cloud-looking-host', spec: { drain_reason: 'worker pool disabled' } }),
  worker('cloud-drain', 'i-drain', 'draining', { hostname: 'manual-looking-cloud' }),
  worker('cloud-maint-drain', 'i-maint-drain', 'ready', { maintenance: true }),
  worker('cloud-released', 'i-released', 'ready', { maintenance: true }),
  worker('cloud-ready', 'i-ready', 'ready'),
  worker('cloud-busy', 'i-busy', 'running', { maintenance: true, active_tasks: [task] }),
  worker('unconfirmed-stop', 'unconfirmed-instance', 'draining', { maintenance: true, spec: { drain_reason: 'instance termination scheduled', termination_at: '2026-12-04T08:00:00Z' } }),
  worker('legacy-worker', 'legacy-instance', 'draining', { session_id: '' }),
]
const cloud = (instance_id, extra = {}) => ({ instance_id, state: 'Running', released: false, details: {}, ...extra })
const instances = [cloud('i-drain', { drain_started: '2026-12-04T04:00:00Z' }),
  cloud('i-maint-drain', { drain_started: '2026-12-04T04:00:00Z' }),
  cloud('i-released', { released: true }), cloud('i-ready'), cloud('i-busy')]
const pool = { enabled: false, desired_workers: 10, generation: 4, provider: 'aliyun', configured: true, healthy_workers: 2, starting_workers: 0, draining_workers: 3 }
const requests = [], errors = [], results = [], cleanup = {}
let failInventory = false, browser, context, page
const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost')
  const json = (code, value) => res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(JSON.stringify(value))
  try {
    if (!url.pathname.startsWith('/api/')) {
      const file = resolve(dist, '.' + (url.pathname === '/' ? '/index.html' : url.pathname))
      if (!file.startsWith(dist + sep)) return res.writeHead(403).end()
      return res.writeHead(200, { 'Content-Type': ({ '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' })[extname(file)] || 'application/octet-stream' }).end(await readFile(file))
    }
    const entry = { method: req.method, path: req.url }
    requests.push(entry)
    if (req.headers.authorization !== `Bearer ${token}`) return json(401, { error: 'fixture unauthorized' })
    if (req.method === 'POST' && /^\/api\/workers\/[^/]+\/maintenance$/.test(url.pathname)) {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      entry.body = JSON.parse(Buffer.concat(chunks).toString())
      const w = workers.find(w => w.id === decodeURIComponent(url.pathname.split('/')[3]))
      if (!w) return json(404, { error: 'worker not found' })
      if (entry.body.expected_session_id !== w.session_id) {
        entry.code = 409
        return json(409, { error: 'worker session changed; reload before changing maintenance' })
      }
      assert.equal(typeof entry.body.enabled, 'boolean')
      w.maintenance = entry.body.enabled
      entry.code = 200
      return json(200, { maintenance: w.maintenance, active_tasks: w.active_tasks.length, session_id: w.session_id })
    }
    if (req.method !== 'GET') return json(405, { error: 'unexpected mutation' })
    if (url.pathname === '/api/worker-pool') return json(200, pool)
    if (url.pathname === '/api/workers') return json(200, { items: workers })
    if (url.pathname === '/api/cloud/aliyun/instances') return json(failInventory ? 503 : 200, failInventory ? { error: 'fixture inventory unavailable' } : { items: instances })
    if (url.pathname === '/api/cloud/aliyun') return json(200, { provider: 'aliyun', account: { revision: 1 }, has_credentials: true, ready: true, resources: {} })
    return json(404, { error: 'unexpected API path' })
  } catch (error) {
    errors.push(error.stack)
    if (!res.headersSent) json(500, { error: error.message })
    else res.end()
  }
})
await new Promise(done => server.listen(0, '127.0.0.1', done))
const base = `http://127.0.0.1:${server.address().port}`
const row = id => page.locator('.ant-table-tbody tr[data-row-key]').filter({ has: page.getByRole('button', { name: id, exact: true }) })
const localRow = () => row('主控本机')
const action = (r, name) => r.getByRole('button', { name, exact: true })
const mutations = () => requests.filter(r => r.method !== 'GET')
async function capture(name) {
  await page.screenshot({ path: join(out, `${name}.png`), fullPage: true, animations: 'disabled' })
}
async function waitForText(locator, text) {
  await locator.getByText(text, { exact: true }).waitFor()
}
async function toggle(r, name, expected, session) {
  const before = mutations().length
  const response = page.waitForResponse(r => r.request().method() === 'POST' && r.url().includes('/maintenance'))
  await action(r, name).click()
  assert.equal((await response).status(), 200)
  await action(r, name === '暂停扫描' ? '参与扫描' : name === '参与扫描' ? '暂停扫描' : name === '维护' ? '恢复调度' : '维护').waitFor()
  assert.equal(mutations().length, before + 1)
  assert.deepEqual(mutations().at(-1).body, { enabled: expected, expected_session_id: session })
}

try {
  browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, chromiumSandbox: true, args: ['--disable-dev-shm-usage'] })
  context = await browser.newContext({ viewport: { width: 1600, height: 1100 } })
  await context.route('**/*', route => new URL(route.request().url()).origin === base ? route.continue() : route.abort())
  page = await context.newPage()
  page.on('pageerror', error => errors.push(error.message))
  await page.goto(base + '/#workers')
  await page.getByLabel('访问令牌', { exact: true }).fill(token)
  await page.getByRole('button', { name: /登录/ }).click()
  await page.getByRole('navigation', { name: '主导航' }).waitFor()
  await action(localRow(), '暂停扫描').waitFor()
  await waitForText(localRow(), '允许参与')
  await page.getByText('节点池已停止', { exact: true }).waitFor()
  await page.getByText(/节点池停止时仍可预设参与状态，允许参与不代表立即接单/).waitFor()
  await capture('stopped-allowed')
  assert.equal(mutations().length, 0, 'opening the page must not change the participation preference')
  results.push('Stopped pool + manual draining exposes pause and the persisted allowed preference without a write')

  await toggle(localRow(), '暂停扫描', true, local.session_id)
  assert.equal(mutations().at(-1).path, '/api/workers/local%2Fworker/maintenance')
  await page.getByText('已暂停领取新任务，1 项在途任务将正常结束', { exact: true }).waitFor()
  await waitForText(localRow(), '已暂停扫描')
  assert.equal(local.active_tasks.length, 1)
  await page.reload()
  await action(localRow(), '参与扫描').waitFor()
  await waitForText(localRow(), '已暂停扫描')
  await capture('stopped-paused-after-refresh')
  await toggle(localRow(), '参与扫描', false, local.session_id)
  await page.getByText('已允许参与扫描；节点池运行且节点就绪后可领取新任务', { exact: true }).waitFor()
  await page.reload()
  await action(localRow(), '暂停扫描').waitFor()
  await waitForText(localRow(), '允许参与')
  results.push('Both manual POST directions use the worker ID and current session; refresh retains each preference and in-flight tasks remain visible')

  await action(row('i-cloud-looking-host'), '暂停扫描').waitFor()
  for (const name of ['manual-looking-cloud', 'i-maint-drain', 'unconfirmed-instance', 'legacy-instance']) {
    const r = row(name)
    await r.waitFor()
    assert.equal(await r.getByRole('button').count(), 2, `${name} must only expose its name and details, with no resume/pause control`)
  }
  await page.getByText('已释放 1', { exact: true }).click()
  await row('i-released').waitFor()
  assert.equal(await row('i-released').getByRole('button').count(), 2)
  await page.getByText('当前 8', { exact: true }).click()
  await action(row('i-ready'), '维护').waitFor()
  await action(row('i-busy'), '恢复调度').waitFor()
  await toggle(row('i-ready'), '维护', true, workers.find(w => w.id === 'cloud-ready').session_id)
  await toggle(row('i-ready'), '恢复调度', false, workers.find(w => w.id === 'cloud-ready').session_id)
  results.push('Ownership uses instance_id association rather than display names; cloud draining/released/termination and missing-session nodes have no resume control; ready/busy cloud maintenance remains available')

  const staleSession = local.session_id
  local.session_id = 'replacement-session'
  const conflict = page.waitForResponse(r => r.status() === 409 && r.url().includes('/maintenance'))
  await action(localRow(), '暂停扫描').click()
  await conflict
  assert.deepEqual(mutations().at(-1).body, { enabled: true, expected_session_id: staleSession })
  await page.getByText('worker session changed; reload before changing maintenance', { exact: true }).waitFor()
  assert.equal(local.maintenance, false)
  await action(localRow(), '暂停扫描').waitFor({ state: 'visible' })
  await toggle(localRow(), '暂停扫描', true, 'replacement-session')
  results.push('Session conflict does not change the preference and reloads the current session for retry')

  failInventory = true
  await page.reload()
  await page.getByText('fixture inventory unavailable', { exact: true }).waitFor()
  await localRow().waitFor()
  assert.equal(await localRow().getByRole('button').count(), 3, 'unknown ownership must leave only the node, current task, and details buttons')
  assert.equal(await row('i-cloud-looking-host').getByRole('button').count(), 2, 'inventory failure must not expand controls on unmatched draining nodes')
  results.push('A failed cloud inventory read does not classify unmatched draining nodes as manual or add controls')

  assert.deepEqual(pool, { enabled: false, desired_workers: 10, generation: 4, provider: 'aliyun', configured: true, healthy_workers: 2, starting_workers: 0, draining_workers: 3 })
  assert.ok(mutations().every(r => r.method === 'POST' && r.path.endsWith('/maintenance')), 'no pool, instance, or task mutation')
  assert.equal(errors.length, 0)
  console.log(`PASS ${results.length} focused Workers page checks; no pool/cloud/task writes`)
} catch (error) {
  errors.push(error.stack || error.message)
  process.exitCode = 1
  if (page) {
    await capture('failure').catch(() => {})
    await writeFile(join(out, 'failure.txt'), await page.locator('body').innerText()).catch(() => {})
  }
  console.error(error)
} finally {
  if (context) { await context.close(); cleanup.context_closed = true }
  if (browser) { await browser.close(); cleanup.browser_closed = true }
  server.closeAllConnections()
  await new Promise(done => server.close(done))
  cleanup.fixture_closed = true
  await writeFile(join(out, 'requests.json'), JSON.stringify(requests, null, 2) + '\n')
  await writeFile(join(out, 'results.json'), JSON.stringify({ results, errors, exit_code: process.exitCode || 0, cleanup }, null, 2) + '\n')
}
