import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'

const { chromium } = createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')
const base = 'http://127.0.0.1:18184', token = 'independent-admin-fixture', other = 'independent-rotated-fixture'
const key = 'scan-platform-connection', cache = 'scan-platform:runs-cache'
const output = resolve('review-evidence/independent')
const database = process.env.CONTROL_TEST_DATABASE_URL
assert.equal(new URL(database).port, '25483')
assert.equal(new URL(database).hostname, '127.0.0.1')
await mkdir(output, { recursive: true })
const results = [], logs = [], errors = []
let server, browser, page, vite
const delay = ms => new Promise(done => setTimeout(done, ms))
const record = (name, details = {}) => { const entry = { name, passed: true, ...details }; results.push(entry); console.log(JSON.stringify(entry)) }
async function stop() {
  if (server && server.exitCode === null) { server.kill('SIGTERM'); await once(server, 'exit') }
}
async function start(admin = token) {
  await stop()
  server = spawn(resolve('.cache/platform-auth/server'), [], { env: {
    PATH: process.env.PATH, DATABASE_URL: database, SCAN_ADMIN_TOKEN: admin,
    SCAN_JOIN_TOKEN: 'independent-join-fixture', SCAN_CLOUD_PROVIDER: 'manual',
    SCAN_LISTEN_ADDR: '127.0.0.1:18184', SCAN_STATIC_DIR: resolve('web/dist'), SCAN_HTTP_TIMING: 'true',
  }, stdio: ['ignore', 'pipe', 'pipe'] })
  for (const stream of [server.stdout, server.stderr]) stream.on('data', data => logs.push(String(data)))
  for (let n = 0; n < 100; n++) {
    assert.equal(server.exitCode, null)
    if (await fetch(base + '/api/health').then(r => r.ok).catch(() => false)) return
    await delay(100)
  }
  throw new Error('server startup timeout')
}
async function fresh(saved = false) {
  await page?.context().close()
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 } })
  if (saved) await context.addInitScript(({ key, cache, token }) => {
    sessionStorage.setItem(key, JSON.stringify({ base: '/api', token }))
    sessionStorage.setItem(cache, JSON.stringify({ at: Date.now(), data: { items: [{ name: 'NEVER DISPLAY THIS CACHE' }] } }))
  }, { key, cache, token })
  page = await context.newPage()
  page.on('pageerror', e => errors.push(e.message))
  return page
}
async function loggedIn() { await page.getByRole('navigation', { name: '主导航' }).waitFor() }
async function loggedOut() { await page.getByRole('heading', { name: '登录工作台' }).waitFor() }
async function login() {
  await page.getByLabel('访问令牌', { exact: true }).fill(token)
  await page.getByRole('button', { name: /登录/ }).click()
  await loggedIn()
}
async function cleanLogout() {
  await loggedOut()
  assert.equal(await page.getByRole('navigation').count(), 0)
  assert.deepEqual(await page.evaluate(({ key, cache }) => [sessionStorage.getItem(key), sessionStorage.getItem(cache), sessionStorage.getItem('scan-platform-last-run')], { key, cache }), [null, null, null])
}
function sql(statement) {
  const result = spawnSync(process.env.AUTH_TEST_PSQL, [database, '-v', 'ON_ERROR_STOP=1', '-c', statement], { encoding: 'utf8' })
  assert.equal(result.status, 0, result.stderr)
}
async function openResults() {
  await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).click()
  await page.getByRole('radio', { name: 'HTTP 端点', exact: true }).locator('..').click()
  await page.locator('.http-screenshot-thumb img').waitFor()
}

try {
  await start()
  browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })

  // Hold verification with valid saved credentials: only verification may be sent.
  await fresh(true)
  const requests = []
  let release
  const held = new Promise(done => { release = done })
  await page.route('**/api/**', async route => {
    requests.push(new URL(route.request().url()).pathname)
    await held
    await route.continue().catch(() => {})
  })
  await page.goto(base)
  await page.waitForFunction(() => document.body.textContent.includes('正在验证访问令牌'))
  await delay(150)
  assert.deepEqual(requests, ['/api/worker-pool'])
  assert.equal(await page.getByRole('navigation').count(), 0)
  assert.equal(await page.getByText('NEVER DISPLAY THIS CACHE').count(), 0)
  assert.equal(await page.evaluate(k => sessionStorage.getItem(k), cache), null)
  await page.screenshot({ path: resolve(output, 'gate-only-verification.png') })
  release(); await page.unroute('**/api/**'); await loggedIn()
  record('saved credential gate sends only worker-pool and removes old cache before workspace', { requestsBeforeValidation: requests.slice(0, 1) })

  for (const fault of ['malformed-json', 'wrong-shape', '403', '422', '500', 'network']) {
    await fresh(true)
    let calls = 0
    await page.route('**/api/worker-pool', async route => {
      calls++
      if (fault === 'network') return route.abort('failed')
      await route.fulfill({ status: /^\d+$/.test(fault) ? Number(fault) : 200, contentType: 'application/json', body: fault === 'malformed-json' ? '{' : fault === 'wrong-shape' ? '{"enabled":"false","desired_workers":0}' : JSON.stringify({ error: 'independent ' + fault }) })
    })
    await page.goto(base)
    await page.getByRole('button', { name: /重\s*试/ }).waitFor()
    await delay(200)
    assert.equal(calls, 1)
    assert.equal(await page.getByRole('navigation').count(), 0)
    assert.notEqual(await page.evaluate(k => sessionStorage.getItem(k), key), null)
    await page.unroute('**/api/worker-pool')
    await page.getByRole('button', { name: /重\s*试/ }).click()
    await loggedIn()
    record(`initial ${fault} stays gated, no automatic retry, explicit retry recovers`)
  }

  // Old success arriving after a same-token login must not overwrite its fresh cache.
  // Collect actual response first, then delay its fetch resolution OR text() completion.
  for (const stage of ['response', 'body']) {
    await fresh(); await page.goto(base); await login()
    await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).waitFor()
    await page.evaluate(stage => {
      const native = window.fetch.bind(window)
      window.__hold = true
      window.fetch = async (url, opts) => {
        if (window.__hold && String(url).includes('/runs?summary=true')) {
          window.__hold = false
          const response = await native(url, { ...opts, signal: undefined })
          const body = await response.text()
          window.__oldSignal = opts.signal
          if (stage === 'response') return new Promise(resolve => { window.__release = () => resolve(new Response(body, { status: response.status, headers: response.headers })) })
          return { ok: response.ok, status: response.status, text: () => new Promise(resolve => { window.__release = () => resolve(body) }) }
        }
        return native(url, opts)
      }
    }, stage)
    await page.getByRole('button', { name: /刷\s*新/ }).click()
    await page.waitForFunction(() => !!window.__release)
    await page.locator('.user-button').click(); await cleanLogout()
    assert.equal(await page.evaluate(() => window.__oldSignal.aborted), true)
    sql("UPDATE runs SET name='NEW SESSION PRIVATE RESULT' WHERE id='auth-fixture-run'")
    await login()
    await page.getByText('NEW SESSION PRIVATE RESULT', { exact: true }).waitFor()
    const before = await page.evaluate(k => sessionStorage.getItem(k), cache)
    await page.evaluate(() => window.__release())
    await delay(200)
    assert.equal(await page.evaluate(k => sessionStorage.getItem(k), cache), before)
    assert.equal(await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).count(), 0)
    assert.equal(await page.getByText('NEW SESSION PRIVATE RESULT', { exact: true }).count(), 1)
    record(`late real JSON success (${stage}) after same-token login cannot overwrite fresh cache`)
    sql("UPDATE runs SET name='AUTH FIXTURE PRIVATE RESULT' WHERE id='auth-fixture-run'")
  }

  // A screenshot-only 401 uses the common session callback and revokes existing image blobs.
  await fresh()
  await page.addInitScript(() => {
    window.__urls = []; window.__revoked = []
    const create = URL.createObjectURL.bind(URL), revoke = URL.revokeObjectURL.bind(URL)
    URL.createObjectURL = object => { const url = create(object); window.__urls.push(url); return url }
    URL.revokeObjectURL = url => { window.__revoked.push(url); revoke(url) }
  })
  await page.goto(base); await login(); await openResults()
  await start(other)
  await page.getByRole('button', { name: '查看首页截图：AUTH FIXTURE SCREENSHOT', exact: true }).click()
  await cleanLogout()
  const urls = await page.evaluate(() => ({ created: window.__urls, revoked: window.__revoked }))
  assert.ok(urls.created.length > 0)
  assert.ok(urls.created.every(url => urls.revoked.includes(url)))
  assert.equal(await page.locator('img[src^="blob:"]').count(), 0)
  record('real screenshot-only 401 clears credentials, private cache, modal and all screenshot object URLs', { objectURLs: urls.created.length })

  // Export-only 401, including its UI modal, must also return to login.
  await start(); await fresh(); await page.goto(base); await login()
  await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).click()
  await page.getByRole('button', { name: /导\s*出/ }).click()
  await start(other)
  await page.getByRole('button', { name: /下\s*载/ }).click()
  await cleanLogout()
  assert.equal(await page.getByRole('dialog').count(), 0)
  record('real export-only 401 removes workspace and export modal')

  // A context-owned confirmation can outlive its component; observe background poll expiry.
  await start(); await fresh(); await page.clock.install(); await page.goto(base); await login()
  await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).waitFor()
  await page.getByRole('button', { name: '任务操作：AUTH FIXTURE PRIVATE RESULT', exact: true }).click()
  await page.getByRole('menuitem', { name: /删除任务/ }).click()
  await page.getByRole('dialog').waitFor()
  await start(other)
  await page.clock.fastForward(61_000)
  await cleanLogout()
  const modal = await page.getByRole('dialog').allTextContents()
  const privateTextVisible = await page.getByRole('dialog').filter({ hasText: 'AUTH FIXTURE PRIVATE RESULT' }).isVisible()
  await page.screenshot({ path: resolve(output, '401-with-open-confirmation.png') })
  record('context confirmation cleanup on real background 401', { passed: !privateTextVisible, privateTextVisible, dialogText: modal })
  if (privateTextVisible) {
    // No destructive request: dismiss the stale confirmation after retaining evidence.
    await page.getByRole('button', { name: /保\s*留/ }).click()
  }

  // Production StrictMode does not replay effects. Use the exact source through Vite dev.
  await start(); await fresh(true)
  const { createServer } = await import('../web/node_modules/vite/dist/node/index.js')
  vite = await createServer({ configFile: resolve('web/vite.config.ts'), root: resolve('web'), server: { host: '127.0.0.1', port: 18185, strictPort: true, proxy: { '/api': base } } })
  await vite.listen()
  await page.addInitScript(() => {
    window.__checks = []
    const native = window.fetch.bind(window)
    window.fetch = (url, opts) => {
      if (String(url).endsWith('/worker-pool')) window.__checks.push(opts.signal)
      return native(url, opts)
    }
  })
  await page.goto('http://127.0.0.1:18185')
  await loggedIn()
  await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).waitFor()
  const signals = await page.evaluate(() => window.__checks.map(signal => signal.aborted))
  assert.ok(signals.length >= 2)
  assert.equal(signals[0], true)
  assert.equal(signals.at(-1), false)
  assert.equal(await page.getByText('NEVER DISPLAY THIS CACHE').count(), 0)
  await page.locator('.user-button').click(); await cleanLogout()
  await login()
  record('development StrictMode disposes replayed client, authenticates live client and permits same-token re-login', { verificationSignalsAborted: signals })

  assert.deepEqual(errors, [])
  record('no uncaught browser errors')
} catch (error) {
  console.error(error)
  results.push({ name: 'harness error', passed: false, error: error.stack })
  if (page) await page.screenshot({ path: resolve(output, 'harness-failure.png') }).catch(() => {})
  process.exitCode = 1
} finally {
  await browser?.close(); await vite?.close(); await stop()
  await writeFile(resolve(output, 'results.json'), JSON.stringify(results, null, 2) + '\n')
  const log = logs.join('')
  assert.ok(!log.includes(token) && !log.includes(other))
  await writeFile(resolve(output, 'server.log'), log)
  if (results.some(item => !item.passed)) process.exitCode = 1
}
