import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'

// Optional test tooling only; this drives the built UI and real cmd/server + PG.
const { chromium } = createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')
const baseline = process.argv.includes('--baseline')
const output = resolve('docs/validation/platform-auth', baseline ? 'before' : 'after')
await mkdir(output, { recursive: true })
const database = process.env.CONTROL_TEST_DATABASE_URL
assert.ok(database, 'CONTROL_TEST_DATABASE_URL must name a disposable local auth_browser database')
const db = new URL(database)
assert.equal(db.hostname, '127.0.0.1')
assert.equal(db.pathname, '/auth_browser')
const base = 'http://127.0.0.1:18163'
const key = 'scan-platform-connection', cacheKey = 'scan-platform:runs-cache'
const token = 'local-auth-fixture', rotated = 'local-auth-fixture-rotated'
const results = [], logs = [], pageErrors = [], consoleMessages = []
let server, browser, page
const delay = ms => new Promise(done => setTimeout(done, ms))
const record = (name, details = {}) => { results.push({ name, passed: true, ...details }); console.log(name) }
async function stop() {
  if (!server || server.exitCode !== null) return
  server.kill('SIGTERM')
  await once(server, 'exit')
}
async function start(admin = token) {
  await stop()
  server = spawn(resolve('.cache/platform-auth/server'), [], {
    env: { PATH: process.env.PATH, DATABASE_URL: database, SCAN_ADMIN_TOKEN: admin,
      SCAN_JOIN_TOKEN: 'local-join-fixture', SCAN_CLOUD_PROVIDER: 'manual',
      SCAN_LISTEN_ADDR: '127.0.0.1:18163', SCAN_HTTP_TIMING: 'true',
      SCAN_STATIC_DIR: resolve(baseline ? '.cache/platform-auth/baseline-dist' : 'web/dist') },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  server.stdout.on('data', data => logs.push(String(data)))
  server.stderr.on('data', data => logs.push(String(data)))
  for (let n = 0; n < 200; n++) {
    if (server.exitCode !== null) throw new Error('fixture server exited during startup')
    if (await fetch(base + '/api/health').then(r => r.ok).catch(() => false)) return
    await delay(100)
  }
  throw new Error('fixture server startup timeout')
}
async function login(page, credential = token) {
  await page.getByLabel('访问令牌', { exact: true }).fill(credential)
  await page.getByRole('button', { name: /登录/ }).click()
}
async function workspace(page) { await page.getByRole('navigation', { name: '主导航' }).waitFor() }
async function loggedOut(page) { await page.getByRole('heading', { name: '登录工作台' }).waitFor() }
async function screenshot(page, name) { await page.screenshot({ path: resolve(output, name + '.png') }) }

try {
  await start()
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aY1sAAAAASUVORK5CYII=', 'base64')
  const digest = createHash('sha256').update(png).digest('hex')
  const observation = JSON.stringify({ kind: 'http', target: '192.0.2.9', ip: '192.0.2.9', port: 80, protocol: 'http', url: 'http://192.0.2.9/', status_code: 200, title: 'AUTH FIXTURE SCREENSHOT', screenshot: { state: 'complete', sha256: digest, width: 1, height: 1, bytes: png.length } })
  const sql = spawnSync(process.env.AUTH_TEST_PSQL || 'psql', [database, '-v', 'ON_ERROR_STOP=1'], {
    input: `INSERT INTO runs(id,name,targets,modes,status) VALUES('auth-fixture-run','AUTH FIXTURE PRIVATE RESULT','["192.0.2.9"]',ARRAY['http'],'cancelled') ON CONFLICT DO NOTHING;
INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id,target_key) VALUES
('auth-parent','auth-fixture-run','http','{"target":"192.0.2.9"}','completed','auth-parent',1,1,'auth-parent-completion','192.0.2.9'),
('auth-child','auth-fixture-run','http','{"target":"192.0.2.9","phase":"browser","source_task_id":"auth-parent","source_attempt_no":1,"source_completion_id":"auth-parent-completion","browser_parent":{"observation_id":"auth-parent-asset"}}','completed','auth-child',1,1,'auth-child-completion','192.0.2.9') ON CONFLICT DO NOTHING;
INSERT INTO task_targets(task_id,target_key) VALUES('auth-parent','192.0.2.9'),('auth-child','192.0.2.9') ON CONFLICT DO NOTHING;
INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation,target_key) VALUES('auth-parent-asset','auth-fixture-run','auth-parent',1,0,0,'{}','192.0.2.9'),('auth-child-asset','auth-fixture-run','auth-child',1,0,0,'${observation}','192.0.2.9') ON CONFLICT DO NOTHING;
INSERT INTO http_screenshots(id,run_id,parent_observation_id,task_id,attempt_no,png,thumbnail,width,height,sha256) VALUES('auth-shot','auth-fixture-run','auth-parent-asset','auth-child',1,decode('${png.toString('hex')}','hex'),decode('${png.toString('hex')}','hex'),1,1,'${digest}') ON CONFLICT DO NOTHING;`,
    encoding: 'utf8',
  })
  assert.equal(sql.status, 0, 'local fixture seeding failed')
  browser = await chromium.launch({ executablePath: process.env.AUTH_TEST_CHROME || '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 } })
  page = await context.newPage()
  page.on('pageerror', error => pageErrors.push(error.message))
  page.on('console', message => consoleMessages.push(message.text()))
  await page.goto(base)
  await loggedOut(page)
  assert.equal(await page.getByRole('navigation').count(), 0)
  record('initial page without credentials stays at login')
  for (const path of ['/worker-pool', '/runs?summary=true', '/observations/missing/screenshot']) {
    for (const credential of ['', 'invalid-fixture', 'local-join-fixture']) {
      const response = await fetch(base + '/api' + path, { headers: credential ? { Authorization: `Bearer ${credential}` } : {} })
      assert.equal(response.status, 401)
    }
  }
  record('missing, invalid and join credentials rejected by real admin and screenshot endpoints')
  await login(page, 'invalid-fixture')
  await page.getByText(/^访问令牌不正确/).waitFor()
  assert.equal(await page.evaluate(k => sessionStorage.getItem(k), key), null)
  record('invalid credential submission is not persisted')
  await login(page)
  await workspace(page)
  await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).waitFor()
  await screenshot(page, 'valid-login')
  record('real backend accepts fixture token and UI displays seeded cancelled run')

  // Hold the actual verification/data responses to inspect the initial gate.
  let release
  const held = new Promise(done => { release = done })
  await page.route('**/api/**', async route => { await held; await route.continue().catch(() => {}) })
  await page.reload()
  await page.waitForSelector(baseline ? '.app-shell' : '.login-shell')
  assert.equal(await page.getByRole('navigation').count(), baseline ? 1 : 0)
  assert.equal(await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).count(), baseline ? 1 : 0)
  await screenshot(page, 'refresh-before-validation')
  record('refresh before verification', { oldBugReproduced: baseline, workspaceVisible: baseline, cachedResultVisible: baseline })
  release()
  await page.unroute('**/api/**')
  await workspace(page)
  record('refresh with valid saved credential succeeds after verification')

  if (!baseline) {
    let checks = 0
    await page.route('**/api/worker-pool', async route => {
      checks++
      await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'fixture verification unavailable' }) })
    })
    await page.reload()
    await page.getByText('fixture verification unavailable', { exact: true }).waitFor()
    assert.equal(await page.getByRole('navigation').count(), 0)
    assert.notEqual(await page.evaluate(k => sessionStorage.getItem(k), key), null)
    assert.equal(checks, 1)
    await page.unroute('**/api/worker-pool')
    await page.getByRole('button', { name: /重\s*试/ }).click()
    await workspace(page)
    record('initial verification 503 gates workspace, retains saved credential and supports explicit retry')
  }

  await start()
  await page.reload()
  await workspace(page)
  record('backend restart with unchanged static token preserves login')

  await start(rotated)
  await Promise.all([
    page.waitForResponse(r => r.url().includes('/api/runs?') && r.status() === 401),
    page.getByRole('button', { name: /刷\s*新/ }).click(),
  ])
  if (baseline) {
    await page.getByText('invalid administrator token', { exact: true }).waitFor()
    assert.equal(await page.getByRole('navigation').count(), 1)
    assert.notEqual(await page.evaluate(k => sessionStorage.getItem(k), key), null)
    await screenshot(page, '401-still-admin')
    record('old credential 401 leaves stale admin workspace and saved credential', { oldBugReproduced: true })
  } else {
    await loggedOut(page)
    assert.equal(await page.getByRole('navigation').count(), 0)
    assert.equal(await page.evaluate(k => sessionStorage.getItem(k), key), null)
    assert.equal(await page.evaluate(k => sessionStorage.getItem(k), cacheKey), null)
    await screenshot(page, '401-login-required')
    record('current session 401 clears credential, cache and workspace')
  }

  if (baseline) await page.locator('.user-button').click()
  await loggedOut(page)
  await page.locator('.connection-settings summary').click()
  await page.getByLabel('API 地址', { exact: true }).fill('/wrong-api')
  await login(page, rotated)
  if (baseline) {
    await workspace(page)
    await screenshot(page, 'wrong-api-false-login')
    record('HTML 200 from wrong API base is falsely treated as successful login', { oldBugReproduced: true })
  } else {
    await page.getByText('API 地址返回了无效响应，请检查连接设置', { exact: true }).waitFor()
    assert.equal(await page.getByRole('navigation').count(), 0)
    assert.equal(await page.evaluate(k => sessionStorage.getItem(k), key), null)
    record('HTML 200 from wrong API base cannot authenticate')
  }

  if (!baseline) {
    await page.getByLabel('API 地址', { exact: true }).fill('/api')
    await login(page, rotated)
    await workspace(page)
    await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).waitFor()
    for (const status of [403, 503]) {
      let calls = 0
      await page.route('**/api/runs?*', async route => {
        calls++
        await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify({ error: `fixture HTTP ${status}` }) })
      })
      await page.getByRole('button', { name: /刷\s*新/ }).click()
      await page.getByText(`fixture HTTP ${status}`, { exact: true }).waitFor()
      await workspace(page)
      assert.notEqual(await page.evaluate(k => sessionStorage.getItem(k), key), null)
      assert.equal(calls, 1)
      await page.unroute('**/api/runs?*')
      record(`HTTP ${status} is shown without logout or automatic retry`)
    }
    await page.route('**/api/runs?*', route => route.abort('failed'))
    await page.getByRole('button', { name: /刷\s*新/ }).click()
    await page.getByText('Failed to fetch', { exact: true }).waitFor()
    await workspace(page)
    await page.unroute('**/api/runs?*')
    record('network failure is shown without logout')
    await page.getByRole('button', { name: /刷\s*新/ }).click()
    await page.getByText('Failed to fetch', { exact: true }).waitFor({ state: 'hidden' })

    // Real protected thumbnail and modal image, loaded through ApiClient.blob.
    await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).click()
    await page.getByRole('radio', { name: 'HTTP 端点', exact: true }).locator('..').click()
    const thumb = page.locator('.http-screenshot-thumb img')
    await thumb.waitFor()
    assert.ok(await thumb.evaluate(image => image.complete && image.naturalWidth === 1 && image.src.startsWith('blob:')))
    await page.getByRole('button', { name: '查看首页截图：AUTH FIXTURE SCREENSHOT', exact: true }).click()
    await page.locator('.http-screenshot-full img').waitFor()
    await screenshot(page, 'protected-screenshot')
    for (const suffix of ['', '?thumbnail=true']) {
      const path = base + '/api/observations/auth-child-asset/screenshot' + suffix
      const good = await fetch(path, { headers: { Authorization: `Bearer ${rotated}` } })
      assert.equal(good.status, 200)
      assert.equal(good.headers.get('cache-control'), 'private, no-store')
      assert.deepEqual(Buffer.from(await good.arrayBuffer()), png)
      assert.equal((await fetch(path)).status, 401)
    }
    record('real protected thumbnail/modal use blob URLs, valid header required and no-store preserved')
    await page.locator('.ant-modal-close').click()
    await page.getByRole('button', { name: '扫描任务', exact: true }).click()
    await page.locator('.page-slot:not([hidden])').getByRole('heading', { name: '扫描任务', exact: true }).waitFor()

    // Deliberately delay real responses past abort; no fake API success is used.
    await page.evaluate(() => {
      const original = window.fetch.bind(window)
      window.__held = []
      window.fetch = async (input, options) => {
        if (window.__holdNext && String(input).includes('/runs?summary=true')) {
          window.__holdNext = false
          const response = await original(input, { ...options, signal: undefined })
          const text = await response.text()
          return new Promise(resolve => window.__held.push({ signal: options.signal, release: () => resolve(new Response(text, { status: response.status, headers: response.headers })) }))
        }
        return original(input, options)
      }
    })
    await page.evaluate(() => { window.__holdNext = true })
    await page.getByRole('button', { name: /刷\s*新/ }).click()
    await page.waitForFunction(() => window.__held.length === 1)
    await page.locator('.user-button').click()
    await loggedOut(page)
    assert.equal(await page.evaluate(() => window.__held[0].signal.aborted), true)
    await page.evaluate(() => window.__held[0].release())
    await delay(100)
    assert.equal(await page.evaluate(k => sessionStorage.getItem(k), cacheKey), null)
    assert.equal(await page.getByRole('navigation').count(), 0)
    record('logout aborts pending request and late success cannot restore data/cache')
    await login(page, rotated)
    await workspace(page)
    await start(token)
    await page.evaluate(() => { window.__holdNext = true })
    await page.getByRole('button', { name: /刷\s*新/ }).click()
    await page.waitForFunction(() => window.__held.length === 2)
    await page.locator('.user-button').click()
    await loggedOut(page)
    await start(rotated)
    await login(page, rotated)
    await workspace(page)
    await page.evaluate(() => window.__held[1].release())
    await delay(100)
    await workspace(page)
    assert.notEqual(await page.evaluate(k => sessionStorage.getItem(k), key), null)
    record('old real 401 after logout and same-token re-login cannot invalidate new session')

    await page.evaluate(({ key, cacheKey, token }) => {
      sessionStorage.setItem(key, JSON.stringify({ base: '/api', token }))
      sessionStorage.setItem(cacheKey, JSON.stringify({ at: Date.now(), data: { items: [{ name: 'STALE PRIVATE CACHE' }] } }))
    }, { key, cacheKey, token })
    await page.reload()
    await page.getByText(/^访问令牌不正确/).waitFor()
    assert.equal(await page.getByRole('navigation').count(), 0)
    assert.equal(await page.getByText('STALE PRIVATE CACHE').count(), 0)
    assert.equal(await page.evaluate(k => sessionStorage.getItem(k), cacheKey), null)
    record('saved invalid credential is rejected before mounting workspace or reading stale cache')
    await login(page, rotated)
    await workspace(page)
    await page.locator('.user-button').click()
    await page.reload()
    await loggedOut(page)
    assert.equal(await page.getByRole('navigation').count(), 0)
    assert.equal((await fetch(base + '/api/observations/auth-child-asset/screenshot')).status, 401)
    await screenshot(page, 'logout-refresh')
    record('logout and refresh remain unauthenticated; screenshot access still denied')
  }
  assert.deepEqual(pageErrors, [])
  assert.ok(consoleMessages.every(message => !message.includes(token) && !message.includes(rotated) && !message.includes('local-join-fixture')))
  record('browser has no uncaught exceptions or fixture credentials in console messages')
} catch (error) {
  results.push({ name: 'uncaught check failure', passed: false, error: error.message })
  if (page) {
    await screenshot(page, 'failure')
    console.log(await page.evaluate(() => ({ hash: location.hash, text: document.body.innerText, slots: [...document.querySelectorAll('.page-slot')].map(node => ({ hidden: node.hidden, text: node.textContent.slice(0, 100) })) })))
  }
  process.exitCode = 1
} finally {
  await browser?.close()
  await stop()
  const log = logs.join('')
  assert.ok(!log.includes(token) && !log.includes(rotated) && !log.includes('local-join-fixture'), 'fixture credential leaked to server logs')
  record('server logs contain no fixture credentials')
  await writeFile(resolve(output, 'results.json'), JSON.stringify(results, null, 2) + '\n')
  await writeFile(resolve(output, 'server.txt'), log)
  console.log(JSON.stringify(results, null, 2))
}
