import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const { chromium } = createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')
const { createServer } = await import(pathToFileURL(resolve('web/node_modules/vite/dist/node/index.js')))
const output = resolve('docs/validation/platform-auth/followup/after/holders')
const database = process.env.CONTROL_TEST_DATABASE_URL
assert.equal(new URL(database).hostname, '127.0.0.1')
assert.equal(new URL(database).port, '25463')
assert.equal(new URL(database).pathname, '/auth_browser')
const backend = 'http://127.0.0.1:18169', frontend = 'http://127.0.0.1:18170'
const token = 'holder-fixture', rotated = 'holder-rotated-fixture'
const key = 'scan-platform-connection'
const taskName = 'AUTH FIXTURE PRIVATE RESULT', ruleName = 'AUTH PRIVATE RULE'
const results = [], logs = [], errors = [], writes = []
let server, vite, browser, page, instrumented = false
await mkdir(output, { recursive: true })
const record = (name, detail = {}) => { results.push({ name, passed: true, ...detail }); console.log(name) }
const delay = ms => new Promise(done => setTimeout(done, ms))
async function stop() {
  if (server && server.exitCode === null) { server.kill('SIGTERM'); await once(server, 'exit') }
}
async function start(admin = token) {
  await stop()
  server = spawn(resolve('.cache/platform-auth/server'), [], { env: {
    PATH: process.env.PATH, DATABASE_URL: database, SCAN_ADMIN_TOKEN: admin,
    SCAN_JOIN_TOKEN: 'holder-join-fixture', SCAN_CLOUD_PROVIDER: 'manual',
    SCAN_STATIC_DIR: resolve('web/dist'), SCAN_LISTEN_ADDR: '127.0.0.1:18169', SCAN_HTTP_TIMING: 'true',
  }, stdio: ['ignore', 'pipe', 'pipe'] })
  for (const stream of [server.stdout, server.stderr]) stream.on('data', data => logs.push(String(data)))
  for (let n = 0; n < 100; n++) {
    assert.equal(server.exitCode, null)
    if (await fetch(backend + '/api/health').then(response => response.ok).catch(() => false)) return
    await delay(100)
  }
  throw new Error('local server startup timeout')
}
async function authenticated() { await page.getByRole('navigation', { name: '主导航' }).waitFor() }
async function login() {
  await page.getByLabel('访问令牌', { exact: true }).fill(token)
  await page.getByRole('button', { name: /登录/ }).click()
  await authenticated()
}
async function noPrivateOverlays() {
  assert.equal(await page.getByRole('dialog', { includeHidden: true }).count(), 0)
  assert.equal(await page.locator('.ant-modal-confirm, .ant-message-notice, .ant-notification-notice').count(), 0)
  assert.equal(await page.getByText(/HOLDER PRIVATE|LATE PRIVATE/).count(), 0)
}
async function loggedOut() {
  await page.getByRole('heading', { name: '登录工作台' }).waitFor()
  await page.clock.runFor(1_000)
  assert.equal(await page.getByRole('navigation').count(), 0)
  assert.equal(await page.locator('.ant-app').count(), 0, 'the context holder must unmount, not hide')
  assert.deepEqual(await page.evaluate(() => ['scan-platform-connection', 'scan-platform:runs-cache', 'scan-platform-last-run'].map(k => sessionStorage.getItem(k))), [null, null, null])
  assert.ok(!(await page.locator('body').textContent()).includes(taskName))
  assert.ok(!(await page.locator('body').textContent()).includes(ruleName))
  await noPrivateOverlays()
}

try {
  await start()
  // Only local synthetic data. No delete request is ever allowed by this test.
  const seed = spawnSync(process.env.AUTH_TEST_PSQL, [database, '-v', 'ON_ERROR_STOP=1'], { encoding: 'utf8', input: `
INSERT INTO rule_library(id,rule) VALUES('auth-holder-rule','{"id":"auth-holder-rule","kind":"port","name":"AUTH PRIVATE RULE","engine":"native","enabled":false,"revision":1,"tags":[],"definition":{"product":"fixture","matchers":[]}}') ON CONFLICT(id) DO UPDATE SET rule=EXCLUDED.rule,deleted_at=NULL;
` })
  assert.equal(seed.status, 0, seed.stderr)
  vite = await createServer({
    configFile: resolve('web/vite.config.ts'), root: resolve('web'),
    server: { host: '127.0.0.1', port: 18170, strictPort: true, proxy: { '/api': backend } },
    plugins: [{ name: 'observe-session-holder-for-test', enforce: 'pre', transform(code, id) {
      if (id.split('?')[0] !== resolve('web/src/App.tsx')) return
      const marker = 'const { message } = AntApp.useApp()'
      assert.equal(code.split(marker).length, 2)
      instrumented = true
      // Expose the actual context to retain old API/callback references in the test.
      // This dev-server-only transform does not change lifecycle, authentication,
      // callbacks, routing or build artifacts, and is absent from product source.
      return code.replace(marker, 'const holder = AntApp.useApp(); (globalThis as any).__fixtureHolder = holder; const { message } = holder')
    } }],
  })
  await vite.listen()
  browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 } })
  await context.addInitScript(({ key, token }) => {
    sessionStorage.setItem(key, JSON.stringify({ base: '/api', token }))
    window.__checks = []
    const native = window.fetch.bind(window)
    window.fetch = (url, options) => {
      if (String(url).endsWith('/worker-pool')) window.__checks.push(options.signal)
      return native(url, options)
    }
  }, { key, token })
  page = await context.newPage()
  page.on('pageerror', error => errors.push(error.message))
  await page.route('**/api/**', route => {
    if (route.request().method() !== 'GET') {
      writes.push({ method: route.request().method(), path: new URL(route.request().url()).pathname })
      return route.abort('blockedbyclient')
    }
    return route.continue()
  })
  await page.clock.install()
  await page.goto(frontend)
  await authenticated()
  await page.getByText(taskName, { exact: true }).waitFor()
  assert.equal(instrumented, true)
  const signals = await page.evaluate(() => window.__checks.map(signal => signal.aborted))
  assert.ok(signals.length >= 2 && signals[0] && !signals.at(-1))
  record('real development StrictMode replay leaves one live authenticated session', { verificationSignalsAborted: signals })

  for (const entry of ['TaskTools', 'Library']) {
    for (const end of ['401', 'logout']) {
      await page.getByRole('button', { name: entry === 'TaskTools' ? '扫描任务' : '指纹库', exact: true }).click()
      const active = page.locator('.page-slot:not([hidden])')
      await active.getByRole('heading', { name: entry === 'TaskTools' ? '扫描任务' : '指纹库', exact: true }).waitFor()
      if (entry === 'Library') {
        await page.getByRole('tab', { name: /端口/ }).click()
        await page.getByLabel('搜索规则', { exact: true }).fill(ruleName)
        await page.getByLabel('搜索规则', { exact: true }).press('Enter')
        await page.getByText(ruleName, { exact: true }).waitFor()
      }
      await page.evaluate(() => {
        const holder = window.__fixtureHolder
        window.__retiredHolder = holder
        const confirm = holder.modal.confirm
        holder.modal.confirm = config => {
          window.__retiredOnOk = config.onOk
          return confirm(config)
        }
        holder.message.info({ content: 'HOLDER PRIVATE MESSAGE', duration: 0 })
        holder.notification.info({ title: 'HOLDER PRIVATE NOTIFICATION', description: 'private fixture details', duration: 0 })
      })
      if (entry === 'TaskTools') {
        await page.getByRole('button', { name: `任务操作：${taskName}`, exact: true }).click()
        await page.getByRole('menuitem', { name: /删除任务/ }).click()
      } else {
        await page.getByRole('row').filter({ hasText: ruleName }).getByRole('button', { name: /删\s*除/ }).click()
      }
      await page.getByRole('dialog').waitFor()
      await page.getByText('HOLDER PRIVATE MESSAGE', { exact: true }).waitFor()
      await page.getByText('HOLDER PRIVATE NOTIFICATION', { exact: true }).waitFor()
      if (end === '401') {
        await start(rotated)
        const rejection = page.waitForResponse(response => response.url().includes('/api/') && response.status() === 401)
        if (entry === 'TaskTools') await page.clock.fastForward(61_000)
        // Library has no idle runs poll; trigger its existing refresh handler
        // beneath the modal to deliver a real background GET/401.
        else await active.getByRole('button', { name: /刷\s*新/ }).evaluate(button => button.click())
        await rejection
      } else {
        // Invoke the real explicit-logout UI handler while the modal covers it.
        await page.locator('.user-button').evaluate(button => button.click())
      }
      await loggedOut()
      await page.screenshot({ path: resolve(output, `${entry}-${end}-logged-out.png`) })
      await start() // Restore the same fixture token for the next login.
      await login()
      await noPrivateOverlays()
      assert.equal(await page.evaluate(() => window.__fixtureHolder === window.__retiredHolder), false)
      const oldCallback = await page.evaluate(async () => {
        let rejection
        try { await window.__retiredOnOk() } catch (error) { rejection = error.name }
        window.__retiredHolder.message.info({ content: 'LATE PRIVATE MESSAGE', duration: 0 })
        window.__retiredHolder.notification.info({ title: 'LATE PRIVATE NOTIFICATION', duration: 0 })
        window.__retiredHolder.modal.confirm({ title: 'LATE PRIVATE CONFIRMATION' })
        return rejection
      })
      assert.equal(oldCallback, 'AbortError')
      await page.clock.runFor(1_000)
      await noPrivateOverlays()
      assert.deepEqual(writes, [], 'no old confirmation may issue a write under the new session')
      record(`${entry}: ${end} unmounts all holders; same-token login rejects retained callback and holder APIs`, { oldCallback, writes: 0 })
    }
  }
  assert.deepEqual(errors, [])
  record('all four repeated logins completed with no browser exceptions or API writes')
} catch (error) {
  results.push({ name: 'failure', passed: false, error: error.message })
  console.error(error)
  await page?.screenshot({ path: resolve(output, 'failure.png') }).catch(() => {})
  process.exitCode = 1
} finally {
  await browser?.close(); await vite?.close(); await stop()
  const log = logs.join('')
  assert.ok(!log.includes(token) && !log.includes(rotated))
  await writeFile(resolve(output, 'results.json'), JSON.stringify(results, null, 2) + '\n')
  await writeFile(resolve(output, 'server.txt'), log)
}
