// Minimal read-only UI repro. First seed the disposable review DB with browser-replay.mjs.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
const { chromium } = createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')
const base = 'http://127.0.0.1:18186', output = resolve('review-evidence/confirmation-repro')
const token = 'confirmation-fixture', db = process.env.CONTROL_TEST_DATABASE_URL
assert.equal(new URL(db).hostname, '127.0.0.1')
assert.equal(new URL(db).port, '25483')
await mkdir(output, { recursive: true })
let server, browser
const logs = [], requests = [], result = {}
async function stop() {
  if (server && server.exitCode === null) { server.kill('SIGTERM'); await once(server, 'exit') }
}
async function start(admin) {
  await stop()
  server = spawn(resolve('.cache/platform-auth/server'), [], { env: {
    PATH: process.env.PATH, DATABASE_URL: db, SCAN_ADMIN_TOKEN: admin, SCAN_JOIN_TOKEN: 'confirmation-join',
    SCAN_CLOUD_PROVIDER: 'manual', SCAN_STATIC_DIR: resolve('web/dist'), SCAN_LISTEN_ADDR: '127.0.0.1:18186', SCAN_HTTP_TIMING: 'true',
  }, stdio: ['ignore', 'pipe', 'pipe'] })
  for (const stream of [server.stdout, server.stderr]) stream.on('data', data => logs.push(String(data)))
  for (let n = 0; n < 100; n++) {
    assert.equal(server.exitCode, null)
    if (await fetch(base + '/api/health').then(r => r.ok).catch(() => false)) return
    await new Promise(done => setTimeout(done, 100))
  }
  throw new Error('server startup timeout')
}
try {
  await start(token)
  browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })
  const page = await browser.newPage({ viewport: { width: 1280, height: 850 } })
  page.on('response', response => { if (response.url().includes('/api/')) requests.push({ path: new URL(response.url()).pathname, method: response.request().method(), status: response.status() }) })
  await page.clock.install()
  await page.goto(base)
  await page.getByLabel('访问令牌', { exact: true }).fill(token)
  await page.getByRole('button', { name: /登录/ }).click()
  await page.getByText('AUTH FIXTURE PRIVATE RESULT', { exact: true }).waitFor()
  await page.getByRole('button', { name: '任务操作：AUTH FIXTURE PRIVATE RESULT', exact: true }).click()
  await page.getByRole('menuitem', { name: /删除任务/ }).click()
  await page.getByRole('dialog').waitFor()
  await start('different-confirmation-fixture')
  // Advance the existing background poll. Requests still hit the real Go service.
  await page.clock.fastForward(61_000)
  await page.getByRole('heading', { name: '登录工作台' }).waitFor()
  await page.clock.runFor(1_000)
  result.loginVisible = await page.getByRole('heading', { name: '登录工作台' }).isVisible()
  result.navigationCount = await page.getByRole('navigation').count()
  result.storage = await page.evaluate(() => Object.fromEntries(['scan-platform-connection', 'scan-platform:runs-cache', 'scan-platform-last-run'].map(key => [key, sessionStorage.getItem(key)])))
  result.dialogVisible = await page.getByRole('dialog').isVisible()
  result.privateTaskNameInDialog = (await page.getByRole('dialog').innerText()).includes('AUTH FIXTURE PRIVATE RESULT')
  result.dialogText = await page.getByRole('dialog').innerText()
  result.requests = requests
  await page.screenshot({ path: resolve(output, '401-private-confirmation.png') })
  await writeFile(resolve(output, 'dom.txt'), await page.locator('body').innerText())
  assert.ok(requests.some(r => r.path === '/api/runs' && r.status === 401))
  assert.ok(requests.every(r => r.method === 'GET'), 'repro must never send a write operation')
  assert.equal(result.dialogVisible, false, 'private confirmation survives 401 and overlays the login gate')
} catch (error) {
  result.error = error.message
  process.exitCode = 1
} finally {
  await browser?.close(); await stop()
  await writeFile(resolve(output, 'results.json'), JSON.stringify(result, null, 2) + '\n')
  await writeFile(resolve(output, 'server.log'), logs.join(''))
  console.log(JSON.stringify(result, null, 2))
}
