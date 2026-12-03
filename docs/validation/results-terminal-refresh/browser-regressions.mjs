import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, writeFile, readFile, copyFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { resolve, join } from 'node:path'
import { startFixture, credential } from './fixture.mjs'

const option = name => process.argv[process.argv.indexOf(name) + 1]
assert.ok(process.argv.includes('--dist') && process.argv.includes('--out'))
const out = resolve(option('--out')), dist = resolve(option('--dist'))
const only = process.argv.includes('--only') ? new Set(option('--only').split(',')) : null
const require = createRequire(resolve(process.env.RESULTS_TEST_PLAYWRIGHT || '.cache/ui-check/package.json'))
const { chromium } = require('playwright-core')
await mkdir(out, { recursive: false })
const delay = ms => new Promise(done => setTimeout(done, ms))
const all = []
const browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, chromiumSandbox: true, args: ['--disable-dev-shm-usage'] })
const hash = async path => createHash('sha256').update(await readFile(path)).digest('hex')
await writeFile(join(out, 'provenance.json'), JSON.stringify({ node: process.version, chromium: browser.version(), chromium_sandbox: true,
  sources: Object.fromEntries(await Promise.all(['web/src/Results.tsx', 'web/src/ui.tsx', 'web/src/App.tsx', 'web/src/api.ts', 'docs/validation/results-terminal-refresh/fixture.mjs', 'docs/validation/results-terminal-refresh/browser-regressions.mjs'].map(async path => [path, await hash(path)]))),
  dist, fixture_boundary: 'Real built frontend, real ApiClient/React in sandboxed Chrome; API and 1x1 PNG replaced by loopback fixture; no Control/PG/Agent/scanning.' }, null, 2) + '\n')
await copyFile('docs/validation/results-terminal-refresh/fixture.mjs', join(out, 'fixture.mjs'))
await copyFile('docs/validation/results-terminal-refresh/browser-regressions.mjs', join(out, 'browser-regressions.mjs'))

async function check(name, fn, init = {}) {
  if (only && !only.has(name)) return
  const fixture = await startFixture(dist)
  Object.assign(fixture.state, init)
  const context = await browser.newContext({ viewport: { width: 1380, height: 1000 } })
  await context.route('**/*', route => new URL(route.request().url()).origin === fixture.base ? route.continue() : route.abort())
  const page = await context.newPage(), pageErrors = []
  page.on('pageerror', error => pageErrors.push(error.message))
  const result = { name, start_utc: new Date().toISOString(), passed: false }
  const screenshot = async suffix => { await page.screenshot({ path: join(out, `${name}-${suffix}.png`), fullPage: true, animations: 'disabled' }); await writeFile(join(out, `${name}-${suffix}.txt`), await page.locator('body').innerText()) }
  const login = async () => {
    await page.getByLabel('访问令牌', { exact: true }).fill(credential)
    await page.getByRole('button', { name: /登录/ }).click()
    await page.getByRole('navigation', { name: '主导航' }).waitFor()
  }
  const http = () => page.getByText('HTTP 端点', { exact: true }).click()
  const terminal = async (status, value) => {
    const next = page.waitForResponse(r => r.url().includes('/api/runs?summary=true') && fixture.state.status === status, { timeout: 15000 })
    fixture.state.status = status; fixture.state.result = value
    await next
    await page.locator('.results-bar').getByText({ completed: '已完成', partial: '部分完成', failed: '失败', cancelled: '已取消' }[status], { exact: true }).waitFor()
  }
  try {
    await page.goto(fixture.base + '/#results?run=fixture-a')
    await login()
    await fn({ page, fixture, context, login, http, terminal, screenshot, result })
    assert.deepEqual(pageErrors, [])
    result.passed = true
    await screenshot('passed')
    console.log('PASS', name)
  } catch (error) {
    result.error = error.stack || error.message
    await screenshot('failed').catch(() => {})
    console.error('FAIL', name, error)
    process.exitCode = 1
  } finally {
    fixture.release()
    await context.close()
    await fixture.close()
    result.end_utc = new Date().toISOString()
    result.cleanup = { context_closed: true, fixture_closed: true }
    result.page_errors = pageErrors
    result.http_reads = fixture.events.filter(e => e.path?.includes('/http?')).length
    result.requests = fixture.events
    all.push(result)
    await writeFile(join(out, name + '.json'), JSON.stringify(result, null, 2) + '\n')
  }
}
try {
  await check('partial-keeps-EOF', async ({ page, http, terminal, fixture }) => {
    await http()
    await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    await page.getByText('全部探测', { exact: true }).click()
    await terminal('partial', 'child')
    await page.getByText('未收到 HTTP 响应', { exact: true }).waitFor()
    const failedRow = page.locator('tr').filter({ hasText: '未收到 HTTP 响应' })
    assert.equal(await failedRow.getByText('JS/DOM 完成', { exact: true }).count(), 0)
    assert.equal(fixture.events.filter(e => e.screenshot_observation_id?.includes('-eof-')).length, 0)
    await failedRow.getByRole('button', { name: '查看报文', exact: true }).click()
    await page.getByText('web helper: fixture connection closed: EOF', { exact: true }).waitFor()
  }, { multiEOF: true })
  await check('failed-final-empty', async ({ page, http, terminal, fixture }) => {
    await http(); await page.getByText('尚未发现有 HTTP 响应的端点', { exact: true }).waitFor()
    await terminal('failed', 'empty')
    await page.getByText('尚未发现有 HTTP 响应的端点', { exact: true }).waitFor()
    assert.equal(await page.getByText('JS/DOM 完成', { exact: true }).count(), 0)
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?') && e.fixture_status === 'failed').length, 1)
  }, { initialEmpty: true })
  await check('cancelled-final-partial', async ({ page, http, terminal, fixture }) => {
    await http(); await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    await terminal('cancelled', 'parent')
    await page.getByText('JS/DOM 未完成', { exact: true }).waitFor()
    await page.getByText('截图未完成', { exact: true }).waitFor()
    assert.equal(await page.getByText('JS/DOM 完成', { exact: true }).count(), 0)
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?') && e.fixture_status === 'cancelled').length, 1)
  })
  await check('partial-browser-stays-partial', async ({ page, http, terminal, fixture }) => {
    await http(); await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    await terminal('partial', 'partial')
    await page.getByText('JS/DOM 部分完成', { exact: true }).waitFor()
    await page.getByText('响应不完整', { exact: true }).waitFor()
    assert.equal(await page.getByText('JS/DOM 完成', { exact: true }).count(), 0)
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?') && e.fixture_status === 'partial').length, 1)
  })
  await check('terminal-inflight-fenced', async ({ page, http, terminal, fixture }) => {
    fixture.state.hold = url => url.pathname.endsWith('/http')
    await http()
    for (let i = 0; i < 100 && !fixture.held.length; i++) await delay(20)
    assert.equal(fixture.held.length, 1)
    const old = fixture.held[0].entry
    await terminal('completed', 'child')
    await page.getByText('JS/DOM 完成', { exact: true }).waitFor()
    fixture.release(); await delay(250)
    assert.equal(old.aborted, true)
    assert.equal(await page.getByText('JS/DOM 排队中', { exact: true }).count(), 0)
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?') && e.fixture_status === 'completed').length, 1)
  })
  await check('run-switch-fences-old', async ({ page, http, fixture }) => {
    fixture.state.hold = url => url.pathname.endsWith('/http') && url.pathname.includes('fixture-a')
    await http()
    for (let i = 0; i < 100 && !fixture.held.length; i++) await delay(20)
    assert.equal(fixture.held.length, 1)
    const old = fixture.held[0].entry
    await page.locator('.run-picker').click()
    await page.getByText('Fixture B', { exact: true }).last().click()
    await http()
    await page.getByText('RUN B FINAL', { exact: true }).waitFor()
    fixture.release(); await delay(250)
    assert.equal(old.aborted, true)
    assert.equal(await page.getByText('JS/DOM 排队中', { exact: true }).count(), 0)
  })
  await check('filter-and-page-fences', async ({ page, http, fixture }) => {
    await http(); await page.getByText('JS/DOM 完成', { exact: true }).waitFor()
    fixture.state.hold = url => url.pathname.endsWith('/http') && url.searchParams.get('q') === 'old'
    const search = page.getByPlaceholder('搜索 IP、域名、服务或指纹')
    await search.fill('old'); await search.press('Enter')
    for (let i = 0; i < 100 && !fixture.held.length; i++) await delay(20)
    assert.equal(fixture.held.length, 1)
    const oldQuery = fixture.held[0].entry
    await search.fill('current'); await search.press('Enter')
    await page.getByText('QUERY current', { exact: true }).waitFor()
    fixture.release(); await delay(250)
    assert.equal(oldQuery.aborted, true)
    assert.equal(await page.getByText('QUERY old', { exact: true }).count(), 0)
    await search.fill(''); await search.press('Enter')
    await page.getByText('Captured HTTP page', { exact: true }).waitFor()
    fixture.state.hold = url => url.pathname.endsWith('/http') && url.searchParams.get('offset') === '50'
    await page.locator('.ant-pagination-item-2').click()
    for (let i = 0; i < 100 && !fixture.held.length; i++) await delay(20)
    assert.equal(fixture.held.length, 1)
    const oldPage = fixture.held[0].entry
    // During an uncached page request the existing UI temporarily shows an
    // empty table/pager, so a third page is not an available user action.
    // Change the visible search instead; it must reset to page one and fence
    // the late page-two response just as strictly as the earlier query race.
    await search.fill('after-page'); await search.press('Enter')
    await page.locator('tr[data-row-key="fixture-a-child-after-page-0"]').waitFor()
    fixture.release(); await delay(250)
    assert.equal(oldPage.aborted, true)
    assert.equal(await page.getByText('PAGE 2', { exact: true }).count(), 0)
  }, { status: 'completed', result: 'child' })
  await check('terminal-cache-revisit', async ({ page, http, fixture }) => {
    await http(); await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    await page.getByText('按目标查看', { exact: true }).click()
    fixture.state.status = 'completed'; fixture.state.result = 'child'
    // This case specifically exercises a cached view remount inside the 10s
    // freshness window, separate from the automatic terminal transition case.
    await page.getByRole('button', { name: /刷\s*新/ }).click()
    await page.locator('.results-bar').getByText('已完成', { exact: true }).waitFor()
    await http(); await page.getByText('JS/DOM 完成', { exact: true }).waitFor()
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?')).length, 2)
  })
  await check('terminal-read-retry', async ({ page, http, terminal, fixture }) => {
    await http(); await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    fixture.state.failNextHTTP = true
    await terminal('completed', 'child')
    await page.getByText('fixture temporary result read failure', { exact: true }).waitFor()
    const failedCount = fixture.events.filter(e => e.path?.includes('/http?')).length
    await delay(11000)
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?')).length, failedCount, 'terminal failure must await explicit retry without looping')
    await page.getByRole('button', { name: /重\s*试/ }).click()
    await page.getByText('JS/DOM 完成', { exact: true }).waitFor()
  })
  await check('initial-terminal-normal-http', async ({ page, http, fixture }) => {
    await http(); await page.getByText('Captured HTTP page', { exact: true }).waitFor()
    assert.equal(await page.getByText('JS/DOM 排队中', { exact: true }).count(), 0)
    assert.equal(await page.getByText('JS/DOM 完成', { exact: true }).count(), 0)
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?')).length, 1)
  }, { status: 'completed', result: 'normal' })
  await check('nested-http-final-refresh', async ({ page, terminal, fixture }) => {
    await page.locator('button.target-name').filter({ hasText: 'fixture.invalid' }).click()
    await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    await terminal('completed', 'child')
    await page.getByText('JS/DOM 完成', { exact: true }).waitFor()
    assert.equal(fixture.events.filter(e => e.path?.includes('/http?') && e.fixture_status === 'completed').length, 1)
  })
  await check('nested-ports-final-refresh', async ({ page, terminal, fixture }) => {
    await page.locator('button.target-name').filter({ hasText: 'fixture.invalid' }).click()
    await page.getByText('待识别', { exact: true }).waitFor()
    await terminal('completed', 'child')
    await page.getByText('FINAL SERVICE', { exact: true }).waitFor()
    assert.equal(fixture.events.filter(e => e.path?.includes('/ports?') && e.fixture_status === 'completed').length, 1)
  }, { ports: true })
  for (const unauthorized of [false, true]) await check(unauthorized ? '401-relogin-fence' : 'logout-relogin-fence', async ({ page, http, fixture, login }) => {
    await http(); await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
    fixture.state.hold = url => url.pathname.endsWith('/http') && url.searchParams.get('q') === 'held'
    const search = page.getByPlaceholder('搜索 IP、域名、服务或指纹')
    await search.fill('held'); await search.press('Enter')
    for (let i = 0; i < 100 && !fixture.held.length; i++) await delay(20)
    assert.equal(fixture.held.length, 1)
    const old = fixture.held[0].entry
    if (unauthorized) {
      fixture.state.authorized = false
      await page.getByRole('button', { name: /刷\s*新/ }).click()
    } else await page.locator('.user-button').click()
    await page.getByRole('heading', { name: '登录工作台' }).waitFor()
    assert.equal(await page.getByRole('navigation', { name: '主导航' }).count(), 0)
    fixture.state.authorized = true; fixture.state.status = 'completed'; fixture.state.result = 'child'; fixture.state.sessionLabel = '-NEW-SESSION'
    await login(); await http()
    await page.getByText('Captured HTTP page-NEW-SESSION', { exact: true }).waitFor()
    fixture.release(); await delay(250)
    assert.equal(old.aborted, true)
    assert.equal(await page.getByText('QUERY held', { exact: true }).count(), 0)
    assert.equal(await page.getByText('JS/DOM 排队中', { exact: true }).count(), 0)
  })
} finally {
  await browser.close()
  await writeFile(join(out, 'results.json'), JSON.stringify({ cases: all.map(({ requests, ...result }) => result), passed: all.filter(r => r.passed).length, failed: all.filter(r => !r.passed).length, browser_closed: true }, null, 2) + '\n')
}
