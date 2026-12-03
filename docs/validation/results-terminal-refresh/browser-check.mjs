import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, readFile, writeFile, readdir, copyFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { resolve, join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { startFixture, credential } from './fixture.mjs'

const arg = name => process.argv[process.argv.indexOf(name) + 1]
assert.ok(process.argv.includes('--dist') && process.argv.includes('--out'))
const dist = resolve(arg('--dist')), out = resolve(arg('--out'))
const playwrightPackage = resolve(process.env.RESULTS_TEST_PLAYWRIGHT || '.cache/ui-check/package.json')
const require = createRequire(playwrightPackage)
const { chromium } = require('playwright-core')
const results = [], errors = [], cleanup = {}
let browser, fixture, context, page
await mkdir(out, { recursive: false })
await copyFile('docs/validation/results-terminal-refresh/fixture.mjs', join(out, 'fixture.mjs'))
await copyFile('docs/validation/results-terminal-refresh/browser-check.mjs', join(out, 'browser-check.mjs'))
const delay = ms => new Promise(done => setTimeout(done, ms))
async function snapshot(name) {
  await page.screenshot({ path: join(out, name + '.png'), fullPage: true, animations: 'disabled' })
  await writeFile(join(out, name + '.txt'), await page.locator('body').innerText())
}
async function provenance() {
  const files = ['web/src/Results.tsx', 'web/src/ui.tsx', 'web/src/App.tsx', 'web/src/api.ts', 'docs/validation/results-terminal-refresh/browser-check.mjs', 'docs/validation/results-terminal-refresh/fixture.mjs']
  const hash = data => createHash('sha256').update(data).digest('hex')
  return { head: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    tree: execFileSync('git', ['rev-parse', 'HEAD^{tree}'], { encoding: 'utf8' }).trim(), node: process.version,
    chromium: browser.version(), chromium_sandbox: true, playwright: require('playwright-core/package.json').version,
    dist, sources: Object.fromEntries(await Promise.all(files.map(async path => [path, hash(await readFile(path))]))),
    assets: Object.fromEntries(await Promise.all((await readdir(join(dist, 'assets'))).map(async name => [name, hash(await readFile(join(dist, 'assets', name)))]))),
    fixture_boundary: 'Real built App/ResultsPage/useLoad/ApiClient in sandboxed Chrome; loopback HTTP server replaces Control API/PNG; no PG, Agent, scan helper or public network.' }
}
async function openPage() {
  context = await browser.newContext({ viewport: { width: 1380, height: 1000 } })
  // Target URLs in fixture observations are display-only. Fail closed for any
  // unexpected navigation/resource outside this owned loopback fixture.
  await context.route('**/*', route => new URL(route.request().url()).origin === fixture.base ? route.continue() : route.abort())
  page = await context.newPage()
  page.on('pageerror', error => errors.push(error.message))
  await page.goto(fixture.base + '/#results?run=fixture-a')
  await page.getByLabel('访问令牌', { exact: true }).fill(credential)
  await page.getByRole('button', { name: /登录/ }).click()
  await page.getByRole('navigation', { name: '主导航' }).waitFor()
  await page.getByText('HTTP 端点', { exact: true }).click()
  await page.getByText('JS/DOM 排队中', { exact: true }).waitFor()
}

try {
  browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, chromiumSandbox: true, args: ['--disable-dev-shm-usage'] })
  fixture = await startFixture(dist)
  await writeFile(join(out, 'provenance.json'), JSON.stringify(await provenance(), null, 2) + '\n')
  await openPage()
  await page.getByRole('button', { name: '查看报文', exact: true }).click()
  await page.getByText('基础 HTTP 结果已就绪，浏览器使用独立并发槽继续识别。', { exact: true }).waitFor()
  await snapshot('before-terminal-parent')
  const firstHTTP = fixture.events.filter(e => e.path?.includes('/http?'))
  assert.equal(firstHTTP.length, 1)
  const terminalResponse = page.waitForResponse(response => response.url().includes('/api/runs?summary=true') && fixture.state.status === 'completed', { timeout: 15000 })
  fixture.state.status = 'completed'; fixture.state.result = 'child'
  await terminalResponse
  // More than the real 10-second result polling period, without a user refresh.
  await delay(11500)
  await snapshot('after-terminal')
  const finalHTTP = fixture.events.filter(e => e.path?.includes('/http?') && e.returned_ids?.some(id => id.includes('-child-')))
  results.push({ case: 'terminal-completed', final_reads: finalHTTP.length, initial_reads: firstHTTP.length,
    list_complete_tags: await page.getByText('JS/DOM 完成', { exact: true }).count(),
    screenshot_reads: fixture.events.filter(e => e.screenshot_observation_id).length,
    old_detail_notice: await page.getByText(/此详情保留.*采集记录/).count() })
  assert.ok(finalHTTP.length > 0, 'terminal run must automatically read the final child result')
  assert.equal(await page.getByText('JS/DOM 完成', { exact: true }).count(), 1)
  assert.ok(fixture.events.some(e => e.screenshot_observation_id?.includes('-child-')), 'final screenshot must use child observation ID')
  await page.waitForFunction(() => [...document.querySelectorAll('.http-screenshot-thumb img')].some(img => img.complete && img.naturalWidth > 0), null, { timeout: 15000 })
  assert.equal(await page.getByText(/此详情保留.*采集记录/).count(), 1, 'old parent detail must be clearly marked after completion')
  assert.equal(await page.getByText('基础 HTTP 结果已就绪，浏览器使用独立并发槽继续识别。', { exact: true }).count(), 1, 'the historical parent evidence must remain unchanged')
  assert.deepEqual(fixture.events.filter(e => e.path?.startsWith('/api/observations/') && !e.path.includes('/screenshot')).map(e => e.path), ['/api/observations/fixture-a-parent-0'])
  assert.equal(finalHTTP.length, 1, 'final read must not become a permanent polling loop')
  // Keep the old snapshot intact, then use the actual current row identity.
  await page.locator('.ant-drawer-close').click()
  await page.getByRole('button', { name: '查看报文', exact: true }).click()
  await page.waitForFunction(() => [...document.querySelectorAll('.screenshot-detail img')].some(img => img.complete && img.naturalWidth > 0), null, { timeout: 15000 })
  assert.equal(await page.getByText(/此详情保留.*采集记录/).count(), 0)
  assert.deepEqual(fixture.events.filter(e => e.path?.startsWith('/api/observations/') && !e.path.includes('/screenshot')).map(e => e.path), ['/api/observations/fixture-a-parent-0', '/api/observations/fixture-a-child-0'])
  await snapshot('reopened-final-child')
  results.push({ case: 'reopened-current-detail', observation_id: 'fixture-a-child-0', screenshot_decoded: true, historical_parent_rewritten: false })
  assert.equal(errors.length, 0)
  console.log('PASS terminal completion refreshes real ResultsPage and screenshot; old detail is distinguished; no permanent polling')
} catch (error) {
  if (page) await snapshot('failure').catch(() => {})
  errors.push(error.stack || error.message)
  process.exitCode = 1
  console.error(error)
} finally {
  if (fixture) await writeFile(join(out, 'requests.json'), JSON.stringify(fixture.events, null, 2) + '\n')
  await writeFile(join(out, 'results.json'), JSON.stringify({ results, errors, exit_code: process.exitCode || 0 }, null, 2) + '\n')
  if (context) { await context.close(); cleanup.context_closed = true }
  if (browser) { await browser.close(); cleanup.browser_closed = true }
  if (fixture) { await fixture.close(); cleanup.fixture_closed = true }
  await writeFile(join(out, 'cleanup.json'), JSON.stringify(cleanup, null, 2) + '\n')
}
