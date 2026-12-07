import assert from 'node:assert/strict'
import { readFile, writeFile } from 'node:fs/promises'
import { resolve, join, delimiter } from 'node:path'
import { existsSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
const { chromium } = await import(pathToFileURL(resolve('web/node_modules/playwright-core/index.mjs')))
const dir = '.cache/waf-json-source/ui'
const detail = JSON.parse(await readFile('.cache/waf-json-source/after/small-json-detail.json', 'utf8'))
const evidence = JSON.parse(detail.evidence)
const waf = evidence.browser.waf
const bytes = Buffer.from(waf.response_html, 'base64')
assert.equal(bytes.toString(), '{"error":"blocked"}')
assert.equal(bytes.length, 19)
assert.equal(createHash('sha256').update(bytes).digest('hex'), waf.response_sha256)
assert.equal(waf.response_sha256, evidence.probe.response.body_sha256)
assert.equal(waf.response_body_storage, 'inline')
for (const field of ['dom', 'dom_sha256', 'dom_source']) assert.ok(!waf[field], field)
const url = (await readFile(dir + '/ui-url.txt', 'utf8')).trim()
const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN || process.env.PATH.split(delimiter).map(p => join(p, 'google-chrome')).find(existsSync), headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })
const result = { errors: [], stored_waf: waf }
try {
  const context = await browser.newContext({ viewport: { width: 1400, height: 1050 } })
  await context.route('**/*', route => new URL(route.request().url()).hostname === '127.0.0.1' ? route.continue() : route.abort())
  await context.addInitScript(() => sessionStorage.setItem('scan-platform-connection', JSON.stringify({ base: '/api', token: 'local-json-fixture' })))
  const page = await context.newPage()
  page.on('pageerror', error => result.errors.push(error.message))
  await page.goto(url + '/#results?run=review')
  await page.getByText('HTTP 端点', { exact: true }).click()
  const row = page.locator('tr[data-row-key="small-json"]')
  await row.waitFor()
  result.row = await row.innerText()
  assert.match(result.row, /403/)
  assert.match(result.row, /WAF.*未保存拦截页截图/)
  await row.getByRole('button', { name: '查看报文', exact: true }).click()
  const drawer = page.locator('.ant-drawer-body')
  const raw = drawer.locator('summary').filter({ hasText: /^原始 WAF 响应正文$/ })
  await raw.waitFor()
  assert.equal(await raw.count(), 1)
  result.dom_panels = await drawer.locator('summary').filter({ hasText: /WAF 响应正文证据（未渲染）|WAF 拦截页静态 DOM 证据/ }).count()
  assert.equal(result.dom_panels, 0)
  await raw.click()
  result.raw_panel = await raw.locator('..').innerText()
  result.drawer = await drawer.innerText()
  assert.match(result.raw_panel, /\{"error":"blocked"\}/)
  assert.match(result.raw_panel, new RegExp(waf.response_sha256))
  assert.doesNotMatch(result.drawer, /response-html|static-inert-dom|未取得浏览器渲染 DOM/)
  assert.deepEqual(result.errors, [])
  await page.screenshot({ path: dir + '/json-source.png' })
} finally {
  await writeFile(dir + '/observed.json', JSON.stringify(result, null, 2))
  console.log(JSON.stringify(result, null, 2))
  await browser.close()
}
