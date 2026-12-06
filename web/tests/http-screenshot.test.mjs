import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { chromium } from 'playwright-core'

// Use the existing Node test runner and an installed Chrome; no browser download
// or DOM imitation. The fixture mounts the real React component and API client.
test('protected screenshot thumbnails and full-size modal', { timeout: 90000 }, async t => {
  const executablePath = process.env.CHROME_BIN || (process.env.PATH || '').split(delimiter).map(dir => join(dir, 'google-chrome')).find(existsSync)
  if (!executablePath) { t.skip('requires google-chrome on PATH or CHROME_BIN'); return }
  let server, browser
  try {
    server = await createServer({ root: fileURLToPath(new URL('../', import.meta.url)), logLevel: 'error', server: { host: '127.0.0.1', port: 0 } })
    await server.listen()
    const { port } = server.httpServer.address()
    browser = await chromium.launch({ executablePath, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })
    const page = await browser.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.goto(`http://127.0.0.1:${port}/tests/fixtures/http-screenshot.html`)
    await page.waitForFunction(() => !!document.body.dataset.screenshotResults)
    const results = await page.evaluate(() => JSON.parse(decodeURIComponent(document.body.dataset.screenshotResults)))
    assert.deepEqual(errors, [], 'unexpected browser execution errors')
    assert.equal(results.length, 10, JSON.stringify(results))
    for (const result of results) await t.test(result.name, () => assert.equal(result.passed, true, result.error))
  } finally {
    try { await browser?.close() } finally { await server?.close() }
  }
})
