import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, writeFile, readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { resolve, join } from 'node:path'
import { startFixture, credential } from '../results-terminal-refresh/fixture.mjs'

// Exercise the real StrictMode entry against a loopback API fixture. Load
// existing dependencies by absolute path; no installation or public requests.
const require = createRequire(resolve(process.env.RESULTS_TEST_PLAYWRIGHT))
const { chromium } = require('playwright-core')
const out = resolve(process.argv[process.argv.indexOf('--out')+1])
const dist = resolve('web/dist')
const dev = !process.argv.includes('--production')
const initialTerminal = process.argv.includes('--initial-terminal')
let fixture, vite, browser, context, page
const report = { mode: dev ? 'Vite development, real main.tsx StrictMode' : 'production build', scenario: initialTerminal ? 'uncached terminal initial entry' : 'fresh terminal cache remount', errors: [], client_failures: [], client_completed: [] }
report.sources = Object.fromEntries(await Promise.all(['web/src/Results.tsx','web/src/main.tsx','web/src/ui.tsx'].map(async p=>[p,createHash('sha256').update(await readFile(p)).digest('hex')])))
await mkdir(out, { recursive: false })
const probeSource=await readFile(new URL(import.meta.url))
report.probe_sha256=createHash('sha256').update(probeSource).digest('hex')
await writeFile(join(out,'probe-used.mjs'),probeSource)
const delay = ms => new Promise(done => setTimeout(done, ms))
try {
  fixture = await startFixture(dist)
  if(initialTerminal){fixture.state.status='completed';fixture.state.result='child'}
  let base = fixture.base
  if (dev) {
    const { createServer } = await import(resolve('web/node_modules/vite/dist/node/index.js'))
    const { default: react } = await import(resolve('web/node_modules/@vitejs/plugin-react/dist/index.js'))
    vite = await createServer({ configFile: false, root: resolve('web'), plugins: [react()],
      cacheDir: join(out, 'vite-cache'),
      server: { host: '127.0.0.1', port: 0, proxy: { '/api': fixture.base }, hmr: false } })
    await vite.listen()
    base = `http://127.0.0.1:${vite.httpServer.address().port}`
  }
  report.base=base
  browser=await chromium.launch({ executablePath:'/opt/google/chrome/chrome',headless:true,chromiumSandbox:true,args:['--disable-dev-shm-usage'] })
  report.versions={node:process.version,chromium:browser.version(),playwright:require('playwright-core/package.json').version,react:JSON.parse(await readFile('web/node_modules/react/package.json')).version,chromium_sandbox:true}
  context=await browser.newContext({viewport:{width:1380,height:1000}})
  await context.route('**/*', route => new URL(route.request().url()).origin===base ? route.continue() : route.abort())
  page=await context.newPage()
  page.on('pageerror', e=>report.errors.push(e.stack||e.message))
  page.on('requestfailed', r=>{if(r.url().includes('/api/'))report.client_failures.push({url:r.url(),failure:r.failure(),utc:new Date().toISOString()})})
  page.on('requestfinished', r=>{if(r.url().includes('/http?'))report.client_completed.push({url:r.url(),utc:new Date().toISOString()})})
  let terminalAt=new Date().toISOString()
  await page.goto(base+'/#results?run=fixture-a')
  await page.getByLabel('访问令牌',{exact:true}).fill(credential)
  await page.getByRole('button',{name:/登录/}).click()
  await page.getByRole('navigation',{name:'主导航'}).waitFor()
  await page.getByText('HTTP 端点',{exact:true}).click()
  if(!initialTerminal){
  await page.getByText('JS/DOM 排队中',{exact:true}).waitFor()
  await page.getByText('按目标查看',{exact:true}).click()
  fixture.state.status='completed';fixture.state.result='child'
  await page.getByRole('button',{name:/刷\s*新/}).click()
  await page.locator('.results-bar').getByText('已完成',{exact:true}).waitFor()
  terminalAt=new Date().toISOString()
  await page.getByText('HTTP 端点',{exact:true}).click()
  }
  await delay(11500)
  report.terminal_at=terminalAt
  report.final_reads=fixture.events.filter(e=>e.path?.includes('/http?')&&e.fixture_status==='completed').length
  report.completed_final_reads=report.client_completed.filter(r=>r.utc>=terminalAt).length
  report.complete_tags=await page.getByText('JS/DOM 完成',{exact:true}).count()
  report.incomplete_tags=await page.getByText('JS/DOM 未完成',{exact:true}).count()
  report.old_row=await page.locator('tr[data-row-key="fixture-a-parent-0"]').count()
  report.child_row=await page.locator('tr[data-row-key="fixture-a-child-0"]').count()
  await writeFile(join(out,'body.txt'),await page.locator('body').innerText())
  await page.screenshot({path:join(out,'page.png'),fullPage:true,animations:'disabled'})
  assert.equal(report.complete_tags,1,'terminal fresh-cache remount must fetch and display child under StrictMode')
  assert.equal(report.child_row,1)
  assert.equal(report.old_row,0)
  assert.equal(report.completed_final_reads,1,'one effective terminal read, with no permanent polling')
  assert.deepEqual(report.errors,[])
  report.passed=true
} catch(e) { report.passed=false;report.failure=e.stack||e.message;process.exitCode=1 }
finally {
  if(context)await context.close()
  if(browser)await browser.close()
  if(vite)await vite.close()
  if(fixture){await fixture.close();await writeFile(join(out,'requests.json'),JSON.stringify(fixture.events,null,2)+'\n')}
  report.cleanup={context_closed:!!context,browser_closed:!!browser,vite_closed:!!vite,fixture_closed:!!fixture}
  await writeFile(join(out,'results.json'),JSON.stringify(report,null,2)+'\n')
  console.log(JSON.stringify(report,null,2))
}
