import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { resolve, extname } from 'node:path'
import { createRequire } from 'node:module'

// Optional local test tooling; no application dependency or real cloud account.
const { chromium } = createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')

const root = resolve('web/dist')
const server = createServer(async (request, response) => {
  try {
    const path = new URL(request.url, 'http://localhost').pathname
    const file = resolve(root, '.' + (path === '/' ? '/index.html' : path))
    if (!file.startsWith(root + '/')) throw new Error('invalid path')
    const content = await readFile(file)
    response.setHeader('Content-Type', ({'.js':'application/javascript','.css':'text/css','.html':'text/html'})[extname(file)] || 'application/octet-stream')
    response.end(content)
  } catch { response.writeHead(404).end() }
})
await new Promise(done => server.listen(0, '127.0.0.1', done))
const base = `http://127.0.0.1:${server.address().port}`
const browser = await chromium.launch({executablePath:'/opt/google/chrome/chrome',headless:true,args:['--no-sandbox','--disable-dev-shm-usage']})
try {
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  let mode = 'success', pending, verifies = 0, saves = 0, saveStatus = 200
  const waitForPending = async () => {
    for (let i = 0; i < 500 && !pending; i++) await new Promise(done => setTimeout(done, 10))
    assert.ok(pending, 'verification request did not arrive')
  }
  const config = {account:{name:'fixture account',account_id:'fixture-account',region:'cn-hangzhou',zone:'cn-hangzhou-h',revision:1,verified_at:'2026-12-01T00:00:00Z'},has_credentials:true,access_key_masked:'fixt••••reid',ready:false,resources:{}}
  const pool = {enabled:false,provider:'aliyun',configured:false,desired_workers:0,healthy_workers:0,starting_workers:0,draining_workers:0}
  await page.addInitScript(() => sessionStorage.setItem('scan-platform-connection', JSON.stringify({base:'/api',token:'fixture-admin'})))
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname
    let body = {items:[]}, status = 200
    if (path === '/api/worker-pool') body = pool
    if (path === '/api/cloud/aliyun') {
      if (route.request().method() === 'PUT') {
        saves++
        if (saveStatus === 200) { config.account.revision++; body = {saved:true,network_reset:false} }
        else { status = saveStatus; body = {error:'fixture save failure ' + saveStatus} }
      } else body = config
    }
    if (path === '/api/cloud/aliyun/verify') {
      verifies++
      if (mode === 'slow') await new Promise(done => {pending = done})
      if (mode === 'denied') {status = 422; body = {error:'InvalidSecurityToken.Expired (RequestId: fixture-expired)'}}
      else body = {verified:true,verified_at:'2026-12-02T00:00:00Z',account_id:'fixture-account'}
    }
    await route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)}).catch(() => {})
  })
  await page.addInitScript(() => {
    const originalFetch = window.fetch
    window.fetch = (...args) => {
      if (String(args[0]).endsWith('/cloud/aliyun/verify')) window.__verificationSignal = args[1]?.signal
      return originalFetch(...args)
    }
  })
  await page.goto(base + '/#workers')
  await page.getByRole('tab',{name:'阿里云账号'}).click()
  const saved = page.getByText('已保存 · 待测试',{exact:true})
  const verified = page.getByText('已验证',{exact:true})
  await saved.waitFor()
  await page.getByRole('button').filter({hasText:'测试连接'}).click()
  await verified.waitFor()
  await page.getByLabel('账号名称',{exact:true}).fill('changed fixture')
  await saved.waitFor()
  assert.equal(await verified.count(),0,'editing must clear the old verification')
  mode = 'denied'
  await page.getByRole('button').filter({hasText:'测试连接'}).click()
  await page.getByText('InvalidSecurityToken.Expired (RequestId: fixture-expired)',{exact:true}).waitFor()
  assert.equal(await verified.count(),0,'expired credentials must not display verified')
  mode = 'slow'
  await page.getByRole('button').filter({hasText:'测试连接'}).click()
  await page.getByRole('button',{name:'取消测试',exact:true}).waitFor()
  assert.equal(await page.getByLabel('AccessKey ID',{exact:true}).isDisabled(),true)
  await waitForPending()
  await page.getByRole('button',{name:'取消测试',exact:true}).click()
  await page.getByRole('button',{name:'取消测试',exact:true}).waitFor({state:'hidden'})
  pending(); pending = undefined
  await saved.waitFor()
  assert.equal(await verified.count(),0,'cancelled response must not display verified')
  mode = 'success'
  await page.getByRole('button').filter({hasText:'测试连接'}).click()
  await verified.waitFor()
  await page.getByLabel('AccessKey ID',{exact:true}).fill('fixture-new-id')
  await page.getByLabel('AccessKey Secret',{exact:true}).fill('fixture-new-secret')
  await page.getByRole('button',{name:'验证并保存',exact:true}).click()
  await saved.waitFor()
  await page.waitForFunction(() => document.querySelector('#access_key_id')?.value === '')
  assert.equal(saves,1)
  assert.equal(await page.getByLabel('AccessKey Secret',{exact:true}).inputValue(),'')
  mode = 'slow'
  await page.getByRole('button').filter({hasText:'测试连接'}).click()
  await waitForPending()
  await page.getByRole('tab',{name:'资源配置'}).click()
  pending(); pending = undefined
  await page.getByRole('tab',{name:'阿里云账号'}).click()
  await saved.waitFor()
  assert.equal(await verified.count(),0,'unmounted verification must not survive tab switch')
  pool.enabled = true
  await page.reload()
  await page.getByRole('tab',{name:'阿里云账号'}).click()
  await saved.waitFor()
  assert.equal(await page.getByLabel('AccessKey ID',{exact:true}).isDisabled(),false)
  assert.equal(await page.getByRole('button',{name:'验证并保存',exact:true}).isDisabled(),false)
  await page.getByRole('tab',{name:'资源配置'}).click()
  assert.equal(await page.getByLabel('地域',{exact:true}).isDisabled(),true)
  assert.equal(await page.getByRole('button',{name:'验证并保存',exact:true}).isDisabled(),true)
  await page.getByRole('tab',{name:'阿里云账号'}).click()
  for (const code of [409, 500]) {
    mode = 'success'
    await page.getByRole('button').filter({hasText:'测试连接'}).click()
    await verified.waitFor()
    saveStatus = code
    await page.getByLabel('AccessKey Secret',{exact:true}).fill('fixture-unsaved-secret')
    await page.getByRole('button',{name:'验证并保存',exact:true}).click()
    await page.getByText('fixture save failure ' + code, {exact:true}).waitFor()
    assert.equal(await verified.count(), 0)
    assert.equal(await page.getByLabel('AccessKey Secret',{exact:true}).inputValue(), 'fixture-unsaved-secret')
  }
  await page.waitForFunction(() => !document.querySelector('.ant-message-success'))
  mode = 'slow'
  const countBefore = verifies
  await page.getByRole('button').filter({hasText:'测试连接'}).evaluate(button => { button.click(); button.click() })
  await waitForPending()
  assert.equal(verifies - countBefore, 1, 'duplicate verify click was not deduplicated')
  assert.equal(await page.evaluate(() => window.__verificationSignal?.aborted), false)
  await page.getByRole('button',{name:'扫描任务',exact:true}).click()
  await page.waitForFunction(() => [...document.querySelectorAll('.page-slot[hidden]')].some(e => e.querySelector('#access_key_id')))
  await page.waitForFunction(() => window.__verificationSignal?.aborted)
  const aborted = await page.evaluate(() => window.__verificationSignal.aborted)
  pending(); pending = undefined
  // Let the released mock response and React effects settle while Workers is hidden.
  await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))
  const lateSuccessToast = await page.getByText('账号身份及 ECS、VPC、系统事件查询验证通过',{exact:true}).count() > 0
  assert.equal(lateSuccessToast, false, 'navigation cancellation produced a late success toast')
  await page.getByRole('button',{name:'Workers',exact:true}).click()
  await saved.waitFor()
  const returnsAsVerified = await verified.count() > 0
  assert.equal(returnsAsVerified, false, 'cancelled verification survived main navigation')
  assert.deepEqual(errors,[])
  console.log(JSON.stringify({passed:['saved state is historical','success','editing invalidates verification','expired credentials','cancel during verification','retry after cancellation','save clears credential fields','tab switch cancels verification','active pool allows credential renewal and blocks resource scope edits','409 save failure preserves input','500 save failure preserves input','duplicate verify clicks send one request','main navigation cancels hidden page verification'],navigation:{aborted,lateSuccessToast,returnsAsVerified},verifies,saves,pageErrors:errors.length}))
} finally {
  await browser.close()
  await new Promise(done => server.close(done))
}
