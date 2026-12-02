import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { writeFile } from 'node:fs/promises'
const { chromium } = createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')
const base = process.env.INTEGRATION_UI_URL
const out = resolve('docs/validation/http-nuclei-integration/artifacts')
const browser = await chromium.launch({executablePath:'/opt/google/chrome/chrome',headless:true,args:['--no-sandbox','--disable-dev-shm-usage']})
const evidence = {checks:[], requests:[], browserErrors:[]}
let page
try {
 page = await browser.newPage({viewport:{width:1500,height:1050}})
 page.setDefaultTimeout(12000)
 page.on('pageerror', e=>evidence.browserErrors.push(e.message))
 page.on('request', r=>{if(r.url().includes('/api/library')) evidence.requests.push({method:r.method(),path:r.url().replace(base,''),body:r.postData()})})
 await page.addInitScript(()=>sessionStorage.setItem('scan-platform-connection',JSON.stringify({base:'/api',token:'admin-policy'})))
 const api = async (path, options={}) => {
  const response = await fetch(base+'/api'+path,{...options,headers:{Authorization:'Bearer admin-policy','Content-Type':'application/json'}})
  const data = await response.json();assert.ok(response.ok,JSON.stringify(data));return data
 }
 await page.goto(base+'/#library')
 await page.getByRole('button',{name:'来源与更新',exact:true}).click()
 await page.getByText('指纹模板',{exact:false}).waitFor()
 assert.match(await page.locator('.rule-source-list').innerText(),/指纹模板\s+1/)
 assert.match(await page.locator('.rule-source-list').innerText(),/不确定\s+1/)
 await page.locator('.ant-drawer-open .ant-drawer-section').locator('button.ant-drawer-close').click()
 evidence.checks.push('Real API source statistics rendered: fingerprint=1, unknown=1')
 await page.getByRole('button',{name:'上游原库',exact:true}).click()
 await page.getByLabel('模板分类',{exact:true}).click()
 await page.getByTitle('用途未确认',{exact:true}).click()
 await page.getByText('1 条原始规则',{exact:false}).waitFor()
 const catalog=page.locator('.ant-drawer-open .ant-drawer-section')
 await catalog.getByRole('button',{name:'Acme issue',exact:true}).waitFor()
 assert.equal(await catalog.getByRole('button',{name:'Acme detector',exact:true}).count(),0)
 await catalog.getByRole('button',{name:'Acme issue',exact:true}).click()
 assert.equal(await page.getByRole('button',{name:/导入 HTTP 指纹库/}).count(),0)
 await page.getByLabel('上游 YAML 原文').waitFor()
 evidence.checks.push('Unknown filter/count, original YAML visible, unavailable import action absent')
 await page.locator('.ant-drawer-open .ant-drawer-section').last().locator('button.ant-drawer-close').click()
 await page.getByLabel('上游 YAML 原文').waitFor({state:'hidden'})
 await page.waitForFunction(()=>document.getAnimations().every(a=>a.playState!=='running'))
 await page.waitForTimeout(400) // Drawer focus restoration follows its closing transition.
 await page.getByLabel('模板分类',{exact:true}).click()
 await page.getByTitle('产品识别',{exact:true}).click()
 await catalog.getByRole('button',{name:'Acme detector',exact:true}).click()
 const original = await page.getByLabel('上游 YAML 原文').inputValue()
 await page.getByRole('button',{name:/导入 HTTP 指纹库/}).click()
 await page.getByText('已保留来源与原文导入 HTTP 指纹库，默认禁用',{exact:true}).waitFor()
 let listed=await api('/library?kind=http&purpose_class=fingerprint&q=acme')
 assert.equal(listed.total,1)
 let rule=await api('/library/'+listed.items[0].id)
 assert.equal(rule.enabled,false);assert.equal(rule.template,original)
 const upstream=rule.upstream
 await page.locator('.ant-drawer-open .ant-drawer-section').last().locator('button.ant-drawer-close').click()
 await page.getByLabel('上游 YAML 原文').waitFor({state:'hidden'})
 await page.waitForFunction(()=>document.getAnimations().every(a=>a.playState!=='running'))
 await page.waitForTimeout(400) // Drawer focus restoration follows its closing transition.
 await page.locator('.ant-drawer-open .ant-drawer-section').last().locator('button.ant-drawer-close').click()
 await page.getByLabel('模板分类',{exact:true}).waitFor({state:'hidden'})
 await page.getByLabel('搜索规则',{exact:true}).fill(rule.id)
 await page.getByLabel('搜索规则',{exact:true}).press('Enter')
 const toggle=page.getByRole('switch',{name:'启用 Acme detector',exact:true})
 await toggle.waitFor()
 await toggle.click()
 await page.waitForFunction(()=>document.querySelector('button[role="switch"][aria-label="启用 Acme detector"]')?.getAttribute('aria-checked')==='true')
 assert.equal((await api('/library/'+rule.id)).enabled,true)
 await toggle.click()
 await page.waitForFunction(()=>document.querySelector('button[role="switch"][aria-label="启用 Acme detector"]')?.getAttribute('aria-checked')==='false')
 await page.getByRole('button',{name:'编辑',exact:true}).click()
 const yaml=page.locator('textarea.rule-code:visible')
 await yaml.fill(original+'# edited in actual browser\n')
 await page.getByRole('button',{name:'保存规则',exact:true}).click()
 await page.getByText('规则已保存',{exact:true}).waitFor()
 rule=await api('/library/'+rule.id)
 assert.equal(rule.revision,4);assert.deepEqual(rule.upstream,upstream);assert.notEqual(rule.nuclei.content_sha256,upstream.sha256)
 evidence.checks.push('Catalog JSON import disabled, enabled, disabled, YAML edit revision 4; upstream unchanged/current SHA changed')
 // Real API rejection from the incompatible fingerprint editor, no fabricated error.
 await page.getByRole('button',{name:'编辑',exact:true}).click()
 await page.locator('textarea.rule-code:visible').fill(rule.template.replace('method: GET','method: POST'))
 await page.getByRole('button',{name:'保存规则',exact:true}).click()
 await page.locator('.inline-alert:visible').waitFor()
 evidence.unsupportedError=await page.locator('.inline-alert:visible').innerText()
 assert.match(evidence.unsupportedError,/GET|HEAD|POST|read.only|method|supported/i)
 await page.screenshot({path:out+'/ui-invalid-edit.png'})
 assert.equal((await api('/library/'+rule.id)).revision,4)
 await page.locator('.ant-drawer-open .ant-drawer-section').locator('button.ant-drawer-close').click()
 // Inject only a transient response to verify UI presentation/retry. The actual
 // CAS-triggered 503/Retry-After contract is tested separately against PostgreSQL.
 let injected=false
 await page.route('**/api/library/sources/nuclei-templates/catalog?**',async route=>{
  if(!injected){injected=true;await route.fulfill({status:503,headers:{'Retry-After':'1'},contentType:'application/json',body:JSON.stringify({error:'rule purpose metadata is still refreshing; retry the request'})})}
  else await route.continue()
 })
 await page.getByRole('button',{name:'上游原库',exact:true}).click()
 await page.getByText('rule purpose metadata is still refreshing; retry the request',{exact:true}).waitFor()
 await page.getByRole('button',{name:/重\s*试/}).click()
 await page.getByRole('dialog',{name:'Nuclei 上游原库',exact:true}).getByRole('button',{name:'Acme detector',exact:true}).waitFor()
 evidence.checks.push('Unsupported edit error from real API shown and revision preserved; injected 503 shown with working retry')
 await page.screenshot({path:out+'/ui-catalog.png'})
 assert.deepEqual(evidence.browserErrors,[])
 evidence.editedRule=rule
 await writeFile(out+'/ui-check.json',JSON.stringify(evidence,null,2))
 console.log(JSON.stringify({checks:evidence.checks,browserErrors:evidence.browserErrors}))
} catch(error) {
 console.error(error)
 if(page){console.error(await page.locator('body').innerText());await page.screenshot({path:out+'/ui-failure.png'})}
 throw error
} finally {await browser.close()}
