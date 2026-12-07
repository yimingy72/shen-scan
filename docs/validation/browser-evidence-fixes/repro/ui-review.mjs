import assert from "node:assert/strict"
import { resolve, join, delimiter } from 'node:path'
import { existsSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const { chromium } = await import(pathToFileURL(resolve('web/node_modules/playwright-core/index.mjs')))
import { readFile, writeFile } from 'node:fs/promises'
const base=(await readFile('.cache/browser-evidence-fixes/after/ui-url.txt','utf8')).trim()
const browser=await chromium.launch({executablePath:process.env.CHROME_BIN || process.env.PATH.split(delimiter).map(p => join(p, 'google-chrome')).find(existsSync),headless:true,args:['--no-sandbox','--disable-dev-shm-usage']})
const result={errors:[]}
try {
 const context=await browser.newContext({viewport:{width:1600,height:1100}})
 await context.route('**/*',route=>new URL(route.request().url()).hostname==='127.0.0.1'?route.continue():route.abort())
 await context.addInitScript(()=>sessionStorage.setItem('scan-platform-connection',JSON.stringify({base:'/api',token:'local-review-fixture'})))
 const page=await context.newPage();page.on('pageerror',e=>result.errors.push(e.message))
 await page.goto(base+'/#results?run=review',{timeout:60000})
 await page.getByText('HTTP 端点',{exact:true}).click({timeout:60000})
 const success=page.locator('tr[data-row-key="success-active"]');await success.waitFor({timeout:60000})
 result.list_success=await success.innerText()
 assert.match(result.list_success,/主动指纹完成/)
 assert.doesNotMatch(result.list_success,/主动指纹未完成|主动指纹状态未知/)
 await page.screenshot({path:'.cache/browser-evidence-fixes/after/ui-list.png',fullPage:true})
 await success.locator('.ant-table-row-expand-icon').click()
 await page.locator('tr.ant-table-expanded-row').first().getByText('主动指纹完成',{exact:true}).waitFor({timeout:60000})
 result.expanded_success=await page.locator('tr.ant-table-expanded-row').first().innerText()
 assert.match(result.expanded_success,/主动指纹完成/)
 await page.screenshot({path:'.cache/browser-evidence-fixes/after/ui-expanded.png',fullPage:true})
 const invalid=page.locator('tr[data-row-key="waf-no-image"]')
 result.list_waf_no_image=await invalid.innerText()
 await invalid.getByRole('button',{name:'查看报文',exact:true}).click()
 const drawer=page.locator('.ant-drawer-body');await drawer.waitFor({timeout:60000})
 await drawer.getByText(/截图未通过存储校验/).first().waitFor({timeout:60000})
 result.drawer_waf_no_image=await drawer.innerText()
 for(const text of [result.list_waf_no_image,result.drawer_waf_no_image]) {
  assert.match(text,/未保存拦截页截图/);assert.match(text,/截图未通过存储校验/);assert.doesNotMatch(text,/已截留拦截页截图/)
 }
 await page.screenshot({path:'.cache/browser-evidence-fixes/after/ui-waf-invalid.png'})
 await page.locator('.ant-drawer-close').click()
 const redirect=page.locator('tr[data-row-key="redirect-capture"]')
 await redirect.getByRole('button',{name:/查看首页截图/}).click()
 const modal=page.locator('.ant-modal-body');await modal.waitFor({timeout:60000})
 result.screenshot_modal_address=(await modal.locator('.screenshot-address').allInnerTexts()).join('\n')
 assert.match(result.screenshot_modal_address,/入口：.*\/start/)
 assert.match(result.screenshot_modal_address,/截图页：.*\/captured#actual-fragment/)
 await modal.locator('.http-screenshot-full img').waitFor({timeout:60000})
 await page.waitForFunction(()=>document.querySelector('.ant-modal-body .http-screenshot-full img')?.naturalWidth===1280,null,{timeout:60000})
 assert.equal(await modal.locator('.http-screenshot-full img').evaluate(img=>img.naturalWidth),1280)
 await page.screenshot({path:'.cache/browser-evidence-fixes/after/ui-screenshot-address.png'})
 await page.locator('.ant-modal-close').click()
 result.all_rows=await page.locator('.ant-table-tbody').innerText()
 for(const [id,pattern] of [['active-partial',/主动指纹未完成.*请求预算上限/],['active-unknown',/主动指纹状态未知/],['waf-empty-response',/WAF.*未保存拦截页截图/],['waf-non-html-content-type',/非 HTML 响应，跳过渲染/],['waf-reference-missing',/引用不可读取/],['shot-summary-only',/未保存截图/]]) {
  const row=page.locator(`tr[data-row-key="${id}"]`)
  result[id]=await row.innerText();assert.match(result[id],pattern)
 }
 assert.doesNotMatch(await page.locator('tr[data-row-key="active-disabled"]').innerText(),/主动指纹未完成|主动指纹状态未知/)
 assert.match(await page.locator('tr[data-row-key="active-disabled"]').innerText(),/主动指纹未开启/)
 result.api_events=await (await page.request.get(base+'/api/review-events')).json()
 assert.equal(result.api_events.some(event=>/observations\/(waf-no-image|waf-reference-missing|shot-summary-only)\/screenshot/.test(event.url)),false,'unavailable artifacts must not offer a screenshot request')
 assert.deepEqual(result.errors,[])
}catch(error){result.harness_error=error.message;throw error}finally{
 await writeFile('.cache/browser-evidence-fixes/after/ui-review.json',JSON.stringify(result,null,2))
 console.log(JSON.stringify(result,null,2))
 await browser.close()
}
