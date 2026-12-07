import { resolve, join, delimiter } from 'node:path'
import { existsSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const { chromium } = await import(pathToFileURL(resolve('web/node_modules/playwright-core/index.mjs')))
import { readFile, writeFile } from 'node:fs/promises'
const base=(await readFile('.cache/browser-review/ui-url.txt','utf8')).trim()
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
 await page.screenshot({path:'.cache/browser-review/ui-list.png',fullPage:true})
 await success.locator('.ant-table-row-expand-icon').click()
 result.expanded_success=await page.locator('tr.ant-table-expanded-row').first().innerText()
 await page.screenshot({path:'.cache/browser-review/ui-expanded.png',fullPage:true})
 const invalid=page.locator('tr[data-row-key="waf-no-image"]')
 result.list_waf_no_image=await invalid.innerText()
 await invalid.getByRole('button',{name:'查看报文',exact:true}).click()
 const drawer=page.locator('.ant-drawer-body');await drawer.waitFor({timeout:60000})
 result.drawer_waf_no_image=await drawer.innerText()
 await page.screenshot({path:'.cache/browser-review/ui-waf-invalid.png'})
 await page.locator('.ant-drawer-close').click()
 const redirect=page.locator('tr[data-row-key="redirect-capture"]')
 await redirect.getByRole('button',{name:/查看首页截图/}).click()
 const modal=page.locator('.ant-modal-body');await modal.waitFor({timeout:60000})
 result.screenshot_modal_address=await modal.locator('.screenshot-address').innerText()
 await page.screenshot({path:'.cache/browser-review/ui-screenshot-address.png'})
 await page.locator('.ant-modal-close').click()
 result.all_rows=await page.locator('.ant-table-tbody').innerText()
}catch(error){result.harness_error=error.message;throw error}finally{
 await writeFile('.cache/browser-review/ui-review.json',JSON.stringify(result,null,2))
 console.log(JSON.stringify(result,null,2))
 await browser.close()
}
