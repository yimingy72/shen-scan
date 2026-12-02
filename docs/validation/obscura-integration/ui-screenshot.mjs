import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { writeFile } from 'node:fs/promises'
const {chromium}=createRequire(resolve('.cache/ui-check/package.json'))('playwright-core')
const base=process.env.INTEGRATION_UI_URL, engine=process.env.INTEGRATION_ENGINE, state=process.env.INTEGRATION_STATE
const out=resolve(process.env.INTEGRATION_EVIDENCE_DIR || 'docs/validation/obscura-integration/artifacts')
const browser=await chromium.launch({executablePath:'/opt/google/chrome/chrome',headless:true,args:['--no-sandbox','--disable-dev-shm-usage']})
const evidence={engine,state,requests:[],pageErrors:[],checks:[]}
try {
 const page=await browser.newPage({viewport:{width:1400,height:1000}})
 page.setDefaultTimeout(12000)
 page.on('pageerror',e=>evidence.pageErrors.push(e.message))
 page.on('request',r=>{if(r.url().includes('/screenshot')) evidence.requests.push({url:r.url().replace(base,''),authorized:r.headers().authorization==='Bearer admin-policy'})})
 await page.addInitScript(()=>sessionStorage.setItem('scan-platform-connection',JSON.stringify({base:'/api',token:'admin-policy'})))
 await page.goto(base+'/#results?run=shot-run')
 await page.getByText('HTTP 端点',{exact:true}).click()
 const trigger=page.getByRole('button',{name:`查看首页截图：${engine} ${state}`,exact:true})
 await trigger.waitFor()
 await page.waitForFunction(()=>{const i=document.querySelector('.http-screenshot-thumb img');return i?.complete&&i.naturalWidth===240&&i.naturalHeight===135})
 assert.equal(await page.getByText('加载不完整',{exact:true}).count(),state==='partial'?1:0)
 await trigger.click()
 await page.waitForFunction(()=>{const i=document.querySelector('.http-screenshot-full img');return i?.complete&&i.naturalWidth===1280&&i.naturalHeight===720})
 if(state==='partial') assert.match(await page.locator('.ant-modal').innerText(),/部分页面资源未能加载，截图保留已渲染内容/)
 evidence.checks.push('actual protected thumbnail and original decoded at 240x135 / 1280x720','complete/partial UI follows persisted metadata')
 await page.waitForFunction(()=>document.getAnimations().every(a=>a.playState!=='running'))
 await page.screenshot({path:resolve(out,`ui-${engine}-${state}.png`)})
 await page.locator('.ant-modal-close').click()
 await page.getByRole('button',{name:'Workers',exact:true}).click()
 await page.getByRole('button',{name:'详情',exact:true}).click()
 const drawer=page.locator('.ant-drawer-open .ant-drawer-section')
 await drawer.getByText('页面渲染器',{exact:true}).waitFor()
 const text=await drawer.innerText()
 assert.ok(!text.includes('系统 Chrome'))
 assert.ok(!text.includes('Chrome / 页面采集'))
 assert.match(text,engine==='obscura'?/Obscura\/0\.2\.8-shen\.2/:/Chrome\//)
 evidence.checks.push('Workers renderer label and actual post-task engine/version preserved')
 assert.ok(evidence.requests.length>=2)
 assert.ok(evidence.requests.every(r=>r.authorized))
 assert.deepEqual(evidence.pageErrors,[])
 await writeFile(resolve(out,`ui-${engine}-${state}.json`),JSON.stringify(evidence,null,2))
 console.log(JSON.stringify(evidence))
} finally {await browser.close()}
