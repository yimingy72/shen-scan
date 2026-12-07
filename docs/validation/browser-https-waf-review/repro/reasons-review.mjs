import { readFile, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
const { webResultReasons } = await import(pathToFileURL(resolve('web/src/webCollectionReasons.ts')))

const complete = {web_scan_options:{active:true},status_code:200,browser:{profile:'wapp-browser-v1',state:'complete'},screenshot:{state:'complete',sha256:'durable-digest'},evidence:JSON.stringify({fingerprint:{active:{complete:true}}})}
const {evidence,...list} = complete
const badImage={screenshot:{state:'partial',stop_reason:'invalid-screenshot',error:'invalid image'},browser:{profile:'wapp-browser-v1',state:'partial',stop_reason:'waf-blocked'},evidence:JSON.stringify({browser:{waf:{waf_vendor:'Cloudflare',blocked_by_waf:true},screenshot:{state:'partial',stop_reason:'invalid-screenshot',sha256:'worker-digest-only'}}})}
const saved=JSON.parse(await readFile('docs/validation/web-enrichment/http/smoke-http-results.json','utf8'))
const old=JSON.parse(saved.response.split(/\r?\n\r?\n/).slice(1).join('\r\n\r\n')).items
const output={completed_detail:webResultReasons(complete),same_completed_list:webResultReasons(list),waf_rejected_image:webResultReasons(badImage),legacy_saved_rows:old.map(row=>({status_code:row.status_code,browser:row.browser,screenshot:row.screenshot,reasons:webResultReasons(row)}))}
await writeFile('.cache/browser-review/reasons-review.json',JSON.stringify(output,null,2))
console.log(JSON.stringify(output,null,2))
if(output.same_completed_list.length || !output.waf_rejected_image.some(s=>s.includes('未保存')))process.exitCode=1
