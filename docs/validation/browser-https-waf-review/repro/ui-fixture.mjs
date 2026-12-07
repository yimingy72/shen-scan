// Local API fixture for the frozen built frontend. The list deliberately uses
// Control's real light projection; detail retains the full saved observation.
import { createServer } from 'node:http'
import { readFile, writeFile } from 'node:fs/promises'
import { resolve, extname, sep } from 'node:path'
import { createHash } from 'node:crypto'

const root = resolve('web/dist')
const png = await readFile('docs/validation/obscura/chrome-static.png')
const digest = createHash('sha256').update(png).digest('hex')
const options = { passive:true, active:true, js_dom:true, screenshot:true }
const stage = { profile:'wapp-browser-v1', state:'complete', js_dom:{state:'complete'} }
const shot = { state:'complete', id:'fixture-png', sha256:digest, width:1280, height:720, bytes:png.length }
const detail = (id, fields={}, browser={complete:true,js_dom:{state:'complete'},total_rules:1,evaluated_rules:1,unsupported_rules:0,incomplete_rules:0,requests:0}) => ({
 id, run_id:'review', source_target:'fixture.invalid',target:'fixture.invalid',url:`https://fixture.invalid/${id}`,ip:'127.0.0.1',port:443,protocol:'https',status_code:200,
 title:id,kind:'http',observed_at:'2026-12-07T09:00:00Z',coverage:'complete',outcome:'identified',web_scan_options:options,browser:stage,screenshot:shot,
 evidence:JSON.stringify({probe:{execution_profile:'web-full-v2',requests:1,input_url:`https://fixture.invalid/${id}`},fingerprint:{active:{complete:true,completed_rule_ids:['fixture-active'],remaining_rule_ids:[],requests:1}},browser}),...fields,
})
const items = [
 detail('success-active'),
 detail('tls-selfsigned'),
 detail('tls-expired'),
 detail('unauthenticated-401',{status_code:401,title:'Unauthorized — no credentials supplied'}),
 detail('redirect-capture',{url:'http://fixture.invalid/start',title:'Original HTTP entry',web_scan_options:{...options,js_dom:false},browser:undefined}),
 detail('waf-retained',{coverage:'partial',outcome:'incomplete',browser:{...stage,state:'partial',stop_reason:'waf-blocked',js_dom:{state:'partial',stop_reason:'waf-blocked'}},screenshot:{...shot,state:'partial',stop_reason:'waf-blocked'}},{complete:false,stop_reason:'waf-blocked',js_dom:{state:'partial',stop_reason:'waf-blocked'},waf:{url:'https://fixture.invalid/waf-retained',status_code:403,waf_vendor:'Cloudflare',blocked_by_waf:true,signals:['cf-mitigated-challenge'],dom:'<html><body>Verify you are human</body></html>',dom_source:'static-inert-dom'}}),
 detail('waf-no-image',{coverage:'partial',outcome:'incomplete',screenshot:{state:'partial',stop_reason:'invalid-screenshot',error:'invalid image'},browser:{...stage,state:'partial',stop_reason:'waf-blocked',js_dom:{state:'partial',stop_reason:'waf-blocked'}}},{complete:false,stop_reason:'waf-blocked',js_dom:{state:'partial',stop_reason:'waf-blocked'},waf:{blocked_by_waf:true,waf_vendor:'Cloudflare'},screenshot:{state:'partial',stop_reason:'invalid-screenshot',sha256:'worker-digest-only'}}),
 detail('pending-memory',{coverage:'partial',browser:{...stage,state:'pending',js_dom:{state:'pending',stop_reason:'memory-admission-deferred'}},screenshot:{state:'pending',stop_reason:'memory-admission-deferred'}}),
 detail('failed-timeout',{coverage:'partial',browser:{...stage,state:'partial',js_dom:{state:'failed',stop_reason:'browser-timeout'}},screenshot:{state:'failed',stop_reason:'browser-timeout'}}),
 detail('no-response',{status_code:0,coverage:'partial',error:'context deadline exceeded',browser:undefined,screenshot:undefined}),
 detail('legacy-missing-fields',{web_scan_options:undefined,browser:undefined,screenshot:undefined,evidence:'invalid historical evidence'}),
]
for (const id of ['tls-selfsigned','tls-expired']) items.find(i=>i.id===id).title += ' — UI state fixture only; TLS independently checked by Go tests'
const run = {id:'review',name:'Frozen browser evidence review',targets:['fixture.invalid'],modes:['http'],status:'completed',web_scan_options:options,created_at:'2026-12-07T09:00:00Z',updated_at:'2026-12-07T09:00:00Z',task_total:items.length,task_done:items.length,task_failed:0,target_count:1,target_done:1,asset_count:items.length,open_port_count:0,http_count:items.length-1}
const project = value => Object.fromEntries(Object.entries(value).filter(([k])=>!['request_raw','response_raw','body_excerpt','headers','evidence','http_progress'].includes(k)))
const events = []
const server = createServer(async(req,res)=>{
 try {
  const url = new URL(req.url,'http://localhost')
  if (!url.pathname.startsWith('/api/')) {
   let path=resolve(root,'.'+(url.pathname==='/'?'/index.html':url.pathname))
   if(!path.startsWith(root+sep)){res.writeHead(403).end();return}
   const bytes=await readFile(path);res.writeHead(200,{'Content-Type':{'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'}[extname(path)]||'application/octet-stream'}).end(bytes);return
  }
  events.push({method:req.method,url:req.url})
  const parts=url.pathname.split('/');let value
  if(url.pathname==='/api/worker-pool') value={enabled:false,desired_workers:0,status:'ready'}
  else if(url.pathname==='/api/runs')value={items:[run]}
  else if(url.pathname==='/api/runs/review')value=run
  else if(parts[2]==='runs'&&parts[4]==='http'){
   const status=url.searchParams.get('status');const selection=items.filter(i=>status==='no_response'?!i.status_code:status==='responded'?!!i.status_code:true)
   value={items:selection.map(project),total:selection.length}
  }else if(parts[2]==='runs'&&parts[4]==='results')value={items:[],total:0,summary:{targets:1,open_ports:0,http_endpoints:items.length-1,targets_with_errors:0}}
  else if(parts[2]==='observations'&&parts[4]==='screenshot'){
   if(['waf-no-image','pending-memory','failed-timeout'].includes(parts[3])){res.writeHead(404).end();return}
   res.writeHead(200,{'Content-Type':'image/png'}).end(png);return
  }else if(parts[2]==='observations')value=items.find(i=>i.id===parts[3])
  else if(url.pathname==='/api/review-events')value=events
  if(value===undefined){res.writeHead(404).end();return}
  res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(value))
 }catch(error){res.writeHead(500).end(error.message)}
})
server.listen(0,'127.0.0.1',async()=>{
 const url=`http://127.0.0.1:${server.address().port}`
 await writeFile('.cache/browser-review/ui-url.txt',url)
 await writeFile('.cache/browser-review/ui-fixtures.json',JSON.stringify({run,items},null,2))
 console.log(url)
})
