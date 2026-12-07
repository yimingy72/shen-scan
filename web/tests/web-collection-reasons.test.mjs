import assert from 'node:assert/strict'
import { test } from 'node:test'
import { webResultReasons, webStopReason } from '../src/webCollectionReasons.ts'

test('WAF evidence distinguishes retained pixels from a missing screenshot', () => {
  const evidence = JSON.stringify({ browser: { waf: { blocked_by_waf: true, waf_vendor: 'Cloudflare' } } })
  const retained = webResultReasons({ evidence, screenshot: { state: 'partial', sha256: 'fixture' } }).join(' ')
  assert.match(retained, /Cloudflare.*已截留拦截页截图/)
  assert.match(retained, /未尝试验证或绕过/)
  assert.match(webResultReasons({ evidence }).join(' '), /未保存拦截页截图/)
})

test('not-applicable rendering preserves cross-site destination and downgrade reasons', () => {
  const destination = 'https://login.other.example/auth'
  assert.match(webResultReasons({ browser: { profile: 'fixture', state: 'not_applicable', stop_reason: `cross-origin-redirect: ${destination}` } }).join(' '), /跨站跳转未跟随.*login.other.example/)
  assert.match(webStopReason('tls_downgrade_blocked'), /TLS 降级被安全拦截/)
  assert.match(webStopReason('non-html-content-type'), /非 HTML.*跳过渲染/)
})

test('partial active and browser stages show independent concrete causes', () => {
  const notes = webResultReasons({ browser: { profile: 'fixture', state: 'partial', stop_reason: 'browser-timeout' }, screenshot: { state: 'pending', stop_reason: 'memory-admission-deferred' }, evidence: JSON.stringify({ fingerprint: { active: { complete: false, stop_reason: 'cumulative-budget' } } }) })
  assert.ok(notes.some(note => /JS \/ DOM.*超时/.test(note)))
  assert.ok(notes.some(note => /截图.*内存准入暂缓/.test(note)))
  assert.ok(notes.some(note => /主动指纹未完成.*请求预算上限/.test(note)))
  assert.equal(webStopReason('new-reason', 'specific failure'), 'specific failure')
  assert.match(webResultReasons({ evidence: JSON.stringify({ browser: { blocked: [{ reason: 'outside_fixed_origin' }] } }) }).join(' '), /页面资源.*固定源策略拦截/)
})

test('missing responses and missing active records do not imply completion', () => {
  assert.match(webResultReasons({ status_code: 0, error: 'context deadline exceeded' }).join(' '), /目标首页未返回有效响应.*超时/)
  assert.match(webResultReasons({ web_scan_options: { active: true } }).join(' '), /尚未返回主动规则执行记录/)
  assert.deepEqual(webResultReasons({ browser: { profile: 'fixture', state: 'complete' }, screenshot: { state: 'complete' }, evidence: JSON.stringify({ fingerprint: { active: { complete: true } } }) }), [])
  for (const evidence of ['null', '[]', 'invalid historical evidence']) assert.doesNotThrow(() => webResultReasons({ evidence }))
})
