import assert from 'node:assert/strict'
import { test } from 'node:test'
import { activeFingerprintStatus, hasStoredScreenshot, webResultReasons, webStopReason } from '../src/webCollectionReasons.ts'

const storedShot = { state: 'complete', id: 'accepted-artifact', sha256: 'digest', bytes: 123 }

test('WAF evidence distinguishes retained pixels from a missing screenshot', () => {
  const evidence = JSON.stringify({ browser: { waf: { blocked_by_waf: true, waf_vendor: 'Cloudflare' } } })
  const retained = webResultReasons({ evidence, screenshot: { ...storedShot, state: 'partial', stop_reason: 'waf-blocked' } }).join(' ')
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
  assert.match(webResultReasons({ web_scan_options: { active: true } }).join(' '), /主动指纹状态未知.*未加载或未保存/)
  assert.deepEqual(webResultReasons({ browser: { profile: 'fixture', state: 'complete' }, screenshot: storedShot, evidence: JSON.stringify({ fingerprint: { active: { complete: true } } }) }), [])
  for (const evidence of ['null', '[]', 'invalid historical evidence']) assert.doesNotThrow(() => webResultReasons({ evidence }))
})

test('light list and detailed active stages share complete, partial, disabled and unknown meanings', () => {
  for (const complete of [true, false]) {
    const summary = { complete, stop_reason: complete ? '' : 'cumulative-budget' }
    const list = { web_scan_options: { active: true }, http_progress: summary }
    const detail = { ...list, evidence: JSON.stringify({ fingerprint: { active: summary } }) }
    assert.deepEqual(webResultReasons(list), webResultReasons(detail))
    assert.equal(activeFingerprintStatus(list).state, complete ? 'complete' : 'partial')
  }
  assert.equal(activeFingerprintStatus({ web_scan_options: { active: false } }).state, 'not_selected')
  assert.equal(activeFingerprintStatus({}).state, 'unknown')
  assert.deepEqual(webResultReasons({}), [])
  assert.deepEqual(webResultReasons({ web_scan_options: { active: false } }), [])
})

test('only durable readable metadata can claim a saved WAF image and failures stay visible', () => {
  const waf = { browser: { profile: 'fixture', state: 'partial', stop_reason: 'waf-blocked' } }
  for (const stop_reason of ['invalid-screenshot', 'screenshot-reference-missing', 'screenshot-missing']) {
    const asset = { ...waf, screenshot: { state: 'partial', stop_reason, error: 'storage rejected fixture' }, evidence: JSON.stringify({ browser: { screenshot: { state: 'complete', sha256: 'worker-summary-only' } } }) }
    const detail = webResultReasons(asset)
    const { evidence, ...list } = asset
    assert.deepEqual(webResultReasons(list), detail)
    assert.match(detail.join(' '), /未保存拦截页截图/)
    assert.ok(detail.some(note => note.startsWith('截图：')))
    assert.doesNotMatch(detail.join(' '), /已截留拦截页截图/)
  }
  for (const screenshot of [{ state: 'complete', sha256: 'worker-only' }, { ...storedShot, id: undefined }, { ...storedShot, bytes: 0 }]) assert.equal(hasStoredScreenshot(screenshot), false)
  assert.equal(hasStoredScreenshot(storedShot), true)
})

test('non HTML WAF reasons distinguish the block from renderer applicability', () => {
  for (const stop_reason of ['empty-response', 'non-html-content-type']) {
    const notes = webResultReasons({ browser: { profile: 'fixture', state: 'not_applicable', stop_reason: 'waf-blocked', js_dom: { state: 'not_applicable', stop_reason } }, screenshot: { state: 'not_applicable', stop_reason } }).join(' ')
    assert.match(notes, /未保存拦截页截图/)
    assert.match(notes, /JS \/ DOM：/)
    assert.match(notes, /截图：/)
  }
})
