import type { Asset } from './api'

export function webStopReason(reason = '', error = ''): string {
  const code = reason.replaceAll('_', '-').toLowerCase()
  const text = `${code} ${error.replaceAll('_', '-').toLowerCase()}`
  if (/waf.blocked|cloudflare/.test(text)) return 'WAF / Cloudflare 拦截，已停止挑战验证'
  if (/downgrade/.test(text)) return 'TLS 降级被安全拦截'
  if (/cross-origin-redirect/.test(code)) return `跨站跳转未跟随${reason.includes(': ') ? `（目标跳转至 ${reason.slice(reason.indexOf(': ') + 2)}）` : ''}`
  if (/outside-fixed-origin|blocked-cross-origin|blocked-origin/.test(code)) return '第三方资源或跨站跳转被固定源策略拦截'
  if (/direct-egress-denied/.test(code)) return '浏览器原生外连被隔离策略阻止'
  if (/non-html/.test(code)) return '非 HTML 响应，跳过渲染'
  if (/empty-response|plain-error-page|primary recollection incomplete/.test(text)) return '目标首页未返回有效 HTML 响应'
  if (/memory|admission-deferred|low-mem|内存/.test(text)) return '内存准入暂缓，尚未启动渲染'
  if (/timeout|deadline|timed out|超时/.test(text)) return '探测请求超时或执行截止时间已到'
  if (/budget|request-limit|额度/.test(text)) return '已达请求预算上限'
  if (/browser-unavailable|not installed|sandbox|isolation/.test(text)) return '浏览器依赖或隔离环境不可用'
  if (/document-redirect-limit|hop-limit/.test(text)) return '已达安全跳转次数上限'
  if (/redirect-target-limit/.test(code)) return '跳转目标超过 URL 长度上限'
  if (/waf-evidence-only/.test(text)) return '已截留 WAF 页面，停止执行挑战脚本或后续导航'
  if (/screenshot-missing/.test(code)) return '未取得可保存的截图'
  if (/screenshot-byte-limit|screenshot-dimension-limit/.test(code)) return '截图超过大小或像素上限'
  if (/browser-network-partial/.test(code)) return '部分页面资源被拦截或未完整返回'
  if (/browser-rules-partial/.test(code)) return '部分 JS / DOM 条件未取得完整观测'
  if (/browser document escaped fixed origin/.test(text)) return '页面离开固定源，已安全停止取证'
  if (/sample-window-complete/.test(code)) return '观测窗口内完成'
  return error || reason
}

type Evidence = {
  browser?: { waf?: { waf_vendor?: string; blocked_by_waf?: boolean }; screenshot?: { sha256?: string }; stop_reason?: string; error?: string; blocked?: { reason: string }[] }
  probe?: { response?: { status_code?: number }; redirects?: { outcome: string; to_url?: string }[] }
  fingerprint?: { active?: { complete: boolean; stop_reason?: string; rules?: { error?: string; status: string }[] } }
}

export function webResultReasons(asset: Pick<Asset, 'browser' | 'screenshot' | 'evidence' | 'status_code' | 'error' | 'web_scan_options'>): string[] {
  let evidence: Evidence = {}
  try { const parsed = JSON.parse(asset.evidence || '{}'); if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) evidence = parsed as Evidence } catch { /* historical raw evidence */ }
  const notes: string[] = []
  const waf = evidence.browser?.waf
  const wafBlocked = waf?.blocked_by_waf || asset.browser?.stop_reason === 'waf-blocked' || asset.screenshot?.stop_reason === 'waf-blocked'
  if (wafBlocked) {
    const captured = !!(asset.screenshot?.sha256 || evidence.browser?.screenshot?.sha256)
    notes.push(`WAF / ${waf?.waf_vendor || '防护系统'} 拦截（${captured ? '已截留拦截页截图' : '未保存拦截页截图'}），未尝试验证或绕过`)
  }
  const js = asset.browser?.js_dom || asset.browser
  if (js && !['complete', 'not_selected', 'disabled'].includes(js.state) && !wafBlocked) {
    const reason = webStopReason(js.stop_reason || asset.browser?.stop_reason, 'error' in js ? js.error : evidence.browser?.error)
    if (reason || js.state !== 'not_applicable') notes.push(`JS / DOM：${reason || (js.state === 'pending' ? '等待浏览器资源，尚未执行' : '未取得完整观测，未记录具体原因')}`)
  }
  if (asset.screenshot && !['complete', 'not_selected', 'disabled'].includes(asset.screenshot.state) && !wafBlocked) {
    const reason = asset.screenshot.stop_reason === 'cross-origin-redirect' && asset.screenshot.url ? `cross-origin-redirect: ${asset.screenshot.url}` : asset.screenshot.stop_reason
    notes.push(`截图：${webStopReason(reason, asset.screenshot.error) || (asset.screenshot.state === 'pending' ? '等待浏览器资源，尚未执行' : '未取得完整截图，未记录具体原因')}`)
  }
  const active = evidence.fingerprint?.active
  if (asset.web_scan_options?.active && !active) notes.push('主动指纹未完成：尚未返回主动规则执行记录')
  if (asset.web_scan_options?.active !== false && active && !active.complete) {
    const failed = active.rules?.find(rule => rule.error && ['failed', 'partial', 'error'].includes(rule.status))
    notes.push(`主动指纹未完成：${webStopReason(active.stop_reason, failed?.error) || '选定规则尚有未完成项，未记录停止原因'}`)
  }
  if (!wafBlocked) {
    const blockedReasons = [...new Set((evidence.browser?.blocked || []).map(item => webStopReason(item.reason)).filter(Boolean))]
    for (const reason of blockedReasons.slice(0, 3)) notes.push(`页面资源：${reason}`)
  }
  for (const step of evidence.probe?.redirects || []) {
    if (step.outcome === 'blocked_downgrade') notes.push('TLS 降级被安全拦截')
    if (['blocked_cross_origin', 'cross_origin', 'blocked_origin'].includes(step.outcome)) notes.push(`跨站跳转未跟随${step.to_url ? `（目标跳转至 ${step.to_url}）` : ''}`)
  }
  if (!asset.status_code && asset.error) notes.push(`目标首页未返回有效响应：${webStopReason('', asset.error)}`)
  return [...new Set(notes)]
}
