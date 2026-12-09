import type { Asset } from './api'

export function webStopReason(reason = '', error = ''): string {
  const code = reason.replaceAll('_', '-').toLowerCase()
  const text = `${code} ${error.replaceAll('_', '-').toLowerCase()}`
  const redirectTarget = reason.includes(': ') ? reason.slice(reason.indexOf(': ') + 2) : ''
  if (/waf.blocked|cloudflare/.test(text)) return 'WAF / Cloudflare 拦截，已停止挑战验证'
  if (/downgrade/.test(text)) return `TLS 降级被安全拦截${redirectTarget ? `（目标跳转至 ${redirectTarget}）` : ''}`
  if (/cross-origin-redirect/.test(code)) return `跨站跳转未跟随${redirectTarget ? `（目标跳转至 ${redirectTarget}）` : ''}`
  if (/outside-fixed-origin|blocked-cross-origin|blocked-origin/.test(code)) return '第三方资源或跨站跳转被固定源策略拦截'
  if (/direct-egress-denied/.test(code)) return '浏览器原生外连被隔离策略阻止'
  if (/non-html/.test(code)) return '非 HTML / 二进制响应，跳过浏览器渲染'
  if (/empty-response/.test(code)) return '响应正文为空，跳过浏览器渲染'
  if (/plain-error-page/.test(code)) return '纯文本错误页，跳过浏览器渲染'
  if (/primary recollection incomplete/.test(text)) return '首页重采集未完成'
  if (/no-browser-rules-required/.test(code)) return '未配置 JS / DOM 规则，跳过浏览器阶段'
  if (/^not-applicable$/.test(code)) return '此入口无需浏览器渲染'
  if (/no-progress/.test(code)) return '已检测所有适用规则，其余规则无更多可推进项'
  if (/active-partial-errors/.test(code)) return '部分主动探测子路径请求异常，已保留已完成结果'
  if (/execution-errors/.test(code)) return '部分主动规则探测异常，已保留已完成结果'
  if (/evidence-budget/.test(code)) return '达到单段响应证据体积上限'
  if (/segment-deadline/.test(code)) return '单段主动探测超时，已保留已完成结果'
  if (/target-unreachable/.test(code)) return '目标端口或路径不可达'
  if (/target-blocked/.test(code)) return '目标触发防护拦截或限流'
  if (/memory|admission-deferred|low-mem|内存/.test(text)) return '内存准入暂缓，尚未启动渲染'
  if (/timeout|deadline|timed out|超时/.test(text)) return '探测请求超时或执行截止时间已到'
  if (/budget|request-limit|cumulative-limit|额度/.test(text)) return '已达请求预算上限'
  if (/browser-unavailable|not installed|sandbox|isolation/.test(text)) return '浏览器依赖或隔离环境不可用'
  if (/document-redirect-limit|hop-limit/.test(text)) return '已达安全跳转次数上限'
  if (/redirect-target-limit/.test(code)) return '跳转目标超过 URL 长度上限'
  if (/waf-evidence-only/.test(text)) return '已截留 WAF 页面，停止执行挑战脚本或后续导航'
  if (/invalid-screenshot/.test(code)) return `截图未通过存储校验${error ? `：${error}` : ''}`
  if (/screenshot-reference-missing/.test(code)) return '截图引用不可读取，未保存截图'
  if (/screenshot-missing/.test(code)) return '未取得可保存的截图'
  if (/screenshot-byte-limit|screenshot-dimension-limit/.test(code)) return '截图超过大小或像素上限'
  if (/browser-network-partial/.test(code)) return '部分页面资源被拦截或未完整返回'
  if (/browser-rules-partial/.test(code)) return '部分 JS / DOM 条件未取得完整观测'
  if (/browser document escaped fixed origin/.test(text)) return '页面离开固定源，已安全停止取证'
  if (/sample-window-complete/.test(code)) return '观测窗口内完成'
  return error || reason
}

type ActiveEvidence = { complete: boolean; stop_reason?: string; rules?: { error?: string; status: string }[] }
type Evidence = {
  browser?: { waf?: { waf_vendor?: string; blocked_by_waf?: boolean }; screenshot?: { sha256?: string }; stop_reason?: string; error?: string; blocked?: { reason: string }[] }
  probe?: { response?: { status_code?: number }; redirects?: { outcome: string; to_url?: string }[] }
  fingerprint?: { active?: ActiveEvidence }
}

export function hasStoredScreenshot(shot?: Asset['screenshot']): boolean {
  return !!(shot?.id && shot.sha256 && shot.bytes && shot.bytes > 0 && ['complete', 'partial'].includes(shot.state))
}

// The list carries only the accepted completion/stop summary, never raw rules.
// Missing unloaded or historical evidence cannot prove an unfinished execution.
export function activeFingerprintStatus(asset: Pick<Asset, 'web_scan_options' | 'http_progress'>, active?: ActiveEvidence): { label: string; reason?: string; state: string } {
  if (asset.web_scan_options?.active === false) return { state: 'not_selected', label: '主动指纹未开启' }
  const progress = active || asset.http_progress
  if (typeof progress?.complete !== 'boolean') return { state: 'unknown', label: '主动指纹状态未知', reason: '未加载或未保存主动规则执行摘要' }
  if (progress.stop_reason === 'active-disabled') return { state: 'not_selected', label: '主动指纹未开启' }
  if (progress.complete) return { state: 'complete', label: '主动指纹完成' }
  if (progress.stop_reason === 'no_progress') return { state: 'partial', label: '主动指纹已收尾', reason: webStopReason(progress.stop_reason) }
  const failed = active?.rules?.find(rule => rule.error && ['failed', 'partial', 'error'].includes(rule.status))
  return { state: 'partial', label: '主动指纹未完成', reason: webStopReason(progress.stop_reason, failed?.error) || '选定规则尚有未完成项，未记录停止原因' }
}

export function webResultReasons(asset: Pick<Asset, 'browser' | 'screenshot' | 'evidence' | 'status_code' | 'error' | 'web_scan_options' | 'http_progress'>): string[] {
  let evidence: Evidence = {}
  try { const parsed = JSON.parse(asset.evidence || '{}'); if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) evidence = parsed as Evidence } catch { /* historical raw evidence */ }
  const notes: string[] = []
  const waf = evidence.browser?.waf
  const wafBlocked = waf?.blocked_by_waf || asset.browser?.stop_reason === 'waf-blocked' || asset.screenshot?.stop_reason === 'waf-blocked'
  if (wafBlocked) {
    const captured = hasStoredScreenshot(asset.screenshot)
    notes.push(`WAF / ${waf?.waf_vendor || '防护系统'} 拦截（${captured ? '已截留拦截页截图' : '未保存拦截页截图'}），未尝试验证或绕过`)
  }
  const js = asset.web_scan_options?.js_dom === false ? undefined : asset.browser?.js_dom || asset.browser
  let coveredRedirect = false
  if (js && !['complete', 'not_selected', 'disabled'].includes(js.state) && (!wafBlocked || js.state === 'not_applicable')) {
    const rawCode = js.stop_reason || asset.browser?.stop_reason || ''
    const reason = webStopReason(rawCode, 'error' in js ? js.error : evidence.browser?.error)
    if (reason || js.state !== 'not_applicable') notes.push(`JS / DOM：${reason || (js.state === 'pending' ? '等待浏览器资源，尚未执行' : '未取得完整观测，未记录具体原因')}`)
    if (/cross-origin-redirect|tls-downgrade-blocked/i.test(rawCode)) coveredRedirect = true
  }
  if (asset.screenshot && !['not_selected', 'disabled'].includes(asset.screenshot.state) && (!hasStoredScreenshot(asset.screenshot) || asset.screenshot.state !== 'complete') && !(wafBlocked && asset.screenshot.stop_reason === 'waf-blocked' && hasStoredScreenshot(asset.screenshot) && !asset.screenshot.error)) {
    let reason = asset.screenshot.stop_reason
    if ((reason === 'cross-origin-redirect' || reason === 'tls-downgrade-blocked') && asset.screenshot.url) reason = `${reason}: ${asset.screenshot.url}`
    if (reason === 'waf-blocked') reason = asset.screenshot.error ? '' : 'screenshot-missing'
    notes.push(`截图：${webStopReason(reason, asset.screenshot.error) || (asset.screenshot.state === 'pending' ? '等待浏览器资源，尚未执行' : '未取得可读取的已保存截图')}`)
    if (/cross-origin-redirect|tls-downgrade-blocked/i.test(reason || '')) coveredRedirect = true
  }
  const active = evidence.fingerprint?.active
  const activeStatus = activeFingerprintStatus(asset, active)
  if ((asset.web_scan_options?.active || active || asset.http_progress) && ['partial', 'unknown'].includes(activeStatus.state)) {
    notes.push(`${activeStatus.label}：${activeStatus.reason}`)
  }
  if (!wafBlocked) {
    const blockedReasons = [...new Set((evidence.browser?.blocked || []).map(item => webStopReason(item.reason)).filter(Boolean))]
    for (const reason of blockedReasons.slice(0, 3)) notes.push(`页面资源：${reason}`)
  }
  if (!coveredRedirect) {
    for (const step of evidence.probe?.redirects || []) {
      if (step.outcome === 'blocked_downgrade') notes.push(`TLS 降级被安全拦截${step.to_url ? `（目标跳转至 ${step.to_url}）` : ''}`)
      if (['blocked_cross_origin', 'cross_origin', 'blocked_origin'].includes(step.outcome)) notes.push(`跨站跳转未跟随${step.to_url ? `（目标跳转至 ${step.to_url}）` : ''}`)
    }
  }
  if (!asset.status_code && asset.error) notes.push(`目标首页未返回有效响应：${webStopReason('', asset.error)}`)
  return [...new Set(notes)]
}
