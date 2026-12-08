import { Tag, Tooltip } from 'antd'
import type { Asset } from './api'
import { hasStoredScreenshot } from './webCollectionReasons'

export const serviceIdentity = (row: { service?: string; product?: string; version?: string }) => [row.product, row.service === 'ssh' && ['2.0', '1.99', '1.5'].includes(row.version || '') ? '' : row.version].filter(Boolean).join(' · ') || '—'
export const queryPath = (runId: string, endpoint: string, values: Record<string, string | number>) => `/runs/${encodeURIComponent(runId)}/${endpoint}?${new URLSearchParams(Object.fromEntries(Object.entries(values).map(([k, v]) => [k, String(v)])))}`
export const errorNames: Record<string, string> = { timeout: '执行超时', browser: '浏览器异常', quota: '额度 / 预算', guard: '地址守卫', network: '网络 / TLS', other: '其他异常', none: '无异常' }
export const stageNames: Record<string, string> = { port: '端口发现', service: '服务识别', http: 'HTTP 采集', browser: '浏览器 / 截图', poc: 'PoC 检查' }
export const wafNames = (asset: Asset) => asset.technologies?.filter(t => /waf|cloudflare|safedog|safeline|yunsuo|安全狗|雷池|云锁/i.test(t.name)).map(t => t.name) || []
export function HTTPCode({ value }: { value?: number }) {
  return value ? <span className={`http-code ${value >= 500 ? 'red' : value >= 400 ? 'amber' : value >= 300 ? 'blue' : 'green'}`}>{value}</span> : <span className="muted">无响应</span>
}
export const statusCode = (value?: number) => <HTTPCode value={value} />

export function screenshotQuality(asset: Asset, terminal = false) {
  const shot = asset.screenshot
  const reason = shot?.stop_reason || ''
  if (/non.html|not.html/i.test(reason)) return { key: 'non_html', label: '非 HTML', tone: 'muted' }
  if (hasStoredScreenshot(shot) && (/blank|empty.image/i.test(reason) || ['0000000000000000', 'ffffffffffffffff'].includes(shot?.dhash || ''))) return { key: 'blank', label: '疑似空白', tone: 'amber' }
  if (hasStoredScreenshot(shot)) return shot!.state === 'complete' ? { key: 'complete', label: '完整截图', tone: 'green' } : { key: 'partial', label: '部分截图', tone: 'amber' }
  if (shot && ['complete', 'partial'].includes(shot.state)) return { key: 'missing', label: '未保存截图', tone: 'amber' }
  if (terminal && shot?.state === 'pending') return { key: 'pending', label: '截图未完成', tone: 'amber' }
  const states: Record<string, string> = { pending: '截图排队中', error: '截图失败', failed: '截图失败', not_applicable: '不适用', not_selected: '未开启', partial: '无图 · 部分完成' }
  return { key: shot?.state || 'missing', label: states[shot?.state || ''] || '暂无截图', tone: ['error', 'failed', 'partial'].includes(shot?.state || '') ? 'amber' : 'muted' }
}
export function WAFBadge({ asset }: { asset: Asset }) {
  const names = wafNames(asset)
  return names.length ? <Tooltip title={`指纹提示：${names.join(' / ')}；不等同于已确认拦截`}><Tag color="orange">WAF / 防护指纹{asset.status_code === 403 ? ' · 403' : ''}</Tag></Tooltip> : null
}
