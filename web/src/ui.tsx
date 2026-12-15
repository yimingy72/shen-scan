import { Alert, Button, Empty, Tag, Tooltip, Typography } from 'antd'
import { ReloadOutlined, ScanOutlined } from '@ant-design/icons'
export { useResultLoad, useLoad, clearLoadCache, invalidateLoadCache, PageActivity, usePageActive } from './useLoad'
export { usePageVisible, useVisibilityTrigger } from './usePageVisible'

export function saveBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

const statuses: Record<string, [string, string]> = {
  complete: ['完整', 'green'], not_applicable: ['不适用', 'muted'], not_selected: ['未开启', 'muted'], error: ['异常', 'red'],
  pending: ['排队中', 'muted'], queued: ['排队中', 'muted'], running: ['执行中', 'blue'], completed: ['已完成', 'green'], succeeded: ['已完成', 'green'],
  cancelled: ['已取消', 'muted'], cancelling: ['取消中', 'amber'], failed: ['失败', 'red'], partial: ['部分完成', 'amber'], blocked: ['已拦截 / 已跳过', 'amber'], paused: ['已暂停', 'amber'],
  ready: ['空闲', 'green'], busy: ['扫描中', 'blue'], starting: ['启动中', 'blue'], draining: ['排空中', 'amber'],
  interruption: ['即将回收', 'amber'], offline: ['离线', 'red'], released: ['已释放', 'muted'], unknown: ['待确认', 'amber'], stopped: ['已停止', 'muted'],
}
export function PageSkeleton() {
  return (
    <div className="page-skeleton wb-skeleton" aria-label="正在加载" role="status">
      <div className="wb-skel-bar">
        <span className="wb-skel-line title" />
        <span className="wb-skel-line pill" />
        <span className="bar-spacer" />
        <span className="wb-skel-line btn" />
      </div>
      <div className="wb-skel-card">
        <span className="wb-skel-line wide" />
        <span className="wb-skel-line mid" />
      </div>
      <div className="wb-skel-table">
        <div className="wb-skel-row head">
          <span className="wb-skel-line short" />
          <span className="wb-skel-line short" />
          <span className="wb-skel-line short" />
          <span className="wb-skel-line short" />
        </div>
        {[0, 1, 2, 3, 4].map(i => (
          <div className="wb-skel-row" key={i}>
            <span className="wb-skel-line mid" />
            <span className="wb-skel-line short" />
            <span className="wb-skel-line wide" />
            <span className="wb-skel-line btn" />
          </div>
        ))}
      </div>
    </div>
  )
}
export function CopyValue({ value, label }: { value: string; label?: string }) { return <Typography.Text className="mono" copyable={{ text: value, tooltips: ['复制', '已复制'] }}>{label || value}</Typography.Text> }
export function Status({ value, label }: { value: string; label?: string }) {
  const [text, tone] = statuses[value] || [value, 'muted']
  return <span className={`status-dot ${tone}`}>{label || text}</span>
}
export function Brand() { return <div className="brand"><span className="brand-icon"><ScanOutlined /></span><span>SHEN</span></div> }
export function Refresh({ onClick, loading }: { onClick: () => void; loading?: boolean }) { return <Button icon={<ReloadOutlined />} onClick={onClick} loading={loading}>刷新</Button> }
export function LoadError({ error, retry }: { error?: string; retry?: () => void }) { return error ? <Alert className="inline-alert" type="error" showIcon title={error} action={retry && <Button size="small" onClick={retry}>重试</Button>} /> : null }
export function NoData({ text }: { text: string }) { return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={text} /> }
export function SmallTags({ items, max = 5 }: { items: string[]; max?: number }) {
  return items.length ? <span className="tag-list">{items.slice(0, max).map(item => <Tag key={item}>{item}</Tag>)}{items.length > max && <Tooltip title={items.slice(max).join(' · ')}><Tag>+{items.length - max}</Tag></Tooltip>}</span> : <span className="muted">—</span>
}
export const number = (n?: number) => (n ?? 0).toLocaleString('zh-CN')
export function shortTime(value?: string) {
  if (!value) return '—'
  return new Date(value).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false })
}
export function relativeTime(value?: string) {
  if (!value) return '待注册'
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000))
  if (!Number.isFinite(seconds)) return '—'
  return seconds < 60 ? `${seconds} 秒前` : seconds < 3600 ? `${Math.floor(seconds / 60)} 分钟前` : seconds < 86400 ? `${Math.floor(seconds / 3600)} 小时前` : `${Math.floor(seconds / 86400)} 天前`
}
export function isIP(target: string) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(target) || target.includes(':') }
